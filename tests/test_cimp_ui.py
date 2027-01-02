"""Unit tests for the CiMP AIO single-screen UI, 9-fuse replay catalog, verification briefs,
MAC-pinned strict host-key discovery, and burn wrapper hardening."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import argparse
import copy
import errno
import fcntl
import io
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from collections import defaultdict
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP_DIR = os.path.join(REPO, "tools", "cimp")
BURN_DIR = os.path.join(REPO, "tools", "burn")
HUNTER_DIR = os.path.join(REPO, "tools", "hunter")
TESTS_DIR = os.path.join(REPO, "tests")
for _d in (CIMP_DIR, BURN_DIR, HUNTER_DIR, TESTS_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import cimp as cimp_mod  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_plan as cp  # noqa: E402
import cimp_ui as ui  # noqa: E402
import ffcheck as fc  # noqa: E402
import test_cimp as tc  # noqa: E402
import vfi_burn as vb  # noqa: E402

SNAP_FIXTURE = os.path.join(REPO, "tests", "burn_fixtures", "synth-snap.json")


def _cyc_macs(cimp_mod, profile):
    """The post-boot live NIC set a real cold cycle hands record_cold_cycle: this profile's configured or cached NICs."""
    import cimp_plan as cp
    ident = cp._bench_identity(cimp_mod, profile)
    return sorted(ident.get("mac_set") or ()) or cp._cached_live_macs_for_profile(cimp_mod, profile, ident=ident)


_SHORT_RT: list = []


def _short_runtime_dir():
    """A short private XDG_RUNTIME_DIR so ssh ControlPath sockets never fall back to the shared /tmp/cimp-<uid>."""
    if not _SHORT_RT:
        import atexit
        d = tempfile.mkdtemp(dir="/tmp", prefix="c")
        atexit.register(shutil.rmtree, d, True)
        _SHORT_RT.append(d)
    return _SHORT_RT[0]


class _EnvIsolatedTestCase(unittest.TestCase):
    """Strip CIMP_* env vars in setUp and restore in tearDown so tests never leak host config."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = self.td.name
        self._saved_env = {}
        for k in list(os.environ.keys()):
            if k.startswith("CIMP_") or k in ("HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "TRACE", "SSHPASS"):
                self._saved_env[k] = os.environ.pop(k)
        os.environ["HOME"] = self.home
        os.environ["XDG_RUNTIME_DIR"] = _short_runtime_dir()
        os.environ["XDG_CONFIG_HOME"] = os.path.join(self.home, ".config")
        os.environ["CIMP_CONFIG"] = os.path.join(self.home, ".config", "cimp", "config.json")
        os.environ["CIMP_BENCH_STATE_DIR"] = os.path.join(self.home, ".config", "cimp", "bench-state")
        cimp_mod.set_session_ssh_password("default", "")
        self.snap_copy = os.path.join(self.home, "synth-snap.json")
        shutil.copy2(SNAP_FIXTURE, self.snap_copy)

        def _default_test_bench_identity(env, batch, eff, *, timeout=12, backend_fn=None):
            if backend_fn is not None:
                try:
                    raw = backend_fn(env, batch, eff, timeout=timeout)
                except TypeError:
                    raw = backend_fn(env, batch, eff)
                if isinstance(raw, dict):
                    return {
                        "ok_ssh": bool(raw.get("ok_ssh", True)),
                        "anchor_present": bool(raw.get("anchor_present", bool(raw.get("bench_id") or raw.get("anchor_macs")))),
                        "bench_id": cp._canon_bench_id(raw.get("bench_id") or ""),
                        "anchor_macs": cp._canon_mac_list(raw.get("anchor_macs")),
                        "live_macs": cp._canon_mac_list(raw.get("live_macs")),
                        "err": str(raw.get("err") or ""),
                    }
                ok_ssh, remote_id, anchor_macs, live_macs, err = raw
                return {
                    "ok_ssh": bool(ok_ssh),
                    "anchor_present": bool(remote_id or anchor_macs),
                    "bench_id": cp._canon_bench_id(remote_id),
                    "anchor_macs": cp._canon_mac_list(anchor_macs),
                    "live_macs": cp._canon_mac_list(live_macs),
                    "err": str(err or ""),
                }
            ident = cp._identity_from_dict(eff or {})
            macs = sorted(ident.get("mac_set") or ())
            bid = ident.get("bench_id") or ""
            return {
                "ok_ssh": True,
                "anchor_present": bool(bid),
                "bench_id": bid,
                "anchor_macs": list(macs) if bid else [],
                "live_macs": list(macs) if macs else ["00:00:5e:00:00:fe"],
                "err": "",
            }

        self._bench_id_patcher = mock.patch.object(
            cp, "read_remote_bench_identity", side_effect=_default_test_bench_identity,
        )
        self._bench_id_patcher.start()
        self.addCleanup(self._bench_id_patcher.stop)

    def tearDown(self):
        cimp_mod.set_session_ssh_password("default", "")
        for k in list(os.environ.keys()):
            if k.startswith("CIMP_") or k in ("HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "TRACE", "SSHPASS"):
                os.environ.pop(k, None)
        os.environ.update(self._saved_env)
        self.td.cleanup()

    def _clean_sub_env(self, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_") and k != "TRACE"}
        env["HOME"] = self.home
        env["XDG_CONFIG_HOME"] = os.path.join(self.home, ".config")
        env["CIMP_CONFIG"] = os.path.join(self.home, ".config", "cimp", "config.json")
        env["CIMP_BENCH_STATE_DIR"] = os.path.join(self.home, ".config", "cimp", "bench-state")
        env["CIMP_BENCH_ADDR"] = "192.0.2.1"
        env["CIMP_TELEMETRY"] = "0"
        env.update(extra)
        return env

    def _make_post_green_ext_snap(self, name="ext-cold.json", sys_def=0x80):
        with open(SNAP_FIXTURE) as f:
            obj = json.load(f)
        plan_fix = os.path.join(REPO, "tests", "burn_fixtures", "synth-plan.json")
        with open(plan_fix) as f:
            green_pl = fc.load_plan(json.load(f))
        res_green = fc.check_plan(fc.load_snapshot(obj), green_pl)
        for rec in green_pl["records"]:
            obj["rows"][rec["row"]] = "%#010x" % rec["word"]
        for k, reg in fc.SNAP_FUSED.items():
            obj["regs"][reg] = "%#010x" % res_green["final"][k]
        for i in range(8):
            obj["per_gpc"]["tpc_disable"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
            obj["per_gpc"]["tpc_status"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
        obj["regs"]["GPC_STATUS"] = obj["regs"]["GPC_DISABLE"]
        obj["regs"]["FBP_STATUS"] = obj["regs"]["FBP_DISABLE"]
        obj["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        obj["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(obj["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        obj["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        obj["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        obj["sm_status_now"] = res_green["summary"]["sm_ceiling_after"]
        obj["rows"][266] = "%#010x" % fc.encode(1, 9, 0x0004)
        obj["rows_nonzero"] = sum(1 for x in obj["rows"] if int(x, 16) != 0)
        ext_regs = {
            "OPT_SYS_PIPE_DISABLE": "0x000000fe",
            "OPT_SYS_PIPE_DEFECTIVE": "%#010x" % sys_def,
            "OPT_SYS_PIPE_STATUS": "0x000000fe",
            "OPT_NVDEC_DISABLE": "0x0000001f",
            "OPT_NVDEC_STATUS": "0x0000001f",
            "OPT_NVJPG_DISABLE": "0x00000001",
            "OPT_NVJPG_STATUS": "0x00000001",
            "OPT_OFA_DISABLE": "0x00000001",
            "OPT_OFA_STATUS": "0x00000001",
            "OPT_NVLINK_DISABLE": "0x00000007",
            "OPT_NVLINK_DEFECTIVE": "0x00000000",
            "OPT_NVLINK_STATUS": "0x00000007",
        }
        obj["regs"].update(ext_regs)
        obj["row_read_watch"] = sorted(set(obj["row_read_watch"]) | set(ext_regs))
        out_p = os.path.join(self.home, name)
        with open(out_p, "w") as f:
            json.dump(obj, f)
        os.chmod(out_p, 0o600)
        return out_p

    def _make_media_sweep(self, name="media-sweep.json", nvdec_mask=0, nvjpg_ofa=0, snap_path=None, die_id=None):
        out_p = os.path.join(self.home, name)
        use_snap = snap_path or SNAP_FIXTURE
        payload = {
            "schema": "ga100-media-sweep-v1",
            "mode": "log",
            "log_sha256": "aa" * 32,
            "die_id": die_id if die_id is not None else fc.snap_die_id(fc.load_json(use_snap)),
            "snapshot_sha256": fc.sha256_file(use_snap),
            "utc": "2026-01-01T00:05:00Z",
            "tool": "nvdec-sweep-ui-test",
            "nvdec_mask": nvdec_mask,
            "nvjpg_ofa": nvjpg_ofa,
        }
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.chmod(out_p, 0o600)
        return out_p


class _StubScreen:
    def __init__(self, h=36, w=120):
        self.h, self.w = h, w
        self.drawn = []

    def getmaxyx(self):
        return self.h, self.w

    def addnstr(self, y, x, s, n, attr=0):
        self.drawn.append((y, x, str(s)[:n]))


class TestExtendedFusesBriefsAndFilters(_EnvIsolatedTestCase):
    def _make_extended_snap_file(self, name="ext-cold.json", sys_def=0x00):
        return self._make_post_green_ext_snap(name=name, sys_def=sys_def)

    def test_nine_fuse_catalog_replay_and_missing_or_bit5_handling(self):
        info = cp.inspect_snapshot(SNAP_FIXTURE)
        ext = cp.inspect_extended_fuses(info)
        keys = [x["key"] for x in ext]
        self.assertEqual(
            keys,
            ["compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa", "nvlink", "a100_magic", "a100_devid"],
        )
        green = [x for x in ext if x["tier"] == "green"]
        yellow = [x for x in ext if x["tier"] == "yellow"]
        red = [x for x in ext if x["tier"] == "red"]
        self.assertEqual([x["key"] for x in green], ["compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa"])
        self.assertEqual(yellow, [])
        self.assertEqual([x["key"] for x in red], ["nvlink", "a100_magic", "a100_devid"])
        self.assertTrue(all(x["burnable"] for x in green))
        self.assertTrue(all(not x.get("opt_in") for x in green[:3]))
        self.assertTrue(all(x.get("opt_in") for x in green[3:]))
        self.assertTrue(all(not x["burnable"] and x["lock_reason"] for x in yellow + red))
        # Verify accurate block coordinates for extended fuses
        by_k = {x["key"]: x for x in ext}
        self.assertIn("11-17", by_k["compute"]["coords"])
        self.assertIn("19-21", by_k["memory"]["coords"])
        self.assertIn("blk 45", by_k["a100_magic"]["coords"])
        self.assertIn("blk 46", by_k["a100_magic"]["coords"])
        self.assertIn("blk 47", by_k["a100_magic"]["coords"])

        # Missing block in replay -> explicitly reports "not decodable from replay"
        with open(SNAP_FIXTURE) as f:
            obj = json.load(f)
        # Clear any chain 1 blk 23 rows
        for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1):
            w = int(obj["rows"][r], 16)
            if w and (w & 0x1F) == 1 and ((w >> 6) & 0x3FF) == 23:
                obj["rows"][r] = "0x00000000"
        p_miss = os.path.join(self.home, "miss23.json")
        with open(p_miss, "w") as f:
            json.dump(obj, f)
        ext_miss = {x["key"]: x for x in cp.inspect_extended_fuses(cp.inspect_snapshot(p_miss))}
        self.assertIn("not decodable from replay", ext_miss["sys_pipe"]["current"])
        self.assertIsNone(ext_miss["sys_pipe"]["has_change"])

    def test_groups_filter_before_fuseplan_export(self):
        """Red keys are strictly stripped before fuseplan_export; old snapshots & core+ext mixing refuse cleanly."""
        # Old snapshot without the 12 OPT_* regs refuses extended groups cleanly.
        info_old = cp.inspect_snapshot(SNAP_FIXTURE)
        all_true = {k["key"]: True for k in cp.FUSE_CATALOG}
        prev_old = cp.preview_plan_for_groups(info_old, all_true)
        self.assertEqual(prev_old["state"], "refused")
        self.assertIn("re-read", prev_old["detail"].lower())

        # Post-Green --ext snapshot: mixing core + extended now succeeds (Red keys still stripped unless authorized).
        ext_snap = self._make_extended_snap_file("ext-filter.json")
        info_ext = cp.inspect_snapshot(ext_snap)
        sweep_p = self._make_media_sweep("sweep-filter.json", nvdec_mask=0, nvjpg_ofa=0, snap_path=ext_snap)
        prev_mix = cp.preview_plan_for_groups(info_ext, all_true, media_keep_off={"nvdec": 0, "nvjpg_ofa": 0},
                                              media_sweep_path=sweep_p)
        self.assertEqual(prev_mix["state"], "ok", prev_mix.get("detail"))
        self.assertNotIn("nvlink", prev_mix["plan"]["groups"])
        self.assertNotIn("a100_devid", prev_mix["plan"]["groups"])

        # Extended-only + Red keys: refuses without media_keep_off or media_sweep; with both, Red keys are stripped.
        ext_and_red = {
            "compute": False, "memory": False, "pcie": False,
            "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True,
            "nvlink": True, "a100_magic": True, "a100_devid": True,
        }
        prev_no_mko = cp.preview_plan_for_groups(info_ext, ext_and_red)
        self.assertEqual(prev_no_mko["state"], "refused")
        self.assertIn("media-keep-off", prev_no_mko["detail"].lower())
        prev_no_sw = cp.preview_plan_for_groups(info_ext, ext_and_red, media_keep_off={"nvdec": 0, "nvjpg_ofa": 0})
        self.assertEqual(prev_no_sw["state"], "refused")
        self.assertIn("--media-sweep", prev_no_sw["detail"].lower())
        prev_ext = cp.preview_plan_for_groups(info_ext, ext_and_red, media_keep_off={"nvdec": 0, "nvjpg_ofa": 0},
                                              media_sweep_path=sweep_p)
        self.assertEqual(prev_ext["state"], "ok", prev_ext.get("detail"))
        self.assertEqual(set(prev_ext["plan"]["groups"]), set(cp.EXTENDED_GROUPS))
        self.assertEqual(prev_ext["plan"].get("media_keep_off"), {"nvdec": 0, "nvjpg_ofa": 0})
        self.assertEqual(prev_ext["plan"].get("media_sweep", {}).get("sha256"), fc.sha256_file(sweep_p))
        self.assertNotIn("nvlink", prev_ext["plan"]["groups"])

        state, plan_bytes, detail = cp.run_fuseplan_export(
            info_old["snap_raw"], {"nvlink": True, "a100_magic": True, "a100_devid": True, "compute": True}
        )
        self.assertEqual(state, "ok", detail)
        pl = fc.load_plan(fc.parse_json(plan_bytes))
        self.assertEqual(pl["groups"], ["compute"])

    def test_ui_checkbox_toggles_and_yellow_red_locks(self):
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertIsNotNone(st.info)
        self.assertEqual(st.preview["state"], "ok")
        self.assertEqual(
            st.groups,
            {"compute": True, "memory": True, "pcie": True, "sys_pipe": False, "nvdec": False, "nvjpg_ofa": False},
        )
        n_all = len(st.preview["plan"]["records"])
        self.assertGreater(n_all, 0)

        st.fuse_cursor = 2  # pcie
        ok, _ = st.toggle_fuse_at_cursor()
        self.assertTrue(ok)
        self.assertFalse(st.groups["pcie"])
        self.assertLess(len(st.preview["plan"]["records"]), n_all)

        # Extended green items (indices 3, 4, 5) require typed uppercase confirmation (+ sweep JSON + matching mask for media).
        ext_snap = self._make_extended_snap_file("ext-toggle-ux.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-toggle.json", nvdec_mask=0x02, nvjpg_ofa=0, snap_path=ext_snap)
        wrong_die_sweep = self._make_media_sweep("sweep-wrong-die.json", nvdec_mask=0x02, nvjpg_ofa=0, snap_path=ext_snap, die_id="12" * 32)
        st_ext = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap)
        # Post-Green card auto-deselects already-burned Green Core groups so Stage 2 displays [=] immediately
        for _cg in cp.PROVEN_GROUPS:
            self.assertFalse(st_ext.groups[_cg], "expected already-burned %s auto-deselected" % _cg)
        st_ext.fuse_cursor = 4  # nvdec with wrong-card die_id sweep refused
        ok_wd, msg_wd = st_ext.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=0x02, media_sweep_path=wrong_die_sweep)
        self.assertFalse(ok_wd)
        self.assertIn("die_id", msg_wd)
        self.assertFalse(st_ext.groups["nvdec"])
        for idx, key, mko_v, bad_mko in ((3, "sys_pipe", None, None), (4, "nvdec", 0x02, 0x00), (5, "nvjpg_ofa", 0, 1)):
            st_ext.fuse_cursor = idx
            ok_no_tok, msg_no_tok = st_ext.toggle_fuse_at_cursor()
            self.assertFalse(ok_no_tok)
            self.assertIn(key.upper(), msg_no_tok)
            self.assertFalse(st_ext.groups[key])
            if mko_v is not None:
                ok_no_sw, msg_no_sw = st_ext.toggle_fuse_at_cursor(confirm_token=key.upper(), media_keep_off_val=mko_v)
                self.assertFalse(ok_no_sw)
                self.assertIn("ga100-media-sweep-v1", msg_no_sw)
                self.assertFalse(st_ext.groups[key])
                ok_no_mko, msg_no_mko = st_ext.toggle_fuse_at_cursor(confirm_token=key.upper(), media_sweep_path=sweep_p)
                self.assertFalse(ok_no_mko)
                self.assertIn("media_keep_off", msg_no_mko)
                self.assertFalse(st_ext.groups[key])
                ok_bad_mko, msg_bad_mko = st_ext.toggle_fuse_at_cursor(
                    confirm_token=key.upper(), media_keep_off_val=bad_mko, media_sweep_path=sweep_p,
                )
                self.assertFalse(ok_bad_mko)
                self.assertIn("does not match sweep", msg_bad_mko)
                self.assertFalse(st_ext.groups[key])
            ok, msg = st_ext.toggle_fuse_at_cursor(
                confirm_token=key.upper(), media_keep_off_val=mko_v, media_sweep_path=sweep_p,
            )
            self.assertTrue(ok, msg)
            self.assertTrue(st_ext.groups[key])
            self.assertEqual(st_ext.preview["state"], "ok", st_ext.preview)
            if mko_v is not None:
                self.assertEqual(st_ext.media_keep_off.get(key), mko_v)
                self.assertEqual(st_ext.media_sweep_path, os.path.abspath(sweep_p))
            ok2, _ = st_ext.toggle_fuse_at_cursor()
            self.assertTrue(ok2)
            self.assertFalse(st_ext.groups[key])
            self.assertNotIn(key, st_ext.media_keep_off)
            if mko_v is not None:
                self.assertEqual(st_ext.media_sweep_path, "")

        # Explicit Core+Ext mix now succeeds cleanly in a single-pass plan
        st_ext.groups["compute"] = True
        st_ext.fuse_cursor = 3
        ok_mix, msg_mix = st_ext.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")
        self.assertTrue(ok_mix)
        self.assertIn("combined single-pass plan", msg_mix)
        self.assertEqual(st_ext.preview["state"], "ok", st_ext.preview.get("detail"))

        # Switching back to an unburned stock card restores pending Core groups to ON ([x])
        st_ext.groups = {g: False for g in cp.ALL_BURNABLE_GROUPS}
        st_ext.load_snapshot(self.snap_copy)
        for _cg in cp.PROVEN_GROUPS:
            self.assertTrue(st_ext.groups[_cg], "expected pending %s auto-selected on unburned stock card" % _cg)

        # Red items (indices 6, 7, 8) remain locked and non-burnable.
        for idx in (6, 7, 8):
            st.fuse_cursor = idx
            ok, msg = st.toggle_fuse_at_cursor()
            self.assertFalse(ok)
            self.assertIn("LOCKED", msg)
            self.assertEqual(set(st.groups.keys()), set(cp.ALL_BURNABLE_GROUPS))

    def test_brief_0600_zero_die_ids_all_rows_8_to_15_and_no_home_or_ip_leak(self):
        with open(SNAP_FIXTURE) as f:
            obj = json.load(f)
        sentinels = [0x11223344 + i * 0x01010101 for i in range(8)]
        for i, v in enumerate(sentinels):
            obj["rows"][8 + i] = "%#010x" % v
        snap_copy = os.path.join(self.home, "card-cold.json")
        with open(snap_copy, "w") as f:
            json.dump(obj, f)

        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {"bench_host": "198.51.100.42", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        # Verify plan file itself is mode 0600
        self.assertEqual(os.stat(st.plan_path).st_mode & 0o777, 0o600)
        self.assertIsNotNone(st.prehunt_paths)
        jp, tp = st.prehunt_paths
        self.assertIn("verify-brief-t1-prehunt", os.path.basename(jp))

        # Also test preburn brief with scrubbed controller output containing IP + home path
        fake_ctrl = {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open\nssh root@198.51.100.42 " + self.home,
            "error": "", "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "deadbeef" * 5,
        }
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification())
        self.assertIsNotNone(st.preburn_paths)

        allowlist_prehunt = {
            "status", "card", "sku", "groups", "snapshot_path", "snapshot_sha256", "plan_path",
            "plan_sha256", "crosscheck_passed", "card_summary", "records", "invariants",
            "warnings", "registered", "repo_head",
        }
        allowlist_preburn = allowlist_prehunt | {
            "clean_tree", "tool_sha256", "controller_status", "window_open", "arm_check_passed",
        }
        for paths, allow in ((st.prehunt_paths, allowlist_prehunt), (st.preburn_paths, allowlist_preburn)):
            for p in paths:
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
                with open(p) as fh:
                    raw_txt = fh.read()
                low = raw_txt.lower()
                # Check all 8 die-ID rows in decimal and hex formats
                for v in sentinels:
                    for pat in (str(v), "%x" % v, "%08x" % v, "%#010x" % v):
                        self.assertNotIn(pat.lower(), low)
                # No home directory or IPv4 address leaked into shareable brief
                self.assertNotIn(self.home, raw_txt)
                self.assertNotIn("198.51.100.42", raw_txt)
            with open(paths[0]) as fh:
                d = json.load(fh)
            self.assertEqual(set(d.keys()), allow)

    def test_lock_plan_candidate_does_not_clobber_existing_on_check_failure(self):
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with open(st.plan_path, "rb") as _pf:
            orig_bytes = _pf.read()
        with mock.patch.object(vb, "cmd_check", return_value=vb.RC_REFUSED):
            self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        with open(st.plan_path, "rb") as _pf:
            self.assertEqual(_pf.read(), orig_bytes)
        self.assertFalse(os.path.exists(st.plan_path + ".candidate"))

    def test_brief_hash_matches_written_preburn_txt_file(self):
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "a1"}},
        })
        info = cp.inspect_snapshot(SNAP_FIXTURE)
        prev = cp.preview_plan_for_groups(info, {g: True for g in cp.PROVEN_GROUPS})
        brief = cp.build_brief_dict(
            "ok", info, self.snap_copy, os.path.join(self.home, "a1-plan.json"),
            prev["plan"], prev["check"], "a" * 64, {g: True for g in cp.PROVEN_GROUPS},
            crosscheck_ok=True, card="a1",
        )
        _jp, tp = cp.write_verification_brief(brief, self.home, stage="preburn", card="a1")
        self.assertEqual(os.path.basename(tp), "verify-brief-a1-preburn.txt")
        self.assertEqual(ui._brief_hash(brief, card="a1"), fc.sha256_file(tp))

        # Also verify UIState sign-off hash matches the exact preburn txt file on disk
        st = ui.UIState(cimp_mod, "default", card_label="a1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        fake_ctrl = {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification())
        ok_c, _ = st.confirm_ai_signoff()
        self.assertTrue(ok_c)
        self.assertEqual(os.path.basename(st.preburn_paths[1]), "verify-brief-a1-preburn.txt")
        self.assertEqual(st.ai_confirmed_sha, fc.sha256_file(st.preburn_paths[1]))


class TestStage4WatchCompassAndHuntControl(_EnvIsolatedTestCase):
    def _make_hunter_run_dir(self, name, boot_body, mtime_offset=0.0):
        rdir = os.path.join(self.home, "logs", name)
        os.makedirs(rdir, exist_ok=True)
        rl = os.path.join(rdir, "run.log")
        bl = os.path.join(rdir, "boot-01.log")
        with open(rl, "w") as f:
            f.write("run: slow  card=t1  boots=1\nboot 1/1\n")
        with open(bl, "w") as f:
            f.write(boot_body)
        if mtime_offset:
            t = time.time() + mtime_offset
            os.utime(rl, (t, t))
            os.utime(bl, (t, t))
        return rdir

    def test_real_3tuple_watch_frames_draw_stage4_and_goldilocks_autoadvance(self):
        """Real 3-tuple watch frames render Stage 4, handle crashes, and auto-advance on Goldilocks."""
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1",
                                     "log_dir": os.path.join(self.home, "logs")}},
        })
        # 1. Real BOOT + GOLDILOCKS HELD from test_cimp
        gl_body = tc.BOOT + tc.HOLD.replace(
            "   temp_raw=397\n",
            "   temp_raw=397\n   observed: DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n",
            1,
        )
        gl_dir = self._make_hunter_run_dir("aio-slow-gl", gl_body)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st.hunt_log_dir = gl_dir
        st.session_start_t = time.time() - 60.0
        st._init_watch()
        ws = st.refresh_watch(poll_live=False)
        b, badge, fr = ui.classify_compass_bucket(ws, run_dir=gl_dir)
        self.assertEqual(b, "goldilocks")
        self.assertIn("GOLDILOCKS", badge)
        self.assertIn("DSOV=0x0", fr)
        self.assertIn(">>DSOV=0:GOLDILOCKS<<", ui.format_compass_strip(b))
        self.assertTrue(ui.is_goldilocks_hold(ws, run_dir=gl_dir, session_start_t=st.session_start_t))

        # Draw Stage 4 onto stub screen: must not crash on real 3-tuple frames
        scr = _StubScreen(36, 120)
        col = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        ui._draw_stage4(scr, st, col, 3, 33)
        self.assertTrue(any("COMPASS:" in txt for _, _, txt in scr.drawn))

        # Factored _ui_tick auto-advances 4 -> 5 and NEVER invokes cb.cmd_run
        st.stage = 4
        st._auto_advanced_hold = False
        st.ctrl_status, st.ctrl_status_t = {"output": "window: closed: DSOV=0x1 (want 0: inside the window)"}, 1.0
        with mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must never auto-burn")), \
             mock.patch.object(st, "run_preburn_verification", return_value=True) as m_ver:
            ui._ui_tick(st, poll_live=False)
        self.assertEqual(st.stage, 5)
        self.assertTrue(m_ver.called)
        self.assertIsNone(st.ctrl_status, "a check from before the hold must not stay on the screen")

        # 2. STALL DSOV0 HELD (rc 15) must NOT trigger goldilocks or auto-advance
        stall_body = tc.BOOT + (
            "SHOT v=375 kind=goldilocks | stall read DSOV=0x0 CRC=0x55 PLM=0xffffffff\n"
            ">>> STALL DSOV0 HELD (card t1): a goldilocks signature while GFW is stalled\n"
        )
        st_dir = self._make_hunter_run_dir("aio-slow-stall", stall_body)
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st2.hunt_log_dir = st_dir
        st2.session_start_t = time.time() - 60.0
        st2._init_watch()
        ws2 = st2.refresh_watch(poll_live=False)
        b2, badge2, _ = ui.classify_compass_bucket(ws2, run_dir=st_dir)
        self.assertEqual(b2, "stall_hold")
        self.assertIn("STALL HOLD", badge2)
        self.assertFalse(ui.is_goldilocks_hold(ws2, run_dir=st_dir, session_start_t=st2.session_start_t))
        ui._ui_tick(st2, poll_live=False)
        self.assertEqual(st2.stage, 4)

        # 3. Stale hold (mtime 2 days old) must NOT trigger auto-advance
        old_dir = self._make_hunter_run_dir("aio-slow-old", tc.BOOT + tc.HOLD, mtime_offset=-172800.0)
        st3 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st3.hunt_log_dir = old_dir
        st3._init_watch()
        ws3 = st3.refresh_watch(poll_live=False)
        self.assertFalse(ui.is_goldilocks_hold(ws3, run_dir=old_dir, session_start_t=st3.session_start_t))
        ui._ui_tick(st3, poll_live=False)
        self.assertEqual(st3.stage, 4)

        # 4. CRC 0x44 partial hold must NOT trigger goldilocks
        c44_body = tc.BOOT + (
            "  glitch vd=375 vr=750 pw=198 gap=150 delay=117 dither=0\n"
            "  observed DSOV=0x0 CRC=0x44 PLM=0xffffffff\n"
            ">>> PARTIAL HELD (card t1): CRC=0x44\n"
        )
        c44_dir = self._make_hunter_run_dir("aio-slow-c44", c44_body)
        st4 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st4.hunt_log_dir = c44_dir
        st4.session_start_t = time.time() - 60.0
        st4._init_watch()
        ws4 = st4.refresh_watch(poll_live=False)
        b4, badge4, _ = ui.classify_compass_bucket(ws4, run_dir=c44_dir)
        self.assertEqual(b4, "crc44")
        self.assertIn("NOT A WRITE WINDOW", badge4)
        self.assertFalse(ui.is_goldilocks_hold(ws4, run_dir=c44_dir, session_start_t=st4.session_start_t))

    def test_all_hunt_modes_build_probe_off_default_and_detached_session(self):
        """Hunt modes build probe-off default, detach cleanly, and validate custom plans."""
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1",
                                     "log_dir": os.path.join(self.home, "logs")}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertFalse(st.trace_probe_on)
        self.assertFalse(st.live_temp_enabled)

        # Test building EVERY non-watch preset with and without --trace and verifying Popen kwargs/env
        for idx, mode in enumerate(ui.HUNT_MODES):
            if mode["key"] == "watch":
                continue
            for want_trace in (False, True):
                st.hunt_mode_idx = idx
                st.trace_probe_on = want_trace
                st.hunt_proc = None
                st.goldilocks_seen = False
                seen_popen = []

                class _FakeProc:
                    pid = 42424
                    def poll(self):
                        return None

                real_popen = subprocess.Popen

                def fake_popen(cmd, **kwargs):
                    if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                        seen_popen.append((cmd, kwargs))
                        return _FakeProc()
                    return real_popen(cmd, **kwargs)

                with mock.patch.object(ui.subprocess, "Popen", side_effect=fake_popen):
                    ok = st.start_hunt(check_locks=False, check_remote_plan=False)
                self.assertTrue(ok, "mode=%s trace=%s msg=%s" % (mode["key"], want_trace, st.status_msg))
                self.assertEqual(len(seen_popen), 1)
                cmd, kw = seen_popen[0]
                self.assertEqual(kw["stdin"], subprocess.DEVNULL)
                self.assertTrue(kw["start_new_session"])
                self.assertEqual(kw["env"]["NO_ON_HOLD"], "1")
                if want_trace:
                    self.assertEqual(kw["env"].get("TRACE"), "1")
                else:
                    self.assertNotIn("TRACE", kw["env"])
                # Verify generated plan JSON exists and has expected TRACE setting
                plan_path = cmd[5]
                with open(plan_path) as fh:
                    pl = json.load(fh)
                if want_trace:
                    self.assertEqual(str((pl.get("env") or {}).get("TRACE")), "1")
                else:
                    self.assertNotEqual(str((pl.get("env") or {}).get("TRACE")), "1")


class TestBurnGatesStatusArmCheckAndCycle(_EnvIsolatedTestCase):
    def test_probe_controller_status_against_real_vfi_burn_cmd_status_output(self):
        """Controller status probe parses literal vfi_burn.cmd_status output."""
        import ffmacro as fm

        def render_real_status(reg_dict):
            lines = []
            class _FakeBar:
                def __init__(self, mv, read_only=True):
                    pass
            class _FakeMM:
                def close(self): pass
            class _FakeMV:
                def release(self): pass
            with mock.patch.object(vb, "is_root", return_value=True), \
                 mock.patch.object(vb, "take_lock", return_value=os.open(os.devnull, os.O_RDONLY)), \
                 mock.patch.object(vb, "host_checks", return_value=""), \
                 mock.patch.object(vb, "open_card", return_value=(_FakeMM(), _FakeMV())), \
                 mock.patch.object(fm, "Bar0", _FakeBar), \
                 mock.patch.object(fm, "status", return_value=reg_dict):
                rc = vb.cmd_status(argparse.Namespace(bdf="0000:01:00.0"), log=lines.append)
            return rc, "\n".join(lines) + "\n"

        open_regs = {
            "FUSECTRL": 0xE0040000, "DSOV_STATUS": 0x0, "DEBUGCTRL": 0x0, "CRC_STATUS": 0x55,
            "EFP_STATUS": 0x1, "PLM_FC": 0xFFFFFFFF, "EN_SW_OVERRIDE": 0x1,
            "PMC_BOOT_0": 0x170000A1, "SBFE_SHADOW": 0x1, "WDATA_WR_SECURE": 0x1,
        }
        closed_regs = dict(open_regs, DSOV_STATUS=0x1)
        rc_open, txt_open = render_real_status(open_regs)
        rc_closed, txt_closed = render_real_status(closed_regs)
        self.assertEqual(rc_open, vb.RC_OK, txt_open)
        self.assertEqual(rc_closed, vb.RC_WINDOW, txt_closed)

        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        with mock.patch.object(cb, "_stage_burn_tools", return_value={"tools/burn/vfi_burn.py": "a" * 64}), \
             mock.patch.object(cb, "_resolve_bench_bdf", return_value="0000:01:00.0"):
            with mock.patch.object(cb.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], rc_open, txt_open, "")):
                res_open = cb.probe_controller_status(cimp_mod, "default", card_label="t1")
            self.assertTrue(res_open["window_open"], res_open)
            with mock.patch.object(cb.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], rc_closed, txt_closed, "")):
                res_closed = cb.probe_controller_status(cimp_mod, "default", card_label="t1")
            self.assertFalse(res_closed["window_open"], res_closed)

    def test_stage5_stale_signoff_arm_check_consumes_window_and_stage6_burn_paths(self):
        """Stage 5 stale signoff, arm-check window consumption, and Stage 6 burn paths."""
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        # Cannot confirm before VerifyAll generates a preburn brief
        ok_c, _ = st.confirm_ai_signoff()
        self.assertFalse(ok_c)

        # Populate passing preburn verification
        fake_ctrl = {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification())

        ok_c, _ = st.confirm_ai_signoff()
        self.assertTrue(ok_c)
        ready, why = st.preburn_ready_for_stage6()
        self.assertTrue(ready, why)

        # Dirty tree blocks Stage 6
        st.tree_clean = False
        ready, why = st.preburn_ready_for_stage6()
        self.assertFalse(ready)
        self.assertIn("clean", why.lower())
        st.tree_clean = True

        # Modifying plan invalidates signoff
        st.select_all_green()
        ready, _ = st.preburn_ready_for_stage6()
        self.assertFalse(ready)
        self.assertFalse(st.ai_confirmed)

        # Re-verify + confirm and test Stage 6 launch paths (non-TTY, test-row-only, rc 3, rc 6, full rc 0)
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])

        # Non-TTY refused and cmd_run never called
        with mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must not call cmd_run")), \
             mock.patch.object(sys.stdin, "isatty", return_value=False), \
             mock.patch.object(sys.stdout, "isatty", return_value=True):
            rc_nt = ui.run_interactive_burn_screen(st)
        self.assertEqual(rc_nt, vb.RC_REFUSED)

        # Test-row-only rc=0: NOT BURN COMPLETE, Stage 6 NOT done, require_cold_cycle=True
        seen_args = []
        def fake_burn(cimp_m, args):
            seen_args.append(args)
            return vb.RC_OK
        with mock.patch.object(cb, "cmd_run", side_effect=fake_burn), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="boot-id-1"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc_tr = ui.run_interactive_burn_screen(st, test_row_only=True)
        self.assertEqual(rc_tr, 0)
        self.assertTrue(seen_args[-1].step)
        self.assertFalse(seen_args[-1].no_step)
        self.assertTrue(seen_args[-1].test_row_only)
        self.assertFalse(seen_args[-1].complete_partial)
        self.assertNotIn(6, st.done_stages)
        self.assertTrue(st.burn_note.startswith("TEST ROW BURNED"))
        self.assertTrue(st.require_cold_cycle)

        # Fault rc=3 and partial rc=6: Stage 6 NOT done, require_cold_cycle=True
        for fail_rc in (3, 6):
            st.require_cold_cycle = False
            st.window_consumed = False
            cb.clear_burnstate(cimp_mod, "default", "t1")
            with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
                st.run_preburn_verification()
            st.confirm_ai_signoff()
            with mock.patch.object(cb, "cmd_run", return_value=fail_rc), \
                 mock.patch.object(ui, "read_bench_boot_id", return_value="boot-id-%d" % fail_rc), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdout, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value=""):
                got_rc = ui.run_interactive_burn_screen(st, test_row_only=False)
            self.assertEqual(got_rc, fail_rc)
            self.assertNotIn(6, st.done_stages)
            self.assertFalse(st.burn_note.startswith("BURN COMPLETE"))
            self.assertTrue(st.require_cold_cycle)

        # arm-check consumes the held window -> Stage 6 stays blocked until cold cycle (B2)
        st.require_cold_cycle = False
        st.window_consumed = False
        st.burn_rc = None
        cb.clear_burnstate(cimp_mod, "default", "t1")
        with mock.patch.object(cb, "cmd_arm_check", return_value=vb.RC_OK), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="boot-id-arm"), \
             mock.patch("builtins.input", return_value=""):
            rc_ac = ui.run_interactive_arm_check_screen(st)
        self.assertEqual(rc_ac, 0)
        self.assertTrue(st.window_consumed)
        self.assertFalse(st.cold_cycled)
        ready, why = st.preburn_ready_for_stage6()
        self.assertFalse(ready)
        self.assertIn("arm-check armed this window", why)

    def test_stage7_cycle_uses_cycle_sh_boot_id_and_blocks_verify_without_cold_boot(self):
        """Stage 7 cycle uses cycle.sh boot_id and blocks verify without cold boot."""
        with open(os.path.join(CIMP_DIR, "cimp_ui.py")) as fh:
            ui_src = fh.read()
        self.assertNotIn("power.sh", ui_src)
        self.assertIn("cycle.sh", ui_src)
        with open(os.path.join(CIMP_DIR, "cimp_plan.py")) as fh:
            plan_src = fh.read()
        self.assertIn("flock -n -E 75", plan_src)

        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.lock_plan_and_brief(sync_bench=False)

        # [V] before [C] refused
        self.assertFalse(st.run_cold_verify_capture())
        self.assertIn("cold-cycle first", st.status_msg)

        # [C] with unchanged boot_id does NOT set cold_cycled
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["same-id", "same-id"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertFalse(st.cold_cycled)

        # [C] with changed boot_id sets cold_cycled=True and clears window_consumed
        st.window_consumed = True
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["old-id", "new-id"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "new-id")
        self.assertFalse(st.window_consumed)

        # [V] refuses after-snapshot with DSOV=0 (still in glitch window)
        def fake_verify_dsov0(cimp_m, args):
            with open(SNAP_FIXTURE) as f:
                bad = json.load(f)
            bad["regs"]["DSOV"] = "0x00000000"
            cp._write_private_bytes(args.after, json.dumps(bad).encode(), mode=0o600)
            return vb.RC_OK
        with mock.patch.object(ui, "read_bench_boot_id", return_value="new-id"), \
             mock.patch.object(cb, "cmd_verify", side_effect=fake_verify_dsov0):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(os.stat(st.after_snap_path).st_mode & 0o777, 0o600)
        self.assertIn("DSOV=0", st.status_msg)

    def test_verify_noop_mismatch_returns_rc_fault(self):
        """Kills mutant 12j: cmd_verify returns RC_FAULT if fuseplan does not return noop."""
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.lock_plan_and_brief(sync_bench=False)
        args = cb.build_parser().parse_args([
            "verify", "--card", "t1", "--plan", st.plan_path, "--snapshot", self.snap_copy, "--after", self.snap_copy,
        ])
        args.profile = "default"
        buf = io.StringIO()
        with mock.patch.object(vb, "cmd_verify", return_value=vb.RC_OK), \
             mock.patch.object(cp, "run_fuseplan_export", return_value=("ok", b"{}", "")), \
             redirect_stdout(buf):
            rc = cb.cmd_verify(cimp_mod, args)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertIn("MISMATCH: fuseplan on the after-snapshot did not return noop", buf.getvalue())


class TestMacSshCleanTreeAndPty(_EnvIsolatedTestCase):
    def test_mac_normalization_and_parse_ip_neigh(self):
        self.assertEqual(cimp_mod.convert("bench_mac", "00-00-5E-DD-EE-01"), "00:00:5e:dd:ee:01")
        self.assertEqual(cimp_mod.convert("bench_mac", "00005eddeeff"), "00:00:5e:dd:ee:ff")
        sample = (
            "198.51.100.10 dev eth0 lladdr 00:00:5e:dd:ee:01 FAILED\n"
            "198.51.100.11 dev eth0 lladdr 00:00:5e:dd:ee:01 INCOMPLETE\n"
            "198.51.100.12 dev eth0 lladdr 00:00:5E:DD:EE:01 REACHABLE\n"
        )
        self.assertEqual(cimp_mod._parse_ip_neigh_for_mac(sample, "00-00-5E-DD-EE-01"), ["198.51.100.12"])

    def test_verify_bench_host_key_strict_all_auth_modes(self):
        """Parametrized over key/agent/password (kills mutant 7b) + checks -l user -- ip."""
        for mode in ("key", "agent", "password"):
            eff, _src, _cards = cimp_mod.resolve("default")
            eff["bench_host"] = "198.51.100.10"
            eff["bench_user"] = "benchop"
            eff["ssh_auth"] = mode
            eff["ssh_key"] = os.path.join(self.home, "id_ed25519")
            seen = []

            def fake_run(cmd, *args, **kwargs):
                seen.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="cimp_mac_ok\n", stderr="")

            with mock.patch.object(cimp_mod.subprocess, "run", side_effect=fake_run), \
                 mock.patch.object(cimp_mod, "ssh_password", return_value="x"), \
                 mock.patch.object(cimp_mod, "real_tool", side_effect=lambda name, _: "/usr/bin/" + name):
                ok, why = cimp_mod.verify_bench_host_key_strict("198.51.100.12", "198.51.100.10", eff, "default")
            self.assertTrue(ok, "mode=%s why=%s" % (mode, why))
            joined = " ".join(seen[0])
            self.assertIn("StrictHostKeyChecking=yes", joined)
            self.assertIn("HostKeyAlias=198.51.100.10", joined)
            self.assertIn("-l benchop", joined)
            self.assertIn("-- 198.51.100.12", joined)
            self.assertNotIn("StrictHostKeyChecking=no", joined)
            self.assertNotIn("accept-new", joined)

    def test_ssh_config_injection_rejected_and_mac_lookup_updates_bench_addr_and_non22_alias(self):
        # Newline injection in bench_host_key_alias or bench_user rejected
        with self.assertRaises(ValueError):
            cimp_mod.convert("bench_host_key_alias", "bench\n  ProxyCommand true")
        eff, _s, cards = cimp_mod.resolve("default")
        eff["bench_user"] = "root\nProxyCommand true"
        with self.assertRaises(SystemExit):
            cimp_mod.generate("default", eff, cards)

        # Non-22 port defaults alias to [host]:port and updates matching bench_addr
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {
                "default": {
                    "bench_host": "198.51.100.10",
                    "bench_addr": "198.51.100.10",
                    "bench_port": 2222,
                    "bench_mac": "00:00:5e:dd:ee:01",
                    "ssh_auth": "key",
                    "ssh_key": os.path.join(self.home, "id_ed25519"),
                }
            },
        })
        eff, _s, cards = cimp_mod.resolve("default")
        with mock.patch.object(cimp_mod, "discover_bench_ip_by_mac", return_value=["198.51.100.77"]), \
             mock.patch.object(cimp_mod, "verify_bench_host_key_strict", return_value=(True, "ok")) as m_ver:
            res = cimp_mod.find_bench_by_mac("default", eff, cards, update_config=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(m_ver.call_args[0][1], "[198.51.100.10]:2222")
        eff2, _s2, _c2 = cimp_mod.resolve("default")
        self.assertEqual(eff2["bench_host"], "198.51.100.77")
        self.assertEqual(eff2["bench_addr"], "198.51.100.77")
        self.assertEqual(eff2["bench_host_key_alias"], "[198.51.100.10]:2222")

        # Env override refuses silent profile update
        os.environ["CIMP_BENCH_HOST"] = "198.51.100.10"
        eff3, _s3, cards3 = cimp_mod.resolve("default")
        with mock.patch.object(cimp_mod, "discover_bench_ip_by_mac", return_value=["198.51.100.88"]), \
             mock.patch.object(cimp_mod, "verify_bench_host_key_strict", return_value=(True, "ok")):
            res_env = cimp_mod.find_bench_by_mac("default", eff3, cards3, update_config=True)
        self.assertFalse(res_env["ok"])
        self.assertFalse(res_env["updated"])

    def test_clean_tree_paths_nogit_refusal_and_dirty_cimp_py_refusal(self):
        """Clean-tree path checks, missing-git refusal, and non-75 flock exit mapping."""
        self.assertTrue(
            {"tools/burn", "tools/cardlock.py", "tools/fuseplan", "tools/cimp", "cimp",
             "tools/vfi_snap.py", "tools/vfi_common.py"} <= set(cb.CLEAN_TREE_PATHS)
        )
        # Non-git directory MUST be refused
        nogit = os.path.join(self.home, "nogit")
        os.makedirs(nogit)
        msgs = []
        self.assertFalse(cb._check_clean_burn_tree(nogit, log=msgs.append))
        self.assertIn("not a git checkout", msgs[-1])

        # Real temp git repo: clean -> True, dirty tools/cimp/cimp.py -> False
        grepo = os.path.join(self.home, "grepo")
        os.makedirs(os.path.join(grepo, "tools", "cimp"), exist_ok=True)
        os.makedirs(os.path.join(grepo, "tools", "burn"), exist_ok=True)
        os.makedirs(os.path.join(grepo, "tools", "fuseplan"), exist_ok=True)
        for rel in ("cimp", "tools/cimp/cimp.py", "tools/burn/vfi_burn.py", "tools/cardlock.py",
                    "tools/fuseplan/fuseplan.html", "tools/vfi_snap.py", "tools/vfi_common.py"):
            with open(os.path.join(grepo, rel), "w") as f:
                f.write("ok\n")
        subprocess.run(["git", "-C", grepo, "init", "-q"], check=True)
        subprocess.run(["git", "-C", grepo, "config", "user.name", "t"], check=True)
        subprocess.run(["git", "-C", grepo, "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", grepo, "add", "-A"], check=True)
        subprocess.run(["git", "-C", grepo, "commit", "-q", "-m", "init"], check=True)
        self.assertTrue(cb._check_clean_burn_tree(grepo))
        with open(os.path.join(grepo, "tools", "cimp", "cimp.py"), "a") as f:
            f.write("# edit\n")
        msgs.clear()
        self.assertFalse(cb._check_clean_burn_tree(grepo, log=msgs.append))
        self.assertIn("uncommitted changes", msgs[-1])

        # Non-75 flock mapping
        for rc_bad, want_sub in ((75, "Pico lock busy"), (66, "flock rc=66"), (127, "flock rc=127")):
            msgs.clear()
            self.assertEqual(cb._map_flock_rc(rc_bad, "/run/lock/vfi-pico.lock", log=msgs.append), vb.RC_REFUSED)
            self.assertIn(want_sub, msgs[-1])
        for normal in (0, 1, 2, 3, 4, 6):
            self.assertIsNone(cb._map_flock_rc(normal, "/run/lock/vfi-pico.lock", log=msgs.append))

    def test_curses_pty_renders_120x36_and_80x24_cleanly(self):
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "t1"}},
        })
        for rows, cols, check_text in ((36, 120, True), (24, 80, False)):
            master, slave = pty.openpty()
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                env = self._clean_sub_env(TERM="xterm-256color")
                p = subprocess.Popen(
                    [os.path.join(REPO, "cimp"), "start", "--card", "t1", "--snapshot", SNAP_FIXTURE],
                    stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
                )
                os.close(slave)
                slave = -1

                def drain(wait_s=0.25):
                    end = time.time() + wait_s
                    out = b""
                    while time.time() < end:
                        r, _, _ = select.select([master], [], [], 0.05)
                        if r:
                            try:
                                chunk = os.read(master, 4096)
                                if not chunk:
                                    break
                                out += chunk
                            except OSError:
                                break
                    return out

                buf = drain(0.45)
                for key in (b"2", b" ", b" ", b"3", b"4", b"v", b"6", b"7", b"q"):
                    os.write(master, key)
                    buf += drain(0.18)
                rc = p.wait(timeout=8)
                self.assertEqual(rc, 0, buf.decode("utf-8", "replace")[-1000:])
                if check_text:
                    text = buf.decode("utf-8", "replace")
                    self.assertIn("2: CARD X-RAY", text)
                    self.assertIn("MIG / SYS_PIPE", text)
                    self.assertIn("NVDEC", text)
                    self.assertIn("A100 PCIe DevID", text)
                    self.assertIn("4: LIVE GOLDILOCKS AUTO-HUNT", text)
                    self.assertIn("5: HOLD GATE", text)
            finally:
                if slave >= 0:
                    os.close(slave)
                os.close(master)

    def test_plan_inspect_only_all_fuses_and_find_bench_fails_closed(self):
        p = subprocess.run(
            [os.path.join(REPO, "cimp"), "plan", SNAP_FIXTURE, "--inspect-only", "--all-fuses"],
            capture_output=True, text=True, timeout=30, env=self._clean_sub_env(),
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("MIG / SYS_PIPE Unlock", p.stdout)
        self.assertIn("NVDEC Video Decode (5x)", p.stdout)
        self.assertIn("A100 PCIe DevID", p.stdout)

        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {
                "default": {
                    "bench_host": "198.51.100.10",
                    "bench_mac": "00:00:5e:dd:ee:01",
                    "ssh_auth": "key",
                    "ssh_key": os.path.join(self.home, "id_ed25519"),
                }
            },
        })
        eff, _s, cards = cimp_mod.resolve("default")
        with mock.patch.object(cimp_mod, "discover_bench_ip_by_mac", return_value=["198.51.100.99"]), \
             mock.patch.object(cimp_mod, "verify_bench_host_key_strict", return_value=(False, "Host key verification failed")):
            res = cimp_mod.find_bench_by_mac("default", eff, cards, update_config=True)
        self.assertFalse(res["ok"])
        eff2, _s2, _c2 = cimp_mod.resolve("default")
        self.assertEqual(eff2["bench_host"], "198.51.100.10")


class _AliveHuntProc:
    def __init__(self, pid=54321):
        self.pid = pid

    def poll(self):
        return None


class _ScriptedCursesScreen:
    def __init__(self, keys, h=36, w=120):
        self._keys = list(keys)
        self.h, self.w = h, w
        self.drawn = []

    def getmaxyx(self):
        return self.h, self.w

    def keypad(self, _flag):
        pass

    def timeout(self, _ms):
        pass

    def erase(self):
        pass

    def refresh(self):
        pass

    def addnstr(self, _y, _x, _s, _n, _attr=0):
        self.drawn.append((_y, _x, str(_s)[:_n]))

    def getch(self):
        return self._keys.pop(0) if self._keys else ord("q")


class TestHardeningGatesT1ThroughT9(_EnvIsolatedTestCase):
    def _save_profile(self, **extra):
        ipmi_pw = os.path.join(self.home, "ipmi.pass")
        with open(ipmi_pw, "w") as fh:
            fh.write("secret-ipmi\n")
        os.chmod(ipmi_pw, 0o600)
        prof = {
            "bench_host": "198.51.100.10",
            "bench_mac": "00:00:5e:dd:ee:01",
            "power": "ipmi",
            "ipmi_host": "192.0.2.10",
            "ipmi_user": "admin",
            "ipmi_passfile": ipmi_pw,
            "log_dir": os.path.join(self.home, "logs"),
            "card": "t1",
        }
        prof.update(extra)
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": prof},
        })

    def _fake_ctrl_open(self):
        return {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }

    def _make_ready_state(self, card="t1"):
        self._save_profile(card=card)
        cb.clear_burnstate(cimp_mod, "default", card)
        st = ui.UIState(cimp_mod, "default", card_label=card, snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())
        ok_c, _ = st.confirm_ai_signoff()
        self.assertTrue(ok_c)
        ready, why = st.preburn_ready_for_stage6()
        self.assertTrue(ready, why)
        return st

    def _hold_bench_lock(self, profile="default"):
        pd = cimp_mod.profile_dir(profile)
        os.makedirs(pd, mode=0o700, exist_ok=True)
        lp = os.path.join(pd, "bench.lock")
        fd = os.open(lp, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd

    def test_t1_stage1_capture_live_snapshot_refusal_gates(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1")

        with mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("must not capture")):
            # 1. hunt_alive
            st.hunt_proc = _AliveHuntProc()
            self.assertFalse(st.capture_live_snapshot())
            self.assertIn("REFUSED", st.status_msg)
            st.hunt_proc = None

            # 2. controller_lock_busy
            fd = self._hold_bench_lock()
            try:
                self.assertFalse(st.capture_live_snapshot())
                self.assertIn("REFUSED", st.status_msg)
            finally:
                os.close(fd)

            # 3. has_active_hold
            st.goldilocks_seen = True
            self.assertFalse(st.capture_live_snapshot())
            self.assertIn("REFUSED", st.status_msg)
            st.goldilocks_seen = False

            # 4. window_consumed
            st.window_consumed = True
            self.assertFalse(st.capture_live_snapshot())
            self.assertIn("REFUSED", st.status_msg)
            st.window_consumed = False

            # 5. require_cold_cycle
            st.require_cold_cycle = True
            self.assertFalse(st.capture_live_snapshot())
            self.assertIn("REFUSED", st.status_msg)
            st.require_cold_cycle = False

            # 6. persisted armed_boot_id == current_boot_id
            cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-armed-t1", "arm-check")
            try:
                with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-armed-t1"), \
                     mock.patch.object(cb, "read_bench_boot_id", return_value="bid-armed-t1"):
                    self.assertFalse(st.capture_live_snapshot())
                    self.assertIn("REFUSED", st.status_msg)
            finally:
                cb.clear_burnstate(cimp_mod, "default", "t1")

    def test_t2_persisted_burnstate_reload_and_keyboard_interrupt_handling(self):
        # Part 1: persisted burnstate survives fresh UIState reload and blocks Stage 1/5/6
        st0 = self._make_ready_state()
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-persist-1", "burn")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st0.plan_path)
        self.assertTrue(st.require_cold_cycle)
        self.assertEqual(st.burn_boot_id, "bid-persist-1")

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-persist-1"), \
             mock.patch.object(cb, "read_bench_boot_id", return_value="bid-persist-1"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("must not capture")), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("must not arm-check")), \
             mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must not burn")), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True):
            # Stage 1 [R]
            self.assertFalse(st.capture_live_snapshot())
            # Stage 5 [R] and [A]
            self.assertFalse(st.run_preburn_verification())
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
            # Stage 6 [B] and [X]
            ready, _why = st.preburn_ready_for_stage6()
            self.assertFalse(ready)
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_REFUSED)
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=True), vb.RC_REFUSED)

        # Part 2: KeyboardInterrupt during burn, arm-check, and cold cycle does NOT raise unhandled
        st_b = self._make_ready_state()
        st_b.cold_cycled = True

        def fake_ki_after_burn_mark(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-ki-burn", "burn")
            raise KeyboardInterrupt()

        with mock.patch.object(cb, "cmd_run", side_effect=fake_ki_after_burn_mark), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ki-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc_b = ui.run_interactive_burn_screen(st_b, test_row_only=False)
        self.assertNotEqual(rc_b, vb.RC_OK)
        self.assertTrue(st_b.require_cold_cycle)
        self.assertFalse(st_b.cold_cycled)
        self.assertNotIn(6, st_b.done_stages)

        st_a = self._make_ready_state()
        st_a.cold_cycled = True

        def fake_ki_after_arm_mark(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-ki-arm", "arm-check")
            raise KeyboardInterrupt()

        with mock.patch.object(cb, "cmd_arm_check", side_effect=fake_ki_after_arm_mark), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ki-arm"), \
             mock.patch("builtins.input", return_value=""):
            rc_a = ui.run_interactive_arm_check_screen(st_a)
        self.assertNotEqual(rc_a, vb.RC_OK)
        self.assertTrue(st_a.window_consumed)
        self.assertTrue(st_a.require_cold_cycle)
        self.assertFalse(st_a.cold_cycled)

        st_c = self._make_ready_state()
        st_c.cold_cycled = True
        st_c.cycle_boot_id = "old-cycled"
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ki-cyc"), \
             mock.patch.object(ui.subprocess, "run", side_effect=KeyboardInterrupt()), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            ok_c = ui.run_cold_ipmi_cycle_screen(st_c)
        self.assertFalse(ok_c)
        self.assertFalse(st_c.cold_cycled)
        self.assertEqual(st_c.cycle_boot_id, "")

    def test_discard_hold_hunt_may_only_discard_an_unburned_hold(self):
        """The runner refuses to reuse a held card, so DISCARD HOLD asks it to power-cycle that hold away; never --force-cycle,
        which would also power-cycle a card that is still armed."""
        cmds: list[list[str]] = []
        real_popen = subprocess.Popen

        def fake_popen(cmd, **kwargs):
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                cmds.append(list(cmd))
                return _AliveHuntProc()
            return real_popen(cmd, **kwargs)

        for discard in (False, True):
            st = self._make_ready_state()
            st.goldilocks_seen = discard
            with mock.patch.object(ui.subprocess, "Popen", side_effect=fake_popen):
                self.assertTrue(st.start_hunt(discard_hold=discard, check_locks=False, check_remote_plan=False), st.status_msg)
            self.assertEqual("--discard-hold" in cmds[-1], discard)
            self.assertNotIn("--force-cycle", cmds[-1])
            st.hunt_proc = None

    def test_ctrl_c_right_after_a_launch_leaves_p_aimed_at_the_new_hunt(self):
        st = self._make_ready_state()
        old = os.path.join(self.home, "logs", "aio-slow-20000101T070000")
        os.makedirs(old, exist_ok=True)
        st.hunt_stop_file = os.path.join(old, "STOP")
        real_popen, runs = subprocess.Popen, []

        def interrupted_popen(cmd, **kwargs):
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                runs.append(cmd[cmd.index("--log-dir") + 1])
                raise KeyboardInterrupt()
            return real_popen(cmd, **kwargs)

        with mock.patch.object(ui.subprocess, "Popen", side_effect=interrupted_popen):
            with self.assertRaises(KeyboardInterrupt):
                st.start_hunt(check_locks=False, check_remote_plan=False)
        st.pause_hunt_graceful()
        self.assertTrue(os.path.isfile(os.path.join(runs[0], "STOP")), st.status_msg)
        self.assertFalse(os.path.exists(os.path.join(old, "STOP")))

    def test_finished_card_and_wrong_card_type_get_plain_next_steps(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)
        st.stage, st.preview = 2, {"state": "empty"}
        for todo, want, want7 in ((None, "Press [7], then [M]", "[M] memory test, [D]"), ("nvdec", "Press [7], then [M]", "[M] memory test, [D]"),
                                  ("compute", "Select at least one Green", "Step 1: Press [C]"), ("memory", "Select at least one Green", "Step 1: Press [C]"),
                                  ("pcie", "Select at least one Green", "Step 1: Press [C]")):
            st.ext_fuses = [{"key": k, "has_change": k == todo} for k in ("compute", "memory", "pcie", "nvdec")]
            st.stage = 2
            self.assertIn(want, ui._next_step_text(st)[0])
            st.stage = 7
            self.assertIn(want7, ui._next_step_text(st)[0])
        # an extra burned on a finished card: the cold cycle and the check come first again
        st.ext_fuses, st.burn_rc = [{"key": k, "has_change": False} for k in ("compute", "memory", "pcie")], 0
        self.assertNotIn("[M] memory test", ui._next_step_text(st)[0])
        st.burn_rc, st.stage = None, 2
        for why, hint in (("expected one 10de:20c2 or 10de:20b5 card, found 0", True), ("expected one 10de:20c2 or 10de:20b5 card, found 2", False),
                          ("0000:01:00.0 is 0x10de:0x2082, not 10de:20c2 or 10de:20b5", True),
                          ("0000:01:00.0 is 0x10de:0x1eb8, not 10de:20c2 or 10de:20b5", False)):
            with mock.patch.object(st, "_check_persisted_boot_unconsumed", return_value=(True, "")), \
                 mock.patch.object(st, "_enforce_bench_gate", return_value=(True, "", {})), \
                 mock.patch.object(cp, "capture_cold_snapshot", side_effect=SystemExit("REFUSED: " + why)):
                self.assertFalse(st.capture_live_snapshot())
            self.assertEqual(st.status_msg.startswith("Cold read failed (10 GB card? Press [0])"), hint, st.status_msg)

    def test_t3_cold_cycled_and_cycle_boot_id_cleared_and_verify_gates(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        # Verified cold cycle populates cold_cycled=True and cycle_boot_id
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-old", "bid-cycled-1"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "bid-cycled-1")

        # start_hunt clears cold_cycled and cycle_boot_id
        real_popen = subprocess.Popen
        def fake_popen(cmd, **kwargs):
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                return _AliveHuntProc()
            return real_popen(cmd, **kwargs)
        with mock.patch.object(ui.subprocess, "Popen", side_effect=fake_popen):
            self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
        self.assertFalse(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "")
        st.hunt_proc = None

        # power_on_bench clears cold_cycled and cycle_boot_id
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cycled-2"
        st.goldilocks_seen = False
        with mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["ipmitool"], 0, "", "")):
            self.assertTrue(st.power_on_bench())
        self.assertFalse(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "")

        # Stage 7 [V] refusal gates: has_active_hold, empty cycle_boot_id, mismatched boot_id
        with mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("must not verify")):
            # Active hold
            st.cold_cycled = True
            st.cycle_boot_id = "bid-v1"
            st.goldilocks_seen = True
            with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-v1"):
                self.assertFalse(st.run_cold_verify_capture())
            st.goldilocks_seen = False

            # Empty cycle_boot_id
            st.cold_cycled = True
            st.cycle_boot_id = ""
            with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-v1"):
                self.assertFalse(st.run_cold_verify_capture())

            # Mismatched current boot_id
            st.cold_cycled = True
            st.cycle_boot_id = "bid-v1"
            with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-different"):
                self.assertFalse(st.run_cold_verify_capture())
            self.assertFalse(st.cold_cycled)

        # Positive control: matching cycle_boot_id + cold after-snapshot DSOV=0x1 succeeds
        st.cold_cycled = True
        st.cycle_boot_id = "bid-v1"
        def fake_verify_ok(cimp_m, args):
            shutil.copy2(SNAP_FIXTURE, args.after)
            os.chmod(args.after, 0o600)
            return vb.RC_OK
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-v1"), \
             mock.patch.object(cb, "cmd_verify", side_effect=fake_verify_ok):
            self.assertTrue(st.run_cold_verify_capture())
        self.assertIn(7, st.done_stages)

    def test_t4_stage5_refusal_empty_boot_id_fail_closed_and_post_cycle_tick(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        # 4a: Stage 5 [R] and [A] refused when window_consumed or require_cold_cycle is True
        with mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("must not arm-check")):
            st.window_consumed = True
            st.require_cold_cycle = False
            self.assertFalse(st.run_preburn_verification())
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)

            st.window_consumed = False
            st.require_cold_cycle = True
            self.assertFalse(st.run_preburn_verification())
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)

        # 4b: run_cold_ipmi_cycle_screen fails closed when BOTH before_bid and burn_boot_id are empty
        st.burn_boot_id = ""
        st.cold_cycled = False
        st.require_cold_cycle = False
        st.window_consumed = False
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["", "after-bid-only"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertFalse(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "")

        # 4c: After verified cold cycle, _ui_tick on a pre-cycle GOLDILOCKS HELD dir does NOT re-arm or auto-advance
        gl_dir = os.path.join(self.home, "logs", "aio-slow-precycle")
        os.makedirs(gl_dir, exist_ok=True)
        rl = os.path.join(gl_dir, "run.log")
        bl = os.path.join(gl_dir, "boot-01.log")
        with open(rl, "w") as fh:
            fh.write("run: slow  card=t1  boots=1\nboot 1/1\n")
        with open(bl, "w") as fh:
            fh.write(tc.BOOT + tc.HOLD)
        pre_t = time.time() - 5.0
        os.utime(rl, (pre_t, pre_t))
        os.utime(bl, (pre_t, pre_t))

        st.hunt_log_dir = gl_dir
        st.session_start_t = time.time() - 60.0
        st._init_watch()
        st.refresh_watch(poll_live=False)
        self.assertTrue(st.goldilocks_seen)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pre-1", "bid-post-2"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["DISCARD HOLD", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertFalse(st.goldilocks_seen)

        # Even if Stage 4 ticks (with default log_dir OR re-pinned to pre-cycle dir), it must NOT re-arm or advance
        for pinned in ("", gl_dir):
            st.stage = 4
            st.hunt_log_dir = pinned
            st._auto_advanced_hold = False
            st._init_watch()
            ui._ui_tick(st, poll_live=False)
            self.assertFalse(st.goldilocks_seen, "re-armed with pinned=%r" % pinned)
            self.assertEqual(st.stage, 4, "auto-advanced with pinned=%r" % pinned)
            self.assertFalse(st.has_active_hold())

    def test_t5_controller_bench_lock_blocks_all_bench_actions(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-lock-ok"

        fd = self._hold_bench_lock()
        try:
            self.assertTrue(cimp_mod.controller_lock_busy("default"))
            with mock.patch.object(cimp_mod, "run_checks", side_effect=AssertionError("run_checks")), \
                 mock.patch.object(cimp_mod, "find_bench_by_mac", side_effect=AssertionError("find_bench")), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("ui.subprocess.run")), \
                 mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("ui.subprocess.Popen")), \
                 mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("capture")), \
                 mock.patch.object(cp, "register_card_plan", side_effect=AssertionError("register")), \
                 mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("probe")), \
                 mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("arm-check")), \
                 mock.patch.object(ui, "probe_bench_locks_free", side_effect=AssertionError("lock-probe")), \
                 mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("verify")):
                # [T]
                self.assertFalse(st.run_bench_checks())
                self.assertIn("REFUSED", st.status_msg)
                # [F]
                res_f = st.find_bench_mac()
                self.assertFalse(res_f["ok"])
                self.assertIn("REFUSED", res_f["detail"])
                # [P]
                self.assertFalse(st.power_on_bench())
                self.assertIn("REFUSED", st.status_msg)
                # Stage 1 [R]
                self.assertFalse(st.capture_live_snapshot())
                self.assertIn("REFUSED", st.status_msg)
                # Stage 3 [S]
                self.assertFalse(st.lock_plan_and_brief(sync_bench=True))
                self.assertIn("REFUSED", st.status_msg)
                # Stage 4 [G]
                self.assertFalse(st.start_hunt(check_locks=False, check_remote_plan=False))
                self.assertIn("REFUSED", st.status_msg)
                # Stage 5 [R]
                self.assertFalse(st.run_preburn_verification())
                self.assertIn("REFUSED", st.status_msg)
                # Stage 5 [A]
                self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
                self.assertIn("REFUSED", st.status_msg)
                # Stage 7 [C]
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
                self.assertIn("REFUSED", st.status_msg)
                # Stage 7 [V]
                self.assertFalse(st.run_cold_verify_capture())
                self.assertIn("REFUSED", st.status_msg)
        finally:
            os.close(fd)

    def test_t6_burn_refused_does_not_taint_state_or_drop_discard_hold(self):
        for label, burn_mock in (
            ("systemexit", mock.patch.object(cb, "cmd_run", side_effect=SystemExit("REFUSED: Pico lock busy"))),
            ("rc_refused", mock.patch.object(cb, "cmd_run", return_value=vb.RC_REFUSED)),
        ):
            with self.subTest(case=label):
                st = self._make_ready_state()
                st.goldilocks_seen = True
                st.window_consumed = False
                st.require_cold_cycle = False
                st.burn_rc = None

                with burn_mock, \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-hold-t6"), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    rc = ui.run_interactive_burn_screen(st, test_row_only=False)

                self.assertEqual(rc, vb.RC_REFUSED)
                self.assertFalse(st.require_cold_cycle)
                self.assertIsNone(st.burn_rc)
                self.assertNotIn(6, st.done_stages)

                # Stage 7 [C] MUST still demand DISCARD HOLD (typing CYCLE must cancel without running cycle.sh)
                prompts = []
                def fake_input(p=""):
                    prompts.append(p)
                    return "CYCLE"
                with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
                     mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
                     mock.patch("builtins.input", side_effect=fake_input):
                    self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
                self.assertTrue(prompts and "DISCARD HOLD" in prompts[0], prompts)

    def test_t7_session_sshpass_stored_and_respects_ssh_auth(self):
        # ssh_auth=password receives session password via cimp.bench_env
        self._save_profile(ssh_auth="password")
        st_pw = ui.UIState(cimp_mod, "default", card_label="t1", session_sshpass="secret")
        self.assertEqual(cimp_mod.ssh_password("default"), "secret")
        _gen, env_pw, batch_pw = cimp_mod.bench_env("default", st_pw.eff, st_pw.cards)
        self.assertEqual(env_pw.get("SSHPASS"), "secret")
        self.assertEqual(batch_pw, [])

        # ssh_auth=key keeps BatchMode=yes and strips SSHPASS even when session_sshpass is set
        self._save_profile(ssh_auth="key")
        os.environ["SSHPASS"] = "stray-pw"
        st_key = ui.UIState(cimp_mod, "default", card_label="t1", session_sshpass="secret")
        _gen2, env_key, batch_key = cimp_mod.bench_env("default", st_key.eff, st_key.cards)
        self.assertEqual(batch_key, ["-o", "BatchMode=yes"])
        self.assertNotIn("SSHPASS", env_key)
        _gen3, env_ui, batch_ui = ui._bench_ssh_env(cimp_mod, "default", st_key.eff, st_key.cards, st_key.session_sshpass)
        self.assertEqual(batch_ui, ["-o", "BatchMode=yes"])
        self.assertNotIn("SSHPASS", env_ui)

    def test_t8_existing_plan_syncs_groups_on_init_and_stage6_checks_group_match(self):
        self._save_profile()
        info = cp.inspect_snapshot(self.snap_copy)
        state, plan_bytes, detail = cp.run_fuseplan_export(
            info["snap_raw"], {"compute": True, "memory": False, "pcie": False},
        )
        self.assertEqual(state, "ok", detail)
        comp_plan = os.path.join(self.home, "comp-only-plan.json")
        cp._write_private_bytes(comp_plan, plan_bytes, mode=0o600)

        # Fresh UIState pointed at compute-only plan initializes groups to compute-only
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=comp_plan)
        self.assertEqual(st.groups, {"compute": True, "memory": False, "pcie": False, "sys_pipe": False, "nvdec": False, "nvjpg_ofa": False})

        # Lock + verify + confirm -> ready
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])
        ready, why = st.preburn_ready_for_stage6()
        self.assertTrue(ready, why)

        # Mutating st.groups so it differs from preburn_brief["groups"] MUST block Stage 6
        st.groups["memory"] = True
        ready2, why2 = st.preburn_ready_for_stage6()
        self.assertFalse(ready2)
        self.assertIn("groups", why2.lower())

    def test_t9_preburn_ready_for_stage6_every_refusal_branch(self):
        def check_blocked(name, mutator, want_sub=""):
            with self.subTest(branch=name):
                st = self._make_ready_state()
                cleanup = mutator(st)
                try:
                    ready, why = st.preburn_ready_for_stage6()
                    self.assertFalse(ready, "expected False for %s, got ready=True (%s)" % (name, why))
                    if want_sub:
                        self.assertIn(want_sub.lower(), why.lower(), "%s: %s" % (name, why))
                finally:
                    if callable(cleanup):
                        cleanup()

        check_blocked("hunt_alive", lambda st: setattr(st, "hunt_proc", _AliveHuntProc()), "hunt")
        check_blocked("window_consumed", lambda st: setattr(st, "window_consumed", True), "arm-check")
        check_blocked("require_cold_cycle", lambda st: setattr(st, "require_cold_cycle", True), "cold power cycle")
        check_blocked("missing_plan", lambda st: setattr(st, "plan_path", os.path.join(self.home, "missing.json")), "plan")
        check_blocked("preburn_local_ok_false", lambda st: setattr(st, "preburn_local_ok", False), "verifyall")
        check_blocked("tree_clean_false", lambda st: setattr(st, "tree_clean", False), "clean")
        check_blocked("tree_clean_none", lambda st: setattr(st, "tree_clean", None), "clean")
        check_blocked("empty_tool_shas", lambda st: setattr(st, "tool_shas", {}), "sha-256")
        check_blocked("window_open_false", lambda st: setattr(st, "ctrl_status", dict(st.ctrl_status, window_open=False)), "window")
        check_blocked("missing_preburn_brief", lambda st: setattr(st, "preburn_brief", None), "brief")

        def mutate_plan_file(st):
            with open(st.plan_path, "ab") as fh:
                fh.write(b"\n")
        check_blocked("mutated_plan_file_sha", mutate_plan_file, "changed")

        check_blocked("ai_confirmed_false", lambda st: setattr(st, "ai_confirmed", False), "confirm")
        check_blocked("ai_confirmed_sha_mismatch", lambda st: setattr(st, "ai_confirmed_sha", "0" * 64), "confirm")
        check_blocked("mismatched_groups", lambda st: st.groups.__setitem__("pcie", False), "groups")

        def lock_busy(st):
            fd = self._hold_bench_lock()
            return lambda: os.close(fd)
        check_blocked("controller_lock_busy", lock_busy, "lock")

        def mark_persisted(st):
            cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-branch", "burn")
            return lambda: cb.clear_burnstate(cimp_mod, "default", "t1")
        check_blocked("persisted_burnstate", mark_persisted, "KEEP THE POWER ON: BURN NOT FINISHED")

    def test_t9_burn_screen_rc_matrix_and_no_complete_partial_or_no_step(self):
        # Full burn rc=0 and test-row burn rc=0 both pass complete_partial=False and no_step=False
        for test_row in (False, True):
            with self.subTest(test_row_only=test_row):
                st = self._make_ready_state()
                seen = []
                def fake_cmd_run(cm, args):
                    seen.append(args)
                    return vb.RC_OK
                with mock.patch.object(cb, "cmd_run", side_effect=fake_cmd_run), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ok-%d" % int(test_row)), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    rc = ui.run_interactive_burn_screen(st, test_row_only=test_row)
                self.assertEqual(rc, 0)
                self.assertEqual(len(seen), 1)
                self.assertTrue(seen[0].step)
                self.assertFalse(seen[0].no_step)
                self.assertFalse(seen[0].complete_partial)
                self.assertEqual(seen[0].test_row_only, test_row)
                self.assertTrue(st.require_cold_cycle)
                self.assertEqual(st.burn_rc, 0)
                if test_row:
                    self.assertNotIn(6, st.done_stages)
                    self.assertIn("TEST ROW BURNED", st.burn_note)
                else:
                    self.assertIn(6, st.done_stages)
                    self.assertIn("BURN COMPLETE", st.burn_note)

        # Non-zero rc matrix: 1 (RC_REFUSED), 2 (RC_ABORTED), 3 (RC_FAULT), 6 (RC_PARTIAL), 255, 130 (>=128)
        for rc_val, want_cold, want_burn_rc, want_sub in (
            (vb.RC_REFUSED, False, None, ""),
            (vb.RC_ABORTED, True, 2, "ABORTED"),
            (vb.RC_FAULT, True, 3, "FAULT"),
            (vb.RC_PARTIAL, True, 6, "PARTIAL"),
            (255, True, 255, "SSH"),
            (130, True, 130, "SIGNAL"),
        ):
            with self.subTest(rc=rc_val):
                st = self._make_ready_state()
                with mock.patch.object(cb, "cmd_run", return_value=rc_val), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rc-%d" % rc_val), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    got = ui.run_interactive_burn_screen(st, test_row_only=False)
                self.assertEqual(got, rc_val)
                self.assertNotIn(6, st.done_stages)
                self.assertEqual(st.require_cold_cycle, want_cold)
                self.assertEqual(st.burn_rc, want_burn_rc)
                if want_sub:
                    self.assertIn(want_sub, st.burn_note)

    def test_t9_hunt_alive_blocks_all_bench_actions(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-hunt-alive"
        st.hunt_proc = _AliveHuntProc()

        with mock.patch.object(cimp_mod, "run_checks", side_effect=AssertionError("run_checks")), \
             mock.patch.object(cimp_mod, "find_bench_by_mac", side_effect=AssertionError("find_bench")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("ui.subprocess.run")), \
             mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("ui.subprocess.Popen")), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("capture")), \
             mock.patch.object(cp, "register_card_plan", side_effect=AssertionError("register")), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("probe")), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("arm-check")), \
             mock.patch.object(ui, "probe_bench_locks_free", side_effect=AssertionError("lock-probe")), \
             mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("verify")):
            self.assertFalse(st.run_bench_checks())
            self.assertFalse(st.find_bench_mac()["ok"])
            self.assertFalse(st.power_on_bench())
            self.assertFalse(st.capture_live_snapshot())
            self.assertFalse(st.lock_plan_and_brief(sync_bench=True))
            self.assertFalse(st.start_hunt(check_locks=False, check_remote_plan=False))
            self.assertFalse(st.run_preburn_verification())
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            self.assertFalse(st.run_cold_verify_capture())

    def test_t9_stage4_g_typed_confirmation(self):
        self._save_profile()

        def drive_stage4_g(has_hold, typed):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
            st.hunt_mode_idx = 0  # slow (non-watch)
            st.goldilocks_seen = has_hold
            scr = _ScriptedCursesScreen([ord("g"), ord("q")])
            prompts = []
            def fake_prompt(_scr, prompt, _default=""):
                prompts.append(prompt)
                return typed
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_prompt_line", side_effect=fake_prompt), \
                 mock.patch.object(st, "start_hunt", return_value=True) as m_start:
                ui._curses_main(scr, st)
            return st, prompts, m_start

        # 1. Non-matching input cancels
        st1, p1, m1 = drive_stage4_g(False, "nope")
        self.assertFalse(m1.called)
        self.assertIn("HUNT", p1[0])
        self.assertIn("cancelled", st1.status_msg.lower())

        # 2. Exact HUNT proceeds without hold
        _st2, p2, m2 = drive_stage4_g(False, "HUNT")
        self.assertTrue(m2.called)
        self.assertEqual(m2.call_args.kwargs.get("discard_hold"), False)
        self.assertIn("HUNT", p2[0])

        # 3. With active hold, typing HUNT is rejected (DISCARD HOLD required)
        st3, p3, m3 = drive_stage4_g(True, "HUNT")
        self.assertFalse(m3.called)
        self.assertIn("DISCARD HOLD", p3[0])
        self.assertIn("cancelled", st3.status_msg.lower())

        # 4. With active hold, exact DISCARD HOLD proceeds with discard_hold=True
        _st4, p4, m4 = drive_stage4_g(True, "DISCARD HOLD")
        self.assertTrue(m4.called)
        self.assertEqual(m4.call_args.kwargs.get("discard_hold"), True)
        self.assertIn("DISCARD HOLD", p4[0])

    def test_t9_cold_cycle_lock_probe_refusal_and_typed_prompts(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)

        # 1. Lock probe refusal
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench lock busy (rc=1)")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("busy", st.status_msg.lower())

        # 2. No active hold: wrong input cancels, CYCLE proceeds
        prompts = []
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=lambda p="": (prompts.append(p), "wrong")[1]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("CYCLE", prompts[-1])

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-a", "bid-b"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)) as m_cyc, \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(m_cyc.called)
        self.assertTrue(st.cold_cycled)

        # 3. Active unburned hold: CYCLE cancels, DISCARD HOLD proceeds
        st.goldilocks_seen = True
        st.window_consumed = False
        st.require_cold_cycle = False
        st.cold_cycled = False
        prompts.clear()
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=lambda p="": (prompts.append(p), "CYCLE")[1]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("DISCARD HOLD", prompts[-1])

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-c", "bid-d"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)) as m_cyc2, \
             mock.patch("builtins.input", side_effect=["DISCARD HOLD", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(m_cyc2.called)
        self.assertTrue(st.cold_cycled)
        self.assertFalse(st.goldilocks_seen)

    def test_t_reloads_profile_edited_in_another_terminal(self):
        self._save_profile(bench_mac="00:00:5e:00:00:76")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertEqual(st.eff.get("bench_mac"), "00:00:5e:00:00:76")
        self._save_profile(bench_mac="00:00:5e:00:00:77")
        seen = []

        def fake_checks(profile, eff, cards):
            seen.append(eff.get("bench_mac"))
            print("PASS  settings complete")
            return 0
        with mock.patch.object(cimp_mod, "run_checks", side_effect=fake_checks):
            self.assertTrue(st.run_bench_checks())
        self.assertEqual(seen, ["00:00:5e:00:00:77"])
        self.assertEqual(st.eff.get("bench_mac"), "00:00:5e:00:00:77")

    def test_offline_cold_cycle_needs_persisted_valid_armed_marker(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        unreach = (False, "ssh unreachable (rc=255)")

        # In-memory burn_boot_id only (marker cleared elsewhere): no cached-NIC offline cycle
        st.burn_boot_id = "bid-mem-only"
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=unreach), \
             mock.patch.object(st, "_persisted_armed_boot_id", return_value=""), \
             mock.patch.object(st, "_enforce_bench_gate", side_effect=AssertionError("gate")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("unreachable", st.status_msg.lower())

        # Corrupt burnstate sentinel + unreachable: the CLI's refusal, never the offline path
        st.burn_boot_id = ""
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=unreach), \
             mock.patch.object(st, "_persisted_armed_boot_id", return_value="__corrupt__"), \
             mock.patch.object(st, "_enforce_bench_gate", side_effect=AssertionError("gate")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("corrupt", st.status_msg.lower())

        # A persisted valid marker still takes the cached-NIC pre-gate
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=unreach), \
             mock.patch.object(st, "_persisted_armed_boot_id", return_value="bid-armed-ok"), \
             mock.patch.object(st, "_enforce_bench_gate", return_value=(False, "REFUSED: stop here", {})) as m_g, \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(m_g.called)
        self.assertTrue(m_g.call_args.kwargs.get("allow_cached"))

    def test_burn_fault_blocks_hunt_poweron_and_unverified_boot_id_change(self):
        st = self._make_ready_state()

        def fake_fault_burn(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-1", "burn")
            return vb.RC_FAULT

        with mock.patch.object(cb, "cmd_run", side_effect=fake_fault_burn), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-1"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertTrue(st.require_cold_cycle)
        self.assertEqual(st.burn_boot_id, "bid-1")

        # A half-written row must not be cold-booted by habit: note, NEXT and the [C] question all say so first
        note = cp.burn_fault_note(vb.RC_FAULT)
        self.assertEqual(st.burn_note, note)
        for stage in range(1, 8):
            st.stage = stage
            self.assertEqual(ui._next_step_text(st), (note, "red"), stage)
        col = defaultdict(int)
        for draw in (ui._draw_stage1, ui._draw_stage5, ui._draw_stage6_launcher, ui._draw_stage7):
            scr = _StubScreen(40, 200)
            draw(scr, st, col, 3, 38)
            txt = " ".join(t for _, _, t in scr.drawn)
            self.assertIn("KEEP THE POWER ON", txt, draw.__name__)
            for bad in ("COLD CYCLE REQUIRED", "cold-boot required", "run [C] first", "Press [7] or [Enter] for Stage 7: Cold"):
                self.assertNotIn(bad, txt, draw.__name__)
        self.assertIn(note, st._no_cold_advice("cold-cycle now"))
        disk = cp.load_burnstate(cimp_mod, "default", "t1")
        for rc_x, warns in ((vb.RC_FAULT, True), (vb.RC_ABORTED, False)):
            buf_c = io.StringIO()
            for vr_d in [disk["verify_required"], *disk.get("verify_required_list", [])]:
                vr_d["rc"] = rc_x
            with mock.patch.object(ui, "_load_burnstate_safe", return_value=copy.deepcopy(disk)), \
                 mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
                 mock.patch.object(ui, "read_bench_boot_id", return_value="bid-1"), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not power off")), \
                 mock.patch("builtins.input", return_value=""), redirect_stdout(buf_c):
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            self.assertEqual("WARNING: " + note in buf_c.getvalue(), warns)
            self.assertEqual("Reversible? NO if a row is half written" in buf_c.getvalue(), warns)

        # Both start_hunt(discard_hold=True) and power_on_bench(discard_hold=True) MUST refuse
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-1"), \
             mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not start hunt")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not power on")):
            self.assertFalse(st.start_hunt(discard_hold=True, check_locks=False, check_remote_plan=False))
            self.assertIn("REFUSED", st.status_msg)
            self.assertFalse(st.power_on_bench(discard_hold=True))
            self.assertIn("REFUSED", st.status_msg)

        # Even if bench boot_id changes to bid-2 WITHOUT Stage 7 [C], persisted marker stays armed and blocks
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-2"), \
             mock.patch.object(cb, "read_bench_boot_id", return_value="bid-2"), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
             mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not start hunt")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not power on")):
            blocked, why_b = st.persisted_boot_blocked()
            self.assertTrue(blocked, why_b)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-1")
            self.assertTrue(st.require_cold_cycle)
            self.assertFalse(st.run_preburn_verification())
            ready, _why_r = st.preburn_ready_for_stage6()
            self.assertFalse(ready)
            self.assertFalse(st.start_hunt(discard_hold=True, check_locks=False, check_remote_plan=False))
            self.assertFalse(st.power_on_bench(discard_hold=True))

        # Fresh UIState with in-memory flags cleared still refuses start_hunt/power_on_bench while marker exists
        st_fresh = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st_fresh.require_cold_cycle = False
        st_fresh.window_consumed = False
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-2"), \
             mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not start hunt")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not power on")):
            self.assertFalse(st_fresh.start_hunt(discard_hold=True, check_locks=False, check_remote_plan=False))
            self.assertFalse(st_fresh.power_on_bench(discard_hold=True))

    def test_pre_exec_refusal_vs_post_mark_rc1_and_arm_check_systemexit(self):
        # 1. Pre-exec rc 75 rollback: marker written then rolled back -> hold unchanged, DISCARD HOLD required
        st1 = self._make_ready_state()
        st1.goldilocks_seen = True
        st1.window_consumed = False
        st1.require_cold_cycle = False
        st1.burn_rc = None

        def fake_rc75_rollback(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-75-rb", "burn")
            cb.clear_burnstate(cm, "default", "t1")
            return vb.RC_REFUSED

        with mock.patch.object(cb, "cmd_run", side_effect=fake_rc75_rollback), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-75-rb"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc1 = ui.run_interactive_burn_screen(st1, test_row_only=False)
        self.assertEqual(rc1, vb.RC_REFUSED)
        self.assertFalse(st1.require_cold_cycle)
        self.assertFalse(st1.window_consumed)
        self.assertIsNone(st1.burn_rc)
        prompts1 = []
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=lambda p="": (prompts1.append(p), "CYCLE")[1]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st1))
        self.assertTrue(prompts1 and "DISCARD HOLD" in prompts1[0], prompts1)

        # 2. vfi_burn rc 1 AFTER arming (marker still on disk): consumed + cold cycle required, never "hold unchanged"
        st2 = self._make_ready_state()
        st2.goldilocks_seen = True
        st2.window_consumed = False
        st2.require_cold_cycle = False
        st2.burn_rc = None
        log_mark = len(st2.activity)

        def fake_vfi_burn_rc1(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-vb-rc1", "burn")
            return vb.RC_REFUSED

        with mock.patch.object(cb, "cmd_run", side_effect=fake_vfi_burn_rc1), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-vb-rc1"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc2 = ui.run_interactive_burn_screen(st2, test_row_only=False)
        self.assertEqual(rc2, vb.RC_REFUSED)
        self.assertTrue(st2.window_consumed)
        self.assertTrue(st2.require_cold_cycle)
        new_logs = " ".join(st2.activity[log_mark:]).lower()
        self.assertNotIn("hold unchanged", new_logs)
        self.assertNotIn("hold unchanged", st2.status_msg.lower())
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-vb-rc1")

        # 3. Pre-mark TimeoutExpired or OSError in cmd_run / cmd_arm_check (no marker written) -> RC_REFUSED, hold unchanged
        for exc in (subprocess.TimeoutExpired(["ssh"], 30), OSError("ssh spawn failed")):
            with self.subTest(exc=type(exc).__name__):
                st_b = self._make_ready_state()
                st_b.goldilocks_seen = True
                st_b.burn_rc = None
                with mock.patch.object(cb, "cmd_run", side_effect=exc), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pre-err-b"), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    rc_b = ui.run_interactive_burn_screen(st_b, test_row_only=False)
                self.assertEqual(rc_b, vb.RC_REFUSED)
                self.assertFalse(st_b.require_cold_cycle)
                self.assertFalse(st_b.window_consumed)
                self.assertIsNone(st_b.burn_rc)

                st_a = self._make_ready_state()
                st_a.goldilocks_seen = True
                st_a.burn_rc = None
                with mock.patch.object(cb, "cmd_arm_check", side_effect=exc), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pre-err-a"), \
                     mock.patch("builtins.input", return_value=""):
                    rc_a = ui.run_interactive_arm_check_screen(st_a)
                self.assertEqual(rc_a, vb.RC_REFUSED)
                self.assertFalse(st_a.require_cold_cycle)
                self.assertFalse(st_a.window_consumed)
                self.assertIsNone(st_a.burn_rc)

        # 4. arm-check SystemExit("REFUSED: ...") leaves hold intact and cycle demands DISCARD HOLD
        st_ac = self._make_ready_state()
        st_ac.goldilocks_seen = True
        st_ac.window_consumed = False
        st_ac.require_cold_cycle = False
        st_ac.burn_boot_id = ""
        with mock.patch.object(cb, "cmd_arm_check", side_effect=SystemExit("REFUSED: Pico lock busy")), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-arm-sysexit"), \
             mock.patch("builtins.input", return_value=""):
            rc_ac = ui.run_interactive_arm_check_screen(st_ac)
        self.assertEqual(rc_ac, vb.RC_REFUSED)
        self.assertFalse(st_ac.window_consumed)
        self.assertFalse(st_ac.require_cold_cycle)
        self.assertEqual(st_ac.burn_boot_id, "")
        prompts_ac = []
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=lambda p="": (prompts_ac.append(p), "CYCLE")[1]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st_ac))
        self.assertTrue(prompts_ac and "DISCARD HOLD" in prompts_ac[0], prompts_ac)

    def test_persisted_boot_blocked_keeps_marker_when_boot_id_read_fails(self):
        self._save_profile()
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-A", "burn")
        bs_path = cb.burnstate_path(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.require_cold_cycle = False
        with mock.patch.object(ui, "read_bench_boot_id", return_value=""):
            blocked, why = st.persisted_boot_blocked()
        self.assertTrue(blocked, why)
        self.assertTrue(st.require_cold_cycle)
        self.assertTrue(os.path.isfile(bs_path))
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-A")

    def test_cycle_screen_keeps_burnstate_until_verified(self):
        self._save_profile()
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-A", "burn")
        bs_path = cb.burnstate_path(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)

        # (a) cycle.sh exits rc 1
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-A"), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 1)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-A")

        # (b) unchanged after_bid == bid-A
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-A", "bid-A"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-A")

        # (c) KeyboardInterrupt during cycle.sh
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-A"), \
             mock.patch.object(ui.subprocess, "run", side_effect=KeyboardInterrupt()), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-A")

        # (d) Verified cycle bid-A -> bid-B clears armed_boot_id and records cycled_boot_id
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-A", "bid-B"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "bid-B")
        self.assertFalse(st.require_cold_cycle)
        with open(bs_path, encoding="utf-8") as fh:
            raw_bs = json.load(fh)
        self.assertEqual(raw_bs.get("armed_boot_id", ""), "")
        self.assertEqual(raw_bs.get("cycled_boot_id"), "bid-B")

    def test_cold_cycle_screen_acquires_controller_lock(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)

        # 1. Refusal when acquire_controller_lock raises SystemExit even if pre-check saw False
        with mock.patch.object(cimp_mod, "controller_lock_busy", return_value=False), \
             mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=SystemExit("REFUSED: busy")), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("busy", st.status_msg.lower())

        # 2. Controller lock is genuinely held during cycle.sh execution and released afterward
        lock_during_cycle = []

        def fake_cycle_run(cmd, **kwargs):
            if any("cycle.sh" in str(c) for c in cmd):
                lock_during_cycle.append(cimp_mod.controller_lock_busy("default"))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-lk-1", "bid-lk-2"]), \
             mock.patch.object(ui.subprocess, "run", side_effect=fake_cycle_run), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertEqual(lock_during_cycle, [True])
        self.assertFalse(cimp_mod.controller_lock_busy("default"))

    def test_start_hunt_default_calls_probe_bench_locks_free(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.hunt_mode_idx = 0  # slow (non-watch)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "busy")) as m_probe, \
             mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not launch hunt")):
            ok = st.start_hunt()
        self.assertFalse(ok)
        self.assertTrue(m_probe.called)
        self.assertIn("REFUSED", st.status_msg)
        self.assertIn("busy", st.status_msg.lower())

    def test_need_discard_when_require_cold_cycle_and_not_consumed(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.goldilocks_seen = True
        st.require_cold_cycle = True
        st.window_consumed = False
        self.assertTrue(st.has_active_hold())
        prompts = []
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")), \
             mock.patch("builtins.input", side_effect=lambda p="": (prompts.append(p), "")[1]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(prompts)
        self.assertIn("CYCLE", prompts[0])
        self.assertNotIn("DISCARD HOLD", prompts[0])

    def test_stage1_p_discard_hold_in_curses_loop(self):
        self._save_profile()

        def drive_stage1_p(has_hold, typed):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)
            st.goldilocks_seen = has_hold
            scr = _ScriptedCursesScreen([ord("p"), ord("q")])
            prompts = []

            def fake_prompt(_scr, prompt, _default=""):
                prompts.append(prompt)
                return typed

            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_prompt_line", side_effect=fake_prompt), \
                 mock.patch.object(st, "power_on_bench", return_value=True) as m_pwr:
                ui._curses_main(scr, st)
            return st, prompts, m_pwr

        # Without active hold, POWERON proceeds with discard_hold=False
        _st0, p0, m0 = drive_stage1_p(False, "POWERON")
        self.assertTrue(m0.called)
        self.assertEqual(m0.call_args.kwargs.get("discard_hold"), False)
        self.assertIn("POWERON", p0[0])

        # With active hold, typing POWERON must NOT call power_on_bench
        st1, p1, m1 = drive_stage1_p(True, "POWERON")
        self.assertFalse(m1.called)
        self.assertIn("DISCARD HOLD", p1[0])
        self.assertIn("cancelled", st1.status_msg.lower())

        # With active hold, typing DISCARD HOLD calls power_on_bench(discard_hold=True)
        _st2, p2, m2 = drive_stage1_p(True, "DISCARD HOLD")
        self.assertTrue(m2.called)
        self.assertEqual(m2.call_args.kwargs.get("discard_hold"), True)
        self.assertIn("DISCARD HOLD", p2[0])

    def test_live_temp_disabled_when_armed_or_requiring_cold_cycle(self):
        self._save_profile()

        # Positive control: clean state allows live_temp=True
        st_ok = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st_ok.live_temp_enabled = True
        st_ok.live_temp_hold_optin = True
        st_ok._init_watch()
        seen_ok = []
        with mock.patch.object(st_ok.watch, "snapshot", side_effect=lambda: (seen_ok.append(st_ok.watch.o["live_temp"]), {})[1]):
            st_ok.refresh_watch(poll_live=True)
        self.assertEqual(seen_ok, [True])

        cases = (
            ("window_consumed", lambda s: setattr(s, "window_consumed", True), None),
            ("require_cold_cycle", lambda s: setattr(s, "require_cold_cycle", True), None),
            ("burn_boot_id", lambda s: setattr(s, "burn_boot_id", "bid-lt-1"), None),
            (
                "armed_burnstate",
                lambda s: cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-lt-disk", "arm-check"),
                lambda: cb.clear_burnstate(cimp_mod, "default", "t1"),
            ),
        )
        for name, apply_fn, cleanup_fn in cases:
            with self.subTest(condition=name):
                cb.clear_burnstate(cimp_mod, "default", "t1")
                st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
                st.live_temp_enabled = True
                st.live_temp_hold_optin = True
                st._init_watch()
                apply_fn(st)
                try:
                    seen = []
                    with mock.patch.object(st.watch, "snapshot", side_effect=lambda: (seen.append(st.watch.o["live_temp"]), {})[1]):
                        st.refresh_watch(poll_live=True)
                    self.assertEqual(seen, [False], "refresh_watch allowed live_temp for %s" % name)
                    # Fully OFF (not paused) with the reason, so only a fresh [O] and its live gate turn it back on
                    self.assertFalse(st.live_temp_enabled, name)
                    self.assertTrue([a for a in st.activity if "Live temp turned OFF: armed" in a], st.activity)

                    # [O] key in curses must refuse to enable live temp
                    st.live_temp_enabled = False
                    st.live_temp_hold_optin = False
                    scr = _ScriptedCursesScreen([ord("o"), ord("q")])
                    with mock.patch.object(ui.curses, "noecho"), \
                         mock.patch.object(ui.curses, "cbreak"), \
                         mock.patch.object(ui.curses, "curs_set"), \
                         mock.patch.object(ui.curses, "has_colors", return_value=False), \
                         mock.patch.object(ui, "_ui_tick"):
                        ui._curses_main(scr, st)
                    self.assertFalse(st.live_temp_enabled, "[O] enabled live_temp for %s" % name)
                    self.assertFalse(st.live_temp_hold_optin)
                    self.assertTrue(
                        any(tok in st.status_msg.lower() for tok in ("refused", "disabled", "cold", "armed")),
                        "unexpected status_msg for %s: %r" % (name, st.status_msg),
                    )
                finally:
                    if cleanup_fn is not None:
                        cleanup_fn()

    def _press_o(self, st):
        scr = _ScriptedCursesScreen([ord("o"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_main(scr, st)

    def _refresh_seen(self, st):
        seen = []
        with mock.patch.object(st.watch, "snapshot", side_effect=lambda: (seen.append(st.watch.o["live_temp"]), {})[1]), \
             mock.patch.object(st.watch, "poll_live_temp", side_effect=AssertionError("must not poll the Pico")):
            st.refresh_watch(poll_live=True)
        return seen

    def test_live_temp_o_requires_identity_live_nic_gate_and_clear_owed_state(self):
        """[O] runs require_bench_identity, the live physical-NIC gate and the armed/owed gate; refresh_watch rechecks every poll."""
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "armed_p",
            "profiles": {
                "armed_p": {
                    "bench_host": "198.51.100.10", "bench_mac": "00:00:5e:00:ee:01",
                    "power": "ipmi", "ipmi_host": "198.51.100.99", "ipmi_user": "admin", "card": "t1",
                    "log_dir": os.path.join(self.home, "logs"),
                },
                "noid_p": {
                    "bench_host": "198.51.100.10",
                    "power": "ipmi", "ipmi_host": "198.51.100.99", "ipmi_user": "admin", "card": "t1",
                    "log_dir": os.path.join(self.home, "logs"),
                },
            },
        })

        # Positive control: clean identified profile, live NIC matches -> [O] turns ON and refresh polls
        st_ok = ui.UIState(cimp_mod, "armed_p", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        st_ok._init_watch()
        self._press_o(st_ok)
        self.assertTrue(st_ok.live_temp_enabled, st_ok.status_msg)
        seen_ok = []
        with mock.patch.object(st_ok.watch, "snapshot", side_effect=lambda: (seen_ok.append(st_ok.watch.o["live_temp"]), {})[1]):
            st_ok.refresh_watch(poll_live=True)
        self.assertEqual(seen_ok, [True])

        # 1. No-identity alias of an ARMED bench: [O] refuses before any SSH, refresh never polls
        cb.mark_boot_armed(cimp_mod, "armed_p", "t1", "bid-lt-armed", "burn")
        st = ui.UIState(cimp_mod, "noid_p", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        st._init_watch()
        self.assertFalse(st._live_temp_blocked_by_arm())  # the old local-only check misses the alias
        with mock.patch.object(cp, "read_remote_bench_identity", side_effect=AssertionError("no SSH without identity")):
            for stage in (1, 4, 5):
                st.stage = stage
                st.live_temp_enabled = False
                self._press_o(st)
                self.assertFalse(st.live_temp_enabled, "[O] enabled live temp on stage %d" % stage)
                self.assertIn("bench_mac=", st.status_msg)
            st.live_temp_enabled = True
            self.assertEqual(self._refresh_seen(st), [False])
        self.assertFalse(st.live_temp_enabled)
        self.assertIn("bench_mac=", st.status_msg)

        # 2. Identified profile on the armed bench: [O] refuses and names Stage 7 [C]
        st_a = ui.UIState(cimp_mod, "armed_p", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        st_a._init_watch()
        st_a.window_consumed = False
        st_a.require_cold_cycle = False
        st_a.burn_boot_id = ""
        self._press_o(st_a)
        self.assertFalse(st_a.live_temp_enabled)
        self.assertIn("[C]", st_a.status_msg)

        # 3. After the cold cycle a burn still owes a cold verify: [O] refuses and names [V]; refresh never polls
        cb.record_cold_cycle(cimp_mod, "armed_p", "bid-lt-cycled", "t1", cycled_live_macs=_cyc_macs(cimp_mod, "armed_p"))
        st_v = ui.UIState(cimp_mod, "armed_p", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        st_v._init_watch()
        st_v.window_consumed = False
        st_v.require_cold_cycle = False
        st_v.burn_boot_id = ""
        self.assertFalse(st_v._live_temp_blocked_by_arm())
        self._press_o(st_v)
        self.assertFalse(st_v.live_temp_enabled)
        self.assertIn("[V]", st_v.status_msg)
        st_v.live_temp_enabled = True
        self.assertEqual(self._refresh_seen(st_v), [False])
        self.assertFalse(st_v.live_temp_enabled)
        self.assertIn("[V]", st_v.status_msg)

        # 4. Live physical NIC mismatch (clean state): [O] refuses on the live NIC gate
        cb.clear_burnstate(cimp_mod, "armed_p", "t1")
        other_nic = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                     "live_macs": ["00:00:5e:00:00:99"], "err": ""}
        st_n = ui.UIState(cimp_mod, "armed_p", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        st_n._init_watch()
        with mock.patch.object(cp, "read_remote_bench_identity", return_value=other_nic):
            self._press_o(st_n)
        self.assertFalse(st_n.live_temp_enabled)
        self.assertIn("REFUSED", st_n.status_msg)
        self.assertIn("00:00:5e:00:00:99", st_n.status_msg)

    def test_on_disk_brief_tamper_invalidates_signoff_and_stage6(self):
        # 1. Tamper AFTER confirm_ai_signoff -> preburn_ready_for_stage6 returns False and clears ai_confirmed
        st = self._make_ready_state()
        self.assertTrue(st.ai_confirmed)
        self.assertTrue(st.preburn_paths and os.path.isfile(st.preburn_paths[1]))
        with open(st.preburn_paths[1], "ab") as fh:
            fh.write(b"X")
        ready, why = st.preburn_ready_for_stage6()
        self.assertFalse(ready, why)
        self.assertFalse(st.ai_confirmed)
        self.assertEqual(st.ai_confirmed_sha, "")

        # 2. Tamper BEFORE confirm_ai_signoff -> confirm_ai_signoff refuses and Stage 6 stays blocked
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st2.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st2.run_preburn_verification())
        self.assertTrue(st2.preburn_paths and os.path.isfile(st2.preburn_paths[1]))
        with open(st2.preburn_paths[1], "ab") as fh:
            fh.write(b"X")
        ok_c, msg_c = st2.confirm_ai_signoff()
        self.assertFalse(ok_c, msg_c)
        self.assertIn("REFUSED", msg_c)
        self.assertFalse(st2.ai_confirmed)
        self.assertEqual(st2.ai_confirmed_sha, "")
        ready2, _why2 = st2.preburn_ready_for_stage6()
        self.assertFalse(ready2)


    def test_e2e_t1_prompt_line_real_pty_accepts_2s_delay_and_cancel_leaks_no_hotkeys(self):
        """Real PTY curses test: typing HUNT after a 2s delay succeeds; cancelling leaks no hotkeys."""
        import fcntl
        import pty
        import select
        import struct
        import termios

        self._save_profile()
        script = (
            "import curses, json, os, sys\n"
            "from unittest import mock\n"
            "sys.path.insert(0, %r)\n"
            "import cimp as cimp_mod, cimp_ui as ui\n"
            "st = ui.UIState(cimp_mod, 'default', card_label='t1', snap_path=%r, start_stage=4)\n"
            "called = {'start_hunt': 0}\n"
            "def _sh(*a, **kw):\n"
            "    called['start_hunt'] += 1\n"
            "    return True\n"
            "with mock.patch.object(st, 'start_hunt', side_effect=_sh), \\\n"
            "     mock.patch.object(st, 'refresh_watch', return_value={'phase': ('IDLE', 'idle')}):\n"
            "    curses.wrapper(ui._curses_main, st)\n"
            "res = {'called': called['start_hunt'], 'trace': st.trace_probe_on, 'live': st.live_temp_enabled, 'stage': st.stage}\n"
            "with open(sys.argv[1], 'w') as fh:\n"
            "    json.dump(res, fh)\n"
        ) % (os.path.join(REPO, "tools", "cimp"), self.snap_copy)

        def _run_pty_case(payload_after_g: bytes, delay_s: float) -> dict:
            out_json = os.path.join(self.home, "pty-res-%d.json" % int(time.time() * 1000000))
            mfd, sfd = pty.openpty()
            try:
                fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))
                env = dict(os.environ, HOME=self.home, TERM="xterm-256color")
                env.pop("CIMP_IN_CURSES", None)
                proc = subprocess.Popen(
                    [sys.executable, "-c", script, out_json],
                    stdin=sfd, stdout=sfd, stderr=sfd, env=env, start_new_session=True,
                )
            finally:
                os.close(sfd)
            def _wait_for_pty(needles: tuple[bytes, ...], timeout_s: float) -> bytes:
                buf_b = bytearray()
                end_t = time.time() + timeout_s
                while time.time() < end_t:
                    if proc.poll() is not None:
                        break
                    r, _, _ = select.select([mfd], [], [], 0.05)
                    if r:
                        try:
                            chunk = os.read(mfd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf_b.extend(chunk)
                        if any(n in buf_b for n in needles):
                            return bytes(buf_b)
                return bytes(buf_b)

            try:
                # Wait event-driven for Stage 4 curses render before sending 'g'
                ready_out = _wait_for_pty((b"STAGE 4", b"COMPASS"), 12.0)
                self.assertTrue(b"STAGE 4" in ready_out or b"COMPASS" in ready_out, ready_out[:400])
                os.write(mfd, b"g")
                # Wait event-driven for the HUNT prompt modal before starting the pause timer
                prompt_out = _wait_for_pty((b"Type HUNT", b"Launch"), 10.0)
                self.assertTrue(b"Type HUNT" in prompt_out or b"Launch" in prompt_out, prompt_out[:400])
                # Drain output while waiting past the old 1.0s timeout
                t_end = time.time() + delay_s
                while time.time() < t_end:
                    r, _, _ = select.select([mfd], [], [], 0.1)
                    if r:
                        try:
                            os.read(mfd, 4096)
                        except OSError:
                            break
                os.write(mfd, payload_after_g)
                # Wait event-driven for modal close / status feedback before pressing 'q'
                _wait_for_pty((b"Hunt launch cancelled", b"Checking bench locks", b"STAGE 4"), 8.0)
                os.write(mfd, b"q")
                deadline = time.time() + 15.0
                while proc.poll() is None and time.time() < deadline:
                    r, _, _ = select.select([mfd], [], [], 0.1)
                    if r:
                        try:
                            os.read(mfd, 4096)
                        except OSError:
                            break
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
                self.assertEqual(proc.returncode, 0)
            finally:
                os.close(mfd)
            with open(out_json) as fh:
                return json.load(fh)

        # Case 1: 2.0s pause before typing HUNT -> accepted, no leaked 'T' or stage jump
        r1 = _run_pty_case(b"HUNT\n", 2.0)
        self.assertEqual(r1["called"], 1, r1)
        self.assertFalse(r1["trace"], r1)
        self.assertFalse(r1["live"], r1)
        self.assertEqual(r1["stage"], 4, r1)

        # Case 2: 1.5s pause then Esc + stray 'O'/'T' + newline -> cancelled, zero leaked hotkeys
        r2 = _run_pty_case(b"\x1bOT\n", 1.5)
        self.assertEqual(r2["called"], 0, r2)
        self.assertFalse(r2["trace"], r2)
        self.assertFalse(r2["live"], r2)
        self.assertEqual(r2["stage"], 4, r2)

    def test_e2e_t2_t5_t6_t7_phase_hold_invariants_armcheck_prompt_and_unreachable_cycle(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        # T5: hold-check brief with valid check_res shows True (not False/FAIL) for plan invariants
        pl_obj, _psha, _ = fc.load_json_sha(st.plan_path)
        plan = fc.load_plan(pl_obj)
        res = fc.check_plan(st.info["snap"], plan)
        br = cp.build_brief_dict("hold-check", st.info, st.snap_path, st.plan_path, plan, res, st.plan_sha,
                                 st.groups, crosscheck_ok=True, card="t1", eff=st.eff)
        self.assertTrue(br["invariants"]["defects_preserved"])
        self.assertTrue(br["invariants"]["pcie_magic_only_bit25"])
        self.assertTrue(br["invariants"]["lab_record_order"])

        # T2: Stage 4 [V] / Enter refused during non-Goldilocks hold (CRC44 / STALL)
        st.watch_snap = {"phase": ("HOLD", "NON-GOLDILOCKS HOLD (CRC44; NOT a burn window)"), "shots": [{"key": "CRC44", "raw": "CRC=0x44", "v": 375, "vr": 750, "pw": 198, "delay": 117, "frame": ("0x0", "0x44", "0xffffffff")}]}
        st.goldilocks_seen = False
        class _MiniScr:
            def __init__(self, keys):
                self._keys = list(keys)
            def getmaxyx(self): return (36, 120)
            def erase(self): pass
            def refresh(self): pass
            def addnstr(self, *a, **kw): pass
            def keypad(self, *a): pass
            def timeout(self, *a): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")
        scr = _MiniScr([ord("v"), 10, ord("q")])
        with mock.patch.object(ui.curses, "noecho"), mock.patch.object(ui.curses, "cbreak"),              mock.patch.object(ui.curses, "curs_set"), mock.patch.object(ui.curses, "has_colors", return_value=False),              mock.patch.object(st, "refresh_watch", return_value=st.watch_snap):
            ui._curses_loop(scr, st)
        self.assertEqual(st.stage, 4)
        self.assertIn("NOT a Goldilocks", st.status_msg)

        # T6: Stage 5 [A] cancels unless exact ARM-CHECK typed
        st.stage = 5
        arm_calls = []
        scr2 = _MiniScr([ord("a"), ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), mock.patch.object(ui.curses, "cbreak"),              mock.patch.object(ui.curses, "curs_set"), mock.patch.object(ui.curses, "has_colors", return_value=False),              mock.patch.object(ui.curses, "flushinp"), mock.patch.object(ui.curses, "endwin"),              mock.patch.object(st, "refresh_watch", return_value={"phase": ("IDLE", "")}),              mock.patch.object(ui, "_prompt_line", side_effect=["YES", "ARM-CHECK"]),              mock.patch.object(ui, "run_interactive_arm_check_screen", side_effect=lambda s: arm_calls.append(1)):
            ui._curses_loop(scr2, st)
        self.assertEqual(len(arm_calls), 1)

        # T7: Stage 7 [C] allows cycle.sh with start_new_session=True when ssh unreachable (rc=255) while armed,
        #     but still refuses busy flock (rc=1)
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-armed-1", "burn")
        st.require_cold_cycle = True
        st.burn_boot_id = "bid-armed-1"
        seen_kwargs = []
        def _fake_cyc(cmd, **kw):
            seen_kwargs.append(kw)
            return subprocess.CompletedProcess(cmd, 0)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench lock busy or ssh unreachable (rc=1)")),              mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        bmc = "00:00:5e:00:0b:01"
        cp.record_bmc_identity(cimp_mod, "default", st.eff, bmc)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench lock busy or ssh unreachable (rc=255)")),              mock.patch.object(ui, "read_bench_boot_id", side_effect=["", "bid-after-2"]),              mock.patch.object(cp, "read_bmc_lan_mac", return_value=(bmc, "")),              mock.patch.object(ui.subprocess, "run", side_effect=_fake_cyc),              mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(seen_kwargs and seen_kwargs[0].get("start_new_session") is True)
        # Non-255 rc (e.g. rc=2) must NOT bypass even while armed, and rc=255 must NOT bypass when unarmed.
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-armed-2", "burn")
        st.burn_boot_id = "bid-armed-2"
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench lock busy or ssh unreachable (rc=2)")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st.burn_boot_id = ""
        st.require_cold_cycle = True
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench lock busy or ssh unreachable (rc=255)")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        # is_goldilocks_hold rejects STALL DSOV0 HELD on run_dir path.
        stall_dir = os.path.join(self.home, "stall-run-pin")
        os.makedirs(stall_dir, exist_ok=True)
        with open(os.path.join(stall_dir, "boot-01.log"), "w") as fh:
            fh.write(">>> STALL DSOV0 HELD (card t1)\n")
        self.assertFalse(ui.is_goldilocks_hold({"phase": ("HOLD", "STALL DSOV0 HOLD")}, run_dir=stall_dir, session_start_t=0.0))



class TestExtendedGroupsStage2To6Flow(_EnvIsolatedTestCase):
    def _save_profile(self):
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {
                "default": {
                    "bench_host": "bench.invalid",
                    "bench_mac": "00:00:5e:00:00:01",
                    "power": "manual",
                    "card": "t1",
                }
            },
        })

    def _make_ext_snap(self, name="ext-card.json", sys_def=0x80):
        return self._make_post_green_ext_snap(name=name, sys_def=sys_def)

    def _uncheck_core(self, st):
        for idx in (0, 1, 2):
            st.fuse_cursor = idx
            if st.groups.get(st.ext_fuses[idx]["key"]):
                ok, msg = st.toggle_fuse_at_cursor()
                self.assertTrue(ok, msg)

    def _fake_ctrl(self):
        return {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }

    def test_old_snapshot_refuses_extended_lock_and_core_only_omits_allow_group(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        # Toggle sys_pipe ON on an old snapshot lacking OPT_SYS_PIPE_* -> clear refusal on preview and lock.
        st.fuse_cursor = 3  # sys_pipe
        ok_tog, msg_tog = st.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")
        self.assertTrue(ok_tog, msg_tog)
        self.assertIn("fresh cold read", msg_tog.lower())
        self.assertEqual(st.preview["state"], "refused")
        self.assertIn("re-read", st.preview["detail"].lower())
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertFalse(st.plan_path and os.path.exists(st.plan_path))

        # Toggle sys_pipe back OFF -> core-only plan locks cleanly and passes NO --allow-group flags to Stage 5/6.
        ok_off, _ = st.toggle_fuse_at_cursor()
        self.assertTrue(ok_off)
        self.assertEqual(st.preview["state"], "ok")
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True),              mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])

        seen_burn = []
        with mock.patch.object(cb, "cmd_run", side_effect=lambda cm, a: seen_burn.append(a) or vb.RC_OK),              mock.patch.object(ui, "read_bench_boot_id", return_value="bid-core-1"),              mock.patch.object(sys.stdin, "isatty", return_value=True),              mock.patch.object(sys.stdout, "isatty", return_value=True),              mock.patch("builtins.input", return_value=""):
            rc = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_burn), 1)
        self.assertEqual(seen_burn[0].allow_group, [])
        self.assertIsNone(seen_burn[0].media_keep_off_nvdec)
        self.assertIsNone(seen_burn[0].media_keep_off_nvjpg_ofa)

    def test_extended_snapshot_end_to_end_stage2_to_stage6_allow_group_forwarding(self):
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-e2e.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-e2e.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap)

        # Stage 2: extended groups start OFF by default; uncheck core 3 (strict Red line 7), then toggle sys_pipe + nvdec.
        self.assertFalse(st.groups["sys_pipe"])
        self.assertFalse(st.groups["nvdec"])
        self.assertFalse(st.groups["nvjpg_ofa"])
        self._uncheck_core(st)
        st.fuse_cursor = 3  # sys_pipe
        ok, msg = st.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")
        self.assertTrue(ok, msg)
        st.fuse_cursor = 4  # nvdec
        ok, msg = st.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)
        self.assertTrue(ok, msg)
        self.assertTrue(st.groups["sys_pipe"])
        self.assertTrue(st.groups["nvdec"])
        self.assertFalse(st.groups["nvjpg_ofa"])
        self.assertEqual(st.media_keep_off, {"nvdec": 2})
        self.assertEqual(st.media_sweep_path, os.path.abspath(sweep_p))
        self.assertEqual(st.preview["state"], "ok", st.preview.get("detail"))

        # Stage 3: lock plan and brief; verify plan JSON on disk has exact allow_extended_groups, media_keep_off & media_sweep.
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with open(st.plan_path) as fh:
            disk_plan = json.load(fh)
        self.assertEqual(disk_plan.get("allow_extended_groups"), ["nvdec", "sys_pipe"])
        self.assertEqual(disk_plan.get("media_keep_off"), {"nvdec": 2})
        self.assertEqual((disk_plan.get("media_sweep") or {}).get("sha256"), fc.sha256_file(sweep_p))
        self.assertEqual(sorted(disk_plan["groups"]), ["nvdec", "sys_pipe"])
        self.assertNotIn("nvjpg_ofa", disk_plan["groups"])
        self.assertEqual(disk_plan["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(disk_plan["targets"]["nvdec_disable"], "0x2")
        self.assertEqual(st.card_cfg.get("media_sweep"), os.path.abspath(sweep_p))

        # Stage 5: pre-burn verify + signoff + dry-run arm-check forwards allow_group, media_keep_off_nvdec=2 AND media_sweep.
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.preburn_local_ok)
        self.assertTrue(st.confirm_ai_signoff()[0])
        ready, why = st.preburn_ready_for_stage6()
        self.assertTrue(ready, why)

        seen_arm = []
        with mock.patch.object(cb, "cmd_arm_check", side_effect=lambda cm, a: seen_arm.append(a) or vb.RC_OK), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ext-arm"), \
             mock.patch("builtins.input", return_value=""):
            rc_arm = ui.run_interactive_arm_check_screen(st)
        self.assertEqual(rc_arm, 0)
        self.assertEqual(len(seen_arm), 1)
        self.assertEqual(seen_arm[0].allow_group, ["nvdec", "sys_pipe"])
        self.assertEqual(seen_arm[0].media_keep_off_nvdec, 2)
        self.assertIsNone(seen_arm[0].media_keep_off_nvjpg_ofa)
        self.assertEqual(seen_arm[0].media_sweep, os.path.abspath(sweep_p))

        # Reset post-arm-check cycle flags and verify Stage 6 launcher + interactive burn screen.
        st.window_consumed = False
        st.require_cold_cycle = False
        cb.clear_burnstate(cimp_mod, "default", "t1")
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])

        # Stage 6 launcher: no separate ENABLE line; step 1 is BURN <n>, then GO per row (never echoes a mask).
        want_fmt = "ENABLE <"
        scr6 = _StubScreen(36, 120)
        col6 = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        ui._draw_stage6_launcher(scr6, st, col6, 3, 30)
        joined6 = "\n".join(t for _, _, t in scr6.drawn)
        self.assertNotIn(want_fmt, joined6)
        self.assertIn("1) BURN ", joined6)
        self.assertNotIn("SWEEP nvdec=0x02", joined6)
        self.assertIn("2) GO ", joined6)

        # Mutating an extended group, media_keep_off, or media_sweep_path without re-verifying blocks Stage 6.
        st.groups["nvjpg_ofa"] = True
        ready_mut, why_mut = st.preburn_ready_for_stage6()
        self.assertFalse(ready_mut)
        self.assertIn("groups", why_mut.lower())
        st.groups["nvjpg_ofa"] = False
        st.media_keep_off["nvdec"] = 0
        ready_mko, why_mko = st.preburn_ready_for_stage6()
        self.assertFalse(ready_mko)
        self.assertIn("media_keep_off", why_mko.lower())
        st.media_keep_off["nvdec"] = 2
        st.media_sweep_path = ""
        ready_ms, why_ms = st.preburn_ready_for_stage6()
        self.assertFalse(ready_ms)
        self.assertIn("media sweep", why_ms.lower())
        st.media_sweep_path = os.path.abspath(sweep_p)
        ready_ok, why_ok = st.preburn_ready_for_stage6()
        self.assertTrue(ready_ok, why_ok)

        seen_burn = []
        burn_buf = io.StringIO()
        with (
            redirect_stdout(burn_buf),
            mock.patch.object(cb, "cmd_run", side_effect=lambda cm, a: seen_burn.append(a) or vb.RC_OK),
            mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ext-burn"),
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch.object(burn_buf, "isatty", return_value=True),
            mock.patch("builtins.input", return_value=""),
        ):
            rc_burn = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc_burn, 0)
        self.assertEqual(len(seen_burn), 1)
        self.assertEqual(seen_burn[0].allow_group, ["nvdec", "sys_pipe"])
        self.assertEqual(seen_burn[0].media_keep_off_nvdec, 2)
        self.assertIsNone(seen_burn[0].media_keep_off_nvjpg_ofa)
        self.assertEqual(seen_burn[0].media_sweep, os.path.abspath(sweep_p))
        self.assertNotIn("nvjpg_ofa", seen_burn[0].allow_group)
        self.assertNotIn(want_fmt, burn_buf.getvalue())
        self.assertNotIn("SWEEP nvdec=0x02", burn_buf.getvalue())

        # Toggling an extended group via toggle_fuse_at_cursor() invalidates Stage 5 verification and signoff.
        st.fuse_cursor = 5  # nvjpg_ofa
        ok_jo, _ = st.toggle_fuse_at_cursor(confirm_token="NVJPG_OFA", media_keep_off_val=0, media_sweep_path=sweep_p)
        self.assertTrue(ok_jo)
        self.assertFalse(st.ai_confirmed)
        self.assertFalse(st.preburn_local_ok)

    def test_startup_restores_only_core_groups_from_extended_plan(self):
        """UIState.__init__ restores ONLY core groups from an existing plan; extended groups stay OFF."""
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-startup-core.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-startup-core.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap)
        # Lock an extended-only plan (sys_pipe + nvdec with media_keep_off=2 and sweep_p).
        self._uncheck_core(st1)
        st1.fuse_cursor = 3  # sys_pipe ON
        self.assertTrue(st1.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")[0])
        st1.fuse_cursor = 4  # nvdec ON
        self.assertTrue(st1.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)[0])
        self.assertTrue(st1.lock_plan_and_brief(sync_bench=False))

        # Fresh UIState initialized from that registered extended plan keeps ALL extended groups OFF (and media state empty).
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, plan_path=st1.plan_path)
        self.assertEqual(
            st2.groups,
            {"compute": False, "memory": False, "pcie": False, "sys_pipe": False, "nvdec": False, "nvjpg_ofa": False},
        )
        self.assertEqual(st2.media_keep_off, {})
        self.assertEqual(st2.media_sweep_path, "")

        # Core-only partial selection (pcie=False) on a pre-Green snapshot IS restored at startup while extended remain OFF.
        st3 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st3.select_all_green()
        st3.fuse_cursor = 2  # pcie OFF
        st3.toggle_fuse_at_cursor()
        self.assertTrue(st3.lock_plan_and_brief(sync_bench=False))
        st4 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st3.plan_path)
        self.assertEqual(
            st4.groups,
            {"compute": True, "memory": True, "pcie": False, "sys_pipe": False, "nvdec": False, "nvjpg_ofa": False},
        )

    def test_stage2_curses_hand_toggle_yellow_needs_no_token_path_or_mask(self):
        """Stage 2 [Space] on a Yellow item: no typed group token, no JSON path, no mask prompt; media uses the record."""
        import curses
        self._save_profile()
        ext_snap = self._make_post_green_ext_snap("ext-modal.json", sys_def=0x80)

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        def _run(st, keys, accept_side_effect):
            with mock.patch.object(curses, "noecho"), \
                 mock.patch.object(curses, "cbreak"), \
                 mock.patch.object(curses, "curs_set"), \
                 mock.patch.object(curses, "endwin"), \
                 mock.patch.object(curses, "flushinp"), \
                 mock.patch.object(curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("no prompt expected")), \
                 mock.patch.object(ui, "write_media_select_record", side_effect=accept_side_effect) as acc:
                ui._curses_loop(_KeyScr(keys), st)
            return acc

        down3 = [curses.KEY_DOWN] * 3
        # 1) no record yet and writing it fails: SYS_PIPE ON (no prompt), NVDEC stays OFF, nothing written
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=2)
        self._uncheck_core(st)
        st.fuse_cursor = 0
        acc = _run(st, down3 + [ord(" "), curses.KEY_DOWN, ord(" "), ord("q")], lambda s_, out: (False, "disk full"))
        self.assertTrue(st.groups["sys_pipe"])
        self.assertFalse(st.groups["nvdec"])
        self.assertEqual(acc.call_count, 1)
        self.assertFalse(os.path.exists(st.default_media_sweep_path()))

        # 2) selecting writes the record (stands in for media_sweep.py --owner-attest --selected): NVDEC then NVJPG/OFA ON
        def _write(s_, out):
            self._make_media_sweep(os.path.basename(out), nvdec_mask=0x02, nvjpg_ofa=0, snap_path=ext_snap)
            return True, ""
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=2)
        self._uncheck_core(st2)
        st2.fuse_cursor = 0
        acc2 = _run(st2, down3 + [curses.KEY_DOWN, ord(" "), curses.KEY_DOWN, ord(" "), ord("q")], _write)
        self.assertEqual(acc2.call_count, 1)  # the second media item reuses the record
        self.assertTrue(st2.groups["nvdec"])
        self.assertTrue(st2.groups["nvjpg_ofa"])
        self.assertEqual(st2.media_keep_off, {"nvdec": 2, "nvjpg_ofa": 0})
        self.assertEqual(st2.media_sweep_path, os.path.abspath(st2.default_media_sweep_path()))

    def test_stage2_hand_toggle_refuses_a_record_for_another_snapshot(self):
        """A record next to the snapshot that is bound to a different capture is refused; the item stays OFF."""
        self._save_profile()
        ext_snap = self._make_post_green_ext_snap("ext-own.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=2)
        with open(ext_snap) as f:
            obj = json.load(f)
        obj["utc"] = "2026-01-01T00:01:00Z"
        other = os.path.join(self.home, "ext-own-other.json")
        with open(other, "w") as f:
            json.dump(obj, f)
        os.chmod(other, 0o600)
        self._make_media_sweep(os.path.basename(st.default_media_sweep_path()), nvdec_mask=0, nvjpg_ofa=0,
                               snap_path=other)
        ok, why = st.media_mask_from_record(st.default_media_sweep_path(), "nvdec")
        self.assertFalse(ok)
        self.assertIn("not valid for this snapshot", why)

    def _ext_snap_variant(self, name, src, mutate):
        with open(src) as f:
            obj = json.load(f)
        mutate(obj)
        obj["rows_nonzero"] = sum(1 for x in obj["rows"] if int(x, 16) != 0)
        out_p = os.path.join(self.home, name)
        with open(out_p, "w") as f:
            json.dump(obj, f)
        os.chmod(out_p, 0o600)
        return out_p

    def test_all_yellow_needs_green_complete_ext_snapshot(self):
        """[Y] All Yellow works on a pre-Green --ext snapshot by keeping pending Green groups ON in a 1-shot plan,
        while a non---ext snapshot (missing OPT_SYS_PIPE/media regs) is still refused."""
        self._save_profile()
        done = self._make_post_green_ext_snap("ext-base.json", sys_def=0x80)
        plan_fix = os.path.join(REPO, "tests", "burn_fixtures", "synth-plan.json")
        with open(plan_fix) as f:
            first_row = fc.load_plan(json.load(f))["records"][0]["row"]

        def _unburn(obj):
            obj["rows"][first_row] = "0x00000000"
        not_done = self._ext_snap_variant("ext-notdone.json", done, _unburn)
        ok_g, pending = cp.check_green_complete_for_ext(cp.inspect_snapshot(not_done))
        self.assertFalse(ok_g)
        self.assertTrue(pending)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=not_done, start_stage=2)
        ok, why = st.yellow_all_ready()
        self.assertTrue(ok, why)
        sweep_nd = self._make_media_sweep("sweep-nd.json", nvdec_mask=0, nvjpg_ofa=0, snap_path=not_done)
        ok_y, msg_y = st.enable_all_yellow(sweep_nd)
        self.assertTrue(ok_y, msg_y)
        for g in cp.EXTENDED_GROUPS:
            self.assertTrue(st.groups[g], g)
        # Non---ext snapshot is STILL refused by yellow_all_ready()
        st_noext = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=SNAP_FIXTURE, start_stage=2)
        ok_ne, why_ne = st_noext.yellow_all_ready()
        self.assertFalse(ok_ne)
        self.assertIn("--ext", why_ne)

    def test_all_yellow_turns_on_all_three_from_one_sweep_record(self):
        """[Y] turns on MIG/SYS_PIPE, NVDEC and NVJPG/OFA together; masks come from the validated record; core off."""
        self._save_profile()
        done = self._make_post_green_ext_snap("ext-done.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        ok, why = st.yellow_all_ready()
        self.assertTrue(ok, why)
        ms = st.default_media_sweep_path()
        self.assertTrue(ms.endswith("ext-done-media-sweep.json"))
        self.assertEqual(os.path.dirname(ms), os.path.dirname(os.path.abspath(done)))
        self._make_media_sweep(os.path.basename(ms), nvdec_mask=0x02, nvjpg_ofa=0, snap_path=done)
        ok2, msg2 = st.enable_all_yellow(ms)
        self.assertTrue(ok2, msg2)
        for g in cp.EXTENDED_GROUPS:
            self.assertTrue(st.groups[g], g)
        for g in cp.PROVEN_GROUPS:
            self.assertFalse(st.groups[g], g)
        self.assertEqual(st.media_keep_off, {"nvdec": 2, "nvjpg_ofa": 0})
        self.assertEqual(st.media_sweep_path, os.path.abspath(ms))
        self.assertEqual((st.preview or {}).get("state"), "ok", st.preview)

    def test_all_yellow_refuses_a_sweep_record_for_another_snapshot(self):
        """A record bound to another snapshot of the same card (same die ID, different sha256) is refused."""
        self._save_profile()
        done = self._make_post_green_ext_snap("ext-done2.json", sys_def=0x80)

        def _other_capture(obj):
            obj["utc"] = "2026-01-01T00:01:00Z"
        other = self._ext_snap_variant("ext-other.json", done, _other_capture)
        self.assertNotEqual(fc.sha256_file(done), fc.sha256_file(other))
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        bad = self._make_media_sweep("sweep-other.json", nvdec_mask=0, nvjpg_ofa=0, snap_path=other)
        before = dict(st.groups)
        ok, msg = st.enable_all_yellow(bad)
        self.assertFalse(ok)
        self.assertIn("not valid for this snapshot", msg)
        self.assertEqual(st.groups, before)
        self.assertEqual(st.media_keep_off, {})

    def test_all_yellow_key_uses_existing_record_or_writes_one(self):
        """Stage 2 [Y]: reuse a valid record next to the snapshot, else write one (no typed phrase); a failed write changes nothing."""
        import curses
        self._save_profile()
        done = self._make_post_green_ext_snap("ext-key.json", sys_def=0x80)

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        def _run(st, keys, screen_side_effect):
            with mock.patch.object(curses, "noecho"), \
                 mock.patch.object(curses, "cbreak"), \
                 mock.patch.object(curses, "curs_set"), \
                 mock.patch.object(curses, "endwin"), \
                 mock.patch.object(curses, "flushinp"), \
                 mock.patch.object(curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "write_media_select_record", side_effect=screen_side_effect) as scr_fn:
                ui._curses_loop(_KeyScr(keys), st)
            return scr_fn

        # 1) no record yet, the attestation screen is cancelled: nothing changes
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        before = dict(st.groups)
        fn = _run(st, [ord("y"), ord("q")], lambda s, out: (False, "disk full"))
        self.assertEqual(fn.call_count, 1)
        self.assertEqual(st.groups, before)
        self.assertFalse(os.path.exists(st.default_media_sweep_path()))

        # 2) the screen writes a valid record (stands in for media_sweep.py --owner-attest): all three ON
        def _write(s, out):
            self._make_media_sweep(os.path.basename(out), nvdec_mask=0, nvjpg_ofa=0, snap_path=done)
            return True, ""
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        fn2 = _run(st2, [ord("Y"), ord("q")], _write)
        self.assertEqual(fn2.call_count, 1)
        self.assertTrue(all(st2.groups[g] for g in cp.EXTENDED_GROUPS))
        self.assertEqual(st2.media_keep_off, {"nvdec": 0, "nvjpg_ofa": 0})

        # 3) a valid record already exists: reused, the attestation screen is not shown again
        st3 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        fn3 = _run(st3, [ord("y"), ord("q")], lambda s, out: self.fail("sweep screen must not run when a record exists"))
        self.assertEqual(fn3.call_count, 0)
        self.assertTrue(all(st3.groups[g] for g in cp.EXTENDED_GROUPS))

    def test_select_record_writes_a_valid_media_record_without_a_typed_phrase(self):
        """Selecting NVDEC / NVJPG+OFA runs the real media_sweep.py --owner-attest --selected: no phrase, masks 0,
        mode 0600, journal via=stage2-select, accepted for this snapshot, and it never overwrites a record."""
        self._save_profile()
        done = self._make_post_green_ext_snap("ext-cmd.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=done, start_stage=2)
        out = st.default_media_sweep_path()
        ok, why = ui.write_media_select_record(st, out)
        self.assertTrue(ok, why)
        with open(out) as f:
            rec = json.load(f)
        self.assertEqual(rec["mode"], "owner_attestation")
        self.assertEqual(rec["attested_card"], "t1")
        self.assertEqual(rec["attestation_phrase"], "ACCEPT UNTESTED t1")
        self.assertEqual((rec["nvdec_mask"], rec["nvjpg_ofa"]), (0, 0))
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        with open(os.path.join(os.path.dirname(out), "media-sweep-attestations.jsonl")) as f:
            jl = [json.loads(x) for x in f if x.strip()]
        self.assertEqual(jl[-1]["via"], "stage2-select")
        self.assertTrue(jl[-1]["tty"].strip())
        ok_y, msg_y = st.enable_all_yellow(out)
        self.assertTrue(ok_y, msg_y)
        self.assertEqual(st.media_keep_off, {"nvdec": 0, "nvjpg_ofa": 0})
        ok2, why2 = ui.write_media_select_record(st, out)
        self.assertFalse(ok2)
        self.assertIn("overwrite", why2)

    def test_stage7_rc_media_unverified_banner_and_never_complete(self):
        """Stage 7 handles RC_MEDIA_UNVERIFIED (7), clears verify_required, never marks COMPLETE, and refuses [U]."""
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-rc7.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-rc7.json", nvdec_mask=0, nvjpg_ofa=0, snap_path=ext_snap)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
        self._uncheck_core(st)
        st.fuse_cursor = 4  # nvdec
        self.assertTrue(st.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=0, media_sweep_path=sweep_p)[0])
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-before-burn-7", 0,
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-after-cycle-7", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-after-cycle-7"
        st.burn_boot_id = "bid-before-burn-7"

        def _fake_verify(_cm, args):
            shutil.copyfile(ext_snap, args.after)
            print("REGISTERS AT TARGET; ENGINES NOT VERIFIED: all records are on the card")
            print("fuseplan no-op check: OK")
            return vb.RC_MEDIA_UNVERIFIED

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-after-cycle-7"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify):
            ok = st.run_cold_verify_capture()

        self.assertFalse(ok)
        self.assertEqual(st.verify_rc, vb.RC_MEDIA_UNVERIFIED)
        self.assertNotIn(7, st.done_stages)
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))
        self.assertIn("REGISTERS AT TARGET; ENGINES NOT VERIFIED", st.status_msg)
        self.assertNotIn("COMPLETE", st.status_msg)

        scr7 = _StubScreen(36, 120)
        col7 = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        ui._draw_stage7(scr7, st, col7, 3, 30)
        joined7 = "\n".join(t for _, _, t in scr7.drawn)
        self.assertIn("[REGISTERS AT TARGET; ENGINES NOT VERIFIED]", joined7)
        self.assertIn("[U] disabled", joined7)
        self.assertIn("functional NVDEC / NVJPG / OFA media decode test", joined7)
        self.assertNotIn("[COMPLETE]", joined7)

        nxt_txt, nxt_col = ui._next_step_text(st)
        self.assertIn("functional NVDEC / NVJPG / OFA", nxt_txt)
        self.assertEqual(nxt_col, "yellow")

        # [U] (use_verified_postburn_snapshot) MUST be explicitly refused after rc == 7!
        orig_snap = st.snap_path
        self.assertFalse(st.use_verified_postburn_snapshot())
        self.assertIn("disabled after rc=7", st.status_msg)
        self.assertEqual(st.snap_path, orig_snap)
        self.assertEqual(st.stage, 7)

    def test_rc8_media_partial_banners_verify_clear_and_refuse_reload(self):
        """rc=8 clears verify_required, sets suspect on fault, renders banners, and refuses [U]."""
        import curses
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-rc8.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-rc8.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
        self._uncheck_core(st)
        st.fuse_cursor = 3  # sys_pipe
        self.assertTrue(st.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")[0])
        st.fuse_cursor = 4  # nvdec
        self.assertTrue(st.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)[0])
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        col7 = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}

        def _fake_verify_rc8(_cm, args):
            shutil.copyfile(ext_snap, args.after)
            print("PARTIAL; MEDIA ENGINES NOT VERIFIED: 1 of 2 plan rows are on the card")
            return vb.RC_MEDIA_PARTIAL_UNVERIFIED

        # 1. Faulted prior burn (rc=3) -> rc=8 clears verify_required, persists suspect, shows PARTIAL AFTER FAULT, refuses [U]
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-burn-8f", 3,
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-cyc-8f", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-8f"
        st.burn_boot_id = "bid-burn-8f"
        st.burn_rc = 3
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-8f"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc8):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.verify_rc, vb.RC_MEDIA_PARTIAL_UNVERIFIED)
        self.assertNotIn(7, st.done_stages)
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))
        self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "t1"))
        scr_f = _StubScreen(36, 120)
        ui._draw_stage7(scr_f, st, col7, 3, 30)
        joined_f = "\n".join(t for _, _, t in scr_f.drawn)
        self.assertIn("PARTIAL AFTER FAULT", joined_f)
        self.assertIn("MEDIA ENGINES NOT VERIFIED", joined_f)
        self.assertIn("[U] disabled", joined_f)
        self.assertNotIn("[COMPLETE]", joined_f)
        self.assertFalse(st.use_verified_postburn_snapshot())
        self.assertIn("disabled after rc=8", st.status_msg)
        self.assertFalse(st.use_verified_postburn_snapshot(confirm_suspect=True))
        self.assertIn("disabled after rc=8", st.status_msg)
        self.assertEqual(st.stage, 7)

        # Acknowledge suspect so clean-burn test below exercises clean rc=8 banner + [U] refusal
        self.assertTrue(st.ack_suspect("SUSPECT")[0])
        self.assertIsNone(cp.get_suspect(cimp_mod, "default", "t1"))

        # 2. Clean prior burn (rc=2) -> rc=8 shows clean banner, never marks complete, and STILL refuses [U]
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-burn-8c", 2,
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-cyc-8c", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-8c"
        st.burn_boot_id = "bid-burn-8c"
        st.burn_rc = 2
        st.last_burn_rc_for_verify = 2
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-8c"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc8):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.verify_rc, vb.RC_MEDIA_PARTIAL_UNVERIFIED)
        self.assertNotIn(7, st.done_stages)
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))
        self.assertIsNone(cp.get_suspect(cimp_mod, "default", "t1"))
        scr_c = _StubScreen(36, 120)
        ui._draw_stage7(scr_c, st, col7, 3, 30)
        joined_c = "\n".join(t for _, _, t in scr_c.drawn)
        self.assertIn("[PARTIAL; MEDIA ENGINES NOT VERIFIED]", joined_c)
        self.assertIn("[U] disabled", joined_c)
        self.assertNotIn("[COMPLETE]", joined_c)

        orig_snap = st.snap_path
        self.assertFalse(st.use_verified_postburn_snapshot())
        self.assertIn("disabled after rc=8", st.status_msg)
        self.assertEqual(st.stage, 7)
        self.assertEqual(st.snap_path, orig_snap)

        # 3. Curses [U] on BOTH rc=7 and rc=8 refuses cleanly without moving stage or prompting SUSPECT
        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        for media_rc, want_msg in (
            (vb.RC_MEDIA_UNVERIFIED, "disabled after rc=7"),
            (vb.RC_MEDIA_PARTIAL_UNVERIFIED, "disabled after rc=8"),
        ):
            with self.subTest(curses_u_refused_rc=media_rc):
                st_m = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
                st_m.verify_rc = media_rc
                st_m.after_snap_path = ext_snap
                st_m.after_info = st_m.info
                scr_um = _KeyScr([ord("u"), ord("q")])
                with mock.patch.object(curses, "noecho"), \
                     mock.patch.object(curses, "cbreak"), \
                     mock.patch.object(curses, "curs_set"), \
                     mock.patch.object(curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_ui_tick"), \
                     mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt on media rc [U]")):
                    ui._curses_loop(scr_um, st_m)
                self.assertEqual(st_m.stage, 7)
                self.assertIn(want_msg, st_m.status_msg)

    def test_stage7_verify_extended_plan_after_tui_restart(self):
        """Stage 7 [V] works on an extended media plan after a fresh TUI restart."""
        import curses
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-restart.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-restart.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap)
        self._uncheck_core(st1)
        st1.fuse_cursor = 3
        self.assertTrue(st1.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")[0])
        st1.fuse_cursor = 4
        self.assertTrue(st1.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)[0])
        self.assertTrue(st1.lock_plan_and_brief(sync_bench=False))

        # Case A: Fresh UIState after restart (extended checkboxes OFF, card_cfg["media_sweep"] present) -> auto-resolves
        st_a = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, plan_path=st1.plan_path, start_stage=7)
        self.assertFalse(st_a.groups["nvdec"])
        self.assertEqual(st_a.media_sweep_path, "")
        st_a.cold_cycled = True
        st_a.cycle_boot_id = "bid-restart-a"
        seen_a = []

        def _fake_ver_a(_cm, args):
            seen_a.append(args)
            shutil.copyfile(ext_snap, args.after)
            return vb.RC_MEDIA_UNVERIFIED

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-restart-a"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_ver_a):
            st_a.run_cold_verify_capture()
        self.assertEqual(len(seen_a), 1)
        self.assertEqual(sorted(seen_a[0].allow_group), ["nvdec", "sys_pipe"])
        self.assertEqual(seen_a[0].media_keep_off_nvdec, 2)
        self.assertEqual(seen_a[0].media_sweep, os.path.abspath(sweep_p))

        # Case B: Fresh UIState with media_sweep removed from profile -> curses Stage 7 [V] prompts for sweep path and passes it
        cfg_data = cimp_mod.load_file()
        cfg_data["profiles"]["default"]["cards"]["t1"].pop("media_sweep", None)
        cimp_mod.save_file(cfg_data)
        st_b = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, plan_path=st1.plan_path, start_stage=7)
        st_b.cold_cycled = True
        st_b.cycle_boot_id = "bid-restart-b"
        seen_b = []

        def _fake_ver_b(_cm, args):
            seen_b.append(args)
            shutil.copyfile(ext_snap, args.after)
            return vb.RC_MEDIA_UNVERIFIED

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        scr_b = _KeyScr([ord("v"), ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", return_value=sweep_p) as m_pr, \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-restart-b"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_ver_b):
            ui._curses_loop(scr_b, st_b)
        self.assertEqual(m_pr.call_count, 1)
        self.assertEqual(len(seen_b), 1)
        self.assertEqual(sorted(seen_b[0].allow_group), ["nvdec", "sys_pipe"])
        self.assertEqual(seen_b[0].media_keep_off_nvdec, 2)
        self.assertEqual(seen_b[0].media_sweep, os.path.abspath(sweep_p))

    def test_stage1_r_omits_ext_and_e_passes_ext_to_capture_cold_snapshot(self):
        """Stage 1 [R] captures with ext=False (default Green); [E] captures with ext=True."""
        import curses
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
        seen_ext = []

        def _cap_stub(*args, **kwargs):
            seen_ext.append(bool(kwargs.get("ext", False)))
            return self.snap_copy

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        scr = _KeyScr([ord("r"), ord("e"), ord("q")])
        fake_gate = {"ok": True, "error": "", "live_macs": ["00:00:5e:00:00:01"], "anchor_id": "", "anchor_macs": [], "from_cache": False, "eff_live": st.eff}
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(st, "_enforce_bench_gate", return_value=(True, "", fake_gate)), \
             mock.patch.object(st, "_check_persisted_boot_unconsumed", return_value=(True, "")), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_stub):
            ui._curses_loop(scr, st)
        self.assertEqual(seen_ext, [False, True])

    def test_stage2_and_stage6_hide_media_keep_off_values_above_no_echo_prompt(self):
        """Stage 2 prompt and Stage 6 interactive burn header never print raw media_keep_off mask values above no-echo ENABLE prompt."""
        import curses
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-hide-mko.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=2)
        sweep_p = self._make_media_sweep(os.path.basename(st.default_media_sweep_path()), nvdec_mask=0x06,
                                         nvjpg_ofa=1, snap_path=ext_snap)
        self.assertEqual(os.path.abspath(sweep_p), st.default_media_sweep_path())
        self._uncheck_core(st)
        st.fuse_cursor = 0

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        # 1. Stage 2 Space on nvdec with the record next to the snapshot: no prompt at all, masks from the record
        captured_modals = []

        def _cap_prompt(scr, prompt, default="", title="", explain=None, strip=True):
            captured_modals.append((prompt, list(explain or [])))
            return ""

        keys = [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_DOWN, ord(" "), ord("q")]
        scr = _KeyScr(keys)
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_prompt_line", side_effect=_cap_prompt):
            ui._curses_loop(scr, st)
        self.assertTrue(st.groups["nvdec"])
        self.assertEqual(st.media_keep_off, {"nvdec": 6})
        self.assertEqual(captured_modals, [])
        self.assertFalse(any("0x06" in str(x) for x in st.logs[-5:]) if hasattr(st, "logs") else False)

        # 2. Stage 6 interactive burn screen header MUST NOT print media_keep_off={"nvdec": 6} or 0x06 above ENABLE
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.plan_synced = True
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])

        buf6 = io.StringIO()
        with redirect_stdout(buf6), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf6, "isatty", return_value=True), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-hide-6"), \
             mock.patch.object(cb, "cmd_run", return_value=vb.RC_ABORTED), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_burn_screen(st)
        out6 = buf6.getvalue()
        self.assertIn("set from sweep %s (values not shown; the record words below encode them)" % os.path.basename(sweep_p), out6)
        self.assertNotIn('media_keep_off={"nvdec": 6}', out6)
        self.assertNotIn("nvdec=0x06", out6)
        self.assertNotIn("sweep=0x06", out6)

    def test_media_functional_owed_blocks_tui_stages_and_clears_via_stage7_k_modal(self):
        """rc=7/8 sets media_functional_owed, blocks Stage 2/3 lock, Stage 5 [R]/[A], Stage 6 [B]/[X], Stage 7 [U], and clears via Stage 7 [K] (exact MEDIA OK <card>) while [M] stays HBM."""
        import curses
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-mf-tui.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-mf-tui.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
        self._uncheck_core(st)
        st.fuse_cursor = 4  # nvdec
        self.assertTrue(st.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)[0])
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-mf-tui-1", 0,
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-mf-tui-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-mf-tui-2"
        st.burn_boot_id = "bid-mf-tui-1"

        def _fake_verify_rc7(_cm, args):
            shutil.copyfile(ext_snap, args.after)
            print("REGISTERS AT TARGET; ENGINES NOT VERIFIED")
            return vb.RC_MEDIA_UNVERIFIED

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-mf-tui-2"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc7):
            self.assertFalse(st.run_cold_verify_capture())

        self.assertTrue(st._is_media_functional_owed())
        self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "t1"))

        # Fresh UIState after restart still sees media_functional_owed and blocks Stage 2/3 lock, Stage 5 [R]/[A], Stage 6 [B]/[X], Stage 7 [U]
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, plan_path=st.plan_path, start_stage=7)
        self.assertTrue(st2._is_media_functional_owed())
        self.assertFalse(st2.lock_plan_and_brief(sync_bench=False))
        self.assertIn("media_functional_owed", st2.status_msg)
        self.assertFalse(st2.run_preburn_verification())
        self.assertIn("media_functional_owed", st2.status_msg)
        ok6, why6 = st2.preburn_ready_for_stage6()
        self.assertFalse(ok6)
        self.assertIn("media_functional_owed", why6)
        self.assertEqual(ui.run_interactive_arm_check_screen(st2), vb.RC_REFUSED)
        self.assertIn("media_functional_owed", st2.status_msg)
        with redirect_stdout(io.StringIO()), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True):
            self.assertEqual(ui.run_interactive_burn_screen(st2), vb.RC_REFUSED)
        self.assertIn("media_functional_owed", st2.status_msg)
        st2.verify_rc = vb.RC_PARTIAL
        st2.after_snap_path = ext_snap
        st2.after_info = st2.info
        self.assertFalse(st2.use_verified_postburn_snapshot())
        self.assertIn("media_functional_owed", st2.status_msg)

        # Stage 7 draws [MEDIA TEST OWED] banner and [K] clears ONLY on exact unstripped 'MEDIA OK t1'; [M] opens HBM
        col7 = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st2, col7, 3, 30)
        joined7 = "\n".join(t for _, _, t in scr7.drawn)
        self.assertIn("MEDIA TEST OWED", joined7)
        self.assertIn("[K] AckMedia", joined7)

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)

            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        hbm_called = []
        answers_k = iter([" MEDIA OK t1 ", "MEDIA OK t1"])
        scr_k = _KeyScr([ord("m"), ord("k"), ord("k"), ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_run_hbm_overlay", side_effect=lambda *a, **kw: hbm_called.append(True)), \
             mock.patch.object(ui, "_prompt_line", side_effect=lambda *a, **kw: next(answers_k)):
            ui._curses_loop(scr_k, st2)
        self.assertEqual(hbm_called, [True])
        self.assertFalse(st2._is_media_functional_owed())
        self.assertIsNone(cp.get_media_functional_owed(cimp_mod, "default", "t1"))

    def test_ui_last_burn_preserves_burn_rc_separately_from_verify_rc_7_and_8(self):
        """ui-last-burn.json stores burn rc separately from verify_rc (7/8) instead of overwriting rc."""
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-ulb.json", sys_def=0x80)
        sweep_p = self._make_media_sweep("sweep-ulb.json", nvdec_mask=2, nvjpg_ofa=0, snap_path=ext_snap)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
        self._uncheck_core(st)
        st.fuse_cursor = 4
        self.assertTrue(st.toggle_fuse_at_cursor(confirm_token="NVDEC", media_keep_off_val=2, media_sweep_path=sweep_p)[0])
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))

        for burn_rc, vrc in ((0, vb.RC_MEDIA_UNVERIFIED), (3, vb.RC_MEDIA_PARTIAL_UNVERIFIED)):
            with self.subTest(burn_rc=burn_rc, verify_rc=vrc):
                cp.clear_burnstate(cimp_mod, "default")
                cp.record_burn_outcome(
                    cimp_mod, "default", "t1", "bid-ulb-b-%d" % vrc, burn_rc,
                    plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
                    plan_path=st.plan_path, snapshot_path=st.snap_path,
                )
                cp.record_cold_cycle(cimp_mod, "default", "bid-ulb-c-%d" % vrc, cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                st.cold_cycled = True
                st.cycle_boot_id = "bid-ulb-c-%d" % vrc
                st.burn_boot_id = "bid-ulb-b-%d" % vrc
                st.burn_rc = burn_rc
                st.last_burn_rc_for_verify = burn_rc

                def _fake_v(_cm, args, _vrc=vrc):
                    shutil.copyfile(ext_snap, args.after)
                    return _vrc

                with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ulb-c-%d" % vrc), \
                     mock.patch.object(cb, "cmd_verify", side_effect=_fake_v):
                    self.assertFalse(st.run_cold_verify_capture())
                lb_p = ui._last_burn_path(cimp_mod, "default")
                self.assertTrue(os.path.isfile(lb_p))
                with open(lb_p, encoding="utf-8") as fh:
                    lb_obj = json.load(fh)
                self.assertEqual(lb_obj.get("rc"), burn_rc)
                self.assertEqual(lb_obj.get("verify_rc"), vrc)

    def test_tui_partial_pending_overrides_cold_cycle_and_stage7_force_cycle_gate(self):
        """partial_pending replaces cold-cycle NEXT hints across stages and gates Stage 7 [C] behind exact FORCE CYCLE PARTIAL <card>."""
        import curses
        self._save_profile()
        cfg_pp = cimp_mod.load_file()
        cfg_pp["profiles"]["default"].update({
            "power": "ipmi", "ipmi_host": "198.51.100.10", "ipmi_user": "admin", "ipmi_pass": "pw",
        })
        cimp_mod.save_file(cfg_pp)
        ext_snap = self._make_ext_snap("ext-pp-tui.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=7)
        cp.record_partial_pending(cimp_mod, "default", "t1", rc=2, burn_boot_id="bid-pp-tui-1", die_id_sha256=cp.snapshot_die_id_sha256(ext_snap))

        # _next_banner overrides cold-cycle advice on stages 5, 6, 7 with do-NOT-cold-boot warning
        for stg in (5, 6, 7):
            st.stage = stg
            st.require_cold_cycle = True
            banner, _bcol = ui._next_step_text(st)
            self.assertIn("do NOT cold-boot on your own", banner)

        # _draw_stage7 displays PARTIAL ROW PENDING banner
        st.stage = 7
        scr = _StubScreen(36, 120)
        col = {k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bold", "hdr", "sel", "ok", "warn", "err", "blue", "magenta", "white")}
        ui._draw_stage7(scr, st, col, 3, 32)
        joined = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("PARTIAL ROW PENDING", joined)

        # Stage 7 [C] refuses normal CYCLE and trailing-space FORCE CYCLE PARTIAL
        for bad_in in ("CYCLE", "FORCE CYCLE PARTIAL t1 ", "force cycle partial t1"):
            buf = io.StringIO()
            with redirect_stdout(buf), \
                 mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
                 mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pp-tui-1"), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=[bad_in, ""]), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")):
                ok = ui.run_cold_ipmi_cycle_screen(st)
            self.assertFalse(ok)
            self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "t1"))

        # Non-TTY stdout refuses even with exact FORCE CYCLE PARTIAL t1
        buf_nt = io.StringIO()
        with redirect_stdout(buf_nt), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pp-tui-1", "bid-pp-tui-2"]), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=["FORCE CYCLE PARTIAL t1", ""]), \
             mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh on non-TTY")):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "t1"))

        # Exact FORCE CYCLE PARTIAL t1 on real TTY with verified boot_id change journals force_cycle_partial & clears partial_pending
        buf_ok = io.StringIO()
        buf_ok.isatty = lambda: True
        with redirect_stdout(buf_ok), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pp-tui-1", "bid-pp-tui-2"]), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=["FORCE CYCLE PARTIAL t1", ""]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)):
            ok = ui.run_cold_ipmi_cycle_screen(st)
        self.assertTrue(ok)
        self.assertEqual(cp.get_partial_pending(cimp_mod, "default", "t1"), [])
        jpath = cp.burnstate_journal_path(cimp_mod, "default")
        with open(jpath, encoding="utf-8") as fh:
            evs = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertTrue(any(ev.get("event") == "force_cycle_partial" and ev.get("card") == "t1" for ev in evs))

    def test_tui_partial_pending_no_cold_cycle_advice_on_stages_1_5_6_and_read(self):
        """While a half-taken row is pending, Stages 1, 5, 6 and the [R] / [V] / gate refusals never advise a cold cycle."""
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-pp-nocc.json", sys_def=0x80)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=1)
        cp.record_partial_pending(cimp_mod, "default", "t1", rc=1, burn_boot_id="bid-pp-nocc-1",
                                  die_id_sha256=cp.snapshot_die_id_sha256(ext_snap))
        self.assertTrue(st._get_partial_pending())
        st.require_cold_cycle = True
        st.window_consumed = True
        st.window_consumed_by = "burn"
        st.burn_rc = 1
        st.burn_note = "Refused before arming (rc=1; nothing was programmed)."
        col = {k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bold", "hdr", "sel", "ok", "warn",
                              "err", "blue", "magenta", "white")}
        banned = ("stage 7 [c]", "cold-cycle", "cold cycle", "cold power cycle", "cold-boot (", "cold-boot required")

        def _no_cc(txt, where):
            # The owner-override sentence of the partial warning names [C] only as the typed FORCE CYCLE PARTIAL exit.
            flat = re.sub(r"Owner override if explicitly decided: Stage 7 \[C\] or \./cimp cycle requires exact "
                          r"'FORCE CYCLE PARTIAL [^']*'\.", "", " ".join(txt.split()))
            low = flat.lower()
            for b in banned:
                self.assertNotIn(b, low, "%s: %r advises a cold cycle:\n%s" % (where, b, txt))

        for stg, draw in ((1, ui._draw_stage1), (5, ui._draw_stage5), (6, ui._draw_stage6_launcher)):
            st.stage = stg
            scr = _StubScreen(40, 140)
            draw(scr, st, col, 3, 38)
            joined = "\n".join(t for _, _, t in scr.drawn)
            _no_cc(joined, "stage %d" % stg)
            self.assertIn("PARTIAL ROW PENDING", joined, "stage %d" % stg)
            self.assertIn("do NOT cold-boot", " ".join(joined.split()), "stage %d" % stg)

        ok6, why6 = st.preburn_ready_for_stage6()
        self.assertFalse(ok6)
        self.assertIn("PARTIAL ROW PENDING", why6)
        _no_cc(why6, "stage 6 gate")

        for fn in (st.capture_live_snapshot, st.run_preburn_verification):
            seen = []
            with mock.patch.object(st, "log", side_effect=seen.append), \
                 mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")), \
                 mock.patch.object(st, "hunt_alive", return_value=False), \
                 mock.patch.object(st, "_controller_lock_busy", return_value=False):
                self.assertFalse(fn())
            self.assertTrue(seen, fn.__name__)
            self.assertIn("PARTIAL ROW PENDING", seen[-1], fn.__name__)
            _no_cc(seen[-1], fn.__name__)

        ok_v, why_v = st._check_verify_not_owed()
        if not ok_v:
            _no_cc(why_v, "verify-owed refusal")
        blocked, why_b = st.persisted_boot_blocked()
        if blocked:
            _no_cc(why_b, "persisted boot gate")

    def test_tui_stage5_refusal_after_burn_fault_names_the_burn_not_arm_check(self):
        """After a burn (rc 3) consumed the window, the Stage 5 and [R] refusals do not blame arm-check."""
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        st.window_consumed = True
        st.window_consumed_by = "burn"
        st.require_cold_cycle = True
        st.burn_rc = 3
        for fn in (st.run_preburn_verification, st.capture_live_snapshot):
            seen = []
            with mock.patch.object(st, "log", side_effect=seen.append), \
                 mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")), \
                 mock.patch.object(st, "hunt_alive", return_value=False), \
                 mock.patch.object(st, "has_active_hold", return_value=False), \
                 mock.patch.object(st, "_controller_lock_busy", return_value=False):
                self.assertFalse(fn())
            self.assertTrue(seen, fn.__name__)
            self.assertNotIn("arm-check", seen[-1], fn.__name__)
            self.assertIn("consumed by burn", seen[-1], fn.__name__)
        ok6, why6 = st.preburn_ready_for_stage6()
        self.assertFalse(ok6)
        self.assertNotIn("arm-check", why6)
        st.window_consumed_by = "arm-check"
        seen = []
        with mock.patch.object(st, "log", side_effect=seen.append), \
             mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")), \
             mock.patch.object(st, "hunt_alive", return_value=False), \
             mock.patch.object(st, "_controller_lock_busy", return_value=False):
            self.assertFalse(st.run_preburn_verification())
        self.assertIn("consumed by arm-check", seen[-1])

    def test_tui_stage2_mid_green_refuses_ext_space_dynamic_footer_and_refused_next(self):
        """Stage 2 Space on a mid-Green --ext card refuses up front (Red line 7) without opening modals; footer is dynamic; NEXT surfaces PLAN REFUSED."""
        import curses
        self._save_profile()
        # Mid-Green card WITH --ext registers present (Green is NOT complete on silicon yet!)
        with open(self.snap_copy, encoding="utf-8") as fh:
            mid_obj = json.load(fh)
        mid_obj["regs"].update({
            "OPT_SYS_PIPE_DISABLE": "0x000000fe",
            "OPT_SYS_PIPE_DEFECTIVE": "0x00000080",
            "OPT_SYS_PIPE_STATUS": "0x000000fe",
            "OPT_NVDEC_DISABLE": "0x0000001f",
            "OPT_NVDEC_STATUS": "0x0000001f",
            "OPT_NVJPG_DISABLE": "0x00000001",
            "OPT_NVJPG_STATUS": "0x00000001",
            "OPT_OFA_DISABLE": "0x00000001",
            "OPT_OFA_STATUS": "0x00000001",
            "OPT_NVLINK_DISABLE": "0x00000007",
            "OPT_NVLINK_DEFECTIVE": "0x00000000",
            "OPT_NVLINK_STATUS": "0x00000007",
        })
        mid_snap = os.path.join(self.home, "mid-green-ext.json")
        with open(mid_snap, "w", encoding="utf-8") as fh:
            json.dump(mid_obj, fh)
        os.chmod(mid_snap, 0o600)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=mid_snap, start_stage=2)

        class _KeyScr(_StubScreen):
            def __init__(self, keys):
                super().__init__(36, 120)
                self._keys = list(keys)
            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.drawn = []
            def refresh(self): pass
            def getch(self): return self._keys.pop(0) if self._keys else ord("q")

        # Uncheck a pending Green Core group (compute/memory/pcie off), then try Space on sys_pipe (idx 3) and nvdec (idx 4)
        # -> MUST still refuse (missing pending Green Core group) and NEVER open _prompt_line!
        st.groups["compute"] = False
        st.groups["memory"] = False
        st.groups["pcie"] = False
        scr = _KeyScr([curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_DOWN, ord(" "), curses.KEY_DOWN, ord(" "), ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not open ext prompt when pending Green unchecked")):
            ui._curses_loop(scr, st)
        self.assertFalse(st.groups["sys_pipe"])
        self.assertFalse(st.groups["nvdec"])
        self.assertIn("pending Green Core", st.status_msg)

        # On post-Green card, already-burned Core groups auto-show [=] without manual flipping;
        # combining Core + sys_pipe now builds a valid plan (core already at target, only sys_pipe emits).
        ext_snap = self._make_ext_snap("post-green-next.json", sys_def=0x80)
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=ext_snap, start_stage=2)
        col = {k: 0 for k in ("cyan", "green", "yellow", "red", "dim", "title", "bold", "hdr", "sel", "ok", "warn", "err", "blue", "magenta", "white")}
        scr_core = _StubScreen(36, 120)
        ui._draw_stage2(scr_core, st2, col, 3, 32)
        foot_core = "\n".join(t for _, _, t in scr_core.drawn)
        self.assertIn("[=] Compute", foot_core)
        self.assertIn("[=] Memory", foot_core)
        self.assertIn("[=] PCIe", foot_core)

        st2.groups["compute"] = True
        st2.fuse_cursor = 3
        self.assertTrue(st2.toggle_fuse_at_cursor(confirm_token="SYS_PIPE")[0])
        self.assertEqual(st2.preview["state"], "ok", st2.preview.get("detail"))

        scr_ext = _StubScreen(36, 120)
        ui._draw_stage2(scr_ext, st2, col, 3, 32)
        foot_ext = "\n".join(t for _, _, t in scr_ext.drawn)
        self.assertNotEqual(foot_core, foot_ext)

    def test_tui_ack_media_guard_verify_required_and_die_id_rename(self):
        """TUI blocks renamed card on the same physical die and refuses Stage 7 [K] ack_media while verify_required is owed."""
        self._save_profile()
        ext_snap = self._make_ext_snap("ext-tui-die.json", sys_def=0x80)
        cp.clear_verify_required(
            cimp_mod, "default", "t1", verify_rc=7, after_boot_id="bid-td-1",
            after_snapshot_path=ext_snap, snapshot_path=ext_snap,
        )
        # Same physical die loaded under renamed card label 't2' MUST be blocked!
        st2 = ui.UIState(cimp_mod, "default", card_label="t2", snap_path=ext_snap, start_stage=7)
        self.assertTrue(st2._is_media_functional_owed())
        self.assertFalse(st2.lock_plan_and_brief(sync_bench=False))
        self.assertIn("media_functional_owed", st2.status_msg)

        # While verify_required is owed on the same die, UIState.ack_media_functional MUST refuse!
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-td-2", 0,
            plan_sha256="aa" * 32, snapshot_sha256=fc.sha256_file(ext_snap),
            plan_path=os.path.join(self.home, "dummy-plan.json"), snapshot_path=ext_snap,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-td-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        ok_ref, msg_ref = st2.ack_media_functional("MEDIA OK t2")
        self.assertFalse(ok_ref)
        self.assertIn("cold verify", msg_ref.lower())
        self.assertTrue(st2._is_media_functional_owed())

        # Clear verify_required cleanly -> renamed label token 'MEDIA OK t2' is refused, exact stored card 'MEDIA OK t1' unblocks!
        cp.clear_verify_required(cimp_mod, "default", "t1", 0, plan_sha256="aa" * 32, snapshot_sha256=fc.sha256_file(ext_snap), after_boot_id="bid-td-3")
        ok_wrong_lbl, _ = st2.ack_media_functional("MEDIA OK t2")
        self.assertFalse(ok_wrong_lbl)
        self.assertTrue(st2._is_media_functional_owed())
        ok_ok, msg_ok = st2.ack_media_functional("MEDIA OK t1")
        self.assertTrue(ok_ok, msg_ok)
        self.assertFalse(st2._is_media_functional_owed())

class _OverlayStubScreen(_StubScreen):
    def __init__(self, keys=(), h=36, w=120):
        super().__init__(h=h, w=w)
        self._keys = list(keys)

    def erase(self):
        self.drawn.clear()

    def refresh(self):
        pass

    def keypad(self, _flag):
        pass

    def timeout(self, _ms):
        pass

    def getch(self):
        return self._keys.pop(0) if self._keys else 27


class TestUxHbmAndStageGates(_EnvIsolatedTestCase):
    def _save_profile(self, **extra):
        prof = {
            "bench_host": "198.51.100.10",
            "bench_mac": "00:00:5e:dd:ee:01",
            "power": "ipmi",
            "offwait": 5,
            "log_dir": os.path.join(self.home, "logs"),
            "card": "t1",
        }
        prof.update(extra)
        cimp_mod.save_file({
            "version": 1, "default_profile": "default",
            "profiles": {"default": prof},
        })

    def _col(self):
        return {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}

    def test_diff_identity_fallback_never_uses_the_fuse_recount(self):
        cfg = {"gpc": "0x00000013", "smc": "SM now=70 ceiling=126", "die_dump": "snap-a.json"}
        recount_only = {"summary": {"gpc_disable": "0x00000013", "sm_now": 74, "sm_ceiling": 128}}
        printed_same = {"summary": {"gpc_disable": "0x00000013", "snap_sm_now": 70, "snap_sm_ceiling": 126}}
        printed_diff = {"summary": {"gpc_disable": "0x00000013", "snap_sm_now": 66, "snap_sm_ceiling": 126}}
        # force the fallback copy: the plan-side diff is unavailable
        with mock.patch.object(ui.cp, "diff_card_identity", side_effect=RuntimeError("boom")):
            # a summary without the printed counts must not propose an smc from the recount
            self.assertEqual(ui._diff_card_identity_safe(cfg, recount_only, "/tmp/x/snap-a.json"), [])
            self.assertEqual(ui._diff_card_identity_safe(cfg, printed_same, "/tmp/x/snap-a.json"), [])
            self.assertEqual(
                ui._diff_card_identity_safe(cfg, printed_diff, "/tmp/x/snap-a.json"),
                ["smc: SM now=70 ceiling=126 -> SM now=66 ceiling=126"],
            )

    def test_postburn_identity_recomputes_printed_sm_counts_from_registers(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-smid"
        st.last_burn_rc_for_verify = vb.RC_ABORTED

        with open(SNAP_FIXTURE) as fh:
            after_obj = json.load(fh)
        after_obj.pop("sm_status_now")             # a snapshot from an older vfi_snap.py
        after_obj.pop("sm_ceiling_nondefective")   # recompute from per_gpc/regs instead

        def _fake_partial_verify(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode(), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-smid"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_verify):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.verify_rc, vb.RC_PARTIAL)

        self.assertTrue(st.use_verified_postburn_snapshot())
        _eff2, _src2, cards2 = cimp_mod.resolve("default")
        self.assertEqual(cards2["t1"]["smc"], "SM now=70 ceiling=126")

    def test_postburn_identity_keeps_existing_smc_when_nothing_printed_is_obtainable(self):
        # An older-tool snapshot with the printed keys stripped AND the status register gone:
        # printed_sm_fields cannot answer, so [U] must keep the stored smc, never the fuse recount.
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-keep"
        st.last_burn_rc_for_verify = vb.RC_ABORTED

        with open(SNAP_FIXTURE) as fh:
            after_obj = json.load(fh)
        after_obj.pop("sm_status_now")
        after_obj.pop("sm_ceiling_nondefective")
        after_obj["regs"].pop("GPC_STATUS")   # no registers left to recompute the printed count from

        def _fake_partial_verify(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode(), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-keep"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_verify):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.verify_rc, vb.RC_PARTIAL)
        self.assertIsNone(st.after_info["summary"]["snap_sm_now"])   # the keep branch is what this exercises

        # Lock & brief registered the card from the cold snapshot, so put a known smc on it right
        # before [U]: with nothing printed obtainable from the post-burn snap, [U] must keep it.
        data = cimp_mod.load_file()
        data["profiles"]["default"].setdefault("cards", {})["t1"] = {
            "tag": "card t1", "gpc": "0x00000013", "smc": "SM now=68 ceiling=120"}
        cimp_mod.save_file(data)

        self.assertTrue(st.use_verified_postburn_snapshot())
        _eff2, _src2, cards2 = cimp_mod.resolve("default")
        self.assertEqual(cards2["t1"]["smc"], "SM now=68 ceiling=120")
        self.assertIn("kept", st.status_msg)

    def test_ecc_column_decode_is_pure_and_reads_contested_bits(self):
        import copy
        rows = ["0x00000000"] * 512
        rows[6] = rows[7] = "0x96500003"
        rows[48] = rows[49] = "0x00000020"
        before = copy.deepcopy(rows)
        d = cp.decode_ecc_column_fuses(rows)
        self.assertEqual(rows, before)
        self.assertEqual(d, cp.decode_ecc_column_fuses(rows))
        self.assertEqual(d["fields"]["opt_ecc_en"], (1, 1))
        self.assertEqual(d["fields"]["ecc_en_control"], (0, 0))
        self.assertEqual(d["fields"]["row_remapper_en"], (1, 1))
        self.assertTrue(d["pairs_agree"])
        self.assertEqual(d["row_words"][6], 0x96500003)
        self.assertIn("READ-ONLY", d["lines"][0])
        self.assertIn("0x96500003", d["lines"][1])
        int_rows = [0] * 512
        int_rows[6] = 0x86500003
        int_rows[7] = 0x96500003 | (1 << 29)
        d2 = cp.decode_ecc_column_fuses(int_rows)
        self.assertEqual(d2["fields"]["opt_ecc_en"], (0, 1))
        self.assertEqual(d2["fields"]["ecc_en_control"], (0, 1))
        self.assertFalse(d2["pairs_agree"])
        self.assertIn("disagree", " ".join(d2["lines"]))
        self.assertIn("rows differ", d2["summary"])
        d3 = cp.decode_ecc_column_fuses(["0x0"] * 10)
        self.assertFalse(d3["pairs_agree"])
        self.assertIn("unread", d3["lines"][2])
        self.assertIn("not readable", " ".join(d3["lines"]))

    def test_ecc_display_is_informational_and_plans_are_byte_identical_without_it(self):
        self._save_profile()
        info = cp.inspect_snapshot(self.snap_copy)
        info_before = json.dumps({k: v for k, v in info.items() if k not in ("snap_raw", "snap_obj")},
                                 sort_keys=True, default=str)
        groups = {g: True for g in cp.PROVEN_GROUPS}
        prev_with = cp.preview_plan_for_groups(info, groups)
        self.assertEqual(prev_with["state"], "ok")
        cp.decode_ecc_column_fuses(info["snap"]["rows"])
        self.assertEqual(
            json.dumps({k: v for k, v in info.items() if k not in ("snap_raw", "snap_obj")}, sort_keys=True,
                       default=str), info_before)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertEqual([x["key"] for x in st.ext_fuses],
                         ["compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa", "nvlink", "a100_magic",
                          "a100_devid"])
        st.stage = 2
        scr = _StubScreen(36, 120)
        ui._draw_stage2(scr, st, self._col(), 3, 32)
        joined = " ".join(t for _, _, t in scr.drawn)
        self.assertIn("ECC cols (read-only)", joined)
        for idx in range(len(st.ext_fuses)):
            st.fuse_cursor = idx
            for _ in range(2):
                st.toggle_fuse_at_cursor()
                self.assertLessEqual({g for g, on in st.groups.items() if on}, set(cp.PROVEN_GROUPS))
        self.assertEqual({g for g, on in st.groups.items() if on}, set(groups))
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with open(st.plan_path, "rb") as fh:
            plan_with = fh.read()

        # Same plan, preview and Stage 3 lock with the decoder unreachable: no plan or burn path depends on it.
        os.unlink(st.plan_path)
        with mock.patch.object(cp, "decode_ecc_column_fuses", side_effect=AssertionError("ECC decode in a plan path")):
            prev_without = cp.preview_plan_for_groups(cp.inspect_snapshot(self.snap_copy), groups)
            self.assertEqual(prev_without["plan_bytes"], prev_with["plan_bytes"])
            st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
            self.assertEqual({g for g, on in st2.groups.items() if on}, {g for g, on in st.groups.items() if on})
            self.assertTrue(st2.lock_plan_and_brief(sync_bench=False))
            with open(st2.plan_path, "rb") as fh:
                plan_without = fh.read()
        self.assertEqual(plan_without, plan_with)
        for rel in ("tools/cimp/cimp_burn.py", "tools/burn/vfi_burn.py", "tools/burn/ffcheck.py",
                    "tools/fuseplan/fuseplan_export.js"):
            path = os.path.join(REPO, rel)
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as fh:
                    self.assertNotIn("ecc_column", fh.read().lower(), rel)

        p = subprocess.run(
            [os.path.join(REPO, "cimp"), "plan", SNAP_FIXTURE, "--inspect-only", "--all-fuses"],
            capture_output=True, text=True, timeout=30, env=self._clean_sub_env(),
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("ECC column fuses (READ-ONLY, LOCKED", p.stdout)
        self.assertIn("rows 48/49", p.stdout)
        p2 = subprocess.run(
            [os.path.join(REPO, "cimp"), "plan", SNAP_FIXTURE, "--inspect-only"],
            capture_output=True, text=True, timeout=30, env=self._clean_sub_env(),
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertNotIn("ECC column fuses", p2.stdout)

    def test_stage7_cycle_unreachable_bypass_requires_armed_marker_and_distinct_lock_errors(self):
        self._save_profile()
        eff, _src, cards = cimp_mod.resolve("default")

        # T23: distinct probe_bench_locks_free messages for free, burn lock, pico lock, SSH unreachable
        for rc_code, want_sub in (
            (0, "locks free"),
            (10, "/run/lock/vfi-burn.lock"),
            (11, "/run/lock/vfi-pico.lock"),
            (255, "SSH unreachable"),
        ):
            with mock.patch.object(
                ui.subprocess, "run",
                return_value=subprocess.CompletedProcess(["ssh"], rc_code, "", "Connection timed out"),
            ):
                ok, msg = ui.probe_bench_locks_free(cimp_mod, "default", eff, cards)
            self.assertEqual(ok, rc_code == 0, msg)
            self.assertIn(want_sub, msg)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)

        # Unarmed SSH unreachable (rc=255) MUST fail closed and NEVER call cycle.sh,
        # even if input would have typed CYCLE
        for req_cyc, win_cons in ((False, False), (True, True)):
            st.require_cold_cycle = req_cyc
            st.window_consumed = win_cons
            st.burn_boot_id = ""
            st.status_msg = ""
            cb.clear_burnstate(cimp_mod, "default", "t1")
            with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench SSH unreachable (rc=255: timeout)")), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh when unarmed")) as m_run, \
                 mock.patch("builtins.input", return_value="CYCLE"):
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            m_run.assert_not_called()
            self.assertIn("refused", st.status_msg.lower())
            self.assertNotIn("cancelled", st.status_msg.lower())

        # Persisted armed marker + busy burn/pico lock (rc=10/11) MUST still refuse and NEVER call cycle.sh
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-armed-unreach", "burn")
        st.burn_boot_id = "bid-armed-unreach"
        for busy_msg in (
            "bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)",
            "bench Pico lock busy (/run/lock/vfi-pico.lock held; rc=11)",
        ):
            st.status_msg = ""
            with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, busy_msg)), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh on busy lock")) as m_run, \
                 mock.patch("builtins.input", return_value="CYCLE"):
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            m_run.assert_not_called()
            self.assertIn("refused", st.status_msg.lower())

        # Persisted armed marker + SSH unreachable (rc=255): refused until this bench's BMC LAN MAC is recorded,
        # then refused while a different BMC answers at ipmi_host
        bmc = "00:00:5e:00:0b:01"
        for want, rec in (("needs the BMC LAN MAC recorded", False), ("recorded as %s" % bmc, True)):
            if rec:
                cp.record_bmc_identity(cimp_mod, "default", st.eff, bmc)
            st.status_msg = ""
            out_b = io.StringIO()
            with redirect_stdout(out_b), \
                 mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench SSH unreachable (rc=255: no route)")), \
                 mock.patch.object(ui, "read_bench_boot_id", return_value=""), \
                 mock.patch.object(cp, "read_bmc_lan_mac", return_value=("00:00:5e:00:0b:02", "")), \
                 mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh")) as m_run, \
                 mock.patch("builtins.input", side_effect=["CYCLE", ""]):
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            m_run.assert_not_called()
            self.assertIn(want, out_b.getvalue())
            # No record: the manual-power exit; a different recorded BMC: refused before the CYCLE prompt with the
            # ipmi_host exit (powering by hand and cycling while reachable would hit the same refusal)
            self.assertIn("config --set ipmi_host=" if rec else "power the bench fully off and on by hand",
                          out_b.getvalue())
        self.assertEqual(cb.load_burnstate(cimp_mod, "default", "t1").get("armed_boot_id"), "bid-armed-unreach")

        # The recorded BMC answers: the offline cycle runs cycle.sh with start_new_session=True
        seen_kw = []
        def _fake_cyc(cmd, **kw):
            seen_kw.append(kw)
            return subprocess.CompletedProcess(cmd, 0)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench SSH unreachable (rc=255: no route)")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["", "bid-recovered-2"]), \
             mock.patch.object(cp, "read_bmc_lan_mac", return_value=(bmc, "")), \
             mock.patch.object(ui.subprocess, "run", side_effect=_fake_cyc), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(seen_kw and seen_kw[0].get("start_new_session") is True)
        self.assertTrue(st.cold_cycled)

    def test_stall_dsov0_rejected_on_run_dir_path_even_with_goldilocks_shot_dict(self):
        self._save_profile()
        rdir = os.path.join(self.home, "logs", "aio-slow-stall-rundir")
        os.makedirs(rdir, exist_ok=True)
        with open(os.path.join(rdir, "run.log"), "w") as fh:
            fh.write("######## RUN slow: test, 1 steps, card t1\n")
        with open(os.path.join(rdir, "boot-01.log"), "w") as fh:
            fh.write(tc.BOOT + ">>> STALL DSOV0 HELD (card t1): GFW stalled, read-only\n")

        fake_ws = {
            "phase": ("HOLD", "STALL DSOV0 HOLD (NOT a burn window)"),
            "shots": [{"key": "GOLDILOCKS", "frame": ("0x0", "0x55", "0xffffffff"), "v": 375, "vr": 750, "pw": 198, "delay": 117}],
            "tally": {"GOLDILOCKS": 1},
        }
        self.assertFalse(ui.is_goldilocks_hold(fake_ws, run_dir=rdir, session_start_t=time.time() - 60.0))
        bucket, badge, _fr = ui.classify_compass_bucket(fake_ws, run_dir=rdir)
        self.assertEqual(bucket, "stall_hold")
        self.assertIn("STALL HOLD", badge)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st.hunt_log_dir = rdir
        st.session_start_t = time.time() - 60.0
        with mock.patch.object(st, "refresh_watch", side_effect=lambda poll_live=None: (setattr(st, "watch_snap", fake_ws), fake_ws)[1]):
            ui._ui_tick(st, poll_live=False)
        self.assertEqual(st.stage, 4)
        self.assertFalse(st.goldilocks_seen)

    def test_prompt_line_real_pty_esc_enter_backspace_delay_and_sigwinch_resize(self):
        import signal
        driver = (
            "import curses, json, os, sys\n"
            "sys.path.insert(0, %r)\n"
            "import cimp_ui as ui\n"
            "def run(scr):\n"
            "    res = {}\n"
            "    res['delayed_bs'] = ui._prompt_line(scr, 'Confirm', '', title='Hunt Modal', explain=['What this does: run hunt.', 'Reversible? Yes.', 'Cancel: Esc.'])\n"
            "    res['esc_default'] = ui._prompt_line(scr, 'Path', '/keep/default', title='Load', explain=['What this does: load file.'])\n"
            "    res['esc_stray'] = ui._prompt_line(scr, 'Word', '')\n"
            "    scr.timeout(150)\n"
            "    res['after_esc_ch'] = scr.getch()\n"
            "    res['empty_default'] = ui._prompt_line(scr, 'Path', '/keep/default')\n"
            "    res['resize_edit'] = ui._prompt_line(scr, 'Resize', '', title='Resize Modal', explain=['Explain line 1.', 'Explain line 2.'])\n"
            "    with open(sys.argv[1], 'w') as fh:\n"
            "        json.dump(res, fh)\n"
            "curses.wrapper(run)\n"
        ) % CIMP_DIR
        out_json = os.path.join(self.home, "prompt-pty.json")
        mfd, sfd = pty.openpty()
        fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        env = self._clean_sub_env(TERM="xterm-256color", ESCDELAY="25")
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", driver, out_json],
            stdin=sfd, stdout=sfd, stderr=sfd, env=env, start_new_session=True,
        )
        os.close(sfd)
        chunks = []
        def drain(sec=0.25):
            end = time.time() + sec
            while time.time() < end:
                r, _, _ = select.select([mfd], [], [], 0.05)
                if r:
                    try:
                        c = os.read(mfd, 4096)
                        if not c:
                            break
                        chunks.append(c)
                    except OSError:
                        break
        try:
            # 1.5s delay -> Ctrl-U -> Backspace -> Enter
            drain(1.5)
            os.write(mfd, b"NOPE\x15HUX\x7fNT\n")
            drain(0.25)
            # Immediate Esc cancel even when default is set
            os.write(mfd, b"abc\x1b")
            drain(0.25)
            # Esc + stray bytes -> cancelled with zero leaked keystrokes
            os.write(mfd, b"\x1bOT\n")
            drain(0.35)
            # Empty Enter returns default
            os.write(mfd, b"\n")
            drain(0.25)
            # Type partial text, SIGWINCH resize mid-prompt, backspace (\x08), finish + Enter
            os.write(mfd, b"OK")
            drain(0.15)
            fcntl.ioctl(mfd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            os.killpg(proc.pid, signal.SIGWINCH)
            drain(0.2)
            os.write(mfd, b"9\x081\n")
            drain(0.35)
            rc = proc.wait(timeout=8)
            self.assertEqual(rc, 0)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
            os.close(mfd)

        with open(out_json) as fh:
            res = json.load(fh)
        self.assertEqual(res["delayed_bs"], "HUNT")
        self.assertEqual(res["esc_default"], "")
        self.assertEqual(res["esc_stray"], "")
        self.assertEqual(res["after_esc_ch"], -1)
        self.assertEqual(res["empty_default"], "/keep/default")
        self.assertEqual(res["resize_edit"], "OK1")
        rendered = b"".join(chunks).decode("utf-8", "replace")
        self.assertIn("Hunt Modal", rendered)
        self.assertIn("What this does: run hunt.", rendered)

    def test_real_pty_help_overlay_small_term_guard_80x24_next_bar_and_stage7_backspace(self):
        self._save_profile()
        env = self._clean_sub_env(TERM="xterm-256color")

        # 1. Terminal smaller than 72x18 shows resize guard cleanly
        m1, s1 = pty.openpty()
        fcntl.ioctl(s1, termios.TIOCSWINSZ, struct.pack("HHHH", 14, 60, 0, 0))
        p1 = subprocess.Popen(
            [os.path.join(REPO, "cimp"), "start", "--card", "t1", "--snapshot", self.snap_copy],
            stdin=s1, stdout=s1, stderr=s1, env=env, close_fds=True,
        )
        os.close(s1)
        try:
            out1 = b""
            end1 = time.time() + 10.0
            while time.time() < end1:
                if select.select([m1], [], [], 0.05)[0]:
                    try:
                        chunk1 = os.read(m1, 4096)
                    except OSError:
                        break
                    if not chunk1:
                        break
                    out1 += chunk1
                    if b"Terminal too small" in out1:
                        break
            os.write(m1, b"q")
            self.assertEqual(p1.wait(timeout=10), 0)
        finally:
            if p1.poll() is None:
                p1.terminate()
                try:
                    p1.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p1.kill()
                    p1.wait(timeout=3)
            os.close(m1)
        self.assertIn("Terminal too small (60x14)", out1.decode("utf-8", "replace"))

        # 2. 80x24 on Stage 7: NEXT bar + 45s floor + [?] Help overlay + Backspace -> Stage 6
        m2, s2 = pty.openpty()
        fcntl.ioctl(s2, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        p2 = subprocess.Popen(
            [os.path.join(REPO, "cimp"), "start", "--card", "t1", "--snapshot", self.snap_copy, "--stage", "7"],
            stdin=s2, stdout=s2, stderr=s2, env=env, close_fds=True,
        )
        os.close(s2)
        chunks = []
        def dr(sec=0.25):
            end = time.time() + sec
            while time.time() < end:
                if select.select([m2], [], [], 0.05)[0]:
                    try:
                        c = os.read(m2, 4096)
                        if not c:
                            break
                        chunks.append(c)
                    except OSError:
                        break
        try:
            dr(0.55)
            os.write(m2, b"?")
            dr(0.3)
            os.write(m2, b"\x1b")
            dr(0.25)
            os.write(m2, b"\x7f")
            dr(0.3)
            os.write(m2, b"q")
            self.assertEqual(p2.wait(timeout=6), 0)
        finally:
            if p2.poll() is None:
                p2.terminate()
                try:
                    p2.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p2.kill()
                    p2.wait(timeout=3)
            os.close(m2)
        txt = b"".join(chunks).decode("utf-8", "replace")
        self.assertIn("NEXT:", txt)
        self.assertIn("45s post-burn floor", txt)
        self.assertIn("TYPED CONFIRMATION WORDS", txt)
        self.assertIn("HBM Memory Repair", txt)
        self.assertIn("INTERACTIVE OTP FUSE BURN LAUNCHER", txt)

    def test_stage4_t3_detached_hunt_adoption_stop_write_and_keyboard_interrupt(self):
        self._save_profile()
        rdir = os.path.join(self.home, "logs", "aio-slow-20000101T070000")
        os.makedirs(rdir, exist_ok=True)
        with open(os.path.join(rdir, "run.log"), "w") as fh:
            fh.write("######## RUN slow: detached test, 4 steps, card t1\n")
        # Bare PID file (without starttime + boot_id JSON) MUST be rejected
        pidf = os.path.join(rdir, "cimp-ui-launcher.pid")
        with open(pidf, "w") as fh:
            fh.write("%d\n" % os.getpid())
        st_bare = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertFalse(st_bare.detached_hunt_active())
        self.assertIsNone(st_bare.detached_hunt_pid)

        # Valid JSON PID metadata matching local boot_id + live /proc/<pid>/stat starttime IS adopted
        pid_meta = {
            "pid": os.getpid(),
            "starttime": ui._read_proc_starttime(os.getpid()),
            "boot_id": ui._read_local_boot_id(),
        }
        with open(pidf, "w") as fh:
            json.dump(pid_meta, fh)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertTrue(st.detached_hunt_active())
        self.assertEqual(st.detached_hunt_pid, os.getpid())
        st.live_temp_enabled = True
        self.assertEqual(ui._live_temp_status_str(st), "PAUSED(hunt)")

        scr_draw = _StubScreen(36, 120)
        ui._draw_stage4(scr_draw, st, self._col(), 3, 32)
        self.assertTrue(any("DETACHED (pid %d)" % os.getpid() in t for _, _, t in scr_draw.drawn))

        # [P]/[K] writes STOP into detached run_dir even when hunt_proc is None
        st.pause_hunt_graceful()
        self.assertTrue(os.path.isfile(os.path.join(rdir, "STOP")))

        # KeyboardInterrupt inside _curses_loop routes cleanly to quit/detach prompt
        class _CtrlCScreen(_OverlayStubScreen):
            def getch(self):
                raise KeyboardInterrupt()

        scr_ki = _CtrlCScreen(h=36, w=120)
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=["D", "S", "DETACH"]) as m_ki_prompt:
            rc = ui._curses_loop(scr_ki, st)
        self.assertEqual(rc, 0)
        self.assertEqual(m_ki_prompt.call_count, 3)
        self.assertEqual(st.detached_stop_hint, os.path.join(rdir, "STOP"))

    def test_ctrl_c_while_drawing_keeps_the_console_and_the_quit_question(self):
        """Ctrl-C lands in a redraw as often as in the key wait; it must not end in a traceback or skip the quit question."""
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        keys = []

        class _QuitScreen(_OverlayStubScreen):
            def getch(self):
                keys.append(1)
                return ord("q")

        real, hits = ui._draw_stage1, []

        def draw_once_interrupted(*a, **k):
            hits.append(1)
            if len(hits) == 1:
                raise KeyboardInterrupt()
            return real(*a, **k)

        st.ai_confirmed, st.ctrl_status = True, {"ok": True}
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_draw_stage1", side_effect=draw_once_interrupted):
            rc = ui._curses_main(_QuitScreen(h=42, w=130), st)
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(len(hits), 2)
        self.assertTrue(keys, "the console must still be there to take the next key")
        self.assertTrue(any("Ctrl-C" in str(x) for x in st.activity))
        self.assertFalse(st.ai_confirmed)
        self.assertIsNone(st.ctrl_status, "a check that Ctrl-C cut short must not leave its gates open")

    def test_stage4_t8_t9_custom_hunt_plan_validation_naming_and_exit_summary(self):
        self._save_profile()

        # T9 preset text assertions
        self.assertNotIn("Recommended", ui.HUNT_MODES[0]["desc"])
        self.assertIn("-47..-97", ui.HUNT_MODES[3]["label"])

        # T8 missing --hunt-plan sets hunt_plan_error and refuses launch
        missing_p = os.path.join(self.home, "missing-plan.json")
        st_bad = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, hunt_plan=missing_p, start_stage=4)
        self.assertIn("not found", st_bad.hunt_plan_error)
        self.assertFalse(st_bad.start_hunt(check_locks=False, check_remote_plan=False))
        scr_bad = _StubScreen(36, 120)
        ui._draw_stage4(scr_bad, st_bad, self._col(), 3, 32)
        self.assertTrue(any("PLAN ERR:" in t for _, _, t in scr_bad.drawn))

        # Valid custom plan -> aio-custom-<stem>-* run dir + launcher pid + exit summary on exit
        custom_p = os.path.join(self.home, "p2-custom.json")
        with open(custom_p, "w") as fh:
            json.dump({"columns": [], "max_shots_per_boot": 90, "env": {"FLOOR": "375", "TRACE": "0"}}, fh)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, hunt_plan=custom_p, start_stage=4)
        self.assertEqual(st.hunt_plan_error, "")
        self.assertEqual(st.hunt_plan_shot_cap, 90)

        class _ExitingProc:
            pid = 99991
            rc = None
            def poll(self):
                return self.rc

        fake_proc = _ExitingProc()
        with mock.patch.object(ui.subprocess, "Popen", return_value=fake_proc):
            self.assertTrue(st.start_hunt(check_locks=False, check_remote_plan=False))
        self.assertTrue(os.path.basename(st.hunt_log_dir).startswith("aio-custom-p2-custom-"))
        self.assertTrue(os.path.isfile(os.path.join(st.hunt_log_dir, "cimp-ui-launcher.pid")))

        with open(os.path.join(st.hunt_log_dir, "run.log"), "w") as fh:
            fh.write("RESULT: gate timeout TMIN not reached (rc=16)\n")
        fake_proc.rc = 16
        self.assertFalse(st.hunt_alive())
        self.assertEqual(st.last_hunt_rc, 16)
        self.assertIn("rc=16", st.last_hunt_summary)
        self.assertIn("Temp gate", st.last_hunt_summary)
        scr_ok = _StubScreen(36, 120)
        ui._draw_stage4(scr_ok, st, self._col(), 3, 32)
        drawn = [t for _, _, t in scr_ok.drawn]
        at = next(i for i, t in enumerate(drawn) if t.startswith("LAST RUN:"))
        self.assertIn(st.last_hunt_summary, " ".join(drawn[at:at + 3]))  # all of it, not cut off at the panel edge

    def test_stage6_t17_t21_t22_burn_words_pretouch_ctrlc_calm_rc2_and_persisted_last_burn(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        fake_ctrl = {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])

        # T17: Stage 6 launcher renders exact BURN <N> / GO <row> words, [A] BurnAll (Green Core only), & [X] cost; never --yes
        with open(os.path.join(CIMP_DIR, "cimp_ui.py")) as fh:
            ui_src = fh.read()
            self.assertNotIn('"--yes"', ui_src)
        scr6 = _StubScreen(36, 120)
        ui._draw_stage6_launcher(scr6, st, self._col(), 3, 32)
        joined6 = "\n".join(t for _, _, t in scr6.drawn)
        self.assertIn("BURN 15", joined6)
        self.assertIn("GO 251 .. GO 265", joined6)
        self.assertIn("burns ONLY row 251", joined6)

        # T21: Pre-touch KeyboardInterrupt before burnstate write -> RC_REFUSED, hold unchanged, no latches
        with mock.patch.object(cb, "cmd_run", side_effect=KeyboardInterrupt()), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pretouch"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc_ki = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc_ki, vb.RC_REFUSED)
        self.assertFalse(st.require_cold_cycle)
        self.assertFalse(st.window_consumed)
        self.assertIsNone(st.burn_rc)
        self.assertIn("hold unchanged", st.status_msg.lower())

        # Calm rc=2 banner + T22 persistence in mode-0600 ui-last-burn.json across fresh UIState
        buf_rc2 = io.StringIO()
        def _fake_armed_abort(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-abort-2", "burn")
            return vb.RC_ABORTED
        with redirect_stdout(buf_rc2), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_armed_abort), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-abort-2"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_rc2, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc_ab = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc_ab, vb.RC_ABORTED)
        self.assertIn("NO HARDWARE FAULT", buf_rc2.getvalue())
        lb_path = ui._last_burn_path(cimp_mod, "default")
        self.assertTrue(os.path.isfile(lb_path))
        self.assertEqual(os.stat(lb_path).st_mode & 0o777, 0o600)
        st_reloaded = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertEqual(st_reloaded.persisted_burn_rc, vb.RC_ABORTED)
        self.assertIn("ABORTED", st_reloaded.persisted_burn_note)

    def test_stage7_verify_without_any_burn_says_nothing_programmed_not_fault(self):
        """[C] then [V] on a card that was never burned: no 'AFTER FAULT', no 'suspect'. Any trace of a burn keeps the fault label."""
        self._save_profile()

        def verify(**known):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
            self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
            st.cold_cycled = True
            st.cycle_boot_id = "bid-cyc-nb"
            for k, v in known.items():
                setattr(st, k, v)

            def _fake_verify(cm, a):
                with open(SNAP_FIXTURE, "rb") as fh:
                    cp._write_private_bytes(a.after, fh.read(), mode=0o600)
                print("PARTIAL: 0 of 15 records are on the card (rows []) and the card reports them consistently.")
                return vb.RC_PARTIAL

            with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-nb"), \
                 mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify):
                self.assertFalse(st.run_cold_verify_capture())
            self.assertEqual(st.verify_rc, vb.RC_PARTIAL)
            scr = _StubScreen(42, 130)
            ui._draw_stage7(scr, st, self._col(), 3, 38)
            return " | ".join([st.status_msg, ui._next_step_text(st)[0]] + [t for _, _, t in scr.drawn])

        txt = verify()
        self.assertIn("NOTHING PROGRAMMED (verified on cold boot)", txt)
        self.assertNotIn("AFTER FAULT", txt)
        self.assertNotIn("suspect", txt.lower())
        for known in (
            {"last_burn_rc_for_verify": vb.RC_FAULT},
            {"last_burn_rc_for_verify": 255},
            {"burn_rc": vb.RC_FAULT},
            {"last_burn_is_legacy_unknown": True},
            {"burn_note": "burn interrupted"},
        ):
            with self.subTest(known=known):
                self.assertIn("AFTER FAULT", verify(**known))

    def test_stage7_t4_t14_t24_partial_banner_u_reload_refused_rename_and_offwait_floor(self):
        self._save_profile(offwait=5)
        self.assertEqual(ui._effective_offwait({"offwait": 5}), 45)
        self.assertEqual(ui._effective_offwait({"offwait": 15}), 45)
        self.assertEqual(ui._effective_offwait({"offwait": 60}), 60)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-t4"
        st.last_burn_rc_for_verify = vb.RC_ABORTED

        with open(SNAP_FIXTURE) as fh:
            after_obj = json.load(fh)
        after_obj["sm_status_now"] = 74

        def _fake_partial_verify(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode(), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-t4"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_verify):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.verify_rc, vb.RC_PARTIAL)
        self.assertIn("2 of 15", st.status_msg)

        # Left-pane PARTIAL banner + receipt + 45s floor render cleanly at 80x24
        scr7 = _StubScreen(24, 80)
        ui._draw_stage7(scr7, st, self._col(), 3, 20)
        txt7 = "\n".join(t for _, _, t in scr7.drawn)
        self.assertIn("45s post-burn floor", txt7)
        self.assertIn("[PARTIAL] 2 of 15", txt7)
        self.assertIn("Press [U]", txt7)
        self.assertIn("BEFORE -> AFTER UNLOCK RECEIPT", txt7)

        # T4: [U] one-key post-PARTIAL reload updates profile identity and jumps to Stage 2
        self.assertTrue(st.use_verified_postburn_snapshot())
        self.assertEqual(st.stage, 2)
        self.assertIsNone(st.verify_rc)
        self.assertIsNone(st.after_info)
        _eff2, _src2, cards2 = cimp_mod.resolve("default")
        self.assertIn("SM now=74", cards2["t1"]["smc"])
        self.assertEqual(cards2["t1"]["die_dump"], os.path.basename(st.snap_path))

        # T14: DSOV=0 capture renamed to *-refused.json (0600), clears after_info, shows [REFUSED]
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cyc-t14"
        def _fake_dsov0(cm, a):
            bad = dict(after_obj)
            bad["regs"] = dict(after_obj["regs"], DSOV="0x00000000")
            cp._write_private_bytes(a.after, json.dumps(bad).encode(), mode=0o600)
            return vb.RC_OK
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-t14"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_dsov0):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertTrue(st.after_snap_path.endswith("-refused.json"))
        self.assertEqual(os.stat(st.after_snap_path).st_mode & 0o777, 0o600)
        self.assertIsNone(st.after_info)
        self.assertIn("DSOV=0", st.status_msg)
        scr7_ref = _StubScreen(24, 80)
        ui._draw_stage7(scr7_ref, st, self._col(), 3, 20)
        self.assertTrue(any("[REFUSED]" in t for _, _, t in scr7_ref.drawn))

    def test_stage2_and_stage7_m_hbm_memory_repair_overlay_mapping_and_fail_closed_export(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)
        self.assertEqual(st.hbm_vram_gib, 64.0)

        # Opening & closing [M] on Stage 2 and Stage 7 preserves stage and burn gates untouched
        for stage_num in (2, 7):
            st.stage = stage_num
            scr_m = _OverlayStubScreen(keys=[ord("m"), 27, ord("q")], h=36, w=120)
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "_ui_tick"):
                ui._curses_loop(scr_m, st)
            self.assertEqual(st.stage, stage_num)

        # Write realistic memtest_vulkan log with logical offset 0xABA44677C (single-bit flip)
        mem_log = os.path.join(self.home, "memtest.log")
        with open(mem_log, "w") as fh:
            fh.write(
                "0.000s: starting iteration 1\n"
                "INITIAL_READ error at 0xABA44677C: expected 0x0000000000000000 actual 0x0000000000000004\n"
                "NEXT_RE_READ error at 0xABA44677C: expected 0x0000000000000000 actual 0x0000000000000004\n"
            )
        # Write matching HBM_DIAG log mapping logical 0xABA44677C -> physical 0xACCF5677C (64 KiB page 0xACCF50000)
        diag_log = os.path.join(self.home, "hbm_diag.log")
        with open(diag_log, "w") as fh:
            fh.write(
                "[  123.456] NVRM: HBM_DIAG map md=0xffff888100001000 logical=0x0 "
                "count=0x100000 page=0x10000 first=0x12b10000 last=0x1012b00000 breaks=0x0\n"
            )

        # 1. Unmapped Vulkan offset -> triage works, but retirement kit export FAILS CLOSED (writes nothing)
        self.assertTrue(st.hbm_load_log(mem_log))
        self.assertEqual(st.hbm_report["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(st.hbm_report["address_space"], "vulkan_buffer_offset")
        blocked_dir = os.path.join(self.home, "blocked-kit")
        ok_unmapped, msg_unmapped = st.hbm_export_kit(blocked_dir, "0000:41:00.0")
        self.assertFalse(ok_unmapped)
        self.assertIn("vulkan_buffer_offset", msg_unmapped)
        self.assertFalse(os.path.exists(blocked_dir))

        # 2. Load HBM_DIAG mapping log -> physical page 0xACCF50000 rendered in overlay
        self.assertTrue(st.hbm_load_diag(diag_log))
        self.assertEqual(st.hbm_report["address_space"], "physical_mapped")
        scr_hbm = _OverlayStubScreen(h=40, w=120)
        ui._draw_hbm_overlay(scr_hbm, st, self._col())
        rendered_rpt = "\n".join(t for _, _, t in scr_hbm.drawn).lower()
        self.assertIn("0xaccf50000", rendered_rpt)
        self.assertIn("fixed_single_bit", rendered_rpt)

        # 3. [S] snippet view renders read-only HBM_DIAG kernel trace snippet
        st.hbm_show_snippet = True
        ui._draw_hbm_overlay(scr_hbm, st, self._col())
        rendered_snip = "\n".join(t for _, _, t in scr_hbm.drawn)
        self.assertIn("HBM_DIAG", rendered_snip)
        self.assertIn("memdescFillPages", rendered_snip)
        st.hbm_show_snippet = False

        # 4. Mapped physical page exports clean private per-card retirement kit (0700 dir / 0600 files)
        ok_dir = os.path.join(self.home, "t1-retirement-kit")
        ok_exp, msg_exp = st.hbm_export_kit(ok_dir, "0000:41:00.0")
        self.assertTrue(ok_exp, msg_exp)
        self.assertEqual(os.stat(ok_dir).st_mode & 0o777, 0o700)
        for key in ("c_snippet", "manifest", "checklist"):
            fpath = st.hbm_export_info["files"][key]
            self.assertTrue(os.path.isfile(fpath), key)
            self.assertEqual(os.stat(fpath).st_mode & 0o777, 0o600, key)
        with open(st.hbm_export_info["files"]["manifest"]) as fh:
            man = json.load(fh)
        self.assertEqual(man["retired_pages_64k"], ["0xaccf50000"])
        self.assertEqual(man["bdf"]["canonical"], "0000:41:00.0")


class _AttrStubScreen(_StubScreen):
    """Stub screen that records drawn text AND curses attribute integer for color/dim assertions."""

    def __init__(self, h=36, w=120):
        super().__init__(h=h, w=w)
        self.drawn_attrs = []

    def addnstr(self, y, x, s, n, attr=0):
        txt = str(s)[:n]
        self.drawn.append((y, x, txt))
        self.drawn_attrs.append((y, x, txt, attr))


class TestLiveTempAdoptionAndSessionGuards(_EnvIsolatedTestCase):
    def _save_profile(self, **extra):
        prof = {
            "bench_host": "198.51.100.10",
            "bench_mac": "00:00:5e:dd:ee:01",
            "power": "ipmi",
            "offwait": 45,
            "log_dir": os.path.join(self.home, "logs"),
            "card": "t1",
        }
        prof.update(extra)
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": prof},
        })

    def _distinct_col(self):
        return {
            "hdr": 1, "bar": 2, "title": 3, "dim": 4, "green": 5,
            "yellow": 6, "red": 7, "cyan": 8, "magenta": 9, "sel": 10,
        }

    def _fake_ctrl_open(self):
        return {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }

    def _make_ready_state(self, card_label="t1"):
        self._save_profile(card=card_label)
        cb.clear_burnstate(cimp_mod, "default", card_label)
        st = ui.UIState(cimp_mod, "default", card_label=card_label, snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])
        return st

    def test_live_temp_refused_during_hold_and_forced_off_before_bench_actions(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")
        want_msg = "REFUSED: live temp disabled while a hold is up or controller is armed (takes the Pico lock)."

        # 1. During HOLD: refresh_watch forces live_temp=False even if live_temp_hold_optin=True
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st.watch_snap = {"phase": ("HOLD", "GOLDILOCKS / HOLD"), "shots": []}
        st.live_temp_enabled = True
        st.live_temp_hold_optin = True
        st._init_watch()
        seen_live = []
        with mock.patch.object(
            st.watch, "snapshot",
            side_effect=lambda: (seen_live.append(st.watch.o["live_temp"]), dict(st.watch_snap))[1],
        ):
            st.refresh_watch(poll_live=True)
        self.assertEqual(seen_live, [False])
        self.assertFalse(st.live_temp_enabled)
        self.assertFalse(st.live_temp_hold_optin)
        self.assertFalse(st.watch.o["live_temp"])
        self.assertEqual(ui._live_temp_status_str(st), "OFF")

        # 2. Pressing [O] in _curses_loop during HOLD is refused on stages 1, 4, 5 with exact message
        for stg in (1, 4, 5):
            with self.subTest(stage=stg):
                st.stage = stg
                st.live_temp_enabled = False
                st.live_temp_hold_optin = False
                st.watch.o["live_temp"] = True
                scr = _ScriptedCursesScreen([ord("o"), ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_ui_tick"):
                    ui._curses_loop(scr, st)
                self.assertFalse(st.live_temp_enabled)
                self.assertFalse(st.live_temp_hold_optin)
                self.assertFalse(st.watch.o["live_temp"])
                self.assertEqual(st.status_msg, want_msg)

        # 3. Live-temp is forced OFF before Stage 5 [R], Stage 5 [A], Stage 6 [B]/[X], Stage 7 [V]
        # Stage 5 [R]
        st_r = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        self.assertTrue(st_r.lock_plan_and_brief(sync_bench=False))
        st_r.live_temp_enabled = True
        st_r.live_temp_hold_optin = True
        st_r.watch.o["live_temp"] = True
        r_states = []
        def _probe_r(*_a, **_kw):
            r_states.append((st_r.live_temp_enabled, st_r.live_temp_hold_optin, st_r.watch.o["live_temp"]))
            return self._fake_ctrl_open()
        scr_r = _ScriptedCursesScreen([ord("r"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", side_effect=_probe_r):
            ui._curses_loop(scr_r, st_r)
        self.assertEqual(r_states, [(False, False, False)])

        # Stage 5 [A]
        st_a = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        self.assertTrue(st_a.lock_plan_and_brief(sync_bench=False))
        st_a.live_temp_enabled = True
        st_a.live_temp_hold_optin = True
        st_a.watch.o["live_temp"] = True
        a_states = []
        def _fake_arm_screen(s):
            a_states.append((s.live_temp_enabled, s.live_temp_hold_optin, s.watch.o["live_temp"]))
            return vb.RC_REFUSED
        scr_a = _ScriptedCursesScreen([ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui.curses, "flushinp"), \
             mock.patch.object(ui.curses, "endwin"), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", return_value="ARM-CHECK"), \
             mock.patch.object(ui, "run_interactive_arm_check_screen", side_effect=_fake_arm_screen):
            ui._curses_loop(scr_a, st_a)
        self.assertEqual(a_states, [(False, False, False)])

        # Stage 6 [B] and [X]
        for key in (ord("b"), ord("x")):
            with self.subTest(stage6_key=chr(key)):
                st_b = self._make_ready_state()
                st_b.stage = 6
                st_b.live_temp_enabled = True
                st_b.live_temp_hold_optin = True
                st_b.watch.o["live_temp"] = True
                b_states = []
                def _fake_burn_screen(s, test_row_only=False):
                    b_states.append((s.live_temp_enabled, s.live_temp_hold_optin, s.watch.o["live_temp"], test_row_only))
                    return vb.RC_REFUSED
                scr_b = _ScriptedCursesScreen([key, ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui.curses, "flushinp"), \
                     mock.patch.object(ui.curses, "endwin"), \
                     mock.patch.object(ui, "_ui_tick"), \
                     mock.patch.object(ui, "run_interactive_burn_screen", side_effect=_fake_burn_screen):
                    ui._curses_loop(scr_b, st_b)
                self.assertEqual(b_states, [(False, False, False, key == ord("x"))])

        # Stage 7 [V]
        st_v = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st_v.lock_plan_and_brief(sync_bench=False))
        st_v.cold_cycled = True
        st_v.cycle_boot_id = "bid-v-lt"
        st_v.live_temp_enabled = True
        st_v.live_temp_hold_optin = True
        st_v.watch.o["live_temp"] = True
        v_states = []
        def _fake_verify(cm, a):
            v_states.append((st_v.live_temp_enabled, st_v.live_temp_hold_optin, st_v.watch.o["live_temp"]))
            return vb.RC_REFUSED
        scr_v = _ScriptedCursesScreen([ord("v"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-v-lt"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify):
            ui._curses_loop(scr_v, st_v)
        self.assertEqual(v_states, [(False, False, False)])

    def test_hunt_adopt_pid_metadata_reuse_boot_id_and_run_ended_rejection(self):
        self._save_profile()
        real_pid = os.getpid()
        real_st = ui._read_proc_starttime(real_pid)
        real_bid = ui._read_local_boot_id()
        self.assertIsInstance(real_st, int)
        self.assertTrue(real_bid)

        # 1. start_hunt writes JSON {"pid", "starttime", "boot_id"} in cimp-ui-launcher.pid
        st_launch = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        class _SelfProc:
            pid = real_pid
            def poll(self):
                return None
        real_popen = subprocess.Popen
        def _fake_popen(cmd, **kw):
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                return _SelfProc()
            return real_popen(cmd, **kw)
        with mock.patch.object(ui.subprocess, "Popen", side_effect=_fake_popen):
            self.assertTrue(st_launch.start_hunt(check_locks=False, check_remote_plan=False))
        pid_path = os.path.join(st_launch.hunt_log_dir, "cimp-ui-launcher.pid")
        self.assertTrue(os.path.isfile(pid_path))
        self.assertEqual(os.stat(pid_path).st_mode & 0o777, 0o600)
        with open(pid_path, encoding="utf-8") as fh:
            written = json.load(fh)
        self.assertEqual(written["pid"], real_pid)
        self.assertEqual(written["starttime"], real_st)
        self.assertEqual(written["boot_id"], real_bid)
        shutil.rmtree(st_launch.hunt_log_dir)

        rdir = os.path.join(self.home, "logs", "aio-slow-20000101T090000")
        os.makedirs(rdir, exist_ok=True)
        rl = os.path.join(rdir, "run.log")
        pidf = os.path.join(rdir, "cimp-ui-launcher.pid")
        good_meta = {"pid": real_pid, "starttime": real_st, "boot_id": real_bid}

        def _reset_run(rl_text="######## RUN slow: test, 2 steps, card t1\n", pid_body=None):
            with open(rl, "w", encoding="utf-8") as fh:
                fh.write(rl_text)
            with open(pidf, "w", encoding="utf-8") as fh:
                if isinstance(pid_body, str):
                    fh.write(pid_body)
                else:
                    json.dump(good_meta if pid_body is None else pid_body, fh)

        # 2. Bare PID rejected
        _reset_run(pid_body="%d\n" % real_pid)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertFalse(st.detect_detached_hunt())
        self.assertIsNone(st.detached_hunt_pid)

        # 3. Mismatched boot_id rejected
        _reset_run(pid_body={"pid": real_pid, "starttime": real_st, "boot_id": "00000000-0000-0000-0000-000000000000"})
        self.assertFalse(st.detect_detached_hunt())
        self.assertIsNone(st.detached_hunt_pid)

        # 4. Mismatched starttime (PID reuse by unrelated process) rejected
        _reset_run(pid_body={"pid": real_pid, "starttime": real_st + 9999, "boot_id": real_bid})
        self.assertFalse(st.detect_detached_hunt())
        self.assertIsNone(st.detached_hunt_pid)

        # 5. run.log recording RUN done or STOP file exit rejected even with matching live PID
        for end_line in (
            "######## RUN slow: test, 2 steps, card t1\n######## RUN done after 1 boots\n",
            "######## RUN slow: test, 2 steps, card t1\n######## RUN stopped: STOP file present after 1 boots\n",
            "######## RUN slow: test, 2 steps, card t1\nSTOP file detected; exiting cleanly\n",
        ):
            _reset_run(rl_text=end_line, pid_body=good_meta)
            st.watch_snap = {}
            self.assertFalse(st.detect_detached_hunt(), end_line)
            self.assertIsNone(st.detached_hunt_pid)

        # 6. watch_snap reporting run_ended / FINISHED / STOPPED (STOP file) rejected even with matching live PID
        _reset_run(pid_body=good_meta)
        for ended_snap in (
            {"run": "aio-slow-20000101T090000", "run_ended": True, "phase": ("IDLE", "")},
            {"run": "aio-slow-20000101T090000", "phase": ("FINISHED", "run finished.")},
            {"run": "aio-slow-20000101T090000", "phase": ("STOPPED", "run stopped by a STOP file")},
        ):
            st.watch_snap = ended_snap
            self.assertFalse(st.detect_detached_hunt(), ended_snap)
            self.assertIsNone(st.detached_hunt_pid)

        # 7. Positive control: matching boot_id + starttime + active run IS adopted,
        #    and mid-session PID reuse (starttime drift) drops detached_hunt_active()
        st.watch_snap = {"run": "aio-slow-20000101T090000", "phase": ("SHOOTING", "firing shot 1")}
        self.assertTrue(st.detect_detached_hunt())
        self.assertEqual(st.detached_hunt_pid, real_pid)
        self.assertTrue(st.detached_hunt_active())
        with mock.patch.object(ui, "_read_proc_starttime", return_value=real_st + 555):
            self.assertFalse(st.detached_hunt_active())
        self.assertIsNone(st.detached_hunt_pid)

    def test_compass_gates_goldilocks_and_labels_earlier_session_hold(self):
        self._save_profile()
        gl_body = tc.BOOT + tc.HOLD.replace(
            "   temp_raw=397\n",
            "   temp_raw=397\n   observed: DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n",
            1,
        )
        old_dir = os.path.join(self.home, "logs", "aio-slow-earlier")
        os.makedirs(old_dir, exist_ok=True)
        rl = os.path.join(old_dir, "run.log")
        bl = os.path.join(old_dir, "boot-01.log")
        with open(rl, "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: earlier, 1 steps, card t1\n")
        with open(bl, "w", encoding="utf-8") as fh:
            fh.write(gl_body)
        old_t = time.time() - 3600.0
        os.utime(rl, (old_t, old_t))
        os.utime(bl, (old_t, old_t))

        # Fresh UI session started AFTER old_dir hold
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        ws = st.refresh_watch(poll_live=False)
        self.assertEqual((ws.get("phase") or ("", ""))[0], "HOLD")
        self.assertFalse(st.goldilocks_seen)
        self.assertFalse(ui.is_goldilocks_hold(ws, run_dir=old_dir, session_start_t=st.session_start_t))

        # Direct classify_compass_bucket check (with explicit run_dir AND with empty run_dir via watch boots)
        for rarg in (old_dir, ""):
            b, badge, _fr = ui.classify_compass_bucket(ws, run_dir=rarg, session_start_t=st.session_start_t)
            self.assertEqual(b, "stale_hold", rarg)
            self.assertEqual(badge, "HOLD (earlier/other run, not verified)")
            self.assertNotIn("GOLDILOCKS HIT", badge)
            self.assertNotIn("Non-Goldilocks", badge)

        # _draw_stage4 passes session_start_t and renders distinct earlier-run label (NEVER GOLDILOCKS HIT)
        scr = _AttrStubScreen(36, 120)
        ui._draw_stage4(scr, st, self._distinct_col(), 3, 32)
        joined4 = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("HOLD (earlier/other run, not verified)", joined4)
        self.assertIn("hold from before this UI session", joined4)
        self.assertNotIn("GOLDILOCKS HIT", joined4)

        # Stage 4 NEXT guidance shows earlier-session guidance, NOT "Non-Goldilocks"
        nxt_txt, _nxt_col = ui._next_step_text(st)
        self.assertIn("Hold from earlier: [V], then [R] checks it. Or [G], type DISCARD HOLD.", nxt_txt)
        self.assertNotIn("Non-Goldilocks", nxt_txt)

        # Stage 5: only a card reading may say that the hold is gone, never a link error or a busy lock
        st.stage = 5
        with mock.patch.object(st, "preburn_ready_for_stage6", return_value=(False, "x")):
            st.ctrl_status = {"ok": False, "rc": vb.RC_WINDOW, "window_open": False, "error": "",
                              "output": "DSOV_STATUS      0x00000001\nwindow: closed: DSOV=0x1 (want 0: inside the window)"}
            self.assertIn("this hold is gone. Press [7] then [C]", ui._next_step_text(st)[0])
            st.ctrl_status_t = old_t + 60  # read after the hold
            self.assertIn("this hold is gone. Press [7] then [C]", ui._next_step_text(st)[0])
            st.ctrl_status_t = old_t - 60  # a hunt in another window held since this reading
            self.assertIn("older than the hold on the bench. Press [R]", ui._next_step_text(st)[0])
            with mock.patch.object(st, "has_active_hold", return_value=False):
                self.assertIn("this card has no hold. Press [4]", ui._next_step_text(st)[0])
                st.last_hunt_summary = "rc=3 | " + ui._explain_hunt_exit(3, "connection to the bench was lost (ssh exit 255)")
                self.assertIn("may still be hunting: press [R] again", ui._next_step_text(st)[0])
                st.last_hunt_summary = ""
            # a held card that stops answering (a bumped probe): name the way out, but never from a reading before the hold
            closed = st.ctrl_status
            st.ctrl_status = dict(closed, output="STOP: register 0x820000 reads 0xffffffff: controller poisoned or BAR0 dead. Nothing else will be read; cold-boot the card")
            self.assertIn("older than the hold on the bench. Press [R]", ui._next_step_text(st)[0])
            st.ctrl_status_t = old_t + 60
            self.assertIn("any hold is lost. Press [7] then [C]", ui._next_step_text(st)[0])
            st.ctrl_status = closed
            for err in ("could not read remote bench_id over SSH (No route to host)", "controller bench lock busy"):
                st.ctrl_status = {"ok": False, "rc": vb.RC_REFUSED, "window_open": False, "error": err, "output": ""}
                self.assertNotIn("gone", ui._next_step_text(st)[0])

        # Non-HOLD phase with GOLDILOCKS shot must NEVER return GOLDILOCKS HIT
        non_hold_ws = {
            "phase": ("FINISHED", "run finished."),
            "shots": [{"key": "GOLDILOCKS", "frame": ("0x0", "0x55", "0xffffffff")}],
        }
        b_nh, badge_nh, _ = ui.classify_compass_bucket(non_hold_ws)
        self.assertNotEqual(b_nh, "goldilocks")
        self.assertNotIn("GOLDILOCKS HIT", badge_nh)

    def test_rc2_still_armed_banner_and_burn_note(self):
        st = self._make_ready_state()
        buf = io.StringIO()
        def _fake_armed_abort(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-abort-rc2", "burn")
            return vb.RC_ABORTED
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_armed_abort), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-abort-rc2"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc, vb.RC_ABORTED)
        out = buf.getvalue()
        self.assertIn(
            "CONSERVATIVE ARMED HOLD: treat the controller as armed until [C] cold-cycles the bench (do not touch the card).",
            out,
        )
        self.assertNotIn("THE CONTROLLER IS STILL ARMED", out)
        self.assertIn("CONSERVATIVE ARMED HOLD", st.burn_note)

    def test_stage2_update_requires_exact_word(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)

        # Reject "y", "Y", "yes", "YES", "update", and empty string
        wrong_answers = ["y", "Y", "yes", "YES", "update", ""]
        scr_bad = _ScriptedCursesScreen([10] * len(wrong_answers) + [ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_diff_card_identity_safe", return_value=["smc: old -> new"]), \
             mock.patch.object(ui, "_prompt_line", side_effect=wrong_answers), \
             mock.patch.object(st, "lock_plan_and_brief", return_value=True) as m_lock:
            ui._curses_loop(scr_bad, st)
        self.assertEqual(m_lock.call_count, 0)
        self.assertEqual(st.stage, 2)

        # Accept ONLY exact "UPDATE"
        scr_ok = _ScriptedCursesScreen([10, ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_diff_card_identity_safe", return_value=["smc: old -> new"]), \
             mock.patch.object(ui, "_prompt_line", return_value="UPDATE"), \
             mock.patch.object(st, "lock_plan_and_brief", return_value=True) as m_lock2:
            ui._curses_loop(scr_ok, st)
        self.assertEqual(m_lock2.call_count, 1)
        self.assertEqual(st.stage, 3)

    def test_ui_last_burn_card_scoped_no_armcheck_overwrite_and_dim_display(self):
        self._save_profile(card="t1")
        lb_path = ui._last_burn_path(cimp_mod, "default")

        # 1. arm-check when ui-last-burn.json is absent MUST NOT create it
        st_arm0 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st_arm0.lock_plan_and_brief(sync_bench=False))
        def _arm_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-arm-0", "arm-check")
            return vb.RC_OK
        with mock.patch.object(cb, "cmd_arm_check", side_effect=_arm_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-arm-0"), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_arm_check_screen(st_arm0), vb.RC_OK)
        self.assertFalse(os.path.exists(lb_path))

        # 2. Actual burn writes {"card", "kind": "burn", "rc", "note", "ts"}
        st_burn = self._make_ready_state(card_label="t1")
        buf = io.StringIO()
        def _burn_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-burn-ok", "burn")
            return vb.RC_OK
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_burn_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-burn-ok"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st_burn, test_row_only=False), vb.RC_OK)
        with open(lb_path, encoding="utf-8") as fh:
            saved = json.load(fh)
        self.assertEqual(saved["card"], "t1")
        self.assertEqual(saved["kind"], "burn")
        self.assertEqual(saved["rc"], vb.RC_OK)
        self.assertIn("BURN COMPLETE", saved["note"])
        self.assertIsInstance(saved["ts"], int)

        # 3. Subsequent arm-check MUST NOT overwrite existing ui-last-burn.json
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_arm1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st_arm1.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "cmd_arm_check", side_effect=_arm_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-arm-1"), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_arm_check_screen(st_arm1), vb.RC_OK)
        with open(lb_path, encoding="utf-8") as fh:
            after_arm = json.load(fh)
        self.assertEqual(after_arm, saved)

        # 4. Matching card loads on startup and renders in col["dim"] prefixed with "Earlier session (t1): "
        cb.clear_burnstate(cimp_mod, "default", "t1")
        col = self._distinct_col()
        st_t1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        self.assertEqual(st_t1.persisted_burn_rc, vb.RC_OK)
        self.assertIn("BURN COMPLETE", st_t1.persisted_burn_note)
        scr1 = _AttrStubScreen(36, 120)
        ui._draw_stage1(scr1, st_t1, col, 3, 32)
        earlier_lines1 = [(t, a) for _, _, t, a in scr1.drawn_attrs if "Earlier session (t1):" in t]
        self.assertTrue(earlier_lines1, scr1.drawn_attrs)
        for _txt, attr in earlier_lines1:
            self.assertEqual(attr, col["dim"])

        # Stage 6 also renders persisted earlier-session burn in col["dim"] with card tag (never bright green)
        scr6 = _AttrStubScreen(36, 120)
        ui._draw_stage6_launcher(scr6, st_t1, col, 3, 32)
        earlier_lines6 = [(t, a) for _, _, t, a in scr6.drawn_attrs if "Earlier session (t1):" in t]
        self.assertTrue(earlier_lines6, scr6.drawn_attrs)
        for _txt, attr in earlier_lines6:
            self.assertEqual(attr, col["dim"])
            self.assertNotEqual(attr, col["green"])

        # 5. Different card ("t2") ignores t1's ui-last-burn.json and draws nothing
        st_t2 = ui.UIState(cimp_mod, "default", card_label="t2", snap_path=self.snap_copy, start_stage=1)
        self.assertEqual(st_t2.persisted_burn_note, "")
        self.assertIsNone(st_t2.persisted_burn_rc)
        scr_t2 = _AttrStubScreen(36, 120)
        ui._draw_stage1(scr_t2, st_t2, col, 3, 32)
        self.assertFalse(any("Earlier session" in t or "BURN COMPLETE" in t for _, _, t in scr_t2.drawn))

        # 6. Non-burn kind is ignored on startup
        cp._write_private_bytes(
            lb_path,
            json.dumps({"card": "t1", "kind": "arm-check", "rc": 0, "note": "arm-check PASS", "ts": 1}).encode("utf-8"),
            mode=0o600,
        )
        st_nb = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        self.assertEqual(st_nb.persisted_burn_note, "")
        self.assertIsNone(st_nb.persisted_burn_rc)

    def test_boot_id_armcheck_reset_armed_quit_exact_and_prompt_timeout(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")

        # arm_check_ok resets to None when boot_id changes (stays set on same/empty boot_id)
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st._note_boot_id("bid-m5-a")
        st.arm_check_ok = True
        st._note_boot_id("bid-m5-a")
        self.assertIs(st.arm_check_ok, True)
        st._note_boot_id("")
        self.assertIs(st.arm_check_ok, True)
        st._note_boot_id("bid-m5-b")
        self.assertIsNone(st.arm_check_ok)
        st.arm_check_ok = False
        st._note_boot_id("bid-m5-c")
        self.assertIsNone(st.arm_check_ok)

        # [Q] while armed requires exact "QUIT" (wrong input cancels quit, exact "QUIT" exits)
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-m6-armed", "burn")
        st_q = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        self.assertTrue(st_q._armed_or_cold_cycle_required())

        class _RealWinStub(_ScriptedCursesScreen):
            def subwin(self, *_a, **_kw):
                return self
            def getch(self):
                if not self._keys:
                    raise AssertionError("curses loop did not exit on exact QUIT")
                return self._keys.pop(0)

        scr_q = _RealWinStub([ord("q"), ord("q"), ord("q"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=["", "YES", "quit", "QUIT"]) as m_pr:
            rc_q = ui._curses_loop(scr_q, st_q)
        self.assertEqual(rc_q, 0)
        self.assertEqual(m_pr.call_count, 4)
        self.assertEqual(scr_q._keys, [])

        # _prompt_line explicitly calls scr.timeout(-1) before reading and scr.timeout(1000) in finally
        class _TimeoutRecordingScreen:
            def __init__(self, keys, raise_exc=None):
                self._keys = list(keys)
                self._raise_exc = raise_exc
                self.events = []
            def getmaxyx(self):
                return (36, 120)
            def timeout(self, ms):
                self.events.append(("timeout", ms))
            def keypad(self, _flag):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def move(self, *_a, **_kw):
                pass
            def refresh(self):
                pass
            def getch(self):
                self.events.append(("getch", None))
                if self._raise_exc is not None:
                    raise self._raise_exc
                return self._keys.pop(0)

        scr_t1 = _TimeoutRecordingScreen([ord("H"), ord("U"), ord("N"), ord("T"), 10])
        with mock.patch.object(ui.curses, "flushinp"), \
             mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "curs_set"):
            got = ui._prompt_line(scr_t1, "Type HUNT", "")
        self.assertEqual(got, "HUNT")
        first_getch_idx = next(i for i, ev in enumerate(scr_t1.events) if ev[0] == "getch")
        self.assertIn(("timeout", -1), scr_t1.events[:first_getch_idx])
        self.assertEqual(scr_t1.events[-1], ("timeout", 1000))

        # Verify timeout(1000) still runs in finally on KeyboardInterrupt / curses.error
        for exc in (KeyboardInterrupt(), ui.curses.error("boom")):
            scr_te = _TimeoutRecordingScreen([], raise_exc=exc)
            with mock.patch.object(ui.curses, "flushinp"), \
                 mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "curs_set"):
                got_e = ui._prompt_line(scr_te, "Confirm", "")
            self.assertEqual(got_e, "")
            self.assertEqual(scr_te.events[0], ("timeout", -1))
            self.assertEqual(scr_te.events[-1], ("timeout", 1000))


class TestVerifyOwedSuspectAndStage7Gates(_EnvIsolatedTestCase):
    def _save_profile(self, **extra):
        prof = {
            "bench_host": "198.51.100.10",
            "bench_mac": "00:00:5e:dd:ee:01",
            "power": "ipmi",
            "offwait": 45,
            "log_dir": os.path.join(self.home, "logs"),
            "card": "t1",
        }
        prof.update(extra)
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": prof},
        })

    def _col(self):
        return {
            "hdr": 1, "bar": 2, "title": 3, "dim": 4, "green": 5,
            "yellow": 6, "red": 7, "cyan": 8, "magenta": 9, "sel": 10,
        }

    def _fake_ctrl_open(self):
        return {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }

    def _make_ready_state(self, card_label="t1"):
        self._save_profile(card=card_label)
        cb.clear_burnstate(cimp_mod, "default", card_label)
        st = ui.UIState(cimp_mod, "default", card_label=card_label, snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])
        return st

    def test_verify_owed_across_cycle_restart_and_suspect_modal(self):
        st = self._make_ready_state()

        # 1. Burn exits rc=3 (fault) after arming -> persists verify_required
        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-burn-owed", "burn")
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-burn-owed"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertEqual(st.last_burn_rc_for_verify, vb.RC_FAULT)
        vr1 = cp.get_verify_required(cimp_mod, "default", "t1")
        self.assertIsInstance(vr1, dict)
        self.assertEqual(vr1["rc"], vb.RC_FAULT)
        self.assertEqual(vr1["burn_boot_id"], "bid-burn-owed")

        # 2. Verified [C] clears armed/require_cold_cycle/window_consumed but PRESERVES verify_required
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-burn-owed", "bid-cycled-owed"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertTrue(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "bid-cycled-owed")
        self.assertFalse(st.require_cold_cycle)
        self.assertFalse(st.window_consumed)
        self.assertEqual(st.burn_boot_id, "")
        self.assertTrue(st._verify_owed())
        self.assertEqual(st.last_burn_rc_for_verify, vb.RC_FAULT)

        # Stage 7 NEXT points directly to [V] Capture cold post-burn snap & verify
        st.stage = 7
        nxt7, _col7 = ui._next_step_text(st)
        self.assertIn("[V]", nxt7)
        self.assertIn("cold post-burn snap", nxt7.lower())

        def _assert_all_actions_refused_verify_owed(state_obj):
            with mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not hunt")), \
                 mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
                 mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("must not arm-check")), \
                 mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must not burn")), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdout, "isatty", return_value=True):
                # Stage 4 [G]
                self.assertFalse(state_obj.start_hunt(check_locks=False, check_remote_plan=False))
                self.assertIn("cold verify owed", state_obj.status_msg.lower())
                # Stage 5 [R]
                self.assertFalse(state_obj.run_preburn_verification())
                self.assertIn("cold verify owed", state_obj.status_msg.lower())
                # Stage 5 [A]
                self.assertEqual(ui.run_interactive_arm_check_screen(state_obj), vb.RC_REFUSED)
                self.assertIn("cold verify owed", state_obj.status_msg.lower())
                # Stage 6 [B] / [X]
                ready6, why6 = state_obj.preburn_ready_for_stage6()
                self.assertFalse(ready6)
                self.assertIn("cold verify owed", why6.lower())
                self.assertEqual(ui.run_interactive_burn_screen(state_obj, test_row_only=False), vb.RC_REFUSED)
                self.assertIn("cold verify owed", state_obj.status_msg.lower())
                self.assertEqual(ui.run_interactive_burn_screen(state_obj, test_row_only=True), vb.RC_REFUSED)
                self.assertIn("cold verify owed", state_obj.status_msg.lower())

        # 3. Before restart: [G], [R], [A], [B], [X] ALL refuse with "cold verify owed"
        _assert_all_actions_refused_verify_owed(st)

        # 4. Restart a fresh UIState: verify_required + cold_cycled + last_burn_rc survive and still refuse
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st.plan_path, start_stage=7)
        self.assertTrue(st2._verify_owed())
        self.assertEqual(st2.last_burn_rc_for_verify, vb.RC_FAULT)
        self.assertTrue(st2.cold_cycled)
        self.assertEqual(st2.cycle_boot_id, "bid-cycled-owed")
        _assert_all_actions_refused_verify_owed(st2)

        # 5. [V] with DSOV=0 must NOT clear verify_required
        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            after_obj = json.load(fh)

        def _fake_verify_dsov0(cm, a):
            bad = dict(after_obj)
            bad["regs"] = dict(after_obj["regs"], DSOV="0x00000000")
            cp._write_private_bytes(a.after, json.dumps(bad).encode("utf-8"), mode=0o600)
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cycled-owed"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_dsov0):
            self.assertFalse(st2.run_cold_verify_capture())
        self.assertTrue(st2._verify_owed())

        # 6. [V] with cold DSOV=1, new boot_id, matching SHAs, rc=6 clears verify_required
        def _fake_verify_partial(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode("utf-8"), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cycled-owed"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_partial):
            self.assertFalse(st2.run_cold_verify_capture())
        self.assertEqual(st2.verify_rc, vb.RC_PARTIAL)
        self.assertFalse(st2._verify_owed())
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))

        # 7. After rc=3 verify clears verify_required, persisted SUSPECT blocks Stage 5 [R] (not verify_owed)
        self.assertIn("PARTIAL AFTER FAULT", st2.status_msg)
        self.assertTrue(st2._is_suspect())
        self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "t1"))
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("suspect must block [R]")):
            self.assertFalse(st2.run_preburn_verification())
            self.assertIn("suspect", st2.status_msg.lower())
            self.assertNotIn("cold verify owed", st2.status_msg.lower())

        # 8. Stage 7 [U] after rc=3 PARTIAL refuses without SUSPECT, rejects non-exact words, accepts exact SUSPECT
        self.assertFalse(st2.use_verified_postburn_snapshot())
        self.assertIn("SUSPECT", st2.status_msg)
        st2.stage = 7
        wrong_words = ["", "yes", "suspect", "Suspect", "CONFIRM"]
        scr_bad = _ScriptedCursesScreen([ord("u")] * len(wrong_words) + [ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=wrong_words) as m_pr_bad:
            ui._curses_loop(scr_bad, st2)
        self.assertEqual(m_pr_bad.call_count, len(wrong_words))
        self.assertEqual(st2.stage, 7)

        scr_ok = _ScriptedCursesScreen([ord("u"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", return_value="SUSPECT") as m_pr_ok:
            ui._curses_loop(scr_ok, st2)
        self.assertEqual(m_pr_ok.call_count, 1)
        self.assertEqual(st2.stage, 2)
        self.assertFalse(st2._is_suspect())
        self.assertIsNone(cp.get_suspect(cimp_mod, "default", "t1"))

        # 9. Positive control: after clean rc=2 PARTIAL, Stage 7 [U] proceeds without SUSPECT prompt
        st_clean = self._make_ready_state()
        st_clean.stage = 7
        st_clean.cold_cycled = True
        st_clean.cycle_boot_id = "bid-clean-2"
        st_clean.last_burn_rc_for_verify = vb.RC_ABORTED
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-clean-2"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_partial):
            st_clean.run_cold_verify_capture()
        scr_clean = _ScriptedCursesScreen([ord("u"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("clean partial must not prompt SUSPECT")):
            ui._curses_loop(scr_clean, st_clean)
        self.assertEqual(st_clean.stage, 2)

    def test_partial_banner_and_next_driven_by_last_burn_rc(self):
        self._save_profile()
        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            after_obj = json.load(fh)

        def _fake_partial(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode("utf-8"), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        # Fault/signal/unknown rcs: PARTIAL AFTER FAULT, NEVER "NO FAULT"
        for bad_rc, want_rc_lbl in ((vb.RC_FAULT, "3"), (255, "255"), (130, "130"), (None, "unknown")):
            with self.subTest(bad_rc=bad_rc):
                st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
                self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
                st.cold_cycled = True
                st.cycle_boot_id = "bid-p-bad"
                st.last_burn_rc_for_verify = bad_rc
                with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-p-bad"), \
                     mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial):
                    st.run_cold_verify_capture()
                self.assertIn("[PARTIAL AFTER FAULT (rc=%s)]" % want_rc_lbl, st.status_msg)
                self.assertNotIn("no fault", st.status_msg.lower())
                scr = _StubScreen(36, 120)
                ui._draw_stage7(scr, st, self._col(), 3, 32)
                joined = " ".join(t for _, _, t in scr.drawn)
                self.assertIn("[PARTIAL AFTER FAULT (rc=%s)]" % want_rc_lbl, joined)
                self.assertIn("card suspect", joined.lower())
                self.assertNotIn("NO FAULT", joined)
                self.assertNotIn("burn the rest", joined.lower())
                nxt, nxt_col = ui._next_step_text(st)
                self.assertIn("PARTIAL AFTER FAULT", nxt)
                self.assertEqual(nxt_col, "red")
                self.assertNotIn("no fault", nxt.lower())

        # Clean rc=2: shows NO FAULT and normal [U] steps
        st_ok = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st_ok.lock_plan_and_brief(sync_bench=False))
        st_ok.cold_cycled = True
        st_ok.cycle_boot_id = "bid-p-ok"
        st_ok.last_burn_rc_for_verify = vb.RC_ABORTED
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-p-ok"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial):
            st_ok.run_cold_verify_capture()
        self.assertIn("no fault", st_ok.status_msg.lower())
        self.assertNotIn("PARTIAL AFTER FAULT", st_ok.status_msg)
        scr_ok = _StubScreen(36, 120)
        ui._draw_stage7(scr_ok, st_ok, self._col(), 3, 32)
        joined_ok = " ".join(t for _, _, t in scr_ok.drawn)
        self.assertIn("[PARTIAL] 2 of 15 rows cleanly burned & verified (NO FAULT)", joined_ok)
        self.assertNotIn("PARTIAL AFTER FAULT", joined_ok)
        nxt_ok, _ = ui._next_step_text(st_ok)
        self.assertIn("no fault", nxt_ok.lower())

    def test_clear_verify_receipt_on_load_plan_arm_and_burn(self):
        def _seed_complete(s):
            s.verify_rc = vb.RC_OK
            s.verify_output = ["OK: all targets matched"]
            s.after_snap_path = self.snap_copy
            s.after_info = cp.inspect_snapshot(self.snap_copy)
            s.done_stages.add(7)

        def _assert_cleared(s):
            self.assertIsNone(s.verify_rc)
            self.assertEqual(s.verify_output, [])
            self.assertEqual(s.after_snap_path, "")
            self.assertIsNone(s.after_info)
            self.assertNotIn(7, s.done_stages)

        # 1. load_snapshot
        st1 = self._make_ready_state()
        _seed_complete(st1)
        self.assertTrue(st1.load_snapshot(self.snap_copy))
        _assert_cleared(st1)

        # 2. lock_plan_and_brief
        st2 = self._make_ready_state()
        _seed_complete(st2)
        self.assertTrue(st2.lock_plan_and_brief(sync_bench=False))
        _assert_cleared(st2)

        # 3. run_interactive_arm_check_screen
        st3 = self._make_ready_state()
        _seed_complete(st3)
        with mock.patch.object(cb, "cmd_arm_check", return_value=vb.RC_OK), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ac-clr"), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_arm_check_screen(st3)
        _assert_cleared(st3)

        # 4. run_interactive_burn_screen clears stale [COMPLETE] before and after cmd_run
        st4 = self._make_ready_state()
        _seed_complete(st4)
        seen_during_burn = []

        def _fake_burn(cm, _args):
            seen_during_burn.append((st4.verify_rc, 7 in st4.done_stages))
            return vb.RC_ABORTED

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-burn-clr"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_burn_screen(st4, test_row_only=False)
        self.assertEqual(seen_during_burn, [(None, False)])
        _assert_cleared(st4)
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st4, self._col(), 3, 32)
        self.assertFalse(any("[COMPLETE]" in t for _, _, t in scr7.drawn))

    def test_rewrite_still_armed_on_cycle_and_clear_on_complete_u_and_new_plan(self):
        st = self._make_ready_state()
        lb_path = ui._last_burn_path(cimp_mod, "default")

        # 1. rc=2 armed sets STILL ARMED in burn_note and ui-last-burn.json
        def _fake_rc2(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-arm-57-4", "burn")
            return vb.RC_ABORTED

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_rc2), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-arm-57-4"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertIn("CONSERVATIVE ARMED HOLD", st.burn_note)
        with open(lb_path, encoding="utf-8") as fh:
            self.assertIn("CONSERVATIVE ARMED HOLD", json.load(fh)["note"])

        # 2. Verified [C] rewrites burn_note AND ui-last-burn.json without "STILL ARMED"
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-arm-57-4", "bid-cyc-57-4"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertNotIn("STILL ARMED", st.burn_note)
        self.assertIn("Earlier burn (rc=2)", st.burn_note)
        self.assertIn("Stage 7 [V]", st.burn_note)
        with open(lb_path, encoding="utf-8") as fh:
            after_c = json.load(fh)
        self.assertNotIn("STILL ARMED", after_c["note"])
        self.assertIn("Earlier burn (rc=2)", after_c["note"])

        # 3. Verify COMPLETE clears burn_note and ui-last-burn.json
        def _fake_complete(cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            return vb.RC_OK

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cyc-57-4"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_complete):
            self.assertTrue(st.run_cold_verify_capture())
        self.assertEqual(st.burn_note, "")
        self.assertEqual(st.persisted_burn_note, "")
        self.assertFalse(os.path.exists(lb_path))

        # 4. lock_plan_and_brief with a new plan clears stale armed text
        st.burn_note = "STOPPED CLEANLY (rc=2, STILL ARMED)"
        st._save_last_burn()
        self.assertTrue(os.path.isfile(lb_path))
        st.groups["pcie"] = False
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        self.assertEqual(st.burn_note, "")
        self.assertFalse(os.path.exists(lb_path))

    def test_livetemp_idle_to_hold_zero_poll_and_permanent_off(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")
        rdir = os.path.join(self.home, "logs", "aio-foreign-hold")
        os.makedirs(rdir, exist_ok=True)
        with open(os.path.join(rdir, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: foreign, 1 steps, card t1\n")

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st.live_temp_enabled = True
        st.live_temp_hold_optin = True
        st.last_hunt_rc = None
        st.watch_snap = {"phase": ("IDLE", "idle")}
        st._init_watch()
        self.assertNotIn("HOLD", st.watch.IDLE_POLL_PHASES)
        self.assertNotIn("HOLD", st.watch.o.get("live_temp_phases", ()))

        # Foreign hunt writes GOLDILOCKS HELD log while UI transitions IDLE -> HOLD
        with open(os.path.join(rdir, "boot-01.log"), "w", encoding="utf-8") as fh:
            fh.write(tc.BOOT + tc.HOLD)

        with mock.patch.object(st.watch, "poll_live_temp", side_effect=AssertionError("must never poll Pico on HOLD")):
            ui._ui_tick(st, poll_live=True)

        self.assertFalse(st.live_temp_enabled)
        self.assertFalse(st.live_temp_hold_optin)
        self.assertFalse(st.watch.o["live_temp"])
        self.assertTrue(
            any("Live temp turned OFF on HOLD (avoids Pico lock contention)." in ln for ln in st.activity),
            st.activity,
        )

        # Even if phase later returns to IDLE, live_temp stays permanently OFF (never auto-resumes)
        with mock.patch.object(st.watch, "snapshot", return_value={"phase": ("IDLE", "idle"), "shots": []}):
            st.refresh_watch(poll_live=True)
        self.assertFalse(st.live_temp_enabled)
        self.assertFalse(st.watch.o["live_temp"])

    def test_hbm_export_defaults_to_gib_now_and_shows_source(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)
        # synth-snap.json has gib_now=64, gib_ceiling=80 -> MUST default to 64.0 (gib_now)
        self.assertEqual(st.info["summary"]["gib_now"], 64)
        self.assertEqual(st.info["summary"]["gib_ceiling"], 80)
        self.assertEqual(st.hbm_vram_gib, 64.0)

        scr = _OverlayStubScreen(h=36, w=120)
        ui._draw_hbm_overlay(scr, st, self._col())
        rendered = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("VRAM:64->80GiB", rendered)
        self.assertIn("VRAM bound: 64 GiB", rendered)
        self.assertIn("gib_now", rendered)
        self.assertIn("unlockable to 80 GiB (+16 GiB)", rendered)

        # Manual toggle switches to 80 GiB and shows manual override
        self.assertEqual(st.hbm_toggle_vram_gib(), 80.0)
        ui._draw_hbm_overlay(scr, st, self._col())
        rendered2 = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("VRAM bound: 80 GiB", rendered2)
        self.assertIn("manual override", rendered2)

        # Snapshot with gib_now=80 sets hbm_vram_gib == 80.0 automatically
        snap80_path = self._make_80g_snapshot()
        st80 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=snap80_path, start_stage=2)
        self.assertEqual(st80.info["summary"]["gib_now"], 80)
        self.assertEqual(st80.hbm_vram_gib, 80.0)

    def test_auto_profile_and_auto_card_identification_by_silicon_die_id(self):
        """Omitting --profile selects the sole configured profile; omitting --card auto-identifies
        known cards by hardware Die ID (rows 8..15 SHA-256) and auto-mints die_<8hex> for new silicon
        without clobbering existing cards, while respecting explicit --card."""
        from pathlib import Path
        # 1. pick_profile auto-selects sole profile even when default_profile is unset/stale
        self._save_profile()
        cfg = cimp_mod.load_file()
        cfg["profiles"] = {"bench1": dict(cfg["profiles"]["default"])}
        cfg["default_profile"] = ""
        cimp_mod.save_file(cfg)
        with mock.patch.dict(os.environ, {"CIMP_PROFILE": ""}, clear=False):
            self.assertEqual(cimp_mod.pick_profile(None), "bench1")
            self.assertEqual(cimp_mod.pick_profile("explicit_p"), "explicit_p")

        # 2. Auto-match existing card by die_dump SHA-256 and auto-mint die_<8hex> for brand-new silicon
        self._save_profile()
        plans_dir = ui._profile_plans_dir(cimp_mod, "default")
        os.makedirs(plans_dir, exist_ok=True)
        base_snap = json.loads(Path(self.snap_copy).read_text(encoding="utf-8"))

        def _make_snap_with_die(path: Path, seed_word: int) -> str:
            d = json.loads(json.dumps(base_snap))
            rows = list(d["rows"])
            for idx in range(8, 16):
                rows[idx] = "0x%08x" % (seed_word + idx)
            d["rows"] = rows
            path.write_text(json.dumps(d), encoding="utf-8")
            return ui._snapshot_die_id_sha256(str(path))

        snap_a1 = Path(plans_dir) / "a1-cold.json"
        snap_a9 = Path(plans_dir) / "a9-cold.json"
        die_a1 = _make_snap_with_die(snap_a1, 0x11110000)
        die_a9 = _make_snap_with_die(snap_a9, 0x99990000)
        self.assertNotEqual(die_a1, die_a9)

        cfg = cimp_mod.load_file()
        cfg["profiles"]["default"]["card"] = "a1"
        cfg["profiles"]["default"]["cards"] = {
            "a1": {"tag": "card a1", "plan_local": plans_dir, "die_dump": snap_a1.name},
            "a9": {"tag": "card a9", "plan_local": plans_dir, "die_dump": snap_a9.name},
        }
        cimp_mod.save_file(cfg)

        # 2a. No --card given -> starts at default a1; seated GPU with a9 die auto-switches to a9
        st = ui.UIState(cimp_mod, "default", card_label="")
        self.assertEqual(st.card_label, "a1")
        self.assertFalse(st._explicit_card_label)
        lbl_m, why_m = st._resolve_card_label_from_die(die_a9)
        self.assertEqual((lbl_m, why_m), ("a9", "matched"))

        # 2b. Brand-new GPU die (not a1 or a9) -> auto-mints die_<8hex>, never overwrites a1
        snap_new = Path(plans_dir) / "a1-cold-20261206T111111.json"
        die_new = _make_snap_with_die(snap_new, 0xAAAA0000)
        lbl_n, why_n = st._resolve_card_label_from_die(die_new)
        self.assertEqual(why_n, "minted")
        self.assertEqual(lbl_n, "die_" + die_new[:8])
        renamed = st._switch_active_card_label(lbl_n, rename_snap_path=str(snap_new))
        self.assertEqual(st.card_label, "die_" + die_new[:8])
        self.assertTrue(os.path.basename(renamed).startswith("die_" + die_new[:8] + "-"))
        self.assertTrue(os.path.isfile(renamed))
        self.assertFalse(st.plan_already_completed)
        self.assertEqual(st.after_snap_path, "")
        self.assertIsNone(st.hbm_topo_report)

        # 2b-ii. hbm_load_topo prefers verified postburn 80 GiB snapshot and updates hbm_vram_gib
        snap80_pb_p = Path(plans_dir) / "a1-postburn-80g.json"
        d80 = json.loads(json.dumps(base_snap))
        d80["regs"]["FBP_DISABLE"] = "0x00000024"
        d80["regs"]["FBP_DEFECTIVE"] = "0x00000024"
        d80["regs"]["FBP_STATUS"] = "0x00000024"
        snap80_pb_p.write_text(json.dumps(d80), encoding="utf-8")
        snap80_pb = str(snap80_pb_p)
        st_pb = ui.UIState(cimp_mod, "default", card_label="a1", snap_path=str(snap_a1))
        self.assertEqual(st_pb.hbm_vram_gib, 64.0)
        st_pb.verify_rc = 0
        st_pb.after_snap_path = snap80_pb
        self.assertTrue(st_pb.hbm_load_topo())
        self.assertEqual(st_pb.hbm_vram_gib, 80.0)
        self.assertEqual(st_pb.hbm_topo_report["summary"]["active_gib"], 80)

        # 2c. Explicit --card a10 is preserved (never silently overridden)
        st_exp = ui.UIState(cimp_mod, "default", card_label="a10")
        self.assertTrue(st_exp._explicit_card_label)
        lbl_e, why_e = st_exp._resolve_card_label_from_die(die_a9)
        self.assertEqual(lbl_e, "a10")
        self.assertEqual(why_e, "explicit_matches:a9")

        # 3. capture_live_snapshot MUST refuse a post-nvidia dirty RECONFIG_OVERRIDE=0xff snapshot
        dirty_snap = Path(plans_dir) / "a10-cold-dirty.json"
        dirty_d = json.loads(json.dumps(base_snap))
        dirty_d.setdefault("per_gpc", {})["reconfig_override"] = ["0xff"] * 8
        dirty_snap.write_text(json.dumps(dirty_d), encoding="utf-8")
        self.assertEqual(len(ui._snapshot_dirty_reconfig_override(str(dirty_snap))), 8)
        self.assertEqual(ui._snapshot_dirty_reconfig_override(str(snap_a1)), [])

        st_d = ui.UIState(cimp_mod, "default", card_label="a1", snap_path=str(snap_a1))
        with mock.patch.object(st_d, "_check_local_bench_preflight", return_value=(True, "")), \
             mock.patch.object(st_d, "_controller_lock_busy", return_value=False), \
             mock.patch.object(st_d, "_check_partial_pending_not_owed", return_value=(True, "")), \
             mock.patch.object(st_d, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st_d.eff, "live_macs": []})), \
             mock.patch.object(st_d, "_check_persisted_boot_unconsumed", return_value=(True, "")), \
             mock.patch.object(cp, "capture_cold_snapshot", return_value=str(dirty_snap)), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-dirty"), \
             mock.patch.object(cp, "record_fresh_cold_capture", side_effect=AssertionError("must not record dirty snapshot")):
            self.assertFalse(st_d.capture_live_snapshot(ext=True))
            self.assertIn("RECONFIG_OVERRIDE", st_d.status_msg)
            self.assertEqual(st_d.snap_path, str(snap_a1), "previous clean snapshot must stay intact")
            self.assertTrue(Path(str(dirty_snap) + ".dirty-post-driver").is_file())

        # 4. AST-audit every _call_prompt() call in cimp_ui.py against its real signature (catches stray col=col etc.)
        import ast as _ast
        import inspect as _inspect
        sig_params = set(_inspect.signature(ui._call_prompt).parameters.keys())
        ui_src = Path(ui.__file__).read_text(encoding="utf-8")
        tree = _ast.parse(ui_src)
        bad_calls = []
        for node in _ast.walk(tree):
            if isinstance(node, _ast.Call) and isinstance(node.func, _ast.Name) and node.func.id == "_call_prompt":
                for kw in node.keywords:
                    if kw.arg is not None and kw.arg not in sig_params:
                        bad_calls.append((node.lineno, kw.arg))
        self.assertEqual(bad_calls, [], f"Invalid kwargs passed to _call_prompt: {bad_calls}")

        # 5. Stage 1 capture_live_snapshot MUST refuse a temp-driver tainted boot even when RECONFIG_OVERRIDE=0x0 (native A100 0x20b5)
        clean_ro_snap = Path(plans_dir) / "a10-cold-tainted.json"
        clean_ro_snap.write_text(json.dumps(base_snap), encoding="utf-8")
        st_t = ui.UIState(cimp_mod, "default", card_label="a1", snap_path=str(snap_a1))
        with mock.patch.object(st_t, "_check_local_bench_preflight", return_value=(True, "")), \
             mock.patch.object(st_t, "_controller_lock_busy", return_value=False), \
             mock.patch.object(st_t, "_check_partial_pending_not_owed", return_value=(True, "")), \
             mock.patch.object(st_t, "_enforce_bench_gate", return_value=(True, "", {"eff_live": st_t.eff, "live_macs": []})), \
             mock.patch.object(st_t, "_check_persisted_boot_unconsumed", return_value=(True, "")), \
             mock.patch.object(cp, "capture_cold_snapshot", return_value=str(clean_ro_snap)), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-tainted-20b5"), \
             mock.patch.object(ui, "_bench_temp_driver_tainted", return_value=True), \
             mock.patch.object(cp, "record_fresh_cold_capture", side_effect=AssertionError("must not record tainted snapshot")):
            self.assertFalse(st_t.capture_live_snapshot(ext=True))
            self.assertIn("[7] then [C]", st_t.status_msg)
            self.assertTrue(Path(str(clean_ro_snap) + ".dirty-post-driver").is_file())


    def test_cycle_offwait_hunt_adopt_and_help_overlay(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")

        # 1. verified [C] clears hunt_proc, last_hunt_rc, and last_hunt_summary so rc=4 never returns
        st5 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)

        class _DoneRc4Proc:
            pid = 44444
            def poll(self):
                return 4

        st5.hunt_proc = _DoneRc4Proc()
        self.assertFalse(st5.hunt_alive())
        self.assertEqual(st5.last_hunt_rc, 4)
        self.assertIn("rc=4", st5.last_hunt_summary)
        # Simulate lingering hunt_proc before [C] as well
        st5.hunt_proc = _DoneRc4Proc()
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-5-a", "bid-5-b"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st5))
        self.assertIsNone(st5.hunt_proc)
        self.assertIsNone(st5.last_hunt_rc)
        self.assertEqual(st5.last_hunt_summary, "")
        ui._ui_tick(st5, poll_live=False)
        self.assertIsNone(st5.last_hunt_rc)
        self.assertEqual(st5.last_hunt_summary, "")

        # 2. Stage 4 [7] jumps to Stage 7, as the hunt hints say; only a running hunt keeps it on the hunt screen
        for running in (False, True):
            with self.subTest(stage4_jump7_hunt_running=running):
                st6_idle = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
                st6_idle.hunt_proc = _AliveHuntProc() if running else None
                scr6_idle = _ScriptedCursesScreen([ord("7"), ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_prompt_line", side_effect=["D", "S", "DETACH"]), \
                     mock.patch.object(ui, "_ui_tick"):
                    ui._curses_loop(scr6_idle, st6_idle)
                self.assertEqual(st6_idle.stage, 4 if running else 7)
                self.assertEqual(any("press [P] to stop it, then [7]" in a for a in st6_idle.activity), running)

        for label, prep_fn in (
            ("require_cold_cycle", lambda s: setattr(s, "require_cold_cycle", True)),
            ("verify_owed", lambda s: cp.record_burn_outcome(cimp_mod, "default", "t1", "bid-57-6", 3)),
        ):
            with self.subTest(stage4_jump7=label):
                cb.clear_burnstate(cimp_mod, "default", "t1")
                st6 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
                prep_fn(st6)
                scr6 = _ScriptedCursesScreen([ord("7"), ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_ui_tick"):
                    ui._curses_loop(scr6, st6)
                self.assertEqual(st6.stage, 7)
        cb.clear_burnstate(cimp_mod, "default", "t1")

        # 3. cmd_verify SystemExit with refusal text -> RC_REFUSED (not RC_FAULT) + no newline bleed
        st7 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st7.lock_plan_and_brief(sync_bench=False))
        st7.cold_cycled = True
        st7.cycle_boot_id = "bid-57-7"
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-57-7"), \
             mock.patch.object(cb, "cmd_verify", side_effect=SystemExit("REFUSED: DSOV=0\nnot a cold boot\nextra line")):
            self.assertFalse(st7.run_cold_verify_capture())
        self.assertEqual(st7.verify_rc, vb.RC_REFUSED)
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st7, self._col(), 3, 32)
        self.assertTrue(any("[REFUSED]" in t for _, _, t in scr7.drawn))
        self.assertFalse(any("\n" in t or "\r" in t for _, _, t in scr7.drawn))

        # 4. rc=2 banner text says in-session read-back + cold verify ([V]), never "safely on the card"
        st8 = self._make_ready_state()
        buf8 = io.StringIO()
        with redirect_stdout(buf8), \
             mock.patch.object(cb, "cmd_run", return_value=vb.RC_ABORTED), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-57-8"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf8, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_burn_screen(st8, test_row_only=False)
        out8 = buf8.getvalue()
        self.assertIn("passed in-session read-back", out8)
        self.assertIn("only cold verify ([V]) confirms them on silicon", out8)
        self.assertNotIn("safely on the card", out8)

        # 5. offwait > 600 warns clearly that cycle.sh will exit 2
        off_val, over_cap, off_note = ui._offwait_info({"offwait": 700})
        self.assertEqual(off_val, 700)
        self.assertTrue(over_cap)
        self.assertIn("600", off_note)
        self.assertIn("exit 2", off_note)
        st_ow = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        st_ow.eff["offwait"] = 700
        scr_ow = _StubScreen(36, 120)
        ui._draw_stage7(scr_ow, st_ow, self._col(), 3, 32)
        joined_ow = " ".join(t for _, _, t in scr_ow.drawn)
        self.assertIn("600", joined_ow)
        self.assertIn("exit 2", joined_ow)

        # 6. adopted live hunt reaching a NEW hold after adoption is a live session hold
        cb.clear_burnstate(cimp_mod, "default", "t1")
        rdir_ad = os.path.join(self.home, "logs", "aio-slow-adopted-live")
        os.makedirs(rdir_ad, exist_ok=True)
        with open(os.path.join(rdir_ad, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: adopted live, 2 steps, card t1\n")
        pid_meta = {
            "pid": os.getpid(),
            "starttime": ui._read_proc_starttime(os.getpid()),
            "boot_id": ui._read_local_boot_id(),
        }
        with open(os.path.join(rdir_ad, "cimp-ui-launcher.pid"), "w", encoding="utf-8") as fh:
            json.dump(pid_meta, fh)
        st_ad = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertTrue(st_ad.detached_hunt_active())

        # Now the adopted hunt hits GOLDILOCKS HELD after adoption and exits (PID file points to dead PID)
        gl_body = tc.BOOT + tc.HOLD.replace(
            "   temp_raw=397\n",
            "   temp_raw=397\n   observed: DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n",
            1,
        )
        bl_ad = os.path.join(rdir_ad, "boot-01.log")
        with open(bl_ad, "w", encoding="utf-8") as fh:
            fh.write(gl_body)
        fut = time.time() + 2.0
        os.utime(bl_ad, (fut, fut))
        with open(os.path.join(rdir_ad, "cimp-ui-launcher.pid"), "w", encoding="utf-8") as fh:
            json.dump({"pid": 999999, "starttime": 1, "boot_id": ui._read_local_boot_id()}, fh)

        st_ad.refresh_watch(poll_live=False)
        self.assertTrue(st_ad.goldilocks_seen)
        scr_ad = _StubScreen(36, 120)
        ui._draw_stage4(scr_ad, st_ad, self._col(), 3, 32)
        joined_ad = " ".join(t for _, _, t in scr_ad.drawn)
        self.assertIn("GOLDILOCKS HIT", joined_ad)
        self.assertNotIn("from before this UI session", joined_ad)

        # 7. huge pid (10**30) in corrupt PID JSON does not raise OverflowError
        rdir_huge = os.path.join(self.home, "logs", "aio-slow-hugepid")
        os.makedirs(rdir_huge, exist_ok=True)
        with open(os.path.join(rdir_huge, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: hugepid, 1 steps, card t1\n")
        with open(os.path.join(rdir_huge, "cimp-ui-launcher.pid"), "w", encoding="utf-8") as fh:
            json.dump({"pid": 10**30, "starttime": 1, "boot_id": ui._read_local_boot_id()}, fh)
        st_hp = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertFalse(st_hp.detect_detached_hunt())
        self.assertIsNone(st_hp.detached_hunt_pid)
        st_hp.detached_hunt_pid = 10**30
        self.assertFalse(st_hp.detached_hunt_active())

        # 8. [?] help overlay lists all 11 typed confirmation words & case rules
        scr_help = _OverlayStubScreen(keys=[27], h=40, w=120)
        ui._draw_help_overlay(scr_help, st_ow, self._col())
        help_txt = "\n".join(t for _, _, t in scr_help.drawn)
        for word in (
            "POWERON", "UPDATE", "SYNC / SKIP", "HUNT", "DISCARD HOLD",
            "ARM-CHECK", "BURN <n>", "GO <row>", "CYCLE", "ABANDON <card>", "SUSPECT", "QUIT",
        ):
            self.assertIn(word, help_txt, "help overlay missing confirmation word %r" % word)

    def _make_80g_snapshot(self, name: str = "synth-snap-80g.json") -> str:
        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            snap_obj = json.load(fh)
        plan_fixture = os.path.join(REPO, "tests", "burn_fixtures", "synth-plan.json")
        with open(plan_fixture, encoding="utf-8") as fh:
            plan = fc.load_plan(json.load(fh))
        rows = list(snap_obj["rows"])
        for rec in plan["records"]:
            rows[int(rec["row"])] = "0x%08x" % int(rec["word"])
        snap_obj["rows"] = rows
        out_path = os.path.join(self.home, name)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(snap_obj, fh)
        return out_path

    def test_record_burn_outcome_persist_error_latches_and_blocks_until_cold_verify(self):
        st = self._make_ready_state()

        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-h1-burn", "burn")
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(cp, "record_burn_outcome", side_effect=OSError("disk full")), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-h1-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            rc = ui.run_interactive_burn_screen(st, test_row_only=False)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertTrue(st.verify_persist_failed)
        out = buf.getvalue()
        self.assertIn("ERROR: could not persist verify-owed state (disk full); do not continue! " + cp.burn_fault_note(rc), out)
        self.assertIn("ERROR: could not persist verify-owed state", st.status_msg)
        self.assertTrue(st._verify_owed())

        # Cold cycle clears armed_boot_id; clear burnstate without verify_required so ONLY the in-memory latch guards
        def _cycle_only_no_vr(cm, prof, bid, card_label=""):
            cb.clear_burnstate(cm, prof, "t1")
            p = cp.burnstate_path(cm, prof, "t1")
            cp._write_private_bytes(
                p,
                (json.dumps({"armed_boot_id": "", "cycled_boot_id": bid, "reason": "cold-cycle"}) + "\n").encode("utf-8"),
                mode=0o600,
            )
            return p

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-h1-burn", "bid-h1-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch.object(cb, "record_cold_cycle", side_effect=_cycle_only_no_vr), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))
        self.assertTrue(st.verify_persist_failed)
        self.assertTrue(st._verify_owed())

        # In-memory latch blocks Stage 4 [G], Stage 5 [R]/[A], Stage 6 [B]/[X]
        with mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not hunt")), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("must not arm-check")), \
             mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must not burn")), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True):
            self.assertFalse(st.start_hunt(check_locks=False, check_remote_plan=False))
            self.assertIn("could not persist", st.status_msg.lower())
            self.assertFalse(st.run_preburn_verification())
            self.assertIn("could not persist", st.status_msg.lower())
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
            self.assertIn("could not persist", st.status_msg.lower())
            ok6, why6 = st.preburn_ready_for_stage6()
            self.assertFalse(ok6)
            self.assertIn("could not persist", why6.lower())
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_REFUSED)
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=True), vb.RC_REFUSED)

        # Failed [V] (rc=1) does NOT clear verify_persist_failed
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-h1-cyc"), \
             mock.patch.object(cb, "cmd_verify", return_value=vb.RC_REFUSED):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertTrue(st.verify_persist_failed)

        # Successful cold [V] (DSOV=1, rc=0) clears verify_persist_failed and unblocks Stage 5 [R]
        def _fake_verify_ok(cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            return vb.RC_OK

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-h1-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_ok):
            self.assertTrue(st.run_cold_verify_capture())
        self.assertFalse(st.verify_persist_failed)
        self.assertFalse(st._verify_owed())
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())

    def test_stage7_a_abandon_verify_required_guards_modal_and_journal(self):
        st = self._make_ready_state()

        # Burn exits rc=3 -> armed + verify_required on disk
        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-h2-burn", "burn")
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-h2-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_FAULT)

        # Refused while armed: Stage 7 [A] STILL opens a refusal modal so stray typed text never leaks to hotkeys
        st.stage = 7
        refused_modals = []

        def _cap_refused_modal(_scr, prompt, default="", title="", explain=None, strip=True):
            refused_modals.append((prompt, title, list(explain or [])))
            return "ABANDON t1"  # stray typed text must be ignored safely

        scr_armed = _ScriptedCursesScreen([ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=_cap_refused_modal):
            ui._curses_loop(scr_armed, st)
        self.assertEqual(len(refused_modals), 1)
        self.assertIn("REFUSED", refused_modals[0][1])
        self.assertIn("KEEP THE POWER ON", " ".join(refused_modals[0][2]))
        self.assertEqual(st.stage, 7)
        self.assertIn("KEEP THE POWER ON", st.status_msg)
        self.assertTrue(st._verify_owed())
        self.assertFalse(st._is_suspect())

        # Refused if armed_boot_id is empty but no cold cycle has been recorded since burn
        st.require_cold_cycle = False
        st.window_consumed = False
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        with open(p_bs, encoding="utf-8") as fh:
            raw_bs = json.load(fh)
        raw_bs_no_cyc = dict(raw_bs)
        raw_bs_no_cyc["armed_boot_id"] = ""
        raw_bs_no_cyc["cycled_boot_id"] = ""
        cp._write_burnstate_synced(cimp_mod, "default", raw_bs_no_cyc, card_label="t1", cfg=st.eff)
        ok_nc, why_nc = st.can_abandon_verify_required()
        self.assertFalse(ok_nc)
        self.assertIn("no cold cycle", why_nc.lower())
        cp._write_burnstate_synced(cimp_mod, "default", raw_bs, card_label="t1", cfg=st.eff)
        st.require_cold_cycle = True

        # Verified cold cycle -> armed cleared, verify_required preserved
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-h2-burn", "bid-h2-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        # Before a cold DSOV=1 verify returning rc 1/3/5, Stage 7 [A] MUST refuse (must run [V] first)
        ok_pre_v, why_pre_v = st.can_abandon_verify_required()
        self.assertFalse(ok_pre_v)
        self.assertIn("Stage 7 [V]", why_pre_v)

        # Cold DSOV=1 verify returning rc=3 records attempt and unlocks Stage 7 [A]
        def _fake_verify_rc3(cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            print("FAULT: unexpected fuse mismatch on silicon")
            return vb.RC_FAULT

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-h2-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc3):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(st.last_verify_rc, vb.RC_FAULT)
        self.assertTrue(st.can_abandon_verify_required()[0])

        # Wrong words (including trailing whitespace) refused; modal shows details; burnstate unchanged
        captured_modals = []

        def _capture_modal(scr, prompt, default="", title="", explain=None, strip=True):
            captured_modals.append((prompt, title, list(explain or []), strip))
            return answers.pop(0)

        answers = ["", "ABANDON", "abandon t1", "ABANDON other", "ABANDON t1 ", "YES"]
        scr_bad = _ScriptedCursesScreen([ord("a")] * len(answers) + [ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=_capture_modal):
            ui._curses_loop(scr_bad, st)
        self.assertEqual(len(captured_modals), 6)
        self.assertFalse(captured_modals[0][3])
        modal_text = " ".join([captured_modals[0][0], captured_modals[0][1]] + captured_modals[0][2])
        self.assertIn("ABANDON t1", modal_text)
        self.assertIn("bid-h2-burn", modal_text)
        self.assertIn("burn_rc=3", modal_text)
        self.assertIn("last_verify_rc=3", modal_text)
        self.assertIn("retires this plan and snapshot permanently", modal_text)
        self.assertTrue(st._verify_owed())
        self.assertFalse(st._is_suspect())
        jpath = cp.burnstate_journal_path(cimp_mod, "default")
        self.assertFalse(os.path.exists(jpath))
        # Stage 7 hotkey bar shows [A]AbandonVerify while verify_owed
        joined_hk = " ".join(t for _, _, t in scr_bad.drawn)
        self.assertIn("[A]AbandonVerify", joined_hk)

        # Exact "ABANDON t1" replaces verify_required with persisted suspect and writes 0600 journal
        answers = ["ABANDON t1"]
        scr_ok = _ScriptedCursesScreen([ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=_capture_modal):
            ui._curses_loop(scr_ok, st)
        self.assertFalse(st._verify_owed())
        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "t1"))
        self.assertTrue(st._is_suspect())
        sp = cp.get_suspect(cimp_mod, "default", "t1")
        self.assertIsInstance(sp, dict)
        self.assertEqual(sp["burn_rc"], vb.RC_FAULT)
        self.assertEqual(sp["reason"], "abandoned_verify")
        self.assertTrue(os.path.isfile(jpath))
        self.assertEqual(os.stat(jpath).st_mode & 0o777, 0o600)
        with open(jpath, encoding="utf-8") as fh:
            entries = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertEqual(entries[-1]["event"], "abandon_verify")
        self.assertEqual(entries[-1]["source"], "tui")
        self.assertEqual(entries[-1]["last_verify_rc"], vb.RC_FAULT)

    def test_persisted_suspect_blocks_all_stages_across_restart_and_s_u_clear(self):
        st = self._make_ready_state()

        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-m2-burn", "burn")
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m2-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_FAULT)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-m2-burn", "bid-m2-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            after_obj = json.load(fh)

        def _fake_verify_partial(cm, a):
            cp._write_private_bytes(a.after, json.dumps(after_obj).encode("utf-8"), mode=0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m2-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_partial):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertIn("PARTIAL AFTER FAULT", st.status_msg)
        self.assertFalse(st._verify_owed())
        self.assertTrue(st._is_suspect())

        # Fresh UIState after restart restores persisted suspect and blocks [G]/[R]/[A]/[B]/[X]
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st.plan_path, start_stage=4)
        self.assertTrue(st2._is_suspect())
        self.assertEqual(st2._get_suspect()["burn_rc"], vb.RC_FAULT)
        with mock.patch.object(ui.subprocess, "Popen", side_effect=AssertionError("must not hunt")), \
             mock.patch.object(cb, "probe_controller_status", side_effect=AssertionError("must not probe")), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=AssertionError("must not arm-check")), \
             mock.patch.object(cb, "cmd_run", side_effect=AssertionError("must not burn")), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdout, "isatty", return_value=True):
            self.assertFalse(st2.start_hunt(check_locks=False, check_remote_plan=False))
            self.assertIn("suspect", st2.status_msg.lower())
            self.assertFalse(st2.run_preburn_verification())
            self.assertIn("suspect", st2.status_msg.lower())
            self.assertEqual(ui.run_interactive_arm_check_screen(st2), vb.RC_REFUSED)
            self.assertIn("suspect", st2.status_msg.lower())
            ok6, why6 = st2.preburn_ready_for_stage6()
            self.assertFalse(ok6)
            self.assertIn("suspect", why6.lower())
            self.assertEqual(ui.run_interactive_burn_screen(st2, test_row_only=False), vb.RC_REFUSED)
            self.assertEqual(ui.run_interactive_burn_screen(st2, test_row_only=True), vb.RC_REFUSED)

        # Stage 4 [G] and Stage 5 [A] refuse in _curses_loop without prompting; Stage 4 [7] jumps to Stage 7
        st2.stage = 4
        scr4 = _ScriptedCursesScreen([ord("g"), ord("7"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("suspect must refuse before prompt")):
            ui._curses_loop(scr4, st2)
        self.assertEqual(st2.stage, 7)

        st2.stage = 5
        scr5 = _ScriptedCursesScreen([ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("suspect must refuse before prompt")):
            ui._curses_loop(scr5, st2)
        self.assertIn("suspect", st2.status_msg.lower())

        # Prominent SUSPECT banner + red NEXT on Stages 1, 4, 5, 6, 7
        for stg, draw_fn in (
            (1, ui._draw_stage1),
            (4, ui._draw_stage4),
            (5, ui._draw_stage5),
            (6, ui._draw_stage6_launcher),
            (7, ui._draw_stage7),
        ):
            st2.stage = stg
            nxt, ncol = ui._next_step_text(st2)
            self.assertIn("SUSPECT", nxt)
            self.assertEqual(ncol, "red")
            scr_d = _StubScreen(36, 120)
            draw_fn(scr_d, st2, self._col(), 3, 32)
            joined = " ".join(t for _, _, t in scr_d.drawn)
            self.assertIn("SUSPECT", joined)

        # Stage 7 [S] wrong tokens refuse; exact "SUSPECT" clears & journals with source="tui"
        st2.stage = 7
        scr_s = _ScriptedCursesScreen([ord("s"), ord("s"), ord("s"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=["", "suspect", "SUSPECT"]):
            ui._curses_loop(scr_s, st2)
        self.assertIn("[S]AckSuspect", " ".join(t for _, _, t in scr_s.drawn))
        self.assertFalse(st2._is_suspect())
        self.assertIsNone(cp.get_suspect(cimp_mod, "default", "t1"))
        jpath = cp.burnstate_journal_path(cimp_mod, "default")
        self.assertTrue(os.path.isfile(jpath))
        self.assertEqual(os.stat(jpath).st_mode & 0o777, 0o600)
        with open(jpath, encoding="utf-8") as fh:
            entries = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertEqual(entries[-1]["event"], "ack_suspect")
        self.assertEqual(entries[-1]["source"], "tui")

        # Stage 7 [U] with exact SUSPECT also clears & journals persisted suspect
        cp.record_burn_outcome(cimp_mod, "default", "t1", "bid-m2-b2", vb.RC_FAULT,
                               plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha)
        cp.record_cold_cycle(cimp_mod, "default", "bid-m2-c2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        st.cold_cycled = True
        st.cycle_boot_id = "bid-m2-c2"
        st.burn_boot_id = ""
        st.require_cold_cycle = False
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m2-c2"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_partial):
            st.run_cold_verify_capture()
        self.assertTrue(st._is_suspect())
        st.stage = 7
        scr_u = _ScriptedCursesScreen([ord("u"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", return_value="SUSPECT"):
            ui._curses_loop(scr_u, st)
        self.assertEqual(st.stage, 2)
        self.assertFalse(st._is_suspect())
        self.assertIsNone(cp.get_suspect(cimp_mod, "default", "t1"))
        with open(jpath, encoding="utf-8") as fh:
            entries2 = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertGreaterEqual(len(entries2), 2)
        self.assertEqual(entries2[-1]["event"], "ack_suspect")
        self.assertEqual(entries2[-1]["source"], "tui")

    def test_drifted_and_missing_burned_pair_runs_cold_capture_and_load_snapshot_clears_stale_hbm(self):
        # 1a. Missing burned plan with DSOV=0 capture records failed attempt and does NOT offer [A] ABANDON
        st = self._make_ready_state()
        lb_path = ui._last_burn_path(cimp_mod, "default")

        def _fake_burn_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-pair-burn", "burn")
            return vb.RC_OK

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pair-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_OK)
        self.assertTrue(os.path.isfile(lb_path))

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pair-burn", "bid-pair-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        # Remove burned plan file; simulate DSOV=0 capture first -> [A] must remain blocked and NOT offered
        with open(st.plan_path, "rb") as _pf:
            orig_plan_bytes = _pf.read()
        os.unlink(st.plan_path)
        cap_calls_0 = []

        def _fake_cap_dsov0(_cm, _prof, _eff, _cards, **_kw):
            out_p = _kw["out_path"]
            cap_calls_0.append(out_p)
            with open(SNAP_FIXTURE, encoding="utf-8") as fh:
                obj = json.load(fh)
            obj["regs"]["DSOV"] = "0x0"
            cp._write_private_bytes(out_p, (json.dumps(obj) + "\n").encode("utf-8"), mode=0o600)
            return out_p

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pair-cyc"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_cap_dsov0), \
             mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("cmd_verify must not run for missing plan")):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(len(cap_calls_0), 1)
        self.assertTrue(st.verify_clear_refused)
        self.assertNotIn(7, st.done_stages)
        self.assertTrue(os.path.isfile(lb_path))
        self.assertTrue(st._verify_owed())
        self.assertFalse(st.can_abandon_verify_required()[0])
        bs0 = cb.load_burnstate(cimp_mod, "default", "t1", cfg=st.eff)
        self.assertEqual(bs0.get("last_verify_rc"), vb.RC_REFUSED)
        self.assertEqual(bs0.get("last_verify_dsov"), 0)
        self.assertIn("burned pair unavailable:", bs0.get("last_verify_detail", ""))
        self.assertIn("VERIFY CLEAR REFUSED", st.status_msg)
        self.assertIn("/plans/", st.status_msg)
        self.assertNotIn("ABANDON", st.status_msg)
        st.stage = 7
        nxt0, col0 = ui._next_step_text(st)
        self.assertEqual(col0, "red")
        self.assertIn("VERIFY CLEAR REFUSED", nxt0)
        self.assertIn("Burned plan file missing", nxt0)
        self.assertNotIn("SHA mismatch", nxt0)
        self.assertNotIn("[A]", nxt0)
        self.assertNotIn("ABANDON", nxt0)
        scr0 = _StubScreen(36, 120)
        ui._draw_stage7(scr0, st, self._col(), 3, 32)
        joined0 = " ".join(t for _, _, t in scr0.drawn)
        self.assertIn("VERIFY CLEAR REFUSED", joined0)
        self.assertIn("Burned plan file missing", joined0)
        self.assertNotIn("SHA mismatch", joined0)
        self.assertNotIn("[COMPLETE]", joined0)
        self.assertNotIn("ABANDON", joined0)

        # 1b. Rewrite plan with drifted bytes + cold DSOV=1 capture -> records rc=1 DSOV=1 and unlocks [A] ABANDON!
        cp._write_private_bytes(st.plan_path, orig_plan_bytes + b"\n", mode=0o600)
        cap_calls_1 = []

        def _fake_cap_dsov1(_cm, _prof, _eff, _cards, **_kw):
            out_p = _kw["out_path"]
            cap_calls_1.append(out_p)
            shutil.copy2(SNAP_FIXTURE, out_p)
            os.chmod(out_p, 0o600)
            return out_p

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pair-cyc"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_cap_dsov1), \
             mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("cmd_verify must not run for drifted plan")):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(len(cap_calls_1), 1)
        self.assertTrue(st.verify_clear_refused)
        self.assertNotIn(7, st.done_stages)
        self.assertNotIn("COLD VERIFY COMPLETE", st.status_msg)
        self.assertIn("VERIFY CLEAR REFUSED", st.status_msg)
        self.assertIn("/plans/", st.status_msg)
        self.assertIn("ABANDON t1", st.status_msg)
        self.assertTrue(os.path.isfile(lb_path))
        self.assertTrue(st._verify_owed())
        bs1 = cb.load_burnstate(cimp_mod, "default", "t1", cfg=st.eff)
        self.assertEqual(bs1.get("last_verify_rc"), vb.RC_REFUSED)
        self.assertEqual(bs1.get("last_verify_dsov"), 1)
        self.assertIn("burned pair unavailable:", bs1.get("last_verify_detail", ""))
        self.assertTrue(st.can_abandon_verify_required()[0])

        st.stage = 7
        nxt7, col7 = ui._next_step_text(st)
        self.assertIn("VERIFY CLEAR REFUSED", nxt7)
        self.assertIn("ABANDON t1", nxt7)
        self.assertEqual(col7, "red")
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st, self._col(), 3, 32)
        joined7 = " ".join(t for _, _, t in scr7.drawn)
        self.assertIn("VERIFY CLEAR REFUSED", joined7)
        self.assertIn("ABANDON t1", joined7)
        self.assertNotIn("[COMPLETE]", joined7)

        # 2. load_snapshot refreshes/clears stale HBM triage & export info when geometry changes
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_hbm = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=2)
        self.assertEqual(st_hbm.hbm_vram_gib, 64.0)
        self.assertTrue(st_hbm.hbm_add_addr("0x100000"))
        self.assertEqual(st_hbm.hbm_report["vram_gib"], 64.0)
        st_hbm.hbm_export_info = {"export_dir": "/tmp/stale", "bdf": "0000:41:00.0", "retired_page_count_64k": 1}

        snap80_path = self._make_80g_snapshot()
        self.assertTrue(st_hbm.load_snapshot(snap80_path))
        self.assertEqual(st_hbm.hbm_vram_gib, 80.0)
        self.assertIsNone(st_hbm.hbm_export_info)
        self.assertIsNotNone(st_hbm.hbm_report)
        self.assertEqual(st_hbm.hbm_report["vram_gib"], 80.0)

        # Without inputs, stale manual/cached HBM report & lines are cleared completely
        st_hbm.hbm_addrs = []
        st_hbm.hbm_log_files = []
        st_hbm.hbm_report = {"verdict": "STALE", "vram_gib": 80.0}
        st_hbm.hbm_report_lines = ["stale line"]
        st_hbm.hbm_export_info = {"export_dir": "/tmp/stale2"}
        st_hbm.hbm_error = "stale error"
        self.assertTrue(st_hbm.load_snapshot(self.snap_copy))
        self.assertEqual(st_hbm.hbm_vram_gib, 64.0)
        self.assertIsNone(st_hbm.hbm_report)
        self.assertEqual(st_hbm.hbm_report_lines, [])
        self.assertIsNone(st_hbm.hbm_export_info)
        self.assertEqual(st_hbm.hbm_error, "")

    def test_verify_owed_blocks_replace_uses_burned_files_and_guides_abandon(self):
        st = self._make_ready_state()
        burned_plan = st.plan_path
        burned_snap = st.snap_path
        other_snap = self._make_80g_snapshot("other-card-80g.json")

        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(
                cm, "default", "t1", "bid-m5-burn", "burn",
                plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
                plan_path=burned_plan, snapshot_path=burned_snap, cfg=st.eff,
            )
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m5-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_FAULT)

        vr = cp.get_verify_required(cimp_mod, "default", "t1", cfg=st.eff)
        self.assertEqual(vr["plan_path"], os.path.abspath(burned_plan))
        self.assertEqual(vr["snapshot_path"], os.path.abspath(burned_snap))

        # Cold cycle so only verify_required is active
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-m5-burn", "bid-m5-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        # While verify_owed: Stage 1 [R]/[L], Stage 2 lock_plan_and_brief, and Stage 7 [U] MUST refuse
        with mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("must not capture")):
            self.assertFalse(st.capture_live_snapshot())
            self.assertIn("cold verify is owed", st.status_msg.lower())
        self.assertFalse(st.load_snapshot(other_snap))
        self.assertIn("cold verify is owed", st.status_msg.lower())
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertIn("cold verify is owed", st.status_msg.lower())
        self.assertFalse(st.use_verified_postburn_snapshot())
        self.assertIn("cold verify is owed", st.status_msg.lower())

        # Stage 1 [L] in _curses_loop refuses without opening path prompt
        st.stage = 1
        scr1 = _ScriptedCursesScreen([ord("l"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt [L] while verify owed")):
            ui._curses_loop(scr1, st)
        self.assertIn("cold verify is owed", st.status_msg.lower())

        # Even if st.plan_path/st.snap_path are swapped to different files, [V] verifies stored burned files!
        swapped_plan = os.path.join(self.home, "swapped-plan.json")
        shutil.copy2(burned_plan, swapped_plan)
        with open(swapped_plan, "a", encoding="utf-8") as fh:
            fh.write("\n")
        st.plan_path = swapped_plan
        st.snap_path = other_snap

        seen_verify_args = []

        def _fake_verify_rc5(cm, a):
            seen_verify_args.append((os.path.abspath(a.plan), os.path.abspath(a.snapshot)))
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            print("WRONG CARD: unexpected die identity")
            return vb.RC_WRONG_CARD

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m5-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc5):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertEqual(seen_verify_args, [(os.path.abspath(burned_plan), os.path.abspath(burned_snap))])
        self.assertEqual(st.last_verify_rc, vb.RC_WRONG_CARD)

        # After cold DSOV=1 verify rc=5, Stage 7 NEXT & [U] direct to [A] ABANDON / ./cimp burn resolve
        st.stage = 7
        nxt7, col7 = ui._next_step_text(st)
        self.assertEqual(col7, "red")
        self.assertIn("[A] AbandonVerify", nxt7)
        self.assertIn("ABANDON t1", nxt7)
        self.assertIn("burn resolve --card t1", nxt7)
        self.assertFalse(st.use_verified_postburn_snapshot())
        self.assertIn("ABANDON t1", st.status_msg)
        self.assertIn("burn resolve --card t1", st.status_msg)

        # Corrupt-burnstate recovery after [C] allows Stage 7 [A] abandon cleanly
        cb.clear_burnstate(cimp_mod, "default", "t1")
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        cp._write_private_bytes(p_bs, b"{not valid json", mode=0o600)
        cp.record_cold_cycle(cimp_mod, "default", "bid-corrupt-cyc", card_label="t1", cfg=st.eff)
        st_corrupt = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=burned_plan, start_stage=7)
        self.assertTrue(st_corrupt.cold_cycled)
        self.assertTrue(st_corrupt.can_abandon_verify_required()[0])
        ok_ab, _msg_ab = st_corrupt.abandon_verify_required("ABANDON t1")
        self.assertTrue(ok_ab)
        self.assertFalse(st_corrupt._verify_owed())
        self.assertTrue(st_corrupt._is_suspect())

    def test_adopted_hunt_holds_after_run_ended_and_foreign_cli_label(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")

        # 1. [G] -> [D]etach -> restart -> adopt -> 40s later runner hits GOLDILOCKS HELD and writes RUN stopped
        rdir = os.path.join(self.home, "logs", "aio-slow-adopt-ended")
        os.makedirs(rdir, exist_ok=True)
        rl = os.path.join(rdir, "run.log")
        with open(rl, "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: adopt-ended, 2 steps, card t1\n")
        pid_meta = {
            "pid": os.getpid(),
            "starttime": ui._read_proc_starttime(os.getpid()),
            "boot_id": ui._read_local_boot_id(),
        }
        with open(os.path.join(rdir, "cimp-ui-launcher.pid"), "w", encoding="utf-8") as fh:
            json.dump(pid_meta, fh)

        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        self.assertEqual(st._adopted_hunt_run_dir, rdir)
        self.assertTrue(st.detached_hunt_active())

        # Now the adopted hunt hits GOLDILOCKS HELD, writes RUN stopped to run.log, and exits
        gl_body = tc.BOOT + tc.HOLD.replace(
            "   temp_raw=397\n",
            "   temp_raw=397\n   observed: DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n",
            1,
        )
        bl = os.path.join(rdir, "boot-01.log")
        with open(bl, "w", encoding="utf-8") as fh:
            fh.write(gl_body)
        fut = time.time() + 40.0
        os.utime(bl, (fut, fut))
        with open(rl, "a", encoding="utf-8") as fh:
            fh.write("######## RUN stopped: held after 1 boots\n")
        os.utime(rl, (fut, fut))
        with open(os.path.join(rdir, "cimp-ui-launcher.pid"), "w", encoding="utf-8") as fh:
            json.dump({"pid": 999999, "starttime": 1, "boot_id": ui._read_local_boot_id()}, fh)

        with mock.patch.object(st, "run_preburn_verification", return_value=True):
            ui._ui_tick(st, poll_live=False)
        self.assertEqual(st._adopted_hunt_run_dir, rdir)
        self.assertTrue(st.goldilocks_seen)
        self.assertEqual(st.stage, 5)
        scr4 = _StubScreen(36, 120)
        ui._draw_stage4(scr4, st, self._col(), 3, 32)
        joined4 = " ".join(t for _, _, t in scr4.drawn)
        self.assertIn("GOLDILOCKS HIT", joined4)
        self.assertNotIn("before this UI session", joined4)
        self.assertNotIn("earlier/other run", joined4)

        # 2. Foreign CLI hold created AFTER UI start is labeled external CLI/other run (NOT before this UI session)
        st_f = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st_f._adopted_hunt_run_dir = ""
        st_f.detached_hunt_run_dir = ""
        st_f.hunt_log_dir = ""
        st_f.goldilocks_seen = False
        fdir = os.path.join(self.home, "logs", "cli-ext-run")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: cli-ext, 1 steps, card t1\n######## RUN stopped: held after 1 boots\n")
        fbl = os.path.join(fdir, "boot-01.log")
        with open(fbl, "w", encoding="utf-8") as fh:
            fh.write(gl_body)
        fut2 = st_f.session_start_t + 50.0
        os.utime(fbl, (fut2, fut2))
        st_f.watch.o["log_dir"] = fdir
        st_f.watch.o["pinned_run_dir"] = fdir
        st_f.refresh_watch(poll_live=False)
        self.assertFalse(st_f.goldilocks_seen)
        nxt_f, _ = ui._next_step_text(st_f)
        self.assertIn("Another run's hold: [V], then [R] checks it. Or [G], type DISCARD HOLD.", nxt_f)
        self.assertNotIn("before this UI session", nxt_f)
        scr_f = _StubScreen(36, 120)
        ui._draw_stage4(scr_f, st_f, self._col(), 3, 32)
        joined_f = " ".join(t for _, _, t in scr_f.drawn)
        self.assertIn("HOLD from external CLI/other run (not started by this UI)", joined_f)
        self.assertNotIn("before this UI session", joined_f)

    def test_whitespace_quit_restart_termios_banners_dsov_partial_and_livetemp(self):
        # 1. _prompt_line(strip=False) preserves trailing whitespace so "SUSPECT " is refused
        class _KeyScr:
            def __init__(self, chars):
                self._k = [ord(c) for c in chars] + [10]
            def getmaxyx(self):
                return (36, 120)
            def timeout(self, _ms):
                pass
            def keypad(self, _f):
                pass
            def addnstr(self, *_a, **_kw):
                pass
            def move(self, *_a, **_kw):
                pass
            def refresh(self):
                pass
            def getch(self):
                return self._k.pop(0) if self._k else 10

        with mock.patch.object(ui.curses, "flushinp"), \
             mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "curs_set"):
            self.assertEqual(ui._prompt_line(_KeyScr("SUSPECT "), "Type SUSPECT", "", strip=False), "SUSPECT ")
            self.assertEqual(ui._prompt_line(_KeyScr("SUSPECT "), "Type SUSPECT", "", strip=True), "SUSPECT")

        # 2. [Q] requires exact QUIT while verify_required is owed (refuses "QUIT " with trailing space)
        st = self._make_ready_state()
        cp.record_burn_outcome(
            cimp_mod, "default", "t1", "bid-q-burn", vb.RC_FAULT,
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path, cfg=st.eff,
        )
        cp.record_cold_cycle(cimp_mod, "default", "bid-q-cyc", card_label="t1", cfg=st.eff,
                             cycled_live_macs=_cyc_macs(cimp_mod, "default"))
        # Restart fresh UIState: MUST remember verified cold cycle even with non-"cold-cycle" reason!
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        with open(p_bs, encoding="utf-8") as fh:
            bs_obj = json.load(fh)
        bs_obj["reason"] = "verify-pending"
        cp._write_private_bytes(p_bs, (json.dumps(bs_obj, indent=2) + "\n").encode("utf-8"), mode=0o600)

        st_rst = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st.plan_path, start_stage=7)
        self.assertTrue(st_rst.cold_cycled)
        self.assertEqual(st_rst.cycle_boot_id, "bid-q-cyc")
        self.assertFalse(st_rst._armed_or_cold_cycle_required())
        self.assertTrue(st_rst._verify_owed())

        class _RealWinStub(_ScriptedCursesScreen):
            def subwin(self, *_a, **_kw):
                return self
            def getch(self):
                if not self._keys:
                    raise AssertionError("curses loop did not exit on exact QUIT")
                return self._keys.pop(0)

        scr_q = _RealWinStub([ord("q"), ord("q"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=["", "QUIT ", "QUIT"]) as m_q:
            ui._curses_loop(scr_q, st_rst)
        self.assertEqual(m_q.call_count, 3)

        # 3. DSOV=0 capture SystemExit status line never ends with dangling colon
        for err_str in (
            "cimp: cold snapshot capture failed (rc 1):\npre_out\nREFUSED: DSOV=0x0, cold-cycle first (cannot run --rows inside a glitch window)",
            "cimp: cold snapshot capture failed (rc 1):",
        ):
            with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-q-cyc"), \
                 mock.patch.object(cb, "cmd_verify", side_effect=SystemExit(err_str)):
                self.assertFalse(st_rst.run_cold_verify_capture())
            self.assertFalse(st_rst.status_msg.rstrip().endswith(":"), "dangling colon in %r" % st_rst.status_msg)

        # 4. termios save/restore around ssh -t + rc 3, rc 255, negative signal (-9), POSIX signal (137) armed warnings
        for test_rc in (vb.RC_FAULT, 255, -9, 137):
            cb.clear_burnstate(cimp_mod, "default", "t1")
            st_b = self._make_ready_state()

            def _fake_burn_any(cm, _args, _rc=test_rc):
                cb.mark_boot_armed(cm, "default", "t1", "bid-bn-%s" % _rc, "burn", cfg=st_b.eff)
                return _rc

            buf_b = io.StringIO()
            saved_tok = ["fake-termios"]
            with redirect_stdout(buf_b), \
                 mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_any), \
                 mock.patch.object(ui, "read_bench_boot_id", return_value="bid-bn-%s" % test_rc), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=0), \
                 mock.patch.object(buf_b, "isatty", return_value=True), \
                 mock.patch.object(ui.termios, "tcgetattr", return_value=saved_tok) as m_ga, \
                 mock.patch.object(ui.termios, "tcsetattr") as m_sa, \
                 mock.patch("builtins.input", return_value=""):
                rc_got = ui.run_interactive_burn_screen(st_b, test_row_only=False)
            self.assertEqual(rc_got, test_rc)
            self.assertIn("CONTROLLER MAY STILL BE ARMED; DO NOT TOUCH THE CARD", buf_b.getvalue())
            # RECOVERY.md: a burn that may have ended inside a row is not cold-cycled by habit
            self.assertIn(cp.burn_fault_note(test_rc), buf_b.getvalue())
            self.assertNotIn("Run Stage 7 [C] then [V]", buf_b.getvalue())
            for stage in (6, 7):
                st_b.stage = stage
                self.assertEqual(ui._next_step_text(st_b), (cp.burn_fault_note(test_rc), "red"))
            self.assertGreaterEqual(m_ga.call_count, 1)
            self.assertTrue(any(c.args[2] == saved_tok for c in m_sa.call_args_list))

        # 5. Post-cycle note "run Stage 7 [V]" is rewritten after PARTIAL verify
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_p = self._make_ready_state()
        lb_path = ui._last_burn_path(cimp_mod, "default")

        def _fake_rc2(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-p-rc2", "burn", cfg=st_p.eff)
            return vb.RC_ABORTED

        buf_p = io.StringIO()
        with redirect_stdout(buf_p), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_rc2), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-p-rc2"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_p, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            ui.run_interactive_burn_screen(st_p, test_row_only=False)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-p-rc2", "bid-p-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st_p))
        self.assertIn("run Stage 7 [V]", st_p.burn_note)

        def _fake_partial_v(cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            print("PARTIAL: 2 of 15 records are on the card (rows 251..252)")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-p-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_v):
            st_p.run_cold_verify_capture()
        self.assertNotIn("run Stage 7 [V]", st_p.burn_note)
        self.assertIn("[U]", st_p.burn_note)
        with open(lb_path, encoding="utf-8") as fh:
            lb_after = json.load(fh)["note"]
        self.assertNotIn("run Stage 7 [V]", lb_after)

        # 6. [O] live-temp auto-disables on HOLD, stays OFF until toggled ON, and polls cleanly after [C] clears hold
        cb.clear_burnstate(cimp_mod, "default", "t1")
        hdir = os.path.join(self.home, "logs", "aio-slow-lt-cyc")
        os.makedirs(hdir, exist_ok=True)
        with open(os.path.join(hdir, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: lt-cyc, 1 steps, card t1\n")
        hbl = os.path.join(hdir, "boot-01.log")
        with open(hbl, "w", encoding="utf-8") as fh:
            fh.write(tc.BOOT + tc.HOLD)
        old_t = time.time() - 30.0
        os.utime(hbl, (old_t, old_t))
        st_lt = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st_lt.watch.o["log_dir"] = hdir
        st_lt.watch.o["pinned_run_dir"] = hdir
        st_lt.live_temp_enabled = True
        st_lt.refresh_watch(poll_live=True)
        self.assertFalse(st_lt.live_temp_enabled)  # auto-disabled on real HOLD

        # Simulate [C] clearing the hold
        st_lt._cleared_runs.add(os.path.basename(hdir))
        st_lt._last_cycle_t = time.time()
        self.assertFalse(st_lt.live_temp_enabled)  # stays OFF until user toggles [O]

        # Now user explicitly toggles [O] back ON -> _ui_tick MUST poll live temp & Stage 4 renders LIVE temp
        st_lt.live_temp_enabled = True
        poll_calls = []

        def _fake_poll():
            poll_calls.append(1)
            st_lt.watch._live_val = 403
            st_lt.watch._live_ts = time.time()
            st_lt.watch._live_note = "ok"

        with mock.patch.object(st_lt.watch, "poll_live_temp", side_effect=_fake_poll):
            ui._ui_tick(st_lt)
            ui._ui_tick(st_lt)  # second tick also must NOT be suppressed by stale HOLD in watch_snap
        self.assertGreaterEqual(len(poll_calls), 2)
        self.assertEqual(st_lt.watch_snap.get("temp_source"), "live")
        self.assertEqual(st_lt.watch_snap.get("temp"), 403)
        scr_lt = _StubScreen(36, 120)
        ui._draw_stage4(scr_lt, st_lt, self._col(), 3, 32)
        joined_lt = " ".join(t for _, _, t in scr_lt.drawn)
        self.assertIn("40.3 C [LIVE]", joined_lt)


    def test_verify_clear_refused_when_clear_returns_false_for_ok_and_partial(self):
        # Direct test of the `not cleared_vr` branch in run_cold_verify_capture for both RC_OK and RC_PARTIAL
        for vrc in (vb.RC_OK, vb.RC_PARTIAL):
            with self.subTest(verify_rc=vrc):
                cb.clear_burnstate(cimp_mod, "default", "t1")
                st = self._make_ready_state()
                lb_path = ui._last_burn_path(cimp_mod, "default")
                if os.path.isfile(lb_path):
                    os.unlink(lb_path)

                def _fake_burn_ok(cm, _args):
                    cb.mark_boot_armed(cm, "default", "t1", "bid-vcr-burn", "burn")
                    return vb.RC_OK

                buf = io.StringIO()
                with redirect_stdout(buf), \
                     mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_ok), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-vcr-burn"), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(buf, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_OK)
                self.assertTrue(os.path.isfile(lb_path))

                with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
                     mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-vcr-burn", "bid-vcr-cyc"]), \
                     mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
                     mock.patch("builtins.input", side_effect=["CYCLE", ""]):
                    self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

                def _fake_verify(_cm, a):
                    shutil.copy2(SNAP_FIXTURE, a.after)
                    os.chmod(a.after, 0o600)
                    return vrc

                with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-vcr-cyc"), \
                     mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify), \
                     mock.patch.object(ui, "_clear_verify_required_safe", return_value=False):
                    self.assertFalse(st.run_cold_verify_capture())

                self.assertTrue(st.verify_clear_refused)
                self.assertNotIn(7, st.done_stages)
                self.assertTrue(os.path.isfile(lb_path))
                self.assertTrue(st._verify_owed())
                self.assertIn("VERIFY CLEAR REFUSED", st.status_msg)
                self.assertNotIn("COLD VERIFY COMPLETE", st.status_msg)
                self.assertNotIn("ABANDON", st.status_msg)

                st.stage = 7
                nxt7, col7 = ui._next_step_text(st)
                self.assertEqual(col7, "red")
                self.assertIn("VERIFY CLEAR REFUSED", nxt7)
                self.assertNotIn("ABANDON", nxt7)
                scr7 = _StubScreen(36, 120)
                ui._draw_stage7(scr7, st, self._col(), 3, 32)
                joined7 = " ".join(t for _, _, t in scr7.drawn)
                self.assertIn("VERIFY CLEAR REFUSED", joined7)
                self.assertNotIn("[COMPLETE]", joined7)
                self.assertNotIn("ABANDON", joined7)

    def test_rc1_wording_abandon_card_label_no_premature_a_modal_flush_corrupt_msg_and_hermetic_env(self):
        # 1. Hermetic environment keeps XDG_CONFIG_HOME and CIMP_BENCH_STATE_DIR inside self.home
        self.assertTrue(os.environ.get("XDG_CONFIG_HOME", "").startswith(self.home))
        self.assertTrue(os.environ.get("CIMP_BENCH_STATE_DIR", "").startswith(self.home))

        # 2. rc=1 banner wording says Refused before arming (never "refused after arming/sensing")
        st_rc1 = self._make_ready_state()

        def _fake_burn_rc1(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-rc1-burn", "burn")
            return vb.RC_REFUSED

        buf_b = io.StringIO()
        with redirect_stdout(buf_b), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc1), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rc1-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_b, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st_rc1, test_row_only=False), vb.RC_REFUSED)
        self.assertIn("Refused before arming (rc=1; nothing was programmed)", st_rc1.burn_note)
        self.assertNotIn("after arming/sensing", st_rc1.burn_note.lower())

        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_ac1 = self._make_ready_state()

        def _fake_armcheck_rc1(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-rc1-ac", "arm-check")
            return vb.RC_REFUSED

        buf_a = io.StringIO()
        with redirect_stdout(buf_a), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=_fake_armcheck_rc1), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rc1-ac"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_a, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_arm_check_screen(st_ac1), vb.RC_REFUSED)
        self.assertIn("Refused before arming (rc=1; nothing was programmed)", st_ac1.status_msg)
        self.assertNotIn("after arming/sensing", st_ac1.status_msg.lower())

        # 3. Never offer [A] ABANDON in NEXT, _draw_stage7, refusal text, or Stage 7 hotkeys before eligible
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_noa = self._make_ready_state()

        def _fake_burn_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-noa-burn", "burn")
            return vb.RC_OK

        buf_n = io.StringIO()
        with redirect_stdout(buf_n), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-noa-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_n, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st_noa, test_row_only=False), vb.RC_OK)
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-noa-burn", "bid-noa-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st_noa))

        self.assertFalse(st_noa.can_abandon_verify_required()[0])
        st_noa.stage = 7
        nxt_noa, _ = ui._next_step_text(st_noa)
        self.assertNotIn("[A]", nxt_noa)
        self.assertNotIn("ABANDON", nxt_noa)
        self.assertNotIn("[A]", st_noa._verify_owed_replace_refusal())
        self.assertNotIn("ABANDON", st_noa._verify_owed_replace_refusal())
        scr_noa = _StubScreen(36, 120)
        ui._draw_stage7(scr_noa, st_noa, self._col(), 3, 32)
        joined_noa = " ".join(t for _, _, t in scr_noa.drawn)
        self.assertNotIn("[A]", joined_noa)
        self.assertNotIn("ABANDON", joined_noa)
        scr_hk = _ScriptedCursesScreen([ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr_hk, st_noa)
        self.assertNotIn("[A]AbandonVerify", " ".join(t for _, _, t in scr_hk.drawn))

        # 4. Stage 7 [A] enforces vr["card"] when active st.card_label differs, and flushes typeahead before [A], [S], [U]
        cp.record_verify_attempt(
            cimp_mod, "default", verify_rc=vb.RC_FAULT, after_boot_id="bid-noa-cyc", dsov=1,
            card_label="t1", detail="mismatch", cfg=st_noa.eff,
        )
        # Switch active UI card to a different card ("t2") while verify_required belongs to "t1"
        st_other = ui.UIState(cimp_mod, "default", card_label="t2", snap_path=self.snap_copy, start_stage=7)
        self.assertEqual(st_other._abandon_card_label(), "t1")
        self.assertTrue(st_other.can_abandon_verify_required()[0])
        ok_wrong, msg_wrong = st_other.abandon_verify_required("ABANDON t2")
        self.assertFalse(ok_wrong)
        self.assertIn("ABANDON t1", msg_wrong)

        # Verify _flush_modal_input itself invokes curses.flushinp and termios.tcflush when stdin is a TTY
        with mock.patch.object(ui.curses, "flushinp") as m_finp, \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdin, "fileno", return_value=0), \
             mock.patch.object(ui.termios, "tcflush") as m_tcflush:
            ui._flush_modal_input()
        m_finp.assert_called_once()
        m_tcflush.assert_called_once_with(0, ui.termios.TCIFLUSH)

        # Drive Stage 7 [A] modal on st_other: must prompt for ABANDON t1 (vr["card"]) and flush input before prompting
        prompt_events = []

        def _rec_flush():
            prompt_events.append("flush")

        def _rec_prompt_a(_scr, prompt_str, _default="", **kw):
            prompt_events.append(("prompt_a", prompt_str, kw.get("title", ""), list(kw.get("body") or [])))
            return "ABANDON t1"

        scr_a = _ScriptedCursesScreen([ord("a"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_flush_modal_input", side_effect=_rec_flush), \
             mock.patch.object(ui, "_prompt_line", side_effect=_rec_prompt_a):
            ui._curses_loop(scr_a, st_other)
        self.assertEqual(prompt_events[0], "flush")
        self.assertEqual(prompt_events[1][0], "prompt_a")
        self.assertIn("ABANDON t1", prompt_events[1][1])
        self.assertNotIn("ABANDON t2", prompt_events[1][1])
        self.assertFalse(st_other._verify_owed())
        self.assertTrue(st_other._is_suspect())

        # Drive Stage 7 [S] modal: must flush input before prompting and clear SUSPECT
        prompt_events.clear()

        def _rec_prompt_s(_scr, prompt_str, _default="", **_kw):
            prompt_events.append(("prompt_s", prompt_str))
            return "SUSPECT"

        scr_s = _ScriptedCursesScreen([ord("s"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_flush_modal_input", side_effect=_rec_flush), \
             mock.patch.object(ui, "_prompt_line", side_effect=_rec_prompt_s):
            ui._curses_loop(scr_s, st_other)
        self.assertEqual(prompt_events[0], "flush")
        self.assertEqual(prompt_events[1][0], "prompt_s")
        self.assertFalse(st_other._is_suspect())

        # Drive Stage 7 [U] SUSPECT modal: must flush input before prompting
        st_u = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        st_u.after_snap_path = self.snap_copy
        st_u.after_info = cp.inspect_snapshot(self.snap_copy)
        st_u.verify_rc = vb.RC_PARTIAL
        st_u.last_burn_rc_for_verify = vb.RC_FAULT
        prompt_events.clear()

        def _rec_prompt_u(_scr, prompt_str, _default="", **_kw):
            prompt_events.append(("prompt_u", prompt_str))
            return ""

        scr_u = _ScriptedCursesScreen([ord("u"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_flush_modal_input", side_effect=_rec_flush), \
             mock.patch.object(ui, "_prompt_line", side_effect=_rec_prompt_u):
            ui._curses_loop(scr_u, st_u)
        self.assertEqual(prompt_events[0], "flush")
        self.assertEqual(prompt_events[1][0], "prompt_u")

        # 5. Corrupt burnstate refusal messages never say "to reset it" / "reset burnstate"
        cb.clear_burnstate(cimp_mod, "default", "t1")
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        cp._write_private_bytes(p_bs, b"{corrupt json", mode=0o600)
        st_bad = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        msgs = [
            st_bad._check_verify_not_owed()[1],
            st_bad._check_not_suspect()[1],
            st_bad.can_abandon_verify_required()[1],
            st_bad.ack_suspect("SUSPECT")[1],
            st_bad.persisted_boot_blocked()[1],
        ]
        for m in msgs:
            self.assertTrue(m)
            self.assertNotIn("to reset it", m.lower())
            self.assertNotIn("reset burnstate", m.lower())
            self.assertIn("stage 7 [c]", m.lower())


    def test_stage7_a_refusal_modal_consumes_stray_keys_without_leaking_hotkeys(self):
        # Fast-typed "ABANDON t1\n" after refused [A] on Stage 7 must be swallowed inside the modal, never reaching main hotkeys
        st = self._make_ready_state()
        st.stage = 7
        orig_groups = dict(st.groups)

        class _ModalKeyWin(_ScriptedCursesScreen):
            def __init__(self, keys):
                super().__init__(keys, h=36, w=120)
                self._echo = False

            def get_wch(self):
                if not self._keys:
                    return -1
                ch = self._keys.pop(0)
                return chr(ch) if isinstance(ch, int) and 0 <= ch < 128 else ch

            def timeout(self, _ms):
                pass

            def bkgd(self, *_a):
                pass

            def box(self):
                pass

            def noutrefresh(self):
                pass

        # Press [A] (refused because no verify_required), then immediately type "1aABANDON t1" + Enter, then [Q]
        seq = [ord("a")] + [ord(c) for c in "1aABANDON t1"] + [10, ord("q")]
        scr = _ModalKeyWin(seq)
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui.curses, "flushinp"), \
             mock.patch.object(ui.curses, "newwin", return_value=scr), \
             mock.patch.object(ui.curses, "doupdate"), \
             mock.patch.object(ui, "_flush_tty"), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr, st)
        # Main loop never saw '1' (Stage 1 jump) or 'a' (AllGreen): stayed on Stage 7 with groups untouched
        self.assertEqual(st.stage, 7)
        self.assertEqual(st.groups, orig_groups)
        self.assertIn("no persisted cold verify_required", st.status_msg.lower())

    def test_pending_with_burned_pair_requires_v_abandoned_plan_blocked_and_subsequent_cycle_clears_next(self):
        # 1. pending verify_required WITH a burned pair requires a cold DSOV=1 [V] attempt before [A] unlocks
        st = self._make_ready_state()
        cb.mark_boot_armed(
            cimp_mod, "default", "t1", "bid-pend-burn", "burn",
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path, cfg=st.eff,
        )
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pend-burn", "bid-pend-cyc1"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        ok_pre, why_pre = st.can_abandon_verify_required()
        self.assertFalse(ok_pre)
        self.assertIn("Stage 7 [V]", why_pre)

        # Missing burned plan on [V] sets verify_clear_refused_reason with "missing", then a subsequent [C] clears stale NEXT
        with open(st.plan_path, "rb") as _pf:
            saved_plan_bytes = _pf.read()
        os.unlink(st.plan_path)

        def _cap_dsov1(_cm, _prof, _eff, _cards, **_kw):
            out_p = _kw["out_path"]
            shutil.copy2(SNAP_FIXTURE, out_p)
            os.chmod(out_p, 0o600)
            return out_p

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pend-cyc1"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_dsov1):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertTrue(st.can_abandon_verify_required()[0])
        st.stage = 7
        nxt_miss, _ = ui._next_step_text(st)
        self.assertIn("Burned plan file missing", nxt_miss)

        # Subsequent verified [C] clears stale pre-cycle verify_clear_refused NEXT line cleanly
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pend-cyc1", "bid-pend-cyc2"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertFalse(st.verify_clear_refused)
        nxt_post_c, _ = ui._next_step_text(st)
        self.assertNotIn("VERIFY CLEAR REFUSED", nxt_post_c)
        self.assertNotIn("missing", nxt_post_c.lower())
        # Record cold DSOV=1 [V] on the new boot (bid-pend-cyc2), then abandon + ack_suspect -> real check_plan_not_abandoned blocks Stage 5/6
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pend-cyc2"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_dsov1):
            self.assertFalse(st.run_cold_verify_capture())
        cp._write_private_bytes(st.plan_path, saved_plan_bytes, mode=0o600)

        # 2. Real abandon_verify_required + ack_suspect -> cp.check_plan_not_abandoned blocks Stage 5 [R]/[A] & Stage 6 [B]/[X]
        self.assertTrue(st.abandon_verify_required("ABANDON t1")[0])
        self.assertTrue(st.ack_suspect("SUSPECT")[0])
        st_ab = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=st.snap_path, plan_path=st.plan_path, start_stage=5)
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pend-cyc2"):
            self.assertFalse(st_ab.run_preburn_verification())
            self.assertIn("Stage 1 [R]", st_ab.status_msg)
            self.assertIn("new plan", st_ab.status_msg)

            ok6, why6 = st_ab.preburn_ready_for_stage6()
            self.assertFalse(ok6)
            self.assertIn("Stage 1 [R]", why6)

            buf_b = io.StringIO()
            with redirect_stdout(buf_b), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(buf_b, "isatty", return_value=True):
                self.assertEqual(ui.run_interactive_burn_screen(st_ab, test_row_only=False), vb.RC_REFUSED)
                self.assertEqual(ui.run_interactive_burn_screen(st_ab, test_row_only=True), vb.RC_REFUSED)
            self.assertIn("Stage 1 [R]", buf_b.getvalue())

            self.assertEqual(ui.run_interactive_arm_check_screen(st_ab), vb.RC_REFUSED)
            self.assertIn("Stage 1 [R]", st_ab.status_msg)

            st_ab.stage = 5
            scr5 = _ScriptedCursesScreen([ord("a"), ord("q")])
            with mock.patch.object(ui.curses, "noecho"), \
                 mock.patch.object(ui.curses, "cbreak"), \
                 mock.patch.object(ui.curses, "curs_set"), \
                 mock.patch.object(ui.curses, "has_colors", return_value=False), \
                 mock.patch.object(ui, "_ui_tick"), \
                 mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt arm-check on abandoned plan")):
                ui._curses_loop(scr5, st_ab)
            self.assertIn("Stage 1 [R]", st_ab.status_msg)

    def test_suspect_ack_clears_next_skips_second_prompt_clean_refusal_rc45_brief_wording_stale_hold_and_rc10_hint(self):
        # 1. [C] rc=10 bench burn lock busy while verify_required.rc == "pending" shows GO-prompt STOP guidance
        st10 = self._make_ready_state()
        cb.mark_boot_armed(
            cimp_mod, "default", "t1", "bid-rc10-burn", "burn",
            plan_sha256=st10.plan_sha, snapshot_sha256=st10.snap_sha, cfg=st10.eff,
        )
        buf10 = io.StringIO()
        with redirect_stdout(buf10), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st10))
        out10 = buf10.getvalue()
        self.assertIn("waiting at a GO prompt: answer STOP in that terminal", out10)
        self.assertIn("waiting at a GO prompt: answer STOP in that terminal", st10.status_msg)

        # 2. Clean refusal rc=4 and rc=5 followed by [C] says "Nothing was programmed; press [G] in Stage 4 for a fresh hold"
        for clean_rc in (vb.RC_WINDOW, vb.RC_WRONG_CARD):
            with self.subTest(clean_refusal_rc=clean_rc):
                cb.clear_burnstate(cimp_mod, "default", "t1")
                st_c = self._make_ready_state()

                def _fake_clean_refuse(cm, _args):
                    cb.mark_boot_armed(cm, "default", "t1", "bid-cr-burn", "arm-check")
                    return clean_rc

                buf_c = io.StringIO()
                with redirect_stdout(buf_c), \
                     mock.patch.object(cb, "cmd_run", side_effect=_fake_clean_refuse), \
                     mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cr-burn"), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(buf_c, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=""):
                    self.assertEqual(ui.run_interactive_burn_screen(st_c, test_row_only=False), clean_rc)
                self.assertFalse(st_c._verify_owed())

                with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
                     mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-cr-burn", "bid-cr-cyc"]), \
                     mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
                     mock.patch("builtins.input", side_effect=["CYCLE", ""]):
                    self.assertTrue(ui.run_cold_ipmi_cycle_screen(st_c))
                st_c.stage = 7
                nxt_cr, _ = ui._next_step_text(st_c)
                if clean_rc == vb.RC_WRONG_CARD:
                    self.assertIn("WRONG CARD", nxt_cr)
                    self.assertNotIn("fresh hold", nxt_cr)
                else:
                    self.assertIn("Nothing was programmed; press [G] in Stage 4 for a fresh hold", nxt_cr)
                self.assertNotIn("Press [V]", nxt_cr)

        # 3. After [S] clears SUSPECT: NEXT no longer asks for [C]/[V] or "card suspect", and [U] skips redundant SUSPECT modal
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_sp = self._make_ready_state()

        def _fake_fault_burn(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-sp-burn", "burn")
            return vb.RC_FAULT

        buf_sp = io.StringIO()
        with redirect_stdout(buf_sp), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_fault_burn), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-sp-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_sp, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st_sp, test_row_only=False), vb.RC_FAULT)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-sp-burn", "bid-sp-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st_sp))

        def _fake_partial_v(_cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-sp-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_v):
            st_sp.run_cold_verify_capture()
        self.assertEqual(st_sp.verify_rc, vb.RC_PARTIAL)
        self.assertTrue(st_sp._is_suspect())

        # Acknowledge SUSPECT via [S]
        ok_ack, _ = st_sp.ack_suspect("SUSPECT")
        self.assertTrue(ok_ack)
        self.assertFalse(st_sp._is_suspect())
        st_sp.stage = 7
        nxt_acked, _ = ui._next_step_text(st_sp)
        self.assertNotIn("card suspect", nxt_acked.lower())
        self.assertIn("[U]", nxt_acked)

        # Even if in-memory set is cleared, real persisted cp.is_burn_suspect_acked prevents a second SUSPECT prompt on [U]!
        st_sp._acked_suspect_boot_ids.clear()
        scr_u = _ScriptedCursesScreen([ord("u"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not ask redundant second SUSPECT")):
            ui._curses_loop(scr_u, st_sp)
        self.assertEqual(st_sp.stage, 2)

        # Also after [A] -> [S] (no RC_PARTIAL), NEXT must not ask for [C]/[V] or "card suspect"
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_ab_s = self._make_ready_state()
        st_ab_s.cold_cycled = True
        st_ab_s.cycle_boot_id = "bid-abs-cyc"
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        cp._write_private_bytes(
            p_bs,
            (json.dumps({
                "armed_boot_id": "",
                "cycled_boot_id": "bid-abs-cyc",
                "suspect": {"card": "t1", "reason": "abandoned_verify", "burn_rc": 3, "burn_boot_id": "bid-abs-burn"},
            }) + "\n").encode("utf-8"),
            mode=0o600,
        )
        self.assertTrue(st_ab_s.ack_suspect("SUSPECT")[0])
        st_ab_s.stage = 7
        nxt_abs, _ = ui._next_step_text(st_ab_s)
        self.assertNotIn("card suspect", nxt_abs.lower())
        self.assertNotIn("Press [C]", nxt_abs)
        self.assertNotIn("Press [V]", nxt_abs)

        # 4. Pre-Burn Brief wording splits "sign-off pending" vs "file changed since sign-off"
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_br = self._make_ready_state()
        st_br.ai_confirmed = False
        st_br.ai_confirmed_sha = ""
        ok_p, why_p = st_br.preburn_ready_for_stage6()
        self.assertFalse(ok_p)
        self.assertIn("Pre-Burn Brief sign-off pending", why_p)
        self.assertNotIn("press [R]", why_p)
        self.assertNotIn("file changed", why_p.lower())

        self.assertTrue(st_br.confirm_ai_signoff()[0])
        with open(st_br.preburn_paths[1], "a", encoding="utf-8") as fh:
            fh.write("\ntampered\n")
        ok_ch, why_ch = st_br.preburn_ready_for_stage6()
        self.assertFalse(ok_ch)
        self.assertIn("Pre-Burn Brief file changed since sign-off", why_ch)

        # 5. Stage 4 after restart ignores HOLD logs older than burnstate.last_cold_cycle_ts (no stale HOLD, [G] asks HUNT)
        cb.clear_burnstate(cimp_mod, "default", "t1")
        self._save_profile()
        old_run = os.path.join(self.home, "logs", "aio-slow-precycle-restart")
        os.makedirs(old_run, exist_ok=True)
        with open(os.path.join(old_run, "run.log"), "w", encoding="utf-8") as fh:
            fh.write("######## RUN slow: precycle, 1 steps, card t1\n")
        old_bl = os.path.join(old_run, "boot-01.log")
        with open(old_bl, "w", encoding="utf-8") as fh:
            fh.write(tc.BOOT + tc.HOLD)
        old_mt = time.time() - 120.0
        os.utime(old_bl, (old_mt, old_mt))

        cyc_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 10.0))
        p_bs2 = cp.burnstate_path(cimp_mod, "default", "t1")
        cp._write_private_bytes(
            p_bs2,
            (json.dumps({
                "armed_boot_id": "",
                "cycled_boot_id": "bid-restart-cyc",
                "last_cold_cycle_ts": cyc_iso,
                "ts": cyc_iso,
            }) + "\n").encode("utf-8"),
            mode=0o600,
        )
        st_rs = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st_rs.watch.o["log_dir"] = old_run
        st_rs.watch.o["pinned_run_dir"] = old_run
        st_rs.refresh_watch(poll_live=False)
        self.assertFalse(st_rs.has_active_hold())
        scr4 = _StubScreen(36, 120)
        ui._draw_stage4(scr4, st_rs, self._col(), 3, 32)
        joined4 = " ".join(t for _, _, t in scr4.drawn)
        self.assertNotIn("before this UI session", joined4)
        nxt4, _ = ui._next_step_text(st_rs)
        self.assertNotIn("before this UI session", nxt4)

        g_prompts = []

        def _cap_g(_scr, prompt, _default="", **_kw):
            g_prompts.append(prompt)
            return ""

        scr4g = _ScriptedCursesScreen([ord("g"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=_cap_g):
            ui._curses_loop(scr4g, st_rs)
        self.assertEqual(len(g_prompts), 1)
        self.assertIn("Type HUNT", g_prompts[0])
        self.assertNotIn("DISCARD HOLD", g_prompts[0])


    def test_bench_identity_conflict_panel_never_lock_busy_or_phantom_suspect(self):
        self._save_profile()
        cb.clear_burnstate(cimp_mod, "default", "t1")

        # 1. Conflict sentinel dict from load_burnstate across Stages 1..7
        conflict_bs = {
            "armed_boot_id": "__conflict__",
            "reason": "bench identity conflict",
            "conflict": "profile 'default' conflicts with profile 'bench2' on /tmp/bench2/bench-burnstate.json",
            "conflicts": ["profile 'default' conflicts with profile 'bench2' on /tmp/bench2/bench-burnstate.json"],
            "profiles": ["default", "bench2"],
            "files": ["/tmp/default/bench-burnstate.json", "/tmp/bench2/bench-burnstate.json"],
        }
        with mock.patch.object(cb, "load_burnstate", return_value=conflict_bs), \
             mock.patch.object(cp, "get_verify_required", return_value={"conflict": conflict_bs["conflict"]}), \
             mock.patch.object(cp, "get_suspect", return_value={"conflict": conflict_bs["conflict"]}):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)
            self.assertTrue(st._has_bench_conflict())
            self.assertIn("default", st.bench_conflict_profiles)
            self.assertIn("bench2", st.bench_conflict_profiles)
            self.assertEqual(st.bench_conflict_rebind_cmd, "./cimp burnstate rebind --profile default")
            self.assertFalse(st._is_suspect())
            self.assertFalse(st._armed_or_cold_cycle_required())
            self.assertFalse(st._controller_lock_busy())

            for stage_num in range(1, 8):
                st.stage = stage_num
                nxt, ckey = ui._next_step_text(st)
                self.assertEqual(ckey, "red")
                self.assertIn("BENCH IDENTITY CONFLICT", nxt)
                self.assertIn("./cimp burnstate rebind --profile default", nxt)
                self.assertNotIn("SUSPECT", nxt)
                self.assertNotIn("lock busy", nxt.lower())

                scr = _ScriptedCursesScreen([ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_ui_tick"):
                    ui._curses_loop(scr, st)
                joined = " ".join(t for _, _, t in scr.drawn)
                self.assertIn("BENCH IDENTITY CONFLICT", joined)
                self.assertIn("bench2", joined)
                self.assertIn("./cimp burnstate rebind --profile default", joined)
                self.assertIn("REBIND default", joined)
                self.assertNotIn("controller bench lock busy", joined.lower())

            # Bench actions refuse with BENCH IDENTITY CONFLICT (never lock busy or SUSPECT)
            self.assertFalse(st.run_bench_checks())
            self.assertIn("BENCH IDENTITY CONFLICT", st.status_msg)
            self.assertNotIn("lock busy", st.status_msg.lower())
            self.assertFalse(st.start_hunt(check_locks=False, check_remote_plan=False))
            self.assertIn("BENCH IDENTITY CONFLICT", st.status_msg)
            ok6, why6 = st.preburn_ready_for_stage6()
            self.assertFalse(ok6)
            self.assertIn("BENCH IDENTITY CONFLICT", why6)

        # 2. BenchIdentityConflictError raised by controller_lock_busy / load_burnstate never reports lock_busy
        class _FakeConflictErr(RuntimeError):
            def __init__(self, msg):
                super().__init__(msg)
                self.profiles = ["default", "alt_bench"]
                self.files = ["/tmp/a/bench-burnstate.json", "/tmp/b/bench-burnstate.json"]

        with mock.patch.object(cp, "BenchIdentityConflictError", _FakeConflictErr, create=True), \
             mock.patch.object(cimp_mod, "controller_lock_busy", side_effect=_FakeConflictErr("conflict on alt_bench")):
            st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
            self.assertFalse(st2._controller_lock_busy())
            self.assertTrue(st2._has_bench_conflict())
            self.assertIn("alt_bench", st2.bench_conflict_profiles)
            self.assertFalse(st2._is_suspect())

    def test_replan_required_gates_stages_3_to_6_refuses_disk_and_reformatted_snaps_and_clears_on_fresh_capture(self):
        st = self._make_ready_state()
        abandoned_snap = st.snap_path
        abandoned_plan = st.plan_path

        # Burn rc=3 -> [C] -> cold DSOV=1 [V] rc=3 -> [A] ABANDON t1 -> [S] SUSPECT (leaves replan_required active)
        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(
                cm, "default", "t1", "bid-rp-burn", "burn",
                plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
                plan_path=abandoned_plan, snapshot_path=abandoned_snap, cfg=st.eff,
            )
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rp-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_FAULT)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-rp-burn", "bid-rp-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        def _fake_verify_rc3(_cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            return vb.RC_FAULT

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rp-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_rc3):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertTrue(st.abandon_verify_required("ABANDON t1")[0])
        self.assertTrue(st.ack_suspect("SUSPECT")[0])
        self.assertTrue(st._replan_required_active())

        # NEXT across Stages 4, 5, 6, 7 directs to Stage 1 [R] fresh cold capture (never "press [4] for a fresh hunt")
        for s_num in (4, 5, 6, 7):
            st.stage = s_num
            nxt, ckey = ui._next_step_text(st)
            self.assertEqual(ckey, "red")
            self.assertIn("Replan required: Stage 1 [R] fresh cold capture -> Stage 2 -> Stage 3", nxt)
            self.assertNotIn("press [4] for a fresh hunt", nxt.lower())

        # Stage 4 [G] (direct + curses), Stage 3 [L]/[S] (lock_plan_and_brief), Stage 5 [R]/[A], Stage 6 [B]/[X] ALL REFUSE
        self.assertFalse(st.start_hunt(check_locks=False, check_remote_plan=False))
        self.assertIn("REFUSED", st.status_msg)
        st.stage = 4
        scr4 = _ScriptedCursesScreen([ord("g"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt HUNT while replan required")):
            ui._curses_loop(scr4, st)
        self.assertIn("REFUSED", st.status_msg)

        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertFalse(st.lock_plan_and_brief(sync_bench=True))
        self.assertFalse(st.run_preburn_verification())
        self.assertFalse(st.preburn_ready_for_stage6()[0])
        self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
        buf_b = io.StringIO()
        with redirect_stdout(buf_b), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf_b, "isatty", return_value=True):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_REFUSED)
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=True), vb.RC_REFUSED)

        # Loading old snapshot OR whitespace-reformatted copy from disk ([L]) NEVER sets snap_fresh_capture or clears replan_required!
        self.assertTrue(st.load_snapshot(abandoned_snap))
        self.assertFalse(st.snap_fresh_capture)
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertTrue(st._replan_required_active())

        reformatted_snap = os.path.join(self.home, "reformatted-abandoned.json")
        with open(abandoned_snap, encoding="utf-8") as fh:
            raw_obj = json.load(fh)
        cp._write_private_bytes(reformatted_snap, (json.dumps(raw_obj, indent=4) + "\n\n").encode("utf-8"), mode=0o600)
        self.assertNotEqual(fc.sha256_file(reformatted_snap), fc.sha256_file(abandoned_snap))
        self.assertTrue(st.load_snapshot(reformatted_snap))
        self.assertFalse(st.snap_fresh_capture)
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertTrue(st._replan_required_active())

        # Loading even a distinct valid post-burn snapshot from disk ([L]) without fresh_cold_captures entry cannot clear replan_required
        fresh_valid_snap = os.path.join(self.home, "fresh-valid-snap.json")
        with open(abandoned_plan, encoding="utf-8") as fh:
            ab_plan_loaded = fc.load_plan(json.load(fh))
        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            fresh_obj = json.load(fh)
        first_rec = ab_plan_loaded["records"][0]
        fresh_obj["rows"][first_rec["row"]] = "%#010x" % first_rec["word"]
        blks_f, _ = fc.replay(fc.load_snapshot(fresh_obj)["rows"])
        dec_f = fc.decode_fields(blks_f)
        for gi in range(8):
            fk = "tpc_gpc%d_disable" % gi
            if fk in dec_f:
                fresh_obj["per_gpc"]["tpc_disable"][gi] = "%#x" % dec_f[fk]
                fresh_obj["per_gpc"]["tpc_status"][gi] = "%#x" % dec_f[fk]
        fresh_obj["utc"] = "2000-01-02T00:00:00Z"
        cp._write_private_bytes(fresh_valid_snap, (json.dumps(fresh_obj, indent=2) + "\n").encode("utf-8"), mode=0o600)
        self.assertTrue(st.load_snapshot(fresh_valid_snap))
        self.assertFalse(st.snap_fresh_capture)
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertTrue(st._replan_required_active())

        # Fresh Stage 1 [R] capture on a brand-new boot saves under <profile_dir>/plans/, sets snap_fresh_capture=True, and clears replan_required on lock!
        expected_plans_dir = os.path.join(cimp_mod.profile_dir("default"), "plans")
        seen_out = []

        def _fake_live_cap(_cm, _prof, _eff, _cards, **kw):
            out_p = kw["out_path"]
            seen_out.append(out_p)
            shutil.copy2(fresh_valid_snap, out_p)
            os.chmod(out_p, 0o600)
            return out_p

        with mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_live_cap), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rp-fresh"):
            self.assertTrue(st.capture_live_snapshot())
        self.assertEqual(len(seen_out), 1)
        self.assertEqual(os.path.abspath(os.path.dirname(seen_out[0])), os.path.abspath(expected_plans_dir))
        self.assertTrue(st.snap_fresh_capture)
        self.assertEqual(st.snap_captured_boot_id, "bid-rp-fresh")
        self.assertTrue(bool(st.snap_captured_ts))

        # Select compute-only (distinct new plan SHA) and lock -> clears replan_required!
        st.groups = {"compute": True, "memory": False, "pcie": False}
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        self.assertFalse(st._replan_required_active())

    def test_cold_cycle_holds_bench_locked_across_record_cold_cycle(self):
        st = self._make_ready_state()
        lock_depth = [0]
        depth_during_record = []
        orig_bench_locked = ui._bench_locked
        orig_record = cb.record_cold_cycle

        @ui.contextmanager
        def _spy_locked(cm, prof, cfg=None, **kw):
            with orig_bench_locked(cm, prof, cfg=cfg, **kw):
                lock_depth[0] += 1
                try:
                    yield
                finally:
                    lock_depth[0] -= 1

        def _spy_record(*a, **kw):
            depth_during_record.append(lock_depth[0])
            return orig_record(*a, **kw)

        with mock.patch.object(ui, "_bench_locked", side_effect=_spy_locked), \
             mock.patch.object(cb, "record_cold_cycle", side_effect=_spy_record), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-lk-1", "bid-lk-2"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertEqual(depth_during_record, [1])
        self.assertEqual(lock_depth[0], 0)

    def test_complete_and_new_burn_reset_last_burn_rc_so_later_rc4_never_asks_verify(self):
        st = self._make_ready_state()
        lb_path = ui._last_burn_path(cimp_mod, "default")

        # First burn succeeds (rc=0) -> [C] -> [V] COMPLETE (rc=0) -> clears last_burn_rc_for_verify & ui-last-burn.json
        def _fake_burn_ok(cm, _args):
            cb.mark_boot_armed(
                cm, "default", "t1", "bid-m8-b1", "burn",
                plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
                plan_path=st.plan_path, snapshot_path=st.snap_path, cfg=st.eff,
            )
            return vb.RC_OK

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m8-b1"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_OK)

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-m8-b1", "bid-m8-c1"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        def _fake_verify_ok(_cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            return vb.RC_OK

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m8-c1"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_ok):
            self.assertTrue(st.run_cold_verify_capture())
        self.assertIsNone(st.last_burn_rc_for_verify)
        self.assertEqual(st.burn_note, "")
        self.assertFalse(os.path.exists(lb_path))

        # Now re-verify in same session (even if stale last_burn_rc_for_verify=0 were injected) and run a second burn exiting rc=4
        with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=self._fake_ctrl_open()):
            self.assertTrue(st.run_preburn_verification())
        self.assertTrue(st.confirm_ai_signoff()[0])
        st.last_burn_rc_for_verify = vb.RC_OK

        def _fake_burn_rc4(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-m8-b2", "arm-check")
            return vb.RC_WINDOW

        buf2 = io.StringIO()
        with redirect_stdout(buf2), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc4), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m8-b2"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf2, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_WINDOW)
        self.assertFalse(st._verify_owed())

        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-m8-b2", "bid-m8-c2"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        self.assertNotIn("Earlier burn (rc=0)", st.burn_note)
        self.assertNotIn("PARTIAL", st.burn_note)
        self.assertNotIn("Stage 7 [V]", st.burn_note)
        self.assertFalse(os.path.exists(lb_path))
        st.stage = 7
        nxt, _ = ui._next_step_text(st)
        self.assertIn("Nothing was programmed; press [G] in Stage 4 for a fresh hold", nxt)
        self.assertNotIn("[V]", nxt)
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st, self._col(), 3, 32)
        joined7 = " ".join(t for _, _, t in scr7.drawn)
        self.assertNotIn("Status: pending", joined7)

    def test_plan_remote_hint_rc10_pending_meta_legacy_unknown_stage5_next_identity_mismatch_and_quit_clear(self):
        # 1. Missing burned pair names plan_remote + staged filename (never <bench_dir>/burn)
        st = self._make_ready_state()
        st.card_cfg["plan_remote"] = "/opt/vfi/plans/card_custom"
        cb.mark_boot_armed(
            cimp_mod, "default", "t1", "bid-pr-burn", "burn",
            plan_sha256=st.plan_sha, snapshot_sha256=st.snap_sha,
            plan_path=st.plan_path, snapshot_path=st.snap_path, cfg=st.eff,
        )
        with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-pr-burn", "bid-pr-cyc"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        plan_bn = os.path.basename(st.plan_path)
        os.unlink(st.plan_path)

        def _cap_dsov1(_cm, _prof, _eff, _cards, **kw):
            out_p = kw["out_path"]
            shutil.copy2(SNAP_FIXTURE, out_p)
            os.chmod(out_p, 0o600)
            return out_p

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-pr-cyc"), \
             mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_dsov1):
            self.assertFalse(st.run_cold_verify_capture())
        self.assertIn("/opt/vfi/plans/card_custom/" + plan_bn, st.status_msg)
        self.assertNotIn("/opt/vfi/burn", st.status_msg)

        # 2. rc=10 + pending shows wrapper_pid, tty, tmux_pane AND stops Stage 7 NEXT from looping on [C]
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_p = self._make_ready_state()
        p_bs = cp.burnstate_path(cimp_mod, "default", "t1")
        cp._write_private_bytes(
            p_bs,
            (json.dumps({
                "armed_boot_id": "bid-p10",
                "card": "t1",
                "reason": "burn",
                "verify_required": {
                    "rc": "pending",
                    "card": "t1",
                    "burn_boot_id": "bid-p10",
                    "wrapper_pid": 4242,
                    "tty": "/dev/pts/9",
                    "tmux_pane": "%3",
                },
            }) + "\n").encode("utf-8"),
            mode=0o600,
        )
        buf10 = io.StringIO()
        with redirect_stdout(buf10), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)")), \
             mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st_p))
        for tok in ("pid=4242", "tty=/dev/pts/9", "tmux_pane=%3", "answer STOP in that terminal"):
            self.assertIn(tok, buf10.getvalue())
            self.assertIn(tok, st_p.status_msg)
        st_p.stage = 7
        nxt10, col10 = ui._next_step_text(st_p)
        self.assertEqual(col10, "red")
        self.assertIn("pid=4242", nxt10)
        self.assertIn("answer STOP in that terminal", nxt10)
        self.assertNotIn("Press [C]", nxt10)

        # 3. Legacy non-corrupt "unknown" burn shows "legacy burn, exit code not recorded" on PARTIAL
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_leg = self._make_ready_state()
        st_leg.cold_cycled = True
        st_leg.cycle_boot_id = "bid-leg-cyc"
        cp._write_private_bytes(
            p_bs,
            (json.dumps({
                "armed_boot_id": "",
                "cycled_boot_id": "bid-leg-cyc",
                "verify_required": {
                    "rc": "unknown",
                    "card": "t1",
                    "burn_boot_id": "bid-leg-burn",
                    "plan_sha256": st_leg.plan_sha,
                    "snapshot_sha256": st_leg.snap_sha,
                    "plan_path": st_leg.plan_path,
                    "snapshot_path": st_leg.snap_path,
                },
            }) + "\n").encode("utf-8"),
            mode=0o600,
        )
        st_leg._get_verify_required()

        def _fake_partial_leg(_cm, a):
            shutil.copy2(SNAP_FIXTURE, a.after)
            os.chmod(a.after, 0o600)
            print("PARTIAL: 2 of 15 records programmed")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-leg-cyc"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_partial_leg):
            st_leg.run_cold_verify_capture()
        self.assertIn("PARTIAL AFTER FAULT (legacy burn, exit code not recorded)", st_leg.status_msg)
        st_leg.stage = 7
        nxt_leg, _ = ui._next_step_text(st_leg)
        self.assertIn("PARTIAL AFTER FAULT (legacy burn, exit code not recorded)", nxt_leg)
        scr_leg = _StubScreen(36, 120)
        ui._draw_stage7(scr_leg, st_leg, self._col(), 3, 32)
        self.assertIn("legacy burn, exit code not recorded", " ".join(t for _, _, t in scr_leg.drawn))

        # 4. Stage 5 NEXT does not repeat "press [R]" when [R] already passed
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_s5 = self._make_ready_state()
        st_s5.ai_confirmed = False
        st_s5.ai_confirmed_sha = ""
        st_s5.stage = 5
        nxt5, _ = ui._next_step_text(st_s5)
        self.assertIn("press [C]", nxt5)
        self.assertNotIn("press [R]", nxt5)

        # 5. Hunt IDENTITY MISMATCH after COMPLETE explicitly points to Stage 1 [R] Re-read cold snapshot
        self.assertIn("Stage 1 [R] Re-read cold snapshot", ui._explain_hunt_exit(5, "IDENTITY MISMATCH"))
        st_id = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=4)
        st_id.last_hunt_rc = 5
        st_id.last_hunt_summary = "rc=5 (IDENTITY MISMATCH)"
        nxt_id, _ = ui._next_step_text(st_id)
        self.assertIn("[Bksp] to Stage 1 [R] Re-read cold snapshot", nxt_id)
        self.assertLessEqual(len(" NEXT:   " + nxt_id), 78)  # an 80-column screen shows all of it

        # 6. Idle Stage 7 shows idle / no cold verify owed (never "Status: pending")
        st_idle = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        scr_idle = _StubScreen(36, 120)
        ui._draw_stage7(scr_idle, st_idle, self._col(), 3, 32)
        joined_idle = " ".join(t for _, _, t in scr_idle.drawn)
        self.assertNotIn("Status: pending", joined_idle)
        self.assertIn("no cold verify owed", joined_idle)

        # 7. _clear_exit_screen clears terminal after direct-TTY cycle/burn screens on quit
        out_clr = io.StringIO()
        st_q = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        with redirect_stdout(out_clr), mock.patch.object(out_clr, "isatty", return_value=True):
            ui._clear_exit_screen(st_q)
            self.assertEqual(out_clr.getvalue(), "")
            st_q._used_direct_tty = True
            ui._clear_exit_screen(st_q)
            self.assertIn("\033[2J\033[H", out_clr.getvalue())


    def test_stage3_curses_loop_lock_and_sync_refuse_abandoned_plan(self):
        """Stage 3 [L] and [S] driven through _curses_loop refuse cleanly while replan_required is active."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        plan_sha = st.plan_sha
        snap_sha = st.snap_sha
        snap_csha = ui._canonical_snapshot_sha256(self.snap_copy)

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-after-ab",
            "replan_required": [{
                "card": "t1",
                "burn_boot_id": "bid-ab-burn",
                "abandoned_plan_sha256": plan_sha,
                "abandoned_snapshot_sha256": snap_sha,
                "abandoned_snapshot_canonical_sha256": snap_csha,
                "abandon_ts": "2020-01-01T00:00:00Z",
            }],
            "retired_plan_shas": [plan_sha],
            "retired_snapshot_canonical_shas": [snap_csha],
        }, card_label="t1", cfg=st.eff)

        st3 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=3)
        st3.prehunt_brief = None
        scr = _ScriptedCursesScreen([ord("l"), ord("s"), ord("q")], h=36, w=120)
        with mock.patch.object(cp, "register_card_plan") as m_reg, \
             mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set", return_value=0), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr, st3)
        m_reg.assert_not_called()
        self.assertIsNone(st3.prehunt_brief)
        self.assertTrue(any("REFUSED" in ln for ln in st3.activity))

    def test_abandon_verify_strictly_per_entry_no_cross_card_bleed(self):
        """A failed cold [V] on card t1 never unlocks Stage 7 [A] ABANDON for a pending entry on card t2."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st_t1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st_t1.lock_plan_and_brief(sync_bench=False))
        p_t1 = st_t1.plan_path
        psha_t1 = st_t1.plan_sha
        ssha_t1 = st_t1.snap_sha

        snap_t2 = os.path.join(self.home, "snap-t2.json")
        shutil.copy2(self.snap_copy, snap_t2)
        p_t2 = os.path.join(self.home, "plan-t2.json")
        shutil.copy2(p_t1, p_t2)

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-cold-new",
            "last_verify_rc": vb.RC_FAULT,
            "last_verify_boot_id": "bid-cold-new",
            "last_verify_dsov": 1,
            "last_verify_card": "t1",
            "verify_required_list": [
                {
                    "card": "t1",
                    "burn_boot_id": "bid-burn-1",
                    "rc": vb.RC_FAULT,
                    "plan_sha256": psha_t1,
                    "snapshot_sha256": ssha_t1,
                    "plan_path": p_t1,
                    "snapshot_path": self.snap_copy,
                    "last_verify_rc": vb.RC_FAULT,
                    "last_verify_boot_id": "bid-cold-new",
                    "last_verify_dsov": 1,
                },
                {
                    "card": "t2",
                    "burn_boot_id": "bid-burn-2",
                    "rc": "pending",
                    "plan_sha256": "b" * 64,
                    "snapshot_sha256": "c" * 64,
                    "plan_path": p_t2,
                    "snapshot_path": snap_t2,
                },
            ],
        }, card_label="t1", cfg=st_t1.eff)

        st_check_t2 = ui.UIState(cimp_mod, "default", card_label="t2", snap_path=snap_t2, start_stage=7)
        self.assertTrue(st_check_t2.cold_cycled)
        ok_can_t2, why_can_t2 = st_check_t2.can_abandon_verify_required()
        self.assertFalse(ok_can_t2)
        self.assertIn("verify", why_can_t2.lower())
        ok_ab_t2, _why_ab_t2 = st_check_t2.abandon_verify_required("ABANDON t2")
        self.assertFalse(ok_ab_t2)

        st_check_t1 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st_check_t1.cold_cycled)
        ok_can_t1, why_can_t1 = st_check_t1.can_abandon_verify_required()
        self.assertTrue(ok_can_t1, why_can_t1)

    def test_stage1_load_retired_snapshot_shows_retired_banner_in_stage1_and_stage2(self):
        """Loading a retired/abandoned snapshot via Stage 1 [L] flags RETIRED SNAPSHOT immediately across Stages 1 & 2."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        retired_csha = ui._canonical_snapshot_sha256(self.snap_copy)
        retired_psha = st.plan_sha

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-after-retire",
            "retired_plan_shas": [retired_psha],
            "retired_snapshot_canonical_shas": [retired_csha],
        }, card_label="t1", cfg=st.eff)

        st2 = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
        self.assertTrue(st2.load_snapshot(self.snap_copy))
        self.assertTrue(bool(st2.retired_snapshot_reason))

        scr1 = _StubScreen(36, 120)
        ui._draw_stage1(scr1, st2, self._col(), 3, 32)
        joined1 = " ".join(t for _, _, t in scr1.drawn)
        self.assertIn("RETIRED SNAPSHOT", joined1)
        self.assertNotIn("Ready!", joined1)
        nxt1, col1 = ui._next_step_text(st2)
        self.assertEqual(col1, "red")
        self.assertIn("RETIRED SNAPSHOT", nxt1)
        self.assertIn("[R]", nxt1)

        st2.stage = 2
        for h, w in ((36, 120), (24, 80)):
            scr2 = _StubScreen(h, w)
            ui._draw_stage2(scr2, st2, self._col(), 3, h - 4)
            joined2 = " ".join(t for _, _, t in scr2.drawn)
            self.assertIn("RETIRED SNAPSHOT", joined2)
            self.assertNotIn("PLAN READY", joined2)
        nxt2, col2 = ui._next_step_text(st2)
        self.assertEqual(col2, "red")
        self.assertIn("RETIRED SNAPSHOT", nxt2)
        self.assertIn("[R]", nxt2)

    def test_remote_bench_id_anchor_gate_fail_closed_across_executing_gates(self):
        """Remote bench_id mismatch or SSH unreachability refuses Stage 1 [R], Stage 3 sync, Stage 4 hunt, Stage 5 [R]/[A], Stage 6 [B], Stage 7 [V]."""
        for label, fake_id in (
            ("mismatch", {
                "ok_ssh": True, "anchor_present": True, "bench_id": "bench-b",
                "anchor_macs": ["00:00:5e:dd:ee:01"], "live_macs": ["00:00:5e:dd:ee:01"], "err": "",
            }),
            ("unreachable", {
                "ok_ssh": False, "anchor_present": False, "bench_id": "",
                "anchor_macs": [], "live_macs": [], "err": "unreachable",
            }),
        ):
            with self.subTest(case=label):
                self._save_profile(bench_id="bench-a")
                st = self._make_ready_state()
                # Re-pin bench_id on profile after _make_ready_state
                self._save_profile(bench_id="bench-a")
                st.reload_profile()
                with mock.patch.object(cp, "read_remote_bench_identity", return_value=fake_id):
                    # Stage 1 [R] live snapshot
                    with mock.patch.object(cp, "capture_cold_snapshot") as m_cap:
                        self.assertFalse(st.capture_live_snapshot())
                        m_cap.assert_not_called()
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 3 sync
                    with mock.patch.object(cp, "register_card_plan") as m_reg:
                        self.assertFalse(st.lock_plan_and_brief(sync_bench=True))
                        m_reg.assert_not_called()
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 4 [G] hunt
                    with mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")) as m_lk:
                        self.assertFalse(st.start_hunt(check_locks=True))
                        m_lk.assert_not_called()
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 5 [R] preburn verification
                    with mock.patch.object(cb, "probe_controller_status") as m_probe:
                        self.assertFalse(st.run_preburn_verification())
                        m_probe.assert_not_called()
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 5 [A] arm-check
                    buf_a = io.StringIO()
                    with redirect_stdout(buf_a), mock.patch.object(cb, "cmd_arm_check") as m_arm:
                        rc_a = ui.run_interactive_arm_check_screen(st)
                        m_arm.assert_not_called()
                    self.assertEqual(rc_a, vb.RC_REFUSED)
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 6 [B]/[X] burn
                    buf_b = io.StringIO()
                    with redirect_stdout(buf_b), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(buf_b, "isatty", return_value=True), \
                         mock.patch.object(cb, "cmd_run") as m_run:
                        rc_b = ui.run_interactive_burn_screen(st, test_row_only=False)
                        m_run.assert_not_called()
                    self.assertEqual(rc_b, vb.RC_REFUSED)
                    self.assertIn("bench_id", st.status_msg)

                    # Stage 7 [V] cold verify
                    st.cold_cycled = True
                    st.cycle_boot_id = "bid-cyc-anchor"
                    with mock.patch.object(cb, "cmd_verify") as m_ver:
                        self.assertFalse(st.run_cold_verify_capture())
                        m_ver.assert_not_called()
                    self.assertIn("bench_id", st.status_msg)

    def test_unchanged_card_fresh_capture_replan_and_stage3_fresh_ready_guard(self):
        """Stage 1/2/3 never claim Fresh cold capture ready if lock would refuse; proven fresh [R] on unchanged silicon clears replan."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        ab_psha = st.plan_sha
        ab_ssha = st.snap_sha
        ab_csha = ui._canonical_snapshot_sha256(self.snap_copy)

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-new-boot",
            "replan_required": [{
                "card": "t1",
                "burn_boot_id": "bid-ab-burn",
                "abandoned_plan_sha256": ab_psha,
                "abandoned_snapshot_sha256": ab_ssha,
                "abandoned_snapshot_canonical_sha256": ab_csha,
                "abandon_ts": "2020-01-01T00:00:00Z",
            }],
            "retired_plan_shas": [ab_psha],
            "retired_snapshot_canonical_shas": [ab_csha],
        }, card_label="t1", cfg=st.eff)

        # 1. Even if snap_fresh_capture=True on the SAME burn_boot_id (lock would refuse), Stages 1/2/3 NEVER say Fresh cold capture ready
        st.snap_fresh_capture = True
        st.snap_captured_boot_id = "bid-ab-burn"
        st.snap_captured_ts = "2025-01-01T00:00:00Z"
        st.prehunt_brief = None
        self.assertFalse(st._fresh_replan_ready())
        for stage_n in (1, 2, 3):
            st.stage = stage_n
            nxt, col = ui._next_step_text(st)
            self.assertNotIn("Fresh cold capture ready", nxt)
            self.assertEqual(col, "red")
        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))

        # 2. Fresh Stage 1 [R] capture on a NEW boot with IDENTICAL silicon (0 rows burned) passes local TUI checks and clears replan
        fresh_same = os.path.join(self.home, "fresh-unchanged.json")
        shutil.copy2(self.snap_copy, fresh_same)
        st.snap_fresh_capture = False

        def _fake_check_unchanged(cm, prof, **kw):
            if kw.get("allow_fresh_replan") and kw.get("fresh_capture") and kw.get("captured_boot_id") == "bid-new-boot":
                return True, ""
            return False, "REFUSED: retired snapshot; capture a fresh cold snapshot"

        def _fake_clear_unchanged(cm, prof, **kw):
            if kw.get("fresh_capture") and kw.get("captured_boot_id") == "bid-new-boot":
                cp._write_burnstate_synced(cm, prof, {
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-new-boot",
                }, card_label="t1", cfg=st.eff)
                return True
            return False

        with mock.patch.object(cp, "check_plan_not_abandoned", side_effect=_fake_check_unchanged), \
             mock.patch.object(cp, "clear_replan_required_for_new_plan", side_effect=_fake_clear_unchanged):
            # Loading the same file via [L] (not fresh) is still flagged retired and refused
            self.assertTrue(st.load_snapshot(fresh_same))
            self.assertFalse(st.snap_fresh_capture)
            self.assertTrue(bool(st.retired_snapshot_reason))
            self.assertFalse(st._fresh_replan_ready())
            self.assertFalse(st.lock_plan_and_brief(sync_bench=False))

            # Loading from a proven fresh Stage 1 [R] capture on a new boot clears replan cleanly even on identical silicon
            self.assertTrue(st.load_snapshot(
                fresh_same, _from_live_capture=True,
                _captured_boot_id="bid-new-boot", _captured_ts="2025-01-01T00:05:00Z",
            ))
            self.assertTrue(st.snap_fresh_capture)
            self.assertEqual(st.retired_snapshot_reason, "")
            self.assertTrue(st._fresh_replan_ready())
            st.stage = 1
            nxt_ok, col_ok = ui._next_step_text(st)
            self.assertIn("Fresh cold capture ready", nxt_ok)
            self.assertEqual(col_ok, "green")
            self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
            self.assertFalse(st._replan_required_active())

    def test_nonblocking_bench_locked_reports_lock_busy(self):
        """TUI _bench_locked passes non_blocking=True and converts BlockingIOError into a lock-busy refusal."""
        self._save_profile(card="t1")
        seen_nb = []

        @ui.contextmanager
        def _busy_lock(cm, prof, cfg=None, *, non_blocking=False, **kw):
            seen_nb.append(non_blocking)
            raise BlockingIOError(errno.EWOULDBLOCK, "Resource temporarily unavailable")
            yield  # pragma: no cover

        with mock.patch.object(cp, "bench_locked", side_effect=_busy_lock):
            with self.assertRaises(SystemExit) as ctx:
                with ui._bench_locked(cimp_mod, "default"):
                    pass
        self.assertEqual(seen_nb, [True])
        self.assertIn("controller bench lock busy", str(ctx.exception))

    def test_arm_check_only_cold_cycle_clears_without_asking_for_verify(self):
        """After [C] clears an arm-check-only armed state (no verify_required), TUI never asks for [V]."""
        st = self._make_ready_state()

        def _fake_arm_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-arm-only", "arm-check")
            return vb.RC_OK

        buf_a = io.StringIO()
        with redirect_stdout(buf_a), \
             mock.patch.object(cb, "cmd_arm_check", side_effect=_fake_arm_ok), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-arm-only"), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_OK)
        self.assertFalse(st._verify_owed())
        self.assertTrue(st.require_cold_cycle)

        buf_c = io.StringIO()
        with redirect_stdout(buf_c), \
             mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")), \
             mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-arm-only", "bid-arm-cycled"]), \
             mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)), \
             mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))
        out_c = buf_c.getvalue()
        self.assertIn("Cold boot verified; arm-check cleared (no fuse verify owed).", out_c)
        self.assertIn("arm-check cleared (no fuse verify owed)", st.status_msg)
        self.assertTrue(st.last_cycle_cleared_arm_check)

        st.stage = 7
        nxt7, col7 = ui._next_step_text(st)
        self.assertIn("Cold boot verified; arm-check cleared (no fuse verify owed).", nxt7)
        self.assertNotIn("Press [V]", nxt7)
        self.assertEqual(col7, "green")

        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st, self._col(), 3, 32)
        joined7 = " ".join(t for _, _, t in scr7.drawn)
        self.assertIn("arm-check cleared (no fuse verify owed", joined7)

    def test_stage6_next_step_wording_for_window_lost_and_wrong_card(self):
        """Stage 6 NEXT guidance distinguishes rc=4 (cold-cycle then hunt) and rc=5 (wrong card, verify card/snap in Stage 1)."""
        st4 = self._make_ready_state()
        st4.stage = 6
        st4.burn_rc = vb.RC_WINDOW
        st4.require_cold_cycle = True
        st4._invalidate_preburn()
        nxt4, col4 = ui._next_step_text(st4)
        self.assertEqual(nxt4, "Cold-cycle via Stage 7 [C], then hunt a fresh window in Stage 4.")
        self.assertNotIn("[V]", nxt4)
        self.assertEqual(col4, "yellow")

        st5 = self._make_ready_state()
        st5.stage = 6
        st5.burn_rc = vb.RC_WRONG_CARD
        st5.require_cold_cycle = True
        st5._invalidate_preburn()
        nxt5, col5 = ui._next_step_text(st5)
        self.assertEqual(
            nxt5,
            "WRONG CARD detected (rc=5; nothing programmed): cold-cycle via Stage 7 [C], then verify physical card / load matching snapshot in Stage 1.",
        )
        self.assertNotIn("[V]", nxt5)
        self.assertNotIn("hunt", nxt5.lower())
        self.assertEqual(col5, "red")

        st5.require_cold_cycle = False
        nxt5_after, col5_after = ui._next_step_text(st5)
        self.assertEqual(
            nxt5_after,
            "WRONG CARD detected (nothing programmed): verify physical card / load matching snapshot in Stage 1.",
        )
        self.assertEqual(col5_after, "red")

    def test_verify_partial_uses_matching_entry_rc_and_stage7_shows_all_suspects(self):
        """[V] labels PARTIAL using the matching entry's own rc, and Stage 7 renders all entries in suspect_list."""
        self._save_profile(card="t2")
        cb.clear_burnstate(cimp_mod, "default", "t2")
        st_t2 = ui.UIState(cimp_mod, "default", card_label="t2", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st_t2.lock_plan_and_brief(sync_bench=False))

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-cold-v",
            "verify_required_list": [
                {
                    "card": "t1",
                    "burn_boot_id": "bid-t1-burn",
                    "rc": vb.RC_FAULT,
                    "plan_sha256": "a" * 64,
                    "snapshot_sha256": "b" * 64,
                },
                {
                    "card": "t2",
                    "burn_boot_id": "bid-t2-burn",
                    "rc": "unknown",
                    "plan_sha256": st_t2.plan_sha,
                    "snapshot_sha256": st_t2.snap_sha,
                    "plan_path": st_t2.plan_path,
                    "snapshot_path": st_t2.snap_path,
                },
            ],
        }, card_label="t2", cfg=st_t2.eff)
        st_t2.cold_cycled = True
        st_t2.cycle_boot_id = "bid-cold-v"

        def _fake_verify_partial(cm, args):
            shutil.copy2(self.snap_copy, args.after)
            print("PARTIAL: 2 of 14 planned rows programmed; 12 remaining")
            return vb.RC_PARTIAL

        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-cold-v"), \
             mock.patch.object(cb, "cmd_verify", side_effect=_fake_verify_partial):
            self.assertFalse(st_t2.run_cold_verify_capture())

        self.assertIn("legacy burn, exit code not recorded", st_t2.status_msg)
        self.assertNotIn("rc=3", st_t2.status_msg)

        # Also add a second suspect entry so suspect_list has both t1 and t2
        bs_now = cp.load_burnstate(cimp_mod, "default", "t2", cfg=st_t2.eff)
        bs_clean = cp._strip_runtime_keys(bs_now)
        bs_clean["suspect_list"] = [
            {"card": "t1", "burn_rc": 3, "reason": "post_fault_verify", "burn_boot_id": "bid-t1-burn"},
            {"card": "t2", "burn_rc": "unknown", "reason": "post_fault_verify", "burn_boot_id": "bid-t2-burn"},
        ]
        bs_clean["suspect"] = dict(bs_clean["suspect_list"][0])
        cp._write_burnstate_synced(cimp_mod, "default", bs_clean, card_label="t2", cfg=st_t2.eff)

        scr7 = _StubScreen(40, 120)
        ui._draw_stage7(scr7, st_t2, self._col(), 3, 36)
        joined7 = " ".join(t for _, _, t in scr7.drawn)
        self.assertIn("legacy burn, exit code not recorded", joined7)
        self.assertIn("[SUSPECT 1/2]", joined7)
        self.assertIn("card=t1", joined7)
        self.assertIn("[SUSPECT 2/2]", joined7)
        self.assertIn("card=t2", joined7)

    def test_missing_pair_verify_clear_refused_full_path_visible_at_120x40(self):
        """Missing burned plan path wraps cleanly on lines below [VERIFY CLEAR REFUSED] without clipping at 120x40."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        long_missing_plan = "/tmp/cimp-path-check/very-long-profile-subdir-name/card_a1-plan-20000101.json"
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-cold-mp",
            "verify_required_list": [{
                "card": "t1",
                "burn_boot_id": "bid-burn-mp",
                "rc": vb.RC_FAULT,
                "plan_sha256": "a" * 64,
                "snapshot_sha256": st.snap_sha,
                "plan_path": long_missing_plan,
                "snapshot_path": self.snap_copy,
            }],
        }, card_label="t1", cfg=st.eff)
        st.cold_cycled = True
        st.cycle_boot_id = "bid-cold-mp"
        st.verify_clear_refused = True
        st.verify_clear_refused_reason = "Burned plan file missing: %s" % long_missing_plan

        scr = _StubScreen(40, 120)
        ui._draw_stage7(scr, st, self._col(), 3, 36)
        joined_compact = "".join(t.strip() for _, _, t in scr.drawn)
        self.assertIn("[VERIFY CLEAR REFUSED]", joined_compact)
        self.assertIn(long_missing_plan, joined_compact)
        self.assertIn("card_a1-plan-20000101.json", joined_compact)

    def test_post_complete_restart_directs_to_fresh_read_instead_of_hunt(self):
        """Restarting TUI after COMPLETE (last_verified_rc=0) directs to Stage 1 [R] instead of offering Stage 4 hunt."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st0 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st0.lock_plan_and_brief(sync_bench=False))

        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-after-complete",
            "last_verified_rc": 0,
            "last_verified_at": "2025-01-01T00:00:00Z",
        }, card_label="t1", cfg=st0.eff)

        st_re = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, plan_path=st0.plan_path)
        self.assertTrue(st_re.plan_already_completed)
        self.assertNotIn(3, st_re.done_stages)

        for stg in (1, 3, 4):
            st_re.stage = stg
            nxt, _col = ui._next_step_text(st_re)
            self.assertIn("COMPLETE", nxt)
            self.assertIn("[R]", nxt)
            self.assertNotIn("type HUNT", nxt)
        self.assertFalse(st_re.start_hunt(check_locks=False))
        self.assertIn("COMPLETE", st_re.status_msg)



    def _make_distinct_die_snapshot(self, name: str, die_word0: int) -> str:
        with open(SNAP_FIXTURE, encoding="utf-8") as fh:
            obj = json.load(fh)
        rows = list(obj.get("rows") or [])
        rows[8] = "0x%08x" % (die_word0 & 0xFFFFFFFF)
        obj["rows"] = rows
        out = os.path.join(self.home, name)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2)
        return out

    def test_stage7_cycle_on_cloned_bench_disjoint_nics_refused_and_preserves_armed(self):
        """TUI Stage 7 [C] on a cloned bench (disjoint physical NICs) refuses pre- and post-cycle and never clears bench A's armed marker."""
        self._save_profile(bench_mac="00:00:5e:dd:ee:01", bench_id="bench-a")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        cp.record_anchor_cache(
            cimp_mod, "default", "bench-a",
            live_macs=["00:00:5e:dd:ee:01"], anchor_macs=["00:00:5e:dd:ee:01"], mac_set=["00:00:5e:dd:ee:01"],
        )
        cb.mark_boot_armed(
            cimp_mod, "default", "t1", "bid-benchA-armed", "burn",
            cfg=dict(st.eff, live_macs=["00:00:5e:dd:ee:01"]), live_macs=["00:00:5e:dd:ee:01"],
        )
        st.burn_boot_id = "bid-benchA-armed"
        st.require_cold_cycle = True

        cloned_id = {
            "ok_ssh": True, "anchor_present": True, "bench_id": "bench-a",
            "anchor_macs": ["00:00:5e:dd:ee:01"], "live_macs": ["00:00:5e:dd:ee:99"], "err": "",
        }
        # 1a. Pre-cycle reachable on cloned bench B -> refused BEFORE running cycle.sh
        buf1 = io.StringIO()
        with redirect_stdout(buf1),              mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")),              mock.patch.object(cp, "read_remote_bench_identity", return_value=cloned_id),              mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh on clone")),              mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("REFUSED", st.status_msg)
        bs_after1 = cp.load_burnstate(cimp_mod, "default", "t1", cfg=st.eff, live_macs=["00:00:5e:dd:ee:01"])
        self.assertEqual(bs_after1.get("armed_boot_id"), "bid-benchA-armed")

        # 1b. Pre-cycle SSH unreachable (cached bench A NICs allow cycle), post-cycle bench reports disjoint NICs ->
        #     refused post-cycle and bench A armed marker stays intact
        unreach_id = {
            "ok_ssh": False, "anchor_present": False, "bench_id": "",
            "anchor_macs": [], "live_macs": [], "err": "ssh timeout",
        }
        buf2 = io.StringIO()
        with redirect_stdout(buf2),              mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench SSH unreachable (rc=255)")),              mock.patch.object(cp, "read_remote_bench_identity", side_effect=[unreach_id, cloned_id]),              mock.patch.object(ui, "read_bench_boot_id", side_effect=["", "bid-benchB-boot"]),              mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)),              mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertFalse(st.cold_cycled)
        self.assertIn("REFUSED", st.status_msg)
        bs_after2 = cp.load_burnstate(cimp_mod, "default", "t1", cfg=st.eff, live_macs=["00:00:5e:dd:ee:01"])
        self.assertEqual(bs_after2.get("armed_boot_id"), "bid-benchA-armed")

        # 1c. Unreachable with NO cached physical NICs -> fails closed before cycle.sh
        cache_p = cp.anchor_cache_path(cimp_mod, "default")
        if os.path.exists(cache_p):
            os.unlink(cache_p)
        buf3 = io.StringIO()
        with redirect_stdout(buf3),              mock.patch.object(ui, "probe_bench_locks_free", return_value=(False, "bench SSH unreachable (rc=255)")),              mock.patch.object(cp, "read_remote_bench_identity", return_value=unreach_id),              mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not run cycle.sh without cached NICs")),              mock.patch("builtins.input", return_value=""):
            self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
        self.assertIn("cached physical NIC", st.status_msg)

    def test_no_identity_profile_stage1_read_poweron_banner_and_stage4_g_before_hunt_prompt(self):
        """No-identity profile shows red BENCH IDENTITY MISSING in Stage 1 (no .toml config path), blocks [R]/[P], and refuses Stage 4 [G] before HUNT prompt."""
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "armed_p",
            "profiles": {
                "armed_p": {
                    "bench_host": "198.51.100.10", "bench_mac": "00:00:5e:dd:ee:01",
                    "power": "ipmi", "ipmi_host": "198.51.100.99", "ipmi_user": "admin", "card": "t1",
                },
                "noid_p": {
                    "bench_host": "198.51.100.10",
                    "power": "ipmi", "ipmi_host": "198.51.100.99", "ipmi_user": "admin", "card": "t1",
                },
            },
        })
        cb.mark_boot_armed(cimp_mod, "armed_p", "t1", "bid-alias-armed", "burn")

        st_noid = ui.UIState(cimp_mod, "noid_p", card_label="t1", snap_path=self.snap_copy, start_stage=1)
        # Stage 1 [R] refuses without reading the card
        with mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("must not capture on no-identity profile")):
            self.assertFalse(st_noid.capture_live_snapshot())
        self.assertIn("bench_mac=", st_noid.status_msg)
        self.assertNotIn(".toml", st_noid.status_msg)

        # Stage 1 [P] refuses without calling ipmitool
        with mock.patch.object(ui.subprocess, "run", side_effect=AssertionError("must not power on without identity")):
            self.assertFalse(st_noid.power_on_bench())
        self.assertIn("bench_mac=", st_noid.status_msg)

        # Stage 1 renders prominent red BENCH IDENTITY MISSING pointing to config --set bench_mac= (wrapped for 120 cols, never .toml)
        scr1 = _StubScreen(36, 120)
        ui._draw_stage1(scr1, st_noid, self._col(), 3, 32)
        joined1 = " ".join(t for _, _, t in scr1.drawn)
        self.assertIn("BENCH IDENTITY MISSING", joined1)
        self.assertIn("--profile noid_p", joined1)
        self.assertIn("bench_mac=<mac>", joined1)
        self.assertNotIn(".toml", joined1)
        nxt1, col1 = ui._next_step_text(st_noid)
        self.assertEqual(col1, "red")
        self.assertIn("BENCH IDENTITY MISSING", nxt1)
        self.assertIn("bench_mac=<mac>", nxt1)
        self.assertNotIn(".toml", nxt1)

        # Stage 4 [G] refuses BEFORE prompting HUNT
        st_noid.stage = 4
        scr4 = _ScriptedCursesScreen([ord("g"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"),              mock.patch.object(ui.curses, "cbreak"),              mock.patch.object(ui.curses, "curs_set"),              mock.patch.object(ui.curses, "has_colors", return_value=False),              mock.patch.object(ui, "_ui_tick"),              mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt HUNT when identity missing")):
            ui._curses_loop(scr4, st_noid)
        self.assertIn("bench_mac=", st_noid.status_msg)
        self.assertNotIn(".toml", st_noid.status_msg)

    def test_stage1_l_fails_closed_on_check_error_shows_retired_banner_and_stage2_refuses_before_update(self):
        """Stage 1 [L] fails closed on OSError/ValueError, renders [RETIRED SNAPSHOT] in Stage 1, and Stage 2 refuses BEFORE UPDATE."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)

        # 1. Fail closed on OSError and ValueError from cp.check_plan_not_abandoned
        for exc in (OSError("disk error"), ValueError("corrupt state")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(cp, "check_plan_not_abandoned", side_effect=exc):
                    self.assertTrue(st.load_snapshot(self.snap_copy))
                self.assertTrue(bool(st.retired_snapshot_reason))
                self.assertIn("REFUSED", st.retired_snapshot_reason)
                self.assertNotIn(2, st.done_stages)
                self.assertNotIn(3, st.done_stages)

        # 2. Retired snapshot loaded while card is ALSO suspect still renders [RETIRED SNAPSHOT] right in Stage 1
        #    and clears stale Last burn text
        st.burn_note = "STALE BURN NOTE"
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-ret-cyc",
            "suspect": {"card": "t1", "burn_rc": 3, "reason": "abandoned_verify", "burn_boot_id": "bid-ret-burn"},
            "retired_snapshot_raw_shas": [fc.sha256_file(self.snap_copy).lower()],
        }, card_label="t1", cfg=st.eff)
        self.assertTrue(st.load_snapshot(self.snap_copy))
        self.assertTrue(bool(st.retired_snapshot_reason))
        self.assertEqual(st.burn_note, "")
        scr1 = _StubScreen(36, 120)
        ui._draw_stage1(scr1, st, self._col(), 3, 32)
        joined1 = " ".join(t for _, _, t in scr1.drawn)
        self.assertIn("[RETIRED SNAPSHOT]", joined1)
        self.assertNotIn("STALE BURN NOTE", joined1)

        # 3. Stage 2 [Enter] refuses retired snapshot BEFORE prompting UPDATE even when card identity differs
        st.stage = 2
        st.card_cfg = {"chip": "DIFFERENT_CHIP", "snapshot_sha256": "0" * 64}
        scr2 = _ScriptedCursesScreen([10, ord("q")])
        with mock.patch.object(ui.curses, "noecho"),              mock.patch.object(ui.curses, "cbreak"),              mock.patch.object(ui.curses, "curs_set"),              mock.patch.object(ui.curses, "has_colors", return_value=False),              mock.patch.object(ui, "_ui_tick"),              mock.patch.object(ui, "_prompt_line", side_effect=AssertionError("must not prompt UPDATE on retired snapshot")):
            ui._curses_loop(scr2, st)
        self.assertEqual(st.stage, 2)
        self.assertIn("REFUSED", st.status_msg)

    def test_die_scoped_replan_allows_other_card_and_legacy_dieless_names_blocker(self):
        """Another card's die-scoped replan does not block active card; legacy die-less replan fails closed naming the other card."""
        self._save_profile(card="card_b")
        cb.clear_burnstate(cimp_mod, "default", "card_b")
        snap_a = self._make_distinct_die_snapshot("die-a.json", 0x11112222)
        snap_b = self._make_distinct_die_snapshot("die-b.json", 0x33334444)
        die_a = cp.snapshot_die_id_sha256(snap_a)
        die_b = cp.snapshot_die_id_sha256(snap_b)
        self.assertNotEqual(die_a, die_b)

        # 1. Die-scoped replan for card_a does NOT block card_b's plan lock
        st_b = ui.UIState(cimp_mod, "default", card_label="card_b", snap_path=snap_b)
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-rp-cyc",
            "replan_required": [{
                "card": "card_a",
                "die_id_sha256": die_a,
                "burn_boot_id": "bid-a-ab",
                "abandoned_plan_sha256": "a" * 64,
                "abandoned_snapshot_sha256": fc.sha256_file(snap_a).lower(),
                "abandoned_snapshot_canonical_sha256": cp.canonical_snapshot_sha256(snap_a),
                "abandon_ts": "2020-01-01T00:00:00Z",
            }],
        }, card_label="card_b", cfg=st_b.eff)
        self.assertFalse(st_b._replan_required_active())
        self.assertTrue(st_b.lock_plan_and_brief(sync_bench=False))

        # 2. Legacy die-less replan for legacy_x fails closed bench-wide and explicitly names legacy_x
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-rp-cyc",
            "replan_required": [{
                "card": "legacy_x",
                "burn_boot_id": "bid-x-ab",
                "abandoned_plan_sha256": "b" * 64,
                "abandoned_snapshot_sha256": "c" * 64,
                "abandon_ts": "2020-01-01T00:00:00Z",
            }],
        }, card_label="card_b", cfg=st_b.eff)
        self.assertTrue(st_b._replan_required_active())
        self.assertFalse(st_b.lock_plan_and_brief(sync_bench=False))
        self.assertIn("legacy_x", st_b.status_msg)
        st_b.stage = 1
        nxt_leg, col_leg = ui._next_step_text(st_b)
        self.assertEqual(col_leg, "red")
        self.assertIn("legacy_x", nxt_leg)
        self.assertIn("bind-replan --card legacy_x", st_b.status_msg)

    def test_stage3_fresh_capture_before_suspect_ack_refuses_and_journals_no_replan_cleared(self):
        """A fresh [R] capture locked before SUSPECT is typed is refused with the SUSPECT exit, never reported as cleared."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-ab-cyc",
            "replan_required": [{
                "card": "t1",
                "die_id_sha256": cp.snapshot_die_id_sha256(self.snap_copy),
                "burn_boot_id": "bid-ab-burn",
                "abandon_boot_id": "bid-ab-cyc",
                "abandoned_plan_sha256": st.plan_sha,
                "abandoned_snapshot_sha256": st.snap_sha,
                "abandoned_snapshot_canonical_sha256": cp.canonical_snapshot_sha256(self.snap_copy),
                "abandon_ts": "2020-01-01T00:00:00Z",
            }],
            "suspect_list": [{
                "card": "t1",
                "burn_boot_id": "bid-ab-burn",
                "after_boot_id": "bid-ab-cyc",
                "burn_rc": 2,
                "reason": "abandoned_verify",
                "ts": "2020-01-01T00:00:00Z",
            }],
        }, card_label="t1", cfg=st.eff)
        with open(self.snap_copy, encoding="utf-8") as fh:
            obj = json.load(fh)
        obj["utc"] = "2025-01-01T00:04:00Z"
        fresh = os.path.join(self.home, "fresh-before-ack.json")
        with open(fresh, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        self.assertTrue(st.load_snapshot(
            fresh, _from_live_capture=True, _captured_boot_id="bid-new-boot", _captured_ts="2025-01-01T00:05:00Z",
        ))

        def _cleared():
            jp = cp.burnstate_journal_path(cimp_mod, "default")
            if not os.path.isfile(jp):
                return []
            with open(jp, encoding="utf-8") as fh:
                return [e for e in (json.loads(ln) for ln in fh if ln.strip()) if e.get("event") == "replan_cleared"]

        self.assertFalse(st.lock_plan_and_brief(sync_bench=False))
        self.assertIn("type SUSPECT first", st.status_msg)
        self.assertTrue(st._replan_required_active())
        self.assertEqual(_cleared(), [])

        ok_ack, msg_ack = st.ack_suspect("SUSPECT")
        self.assertTrue(ok_ack, msg_ack)
        self.assertTrue(st._replan_required_active())
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False), st.status_msg)
        self.assertFalse(st._replan_required_active())
        self.assertEqual(len(_cleared()), 1)

    def test_arm_check_only_cycle_after_earlier_burn_clears_stale_state_no_verify_or_false_fault(self):
        """Arm-check-only [C] in a session that burned earlier clears cleanly with no [V] prompt and no false PARTIAL AFTER FAULT."""
        st = self._make_ready_state()

        # Earlier burn + verify in the same UI session leaves stale burn_note / verify_rc / burn_rc
        st.burn_rc = vb.RC_PARTIAL
        st.burn_note = "PARTIAL verified (2 of 15 rows on silicon, no fault) -> Stage 7 [U]"
        st._save_last_burn(note=st.burn_note, rc=vb.RC_PARTIAL)
        st.verify_rc = vb.RC_PARTIAL
        st.verify_output = ["PARTIAL: 2 of 15 rows"]

        # Later in the same UI session: arm-check runs (no verify_required owed)
        def _fake_arm_ok(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-m10-arm", "arm-check")
            return vb.RC_OK

        buf_a = io.StringIO()
        with redirect_stdout(buf_a),              mock.patch.object(cb, "cmd_arm_check", side_effect=_fake_arm_ok),              mock.patch.object(ui, "read_bench_boot_id", return_value="bid-m10-arm"),              mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_OK)

        # Stage 7 [C] clears the arm-check-only marker
        buf_c = io.StringIO()
        with redirect_stdout(buf_c),              mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "ok")),              mock.patch.object(ui, "read_bench_boot_id", side_effect=["bid-m10-arm", "bid-m10-cyc"]),              mock.patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)),              mock.patch("builtins.input", side_effect=["CYCLE", ""]):
            self.assertTrue(ui.run_cold_ipmi_cycle_screen(st))

        self.assertTrue(st.last_cycle_cleared_arm_check)
        self.assertIsNone(st.burn_rc)
        self.assertEqual(st.burn_note, "")
        self.assertIsNone(st.verify_rc)
        self.assertEqual(st.verify_output, [])
        st.stage = 7
        nxt7, col7 = ui._next_step_text(st)
        self.assertEqual(col7, "green")
        self.assertIn("arm-check cleared", nxt7)
        self.assertNotIn("Press [V]", nxt7)
        self.assertNotIn("PARTIAL AFTER FAULT", nxt7)
        scr7 = _StubScreen(36, 120)
        ui._draw_stage7(scr7, st, self._col(), 3, 32)
        joined7 = " ".join(t for _, _, t in scr7.drawn)
        self.assertNotIn("PARTIAL AFTER FAULT", joined7)
        self.assertNotIn("card suspect", joined7.lower())

    def test_cross_card_verify_refusal_and_other_card_suspect_display(self):
        """Cross-card [V] refuses mismatching owed card entry explicitly; suspect banner distinguishes OTHER CARD SUSPECT."""
        self._save_profile(card="a1")
        cb.clear_burnstate(cimp_mod, "default", "a1")
        st_a1 = ui.UIState(cimp_mod, "default", card_label="a1", snap_path=self.snap_copy, start_stage=7)
        self.assertTrue(st_a1.lock_plan_and_brief(sync_bench=False))

        # 1. Card 'card_x' owes verify_required; active session is 'a1' -> [V] refuses naming 'card_x'
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-cc-cyc",
            "verify_required_list": [{
                "card": "card_x",
                "burn_boot_id": "bid-x-burn",
                "rc": vb.RC_OK,
                "plan_sha256": "d" * 64,
                "snapshot_sha256": "e" * 64,
                "plan_path": st_a1.plan_path,
                "snapshot_path": st_a1.snap_path,
            }],
        }, card_label="a1", cfg=st_a1.eff)
        st_a1.cold_cycled = True
        st_a1.cycle_boot_id = "bid-cc-cyc"
        with mock.patch.object(cb, "cmd_verify", side_effect=AssertionError("must not verify another card's entry")),              mock.patch.object(cp, "capture_cold_snapshot", side_effect=AssertionError("must not capture for another card")):
            self.assertFalse(st_a1.run_cold_verify_capture())
        self.assertIn("card_x", st_a1.status_msg)
        self.assertIn("another card", st_a1.status_msg.lower())

        # 2. Card 'a1' is suspect; active session is 'card_x' -> banners display OTHER CARD SUSPECT (a1)
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-cc-cyc",
            "suspect": {"card": "a1", "burn_rc": 3, "reason": "post_fault_verify", "burn_boot_id": "bid-a1-burn"},
        }, card_label="a1", cfg=st_a1.eff)
        st_x = ui.UIState(cimp_mod, "default", card_label="card_x", snap_path=self.snap_copy, start_stage=1)
        for stg, draw_fn in (
            (1, ui._draw_stage1),
            (4, ui._draw_stage4),
            (5, ui._draw_stage5),
            (6, ui._draw_stage6_launcher),
            (7, ui._draw_stage7),
        ):
            st_x.stage = stg
            nxt, _c = ui._next_step_text(st_x)
            self.assertIn("OTHER CARD SUSPECT (a1)", nxt)
            scr = _StubScreen(36, 120)
            draw_fn(scr, st_x, self._col(), 3, 32)
            joined = " ".join(t for _, _, t in scr.drawn)
            self.assertIn("OTHER CARD SUSPECT (a1)", joined)

    def test_post_complete_restart_skips_stale_snapshot_and_rc5_preserves_cold_cycle_and_rc2_discloses_burnstate(self):
        """Post-COMPLETE restart does not auto-load stale snap/last-burn; rc=5 preserves [C] in Stage 6 note & NEXT; rc=2 discloses conservative burnstate."""
        # 1. Post-COMPLETE restart without explicit snap_path skips stale pre-burn snapshot & clears stale Last burn
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st0 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertTrue(st0.lock_plan_and_brief(sync_bench=False))
        st0._save_last_burn(note="PARTIAL verified (2 of 15 rows)", rc=vb.RC_PARTIAL)
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-done-cyc",
            "last_verified_rc": 0,
            "last_verified_at": "2025-01-01T00:00:00Z",
        }, card_label="t1", cfg=st0.eff)

        st_restart = ui.UIState(cimp_mod, "default", card_label="t1", start_stage=1)
        self.assertTrue(st_restart.plan_already_completed)
        self.assertIsNone(st_restart.info)
        self.assertEqual(st_restart.snap_path, "")
        self.assertEqual(st_restart.persisted_burn_note, "")
        scr1 = _StubScreen(36, 120)
        ui._draw_stage1(scr1, st_restart, self._col(), 3, 32)
        joined1 = " ".join(t for _, _, t in scr1.drawn)
        self.assertNotIn("PARTIAL verified", joined1)
        self.assertIn("COMPLETE", joined1)

        # 2. After rc=5 (RC_WRONG_CARD), BOTH Stage 6 Last burn note and NEXT preserve the owed Stage 7 [C] cold cycle
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st5 = self._make_ready_state()

        def _fake_rc5(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-rc5-boot", "burn-refused")
            return vb.RC_WRONG_CARD

        buf5 = io.StringIO()
        with redirect_stdout(buf5),              mock.patch.object(cb, "cmd_run", side_effect=_fake_rc5),              mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rc5-boot"),              mock.patch.object(sys.stdin, "isatty", return_value=True),              mock.patch.object(buf5, "isatty", return_value=True),              mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st5, test_row_only=False), vb.RC_WRONG_CARD)
        self.assertIn("Stage 7 [C]", st5.burn_note)
        st5.stage = 6
        nxt6, col6 = ui._next_step_text(st5)
        self.assertEqual(col6, "red")
        self.assertIn("Stage 7 [C]", nxt6)

        # 3. Typing 'no' at BURN N (rc=2 with burnstate armed + verify owed) accurately discloses conservative burnstate on screen
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st2 = self._make_ready_state()

        def _fake_rc2_no(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-rc2-no", "burn")
            return vb.RC_ABORTED

        buf2 = io.StringIO()
        with redirect_stdout(buf2),              mock.patch.object(cb, "cmd_run", side_effect=_fake_rc2_no),              mock.patch.object(ui, "read_bench_boot_id", return_value="bid-rc2-no"),              mock.patch.object(sys.stdin, "isatty", return_value=True),              mock.patch.object(buf2, "isatty", return_value=True),              mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st2, test_row_only=False), vb.RC_ABORTED)
        out2 = buf2.getvalue()
        self.assertIn("Burnstate conservatively recorded armed + cold verify owed", out2)
        self.assertNotIn("controller was not armed", out2.lower())

    def test_refresh_bench_conflict_surfaces_unidentified_owed_and_extended_state_panels(self):
        """_refresh_bench_conflict surfaces red recovery panel and refuses actions for unidentified owed state and extended-branch state."""
        self._save_profile(card="t1")
        cb.clear_burnstate(cimp_mod, "default", "t1")
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=1)

        # 1a. Native media_functional_owed is handled directly in repo-ext (blocks start_hunt natively).
        cp._write_burnstate_synced(cimp_mod, "default", {
            "armed_boot_id": "",
            "cycled_boot_id": "bid-ext-cyc",
            "media_functional_owed": [{"card": "t1", "verify_rc": 7, "after_boot_id": "bid-ext-cyc"}],
        }, card_label="t1", cfg=st.eff)
        self.assertFalse(st._refresh_bench_conflict())
        self.assertTrue(st._is_media_functional_owed())
        self.assertFalse(st.start_hunt(check_locks=False))
        self.assertIn("REFUSED", st.status_msg)
        # 1b. Unknown future key inside media-owed sidecar STILL triggers extended_state red recovery panel!
        local_msc = os.path.join(cimp_mod.profile_dir("default"), "burnstate.media-owed.json")
        cp._write_private_bytes(
            local_msc,
            (json.dumps({"burnstate_format": 2, "future_ext_gate": [{"x": 1}]}) + "\n").encode("utf-8"),
            mode=0o600,
        )
        self.assertTrue(st._refresh_bench_conflict())
        self.assertEqual(st.bench_conflict_kind, "extended_state")
        scr_ext = _StubScreen(36, 120)
        ui._draw_bench_conflict_panel(scr_ext, st, self._col(), 3, 32)
        joined_ext = " ".join(t for _, _, t in scr_ext.drawn)
        self.assertIn("EXTENDED-BRANCH STATE DETECTED", joined_ext)
        self.assertFalse(st.start_hunt(check_locks=False))
        self.assertIn("REFUSED", st.status_msg)
        if os.path.exists(local_msc):
            os.unlink(local_msc)
        bdir_c = cp._bench_state_dir(cimp_mod, "default")
        if bdir_c and os.path.isdir(bdir_c):
            for fp in os.listdir(bdir_c):
                if fp.startswith("media-owed-"):
                    os.unlink(os.path.join(bdir_c, fp))

        # 2. Unidentified owed record triggers red panel + refusal
        cb.clear_burnstate(cimp_mod, "default", "t1")
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {
                "default": {"bench_host": "198.51.100.10", "bench_mac": "00:00:5e:dd:ee:01", "power": "manual", "card": "t1"},
                "orphan_p": {"bench_host": "198.51.100.10", "power": "manual", "card": "t1"},
            },
        })
        p_orph = cp.burnstate_path(cimp_mod, "orphan_p", "t1")
        os.makedirs(os.path.dirname(p_orph), mode=0o700, exist_ok=True)
        cp._write_private_bytes(
            p_orph,
            (json.dumps({"armed_boot_id": "bid-orph", "reason": "burn", "card": "t1"}) + "\n").encode("utf-8"),
            mode=0o600,
        )
        self.assertTrue(st._refresh_bench_conflict())
        self.assertEqual(st.bench_conflict_kind, "unidentified_owed")
        scr_u = _StubScreen(36, 120)
        ui._draw_bench_conflict_panel(scr_u, st, self._col(), 3, 32)
        joined_u = " ".join(t for _, _, t in scr_u.drawn)
        self.assertIn("UNIDENTIFIED OWED BENCH STATE", joined_u)
        self.assertIn("orphan_p", joined_u)
        self.assertFalse(st.start_hunt(check_locks=False))
        self.assertIn("orphan_p", st.status_msg)

    def test_stage7_lists_every_owed_entry_including_unlabeled_legacy_and_receipt_scope(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        vr_a = {"card": "a1", "burn_boot_id": "bid-a", "plan_sha256": "ab" * 32, "rc": 2}
        vr_u = {"card": "", "burn_boot_id": "bid-u", "plan_sha256": "cd" * 32, "rc": "unknown"}
        bs = {"armed_boot_id": "", "verify_required_list": [vr_a, vr_u]}
        with mock.patch.object(ui, "_load_burnstate_safe", return_value=bs), \
                mock.patch.object(ui.UIState, "_get_verify_required", return_value=vr_a), \
                mock.patch.object(ui.UIState, "can_abandon_verify_required", return_value=(False, "REFUSED: x")):
            scr = _StubScreen(36, 120)
            ui._draw_stage7(scr, st, self._col(), 3, 32)
        txt = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("2 cold verify entries owed", txt)
        self.assertIn("a1 plan abababababab", txt)
        self.assertIn("<unlabeled legacy> plan cdcdcdcdcdcd", txt)
        # The receipt says which baseline it counts from.
        st.info = {"summary": {"sm_now": 70, "gib_now": 60, "active_fbp_now": 10, "pcie_now": {"a": 0}}}
        st.after_info = {"summary": {"sm_now": 74, "sm_ceiling": 80, "gib_now": 60, "active_fbp_now": 10,
                                     "pcie_now": {"a": 0}}}
        st.after_snap_path = "/x/after.json"
        st.verify_rc = vb.RC_OK
        with mock.patch.object(ui.UIState, "_get_verify_required", return_value=None):
            scr2 = _StubScreen(36, 120)
            ui._draw_stage7(scr2, st, self._col(), 3, 32)
        txt2 = "\n".join(t for _, _, t in scr2.drawn)
        self.assertIn("BEFORE -> AFTER UNLOCK RECEIPT", txt2)
        self.assertIn("counts this plan only", txt2)

    def test_vr_verify_meta_never_bleeds_across_multiple_entries_or_mismatched_card(self):
        """_vr_verify_meta delegates to cp._resolve_vr_verify_meta and never falls back on multi-entry or card mismatch."""
        vr_a = {"card": "a1", "burn_boot_id": "bid-a", "plan_sha256": "1" * 64}
        vr_b = {"card": "b2", "burn_boot_id": "bid-b", "plan_sha256": "2" * 64}
        bs_multi = {
            "verify_required_list": [vr_a, vr_b],
            "last_verify_rc": 5,
            "last_verify_boot_id": "bid-after",
            "last_verify_dsov": 1,
            "last_verify_card": "a1",
        }
        self.assertEqual(ui._vr_verify_meta(bs_multi, vr_a), (None, "", None))
        self.assertEqual(ui._vr_verify_meta(bs_multi, vr_b), (None, "", None))

        bs_mismatch = {
            "verify_required_list": [vr_b],
            "last_verify_rc": 5,
            "last_verify_boot_id": "bid-after",
            "last_verify_dsov": 1,
            "last_verify_card": "a1",
        }
        self.assertEqual(ui._vr_verify_meta(bs_mismatch, vr_b), (None, "", None))


    def test_stage7_cycle_uses_cached_nics_only_when_armed_and_lock_probe_unreachable(self):
        """TUI [C] matches `./cimp cycle`: cached NICs only for an armed bench whose lock probe found SSH unreachable."""
        nic = "00:00:5e:00:c7:01"
        self._save_profile(bench_mac=nic)
        cb.clear_burnstate(cimp_mod, "default", "t1")
        cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic], mac_set=[nic])
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=7)
        unreach_id = {"ok_ssh": False, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                      "live_macs": [], "err": "ssh timeout"}

        def _attempt():
            st.status_msg = ""
            with redirect_stdout(io.StringIO()), \
                    mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "locks free")), \
                    mock.patch.object(cp, "read_remote_bench_identity", return_value=unreach_id), \
                    mock.patch.object(ui.subprocess, "run",
                                      side_effect=AssertionError("must not run cycle.sh on cached NICs")) as m_run, \
                    mock.patch("builtins.input", return_value="CYCLE"):
                self.assertFalse(ui.run_cold_ipmi_cycle_screen(st))
            m_run.assert_not_called()
            self.assertIn("could not read remote bench_id over SSH", st.status_msg)

        # Unarmed bench, lock probe reachable, identity read fails: the cache is not used
        st.burn_boot_id = ""
        _attempt()
        # Armed bench, but the lock probe reached it: a failed identity read alone is not "unreachable"
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-c7-armed", "burn", live_macs=[nic])
        st.burn_boot_id = "bid-c7-armed"
        _attempt()
        bs = cp.load_burnstate(cimp_mod, "default", "t1", cfg=st.eff, live_macs=[nic])
        self.assertEqual(bs.get("armed_boot_id"), "bid-c7-armed")

    def test_tui_start_logs_sidecar_sync_error(self):
        nic = "00:00:5e:00:c7:02"
        self._save_profile(bench_mac=nic)
        cb.mark_boot_armed(cimp_mod, "default", "t1", "bid-c7-sc", "arm-check", live_macs=[nic])
        cp.record_cold_cycle(cimp_mod, "default", "bid-c7-sc-cyc", cycled_live_macs=[nic])
        bs_p = cp.burnstate_path(cimp_mod, "default")
        with open(bs_p, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["retired_plan_shas"] = ["66" * 32]
        cp._write_private_bytes(bs_p, (json.dumps(doc) + "\n").encode("utf-8"), 0o600)
        with mock.patch.object(cp, "_write_retired_sidecar", side_effect=OSError(13, "Permission denied")):
            st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        hits = [a for a in st.activity if "retired-plan sidecar" in a and "Permission denied" in a]
        self.assertTrue(hits, st.activity)
        self.assertTrue(hits[0].split("  ", 1)[1].startswith("WARNING: "), hits)
        # The sync succeeds once the cause is gone: no warning on the next start
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        self.assertFalse([a for a in st2.activity if "retired-plan sidecar" in a], st2.activity)

    def test_reload_profile_logs_that_live_temp_turned_off(self):
        self._save_profile()
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy, start_stage=5)
        st.live_temp_enabled = True
        st.reload_profile()
        self.assertFalse(st.live_temp_enabled)
        self.assertTrue([a for a in st.activity if "Live temp turned OFF (profile reloaded)" in a], st.activity)
        n = len(st.activity)
        st.reload_profile()
        self.assertEqual(len(st.activity), n)

    def test_open_tui_picks_up_a_cli_cold_cycle_on_stage7_entry(self):
        st = self._make_ready_state()

        def _fake_burn_rc3(cm, _args):
            cb.mark_boot_armed(cm, "default", "t1", "bid-ext-burn", "burn")
            return vb.RC_FAULT

        buf = io.StringIO()
        with redirect_stdout(buf), \
             mock.patch.object(cb, "cmd_run", side_effect=_fake_burn_rc3), \
             mock.patch.object(ui, "read_bench_boot_id", return_value="bid-ext-burn"), \
             mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(buf, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(ui.run_interactive_burn_screen(st, test_row_only=False), vb.RC_FAULT)
        self.assertTrue(st._verify_owed())
        self.assertFalse(st.cold_cycled)
        # Nothing new on disk: nothing is picked up
        self.assertFalse(st.reload_cold_cycle_from_burnstate())
        # `./cimp cycle` in another terminal records the verified cold cycle
        cp.record_cold_cycle(cimp_mod, "default", "bid-ext-cyc", card_label="t1", cfg=st.eff,
                             cycled_live_macs=[st.eff["bench_mac"]])
        st.stage = 5
        scr = _ScriptedCursesScreen([ord("7"), ord("q")])
        with mock.patch.object(ui.curses, "noecho"), \
             mock.patch.object(ui.curses, "cbreak"), \
             mock.patch.object(ui.curses, "curs_set"), \
             mock.patch.object(ui.curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr, st)
        self.assertTrue(st.cold_cycled)
        self.assertEqual(st.cycle_boot_id, "bid-ext-cyc")
        self.assertFalse(st.burn_boot_id or st.require_cold_cycle or st.window_consumed)
        self.assertTrue(st._verify_owed())
        self.assertTrue([a for a in st.activity if "picked up from burnstate" in a], st.activity)



class TestTextLabelsAndNextLines(_EnvIsolatedTestCase):
    """NEXT lines fit 120 columns, name working commands and the real profile, and match the bench state."""

    def _state(self, stage=7):
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {
                "bench_host": "198.51.100.10", "bench_mac": "00:00:5e:00:00:01", "power": "ipmi", "offwait": 45,
                "log_dir": os.path.join(self.home, "logs"), "card": "t1",
            }},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.stage = stage
        return st

    def _fits(self, txt):
        self.assertLessEqual(len(" NEXT:   " + txt), 120, txt)

    def test_wrong_card_survives_cold_cycle_in_stage7_next(self):
        st = self._state()
        st.cold_cycled, st.cycle_boot_id = True, "bid-after"
        st.last_clean_refusal_rc = vb.RC_WRONG_CARD
        txt, colr = ui._next_step_text(st)
        self.assertIn("WRONG CARD", txt)
        self.assertNotIn("fresh hold", txt)
        self.assertEqual(colr, "red")
        self._fits(txt)

    def test_keep_the_power_on_is_only_said_for_a_burn_on_this_boot(self):
        """An older burn of the same or another card must not turn an arm-check into a burn fault, nor the other way round."""
        def note(rc, burn_boot="b-now", armed="b-now"):
            return cp.burn_fault_uncycled(cimp_mod, "default", {
                "armed_boot_id": armed, "reason": "burn", "suspect": {"card": "t1", "burn_rc": 3, "burn_boot_id": "b-old"},
                "verify_required": {"card": "t1", "rc": rc, "burn_boot_id": burn_boot},
            })
        for rc in (3, 255, 137, -9, "pending"):
            self.assertTrue(note(rc).startswith("KEEP THE POWER ON: "), rc)
            self.assertEqual(note(rc, burn_boot=""), note(rc), "an unknown burn boot counts as this one")
            self.assertEqual(note(rc, burn_boot="b-old"), "")
            self.assertEqual(note(rc, armed=""), "", "already cold-cycled")
            self.assertEqual(note(rc, armed="__corrupt__"), "")
        for rc in (0, 2, 6, 8, None, True):
            self.assertEqual(note(rc), "", rc)

        st = self._state(stage=7)
        cb.mark_boot_armed(cimp_mod, "default", "t1", "b-now", "arm-check", cfg=st.eff)
        st.require_cold_cycle, st.last_burn_rc_for_verify = True, 3  # left over from an earlier burn
        self.assertIn("Press [C]", ui._next_step_text(st)[0])
        st.verify_persist_failed = True  # the disk has no record of this burn, the session does
        self.assertIn("KEEP THE POWER ON", ui._next_step_text(st)[0])

        # the note of an earlier session keeps its advice until the bench was cold-cycled, also with `cimp cycle`
        for armed in (True, False):
            if not armed:
                cb.clear_burnstate(cimp_mod, "default", "t1")
            st = self._state(stage=1)
            st.require_cold_cycle, st.persisted_burn_note, st.persisted_burn_card = armed, cp.burn_fault_note(3), "t1"
            for draw in (ui._draw_stage1, ui._draw_stage6_launcher):
                scr = _StubScreen(40, 200)
                draw(scr, st, defaultdict(int), 3, 38)
                txt = " ".join(t for _, _, t in scr.drawn)
                self.assertEqual("Earlier session (t1): KEEP THE POWER ON" in txt, armed, draw.__name__)
                self.assertEqual("Earlier session (t1): BURN FAULT (rc=3); cold-cycled since then." in txt, not armed, draw.__name__)

    def test_plan_mismatch_after_a_hunt_is_not_a_card_mismatch(self):
        st = self._state(stage=4)
        st.last_hunt_rc = 3
        for summary, want in (("PLAN SHA MISMATCH: stop (bootrun exit 4)", "[S]"), ("DIE ID MISMATCH: stop", "IDENTITY MISMATCH")):
            st.last_hunt_summary = summary
            self.assertIn(want, ui._next_step_text(st)[0])

    def test_column_writes_count_as_rows_on_the_card(self):
        for line, want in (
            ("PARTIAL: 0 of 15 records, 1 of 4 column writes are on the card (rows []) and", (1, 19)),
            ("PARTIAL: 2 of 15 records, 0 of 4 column writes are on the card (rows [1, 2]) and", (2, 19)),
            ("PARTIAL: 2 of 15 records are on the card (rows [1, 2]) and", (2, 15)),
            ("PARTIAL (REGISTERS AT TARGET FOR DONE ROWS; ENGINES NOT VERIFIED): 3 of 15 records on card;", None),
        ):
            self.assertEqual(ui._parse_partial_counts([line]), want, line)

    def test_interrupted_verify_does_not_keep_the_last_verdict(self):
        st = self._state(stage=7)
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
        st.cold_cycled, st.cycle_boot_id = True, "b-new"
        st.verify_rc, st.verify_output = 0, ["VERIFIED"]
        with mock.patch.object(ui, "read_bench_boot_id", return_value="b-new"), \
             mock.patch.object(cb, "cmd_verify", side_effect=KeyboardInterrupt()) as m_v:
            with self.assertRaises(KeyboardInterrupt):
                st.run_cold_verify_capture()
        self.assertTrue(m_v.called, st.status_msg)
        self.assertEqual((st.verify_rc, st.verify_output), (None, []))

    def test_nothing_owed_after_discard_hold_cycle_does_not_ask_for_verify(self):
        st = self._state()
        st.cold_cycled, st.cycle_boot_id = True, "bid-after"
        st.last_clean_refusal_rc = None
        st.last_burn_rc_for_verify = None
        st.burn_rc = None
        txt, _c = ui._next_step_text(st)
        self.assertNotIn("[V]", txt)
        self.assertIn("nothing owed", txt)
        self._fits(txt)
        st.last_burn_rc_for_verify = vb.RC_FAULT
        self.assertIn("[V]", ui._next_step_text(st)[0])

    def test_stage1_next_after_passing_bench_test(self):
        st = self._state(stage=1)
        st.info = None
        st.bench_ok = True
        txt, _c = ui._next_step_text(st)
        self.assertIn("Bench OK", txt)
        self.assertNotIn("[T]", txt)
        st.bench_ok = None
        self.assertIn("[T]", ui._next_step_text(st)[0])

    def test_pico_label_shows_tail_not_slash(self):
        lbl = ui._pico_label("/dev/serial/by-id/usb-Raspberry_Pi_Pico_0000000000000000-if00")
        self.assertTrue(lbl.endswith("-if00"), lbl)
        self.assertNotEqual(lbl, "/")
        self.assertLessEqual(len(lbl), 32)
        self.assertEqual(ui._pico_label(""), "-")

    def test_conflict_next_lines_fit_and_one_profile_conflict_skips_rebind(self):
        st = self._state(stage=1)
        exit_txt = cp.split_nic_exit("default", "pb", {"00:00:5e:00:00:01"})
        cases = [
            ("unidentified_owed", "REFUSED: unidentified owed burnstate record(s)"),
            ("conflict", "profile 'default' (MACs 00:00:5e:00:00:01) and profile 'pb' (MACs 00:00:5e:00:00:02) "
                         "target different NICs of the same physical bench; " + exit_txt),
            ("conflict", "some other conflict"),
        ]
        for kind, msg in cases:
            st.bench_conflict_kind, st.bench_conflict_msg = kind, msg
            with mock.patch.object(st, "_refresh_bench_conflict", return_value=True):
                txt, _c = ui._next_step_text(st)
            self._fits(txt)
            self.assertNotIn("<profile>", txt)
        st.bench_conflict_kind, st.bench_conflict_msg = "conflict", "x; " + exit_txt
        with mock.patch.object(st, "_refresh_bench_conflict", return_value=True):
            txt, _c = ui._next_step_text(st)
            refusal = st._bench_conflict_refusal()
        self.assertNotIn("rebind", txt)
        self.assertNotIn("burnstate rebind", refusal)
        # Only the clear-identity exit: pointing pb at a NIC default names would still be two profiles on one bench
        self.assertIn("./cimp --profile pb config --unset bench_mac --unset wol_mac --unset bench_id", refusal)
        self.assertNotIn("--set bench_mac", refusal)
        self.assertEqual(len(ui._one_profile_exit_cmds(st.bench_conflict_msg)), 1)
        cols = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        scr = _StubScreen(40, 120)
        st.bench_conflict_kind, st.bench_conflict_msg = "unidentified_owed", "REFUSED: unidentified"
        with mock.patch.object(ui.curses, "A_REVERSE", 0, create=True):
            ui._draw_bench_conflict_panel(scr, st, cols, 3, 38)
        joined = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("./cimp --profile default config --set bench_mac=<mac>", joined)
        self.assertNotIn("<profile>", joined)
        scr2 = _StubScreen(40, 120)
        st.bench_conflict_kind, st.bench_conflict_msg = "conflict", "x; " + exit_txt
        ui._draw_bench_conflict_panel(scr2, st, cols, 3, 38)
        joined2 = "\n".join(t for _, _, t in scr2.drawn)
        self.assertIn("./cimp --profile pb config --unset bench_mac --unset wol_mac --unset bench_id", joined2)
        self.assertNotIn("REBIND default", joined2)

    def test_identity_conflict_on_snapshot_load_is_not_labelled_retired(self):
        st = self._state(stage=1)
        why = "REFUSED: bench identity conflict: split (owner-only recovery: ./cimp burnstate rebind --profile default)"
        with mock.patch.object(cp, "check_plan_not_abandoned", return_value=(False, why)):
            st.load_snapshot(self.snap_copy)
        self.assertEqual(st.retired_snapshot_reason, "")
        self.assertIn("bench identity conflict", st.bench_conflict_msg)
        self.assertFalse(any("RETIRED SNAPSHOT" in str(x) for x in st.activity))
        self.assertNotIn("RETIRED SNAPSHOT", st.status_msg)

    def test_replan_hint_names_current_label_for_same_die(self):
        txt = cp._format_replan_refusal("a1r", blocking_rp={"card": "a1", "die_id_sha256": "d" * 64}, want_die="d" * 64)
        self.assertIn("--card a1r --snap", txt)
        self.assertIn("abandoned as a1", txt)
        other = cp._format_replan_refusal("b2", blocking_rp={"card": "a1", "die_id_sha256": "d" * 64}, want_die="e" * 64)
        self.assertIn("--card a1 --snap", other)

    def test_no_lab_specific_console_text(self):
        with open(ui.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("arm-checked + partial-verified", src)

    def test_partial_zero_rows_says_nothing_programmed(self):
        st = self._state()
        st.verify_rc = vb.RC_PARTIAL
        st.after_snap_path = self.snap_copy
        st.after_info = {"summary": {}}
        st.verify_output = ["PARTIAL: 0 of 15 records are on the card (rows [])"]
        with mock.patch.object(ui, "_is_clean_partial_burn_rc", return_value=True):
            txt, _c = ui._next_step_text(st)
        self.assertIn("NOTHING PROGRAMMED", txt)
        self.assertNotIn("[U]", txt)
        self._fits(txt)
        st.verify_output = ["PARTIAL: 2 of 15 records are on the card (rows [1, 2])"]
        with mock.patch.object(ui, "_is_clean_partial_burn_rc", return_value=True):
            self.assertIn("[U]", ui._next_step_text(st)[0])


class TestWalkthroughSafetyWording(_EnvIsolatedTestCase):
    _state = TestTextLabelsAndNextLines._state

    def test_hold_refusal_names_armed_controller_not_hold(self):
        st = self._state(stage=7)
        st.burn_boot_id, st.require_cold_cycle = "", False
        with mock.patch.object(st, "_verify_owed", return_value=False):
            self.assertIn("a hold is active", st._hold_refusal("cold-cycle first."))
        st.burn_boot_id, st.require_cold_cycle, st.last_burn_rc_for_verify = "bid-armed", True, 2
        msg = st._hold_refusal("cold-cycle first.")
        self.assertIn("controller armed", msg)
        self.assertIn("rc=2", msg)
        self.assertIn("Stage 7 [C]", msg)
        self.assertNotIn("hold is active", msg)
        st.goldilocks_seen = True
        with mock.patch.object(ui, "read_bench_boot_id", return_value="bid-armed"):
            st.cold_cycled, st.cycle_boot_id = True, "bid-armed"
            self.assertFalse(st.run_cold_verify_capture())
        self.assertFalse(any("hold is active" in str(x) for x in st.activity), st.activity)

    def test_one_profile_conflict_lists_real_profiles_and_never_rebind(self):
        st = self._state(stage=1)
        detail, _names = (
            cp.ONE_PROFILE_PHRASE + ": profile 'spare' (MAC 00:00:5e:00:00:01) also targets this physical bench "
            "(present NICs 00:00:5e:00:00:01), which profile 'bench1' is running; keep one profile per bench: either "
            "run this bench as profile 'spare' and stop using 'bench1', or clear 'spare''s identity with "
            "`./cimp --profile spare config --unset bench_mac --unset wol_mac --unset bench_id`", ["spare"])
        err = cp.BenchIdentityConflictError(detail, profiles=["spare"], profile="bench1")
        info = ui._conflict_info_from_obj(err, profile="bench1")
        self.assertEqual(sorted(info["profiles"]), ["bench1", "spare"])
        self.assertNotIn("per", info["profiles"])
        st.bench_conflict_kind, st.bench_conflict_msg = "conflict", str(err)
        st.bench_conflict_profiles = info["profiles"]
        cols = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        scr = _StubScreen(40, 120)
        with mock.patch.object(ui.curses, "A_REVERSE", 0, create=True):
            ui._draw_bench_conflict_panel(scr, st, cols, 3, 38)
        joined = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("./cimp --profile spare config --unset bench_mac --unset wol_mac --unset bench_id", joined)
        self.assertNotIn("Confirm with exact typed word: REBIND", joined)
        self.assertNotIn(", per", joined)
        with mock.patch.object(st, "_refresh_bench_conflict", return_value=True):
            txt, _c = ui._next_step_text(st)
        self.assertNotIn("REBIND", txt)


class TestNoviceWalkthroughUx(_EnvIsolatedTestCase):
    """Screens a first-time operator reads: Stage 4 start, Stage 1 owed/retired/replan, Stage 7 recovery and [K]."""

    def _col(self):
        return {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}

    def _state(self, stage=1):
        cimp_mod.save_file({
            "version": 1,
            "default_profile": "default",
            "profiles": {"default": {
                "bench_host": "198.51.100.10", "bench_mac": "00:00:5e:00:00:01", "power": "ipmi", "offwait": 45,
                "log_dir": os.path.join(self.home, "logs"), "card": "t1",
            }},
        })
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_copy)
        st.stage = stage
        return st

    def _text(self, scr):
        return "\n".join(t for _, _, t in scr.drawn)

    def test_stage4_right_after_hunt_shows_starting_not_idle(self):
        st = self._state(stage=4)
        st.hunt_proc = _AliveHuntProc()
        st.watch_snap = {"phase": ("IDLE", "no run active (last log activity ? ago)"), "shots": [], "boots": [],
                         "trips": [], "tally": {}}
        with mock.patch.object(st, "_watch_snap_is_stale_pre_cycle", return_value=False):
            scr = _StubScreen(36, 120)
            ui._draw_stage4(scr, st, self._col(), 3, 33)
        txt = self._text(scr)
        self.assertIn("STARTING", txt)
        self.assertNotIn("PHASE:   IDLE", txt)
        self.assertIn("hunt running; waiting for the first shot", txt)
        self.assertNotIn("press [G] to start", txt)
        st.hunt_proc = None
        with mock.patch.object(st, "_watch_snap_is_stale_pre_cycle", return_value=False):
            scr2 = _StubScreen(36, 120)
            ui._draw_stage4(scr2, st, self._col(), 3, 33)
        self.assertIn("PHASE:   IDLE", self._text(scr2))
        self.assertIn("press [G] to start", self._text(scr2))

    def test_stage1_with_verify_owed_marks_snapshot_as_pre_burn(self):
        st = self._state(stage=1)
        self.assertTrue(st.info)
        with mock.patch.object(st, "_verify_owed", return_value=True):
            scr = _StubScreen(36, 120)
            ui._draw_stage1(scr, st, self._col(), 3, 33)
            hdr = _StubScreen(36, 120)
            ui._draw_header_and_footer(hdr, st, self._col(), "")
        txt = self._text(scr)
        self.assertIn("LAST VERIFIED (before the unverified burn)", txt)
        self.assertNotIn("next row", txt)
        self.assertNotIn("LOADED:", txt)
        self.assertIn("pre-burn, verify owed", self._text(hdr))
        scr_ok = _StubScreen(36, 120)
        ui._draw_stage1(scr_ok, st, self._col(), 3, 33)
        self.assertIn("LOADED:", self._text(scr_ok))
        self.assertIn("next row", self._text(scr_ok))

    def test_refused_retired_load_is_not_shown_as_loaded(self):
        st = self._state(stage=1)
        st.retired_snapshot_reason = "REFUSED: snapshot retired"
        scr = _StubScreen(36, 120)
        ui._draw_stage1(scr, st, self._col(), 3, 33)
        hdr = _StubScreen(36, 120)
        ui._draw_header_and_footer(hdr, st, self._col(), "")
        txt = self._text(scr)
        self.assertIn("REFUSED (RETIRED): %s" % os.path.basename(self.snap_copy), txt)
        self.assertNotIn("LOADED:", txt)
        top_line = [t for y, _x, t in hdr.drawn if y == 0][0]
        self.assertIn("snapshot REFUSED: retired", top_line)
        self.assertNotIn("(SM ", top_line)
        # Enter does not move on to Stage 2
        scr_k = _ScriptedCursesScreen([10, ord("q")])
        with mock.patch.object(ui.curses, "noecho"), mock.patch.object(ui.curses, "cbreak"), \
                mock.patch.object(ui.curses, "curs_set"), mock.patch.object(ui.curses, "has_colors", return_value=False), \
                mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr_k, st)
        self.assertEqual(st.stage, 1)
        self.assertTrue(any("retired and cannot be planned" in ln for ln in st.activity), st.activity)

    def test_replan_same_boot_explains_cold_cycle_and_new_boot_clears(self):
        st = self._state(stage=1)
        rp = [{"card": "t1", "burn_boot_id": "bid-burn", "abandon_boot_id": "bid-ab"}]
        st.snap_fresh_capture = True
        st.snap_captured_boot_id = "bid-ab"
        with mock.patch.object(st, "_get_replan_required", return_value=rp):
            self.assertTrue(st._replan_capture_same_boot())
            self.assertFalse(st._fresh_replan_ready())
            nxt, _c = ui._next_step_text(st)
            scr = _StubScreen(36, 120)
            ui._draw_stage1(scr, st, self._col(), 3, 33)
        self.assertIn("same boot as the abandon", nxt)
        self.assertIn("Stage 7 [C]", nxt)
        self.assertLessEqual(len(" NEXT:   " + nxt), 120, nxt)
        txt = " ".join(self._text(scr).split())
        self.assertIn("same boot as the abandon", txt)
        self.assertNotIn("press [R] for fresh cold capture -> Stage 2", txt)
        st.snap_captured_boot_id = "bid-new"
        with mock.patch.object(st, "_get_replan_required", return_value=rp), \
                mock.patch.object(st, "_check_plan_not_abandoned", return_value=(True, "")):
            self.assertFalse(st._replan_capture_same_boot())
            self.assertTrue(st._fresh_replan_ready())
            nxt2, _c = ui._next_step_text(st)
            scr2 = _StubScreen(36, 120)
            ui._draw_stage1(scr2, st, self._col(), 3, 33)
        self.assertNotIn("same boot", nxt2)
        self.assertNotIn("REPLAN REQUIRED", self._text(scr2))
        msg = cp._retired_die_stale_refusal(
            {"replan_required": [{"card": "t1", "die_id_sha256": "d" * 64, "burn_boot_id": "bid-burn",
                                  "abandon_boot_id": "bid-ab", "abandon_ts": "2026-01-01T00:00:00Z"}]},
            die_id_sha256="d" * 64, snapshot_sha256="", card_label="t1",
            fresh_capture=True, captured_boot_id="bid-ab", captured_ts="2026-01-02T00:00:00Z")
        self.assertIn("same boot as the abandon does not count", msg)

    def test_stage7_missing_plan_shows_recovery_copy_location_wrapped(self):
        st = self._state(stage=7)
        st.verify_clear_refused = True
        st.verify_clear_refused_reason = "burned plan file missing"
        st.verify_clear_recovery_loc = "/opt/vfi/plans/t1/"
        with mock.patch.object(st, "_verify_owed", return_value=True), \
                mock.patch.object(st, "can_abandon_verify_required", return_value=(True, "")):
            scr = _StubScreen(40, 120)
            ui._draw_stage7(scr, st, self._col(), 3, 38)
        txt = " ".join(self._text(scr).split())
        self.assertIn("Recovery copy on bench: /opt/vfi/plans/t1/", txt)
        self.assertIn("plan_sha256", txt)

    def test_media_ok_ack_updates_next_and_receipt(self):
        st = self._state(stage=7)
        st.verify_rc = getattr(vb, "RC_MEDIA_UNVERIFIED", 7)
        st.cold_cycled, st.cycle_boot_id = True, "bid-v"
        with mock.patch.object(st, "_is_media_functional_owed", return_value=False):
            before, _c = ui._next_step_text(st)
            self.assertIn("NVDEC", before)
            st.media_acked_card = "t1"
            after, colr = ui._next_step_text(st)
            scr = _StubScreen(40, 120)
            ui._draw_stage7(scr, st, self._col(), 3, 38)
        self.assertIn("Media acknowledged for t1", after)
        self.assertNotIn("NVDEC", after)
        self.assertEqual(colr, "green")
        self.assertLessEqual(len(" NEXT:   " + after), 120, after)
        self.assertIn("MEDIA ACKNOWLEDGED", self._text(scr))

    def test_b275_hbm_autoswitch_preserves_report_and_stage4_completed_hunt_unblocked(self):
        """Regression b275:
        1) Zero-flag HBM [R] Die-ID auto-switch preserves hbm_report/hbm_report_lines and renames receipt.
        2) Stage 4 NO_ON_HOLD=1 hunt on a completed card after fresh Stage 1 [E] skips stale remote-plan SHA check.
        3) Stage 7 hides [F]FlashA100 on working native 0x20B5 (GFW=0x3ff).
        4) NVLink label no longer claims '(No HW Fingers)'.
        5) _prompt_line allow_empty uses '(Esc cancels)' and Stage 6 BurnAll uses explain modal box.
        """
        from pathlib import Path
        import mem_runner as mr

        with tempfile.TemporaryDirectory() as td:
            plans_dir = Path(td) / "plans"
            plans_dir.mkdir(mode=0o700)
            snap_src = json.loads(Path(SNAP_FIXTURE).read_text(encoding="utf-8"))
            snap_a1 = json.loads(json.dumps(snap_src))
            snap_a1["rows"][8] = "0xdeadbeef"
            snap_a1_p = plans_dir / "a1-cold.json"
            snap_a1_p.write_text(json.dumps(snap_a1), encoding="utf-8")

            snap_a10_old = json.loads(json.dumps(snap_src))
            snap_a10_old["regs"]["DEVIDA"] = "0x000020b5"
            snap_a10_old["regs"]["GFW_BOOT_118234"] = "0x000003ff"
            snap_a10_old["regs"]["FBP_DISABLE"] = snap_a10_old["regs"]["FBP_DEFECTIVE"]
            snap_a10_old_p = plans_dir / "a10-cold-old.json"
            snap_a10_old_p.write_text(json.dumps(snap_a10_old), encoding="utf-8")

            snap_a10_new = json.loads(json.dumps(snap_a10_old))
            snap_a10_new["utc"] = "2026-12-06T20:00:00Z"
            snap_a10_new_p = plans_dir / "a10-cold-new.json"
            snap_a10_new_p.write_text(json.dumps(snap_a10_new), encoding="utf-8")

            die_a10 = ui._snapshot_die_id_sha256(str(snap_a10_old_p))
            old_sha = cp.fc.sha256_file(str(snap_a10_old_p))

            # 1. HBM [R] Die-ID auto-switch preserves report and renames receipt
            st = ui.UIState(cimp_mod, "default", card_label="")
            st.cards = {
                "a1": {"bdf": "0000:05:00.0", "plan_local": str(plans_dir), "die_dump": "a1-cold.json", "snapshot_local": str(snap_a1_p)},
                "a10": {"bdf": "0000:05:00.0", "plan_local": str(plans_dir), "die_dump": "a10-cold-old.json", "snapshot_local": str(snap_a10_old_p),
                        "die_id_sha256": die_a10, "plan_files": "a10-plan.json a10-cold-old.json", "plan_remote": "/opt/vfi/plans/a10",
                        "snapshot_sha256": old_sha},
            }
            st.card_label = "a1"
            st.card_cfg = dict(st.cards["a1"])
            fake_rec = plans_dir / "a1-memtest-20261206T000000Z.receipt.json"
            fake_rep = ui.bp.run_triage(
                log_lines=["Standard 5-minute test PASSed", "100 iteration. Passed 10.0 seconds"],
                vram_gib=80.0,
            )
            fake_rep["card_identity"] = {"card_label": "a1", "die_id_sha256": die_a10, "bdf": "0000:05:00.0"}
            ui.bp.save_receipt(fake_rep, str(fake_rec))
            fake_res = {"ok": True, "receipt_path": str(fake_rec), "report": fake_rep,
                        "ifttt": {"code": "VERIFIED_CLEAN_80GB", "headline": "Clean", "steps": []}}
            with mock.patch.object(mr, "run_mem_e2e", return_value=fake_res):
                ok, _msg = st.hbm_run_memtest(target_mode="bench")
            self.assertTrue(ok)
            self.assertEqual(st.card_label, "a10")
            self.assertIsNotNone(st.hbm_report)
            self.assertTrue(len(st.hbm_report_lines) > 0)
            self.assertTrue(os.path.basename(st.hbm_last_receipt_path).startswith("a10-memtest-"))

            # 2. Completed card fresh snapshot supersedes old plan_files -> check_remote_plan_shas NOT called
            st.load_snapshot(str(snap_a10_new_p), _from_live_capture=True)
            st.preview = {"state": "empty", "detail": "Select at least one unlock group"}
            st.eff["bench_host"] = "192.0.2.10"
            st.eff["log_dir"] = str(Path(td) / "logs")
            with mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")), \
                 mock.patch.object(st, "_controller_lock_busy", return_value=False), \
                 mock.patch.object(st, "_enforce_bench_gate", return_value=(True, "", {})), \
                 mock.patch.object(ui, "probe_bench_locks_free", return_value=(True, "")), \
                 mock.patch.object(ui, "check_remote_plan_shas", side_effect=AssertionError("stale remote plan must not block completed card hunt")), \
                 mock.patch.object(ui.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(ui.subprocess, "Popen", return_value=mock.Mock(pid=4242, poll=lambda: None)):
                self.assertTrue(st.start_hunt(), st.status_msg)

            # 3. Working native A100 snapshot hides [F]FlashA100 on Stage 7
            self.assertTrue(ui._snapshot_shows_working_a100(st))

            # 4. NVLink label factual (no '(No HW Fingers)')
            for row in (list(cp.FUSE_CATALOG) + list(cp.RED_FUSE_CATALOG)):
                if row.get("key") == "nvlink":
                    self.assertNotIn("no hw fingers", row.get("label", "").lower())
                    self.assertNotIn("fingers", row.get("detail", "").lower())

            # 5. Stage 6 BurnAll source passes explain= modal box and concise prompt, and HBM [R] box matches default
            ui_src = Path(ui.__file__).read_text(encoding="utf-8")
            self.assertIn('title="CONFIRM BURN ALL (%d %s write(s))" % (n_total, _tier_lbl)', ui_src)
            self.assertIn("Press Enter to run on default [%s], or press Esc to cancel safely.", ui_src)
            self.assertIn('hint = " (Esc cancels)"', ui_src)
            cp_src = Path(cp.__file__).read_text(encoding="utf-8")
            self.assertIn("cimp-temp-driver-tainted.boot_id", cp_src)
            self.assertIn(".dirty-post-driver", cp_src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
