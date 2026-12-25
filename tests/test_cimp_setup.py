"""Tests for guided bench profile setup (`cimp setup`) and 0600 password file handling."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)

import base64
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
CIMP_DIR = REPO / "tools" / "cimp"
if str(CIMP_DIR) not in sys.path:
    sys.path.insert(0, str(CIMP_DIR))

import cimp as cimp_mod  # noqa: E402
import cimp_plan as cp_mod  # noqa: E402
import cimp_setup  # noqa: E402


def _fake_ed25519_key(seed: bytes) -> tuple[str, str]:
    """Return (base64_blob, SHA256:fingerprint) for deterministic fake ssh-ed25519 keys."""
    b64 = base64.b64encode(seed).decode("ascii")
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(seed).digest()).decode("ascii").rstrip("=")
    return b64, fp


class TestSetupHelpers(unittest.TestCase):
    def test_parse_ip_neigh_and_choose_pico(self) -> None:
        neigh = (
            "192.0.2.10 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
            "192.0.2.11 dev eth0 FAILED\n"
            "224.0.0.251 dev eth0 lladdr 01:00:5e:00:00:fb PERMANENT\n"
            "127.0.0.1 dev lo lladdr 00:00:00:00:00:00 REACHABLE\n"
            "192.0.2.20 dev eth0 lladdr 00:00:5e:00:53:20 STALE\n"
        )
        cands = cimp_setup.parse_ip_neigh_candidates(neigh, cimp_mod)
        self.assertEqual([c["ip"] for c in cands], ["192.0.2.10", "192.0.2.20"])
        self.assertEqual(cands[0]["mac"], "00:00:5e:00:53:01")

        pico = cimp_setup.choose_best_pico_path(
            ["/dev/serial/by-id/usb-FTDI_UART-if00", "/dev/serial/by-id/usb-MicroPython_Board_in_FS_mode_DEMO-if00"],
            ["/dev/ttyACM0"],
        )
        self.assertIn("MicroPython", pico)
        self.assertEqual(cimp_setup.choose_best_pico_path([], ["/dev/ttyACM1", "/dev/ttyACM0"]), "/dev/ttyACM0")

    def test_0600_ssh_password_file_refuses_loose_perms_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cimp-pw-") as td:
            cfg = Path(td) / "config.json"
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg)}, clear=False):
                os.environ.pop("CIMP_SSH_PASSWORD", None)
                cimp_mod.set_session_ssh_password("travel", "")
                p = Path(cimp_mod.write_ssh_password_file("travel", "s3cr3t-pass"))
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
                self.assertEqual(cimp_mod.ssh_password("travel"), "s3cr3t-pass")
                self.assertIn("0600 file (masked)", cimp_mod.password_status("travel"))

                # Loose permissions MUST be refused
                os.chmod(p, 0o644)
                self.assertIsNone(cimp_mod.read_ssh_password_file("travel"))
                self.assertIn("refused", cimp_mod.password_status("travel"))

                # Symlink MUST be refused
                target = Path(td) / "real.txt"
                target.write_text("leak\n", encoding="utf-8")
                os.chmod(target, 0o600)
                p.unlink()
                p.symlink_to(target)
                self.assertIsNone(cimp_mod.read_ssh_password_file("travel"))
                with self.assertRaises(PermissionError):
                    cimp_mod.write_ssh_password_file("travel", "newpass")


class TestSetupWizardFlowAndGates(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="cimp-setup-test-")
        self.root = Path(self._td.name)
        self.cfg_path = self.root / "config" / "config.json"
        self.kh_path = self.root / "known_hosts"
        self.bs_dir = self.root / "bench-state"
        self.bs_dir.mkdir(mode=0o700)
        self.key_b64, self.key_fp = _fake_ed25519_key(b"fake-ed25519-bench-key-0001")
        self.other_b64, self.other_fp = _fake_ed25519_key(b"fake-ed25519-OTHER-key-9999")
        self.scanned = [{
            "key_type": "ssh-ed25519",
            "key_b64": self.key_b64,
            "fingerprint": self.key_fp,
            "label": "ED25519 (256-bit)",
            "raw_line": f"192.0.2.10 ssh-ed25519 {self.key_b64}",
        }]
        self._env_patch = mock.patch.dict(os.environ, {
            "CIMP_CONFIG": str(self.cfg_path),
            "CIMP_BENCH_STATE_DIR": str(self.bs_dir),
            "CIMP_TELEMETRY": "0",
            "DO_NOT_TRACK": "1",
        }, clear=False)
        self._env_patch.start()
        os.environ.pop("CIMP_SSH_PASSWORD", None)

    def tearDown(self) -> None:
        cimp_mod.set_session_ssh_password("travel", "")
        cimp_mod.set_session_ssh_password("ipmi_bench", "")
        cimp_mod.set_session_ssh_password("dup_bench", "")
        self._env_patch.stop()
        self._td.cleanup()

    def test_wol_setup_confirms_host_key_autofills_and_runs_config_test(self) -> None:
        probe_out = {
            "ok_ssh": True,
            "identity": {"ok_ssh": True, "live_macs": ["00:00:5e:00:53:01"], "usb_macs": [], "bench_id": ""},
            "live_macs": ["00:00:5e:00:53:01"],
            "non_usb_macs": ["00:00:5e:00:53:01"],
            "usb_macs": [],
            "primary_mac": "00:00:5e:00:53:01",
            "bench_id": "",
            "pico_by_id": ["/dev/serial/by-id/usb-Raspberry_Pi_Pico_DEMO-if00"],
            "pico_acm": ["/dev/ttyACM0"],
            "pico_port": "/dev/serial/by-id/usb-Raspberry_Pi_Pico_DEMO-if00",
            "bmc_ip": "",
            "gpus": ["0000:01:00.0=0x20c2"],
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            mock.patch.object(cimp_setup, "probe_bench_readonly", return_value=probe_out),
            mock.patch.object(cimp_mod, "run_checks", return_value=0) as m_checks,
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                [
                    "--yes", "--profile", "travel", "--host", "192.0.2.10",
                    "--auth", "key", "--power", "wol",
                    "--accept-host-key", self.key_fp,
                ],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(m_checks.call_count, 1)
        stdout_s = out.getvalue()
        self.assertIn(self.key_fp, stdout_s)
        self.assertIn("DHCP", stdout_s)

        # Verify strict host key pinned in 0600 known_hosts
        self.assertTrue(self.kh_path.is_file())
        self.assertEqual(stat.S_IMODE(self.kh_path.stat().st_mode), 0o600)
        self.assertIn(self.key_b64, self.kh_path.read_text(encoding="utf-8"))

        # Verify saved config has strict host keys, permanent MAC, wol_mac, and by-id Pico path
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        prof = data["profiles"]["travel"]
        self.assertEqual(prof["bench_host"], "192.0.2.10")
        self.assertEqual(prof["ssh_host_keys"], "strict")
        self.assertEqual(prof["bench_mac"], "00:00:5e:00:53:01")
        self.assertEqual(prof["wol_mac"], "00:00:5e:00:53:01")
        self.assertEqual(prof["pico_port"], "/dev/serial/by-id/usb-Raspberry_Pi_Pico_DEMO-if00")
        self.assertEqual(prof["power"], "wol")

    def test_ipmi_and_password_go_to_0600_files_never_echoed(self) -> None:
        probe_out = {
            "ok_ssh": True,
            "identity": {"ok_ssh": True, "live_macs": ["00:00:5e:00:53:11"], "usb_macs": [], "bench_id": ""},
            "live_macs": ["00:00:5e:00:53:11"],
            "non_usb_macs": ["00:00:5e:00:53:11"],
            "usb_macs": [],
            "primary_mac": "00:00:5e:00:53:11",
            "bench_id": "",
            "pico_by_id": [],
            "pico_acm": ["/dev/ttyACM0"],
            "pico_port": "/dev/ttyACM0",
            "bmc_ip": "192.0.2.99",
            "gpus": [],
        }
        ssh_secret = "UltraSecretSSH_99!"
        ipmi_secret = "UltraSecretBMC_88!"
        prompts = iter([
            "n",               # scan LAN neighbors? no
            "192.0.2.11",      # bench host
            "root",            # user
            "22",              # port
            "y",               # confirm SSH host key fingerprint
            "password",        # ssh auth
            "ipmi",            # power control
            "",                # BMC host blank -> auto-fill from probe
            "ADMIN",           # BMC user
        ])
        secrets = iter([ssh_secret, ipmi_secret])
        out, err = io.StringIO(), io.StringIO()
        out.isatty = lambda: True  # type: ignore[method-assign]
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            mock.patch.object(cimp_setup, "probe_bench_readonly", return_value=probe_out),
            mock.patch.object(cimp_mod, "run_checks", return_value=0),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                "ipmi_bench",
                ["--profile", "ipmi_bench"],
                input_fn=lambda _p="": next(prompts),
                getpass_fn=lambda _p="": next(secrets),
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 0, err.getvalue())

        # Secrets MUST NOT appear in stdout, stderr, or config.json
        combined = out.getvalue() + err.getvalue() + self.cfg_path.read_text(encoding="utf-8")
        self.assertNotIn(ssh_secret, combined)
        self.assertNotIn(ipmi_secret, combined)

        # Both secrets saved in 0600 files
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        prof = data["profiles"]["ipmi_bench"]
        self.assertEqual(prof["ipmi_host"], "192.0.2.99")
        ipmi_pf = Path(prof["ipmi_passfile"])
        ssh_pf = Path(cimp_mod.ssh_password_file("ipmi_bench"))
        self.assertEqual(stat.S_IMODE(ipmi_pf.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(ssh_pf.stat().st_mode), 0o600)
        self.assertEqual(ipmi_pf.read_text(encoding="utf-8").strip(), ipmi_secret)
        self.assertEqual(ssh_pf.read_text(encoding="utf-8").strip(), ssh_secret)

    def test_refuses_host_key_conflict_and_unconfirmed_key(self) -> None:
        # 1. Existing conflicting key in known_hosts -> REFUSE
        self.kh_path.write_text(f"192.0.2.10 ssh-ed25519 {self.other_b64}\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                ["--yes", "--profile", "travel", "--host", "192.0.2.10", "--accept-host-key", self.key_fp],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 1)
        self.assertIn("host key mismatch", err.getvalue().lower())
        self.assertFalse(self.cfg_path.exists())

        # 2. Wrong --accept-host-key fingerprint -> REFUSE
        self.kh_path.unlink()
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                ["--yes", "--profile", "travel", "--host", "192.0.2.10", "--accept-host-key", self.other_fp],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 1)
        self.assertIn("does not match", err.getvalue().lower())
        self.assertFalse(self.kh_path.exists())

    def test_identity_and_bench_id_gates_are_not_weakened(self) -> None:
        # Pre-seed an existing profile owning MAC 00:00:5e:00:53:01 and bench_id="bench-alpha"
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cfg_path.write_text(json.dumps({
            "version": 1,
            "default_profile": "home",
            "profiles": {
                "home": {
                    "bench_host": "192.0.2.81",
                    "bench_mac": "00:00:5e:00:53:01",
                    "bench_id": "bench-alpha",
                    "bench_id_anchored": 1,
                    "ssh_host_keys": "strict",
                },
            },
        }), encoding="utf-8")

        # 1. Second profile targeting the SAME bench MAC -> REFUSED by one_profile_per_bench_conflict
        probe_dup = {
            "ok_ssh": True,
            "identity": {"ok_ssh": True, "live_macs": ["00:00:5e:00:53:01"], "usb_macs": [], "bench_id": "bench-alpha"},
            "live_macs": ["00:00:5e:00:53:01"],
            "non_usb_macs": ["00:00:5e:00:53:01"],
            "usb_macs": [],
            "primary_mac": "00:00:5e:00:53:01",
            "bench_id": "bench-alpha",
            "pico_by_id": [],
            "pico_acm": [],
            "pico_port": "",
            "bmc_ip": "",
            "gpus": [],
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            mock.patch.object(cimp_setup, "probe_bench_readonly", return_value=probe_dup),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                ["--yes", "--profile", "dup_bench", "--host", "192.0.2.10", "--accept-host-key", self.key_fp, "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 1)
        self.assertIn("REFUSED", err.getvalue())
        self.assertNotIn("dup_bench", json.loads(self.cfg_path.read_text(encoding="utf-8"))["profiles"])

        # 2. Editing existing anchored profile `home` when remote bench reports different/missing bench_id -> REFUSED
        probe_wrong_bid = dict(probe_dup, bench_id="bench-beta", primary_mac="00:00:5e:00:53:99",
                               live_macs=["00:00:5e:00:53:99"], non_usb_macs=["00:00:5e:00:53:99"])
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            mock.patch.object(cimp_setup, "probe_bench_readonly", return_value=probe_wrong_bid),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                ["--yes", "--profile", "home", "--host", "192.0.2.10", "--accept-host-key", self.key_fp, "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 1)
        self.assertIn("bench_id", err.getvalue())
        self.assertEqual(
            json.loads(self.cfg_path.read_text(encoding="utf-8"))["profiles"]["home"]["bench_id"],
            "bench-alpha",
        )

        # 3. Identity edit lock check blocks setup when profile has owed state
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cp_mod, "check_identity_edit_lock_free", return_value=(False, "REFUSED: verify_required owed")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod,
                None,
                ["--yes", "--profile", "home", "--host", "192.0.2.10", "--accept-host-key", self.key_fp, "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 1)
        self.assertIn("verify_required owed", err.getvalue())



    def test_s1_s2_s3_known_hosts_strict_trust_rules(self) -> None:
        """S1 (no silent extra keys on match / pin only confirmed), S2 (different key type refused), S3 (@revoked refused)."""
        rsa_b64, rsa_fp = _fake_ed25519_key(b"fake-rsa-bench-key-2222222222")
        ecdsa_b64, ecdsa_fp = _fake_ed25519_key(b"fake-ecdsa-bench-key-33333333")
        rec_ed = self.scanned[0]
        rec_rsa = {
            "key_type": "ssh-rsa", "key_b64": rsa_b64, "fingerprint": rsa_fp,
            "label": "RSA (3072-bit)", "raw_line": f"192.0.2.10 ssh-rsa {rsa_b64}",
        }
        rec_ecdsa = {
            "key_type": "ecdsa-sha2-nistp256", "key_b64": ecdsa_b64, "fingerprint": ecdsa_fp,
            "label": "ECDSA (256-bit)", "raw_line": f"192.0.2.10 ecdsa-sha2-nistp256 {ecdsa_b64}",
        }

        # S1a: known_hosts has ED25519; host also presents unseen RSA -> match, and pin_host_keys adds NOTHING!
        self.kh_path.write_text(f"192.0.2.10 ssh-ed25519 {self.key_b64}\n", encoding="utf-8")
        st, _det = cimp_setup.inspect_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ed, rec_rsa])
        self.assertEqual(st, "match")
        cimp_setup.pin_host_keys_to_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ed, rec_rsa], cimp_mod)
        kh_after = self.kh_path.read_text(encoding="utf-8")
        self.assertNotIn(rsa_b64, kh_after)
        self.assertEqual(len(kh_after.strip().splitlines()), 1)

        # S1b: --accept-host-key pins ONLY the single confirmed fingerprint, never extra unconfirmed keys
        self.kh_path.unlink()
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=([rec_ed, rec_rsa], "")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod, None,
                ["--yes", "--profile", "travel", "--host", "192.0.2.10",
                 "--accept-host-key", self.key_fp, "--skip-probe", "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
        kh_pinned = self.kh_path.read_text(encoding="utf-8")
        self.assertIn(self.key_b64, kh_pinned)
        self.assertNotIn(rsa_b64, kh_pinned)

        # S2: host known under ssh-rsa, live server presents ONLY ssh-ed25519 -> REFUSED as conflict!
        self.kh_path.write_text(f"192.0.2.10 ssh-rsa {rsa_b64}\n", encoding="utf-8")
        st2, det2 = cimp_setup.inspect_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ed])
        self.assertEqual(st2, "conflict")
        self.assertIn("another key type", det2.lower())
        with self.assertRaises(PermissionError):
            cimp_setup.pin_host_keys_to_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ed], cimp_mod)

        # S3: @revoked entry (specific host OR wildcard *) -> REFUSED as conflict!
        self.kh_path.write_text(f"@revoked 192.0.2.10 ssh-ed25519 {self.key_b64}\n", encoding="utf-8")
        st3, det3 = cimp_setup.inspect_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ed])
        self.assertEqual(st3, "conflict")
        self.assertIn("revoked", det3.lower())

        self.kh_path.write_text(f"@revoked * ecdsa-sha2-nistp256 {ecdsa_b64}\n", encoding="utf-8")
        st3b, det3b = cimp_setup.inspect_known_hosts(self.kh_path, "192.0.2.10", 22, "192.0.2.10", [rec_ecdsa])
        self.assertEqual(st3b, "conflict")
        self.assertIn("revoked", det3b.lower())

    def test_s4_stale_ssh_pass_removed_on_keyring_and_auth_switch(self) -> None:
        """S4: old 0600 ssh.pass is removed when config --store-password saves to keyring or auth switches away from password."""
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cfg_path.write_text(json.dumps({
            "version": 1, "default_profile": "travel",
            "profiles": {"travel": {"bench_host": "192.0.2.10", "ssh_auth": "password"}},
        }), encoding="utf-8")
        pf = Path(cimp_mod.write_ssh_password_file("travel", "old-file-pw"))
        self.assertTrue(pf.is_file())

        # 1. config --store-password stores in keyring AND removes ssh.pass so keyring wins
        store = {}
        class _FakeKeyring:
            def set_password(self, svc, prof, val):
                store[(svc, prof)] = val
            def get_password(self, svc, prof):
                return store.get((svc, prof))
        fk = _FakeKeyring()
        out = io.StringIO()
        import argparse as _ap
        ns = _ap.Namespace(
            profile="travel", list=False, set=None, unset=None, yes=False, show=False,
            json=False, test=False, write_bench_conf=None, store_password=True,
            find_bench=False, init_bench_id=False, reanchor_bench_id=False,
        )
        with (
            mock.patch.object(cimp_mod, "_keyring", return_value=fk),
            mock.patch("getpass.getpass", return_value="new-keyring-pw"),
            redirect_stdout(out),
        ):
            rc = cimp_mod.cmd_config(ns)
            self.assertEqual(rc, 0)
            self.assertFalse(pf.exists(), "old ssh.pass must be deleted when keyring entry is stored")
            self.assertEqual(cimp_mod.ssh_password("travel"), "new-keyring-pw")
        self.assertIn("removed old 0600 SSH password file", out.getvalue())

        # 2. Switching ssh_auth from password to key via `cimp setup` deletes stale ssh.pass
        pf = Path(cimp_mod.write_ssh_password_file("travel", "stale-pw"))
        self.assertTrue(pf.is_file())
        out2, err2 = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            redirect_stdout(out2),
            redirect_stderr(err2),
        ):
            rc2 = cimp_setup.run_setup(
                cimp_mod, None,
                ["--yes", "--profile", "travel", "--host", "192.0.2.10",
                 "--auth", "key", "--accept-host-key", self.key_fp, "--skip-probe", "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc2, 0, out2.getvalue() + err2.getvalue())
        self.assertFalse(pf.exists())
        self.assertIn("Removed stale 0600 SSH password file", out2.getvalue())

    def test_s5_switching_power_method_clears_stale_fields_and_small_setup_fixes(self) -> None:
        """S5 (clear stale IPMI/WoL fields), Small 2 (filter 169.254 & loopback0), Small 3 (bench_py probe), Small 4 (Ctrl-C)."""
        # Small 2: filter 169.254.x.x and loopback0
        neigh = (
            "169.254.12.34 dev eth0 lladdr 00:00:5e:00:53:11 REACHABLE\n"
            "192.0.2.50 dev loopback0 lladdr 00:00:5e:00:53:12 REACHABLE\n"
            "192.0.2.10 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
        )
        cands = cimp_setup.parse_ip_neigh_candidates(neigh, cimp_mod)
        self.assertEqual([c["ip"] for c in cands], ["192.0.2.10"])

        # S5: switching IPMI -> WoL clears ipmi_host, ipmi_user, ipmi_passfile, ipmi_opts
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cfg_path.write_text(json.dumps({
            "version": 1, "default_profile": "travel",
            "profiles": {
                "travel": {
                    "bench_host": "192.0.2.10",
                    "power": "ipmi",
                    "ipmi_host": "192.0.2.99",
                    "ipmi_user": "ADMIN",
                    "ipmi_passfile": "/tmp/fake-ipmi.pass",
                    "ipmi_opts": "-I lanplus",
                    "ssh_host_keys": "strict",
                },
            },
        }), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cimp_setup, "scan_host_keys", return_value=(self.scanned, "")),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = cimp_setup.run_setup(
                cimp_mod, None,
                ["--yes", "--profile", "travel", "--host", "192.0.2.10",
                 "--power", "wol", "--accept-host-key", self.key_fp, "--skip-probe", "--skip-test"],
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
        self.assertIn("Cleared stale power settings", out.getvalue())
        prof_saved = json.loads(self.cfg_path.read_text(encoding="utf-8"))["profiles"]["travel"]
        for k in ("ipmi_host", "ipmi_user", "ipmi_passfile", "ipmi_opts"):
            self.assertNotIn(k, prof_saved)
        self.assertIn("Bench paths: bench_dir=", out.getvalue())

        # Small 4: Ctrl-C / Ctrl-D exits 130 cleanly with one line
        out_ci, err_ci = io.StringIO(), io.StringIO()
        out_ci.isatty = lambda: True  # type: ignore[method-assign]
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            redirect_stdout(out_ci),
            redirect_stderr(err_ci),
        ):
            rc_ci = cimp_setup.run_setup(
                cimp_mod, None, [],
                input_fn=lambda _p: (_ for _ in ()).throw(KeyboardInterrupt()),
                known_hosts_path=self.kh_path,
            )
        self.assertEqual(rc_ci, 130)
        self.assertIn("nothing was saved", out_ci.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
