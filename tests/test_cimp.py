"""Offline tests of tools/cimp/cimp.py: the configurator (file mode, masking, refused secrets, env precedence, the
generated bench.conf and ssh config), `watch --once` on both log layouts with synthetic logs, the hunter pass-through
and the overlap phase, and `classify`. No serial port, no BAR0, no bench, no network (watch pings a TEST-NET address).

Run:  python3 -I tests/test_cimp.py"""
import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import io
import json
import re
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP = os.path.join(REPO, "tools", "cimp", "cimp.py")
_SHORT_RT: list = []


def _short_runtime_dir():
    """A short private XDG_RUNTIME_DIR for the whole suite, so ssh ControlPath sockets stay inside the sandbox and never
    fall back to the shared /tmp/cimp-<uid>, however long TMPDIR is; removed when the suite exits."""
    if not _SHORT_RT:
        import atexit
        d = tempfile.mkdtemp(dir="/tmp", prefix="c")
        atexit.register(shutil.rmtree, d, True)
        _SHORT_RT.append(d)
    return _SHORT_RT[0]
WIN = [381, -60, 1, 137, 625, 1, 1, 0, -20, 0, 117, 150, 171]

BOOT = """pico v: clk=400 MHz  nvvdd=0.6923 V  sample_ns=240.0  last reset: power-on / external reset  fw=lab-psr1-push3-debug
PREFLIGHT OK
IDENTITY OK: card X
   gate temp_raw=391 want [395, 406] 12:00:00
   gate temp_raw=397 want [395, 406] 12:00:05
START temp_raw=397 12:00:05
run env: REPEAT=1 SHOTCAP=450 LOSTRUN=8
   glitch vd=381 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=130 gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none
   release_at=0 scheduled=0 via=alarm
   temp_raw=397
cell 0 v=381 td=-60 np=1 pw=130 vr=625: {'under': 1, 'lost': 0, 'partial': 0, 'other': 0}
   glitch vd=381 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=167 gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none
   temp_raw=398
   stall read (GFW still booting after 1 s; reads only, no g/r/j): FUSECTRL=0xe0040000 GFW=0x00000000 DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000000
   observed: FUSECTRL=0xe0040000 GFW=0x00000000 DSOV=- CRC=- PLM=- state=booting
step 1 shot 1 v=381 td=-60 pw=167 vr=625 f=1: booting GFW=0x00000000 (no further BAR0 reads)
cell 1 v=381 td=-60 np=1 pw=167 vr=625: {'under': 0, 'lost': 0, 'partial': 0, 'other': 0, 'booting': 1}
   glitch vd=381 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=177 gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none
   temp_raw=398
   observed: FUSECTRL=0xe0040000 GFW=0x00000000 DSOV=0x00000000 CRC=0x00000000 PLM=0xfffffcee SENTINEL=0x00000000 state=partial_or_corrupt
step 2 shot 2 v=381 td=-60 pw=177 vr=625 f=1: dsov0 crc=0x00 priv=0xfffffcee
cell 2 v=381 td=-60 np=1 pw=177 vr=625: {'under': 0, 'lost': 0, 'partial': 1, 'other': 0}
"""
POIS = """   glitch vd=388 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=157 gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none
   release_at=0 scheduled=0 via=alarm
   temp_raw=398
step 3 shot 3 v=388 td=-60 pw=157 vr=625 f=1: poisoned FUSECTRL=0xbadf510e (no further BAR0 reads)
cell 3 v=388 td=-60 np=1 pw=157 vr=625: {'under': 0, 'lost': 0, 'partial': 0, 'other': 1}
   poison reset (100 ms PEX_RST): healthy_locked
"""
HOLD = """   glitch vd=381 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=137 gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none
   glitch NOTE: push3: PMBus write act=1 scheduled at -40 us ran from -40 us across the PEX_RST release at 0 (allowed in push3; release_at is the check)
   release_at=0 scheduled=0 via=alarm
   temp_raw=397
step 3 shot 3 v=381 td=-60 pw=137 vr=625 f=1: GOLDILOCKS passive candidate
>>> GOLDILOCKS HELD (card X) v=381 td=-60
end temp_raw=397 runner_rc=0
"""


def _nonced(remote, text):
    """Stamp a fake identity probe answer with the per-call nonce the real probe command carries."""
    import re
    m = re.match(r"CIMP_N=([0-9a-f]{32});", remote or "")
    nonce = m.group(1) if m else "0" * 32
    return re.sub(r"---(CIMP_(?:ANCHOR|MACS)_(?:BEGIN|END))---", lambda mm: "---%s-%s---" % (mm.group(1), nonce), text)


def _cyc_macs(cimp_mod, profile):
    """The post-boot live NIC set a real cold cycle hands record_cold_cycle: this profile's configured or cached NICs."""
    import cimp_plan as cp
    ident = cp._bench_identity(cimp_mod, profile)
    return sorted(ident.get("mac_set") or ()) or cp._cached_live_macs_for_profile(cimp_mod, profile, ident=ident)


def run(args, home, env=None, stdin=subprocess.DEVNULL):
    e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
    e["HOME"] = home
    e["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    e["XDG_RUNTIME_DIR"] = _short_runtime_dir()
    e["CIMP_BENCH_STATE_DIR"] = os.path.join(home, ".config", "cimp", "bench-state")
    if args and args[0] == "watch":
        e["CIMP_BENCH_ADDR"] = "192.0.2.1"      # TEST-NET: watch never pings a real host here
    e.update(env or {})
    p = subprocess.run([sys.executable, "-I", CIMP] + args, env=e, stdin=stdin, capture_output=True, text=True,
                       timeout=120)
    return p.returncode, p.stdout + p.stderr


class _HermeticTestCase(unittest.TestCase):
    _HERMETIC_KEYS = ("HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "CIMP_CONFIG", "CIMP_BENCH_STATE_DIR", "CIMP_PROFILE")

    def setUp(self):
        self._saved_hermetic_env = {k: os.environ.get(k) for k in self._HERMETIC_KEYS}
        self.tmp = tempfile.mkdtemp()
        self.home = self.tmp
        self.cfg = os.path.join(self.tmp, ".config", "cimp", "config.json")
        os.environ["HOME"] = self.tmp
        os.environ["XDG_CONFIG_HOME"] = os.path.join(self.tmp, ".config")
        os.environ["XDG_RUNTIME_DIR"] = _short_runtime_dir()
        os.environ["CIMP_CONFIG"] = self.cfg
        os.environ["CIMP_BENCH_STATE_DIR"] = os.path.join(self.tmp, ".config", "cimp", "bench-state")
        os.environ.pop("CIMP_PROFILE", None)

    def tearDown(self):
        for k, v in getattr(self, "_saved_hermetic_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class Config(_HermeticTestCase):
    pass

    def test_set_yes_writes_private_file(self):
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "wol_mac=00:00:5E:DD:EE:FF",
                       "--set", "card.x.tag=card X", "--set", "card.x.gpc=0x00000023",
                       "--set", "card.x.smc=SM now=70 ceiling=110"], self.home)
        self.assertEqual(rc, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.cfg)).st_mode), 0o700)
        with open(self.cfg) as _f:
            prof = json.load(_f)["profiles"]["default"]
        self.assertEqual(prof["bench_host"], "bench.example.lan")
        self.assertEqual(prof["wol_mac"], "00:00:5e:dd:ee:ff")
        self.assertEqual(prof["cards"]["x"]["gpc"], "0x00000023")

    def fake_bin(self, ping_rc=0):
        """Fake ssh (records its arguments, answers the probe), sshpass and ping first on PATH: no network."""
        d = os.path.join(self.home, "fakebin")
        os.makedirs(d, exist_ok=True)
        for name, body in (("ssh", 'echo "$@" >> "%s/ssh.args"; echo up pico py dir nonvidia' % self.home),
                           ("sshpass", '[ "$1" = -e ] && shift; exec "$@"'), ("ping", "exit %d" % ping_rc)):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(d, name), 0o755)
        return {"PATH": d + os.pathsep + os.environ["PATH"]}

    def ssh_args(self):
        with open(os.path.join(self.home, "ssh.args")) as f:
            return f.read()

    def test_password_auth_check_does_not_force_batch_mode(self):
        # BatchMode=yes turns password authentication off: sshpass could never log in
        env = dict(self.fake_bin(), CIMP_BENCH_HOST="bench.example.lan", CIMP_SSH_AUTH="password",
                   CIMP_SSH_PASSWORD="x")
        rc, out = run(["config", "--test"], self.home, env)
        self.assertIn("PASS  ssh to the bench", out)
        self.assertNotIn("BatchMode=yes", self.ssh_args())
        os.remove(os.path.join(self.home, "ssh.args"))
        rc, out = run(["config", "--test"], self.home, dict(env, CIMP_SSH_AUTH="key"))
        self.assertIn("BatchMode=yes", self.ssh_args())

    def test_a_ping_miss_is_a_skip_and_ssh_decides(self):
        env = dict(self.fake_bin(ping_rc=1), CIMP_BENCH_HOST="bench.example.lan", CIMP_WOL_MAC="00:00:5e:dd:ee:ff",
                   CIMP_LOG_DIR=self.home)
        rc, out = run(["config", "--test"], self.home, env)
        self.assertIn("SKIP  bench answers ping", out)
        self.assertIn("PASS  ssh to the bench", out)
        self.assertEqual(rc, 0, out)                                    # ping filtered, ssh through: all green

    def test_a_missing_log_dir_is_a_skip(self):
        rc, out = run(["config", "--test"], self.home, dict(self.fake_bin(), CIMP_LOG_DIR=os.path.join(self.home, "nologs")))
        self.assertIn("SKIP  log dir readable", out)                   # the first run creates it

    def test_never_replaces_a_special_file(self):
        fifo = os.path.join(self.home, "fifo")                          # stands in for /dev/null, a device, a FIFO
        os.mkfifo(fifo)
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan"], self.home, {"CIMP_CONFIG": fifo})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("not a regular file", out)
        self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))
        rc, out = run(["config", "--write-bench-conf", self.home], self.home)
        self.assertNotEqual(rc, 0, out)
        self.assertTrue(os.path.isdir(self.home))

    def test_refuses_secrets_and_bad_values(self):
        for kv, msg in (("ssh_password=hunter2", "never stores"), ("bench_port=70000", "1..65535"),
                        ("wol_mac=nope", "MAC"), ("power=maybe", "one of"), ("nosuchkey=1", "unknown setting")):
            rc, out = run(["config", "--yes", "--set", kv], self.home)
            self.assertNotEqual(rc, 0, kv)
            self.assertIn(msg, out, kv)
        if os.path.exists(self.cfg):
            with open(self.cfg) as _f:
                self.assertNotIn("hunter2", _f.read())

    def test_env_precedence_and_masking(self):
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "log_dir=/from/profile",
             "--set", "ssh_auth=password"], self.home)
        rc, out = run(["config", "--json"], self.home, {"CIMP_LOG_DIR": "/from/env", "CIMP_SSH_PASSWORD": "s3cr3t-x"})
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["settings"]["log_dir"], {"value": "/from/env", "source": "env CIMP_LOG_DIR"})
        self.assertEqual(d["settings"]["bench_host"]["source"], "profile")
        self.assertIn("masked", d["ssh_password"])
        self.assertNotIn("s3cr3t-x", out)
        rc, out = run(["config", "--show"], self.home, {"CIMP_SSH_PASSWORD": "s3cr3t-x"})
        self.assertNotIn("s3cr3t-x", out)

    def test_generated_bench_conf_and_ssh_config(self):
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "bench_port=2222",
             "--set", "jump_host=gw@jump.example.lan", "--set", "power=manual", "--set", "card.x.tag=card X",
             "--set", "card.x.gpc=0x00000023", "--set", "card.x.smc=SM now=70 ceiling=110",
             "--set", "card.x.die_dump=dump.json"], self.home)
        bc = os.path.join(self.home, "bench.conf")
        rc, out = run(["config", "--write-bench-conf", bc], self.home)
        self.assertEqual(rc, 0, out)
        sh = subprocess.run(["bash", "-c", ". %s; card_x; echo \"$BENCH_SSH|$BENCH_ADDR|$POWER|$TAG|$GPC|$SMC\"" % bc],
                            capture_output=True, text=True)
        self.assertEqual(sh.stdout.strip(), "cimp-bench|bench.example.lan|manual|card X|0x00000023|SM now=70 ceiling=110")
        sh = subprocess.run(["bash", "-c", ". %s; card_x; echo \"$DIE_DUMP\"" % bc], capture_output=True, text=True)
        self.assertEqual(sh.stdout.strip(), "dump.json")
        pd = os.path.join(self.home, ".config", "cimp", "profiles", "default")
        with open(os.path.join(pd, "ssh_config")) as _f:
            sc = _f.read()
        for want in ("HostName bench.example.lan", "Port 2222", "ProxyJump gw@jump.example.lan", "StrictHostKeyChecking yes"):
            self.assertIn(want, sc)
        for f in ("ssh_config", "bench.conf"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(pd, f)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(pd, "bin", "ssh")).st_mode), 0o700)

    def test_profiles(self):
        run(["config", "--yes", "--set", "bench_host=a.example.lan"], self.home)
        run(["--profile", "two", "config", "--yes", "--set", "bench_host=b.example.lan"], self.home)
        rc, out = run(["config", "--list"], self.home)
        self.assertIn("default  (default)", out)
        self.assertIn("two", out)
        rc, out = run(["--profile", "two", "config", "--json"], self.home)
        self.assertEqual(json.loads(out)["settings"]["bench_host"]["value"], "b.example.lan")

    def fake_bin_reply(self, ssh_out, ping_rc=0):
        d = os.path.join(self.home, "fakebin-hp")
        os.makedirs(d, exist_ok=True)
        for name, body in (("ssh", 'echo "$@" >> "%s/ssh.args"; printf "%%s\n" "%s"' % (self.home, ssh_out)),
                           ("sshpass", '[ "$1" = -e ] && shift; exec "$@"'), ("ping", "exit %d" % ping_rc)):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(d, name), 0o755)
        return {"PATH": d + os.pathsep + os.environ["PATH"]}

    def test_config_test_detects_hotplug_root_port_with_mask_pciehp_off(self):
        base = dict(CIMP_BENCH_HOST="bench.example.lan", CIMP_POWER="manual", CIMP_LOG_DIR=self.home)
        env0 = dict(self.fake_bin_reply("up pico py dir nonvidia hotplug:0000:00:01.0"), **base, CIMP_MASK_PCIEHP="0")
        rc, out = run(["config", "--test"], self.home, env0)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL  PCIe root port hotplug", out)
        self.assertIn("--set mask_pciehp=1", out)

        env1 = dict(self.fake_bin_reply("up pico py dir nonvidia hotplug:0000:00:01.0"), **base, CIMP_MASK_PCIEHP="1")
        rc, out = run(["config", "--test"], self.home, env1)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS  PCIe root port hotplug", out)
        self.assertIn("mask_pciehp=1 enabled", out)

        env2 = dict(self.fake_bin_reply("up pico py dir nonvidia nohotplug:0000:00:01.0"), **base, CIMP_MASK_PCIEHP="0")
        rc, out = run(["config", "--test"], self.home, env2)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS  PCIe root port hotplug", out)

    def test_first_use_without_terminal_does_not_prompt(self):
        d = tempfile.mkdtemp()
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("no runner logs", out)
        self.assertFalse(os.path.exists(self.cfg))

    def test_proxyjump_strict_host_key_block(self):
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan",
                       "--set", "jump_host=gw@jump.example.lan:2222,gw2@[2001:db8::1]:2200",
                       "--set", "ssh_host_keys=strict", "--set", "power=manual"], self.home)
        self.assertEqual(rc, 0, out)
        bc = os.path.join(self.home, "bench-pj.conf")
        rc, out = run(["config", "--write-bench-conf", bc], self.home)
        self.assertEqual(rc, 0, out)
        pd = os.path.join(self.home, ".config", "cimp", "profiles", "default")
        with open(os.path.join(pd, "ssh_config")) as _f:
            sc = _f.read()
        self.assertIn("ProxyJump gw@jump.example.lan:2222,gw2@[2001:db8::1]:2200", sc)
        self.assertIn("Host jump.example.lan\n  StrictHostKeyChecking yes", sc)
        self.assertIn("Host 2001:db8::1\n  StrictHostKeyChecking yes", sc)

        # When ssh_host_keys=accept-new, hop block switches to accept-new and keeps non-interactive hardening
        rc, out = run(["config", "--yes", "--set", "ssh_host_keys=accept-new"], self.home)
        self.assertEqual(rc, 0, out)
        rc, out = run(["config", "--write-bench-conf", bc], self.home)
        self.assertEqual(rc, 0, out)
        with open(os.path.join(pd, "ssh_config")) as _f:
            sc2 = _f.read()
        self.assertIn("Host jump.example.lan\n  StrictHostKeyChecking accept-new", sc2)
        self.assertNotIn("Host jump.example.lan\n  StrictHostKeyChecking yes", sc2)

    def test_stray_sshpass_does_not_drop_batch_mode_for_key_auth(self):
        env = dict(self.fake_bin(), CIMP_BENCH_HOST="bench.example.lan", CIMP_SSH_AUTH="key",
                   SSHPASS="stray-env-secret")
        rc, out = run(["config", "--test"], self.home, env)
        self.assertIn("PASS  ssh to the bench", out)
        self.assertIn("BatchMode=yes", self.ssh_args())

        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG", "SSHPASS", "PATH")}
        try:
            os.environ["HOME"] = self.home
            os.environ["XDG_CONFIG_HOME"] = os.path.join(self.home, ".config")
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ["CIMP_BENCH_STATE_DIR"] = os.path.join(self.home, ".config", "cimp", "bench-state")
            os.environ["SSHPASS"] = "stray-env-secret"
            os.environ["PATH"] = env["PATH"]
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.example.lan", "ssh_auth": "key", "power": "manual"}},
            })
            eff, _s, cards = cimp_mod.resolve("default")
            _gen, benv, batch = cimp_mod.bench_env("default", eff, cards)
            self.assertEqual(batch, ["-o", "BatchMode=yes"])
            self.assertNotIn("SSHPASS", benv)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_validate_profile_name_rejects_unsafe_values(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        for good in ("default", "bench_1", "lab-a.2"):
            self.assertEqual(cimp_mod.validate_profile_name(good), good)
        for bad in ("../bad", "-flag", "bad name", "a;b", "", "a/b", ".."):
            with self.subTest(profile=bad):
                with self.assertRaises(SystemExit):
                    cimp_mod.validate_profile_name(bad)
        rc, out = run(["--profile", "../bad", "config", "--show"], self.home)
        self.assertNotEqual(rc, 0, out)

    def test_jump_host_and_bench_user_reject_metacharacters_and_accept_valid(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        bad_jumps = (
            "u$(id)@gw",
            "u%h@gw",
            "u`id`@gw",
            "u;id@gw",
            "u|cat@gw",
            "-oProxyCommand=x@gw",
            "u&id@gw",
            'u"x"@gw',
            "u'x'@gw",
        )
        good_jumps = (
            "gw",
            "u@gw:2222",
            "ssh://u@gw:22",
            "u@[2001:db8::1]:2222",
            "j1,u@j2:2222",
        )
        bad_users = (
            "root$(id)",
            "-bad",
            "u;id",
            "u|cat",
            "u`id`",
            "u%h",
            "u&id",
            'u"x"',
            "u'x'",
        )

        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.example.lan", "power": "manual"}},
            })
            base_eff, _s, cards = cimp_mod.resolve("default")

            for bad in bad_jumps:
                with self.subTest(bad_jump=bad):
                    with self.assertRaises(ValueError):
                        cimp_mod.convert("jump_host", bad)
                    rc, out = run(["config", "--yes", "--set", "jump_host=" + bad], self.home)
                    self.assertNotEqual(rc, 0, "%r: %s" % (bad, out))
                    with self.assertRaises((SystemExit, ValueError)):
                        cimp_mod.generate("default", dict(base_eff, jump_host=bad), cards)

            for good in good_jumps:
                with self.subTest(good_jump=good):
                    self.assertEqual(cimp_mod.convert("jump_host", good), good)
                    gen = cimp_mod.generate("default", dict(base_eff, jump_host=good), cards)
                    self.assertTrue(os.path.isfile(gen["ssh_config"]))

            for bad in bad_users:
                with self.subTest(bad_user=bad):
                    with self.assertRaises(ValueError):
                        cimp_mod.convert("bench_user", bad)
                    rc, out = run(["config", "--yes", "--set", "bench_user=" + bad], self.home)
                    self.assertNotEqual(rc, 0, "%r: %s" % (bad, out))
                    with self.assertRaises((SystemExit, ValueError)):
                        cimp_mod.generate("default", dict(base_eff, bench_user=bad), cards)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_generate_emits_strict_jump_host_block_and_strips_ssh_scheme(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        def parse_host_blocks(text):
            blocks = {}
            cur = None
            for raw in text.splitlines():
                ln = raw.strip()
                if not ln or ln.startswith("#"):
                    continue
                if ln.startswith("Host "):
                    cur = ln.split(None, 1)[1].strip()
                    blocks[cur] = []
                elif cur is not None:
                    blocks[cur].append(ln)
            return blocks

        key_p = os.path.join(self.home, "id_ed25519")
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan",
                    "power": "manual",
                    "ssh_auth": "key",
                    "ssh_key": key_p,
                    "ssh_host_keys": "strict",
                    "jump_host": "ssh://gw@jump1.example.lan:2222,ssh://u@[2001:db8::1]:2200",
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")
            gen = cimp_mod.generate("default", eff, cards)
            with open(gen["ssh_config"], encoding="utf-8") as fh:
                sc = fh.read()
            blocks = parse_host_blocks(sc)
            self.assertIn("jump1.example.lan", blocks, sc)
            self.assertIn("2001:db8::1", blocks, sc)
            for host_name in blocks:
                self.assertNotIn("ssh://", host_name)
            for hop in ("jump1.example.lan", "2001:db8::1"):
                opts = blocks[hop]
                for want in (
                    "StrictHostKeyChecking yes",
                    "BatchMode yes",
                    "PasswordAuthentication no",
                    "KbdInteractiveAuthentication no",
                    "IdentityFile %s" % key_p,
                    "IdentitiesOnly yes",
                ):
                    self.assertIn(want, opts, "%s missing %r: %r" % (hop, want, opts))

            # Agent mode keeps jump block strict/non-interactive without forcing IdentityFile
            gen_ag = cimp_mod.generate("default", dict(eff, ssh_auth="agent"), cards)
            with open(gen_ag["ssh_config"], encoding="utf-8") as fh:
                blocks_ag = parse_host_blocks(fh.read())
            for want in ("StrictHostKeyChecking yes", "BatchMode yes", "PasswordAuthentication no",
                         "KbdInteractiveAuthentication no"):
                self.assertIn(want, blocks_ag["jump1.example.lan"])
            self.assertFalse(any(x.startswith("IdentityFile ") for x in blocks_ag["jump1.example.lan"]))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_run_checks_password_mode_without_password_uses_batch_mode_and_devnull(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        # CLI path: ssh_auth=password with no stored password -> BatchMode=yes passed to ssh
        env = dict(self.fake_bin(), CIMP_BENCH_HOST="bench.example.lan", CIMP_SSH_AUTH="password", CIMP_POWER="manual")
        rc, out = run(["config", "--test"], self.home, env)
        self.assertEqual(rc, 0, out)
        self.assertIn("BatchMode=yes", self.ssh_args())

        # Direct run_checks call: verify both -o BatchMode=yes and stdin=DEVNULL
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG", "SSHPASS", "CIMP_SSH_PASSWORD")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ.pop("SSHPASS", None)
            os.environ.pop("CIMP_SSH_PASSWORD", None)
            cimp_mod.set_session_ssh_password("default", "")
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan",
                    "bench_addr": "",
                    "ssh_auth": "password",
                    "power": "manual",
                    "log_dir": self.home,
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")
            seen_ssh = []

            def fake_run(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                    seen_ssh.append((cmd, kwargs))
                    return subprocess.CompletedProcess(cmd, 0, stdout="up pico py dir nonvidia hotplug_nocard:-\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(cimp_mod, "ssh_password", return_value=None), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                fails = cimp_mod.run_checks("default", eff, cards)
            self.assertEqual(fails, 0)
            # The bench probe plus the read-only identity probe (USB-only NIC warning); both batch and devnull
            self.assertEqual(len(seen_ssh), 2, seen_ssh)
            self.assertEqual(len([c for c, _k in seen_ssh if "CIMP_ANCHOR_BEGIN" in c[-1]]), 1, seen_ssh)
            for cmd, kw in seen_ssh:
                self.assertIn("-o", cmd)
                self.assertIn("BatchMode=yes", cmd)
                self.assertEqual(kw.get("stdin"), subprocess.DEVNULL)
                self.assertNotIn("SSHPASS", kw.get("env") or {})
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_jump_host_negative_hosts_and_unicode_port_digits(self):
        import re
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        self.assertTrue(cimp_mod._JUMPHOP_RE.flags & re.ASCII)
        bad_jumps = (
            "u@gw;id",
            "gw;id",
            "u@gw$x",
            "u@$(id)",
            "u@gw host",
            "gw host",
            "u@-gw",
            "-gw",
            "ssh://u@-gw:22",
            "u@../etc", "u@..",
            "../gw",
            "u@gw%h",
            "gw%p",
            "u@gw:22,",
            ",u@gw:22",
            "u@gw:\u0662\u0662",
            "u@gw:\uff12\uff12",
            "gw:\u0968\u0968",
            "u@gw:0",
            "u@gw:65536",
        )
        good_jumps = (
            "u@gw:22",
            "ssh://u@gw:2222",
            "u@[2001:db8::1]:22",
        )

        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.example.lan", "power": "manual"}},
            })
            base_eff, _s, cards = cimp_mod.resolve("default")

            for bad in bad_jumps:
                with self.subTest(bad_jump=bad):
                    with self.assertRaises(ValueError):
                        cimp_mod._parse_jump_hops(bad)
                    with self.assertRaises(ValueError):
                        cimp_mod.convert("jump_host", bad)
                    with self.assertRaises((SystemExit, ValueError)):
                        cimp_mod.generate("default", dict(base_eff, jump_host=bad), cards)
                    rc, out = run(["config", "--yes", "--set", "jump_host=" + bad], self.home)
                    self.assertNotEqual(rc, 0, "%r: %s" % (bad, out))

            for good in good_jumps:
                with self.subTest(good_jump=good):
                    self.assertTrue(cimp_mod._parse_jump_hops(good))
                    self.assertEqual(cimp_mod.convert("jump_host", good), good)
                    gen = cimp_mod.generate("default", dict(base_eff, jump_host=good), cards)
                    self.assertTrue(os.path.isfile(gen["ssh_config"]))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_config_test_bench_node_probe_pass_fail_skip(self):
        base = dict(CIMP_BENCH_HOST="bench.example.lan", CIMP_POWER="manual", CIMP_LOG_DIR=self.home)

        env_pass = dict(self.fake_bin_reply("up pico py dir nonvidia node:v22.12.0 hotplug_nocard:-"), **base)
        rc, out = run(["config", "--test"], self.home, env_pass)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS  bench node present", out)
        self.assertIn("v22.12.0", out)

        env_fail = dict(self.fake_bin_reply("up pico py dir nonvidia nonode hotplug_nocard:-"), **base)
        rc, out = run(["config", "--test"], self.home, env_fail)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL  bench node present", out)
        self.assertIn("node not found on bench", out)

        env_skip = dict(self.fake_bin_reply("up pico py dir nonvidia hotplug_nocard:-"), **base)
        rc, out = run(["config", "--test"], self.home, env_skip)
        self.assertEqual(rc, 0, out)
        self.assertIn("SKIP  bench node present", out)
        self.assertIn("not reported", out)

    def test_config_test_missing_config_file_skips_private_check(self):
        self.assertFalse(os.path.exists(self.cfg))
        base = dict(
            self.fake_bin_reply("up pico py dir nonvidia node:v22.12.0 hotplug_nocard:-"),
            CIMP_BENCH_HOST="bench.example.lan",
            CIMP_POWER="manual",
            CIMP_LOG_DIR=self.home,
        )
        rc, out = run(["config", "--test"], self.home, base)
        self.assertEqual(rc, 0, out)
        self.assertIn("SKIP  config file private (0600)", out)
        self.assertNotIn("PASS  config file private (0600)", out)

        rc_null, out_null = run(["config", "--test"], self.home, dict(base, CIMP_CONFIG=os.devnull))
        self.assertEqual(rc_null, 0, out_null)
        self.assertIn("SKIP  config file private (0600)", out_null)
        self.assertNotIn("PASS  config file private (0600)", out_null)

        # Positive control: once config file is written with mode 0600, check reports PASS
        rc_set, out_set = run(
            ["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
             "--set", "log_dir=" + self.home],
            self.home,
        )
        self.assertEqual(rc_set, 0, out_set)
        rc_ok, out_ok = run(["config", "--test"], self.home, base)
        self.assertEqual(rc_ok, 0, out_ok)
        self.assertIn("PASS  config file private (0600)", out_ok)


class Watch(_HermeticTestCase):

    def test_hunter_layout_hold(self):
        d = tempfile.mkdtemp()
        r = os.path.join(d, "run-1")
        os.makedirs(r)
        with open(os.path.join(r, "run.log"), "w") as _f:
            _f.write(
                "######## RUN overlap: release-edge overlap scan 381 mV, 4 steps, card x 2026-01-01T12:00:00\n"
                "######## boot 1: plan steps 0..3 of 4 12:00:00\n"
            )
        with open(os.path.join(r, "boot-01.log"), "w") as _f:
            _f.write(BOOT + HOLD)
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("PHASE  HOLD", out)
        self.assertIn("goldilocks 1", out)
        self.assertIn("band 39.5 C - 40.6 C", out)
        self.assertIn("4 shots fired of 4", out)
        self.assertIn("light (clean blocks, DSOV 1) [stall]", out)     # the dash frame does not hide the stall read
        self.assertIn("over (DSOV 0, blocks wiped", out)

    def test_queue_layout_shooting(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "q1.log"), "w") as _f:
            _f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        with open(os.path.join(d, "q1-b01.raw"), "w") as _f:
            _f.write(BOOT)
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d], self.home)
        self.assertIn("PHASE  SHOOTING", out)
        self.assertIn("3 shots fired of 20", out)
        self.assertIn("FAN    OK, in band", out)

    def test_poison_reset_is_shown_and_counted(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "q1.log"), "w") as _f:
            _f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        with open(os.path.join(d, "q1-b01.raw"), "w") as _f:
            _f.write(BOOT + POIS)
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d], self.home)
        self.assertIn("POISON, cleared by a 100 ms reset", out)
        self.assertIn("poison resets 1", out)
        self.assertIn("poison 1", out)

    def test_log_mode(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "q1.log"), "w") as _f:
            _f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        with open(os.path.join(d, "q1-b01.raw"), "w") as _f:
            _f.write(BOOT)
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        e.update(HOME=self.home, CIMP_BENCH_ADDR="192.0.2.1", CIMP_LOG_DIR=d)
        import select
        p = subprocess.Popen([sys.executable, "-I", CIMP, "watch", "--log"], env=e, stdout=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, text=True)
        buf = []
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            r, _, _ = select.select([p.stdout], [], [], 0.2)
            if r:
                ln = p.stdout.readline()
                if not ln:
                    break
                buf.append(ln)
                joined = "".join(buf)
                if "SHOOTING" in joined and "fan: OK, in band" in joined:
                    break
        p.terminate()
        rest = p.communicate(timeout=15)[0]
        out = "".join(buf) + (rest or "")
        self.assertIn("SHOOTING", out)
        self.assertIn("fan: OK, in band", out)


    def test_watch_marks_temp_stale_when_idle_or_held(self):
        d = tempfile.mkdtemp()
        r = os.path.join(d, "run-1")
        os.makedirs(r)
        with open(os.path.join(r, "run.log"), "w") as f:
            f.write("######## RUN overlap: scan, 4 steps, card x 2026-01-01T12:00:00\n"
                    "######## boot 1: plan steps 0..3 of 4 12:00:00\n")
        bp = os.path.join(r, "boot-01.log")
        with open(bp, "w") as f:
            f.write(BOOT + HOLD)
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("PHASE  HOLD", out)
        self.assertIn("STALE", out)
        self.assertIn("not polled during HOLD", out)
        self.assertNotIn("--live-temp to poll", out)

        # Idle (old log mtime) must also mark temp STALE and suggest --live-temp
        d2 = tempfile.mkdtemp()
        with open(os.path.join(d2, "q1.log"), "w") as f:
            f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        rawp = os.path.join(d2, "q1-b01.raw")
        with open(rawp, "w") as f:
            f.write(BOOT)
        old_t = time.time() - 600
        os.utime(os.path.join(d2, "q1.log"), (old_t, old_t))
        os.utime(rawp, (old_t, old_t))
        rc, out = run(["watch", "--once", "--no-color", "--log-dir", d2], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("PHASE  IDLE", out)
        self.assertIn("STALE", out)
        self.assertIn("--live-temp to poll", out)

    def test_watch_live_temp_polls_idle_and_held_and_skips_shooting(self):
        d = tempfile.mkdtemp()
        fbin = os.path.join(self.home, "fbin-lt")
        os.makedirs(fbin, exist_ok=True)
        ssh_log = os.path.join(self.home, "lt-ssh.log")
        ssh_script = os.path.join(fbin, "ssh")
        # live temp needs a configured, identified bench: the fake ssh answers the physical-NIC identity probe
        # without logging, and logs only Pico reads
        with open(ssh_script, "w") as f:
            f.write(
                "#!/bin/sh\ncmd=\"\"\nfor arg in \"$@\"; do cmd=\"$arg\"; done\n"
                "case \"$cmd\" in *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n"
                "---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; "
                "exit 0 ;; esac\n"
                "echo \"$@\" >> %s\nprintf \"%%s\\n\" \"${FAKE_LT_OUT:-TEMP 398}\"\n" % ssh_log)
        os.chmod(ssh_script, 0o755)
        env = {"PATH": fbin + os.pathsep + os.environ["PATH"], "CIMP_BENCH_ADDR": "192.0.2.1"}
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
                       "--set", "bench_mac=00:00:5e:00:00:01"], self.home, env)
        self.assertEqual(rc, 0, out)

        # 1. Idle (no logs yet) with --live-temp: polls and shows LIVE
        rc, out = run(["watch", "--once", "--no-color", "--live-temp", "--log-dir", d], self.home,
                      dict(env, FAKE_LT_OUT="TEMP 398"))
        self.assertEqual(rc, 0, out)
        self.assertIn("39.8 C  LIVE", out)
        self.assertIn("idle, live: in band", out)
        self.assertIn("/run/lock/vfi-pico.lock", out)

        # 1b. Idle with BUSY reply: never masquerades as live, shows busy note + STALE
        d_idle = tempfile.mkdtemp()
        with open(os.path.join(d_idle, "q1.log"), "w") as f:
            f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        raw_idle = os.path.join(d_idle, "q1-b01.raw")
        with open(raw_idle, "w") as f:
            f.write(BOOT)
        old_t = time.time() - 600
        os.utime(os.path.join(d_idle, "q1.log"), (old_t, old_t))
        os.utime(raw_idle, (old_t, old_t))
        rc, out = run(["watch", "--once", "--no-color", "--live-temp", "--log-dir", d_idle], self.home,
                      dict(env, FAKE_LT_OUT="BUSY"))
        self.assertEqual(rc, 0, out)
        self.assertIn("STALE", out)
        self.assertIn("Pico lock busy", out)

        # 2. Held run: --live-temp MUST NOT call ssh at all and shows "not polled during HOLD"
        r = os.path.join(d, "run-1")
        os.makedirs(r)
        with open(os.path.join(r, "run.log"), "w") as f:
            f.write("######## RUN overlap: scan, 4 steps, card x 2026-01-01T12:00:00\n")
        with open(os.path.join(r, "boot-01.log"), "w") as f:
            f.write(BOOT + HOLD)
        if os.path.exists(ssh_log):
            os.remove(ssh_log)
        rc, out = run(["watch", "--once", "--no-color", "--live-temp", "--log-dir", d], self.home,
                      dict(env, FAKE_LT_OUT="TEMP 398"))
        self.assertEqual(rc, 0, out)
        self.assertIn("PHASE  HOLD", out)
        self.assertIn("STALE", out)
        self.assertIn("not polled during HOLD", out)
        self.assertNotIn("--live-temp to poll", out)
        self.assertFalse(os.path.exists(ssh_log), "live-temp must never call ssh during HOLD")

        # 3. Active SHOOTING run: --live-temp MUST NOT call ssh at all
        d3 = tempfile.mkdtemp()
        with open(os.path.join(d3, "q1.log"), "w") as f:
            f.write("######## q1 boot 1 [label x] cont 0 n=20 12:00:00\n")
        with open(os.path.join(d3, "q1-b01.raw"), "w") as f:
            f.write(BOOT)
        if os.path.exists(ssh_log):
            os.remove(ssh_log)
        rc, out = run(["watch", "--once", "--no-color", "--live-temp", "--log-dir", d3], self.home, env)
        self.assertEqual(rc, 0, out)
        self.assertIn("PHASE  SHOOTING", out)
        self.assertFalse(os.path.exists(ssh_log))

    def test_livetemp_hold_2_never_polls_ssh_during_hold_and_panel_hint(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        self.assertNotIn("HOLD", cimp_mod.Watch.IDLE_POLL_PHASES)
        d = tempfile.mkdtemp()
        r = os.path.join(d, "run-1")
        os.makedirs(r)
        with open(os.path.join(r, "run.log"), "w") as f:
            f.write("######## RUN overlap: scan, 4 steps, card x 2026-01-01T12:00:00\n")
        with open(os.path.join(r, "boot-01.log"), "w") as f:
            f.write(BOOT + HOLD)

        def _forbid_ssh(*args, **kwargs):
            raise AssertionError("SSH must never be called during HOLD")

        for live_on in (True, False):
            for custom_phases in (None, ("IDLE", "HOLD")):
                opts = {
                    "log_dir": d,
                    "run_screens": "",
                    "bench_host": "bench.example.lan",
                    "bench_addr": "",
                    "bench_py": "python3",
                    "pico_port": "/dev/ttyACM0",
                    "ssh_auth": "key",
                    "tmin_c": 39.5,
                    "tstart_c": 40.6,
                    "tmax_c": 41.8,
                    "live_temp": live_on,
                    "live_temp_interval": 2.0,
                }
                if custom_phases is not None:
                    opts["live_temp_phases"] = custom_phases
                w = cimp_mod.Watch(opts, live_temp_phases=custom_phases)
                self.assertNotIn("HOLD", w.live_temp_phases)
                with mock.patch.object(cimp_mod.subprocess, "run", side_effect=_forbid_ssh):
                    S = w.snapshot()
                self.assertEqual(S["phase"][0], "HOLD")
                self.assertEqual(S["temp_source"], "log")
                self.assertTrue(S["temp_stale"])
                txt = cimp_mod.panel(S, 0, False)
                self.assertIn("not polled during HOLD", txt)
                self.assertNotIn("--live-temp to poll", txt)

    def test_live_temp_snippet_yields_busy_immediately_when_locked(self):
        sys.path.insert(0, os.path.join(REPO, "tools"))
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cardlock
        import cimp as cimp_mod
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "vfi-pico.lock")
            fd = cardlock.take(lp)
            try:
                p = subprocess.run([sys.executable, "-I", "-c", cimp_mod.LIVE_TEMP_PY, "/dev/null", lp],
                                   capture_output=True, text=True, timeout=5)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(p.stdout.strip(), "BUSY")
            finally:
                os.close(fd)

    def test_watch_shot_line_frames_under_classification_and_bulk_reread_timestamps(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        # 1. Standalone SHOT line parses (DSOV, CRC, PLM) directly without a preceding glitch line
        b_single = cimp_mod.parse_boot([
            "SHOT vd=381 td=-60 vr=625 pw=145 delay=117 kind=partial | DSOV=0x00000001 CRC=0x00000057 PLM=0xffffffff",
        ])
        self.assertEqual(len(b_single["shots"]), 1)
        self.assertEqual(b_single["shots"][0].get("frame"), ("0x00000001", "0x00000057", "0xffffffff"))
        self.assertEqual(b_single["shots"][0].get("key"), "crcfault")

        # 2. Clean kind=under stays classified as under (not light); sent0/stall escalates to light; uppercase hex parses
        glitch_line = "   glitch vd=381 td=-60 vr=625 tr=-20 tv=171 fast=1 hold=0 pw=%d gap=150 delay=117 revert=0 reset_at=-1000 dither=0 hold_at=none"
        b_multi = cimp_mod.parse_boot([
            glitch_line % 120,
            "SHOT vd=381 td=-60 vr=625 pw=120 delay=117 kind=under | DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff",
            glitch_line % 125,
            "SHOT vd=381 td=-60 vr=625 pw=125 delay=117 kind=under SENTINEL=0x00000000 | DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff",
            glitch_line % 128,
            "SHOT vd=381 td=-60 vr=625 pw=128 delay=117 kind=under stall=1 | DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff",
            glitch_line % 135,
            "SHOT vd=381 td=-60 vr=625 pw=135 delay=117 kind=over | DSOV=0x00000000 CRC=0x00000000 PLM=0xFFFFFCEE",
        ])
        self.assertEqual(len(b_multi["shots"]), 4)
        self.assertEqual(b_multi["shots"][0].get("frame"), ("0x00000001", "0x00000055", "0xffffffff"))
        self.assertEqual(b_multi["shots"][0].get("key"), "under")
        self.assertNotEqual(b_multi["shots"][0].get("key"), "light")
        self.assertEqual(b_multi["shots"][1].get("key"), "light")
        self.assertEqual(b_multi["shots"][2].get("key"), "light")
        self.assertEqual(b_multi["shots"][3].get("frame"), ("0x00000000", "0x00000000", "0xFFFFFCEE"))
        self.assertEqual(b_multi["shots"][3].get("key"), "over")

        # 3. Bulk re-read timestamps do not collapse onto a single wall-clock time
        with tempfile.TemporaryDirectory() as d:
            r = os.path.join(d, "run-t16")
            os.makedirs(r)
            with open(os.path.join(r, "run.log"), "w") as fh:
                fh.write("######## RUN slow: test, 10 steps, card x 2026-01-01T12:00:00\n"
                         "######## boot 1: plan steps 0..9 of 10 12:00:00\n")
            bp = os.path.join(r, "boot-01.log")

            def _shot_block(pw_val):
                return (
                    (glitch_line % pw_val) + "\n"
                    + ("SHOT vd=381 td=-60 vr=625 pw=%d delay=117 kind=under | DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff\n" % pw_val)
                )

            with open(bp, "w") as fh:
                for pw_val in (110, 112, 114):
                    fh.write(_shot_block(pw_val))

            w = cimp_mod.Watch({
                "log_dir": r, "pinned_run_dir": r, "run_screens": "", "bench_addr": "", "bench_host": "",
                "bench_py": "python3", "pico_port": "/dev/null", "ssh_bin": "", "ssh_auth": "key",
                "ssh_cred": None, "tmin_c": 39.5, "tstart_c": 40.6, "tmax_c": 41.8, "live_temp": False,
            })
            w.started = time.time() - 30.0

            # First read of an existing run with 3 historical shots: none get fabricated timestamps
            s1 = w.snapshot()
            self.assertEqual(len(s1["shots"]), 3)
            self.assertTrue(all(sh["key"] == "under" for sh in s1["shots"]))
            self.assertEqual([sh["seen"] for sh in s1["shots"]], [None, None, None])

            # Bulk append of 3 more shots in a single poll: earlier 2 stay None, only final fresh shot gets seen=now
            with open(bp, "a") as fh:
                for pw_val in (116, 118, 120):
                    fh.write(_shot_block(pw_val))
            s2 = w.snapshot()
            self.assertEqual(len(s2["shots"]), 6)
            self.assertEqual([sh["seen"] for sh in s2["shots"][:5]], [None, None, None, None, None])
            self.assertIsInstance(s2["shots"][5]["seen"], float)
            t_bulk_last = s2["shots"][5]["seen"]

            # Incremental single new shot gets its own seen timestamp while prior shot preserves t_bulk_last
            with open(bp, "a") as fh:
                fh.write(_shot_block(122))
            s3 = w.snapshot()
            self.assertEqual(len(s3["shots"]), 7)
            self.assertEqual([sh["seen"] for sh in s3["shots"][:5]], [None, None, None, None, None])
            self.assertEqual(s3["shots"][5]["seen"], t_bulk_last)
            self.assertIsInstance(s3["shots"][6]["seen"], float)
            self.assertGreaterEqual(s3["shots"][6]["seen"], t_bulk_last)


class Hunt(_HermeticTestCase):

    def test_check_push2_and_push3(self):
        rc, out = run(["hunt", "check", json.dumps([WIN])], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("in flight across the PEX_RST release", out)
        rc, out = run(["hunt", "check", "--allow-overlap", json.dumps([WIN])], self.home)
        self.assertEqual(rc, 0, out)
        rc, out = run(["hunt", "check", "--allow-overlap", json.dumps([[381, -2000, 1, 100, 625, 1, 1, 0, -20, 0, 0, 150]])],
                      self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("precedes the setup write", out)

    def test_overlap_phase_builds_the_card_e_shot(self):
        f = os.path.join(self.home, "ov.json")
        rc, out = run(["hunt", "overlap", "--v", "381", "--s1", "-177", "--rises", "7", "--out", f], self.home)
        self.assertEqual(rc, 0, out)
        with open(f) as _f:
            plan = json.load(_f)
        steps = [s for c in plan["columns"] for s in c["steps"]]
        self.assertIn(WIN, steps)
        self.assertTrue(plan["allow_overlap"])
        rc, out = run(["hunt", "check", f], self.home)
        self.assertEqual(rc, 0, out)

    def test_run_dry_uses_the_profile(self):
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual", "--set", "card=x",
             "--set", "card.x.tag=card X", "--set", "card.x.gpc=0x00000023", "--set", "card.x.smc=SM now=70 ceiling=110",
             "--set", "log_dir=" + os.path.join(self.home, "logs")], self.home)
        f = os.path.join(self.home, "ov.json")
        run(["hunt", "overlap", "--v", "381", "--s1", "-177", "--rises", "7", "--out", f], self.home)
        rc, out = run(["hunt", "run", f], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("DRY RUN", out)
        self.assertIn("card x", out)
        self.assertIn("gate 395..406 raw", out)
        for selection in (["--card", "y"], ["--card=y"]):
            with self.subTest(selection=selection):
                rc, out = run(["hunt", "run", f] + selection, self.home)
                self.assertEqual(rc, 0, out)
                self.assertIn("card y, bootrun", out)
        mine = os.path.join(self.home, "mine")
        for opt in (["--log-dir", mine], ["--log-dir=" + mine]):
            with self.subTest(opt=opt):
                rc, out = run(["hunt", "run", f] + opt, self.home)
                self.assertIn("logs %s (DRY RUN)" % mine, out)        # never overridden by the profile's run dir



def cimp_mod_for_control_dir_max():
    sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
    import cimp as _c
    return _c._CONTROL_DIR_MAX

class Classify(_HermeticTestCase):
    def test_classify_stdin(self):
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        p = subprocess.run([sys.executable, "-I", CIMP, "classify"], input=BOOT + HOLD, env=e, capture_output=True,
                           text=True)
        lines = p.stdout.strip().splitlines()
        self.assertEqual([x.split("-> ")[1].split(" (")[0] for x in lines],
                         ["under", "light", "over", "GOLDILOCKS"])

    def classify_text(self, text):
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        p = subprocess.run([sys.executable, "-I", CIMP, "classify"], input=text, env=e, capture_output=True, text=True)
        return [x.split("-> ")[1] for x in p.stdout.strip().splitlines()]

    def test_hunt_is_found_as_the_subcommand_only(self):
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        e["CIMP_CONFIG"] = os.devnull
        p = subprocess.run([sys.executable, "-I", CIMP, "--profile", "hunt", "ladder"], env=e, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Hold rule", p.stdout)
        p = subprocess.run([sys.executable, "-I", CIMP, "classify", "hunt"], env=e, capture_output=True, text=True)
        self.assertNotIn("goldilocks_hunt.py", p.stdout + p.stderr)      # a file argument, not the hunter

    def test_ladder_names_the_partial_and_stall_holds(self):
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        out = subprocess.run([sys.executable, "-I", CIMP, "ladder"], env=e, capture_output=True, text=True).stdout
        self.assertIn("a partial, exit 13", out)
        self.assertIn("GFW stall (exit 15)", out)
        self.assertNotIn("only DSOV 0 + CRC 0x55 + PLM 0xffffffff is held", out)

    def test_a_cell_loss_does_not_relabel_the_last_shot(self):
        g = "   glitch vd=450 td=-60 vr=750 tr=-20 tv=0 fast=1 hold=0 pulses=3 pw=198 gap=150 delay=117 revert=0 dither=0\n"
        text = (g + "SHOT n=0 step=0 v=450 kind=lost FUSECTRL=0xffffffff | lost\n"
                "step 0 shot 0 v=450 td=-60 pw=198 vr=750 f=1: lost\n" + g + "SHOT n=1 step=0 v=450 kind=under | under\n"
                "cell 0 v=450 td=-60 np=3 pw=198 vr=750: {'under': 1, 'lost': 1, 'partial': 0, 'other': 0}\n")
        self.assertEqual(self.classify_text(text), ["lost link", "under (no effect)"])

    def test_a_mistimed_frame_is_never_goldilocks(self):
        text = ("   glitch vd=369 td=-60 vr=750 tr=-20 tv=0 fast=1 hold=0 pulses=3 pw=198 gap=150 delay=117 revert=0 dither=0\n"
                "   observed, not scored: FUSECTRL=0xe0040000 GFW=0x000003ff DSOV=0x00000000 CRC=0x00000055 "
                "PLM=0xffffffff SENTINEL=0x00000000 state=candidate reason=x\n"
                "SHOT n=0 step=0 v=369 kind=mistimed | MISTIMED (release_at=9 us; observed GOLDILOCKS)\n"
                "step 0 shot 0 v=369 td=-60 pw=198 vr=750 f=1: MISTIMED (release_at=9 us; observed GOLDILOCKS)\n")
        self.assertEqual(self.classify_text(text), ["MISTIMED (not scored)"])



class Plan(_HermeticTestCase):
    SNAP = os.path.join(REPO, "tests", "burn_fixtures", "synth-snap.json")

    def test_plan_default_and_brief_and_json_and_no_die_id_leak(self):
        with open(self.SNAP) as f:
            snap_obj = json.load(f)
        die_vals = [snap_obj["rows"][r].lower() for r in range(8, 16) if int(snap_obj["rows"][r], 16)]
        outp = os.path.join(self.home, "card-plan.json")
        rc, out = run(["plan", self.SNAP, "--out", outp, "--brief"], self.home)
        self.assertEqual(rc, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(outp).st_mode), 0o600)
        self.assertIn("CIMP PLAN VERIFICATION BRIEF", out)
        self.assertIn("SM 70 -> 126", out)
        self.assertIn("64 GB -> 80 GB", out)
        self.assertIn("node_crosscheck_ok         PASS", out)
        self.assertIn("plan-sha256:", out)
        for dv in die_vals:
            self.assertNotIn(dv, out.lower())

        outp2 = os.path.join(self.home, "card-plan2.json")
        rc, out = run(["plan", self.SNAP, "--out", outp2, "--json"], self.home)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["status"], "ok")
        self.assertEqual(d["groups"], ["compute", "memory", "pcie"])
        self.assertEqual(len(d["records"]), 15)
        self.assertTrue(d["crosscheck_passed"])
        self.assertTrue(d["invariants"]["die_id_omitted"])
        for dv in die_vals:
            self.assertNotIn(dv, out.lower())

    def test_plan_feature_selection_flags_and_interactive_and_all_off_refused(self):
        outp = os.path.join(self.home, "pcie.json")
        rc, out = run(["plan", self.SNAP, "--no-compute", "--no-memory", "--pcie", "--out", outp, "--json"], self.home)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["groups"], ["pcie"])
        self.assertEqual(len(d["records"]), 3)

        rc, out = run(["plan", self.SNAP, "--no-compute", "--no-memory", "--no-pcie", "--out", outp], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("no feature groups selected", out)

        outp_i = os.path.join(self.home, "inter.json")
        p = subprocess.run([sys.executable, "-I", CIMP, "plan", self.SNAP, "--interactive", "--out", outp_i],
                           env={"HOME": self.home, "PATH": os.environ["PATH"], "CIMP_CONFIG": os.devnull},
                           input="y\nn\ny\n", capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(outp_i) as _f:
            pl = json.load(_f)
        self.assertEqual(pl["groups"], ["compute", "pcie"])
        self.assertEqual(len(pl["burn"]), 10)

    def test_plan_register_updates_profile_and_bench_conf(self):
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual"], self.home)
        pdir = os.path.join(self.home, "plans")
        outp = os.path.join(pdir, "x-plan.json")
        rc, out = run(["plan", self.SNAP, "--card", "x", "--bdf", "05:00.0", "--out", outp, "--register", "--yes"], self.home)
        self.assertEqual(rc, 0, out)
        with open(self.cfg) as f:
            prof = json.load(f)["profiles"]["default"]
        c = prof["cards"]["x"]
        self.assertEqual(c["plan_local"], pdir)
        self.assertEqual(c["die_dump"], "synth-snap.json")
        self.assertEqual(c["plan_files"], "x-plan.json synth-snap.json")
        self.assertEqual(c["bdf"], "0000:05:00.0")
        self.assertEqual(len(c["plan_sha256"]), 64)
        self.assertEqual(len(c["snapshot_sha256"]), 64)
        self.assertTrue(os.path.exists(os.path.join(pdir, "synth-snap.json")))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(pdir, "synth-snap.json")).st_mode), 0o600)

    def test_plan_snap_capture_and_sync_bench_with_fake_ssh(self):
        fbin = os.path.join(self.home, "fbin-plan")
        bdir = os.path.join(self.home, "bench-plan")
        rdir = os.path.join(self.home, "remote-plans")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(rdir, exist_ok=True)
        snap_src = self.SNAP
        ssh_sh = (
            "#!/bin/sh\n"
            "echo \"$@\" >> %s/ssh.log\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) echo \"${FAKE_BOOT_ID:-boot-test-1}\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  *bash*) echo CIMP_SNAP_REMOTE=%s; exit 0 ;;\n"
            "  *sha256sum*) cd %s && sha256sum x-plan.json synth-snap.json; exit 0 ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (self.home, snap_src, rdir)
        scp_sh = (
            "#!/bin/sh\n"
            "echo \"$@\" >> %s/scp.log\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  cimp-bench:*) cp \"${1#cimp-bench:}\" \"$2\"; exit 0 ;;\n"
            "esac\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        ) % (self.home,)
        for name, body in (("ssh", ssh_sh), ("scp", scp_sh)):
            with open(os.path.join(fbin, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(fbin, name), 0o755)
        env = {"PATH": fbin + os.pathsep + os.environ["PATH"]}
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
             "--set", "bench_mac=00:00:5e:00:00:01",
             "--set", "bench_dir=" + bdir], self.home, env)
        pdir = os.path.join(self.home, "local-plans")
        outp = os.path.join(pdir, "x-plan.json")
        rc, out = run(["plan", "--snap", "--card", "x", "--outdir", pdir, "--out", outp,
                       "--register", "--plan-remote", rdir, "--sync-bench", "--yes"], self.home, env)
        self.assertEqual(rc, 0, out)
        self.assertIn("synced to bench", out)
        self.assertTrue(os.path.exists(os.path.join(rdir, "x-plan.json")))
        self.assertTrue(os.path.exists(os.path.join(rdir, "synth-snap.json")))

    def test_plan_noop_on_already_burned_snapshot(self):
        # Apply synth-plan records to synth-snap to build a post-burn cold snapshot
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import ffcheck as fc
        with open(self.SNAP) as f:
            post = json.load(f)
        with open(os.path.join(REPO, "tests", "burn_fixtures", "synth-plan.json")) as f:
            pl = fc.load_plan(json.load(f))
        snap = fc.load_snapshot(post)
        res = fc.check_plan(snap, pl)
        for rec in pl["records"]:
            post["rows"][rec["row"]] = "%#010x" % rec["word"]
        for k, reg in fc.SNAP_FUSED.items():
            post["regs"][reg] = "%#010x" % res["final"][k]
        for i in range(8):
            post["per_gpc"]["tpc_disable"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
            post["per_gpc"]["tpc_status"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
        post["regs"]["GPC_STATUS"] = post["regs"]["GPC_DISABLE"]
        post["regs"]["FBP_STATUS"] = post["regs"]["FBP_DISABLE"]
        post["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        post["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(post["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        post["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        post["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        post["sm_status_now"] = res["summary"]["sm_ceiling_after"]
        after_p = os.path.join(self.home, "after.json")
        with open(after_p, "w") as f:
            json.dump(post, f)
        rc, out = run(["plan", after_p, "--json"], self.home)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["status"], "noop")
        self.assertEqual(d["records"], [])

    def test_register_card_plan_rejects_unsafe_plan_remote(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.example.lan", "power": "manual"}},
            })
            eff, _s, _c = cimp_mod.resolve("default")
            info = cp.inspect_snapshot(self.SNAP)
            plan_p = os.path.join(self.home, "x-plan.json")
            with open(plan_p, "w") as f:
                f.write("{}")
            for bad in ("relative/dir", "/tmp/a;rm", "/tmp/has space", "/tmp/a$(id)"):
                with self.subTest(plan_remote=bad):
                    with self.assertRaises(SystemExit) as cm:
                        cp.register_card_plan(
                            cimp_mod, "default", eff, "x", info, self.SNAP, plan_p, "a" * 64,
                            plan_remote=bad, sync_bench=False,
                        )
                    self.assertIn("unsafe plan_remote", str(cm.exception))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_scrub_brief_text_removes_user_host_paths_ips_and_hostnames(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp
        sample = (
            "ssh user@198.51.100.1 /home/alice/x /root/x "
            "ip4=198.51.100.42 ll=fe80::1 v6=2001:db8::1 "
            "h1=bench.lab.local h2=host.example.com "
            "keep=0x00000055 row 375"
        )
        out = cp.scrub_brief_text(sample)
        for leak in (
            "user@198.51.100.1", "/home/alice", "/root/x", "198.51.100.42",
            "fe80::1", "fe80", "2001:db8::1", "2001:db8", "bench.lab.local", "host.example.com",
        ):
            self.assertNotIn(leak, out, "leaked %r in %r" % (leak, out))
        self.assertIn("0x00000055", out)
        self.assertIn("row 375", out)

    def test_capture_cold_snapshot_dsov_precheck_refuses_zero_and_allones_and_allows_one(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        fbin = os.path.join(self.home, "fbin-dsov")
        bdir = os.path.join(self.home, "bench-dsov")
        fake_sys = os.path.join(self.home, "fake-sys", "bus", "pci", "devices", "0000:05:00.0")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(fake_sys, exist_ok=True)
        with open(os.path.join(fake_sys, "vendor"), "w") as f:
            f.write("0x10de\n")
        with open(os.path.join(fake_sys, "device"), "w") as f:
            f.write("0x20c2\n")

        inv_log = os.path.join(self.home, "vfi-snap-invocations.log")
        fake_py = os.path.join(self.home, "fake-bench-py")
        with open(fake_py, "w") as f:
            f.write(
                "#!/bin/sh\n"
                "echo \"$@\" >> %s\n"
                "outdir=%s/snaps\n"
                "mkdir -p \"$outdir\"\n"
                "has_rows=0\n"
                "for a in \"$@\"; do [ \"$a\" = \"--rows\" ] && has_rows=1; done\n"
                "if [ \"${FAKE_DSOV_OMIT:-0}\" = \"1\" ]; then\n"
                "  printf '  CRC=0x55 PLM=0xffffffff\n'\n"
                "else\n"
                "  printf '  DSOV=%%s CRC=0x55 PLM=0xffffffff\n' \"${FAKE_DSOV:-0x00000001}\"\n"
                "fi\n"
                "if [ \"$has_rows\" -eq 1 ]; then\n"
                "  outf=\"$outdir/snap-rows.json\"\n"
                "  cp %s \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "else\n"
                "  outf=\"$outdir/snap-pre.json\"\n"
                "  echo '{}' > \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "fi\n"
                "exit 0\n" % (inv_log, bdir, self.SNAP)
            )
        os.chmod(fake_py, 0o755)

        fake_proc_mods = os.path.join(self.home, "fake-proc-modules")
        with open(fake_proc_mods, "w") as f:
            f.write("")
        fake_sys_root = os.path.join(self.home, "fake-sys", "bus", "pci", "devices")
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) echo \"${FAKE_BOOT_ID:-boot-snap-1}\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  bash\\ -s)\n"
            "    sed -e \"s|/sys/bus/pci/devices|%s|g\" -e \"s|/proc/modules|%s|g\" | PATH=\"%s:$PATH\" bash -s\n"
            "    exit $? ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (fake_sys_root, fake_proc_mods, fbin)
        scp_sh = (
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  cimp-bench:*) cp \"${1#cimp-bench:}\" \"$2\"; exit 0 ;;\n"
            "esac\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        )
        for name, body in (
            ("ssh", ssh_sh),
            ("scp", scp_sh),
            ("lsmod", "#!/bin/sh\nexit 0\n"),
            ("setpci", "#!/bin/sh\necho 0002\nexit 0\n"),
        ):
            p = os.path.join(fbin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)

        lock_p = os.path.join(self.home, "vfi-pico.lock")
        saved = {
            k: os.environ.get(k)
            for k in ("HOME", "CIMP_CONFIG", "PATH", "VFI_PICO_LOCK", "FAKE_DSOV", "FAKE_DSOV_OMIT", "FAKE_BOOT_ID")
        }
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ["PATH"] = fbin + os.pathsep + os.environ["PATH"]
            os.environ["VFI_PICO_LOCK"] = lock_p
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan", "power": "manual",
                    "bench_mac": "00:00:5e:00:00:01",
                    "bench_dir": bdir, "bench_py": fake_py,
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")

            # DSOV=0x00000000, 0xffffffff, missing token (""), "-", and 0x00000003 MUST all refuse without --rows
            for bad_dsov in ("0x00000000", "0xffffffff", "", "-", "0x00000003"):
                if os.path.exists(inv_log):
                    os.unlink(inv_log)
                if bad_dsov == "":
                    os.environ["FAKE_DSOV_OMIT"] = "1"
                    os.environ.pop("FAKE_DSOV", None)
                else:
                    os.environ["FAKE_DSOV_OMIT"] = "0"
                    os.environ["FAKE_DSOV"] = bad_dsov
                with self.subTest(dsov=bad_dsov):
                    with self.assertRaises(SystemExit) as cm:
                        cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", label="cold", outdir=self.home,
                        )
                    self.assertIn("REFUSED: DSOV=", str(cm.exception))
                    if bad_dsov.startswith("0x"):
                        self.assertIn("REFUSED: DSOV=%s" % bad_dsov, str(cm.exception))
                    with open(inv_log) as _il:
                        calls = _il.read().splitlines()
                    self.assertEqual(len(calls), 1, calls)
                    self.assertNotIn("--rows", calls[0])

            # Positive control: DSOV=0x00000001 runs precheck then --rows and saves mode 0600
            if os.path.exists(inv_log):
                os.unlink(inv_log)
            os.environ["FAKE_DSOV_OMIT"] = "0"
            os.environ["FAKE_DSOV"] = "0x00000001"
            out_snap = os.path.join(self.home, "captured-cold.json")
            got = cp.capture_cold_snapshot(
                cimp_mod, "default", eff, cards, card_label="x",
                bdf="0000:05:00.0", label="cold", out_path=out_snap,
            )
            self.assertEqual(got, out_snap)
            self.assertEqual(stat.S_IMODE(os.stat(out_snap).st_mode), 0o600)
            with open(inv_log) as _il:
                calls = _il.read().splitlines()
            self.assertEqual(len(calls), 2, calls)
            self.assertNotIn("--rows", calls[0])
            self.assertIn("--rows", calls[1])
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_b275_capture_cold_snapshot_refuses_taint_and_dirty_reconfig_override(self):
        from pathlib import Path as _P
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        fbin = os.path.join(self.home, "fbin-taint")
        bdir = os.path.join(self.home, "bench-taint")
        fake_sys = os.path.join(self.home, "fake-sys-taint", "bus", "pci", "devices", "0000:05:00.0")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(fake_sys, exist_ok=True)
        _P(fake_sys, "vendor").write_text("0x10de\n", encoding="utf-8")
        _P(fake_sys, "device").write_text("0x20b5\n", encoding="utf-8")
        _P(fake_sys, "enable").write_text("0\n", encoding="utf-8")

        dirty_snap = os.path.join(self.home, "dirty-src.json")
        sdata = json.loads(_P(self.SNAP).read_text(encoding="utf-8"))
        sdata["per_gpc"] = {"reconfig_override": ["0x00000001", "0x00000000"]}
        _P(dirty_snap).write_text(json.dumps(sdata), encoding="utf-8")

        inv_log = os.path.join(self.home, "vfi-taint-inv.log")
        fake_py = os.path.join(self.home, "fake-taint-py")
        _P(fake_py).write_text(
            "#!/bin/sh\n"
            "echo \"$@\" >> %s\n"
            "outdir=%s/snaps\n"
            "mkdir -p \"$outdir\"\n"
            "has_rows=0\n"
            "for a in \"$@\"; do [ \"$a\" = \"--rows\" ] && has_rows=1; done\n"
            "printf '  DSOV=0x00000001 CRC=0x55 PLM=0xffffffff\\n'\n"
            "if [ \"$has_rows\" -eq 1 ]; then\n"
            "  outf=\"$outdir/snap-rows.json\"\n"
            "  cp %s \"$outf\"\n"
            "  echo \"saved $outf (0600)\"\n"
            "else\n"
            "  outf=\"$outdir/snap-pre.json\"\n"
            "  echo '{}' > \"$outf\"\n"
            "  echo \"saved $outf (0600)\"\n"
            "fi\n"
            "exit 0\n" % (inv_log, bdir, dirty_snap),
            encoding="utf-8",
        )
        os.chmod(fake_py, 0o755)
        fake_proc_mods = os.path.join(self.home, "fake-proc-mods-taint")
        _P(fake_proc_mods).write_text("", encoding="utf-8")
        fake_taint = os.path.join(self.home, "fake-taint-boot-id")
        fake_boot_id_file = os.path.join(self.home, "fake-kernel-boot-id")
        _P(fake_boot_id_file).write_text("boot-taint-77\n", encoding="utf-8")
        fake_sys_root = os.path.join(self.home, "fake-sys-taint", "bus", "pci", "devices")
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) echo \"boot-taint-77\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  bash\\ -s)\n"
            "    sed -e \"s|/sys/bus/pci/devices|%s|g\" -e \"s|/proc/modules|%s|g\" -e \"s|/run/cimp-temp-driver-tainted.boot_id|%s|g\" -e \"s|/proc/sys/kernel/random/boot_id|%s|g\" | PATH=\"%s:$PATH\" bash -s\n"
            "    exit $? ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (fake_sys_root, fake_proc_mods, fake_taint, fake_boot_id_file, fbin)
        scp_sh = (
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  cimp-bench:*)\n"
            "    cp \"${1#cimp-bench:}\" \"$2\"\n"
            "    exit $?\n"
            "    ;;\n"
            "esac\n"
            "dst=\"\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        )
        for name, body in (("ssh", ssh_sh), ("scp", scp_sh), ("lsmod", "#!/bin/sh\nexit 0\n"), ("setpci", "#!/bin/sh\necho 0002\nexit 0\n")):
            fp = os.path.join(fbin, name)
            _P(fp).write_text(body, encoding="utf-8")
            os.chmod(fp, 0o755)
        lock_p = os.path.join(self.home, "vfi-taint.lock")
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG", "PATH", "VFI_PICO_LOCK")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ["PATH"] = fbin + os.pathsep + os.environ["PATH"]
            os.environ["VFI_PICO_LOCK"] = lock_p
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan", "power": "manual",
                    "bench_mac": "00:00:5e:00:00:01", "bench_dir": bdir, "bench_py": fake_py,
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")

            # 1. Tainted boot file refuses before vfi_snap runs
            _P(fake_taint).write_text("boot-taint-77\n", encoding="utf-8")
            out1 = os.path.join(self.home, "tainted-snap.json")
            with self.assertRaises(SystemExit) as cm1:
                cp.capture_cold_snapshot(cimp_mod, "default", eff, cards, card_label="x", bdf="0000:05:00.0", label="cold", out_path=out1)
            self.assertIn("bench boot tainted", str(cm1.exception))
            self.assertFalse(os.path.exists(inv_log))
            self.assertFalse(os.path.exists(out1))
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("fresh_cold_captures", {}), {})

            # 2. Untainted boot with dirty RECONFIG_OVERRIDE refuses, quarantines, and records NO fresh_cold_capture
            os.unlink(fake_taint)
            out2 = os.path.join(self.home, "dirty-ro-snap.json")
            with self.assertRaises(SystemExit) as cm2:
                cp.capture_cold_snapshot(cimp_mod, "default", eff, cards, card_label="x", bdf="0000:05:00.0", label="cold", out_path=out2)
            self.assertIn("RECONFIG_OVERRIDE=0x00000001", str(cm2.exception))
            self.assertFalse(os.path.exists(out2))
            self.assertTrue(os.path.exists(out2 + ".dirty-post-driver"))
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("fresh_cold_captures", {}), {})
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_capture_cold_snapshot_large_lsmod_with_nvidia_refuses_exit_3_no_sigpipe(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        fbin = os.path.join(self.home, "fbin-lsmod")
        bdir = os.path.join(self.home, "bench-lsmod")
        fake_sys = os.path.join(self.home, "fake-sys-lsmod", "bus", "pci", "devices", "0000:05:00.0")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(fake_sys, exist_ok=True)
        with open(os.path.join(fake_sys, "vendor"), "w") as f:
            f.write("0x10de\n")
        with open(os.path.join(fake_sys, "device"), "w") as f:
            f.write("0x20c2\n")
        fake_proc_mods = os.path.join(self.home, "empty-proc-modules")
        with open(fake_proc_mods, "w") as f:
            f.write("")

        inv_log = os.path.join(self.home, "lsmod-py.log")
        fake_py = os.path.join(self.home, "fake-py-lsmod")
        with open(fake_py, "w") as f:
            f.write("#!/bin/sh\necho \"$@\" >> %s\nexit 0\n" % inv_log)
        os.chmod(fake_py, 0o755)

        fake_sys_root = os.path.join(self.home, "fake-sys-lsmod", "bus", "pci", "devices")
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) echo \"${FAKE_BOOT_ID:-boot-lsmod-1}\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  bash\\ -s)\n"
            "    sed -e \"s|/sys/bus/pci/devices|%s|g\" -e \"s|/proc/modules|%s|g\" | PATH=\"%s:$PATH\" bash -s\n"
            "    exit $? ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (fake_sys_root, fake_proc_mods, fbin)
        scp_sh = (
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        )
        for name, body in (
            ("ssh", ssh_sh),
            ("scp", scp_sh),
            ("setpci", "#!/bin/sh\necho 0002\nexit 0\n"),
        ):
            p = os.path.join(fbin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)

        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG", "PATH", "FAKE_BOOT_ID")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ["PATH"] = fbin + os.pathsep + os.environ["PATH"]
            os.environ["FAKE_BOOT_ID"] = "boot-lsmod-1"
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan", "power": "manual",
                    "bench_mac": "00:00:5e:00:00:01",
                    "bench_dir": bdir, "bench_py": fake_py,
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")

            for bad_mod in ("nvidia", "nouveau"):
                with self.subTest(module=bad_mod):
                    big_txt = os.path.join(self.home, "big-lsmod-%s.txt" % bad_mod)
                    with open(big_txt, "w") as fh:
                        fh.write("%s 14430208 0 - Live 0xffffffffc0000000\n" % bad_mod)
                        for i in range(3500):
                            fh.write("dummy_mod_%04d 16384 0 - Live 0xffffffffc1000000\n" % i)
                    self.assertGreater(os.path.getsize(big_txt), 16384)
                    lsmod_p = os.path.join(fbin, "lsmod")
                    with open(lsmod_p, "w") as fh:
                        fh.write("#!/bin/sh\ncat %s\n" % big_txt)
                    os.chmod(lsmod_p, 0o755)
                    if os.path.exists(inv_log):
                        os.unlink(inv_log)
                    with self.assertRaises(SystemExit) as cm:
                        cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", label="cold", outdir=self.home,
                        )
                    msg = str(cm.exception)
                    self.assertIn("REFUSED: %s module is loaded on bench" % bad_mod, msg)
                    self.assertIn("rc 3", msg)
                    self.assertFalse(os.path.exists(inv_log))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_scrub_brief_text_scrubs_literals_and_bare_hostnames(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        sample = (
            "ssh: Could not resolve hostname mybench-host: Name or service not known\n"
            "proxy via jumpbox failed; keep=0x00000055 file=synth-snap.json"
        )
        out = cp.scrub_brief_text(sample, literals=["mybench-host", "jumpbox"])
        self.assertNotIn("mybench-host", out)
        self.assertNotIn("jumpbox", out)
        self.assertIn("<host>", out)
        self.assertIn("0x00000055", out)
        self.assertIn("synth-snap.json", out)

        out2 = cp.scrub_brief_text("ssh: Could not resolve hostname barebox99: Name or service not known")
        self.assertNotIn("barebox99", out2)
        self.assertIn("hostname <host>", out2)

    def test_capture_cold_snapshot_dsov_precheck_strict(self):
        import io
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        fbin = os.path.join(self.home, "fbin-dsov-mk")
        bdir = os.path.join(self.home, "bench-dsov-mk")
        fake_sys = os.path.join(self.home, "fake-sys-mk", "bus", "pci", "devices", "0000:05:00.0")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(fake_sys, exist_ok=True)
        with open(os.path.join(fake_sys, "vendor"), "w") as fh:
            fh.write("0x10de\n")
        with open(os.path.join(fake_sys, "device"), "w") as fh:
            fh.write("0x20c2\n")

        inv_log = os.path.join(self.home, "vfi-snap-mk.log")
        fake_py = os.path.join(self.home, "fake-py-mk")
        with open(fake_py, "w") as fh:
            fh.write(
                "#!/bin/sh\n"
                "echo \"$@\" >> %s\n"
                "outdir=%s/snaps\n"
                "mkdir -p \"$outdir\"\n"
                "has_rows=0\n"
                "for a in \"$@\"; do [ \"$a\" = \"--rows\" ] && has_rows=1; done\n"
                "printf '%%s\\n' \"${FAKE_DSOV_RAW-}\"\n"
                "if [ \"$has_rows\" -eq 1 ]; then\n"
                "  outf=\"$outdir/snap-mk-rows.json\"\n"
                "  cp %s \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "else\n"
                "  outf=\"$outdir/snap-mk-pre.json\"\n"
                "  echo '{}' > \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "fi\n"
                "exit 0\n" % (inv_log, bdir, self.SNAP)
            )
        os.chmod(fake_py, 0o755)

        fake_proc_mods = os.path.join(self.home, "fake-proc-mods-mk")
        with open(fake_proc_mods, "w") as fh:
            fh.write("")
        fake_sys_root = os.path.join(self.home, "fake-sys-mk", "bus", "pci", "devices")
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) echo \"${FAKE_BOOT_ID:-boot-mk-1}\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\nCIMP_ANCHOR_STATE=missing\\n---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  bash\\ -s)\n"
            "    sed -e \"s|/sys/bus/pci/devices|%s|g\" -e \"s|/proc/modules|%s|g\" | PATH=\"%s:$PATH\" bash -s\n"
            "    exit $? ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (fake_sys_root, fake_proc_mods, fbin)
        scp_sh = (
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  cimp-bench:*) cp \"${1#cimp-bench:}\" \"$2\"; exit 0 ;;\n"
            "esac\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        )
        for name, body in (
            ("ssh", ssh_sh),
            ("scp", scp_sh),
            ("lsmod", "#!/bin/sh\nexit 0\n"),
            ("setpci", "#!/bin/sh\necho 0002\nexit 0\n"),
        ):
            p = os.path.join(fbin, name)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)

        lock_p = os.path.join(self.home, "vfi-pico-mk.lock")
        saved = {
            k: os.environ.get(k)
            for k in ("HOME", "CIMP_CONFIG", "PATH", "VFI_PICO_LOCK", "FAKE_DSOV_RAW", "FAKE_BOOT_ID")
        }
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            os.environ["PATH"] = fbin + os.pathsep + os.environ["PATH"]
            os.environ["VFI_PICO_LOCK"] = lock_p
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {
                    "bench_host": "bench.example.lan", "power": "manual",
                    "bench_mac": "00:00:5e:00:00:01",
                    "bench_dir": bdir, "bench_py": fake_py,
                }},
            })
            eff, _s, cards = cimp_mod.resolve("default")

            rejected = (
                ("empty_line", ""),
                ("whitespace_only", "   \t  "),
                ("dsov_empty_token", "  DSOV= CRC=0x55 PLM=0xffffffff"),
                ("dsov_whitespace_val", "  DSOV=   "),
                ("dsov_0x0", "  DSOV=0x0 CRC=0x55 PLM=0xffffffff"),
                ("dsov_0x3", "  DSOV=0x3 CRC=0x55 PLM=0xffffffff"),
                ("dsov_allones", "  DSOV=0xffffffff CRC=0x55 PLM=0xffffffff"),
                ("dsov_dash", "  DSOV=- CRC=0x55 PLM=0xffffffff"),
            )
            for tag, raw_line in rejected:
                if os.path.exists(inv_log):
                    os.unlink(inv_log)
                os.environ["FAKE_DSOV_RAW"] = raw_line
                with self.subTest(rejected=tag):
                    with self.assertRaises(SystemExit) as cm:
                        with redirect_stdout(io.StringIO()):
                            cp.capture_cold_snapshot(
                                cimp_mod, "default", eff, cards, card_label="x",
                                bdf="0000:05:00.0", label="cold", outdir=self.home,
                            )
                    self.assertIn("REFUSED: DSOV=", str(cm.exception))
                    with open(inv_log) as fh:
                        calls = fh.read().splitlines()
                    self.assertEqual(len(calls), 1, calls)
                    self.assertNotIn("--rows", calls[0])

            accepted = (
                ("hex_one", "  DSOV=0x00000001 CRC=0x55 PLM=0xffffffff"),
                ("dec_one", "  DSOV=1 CRC=0x55 PLM=0xffffffff"),
            )
            for tag, raw_line in accepted:
                if os.path.exists(inv_log):
                    os.unlink(inv_log)
                os.environ["FAKE_DSOV_RAW"] = raw_line
                out_snap = os.path.join(self.home, "captured-mk-%s.json" % tag)
                with self.subTest(accepted=tag):
                    with redirect_stdout(io.StringIO()):
                        got = cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", label="cold", out_path=out_snap,
                        )
                    self.assertEqual(got, out_snap)
                    self.assertEqual(stat.S_IMODE(os.stat(out_snap).st_mode), 0o600)
                    with open(inv_log) as fh:
                        calls = fh.read().splitlines()
                    self.assertEqual(len(calls), 2, calls)
                    self.assertNotIn("--rows", calls[0])
                    self.assertIn("--rows", calls[1])
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_backup_existing_plan_mode_0600_and_refuses_symlinks(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        self.assertEqual(cp.backup_existing_plan(""), "")
        self.assertEqual(cp.backup_existing_plan(os.path.join(self.home, "missing.json")), "")

        plan_p = os.path.join(self.home, "card-plan.json")
        payload = b'{"tool":"fuseplan","rows":[]}\n'
        with open(plan_p, "wb") as fh:
            fh.write(payload)
        os.chmod(plan_p, 0o644)

        bak1 = cp.backup_existing_plan(plan_p)
        self.assertTrue(bak1.startswith(plan_p + ".bak-"), bak1)
        self.assertTrue(os.path.isfile(bak1))
        self.assertEqual(stat.S_IMODE(os.lstat(bak1).st_mode), 0o600)
        with open(bak1, "rb") as fh:
            self.assertEqual(fh.read(), payload)

        # Second backup creates a distinct .bak-* file with mode 0600 and preserves bak1
        bak2 = cp.backup_existing_plan(plan_p)
        self.assertTrue(bak2.startswith(plan_p + ".bak-"), bak2)
        self.assertNotEqual(bak2, bak1)
        self.assertEqual(stat.S_IMODE(os.lstat(bak2).st_mode), 0o600)
        with open(bak2, "rb") as fh:
            self.assertEqual(fh.read(), payload)

        # Symlink target must be refused (returns "" and creates no .bak-* file)
        sym_dir = os.path.join(self.home, "sym-dir")
        os.makedirs(sym_dir, exist_ok=True)
        sym_p = os.path.join(sym_dir, "link-plan.json")
        os.symlink(plan_p, sym_p)
        self.assertEqual(cp.backup_existing_plan(sym_p), "")
        self.assertEqual(os.listdir(sym_dir), ["link-plan.json"])

        # Directory path must also return "" without creating a backup
        self.assertEqual(cp.backup_existing_plan(sym_dir), "")

    def test_diff_card_identity_detects_gpc_smc_and_die_dump_changes(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        base_info = {
            "summary": {
                "gpc_disable": "0x00000023",
                "snap_sm_now": 70,
                "snap_sm_ceiling": 110,
            },
        }
        # Empty card_cfg has nothing set yet -> no diffs
        self.assertEqual(cp.diff_card_identity({}, base_info, "/tmp/snaps/snap-a.json"), [])

        # Identical values (including case-insensitive hex gpc and full path basename for die_dump) -> no diffs
        same_cfg = {
            "gpc": "0X00000023",
            "smc": "SM now=70 ceiling=110",
            "die_dump": "snap-a.json",
        }
        self.assertEqual(cp.diff_card_identity(same_cfg, base_info, "/other/dir/snap-a.json"), [])

        # Individual field changes
        self.assertEqual(
            cp.diff_card_identity(
                dict(same_cfg, gpc="0x0000002b"), base_info, "/other/dir/snap-a.json",
            ),
            ["gpc: 0x0000002b -> 0x00000023"],
        )
        self.assertEqual(
            cp.diff_card_identity(
                dict(same_cfg, smc="SM now=74 ceiling=120"), base_info, "/other/dir/snap-a.json",
            ),
            ["smc: SM now=74 ceiling=120 -> SM now=70 ceiling=110"],
        )
        # A summary without the printed counts must not propose an smc from the fuse recount: the
        # bench gate greps the live vfi_snap line, and the recount is a different number on cards
        # with aliased-zero SMs, so the proposal could never match.
        fallback_info = {"summary": {"gpc_disable": "0x00000023", "sm_now": 72, "sm_ceiling": 116}}
        self.assertEqual(cp.diff_card_identity(same_cfg, fallback_info, "/other/dir/snap-a.json"), [])
        self.assertEqual(
            cp.diff_card_identity(same_cfg, base_info, "/other/dir/snap-b.json"),
            ["die_dump: snap-a.json -> snap-b.json"],
        )

        # All three changed at once
        all_diffs = cp.diff_card_identity(
            {"gpc": "0x00000007", "smc": "SM now=68 ceiling=108", "die_dump": "old.json"},
            base_info,
            "/tmp/new.json",
        )
        self.assertEqual(
            all_diffs,
            [
                "gpc: 0x00000007 -> 0x00000023",
                "smc: SM now=68 ceiling=108 -> SM now=70 ceiling=110",
                "die_dump: old.json -> new.json",
            ],
        )

    def test_fuse_catalog_opt_in_extended_honest_text_and_red_locks(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        by_key = {entry["key"]: entry for entry in cp.FUSE_CATALOG}
        for k in ("compute", "memory", "pcie"):
            self.assertEqual(by_key[k]["tier"], "green")
            self.assertTrue(by_key[k]["burnable"])
            self.assertFalse(by_key[k]["opt_in"])
            self.assertTrue(by_key[k]["default_on"])
        for k in ("sys_pipe", "nvdec", "nvjpg_ofa"):
            self.assertEqual(by_key[k]["tier"], "green")
            self.assertTrue(by_key[k]["burnable"])
            self.assertTrue(by_key[k]["opt_in"])
            self.assertFalse(by_key[k]["default_on"])
        for k in ("nvdec", "nvjpg_ofa"):
            self.assertIn("defect state cannot be read before burning", by_key[k]["detail"].lower())
            self.assertIn("media_keep_off", by_key[k]["detail"])
        for k in ("nvlink", "a100_magic", "a100_devid"):
            self.assertEqual(by_key[k]["tier"], "red")
            self.assertFalse(by_key[k]["burnable"])
            self.assertFalse(by_key[k]["default_on"])
            self.assertTrue(by_key[k]["lock_reason"])
            self.assertNotIn("--allow-group", by_key[k]["lock_reason"])
        for entry in cp.FUSE_CATALOG:
            self.assertNotIn("--allow-group", entry.get("lock_reason", ""))

    def test_printed_sm_fields_uses_printed_keys_then_registers_then_none(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        with open(self.SNAP) as f:
            snap_obj = json.load(f)
        self.assertEqual(cp.printed_sm_fields(snap_obj), (70, 126))

        # printed keys absent (a snapshot from an older vfi_snap.py): recompute from the registers
        stripped = {k: v for k, v in snap_obj.items()
                    if k not in ("sm_status_now", "sm_ceiling_nondefective")}
        self.assertEqual(cp.printed_sm_fields(stripped), (70, 126))

        # nothing printed and no registers to recompute: (None, None), never the fuse recount
        self.assertEqual(cp.printed_sm_fields({}), (None, None))
        self.assertEqual(cp.printed_sm_fields({"sm_now": 74, "sm_ceiling": 128}), (None, None))

    def test_inspect_snapshot_summary_keeps_printed_and_recount_apart(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp

        with open(self.SNAP) as f:
            snap_obj = json.load(f)
        # the reporter's shape: the registers say 66 SMs now (4 aliased-zero defects) while the fuse
        # recount of the same snapshot still says 70; the two must never be mixed up
        snap_obj["sm_status_now"] = 66
        snap_obj["per_gpc"]["tpc_status"][2] = "0x3"
        snap_obj["per_gpc"]["tpc_status"][3] = "0x3"
        p_printed = os.path.join(self.home, "snap-printed.json")
        with open(p_printed, "w") as f:
            json.dump(snap_obj, f)
        s = cp.inspect_snapshot(p_printed)["summary"]
        self.assertEqual((s["snap_sm_now"], s["snap_sm_ceiling"]), (66, 126))
        self.assertEqual(s["sm_now"], 70)
        self.assertEqual(s["aliases_zero"], 17)

        stripped = {k: v for k, v in snap_obj.items()
                    if k not in ("sm_status_now", "sm_ceiling_nondefective")}
        p_stripped = os.path.join(self.home, "snap-stripped.json")
        with open(p_stripped, "w") as f:
            json.dump(stripped, f)
        s2 = cp.inspect_snapshot(p_stripped)["summary"]
        self.assertEqual((s2["snap_sm_now"], s2["snap_sm_ceiling"]), (66, 126))
        self.assertEqual(s2["sm_now"], 70)

    def test_stored_smc_greps_the_vfi_snap_line_and_the_recount_does_not(self):
        # The contract bootrun.sh:523 relies on: the stored smc is a substring of the line vfi_snap.py
        # prints, so grep -q finds it; the fuse recount is a different string and must not match. This
        # pins the byte format of both formatters against each other, so a future change to either one
        # that breaks the match fails here instead of at the bench gate.
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_plan as cp
        import subprocess
        with open(self.SNAP) as f:
            snap_obj = json.load(f)
        snap_obj["sm_status_now"] = 66                 # printed now drops to 66 (4 aliased-zero) ...
        snap_obj["per_gpc"]["tpc_status"][2] = "0x3"   # ... registers agree ...
        snap_obj["per_gpc"]["tpc_status"][3] = "0x3"   # ... while the fuse recount of the same snap stays 70
        p = os.path.join(self.home, "snap-grep.json")
        with open(p, "w") as f:
            json.dump(snap_obj, f)
        s = cp.inspect_snapshot(p)["summary"]
        stored = "SM now=%d ceiling=%d" % (s["snap_sm_now"], s["snap_sm_ceiling"])
        recount = "SM now=%d ceiling=%d" % (s["sm_now"], s["sm_ceiling"])
        self.assertNotEqual(stored, recount)   # the two must differ for the negative case to mean anything
        line = ("  GPC dis/def/st=%s/%s/0x0 FBP dis/def/st=0x0/0x0/0xfff "
                "SM now=%d ceiling=%d aliases_zero=%s/17"
                % (s["gpc_disable"], s["gpc_defective"], s["snap_sm_now"], s["snap_sm_ceiling"],
                   s["aliases_zero"]))
        lp = os.path.join(self.home, "snapline.txt")
        with open(lp, "w") as f:
            f.write(line + "\n")
        self.assertEqual(subprocess.run(["grep", "-q", stored, lp]).returncode, 0)
        self.assertNotEqual(subprocess.run(["grep", "-q", recount, lp]).returncode, 0)

    def test_register_card_plan_stores_printed_smc_and_refuses_without_it(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        saved = {k: os.environ.get(k) for k in ("HOME", "CIMP_CONFIG")}
        try:
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            cimp_mod.save_file({
                "version": 1, "default_profile": "default",
                "profiles": {"default": {"bench_host": "bench.example.lan", "power": "manual"}},
            })
            eff, _s, _c = cimp_mod.resolve("default")
            plan_p = os.path.join(self.home, "x-plan.json")
            with open(plan_p, "w") as f:
                f.write("{}")
            cp.register_card_plan(cimp_mod, "default", eff, "x", cp.inspect_snapshot(self.SNAP),
                                  self.SNAP, plan_p, "a" * 64,
                                  plan_remote="/opt/vfi/plans/x", sync_bench=False)
            data = cimp_mod.load_file()
            self.assertEqual(data["profiles"]["default"]["cards"]["x"]["smc"], "SM now=70 ceiling=126")

            # a snapshot with no printed SM counts and no registers: refuse, write nothing
            import hashlib
            with open(self.SNAP, "rb") as f:
                raw = f.read()
            bad_info = {"summary": {"gpc_disable": "0x00000013", "sm_now": 70, "sm_ceiling": 126,
                                    "snap_sm_now": None, "snap_sm_ceiling": None},
                        "snap_raw": raw, "snap_sha": hashlib.sha256(raw).hexdigest()}
            with self.assertRaises(SystemExit) as cm:
                cp.register_card_plan(cimp_mod, "default", eff, "y", bad_info, self.SNAP, plan_p,
                                      "b" * 64, plan_remote="/opt/vfi/plans/y", sync_bench=False)
            self.assertIn("re-read the card", str(cm.exception))
            data = cimp_mod.load_file()
            self.assertNotIn("y", data["profiles"]["default"].get("cards", {}))
            self.assertEqual(data["profiles"]["default"]["cards"]["x"]["smc"], "SM now=70 ceiling=126")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class Burn(_HermeticTestCase):
    SNAP = os.path.join(REPO, "tests", "burn_fixtures", "synth-snap.json")
    PLAN = os.path.join(REPO, "tests", "burn_fixtures", "synth-plan.json")

    def _register_card(self, extra_env=None):
        bdir = os.path.join(self.home, "fake-bench-dir")
        os.makedirs(bdir, exist_ok=True)
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
             "--set", "bench_mac=00:00:5e:00:00:01",
             "--set", "bench_dir=" + bdir, "--set", "bench_taskset=taskset -c 2-7"], self.home, extra_env)
        pdir = os.path.join(self.home, "plans")
        outp = os.path.join(pdir, "x-plan.json")
        rdir = os.path.join(self.home, "remote-plans")
        os.makedirs(rdir, exist_ok=True)
        rc, out = run(["plan", self.SNAP, "--card", "x", "--bdf", "05:00.0", "--out", outp,
                       "--register", "--plan-remote", rdir, "--yes"], self.home, extra_env)
        self.assertEqual(rc, 0, out)
        return pdir, outp, rdir

    def _make_fake_ssh_scp(self, rdir, bdir=None, extra_cases=""):
        fbin = os.path.join(self.home, "fbin-burn")
        os.makedirs(fbin, exist_ok=True)
        bdir = bdir or os.path.join(self.home, "fake-bench-dir")
        os.makedirs(bdir, exist_ok=True)
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "if [ -t 0 ]; then echo \"STDIN_TTY=1 CMD=$cmd\" >> %s/burn-ssh-tty.log; else echo \"STDIN_TTY=0 CMD=$cmd\" >> %s/burn-ssh-tty.log; fi\n"
            "echo \"$@\" >> %s/burn-ssh.log\n"
            "%s"
            "case \"$cmd\" in\n"
            "  *boot_id*) if [ -n \"${FAKE_BOOT_ID_FILE:-}\" ] && [ -f \"$FAKE_BOOT_ID_FILE\" ]; then cat \"$FAKE_BOOT_ID_FILE\"; else echo \"${FAKE_BOOT_ID:-boot-test-1}\"; fi; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -n \"${FAKE_ANCHOR:-}\" ]; then printf 'CIMP_ANCHOR_STATE=present\\n%%s\\n' \"$FAKE_ANCHOR\"; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  chmod\\ 600*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  *vfi_burn.py*\\ status\\ *) echo 'window: open'; exit 0 ;;\n"
            "  *vfi_burn.py*\\ arm-check\\ *) echo 'ARMED, every check passed.'; exit 0 ;;\n"
            "  *vfi_burn.py*\\ burn\\ *) echo 'FAKE_BURN_INVOKED'; exit 0 ;;\n"
            "  *sha256sum*) cd %s && sha256sum x-plan.json synth-snap.json; exit 0 ;;\n"
            "  *lspci*) echo 0000:05:00.0; exit 0 ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (self.home, self.home, self.home, extra_cases, rdir)
        scp_sh = (
            "#!/bin/sh\n"
            "echo \"$@\" >> %s/burn-scp.log\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\" ;; esac\n"
            "done\n"
            "exit 0\n"
        ) % (self.home,)
        for name, body in (("ssh", ssh_sh), ("scp", scp_sh)):
            with open(os.path.join(fbin, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(fbin, name), 0o755)
        return {"PATH": fbin + os.pathsep + os.environ["PATH"]}, bdir

    def test_watch_live_temp_gated_on_identity_live_nic_and_owed_state(self):
        """`watch --live-temp` opens the Pico only after identity, the live physical-NIC gate and the armed/owed gate."""
        import types
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        _pdir, _outp, rdir = self._register_card()
        lt_log = os.path.join(self.home, "lt-called.log")
        ssh_log = os.path.join(self.home, "burn-ssh.log")
        extra = "case \"$cmd\" in *ga100vfi*) echo called >> %s; echo 'TEMP 398'; exit 0 ;; esac\n" % lt_log
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases=extra)
        d = tempfile.mkdtemp(dir=self.home)
        args = ["watch", "--once", "--no-color", "--live-temp", "--log-dir", d]

        # Positive control: identified profile, live NIC matches, nothing owed -> polls and shows LIVE
        rc, out = run(args, self.home, env)
        self.assertEqual(rc, 0, out)
        self.assertIn("39.8 C  LIVE", out)
        self.assertTrue(os.path.exists(lt_log), out)
        os.remove(lt_log)

        # Live physical NIC mismatch -> refused before the Pico is opened
        rc, out = run(args, self.home, dict(env, FAKE_LIVE_MACS="00:00:5e:00:00:99"))
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn("00:00:5e:00:00:99", out)
        self.assertFalse(os.path.exists(lt_log))

        # The per-poll recheck built by cmd_watch: clear now, refuses once the bench is armed later in the session
        captured = {}
        ns = types.SimpleNamespace(profile="default", log_dir=d, once=True, log=False, no_color=True, here=False,
                                   live_temp=True, live_temp_interval=5.0)
        with self._patched_env(env), \
             mock.patch.object(cimp_mod, "watch_loop", side_effect=lambda o, m, c: captured.update(o) or 0):
            self.assertEqual(cimp_mod.cmd_watch(ns), 0)
        self.assertTrue(captured.get("live_temp"))
        self.assertTrue(callable(captured.get("live_gate")))
        with self._patched_env(env):
            self.assertEqual(captured["live_gate"](), "")
            cb.mark_boot_armed(cimp_mod, "default", "x", "boot-lt-armed", "burn")
            why = captured["live_gate"]()
        self.assertIn("REFUSED", why)
        self.assertIn("[C]", why)
        w = cimp_mod.Watch(dict(captured, live_gate=lambda: why))
        import io
        from contextlib import redirect_stderr
        err_buf = io.StringIO()
        with mock.patch.object(cimp_mod.subprocess, "run", side_effect=AssertionError("must not open the Pico")), \
             redirect_stderr(err_buf):
            w.poll_live_temp()
        self.assertIn("live temp OFF: REFUSED", err_buf.getvalue())
        self.assertFalse(w.o["live_temp"])
        self.assertIn("REFUSED", w._live_note or "")

        # Armed after an arm-check or burn -> refused with NEXT [C]
        rc, out = run(args, self.home, env)
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn("[C]", out)
        self.assertFalse(os.path.exists(lt_log))

        # After the cold cycle the burn still owes a cold verify -> refused with NEXT [V]
        self._record_cold_cycle("boot-lt-cycled")
        rc, out = run(args, self.home, env)
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn("[V]", out)
        self.assertFalse(os.path.exists(lt_log))

        # A no-identity alias of the same bench is refused before any ssh
        rc, out = run(["--profile", "noid", "config", "--yes", "--set", "bench_host=bench.example.lan",
                       "--set", "power=manual"], self.home, env)
        self.assertEqual(rc, 0, out)
        if os.path.exists(ssh_log):
            os.remove(ssh_log)
        rc, out = run(["--profile", "noid"] + args, self.home, dict(env, CIMP_BENCH_ADDR="192.0.2.1"))
        self.assertEqual(rc, 1, out)
        self.assertIn("bench_mac=", out)
        self.assertFalse(os.path.exists(ssh_log), "no ssh without bench identity")
        self.assertFalse(os.path.exists(lt_log))

        # No local config (CIMP_CONFIG=/dev/null): no state to check, refused before any ssh
        rc, out = run(args, self.home, dict(env, CIMP_CONFIG=os.devnull, CIMP_BENCH_HOST="bench.example.lan"))
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED", out)
        self.assertFalse(os.path.exists(ssh_log))
        self.assertFalse(os.path.exists(lt_log))

        # A remote runner_host cannot recheck this machine's state per poll: refused before ssh to the runner
        rc, out = run(["config", "--yes", "--set", "runner_host=runner.example.lan"], self.home, env)
        self.assertEqual(rc, 0, out)
        rc, out = run(args, self.home, env)
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn("runner_host", out)
        self.assertFalse(os.path.exists(ssh_log))

    def test_live_temp_poll_recheck_refuses_partial_pending_and_media_owed(self):
        """The per-poll live temp recheck refuses partial_pending and media_functional_owed, like the first live gate."""
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        _pdir, _outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        with self._patched_env(env):
            nic = _cyc_macs(cimp_mod, "default")
            self.assertTrue(nic)
            self.assertEqual(cp.live_temp_local_refusal(cimp_mod, "default", "x"), "")

            cp.record_partial_pending(cimp_mod, "default", "x", row=251, plan_sha256="ab" * 32, rc=3, live_macs=nic)
            self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "x"))
            for lbl in ("x", ""):
                why = cp.live_temp_local_refusal(cimp_mod, "default", lbl)
                self.assertIn("REFUSED", why)
                self.assertIn("do NOT cold-boot on your own", why)
            cp.clear_partial_pending(cimp_mod, "default", "x")
            self.assertEqual(cp.live_temp_local_refusal(cimp_mod, "default", "x"), "")

            bs_p = cp.burnstate_path(cimp_mod, "default", "x")
            doc = {"burnstate_format": 2, "source_profile": "default", "armed_boot_id": "", "live_macs": nic,
                   "media_functional_owed": [{"card": "x", "die_id_sha256": "ab" * 32, "verify_rc": 7}]}
            cp._write_private_bytes(bs_p, (json.dumps(doc) + "\n").encode("utf-8"), 0o600)
            for lbl in ("x", ""):
                why = cp.live_temp_local_refusal(cimp_mod, "default", lbl)
                self.assertIn("REFUSED", why)
                self.assertIn("media_functional_owed", why)

    def test_burn_check_profile_and_sha_mismatch(self):
        self._register_card()
        rc, out = run(["burn", "check", "--card", "x"], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("plan checks: OK", out)
        self.assertIn("planner cross-check:", out)
        rc, out = run(["burn", "check", "--card", "x", "--plan-sha256", "0" * 64], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("does not match expected", out)

    def test_burn_run_refuses_non_tty_and_rejects_yes_flag(self):
        self._register_card()
        # Non-TTY stdin must be refused before ssh
        rc, out = run(["burn", "run", "--card", "x"], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("requires an interactive terminal (TTY)", out)
        # --yes flag must not even exist on cimp burn run
        rc, out = run(["burn", "run", "--card", "x", "--yes"], self.home)
        self.assertEqual(rc, 2, out)
        self.assertIn("unrecognized arguments: --yes", out)

    def _record_cold_cycle(self, after_bid):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        with self._patched_env():
            cb.record_cold_cycle(cimp_mod, "default", after_bid, cycled_live_macs=_cyc_macs(cimp_mod, "default"))

    def _patched_env(self, extra_env=None):
        from contextlib import contextmanager
        @contextmanager
        def _ctx():
            extra_keys = set(extra_env.keys()) if extra_env else set()
            fixed_keys = {"HOME", "XDG_CONFIG_HOME", "PATH", "FAKE_BOOT_ID", "FAKE_BOOT_ID_FILE", "FAKE_BOOT_ID_FAIL", "FAKE_LIVE_MACS", "FAKE_ANCHOR", "VFI_PICO_LOCK"} | extra_keys
            saved = {}
            for k in list(os.environ.keys()):
                if k.startswith("CIMP_") or k in fixed_keys:
                    saved[k] = os.environ.pop(k)
            os.environ["HOME"] = self.home
            os.environ["CIMP_CONFIG"] = self.cfg
            if "PATH" not in extra_keys:
                # PATH was popped above: keep the session tool stubs first so no test reaches the real ssh,
                # ipmitool or nvidia-smi (with no PATH, cimp.real_tool() falls back to /usr/bin/<tool>).
                stub = _HW_GUARD.tool_stub_dir()
                os.environ["PATH"] = (stub + os.pathsep + os.defpath) if stub else os.defpath
            if extra_env:
                os.environ.update(extra_env)
            try:
                yield
            finally:
                for k in list(os.environ.keys()):
                    if k.startswith("CIMP_") or k in fixed_keys:
                        os.environ.pop(k, None)
                os.environ.update(saved)
        return _ctx()

    def _make_temp_git_repo(self, name="git-repo"):
        import shutil
        grepo = os.path.join(self.home, name)
        if not os.path.exists(grepo):
            os.makedirs(grepo, exist_ok=True)
            shutil.copy2(os.path.join(REPO, "cimp"), os.path.join(grepo, "cimp"))
            with open(os.path.join(grepo, ".gitignore"), "w") as _gi:
                _gi.write("__pycache__/\n*.pyc\n")
            shutil.copytree(os.path.join(REPO, "tools"), os.path.join(grepo, "tools"),
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            subprocess.run(["git", "-C", grepo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", grepo, "config", "user.name", "test"], check=True)
            subprocess.run(["git", "-C", grepo, "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", grepo, "add", "-A"], check=True)
            subprocess.run(["git", "-C", grepo, "commit", "-q", "-m", "init"], check=True)
        return grepo

    def _burn_cimp_bin(self):
        """Return CIMP path; if REPO has no .git or has uncommitted edits in burn paths, stage a clean temp git copy."""
        if os.path.exists(os.path.join(REPO, ".git")):
            p = subprocess.run(
                ["git", "-C", REPO, "status", "--porcelain", "--untracked-files=all", "--",
                 "tools/burn", "tools/cardlock.py", "tools/fuseplan", "tools/cimp", "cimp",
                 "tools/vfi_snap.py", "tools/vfi_common.py"],
                capture_output=True, text=True, timeout=15,
            )
            if p.returncode == 0 and not p.stdout.strip():
                return CIMP
        grepo = self._make_temp_git_repo("git-repo")
        return os.path.join(grepo, "tools", "cimp", "cimp.py")

    def _run_burn_on_pty(self, args, env, stdin_pipe=False, cimp_bin=None, pty_replies=None):
        import pty
        import select
        cimp_bin = cimp_bin or self._burn_cimp_bin()
        master, slave = pty.openpty()
        pending = list(pty_replies or [])
        try:
            e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
            e["HOME"] = self.home
            e["XDG_CONFIG_HOME"] = os.path.join(self.home, ".config")
            e["CIMP_BENCH_STATE_DIR"] = os.path.join(self.home, ".config", "cimp", "bench-state")
            e.update(env)
            proc = subprocess.Popen(
                [sys.executable, "-I", cimp_bin] + args,
                env=e,
                stdin=subprocess.PIPE if stdin_pipe else slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
            )
            os.close(slave)
            if stdin_pipe and proc.stdin is not None:
                proc.stdin.write(b"BURN 1\nGO 1\n")
                proc.stdin.close()
            chunks = []
            acc = b""
            while True:
                r, _, _ = select.select([master], [], [], 10.0)
                if not r:
                    break
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
                acc += data
                while pending and pending[0][0] in acc:
                    _trig, reply = pending.pop(0)
                    os.write(master, reply)
            rc = proc.wait(timeout=15)
            return rc, b"".join(chunks).decode("utf-8", "replace")
        finally:
            os.close(master)

    def test_burn_status_arm_check_and_interactive_tty_run(self):
        import shlex
        pdir, outp, rdir = self._register_card()
        env, bdir = self._make_fake_ssh_scp(rdir)

        rc, out = run(["burn", "status", "--card", "x"], self.home, env)
        self.assertEqual(rc, 0, out)
        self.assertIn("window: open", out)

        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_burn as cb
        want_wrap_pre = "stty quit undef susp undef 2>/dev/null; exec 9>>'/run/lock/vfi-pico.lock' || exit 74; flock -n -E 75 9 || exit $?;"
        want_pin_dir = "burn-%s" % cb.CORE_PIN_TAG
        rc, out = run(["burn", "arm-check", "--card", "x", "--sync-plan"], self.home, dict(env, FAKE_BOOT_ID="boot-arm-1"))
        self.assertEqual(rc, 0, out)
        self.assertIn("ARMED, every check passed.", out)
        with open(os.path.join(self.home, "burn-ssh.log")) as f:
            ssh_log = f.read()
        self.assertIn("taskset", ssh_log)
        self.assertIn("arm-check", ssh_log)
        arm_lines = [ln for ln in ssh_log.splitlines() if "vfi_burn.py" in ln and "arm-check" in ln]
        self.assertEqual(len(arm_lines), 1, ssh_log)
        self.assertIn(want_wrap_pre, arm_lines[0])
        self.assertIn("sha256sum -c --status -", arm_lines[0])
        self.assertIn(want_pin_dir, arm_lines[0])
        self.assertNotIn("dsusp", arm_lines[0])
        self.assertNotIn(" -o ", arm_lines[0].split("flock", 1)[1])
        # Status while armed (before verified cold cycle) MUST be refused before touching BAR0
        rc_armed_st, out_armed_st = run(["burn", "status", "--card", "x"], self.home, dict(env, FAKE_BOOT_ID="boot-arm-1"))
        self.assertEqual(rc_armed_st, 1, out_armed_st)
        self.assertIn("already consumed", out_armed_st)

        # Record verified cold power cycle after arm-check (boot_id change alone is not enough)
        self._record_cold_cycle("boot-burn-2")
        env_burn = dict(env, FAKE_BOOT_ID="boot-burn-2")

        # Second status call on cold boot must copy 0/5 tools (already sha256-matched on bench)
        rc2, out2 = run(["burn", "status", "--card", "x"], self.home, env_burn)
        self.assertEqual(rc2, 0, out2)
        self.assertIn("(0/5 copied)", out2)

        # stdout=PTY, stdin=pipe MUST be refused (verifies both stdin and stdout must be TTYs)
        rc_pipe, out_pipe = self._run_burn_on_pty(["burn", "run", "--card", "x"], env_burn, stdin_pipe=True)
        self.assertEqual(rc_pipe, 1, out_pipe)
        self.assertIn("requires an interactive terminal", out_pipe)
        with open(os.path.join(self.home, "burn-ssh.log")) as f:
            self.assertNotIn(" burn ", f.read())

        # Default burn run on real PTY (NO --step flag passed -> verifies --step is default, standalone -t, STDIN_TTY=1, stty preamble)
        tty_log = os.path.join(self.home, "burn-ssh-tty.log")
        if os.path.exists(tty_log):
            os.unlink(tty_log)
        rc, pty_out = self._run_burn_on_pty(["burn", "run", "--card", "x"], env_burn)
        self.assertEqual(rc, 0, pty_out)
        self.assertIn("FAKE_BURN_INVOKED", pty_out)
        with open(os.path.join(self.home, "burn-ssh.log")) as f:
            ssh_log = f.read()
        burn_lines = [ln for ln in ssh_log.splitlines() if "vfi_burn.py" in ln and " burn " in ln]
        self.assertEqual(len(burn_lines), 1, ssh_log)
        toks = shlex.split(burn_lines[0])
        self.assertIn("-t", toks)
        self.assertNotIn("-tt", toks)
        self.assertLess(toks.index("-t"), toks.index("cimp-bench"))
        self.assertIn("--step", burn_lines[0])
        self.assertIn(want_wrap_pre, burn_lines[0])
        self.assertIn("sha256sum -c --status -", burn_lines[0])
        self.assertIn(want_pin_dir, burn_lines[0])
        self.assertNotIn("dsusp", burn_lines[0])
        self.assertNotIn(" -o ", burn_lines[0].split("flock", 1)[1])
        self.assertNotIn("--yes", burn_lines[0])
        # Per-invocation STDIN_TTY check on the specific vfi_burn.py burn call (verifies real PTY stdin reaches vfi_burn.py burn)
        with open(tty_log) as f:
            tty_lines = f.read().splitlines()
        burn_tty_lines = [ln for ln in tty_lines if "vfi_burn.py" in ln and " burn " in ln]
        self.assertEqual(len(burn_tty_lines), 1, tty_lines)
        self.assertTrue(burn_tty_lines[0].startswith("STDIN_TTY=1 "), burn_tty_lines[0])

    def test_burn_pico_lock_busy_rc75_rc_propagation_and_step_mutex(self):
        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(
            rdir,
            extra_cases="case \"$cmd\" in *flock*arm-check*) exit 75 ;; esac\n",
        )
        rc, out = run(["burn", "arm-check", "--card", "x", "--sync-plan"], self.home, dict(env, FAKE_BOOT_ID="boot-arm-75"))
        self.assertEqual(rc, 1, out)
        self.assertIn("REFUSED: Pico lock busy", out)
        # --step and --no-step are mutually exclusive
        rc, out = run(["burn", "run", "--card", "x", "--step", "--no-step"], self.home)
        self.assertEqual(rc, 2, out)
        # Parametrized burn exit-code propagation (75 -> rc 1 busy and rolls back; 2..6 -> exact rc propagated)
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        for remote_rc, want_rc in ((75, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6)):
            with self._patched_env():
                cp.clear_burnstate(cimp_mod, "default")
            if remote_rc in (3, 4, 5, 6):
                self._record_cold_cycle("boot-rc-%d" % remote_rc)
            env_rc, _ = self._make_fake_ssh_scp(
                rdir,
                extra_cases="case \"$cmd\" in *flock*burn*) exit %d ;; esac\n" % remote_rc,
            )
            rc_got, out_got = self._run_burn_on_pty(
                ["burn", "run", "--card", "x", "--sync-plan"],
                dict(env_rc, FAKE_BOOT_ID="boot-rc-%d" % remote_rc),
            )
            self.assertEqual(rc_got, want_rc, "remote_rc=%d out=%s" % (remote_rc, out_got))
            with self._patched_env():
                vr = cp.get_verify_required(cimp_mod, "default", "x")
            if remote_rc in (2, 3, 6):
                self.assertIsNotNone(vr, "remote_rc=%d must persist verify_required" % remote_rc)
                self.assertEqual(vr["rc"], remote_rc)
            else:
                self.assertIsNone(vr, "remote_rc=%d must not set verify_required" % remote_rc)
            if remote_rc == 75:
                self.assertIn("REFUSED: Pico lock busy", out_got)

    def test_burn_dirty_tree_refusal_and_timeout_handling(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        # Dirty git tree check refuses
        fake_dirty = subprocess.CompletedProcess(["git"], 0, stdout=" M tools/burn/vfi_burn.py\n", stderr="")
        with mock.patch.object(cb.subprocess, "run", return_value=fake_dirty):
            self.assertFalse(cb._check_clean_burn_tree(REPO))
        # TimeoutExpired on status returns RC_FAULT cleanly (no traceback)
        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        orig_run = cb.subprocess.run
        def flaky_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "ssh" and any(" status --bdf" in str(x) for x in cmd):
                raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 60))
            return orig_run(cmd, *args, **kwargs)
        a = cb.build_parser().parse_args(["status", "--card", "x"])
        a.profile = "default"
        old_home = os.environ.get("HOME")
        old_path = os.environ.get("PATH")
        try:
            os.environ["HOME"] = self.home
            os.environ["PATH"] = env["PATH"]
            with mock.patch.object(cb.subprocess, "run", side_effect=flaky_run):
                rc = cb.cmd_status(cimp_mod, a)
        finally:
            if old_home is not None: os.environ["HOME"] = old_home
            if old_path is not None: os.environ["PATH"] = old_path
        self.assertEqual(rc, 3)

    def test_capture_cold_snapshot_prints_vfi_snap_error(self):
        with open(os.path.join(REPO, "tools", "cimp", "cimp_plan.py")) as f:
            src = f.read()
        self.assertIn("|| { rc=$?; printf", src)

    def test_burn_verify_complete_with_fuseplan_noop_and_partial(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import ffcheck as fc
        pdir, plan_p, _rdir = self._register_card()
        with open(self.SNAP) as f:
            post = json.load(f)
        with open(plan_p) as f:
            pl = fc.load_plan(json.load(f))
        snap = fc.load_snapshot(post)
        res = fc.check_plan(snap, pl)

        # Partial burn (first record only): exit 6 PARTIAL
        part = json.loads(json.dumps(post))
        r0 = pl["records"][0]
        part["rows"][r0["row"]] = "%#010x" % r0["word"]
        blocks_p, _ = fc.replay({i: int(v, 16) for i, v in enumerate(part["rows"])})
        now_p = fc.decode_fields(blocks_p, fc.FIELDS)
        for i in range(8):
            part["per_gpc"]["tpc_disable"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
            part["per_gpc"]["tpc_status"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
        part_p = os.path.join(self.home, "partial.json")
        with open(part_p, "w") as f:
            json.dump(part, f)
        rc, out = run(["burn", "verify", "--card", "x", "--after", part_p], self.home)
        self.assertEqual(rc, 6, out)
        self.assertIn("PARTIAL:", out)

        # Complete burn: exit 0 COMPLETE + fuseplan no-op check OK
        for rec in pl["records"]:
            post["rows"][rec["row"]] = "%#010x" % rec["word"]
        for k, reg in fc.SNAP_FUSED.items():
            post["regs"][reg] = "%#010x" % res["final"][k]
        for i in range(8):
            post["per_gpc"]["tpc_disable"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
            post["per_gpc"]["tpc_status"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
        post["regs"]["GPC_STATUS"] = post["regs"]["GPC_DISABLE"]
        post["regs"]["FBP_STATUS"] = post["regs"]["FBP_DISABLE"]
        post["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        post["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(post["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        post["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        post["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        post["sm_status_now"] = res["summary"]["sm_ceiling_after"]
        after_p = os.path.join(self.home, "complete.json")
        with open(after_p, "w") as f:
            json.dump(post, f)
        rc, out = run(["burn", "verify", "--card", "x", "--after", after_p], self.home)
        self.assertEqual(rc, 0, out)
        self.assertIn("COMPLETE:", out)
        self.assertIn("fuseplan no-op check: OK", out)

    def test_hunt_run_keeps_no_on_hold_set(self):
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
             "--set", "bench_mac=00:00:5e:00:00:01",
             "--set", "on_hold=echo SHOULD_NEVER_RUN", "--set", "card=x",
             "--set", "card.x.tag=card X", "--set", "card.x.gpc=0x00000023",
             "--set", "card.x.smc=SM now=70 ceiling=110"], self.home)
        f = os.path.join(self.home, "ov.json")
        run(["hunt", "overlap", "--v", "381", "--s1", "-177", "--rises", "7", "--out", f], self.home)
        fake_br = os.path.join(self.home, "fake-bootrun.sh")
        with open(fake_br, "w") as fh:
            fh.write(
                "#!/bin/sh\n"
                "echo \"FAKE_NO_ON_HOLD=${NO_ON_HOLD:-0}\"\n"
                "if [ \"${NO_ON_HOLD:-0}\" != \"1\" ]; then sh -c \"${ON_HOLD:-true}\"; fi\n"
                "echo \">>> GOLDILOCKS HELD (card x)\"\n"
                "exit 0\n"
            )
        os.chmod(fake_br, 0o755)
        fake_env, _bdir = self._make_fake_ssh_scp(self.home)
        logd = os.path.join(self.home, "noh-run")
        rc, out = run(["hunt", "run", f, "--execute", "--bootrun", fake_br, "--log-dir", logd], self.home, fake_env)
        self.assertIn(rc, (0, 3, 4), out)
        with open(os.path.join(logd, "boot-01.out")) as fh:
            blog = fh.read()
        self.assertIn("FAKE_NO_ON_HOLD=1", blog)
        self.assertNotIn("SHOULD_NEVER_RUN", blog)
        self.assertNotIn("SHOULD_NEVER_RUN", out)

    def test_wrap_pico_lock_pty_stty_undefines_quit_and_susp(self):
        import pty
        import select
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        lock_p = os.path.join(self.home, "stty-pico.lock")
        with self._patched_env({"VFI_PICO_LOCK": lock_p}):
            wrapped = cb._wrap_pico_lock(cimp_mod, "stty -a")
        self.assertNotIn("dsusp", wrapped)
        self.assertTrue(wrapped.startswith("stty quit undef susp undef 2>/dev/null; exec 9>>"), wrapped)

        for cmd_str in ("stty quit undef susp undef 2>/dev/null; stty -a", wrapped):
            master, slave = pty.openpty()
            try:
                proc = subprocess.Popen(
                    ["bash", "-c", cmd_str],
                    stdin=slave, stdout=slave, stderr=slave,
                    start_new_session=True, close_fds=True,
                )
                os.close(slave)
                slave = -1
                chunks = []
                while True:
                    r, _, _ = select.select([master], [], [], 5.0)
                    if not r:
                        break
                    try:
                        data = os.read(master, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                rc = proc.wait(timeout=10)
                out = b"".join(chunks).decode("utf-8", "replace")
                self.assertEqual(rc, 0, out)
                self.assertIn("quit = <undef>", out)
                self.assertIn("susp = <undef>", out)
                self.assertIn("intr = ^C", out)
            finally:
                if slave >= 0:
                    os.close(slave)
                os.close(master)

    def test_wrap_pico_lock_pty_sigint_survival_keeps_lock_and_busy_rc75(self):
        import fcntl
        import pty
        import select
        import shlex
        import signal
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        lock_p = os.path.join(self.home, "sigint-pico.lock")
        gate_p = os.path.join(self.home, "child.release")
        child_py = os.path.join(self.home, "fake_guard_child.py")
        with open(child_py, "w") as f:
            f.write(
                "import os, signal, sys, time\n"
                "got = [False]\n"
                "def _h(sig, frm):\n"
                "    got[0] = True\n"
                "signal.signal(signal.SIGINT, _h)\n"
                "print('READY', flush=True)\n"
                "deadline = time.monotonic() + 20.0\n"
                "while not got[0] and time.monotonic() < deadline:\n"
                "    time.sleep(0.02)\n"
                "if not got[0]:\n"
                "    sys.exit(99)\n"
                "print('AFTER_INT', flush=True)\n"
                "gate = sys.argv[1]\n"
                "end = time.monotonic() + 20.0\n"
                "while not os.path.exists(gate) and time.monotonic() < end:\n"
                "    time.sleep(0.02)\n"
                "time.sleep(0.05)\n"
                "sys.exit(6)\n"
            )

        child_cmd = "%s %s %s" % (shlex.quote(sys.executable), shlex.quote(child_py), shlex.quote(gate_p))
        with self._patched_env({"VFI_PICO_LOCK": lock_p}):
            wrapped = cb._wrap_pico_lock(cimp_mod, child_cmd)
            wrapped_busy = cb._wrap_pico_lock(cimp_mod, "true")

        master, slave = pty.openpty()
        buf = b""

        def read_until(marker, timeout_s=20.0):
            nonlocal buf
            end = time.monotonic() + timeout_s
            while marker not in buf and time.monotonic() < end:
                r, _, _ = select.select([master], [], [], max(0.05, end - time.monotonic()))
                if not r:
                    continue
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            return marker in buf

        try:
            proc = subprocess.Popen(
                ["bash", "-c", wrapped],
                stdin=slave, stdout=slave, stderr=slave,
                start_new_session=True, close_fds=True,
            )
            os.close(slave)
            slave = -1
            pgid = os.getpgid(proc.pid)

            self.assertTrue(read_until(b"READY"), buf.decode("utf-8", "replace"))
            os.killpg(pgid, signal.SIGINT)
            self.assertTrue(read_until(b"AFTER_INT"), buf.decode("utf-8", "replace"))

            # Lock MUST still be held after SIGINT while child finishes cleanup (child still waiting on the gate)
            time.sleep(0.3)
            self.assertIsNone(proc.poll(), buf.decode("utf-8", "replace"))
            probe_fd = os.open(lock_p, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                with self.assertRaises(OSError):
                    fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe_fd)

            p_flock = subprocess.run(["flock", "-n", "-E", "75", lock_p, "true"], capture_output=True, timeout=5)
            self.assertEqual(p_flock.returncode, 75)

            p_busy = subprocess.run(["bash", "-c", wrapped_busy], capture_output=True, timeout=5)
            self.assertEqual(p_busy.returncode, 75)

            # Release child and verify clean exit code 6
            with open(gate_p, "w") as gf:
                gf.write("go\n")
            rc = proc.wait(timeout=10)
            self.assertEqual(rc, 6, buf.decode("utf-8", "replace"))

            # Lock is released once child exits
            p_after = subprocess.run(["flock", "-n", "-E", "75", lock_p, "true"], capture_output=True, timeout=5)
            self.assertEqual(p_after.returncode, 0)
        finally:
            if slave >= 0:
                os.close(slave)
            os.close(master)

    def test_burn_run_refuses_dirty_tree_and_untracked_cimp_file(self):
        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        grepo = self._make_temp_git_repo("dirty-test-repo")
        cimp_bin = os.path.join(grepo, "tools", "cimp", "cimp.py")
        ssh_log = os.path.join(self.home, "burn-ssh.log")

        # 1. Uncommitted edit in tools/burn/vfi_burn.py -> RC_REFUSED with ZERO ssh calls
        vb_path = os.path.join(grepo, "tools", "burn", "vfi_burn.py")
        with open(vb_path, "a") as fh:
            fh.write("\n# dirty edit\n")
        if os.path.exists(ssh_log):
            os.unlink(ssh_log)
        rc, out = self._run_burn_on_pty(
            ["burn", "run", "--card", "x", "--sync-plan"],
            dict(env, FAKE_BOOT_ID="boot-dirty-1"),
            cimp_bin=cimp_bin,
        )
        self.assertEqual(rc, 1, out)
        self.assertIn("uncommitted changes", out)
        self.assertFalse(os.path.exists(ssh_log))

        # Revert tracked edit, add untracked file under tools/cimp/ (untracked file under burn paths)
        subprocess.run(["git", "-C", grepo, "checkout", "--", "tools/burn/vfi_burn.py"], check=True)
        stray = os.path.join(grepo, "tools", "cimp", "stray_untracked.py")
        with open(stray, "w") as fh:
            fh.write("# untracked\n")
        rc2, out2 = self._run_burn_on_pty(
            ["burn", "run", "--card", "x", "--sync-plan"],
            dict(env, FAKE_BOOT_ID="boot-dirty-2"),
            cimp_bin=cimp_bin,
        )
        self.assertEqual(rc2, 1, out2)
        self.assertIn("uncommitted changes", out2)
        self.assertIn("stray_untracked.py", out2)
        self.assertFalse(os.path.exists(ssh_log))

        # Positive control: clean repo runs through fake ssh
        os.unlink(stray)
        rc3, out3 = self._run_burn_on_pty(
            ["burn", "run", "--card", "x", "--sync-plan"],
            dict(env, FAKE_BOOT_ID="boot-clean-3"),
            cimp_bin=cimp_bin,
        )
        self.assertEqual(rc3, 0, out3)
        self.assertIn("FAKE_BURN_INVOKED", out3)

    def test_controller_bench_lock_refuses_burn_arm_status_and_snap(self):
        import fcntl
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        ssh_log = os.path.join(self.home, "burn-ssh.log")
        scp_log = os.path.join(self.home, "burn-scp.log")
        for lp in (ssh_log, scp_log):
            if os.path.exists(lp):
                os.unlink(lp)

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "boot-lock-1"}):
            pd = cimp_mod.profile_dir("default")
            os.makedirs(pd, mode=0o700, exist_ok=True)
            lock_p = os.path.join(pd, "bench.lock")
            fd = os.open(lock_p, os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                def assert_refused(fn, label):
                    buf = io.StringIO()
                    buf.isatty = lambda: True
                    try:
                        with redirect_stdout(buf):
                            rc = fn()
                    except SystemExit as e:
                        msg = str(e)
                        self.assertIn("lock", msg.lower(), "%s: %s" % (label, msg))
                    else:
                        self.assertEqual(rc, 1, "%s: rc=%r out=%s" % (label, rc, buf.getvalue()))
                        self.assertIn("lock", buf.getvalue().lower(), "%s: out=%s" % (label, buf.getvalue()))
                    self.assertFalse(os.path.exists(ssh_log), "%s made ssh call" % label)
                    self.assertFalse(os.path.exists(scp_log), "%s made scp call" % label)

                a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
                a_run.profile = "default"
                with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(sys.stdout, "isatty", return_value=True):
                    assert_refused(lambda: cb.cmd_run(cimp_mod, a_run), "cmd_run")

                a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
                a_arm.profile = "default"
                assert_refused(lambda: cb.cmd_arm_check(cimp_mod, a_arm), "cmd_arm_check")

                a_st = cb.build_parser().parse_args(["status", "--card", "x"])
                a_st.profile = "default"
                assert_refused(lambda: cb.cmd_status(cimp_mod, a_st), "cmd_status")

                eff, _s, cards = cimp_mod.resolve("default")
                assert_refused(
                    lambda: cp.capture_cold_snapshot(
                        cimp_mod, "default", eff, cards, card_label="x",
                        bdf="0000:05:00.0", outdir=self.home,
                    ),
                    "capture_cold_snapshot",
                )
            finally:
                os.close(fd)

    def test_persisted_burnstate_blocks_same_boot_id_allows_new_and_fails_closed_on_corrupt(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        bid_file = os.path.join(self.home, "boot_id.txt")
        ssh_log = os.path.join(self.home, "burn-ssh.log")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID_FILE": bid_file}):
            # 1. arm-check on bid-A writes mode-0600 burnstate.json with armed_boot_id == "bid-A"
            set_bid("bid-A")
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"
            with redirect_stdout(io.StringIO()):
                rc_arm = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_arm, 0)
            bs_path = cb.burnstate_path(cimp_mod, "default", "x")
            self.assertEqual(os.path.basename(bs_path), "bench-burnstate.json")
            self.assertTrue(os.path.isfile(bs_path))
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            with open(bs_path) as fh:
                bs = json.load(fh)
            self.assertEqual(bs["armed_boot_id"], "bid-A")

            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            def _read_ssh_log():
                if not os.path.exists(ssh_log):
                    return ""
                with open(ssh_log) as _sf:
                    return _sf.read()

            # 2. burn run on same bid-A -> RC_REFUSED without invoking remote vfi_burn
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "default"
            buf = _tty_buf()
            with redirect_stdout(buf), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_same = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_same, 1, buf.getvalue())
            self.assertIn("bid-A", buf.getvalue())
            self.assertIn("cold-cycle", buf.getvalue())
            log_same = _read_ssh_log()
            self.assertFalse(any("vfi_burn.py" in ln and " burn " in ln for ln in log_same.splitlines()), log_same)

            # 3a. Changing boot_id to bid-B WITHOUT verified cold cycle MUST STILL refuse and keep bid-A
            set_bid("bid-B")
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            buf_unver = _tty_buf()
            with redirect_stdout(buf_unver), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_unver = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_unver, 1, buf_unver.getvalue())
            self.assertIn("REFUSED", buf_unver.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")
            log_unver = _read_ssh_log()
            self.assertFalse(any("vfi_burn.py" in ln and " burn " in ln for ln in log_unver.splitlines()), log_unver)

            # 3b. After verified cold cycle to bid-B -> burn run succeeds and updates armed_boot_id == "bid-B"
            cb.record_cold_cycle(cimp_mod, "default", "bid-B", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            buf2 = _tty_buf()
            with redirect_stdout(buf2), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_new = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_new, 0, buf2.getvalue())
            log_new = _read_ssh_log()
            self.assertTrue(any("vfi_burn.py" in ln and " burn " in ln for ln in log_new.splitlines()), log_new)
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            with open(bs_path) as fh:
                bs2 = json.load(fh)
            self.assertEqual(bs2["armed_boot_id"], "bid-B")

            # 4. Corrupt burnstate.json fails closed even on a fresh boot_id (bid-C)
            set_bid("bid-C")
            with open(bs_path, "w") as fh:
                fh.write("{corrupt json")
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            buf3 = _tty_buf()
            with redirect_stdout(buf3), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                try:
                    rc_bad = cb.cmd_run(cimp_mod, a_run)
                except SystemExit as e:
                    self.assertIn("REFUSED", str(e))
                    rc_bad = 1
            self.assertEqual(rc_bad, 1, buf3.getvalue())
            self.assertTrue(
                "corrupt" in buf3.getvalue().lower() or "unreadable" in buf3.getvalue().lower(),
                buf3.getvalue(),
            )
            log_bad = _read_ssh_log()
            self.assertFalse(any("vfi_burn.py" in ln and " burn " in ln for ln in log_bad.splitlines()), log_bad)

    def test_burnstate_written_before_ssh_and_persists_on_interrupt_and_timeout(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        pdir, outp, rdir = self._register_card()
        bs_check_log = os.path.join(self.home, "bs-present.log")
        extra = (
            "case \"$cmd\" in\n"
            "  *vfi_burn.py*\\ burn\\ *|*vfi_burn.py*\\ arm-check\\ *)\n"
            "    if [ -n \"${BS_PATH:-}\" ] && [ -f \"$BS_PATH\" ]; then\n"
            "      printf 'BS_PRESENT=%s\n' \"$(tr '\\n' ' ' < \"$BS_PATH\")\" >> " + bs_check_log + "\n"
            "    else\n"
            "      echo 'BS_MISSING' >> " + bs_check_log + "\n"
            "    fi ;;\n"
            "esac\n"
        )
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-pre-arm-1"}):
            bs_path = cb.burnstate_path(cimp_mod, "default", "x")
            os.environ["BS_PATH"] = bs_path
            try:
                # 1. arm-check writes bench-burnstate.json BEFORE invoking remote ssh
                a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
                a_arm.profile = "default"
                with redirect_stdout(io.StringIO()):
                    rc_arm = cb.cmd_arm_check(cimp_mod, a_arm)
                self.assertEqual(rc_arm, 0)
                with open(bs_check_log) as fh:
                    log_arm = fh.read()
                self.assertIn("BS_PRESENT=", log_arm)
                self.assertIn("bid-pre-arm-1", log_arm)
                self.assertNotIn("BS_MISSING", log_arm)

                # 2. burn run writes bench-burnstate.json BEFORE invoking remote ssh -t
                cb.record_cold_cycle(cimp_mod, "default", "bid-pre-burn-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                os.environ["FAKE_BOOT_ID"] = "bid-pre-burn-2"
                os.unlink(bs_check_log)
                a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                a_run.profile = "default"
                with redirect_stdout(_tty_buf()), \
                     mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True):
                    rc_run = cb.cmd_run(cimp_mod, a_run)
                self.assertEqual(rc_run, 0)
                with open(bs_check_log) as fh:
                    log_burn = fh.read()
                self.assertIn("BS_PRESENT=", log_burn)
                self.assertIn("bid-pre-burn-2", log_burn)
                self.assertNotIn("BS_MISSING", log_burn)
                self.assertEqual(cb.get_verify_required(cimp_mod, "default", "x")["rc"], 0)

                # 3. KeyboardInterrupt on burn ssh -t keeps armed_boot_id and persists verify_required (rc=130)
                cb.clear_burnstate(cimp_mod, "default")
                cb.record_cold_cycle(cimp_mod, "default", "bid-ki-burn-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                os.environ["FAKE_BOOT_ID"] = "bid-ki-burn-3"
                orig_run = cb.subprocess.run

                def ki_on_burn(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and cmd[:2] == ["ssh", "-t"] and any("vfi_burn.py" in str(x) and " burn " in str(x) for x in cmd):
                        raise KeyboardInterrupt()
                    return orig_run(cmd, *args, **kwargs)

                with self.assertRaises(KeyboardInterrupt):
                    with redirect_stdout(_tty_buf()), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(cb.subprocess, "run", side_effect=ki_on_burn):
                        cb.cmd_run(cimp_mod, a_run)
                self.assertTrue(os.path.isfile(bs_path))
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-ki-burn-3")
                self.assertEqual(cb.get_verify_required(cimp_mod, "default", "x")["rc"], 130)

                # 4. TimeoutExpired on arm-check ssh returns RC_FAULT, keeps armed_boot_id, and never sets verify_required
                cb.clear_burnstate(cimp_mod, "default")
                cb.record_cold_cycle(cimp_mod, "default", "bid-to-arm-4", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                os.environ["FAKE_BOOT_ID"] = "bid-to-arm-4"

                def timeout_on_arm(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and cmd and cmd[0] == "ssh" and any("vfi_burn.py" in str(x) and " arm-check " in str(x) for x in cmd):
                        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 300))
                    return orig_run(cmd, *args, **kwargs)

                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(cb.subprocess, "run", side_effect=timeout_on_arm):
                    rc_to = cb.cmd_arm_check(cimp_mod, a_arm)
                self.assertEqual(rc_to, 3)
                self.assertTrue(os.path.isfile(bs_path))
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-to-arm-4")
                self.assertIsNone(cb.get_verify_required(cimp_mod, "default", "x"))
            finally:
                os.environ.pop("BS_PATH", None)

    def test_capture_cold_snapshot_and_verify_capture_refused_on_armed_or_corrupt_burnstate(self):
        import io
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        pdir, outp, rdir = self._register_card()
        py_log = os.path.join(self.home, "cap-py.log")
        fake_py = os.path.join(self.home, "fake-cap-py")
        with open(fake_py, "w") as fh:
            fh.write("#!/bin/sh\necho \"$@\" >> %s\nexit 0\n" % py_log)
        os.chmod(fake_py, 0o755)
        run(["config", "--yes", "--set", "bench_py=" + fake_py], self.home)

        env, _bdir = self._make_fake_ssh_scp(rdir)
        ssh_log = os.path.join(self.home, "burn-ssh.log")

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-snap-armed"}):
            eff, _s, cards = cimp_mod.resolve("default")
            bs_path = cb.mark_boot_armed(cimp_mod, "default", "x", "bid-snap-armed", "arm-check")

            for mode, want_tokens in (
                ("armed", ("already consumed",)),
                ("corrupt", ("corrupt", "unreadable")),
            ):
                with self.subTest(mode=mode):
                    if mode == "corrupt":
                        with open(bs_path, "w") as fh:
                            fh.write("{corrupt")
                    if os.path.exists(ssh_log):
                        os.unlink(ssh_log)
                    if os.path.exists(py_log):
                        os.unlink(py_log)

                    with self.assertRaises(SystemExit) as cm:
                        cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", outdir=self.home,
                        )
                    msg = str(cm.exception).lower()
                    self.assertTrue(any(tok in msg for tok in want_tokens), msg)

                    a_ver = cb.build_parser().parse_args([
                        "verify", "--card", "x", "--capture", "--outdir", self.home,
                    ])
                    a_ver.profile = "default"
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        try:
                            rc_v = cb.cmd_verify(cimp_mod, a_ver)
                        except SystemExit as e:
                            msg_v = str(e).lower()
                            self.assertTrue(any(tok in msg_v for tok in want_tokens), msg_v)
                        else:
                            self.assertEqual(rc_v, 1, buf.getvalue())
                            msg_v = buf.getvalue().lower()
                            self.assertTrue(any(tok in msg_v for tok in want_tokens), msg_v)

                    self.assertFalse(os.path.exists(py_log), "bench python must not run")
                    if os.path.exists(ssh_log):
                        with open(ssh_log) as fh:
                            slog = fh.read()
                        self.assertNotIn("bash -s", slog, slog)

    def test_cli_keeps_burnstate_when_boot_id_read_fails(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        pdir, outp, rdir = self._register_card()
        extra = "case \"$cmd\" in *boot_id*) if [ \"${FAKE_BOOT_ID_FAIL:-0}\" = \"1\" ]; then exit 255; fi ;; esac\n"
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-A"}):
            bs_path = cb.mark_boot_armed(cimp_mod, "default", "x", "bid-A", "arm-check")
            eff, _s, cards = cimp_mod.resolve("default")
            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "default"
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"

            os.environ["FAKE_BOOT_ID_FAIL"] = "1"
            try:
                buf_r = _tty_buf()
                with redirect_stdout(buf_r), \
                     mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True):
                    self.assertEqual(cb.cmd_run(cimp_mod, a_run), 1, buf_r.getvalue())
                self.assertIn("REFUSED", buf_r.getvalue())
                self.assertTrue(os.path.isfile(bs_path))
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

                buf_a = io.StringIO()
                with redirect_stdout(buf_a):
                    self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), 1, buf_a.getvalue())
                self.assertIn("REFUSED", buf_a.getvalue())
                self.assertTrue(os.path.isfile(bs_path))
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

                with self.assertRaises(SystemExit) as cm:
                    cp.capture_cold_snapshot(
                        cimp_mod, "default", eff, cards, card_label="x",
                        bdf="0000:05:00.0", outdir=self.home,
                    )
                self.assertIn("REFUSED", str(cm.exception))
                self.assertTrue(os.path.isfile(bs_path))
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

                # Restore boot_id == bid-A -> all three still refuse while armed on bid-A
                os.environ["FAKE_BOOT_ID_FAIL"] = "0"
                buf_r2 = _tty_buf()
                with redirect_stdout(buf_r2), \
                     mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True):
                    self.assertEqual(cb.cmd_run(cimp_mod, a_run), 1, buf_r2.getvalue())
                self.assertIn("bid-A", buf_r2.getvalue())
                self.assertIn("cold-cycle", buf_r2.getvalue())

                buf_a2 = io.StringIO()
                with redirect_stdout(buf_a2):
                    self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), 1, buf_a2.getvalue())
                self.assertIn("bid-A", buf_a2.getvalue())
                self.assertIn("cold-cycle", buf_a2.getvalue())

                with self.assertRaises(SystemExit) as cm2:
                    cp.capture_cold_snapshot(
                        cimp_mod, "default", eff, cards, card_label="x",
                        bdf="0000:05:00.0", outdir=self.home,
                    )
                self.assertIn("already consumed", str(cm2.exception))
            finally:
                os.environ.pop("FAKE_BOOT_ID_FAIL", None)

    def test_boot_id_change_without_cycle_refused_and_cimp_cycle_verifies_cold_cycle(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        pdir, outp, rdir = self._register_card()
        fbin = os.path.join(self.home, "fbin-cycle")
        bdir = os.path.join(self.home, "fake-bench-dir")
        fake_sys = os.path.join(self.home, "fake-sys-cyc", "bus", "pci", "devices", "0000:05:00.0")
        os.makedirs(fbin, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(fake_sys, exist_ok=True)
        with open(os.path.join(fake_sys, "vendor"), "w") as fh:
            fh.write("0x10de\n")
        with open(os.path.join(fake_sys, "device"), "w") as fh:
            fh.write("0x20c2\n")
        fake_proc_mods = os.path.join(self.home, "empty-proc-mods-cyc")
        with open(fake_proc_mods, "w") as fh:
            fh.write("")

        fake_py = os.path.join(self.home, "fake-py-cyc")
        with open(fake_py, "w") as fh:
            fh.write(
                "#!/bin/sh\n"
                "outdir=%s/snaps\n"
                "mkdir -p \"$outdir\"\n"
                "has_rows=0\n"
                "for a in \"$@\"; do [ \"$a\" = \"--rows\" ] && has_rows=1; done\n"
                "printf '  DSOV=0x00000001 CRC=0x55 PLM=0xffffffff\n'\n"
                "if [ \"$has_rows\" -eq 1 ]; then\n"
                "  outf=\"$outdir/snap-cyc-rows.json\"\n"
                "  cp %s \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "else\n"
                "  outf=\"$outdir/snap-cyc-pre.json\"\n"
                "  echo '{}' > \"$outf\"\n"
                "  echo \"saved $outf (0600)\"\n"
                "fi\n"
                "exit 0\n" % (bdir, self.SNAP)
            )
        os.chmod(fake_py, 0o755)
        run(["config", "--yes", "--set", "bench_py=" + fake_py], self.home)

        fake_sys_root = os.path.join(self.home, "fake-sys-cyc", "bus", "pci", "devices")
        ssh_sh = (
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for arg in \"$@\"; do cmd=\"$arg\"; done\n"
            "case \"$cmd\" in\n"
            "  *boot_id*) cat \"$FAKE_BOOT_ID_FILE\"; exit 0 ;;\n"
            "  *CIMP_ANCHOR_BEGIN*|*bench_id*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f \"$FAKE_BOOT_ID_FILE.anchor\" ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat \"$FAKE_BOOT_ID_FILE.anchor\"; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 '\"$(cat \"$FAKE_BOOT_ID_FILE.mac\" 2>/dev/null || echo 00:00:5e:00:00:01)\"'\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *flock*vfi-burn.lock*) if [ \"${FAKE_LOCK_BUSY:-0}\" = \"1\" ]; then exit 1; fi; exit 0 ;;\n"
            "  bash\\ -s)\n"
            "    sed -e \"s|/sys/bus/pci/devices|%s|g\" -e \"s|/proc/modules|%s|g\" | PATH=\"%s:$PATH\" bash -s\n"
            "    exit $? ;;\n"
            "  mkdir\\ -p*) sh -c \"$cmd\"; exit $? ;;\n"
            "  chmod\\ 600*) sh -c \"$cmd\"; exit $? ;;\n"
            "  sha256sum*) sh -c \"$cmd\"; exit $? ;;\n"
            "  *vfi_burn.py*arm-check*) echo 'ARMED'; exit 0 ;;\n"
            "  *vfi_burn.py*burn*) echo 'FAKE_BURN_INVOKED'; exit 0 ;;\n"
            "  *sha256sum*) cd %s && sha256sum x-plan.json synth-snap.json; exit 0 ;;\n"
            "  *lspci*) echo 0000:05:00.0; exit 0 ;;\n"
            "esac\n"
            "exit 0\n"
        ) % (fake_sys_root, fake_proc_mods, fbin, rdir)
        scp_sh = (
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in -F|-o) shift 2 ;; -*) shift ;; *) break ;; esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  cimp-bench:*) cp \"${1#cimp-bench:}\" \"$2\"; exit 0 ;;\n"
            "esac\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) dst=\"${arg#cimp-bench:}\";; esac\n"
            "done\n"
            "mkdir -p \"$dst\"\n"
            "for arg in \"$@\"; do\n"
            "  case \"$arg\" in cimp-bench:*) ;; *) [ -f \"$arg\" ] && cp \"$arg\" \"$dst\";; esac\n"
            "done\n"
            "exit 0\n"
        )
        for name, body in (
            ("ssh", ssh_sh),
            ("scp", scp_sh),
            ("lsmod", "#!/bin/sh\nexit 0\n"),
            ("setpci", "#!/bin/sh\necho 0002\nexit 0\n"),
        ):
            p = os.path.join(fbin, name)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)

        bid_file = os.path.join(self.home, "cyc-bid.txt")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        lock_p = os.path.join(self.home, "cyc-pico.lock")
        with self._patched_env({
            "PATH": fbin + os.pathsep + os.environ["PATH"],
            "FAKE_BOOT_ID_FILE": bid_file,
            "VFI_PICO_LOCK": lock_p,
        }):
            eff, _s, cards = cimp_mod.resolve("default")
            bs_path = cb.mark_boot_armed(cimp_mod, "default", "x", "bid-A", "arm-check")
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"

            # 1. Switch boot_id to bid-B WITHOUT cimp cycle -> ALL three refuse and marker stays bid-A
            set_bid("bid-B")
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 1)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), 1)
            with self.assertRaises(SystemExit):
                cp.capture_cold_snapshot(
                    cimp_mod, "default", eff, cards, card_label="x",
                    bdf="0000:05:00.0", outdir=self.home,
                )
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

            # 2. cimp cycle failures (bench lock busy, cycle.sh rc 1, unchanged boot_id) keep armed_boot_id == bid-A
            set_bid("bid-A")
            orig_run = cimp_mod.subprocess.run

            os.environ["FAKE_LOCK_BUSY"] = "1"
            try:
                def forbid_cycle(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                        raise AssertionError("cycle.sh must not run while bench lock busy")
                    return orig_run(cmd, *args, **kwargs)
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=forbid_cycle):
                    self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 1)
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")
            finally:
                os.environ.pop("FAKE_LOCK_BUSY", None)

            def cycle_rc1(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    return subprocess.CompletedProcess(cmd, 1)
                return orig_run(cmd, *args, **kwargs)

            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=cycle_rc1):
                self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 1)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

            def cycle_same_bid(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_run(cmd, *args, **kwargs)

            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=cycle_same_bid):
                self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 1)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")

            # 2b. boot_id advances but the machine answering after the cycle has other NICs: the CLI post-boot gate
            #     refuses and the armed marker survives; record_cold_cycle alone also fails closed without a NIC set
            def cycle_other_nics(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    set_bid("bid-B")
                    with open(bid_file + ".mac", "w") as fh:
                        fh.write("00:00:5e:00:00:99\n")
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_run(cmd, *args, **kwargs)

            try:
                out_other = io.StringIO()
                with redirect_stdout(out_other), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=cycle_other_nics):
                    self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 1)
                self.assertIn("00:00:5e:00:00:99", out_other.getvalue())
                self.assertNotIn("COLD CYCLE VERIFIED", out_other.getvalue())
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")
            finally:
                if os.path.exists(bid_file + ".mac"):
                    os.unlink(bid_file + ".mac")
            with self.assertRaises(SystemExit) as cm_nonic:
                cp.record_cold_cycle(cimp_mod, "default", "bid-B", cycled_live_macs=[])
            self.assertIn("without the post-boot live physical NIC identity", str(cm_nonic.exception))
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")
            set_bid("bid-A")

            # 2c. Same NICs after the boot but the drive now carries another bench's anchor: the post-boot gate refusal
            #     alone stops the receipt (the NIC checks in record_cold_cycle would pass here)
            def cycle_cloned_anchor(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    set_bid("bid-B")
                    with open(bid_file + ".anchor", "w") as fh:
                        fh.write("bench-clone-1 00:00:5e:00:00:01\n")
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_run(cmd, *args, **kwargs)

            try:
                out_clone = io.StringIO()
                with redirect_stdout(out_clone), \
                     mock.patch.object(cimp_mod.subprocess, "run", side_effect=cycle_cloned_anchor):
                    self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 1)
                self.assertIn("bench-clone-1", out_clone.getvalue())
                self.assertNotIn("COLD CYCLE VERIFIED", out_clone.getvalue())
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-A")
            finally:
                if os.path.exists(bid_file + ".anchor"):
                    os.unlink(bid_file + ".anchor")
            set_bid("bid-A")

            # 3. Verified cimp cycle advancing bid-A -> bid-B clears armed_boot_id and records cycled_boot_id
            lock_held = []

            def cycle_advances_bid(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    lock_held.append(cimp_mod.controller_lock_busy("default"))
                    set_bid("bid-B")
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_run(cmd, *args, **kwargs)

            out_cyc = io.StringIO()
            with redirect_stdout(out_cyc), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=cycle_advances_bid):
                rc_ok = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc_ok, 0, out_cyc.getvalue())
            self.assertEqual(lock_held, [True])
            with open(bs_path, encoding="utf-8") as fh:
                raw_bs = json.load(fh)
            self.assertEqual(raw_bs.get("armed_boot_id", ""), "")
            self.assertEqual(raw_bs.get("cycled_boot_id"), "bid-B")

            # 4. Subsequent capture_cold_snapshot and cmd_run BOTH succeed on bid-B
            out_snap = os.path.join(self.home, "post-cyc-snap.json")
            got_snap = cp.capture_cold_snapshot(
                cimp_mod, "default", eff, cards, card_label="x",
                bdf="0000:05:00.0", label="cold", out_path=out_snap,
            )
            self.assertEqual(got_snap, out_snap)
            self.assertTrue(os.path.isfile(out_snap))

            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_run = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_run, 0, buf_ok.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-B")

    def test_pre_exec_rc75_rc73_rollback_and_vfi_burn_rc1_keeps_marker(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        pdir, outp, rdir = self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        # 1. Pre-exec rc 75 and rc 73 roll back armed marker for both cmd_arm_check and cmd_run
        for pre_rc in (75, 73):
            with self.subTest(pre_exec_rc=pre_rc):
                env, _bdir = self._make_fake_ssh_scp(
                    rdir,
                    extra_cases=(
                        "case \"$cmd\" in *flock*arm-check*) exit %d ;; *flock*burn*) exit %d ;; esac\n"
                        % (pre_rc, pre_rc)
                    ),
                )
                with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-pre-%d" % pre_rc}):
                    cb.clear_burnstate(cimp_mod, "default")
                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
                    a_arm.profile = "default"
                    with redirect_stdout(io.StringIO()):
                        rc_a = cb.cmd_arm_check(cimp_mod, a_arm)
                    self.assertEqual(rc_a, 1)
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

                    a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                    a_run.profile = "default"
                    with redirect_stdout(_tty_buf()), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True):
                        rc_r = cb.cmd_run(cimp_mod, a_run)
                    self.assertEqual(rc_r, 1)
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

        # 2. vfi_burn rc 1 (own refusal after exec) returns RC_REFUSED and KEEPS armed_boot_id on disk
        env_rc1, _bdir = self._make_fake_ssh_scp(
            rdir,
            extra_cases="case \"$cmd\" in *vfi_burn.py*\\ burn\\ *) exit 1 ;; esac\n",
        )
        with self._patched_env({"PATH": env_rc1["PATH"], "FAKE_BOOT_ID": "bid-vfi-rc1"}):
            cb.clear_burnstate(cimp_mod, "default")
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_v1 = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_v1, 1)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-vfi-rc1")

        # 3. Pre-mark TimeoutExpired/OSError raises SystemExit("REFUSED: ...") without arming burnstate
        env_ok, _bdir = self._make_fake_ssh_scp(rdir)
        for exc in (subprocess.TimeoutExpired(["ssh"], 30), OSError("ssh exec error")):
            with self.subTest(pre_mark_exc=type(exc).__name__):
                with self._patched_env({"PATH": env_ok["PATH"], "FAKE_BOOT_ID": "bid-pre-exc"}):
                    cb.clear_burnstate(cimp_mod, "default")
                    a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                    a_run.profile = "default"
                    with self.assertRaises(SystemExit) as cm_r:
                        with redirect_stdout(_tty_buf()), \
                             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                             mock.patch.object(sys.stdin, "isatty", return_value=True), \
                             mock.patch.object(cb, "_stage_burn_tools", side_effect=exc):
                            cb.cmd_run(cimp_mod, a_run)
                    self.assertIn("REFUSED:", str(cm_r.exception))
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = "default"
                    with self.assertRaises(SystemExit) as cm_a:
                        with redirect_stdout(io.StringIO()), \
                             mock.patch.object(cb, "_stage_burn_tools", side_effect=exc):
                            cb.cmd_arm_check(cimp_mod, a_arm)
                    self.assertIn("REFUSED:", str(cm_a.exception))
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

    def test_bench_keyed_burnstate_blocks_card_label_bypass(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        bdir = os.path.join(self.home, "fake-bench-dir")
        rdir = os.path.join(self.home, "remote-plans")
        pdir = os.path.join(self.home, "plans-multi")
        os.makedirs(bdir, exist_ok=True)
        os.makedirs(rdir, exist_ok=True)
        os.makedirs(pdir, exist_ok=True)
        run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual",
             "--set", "bench_mac=00:00:5e:00:00:01",
             "--set", "bench_dir=" + bdir, "--set", "card="], self.home)
        plan_paths = {}
        for lbl in ("a1", "A1", "b2"):
            outp = os.path.join(pdir, "%s-plan.json" % lbl)
            rc, out = run(["plan", self.SNAP, "--card", lbl, "--bdf", "05:00.0", "--out", outp,
                           "--register", "--plan-remote", rdir, "--yes"], self.home)
            self.assertEqual(rc, 0, out)
            plan_paths[lbl] = outp

        env, _ = self._make_fake_ssh_scp(
            rdir,
            extra_cases="case \"$cmd\" in cd\\ *sha256sum*) sh -c \"$cmd\"; exit $? ;; esac\n",
        )
        ssh_log = os.path.join(self.home, "burn-ssh.log")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-card-bypass"}):
            bs_a1 = cb.burnstate_path(cimp_mod, "default", "a1")
            self.assertEqual(os.path.basename(bs_a1), "bench-burnstate.json")
            self.assertEqual(bs_a1, cb.burnstate_path(cimp_mod, "default", "A1"))
            self.assertEqual(bs_a1, cb.burnstate_path(cimp_mod, "default", "b2"))
            self.assertEqual(bs_a1, cb.burnstate_path(cimp_mod, "default", ""))

            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "a1", "--sync-plan"])
            a_arm.profile = "default"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), 0)

            attempts = (
                ("upper_A1", ["run", "--card", "A1"]),
                ("other_b2", ["run", "--card", "b2"]),
                ("no_card", ["run", "--plan", plan_paths["a1"], "--snapshot", self.SNAP]),
            )
            for tag, argv in attempts:
                with self.subTest(attempt=tag):
                    if os.path.exists(ssh_log):
                        os.unlink(ssh_log)
                    a_run = cb.build_parser().parse_args(argv)
                    a_run.profile = "default"
                    buf = _tty_buf()
                    with redirect_stdout(buf), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True):
                        rc_r = cb.cmd_run(cimp_mod, a_run)
                    self.assertEqual(rc_r, 1, "%s: %s" % (tag, buf.getvalue()))
                    self.assertIn("bid-card-byp", buf.getvalue())
                    self.assertIn("cold-cycle", buf.getvalue())
                    if os.path.exists(ssh_log):
                        with open(ssh_log) as fh:
                            slog = fh.read()
                        self.assertFalse(any("vfi_burn.py" in ln and " burn " in ln for ln in slog.splitlines()), slog)

            # Legacy *-burnstate.json is also detected by load_burnstate
            cb.clear_burnstate(cimp_mod, "default")
            legacy_p = os.path.join(cimp_mod.profile_dir("default"), "oldcard-burnstate.json")
            with open(legacy_p, "w", encoding="utf-8") as fh:
                json.dump({"card": "oldcard", "armed_boot_id": "bid-legacy", "reason": "burn"}, fh)
            os.chmod(legacy_p, 0o600)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default", "b2").get("armed_boot_id"), "bid-legacy")

    def test_burn_run_flushes_stdin_before_and_after_ssh_t(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        events = []
        orig_run = cb.subprocess.run

        def rec_flush():
            events.append("flush")

        def rec_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd[:2] == ["ssh", "-t"] and any("vfi_burn.py" in str(x) and " burn " in str(x) for x in cmd):
                events.append("ssh_t_burn")
            return orig_run(cmd, *args, **kwargs)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-flush-1"}):
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(cb, "_flush_stdin", side_effect=rec_flush), \
                 mock.patch.object(cb.subprocess, "run", side_effect=rec_run):
                rc = cb.cmd_run(cimp_mod, a_run)
        self.assertEqual(rc, 0)
        self.assertIn("ssh_t_burn", events)
        idx = events.index("ssh_t_burn")
        self.assertGreater(idx, 0, events)
        self.assertEqual(events[idx - 1], "flush", events)
        self.assertLess(idx + 1, len(events), events)
        self.assertEqual(events[idx + 1], "flush", events)



    def test_extended_groups_cli_plan_and_allow_group_forwarding_to_remote_vfi_burn(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import ffcheck as fc
        import vfi_burn as vb

        # 1. Old snapshot lacking OPT_* regs refuses extended groups via CLI.
        for flag in ("--sys-pipe", "--nvdec", "--nvjpg-ofa"):
            with self.subTest(old_snap_flag=flag):
                rc, out = run(["plan", self.SNAP, flag, "--out", os.path.join(self.home, "bad.json"), "--yes"], self.home)
                self.assertEqual(rc, 1, out)
                self.assertTrue("re-read" in out.lower() or "lacks" in out.lower(), out)

        # 2. Core-only plan MUST NOT forward --allow-group or --media-keep-off-* to remote vfi_burn.py.
        _pdir, _outp, rdir_core = self._register_card()
        env_core, _bdir_core = self._make_fake_ssh_scp(rdir_core)
        rc, out = run(["burn", "arm-check", "--card", "x", "--sync-plan"], self.home,
                      dict(env_core, FAKE_BOOT_ID="boot-core-ext-1"))
        self.assertEqual(rc, 0, out)
        # extension-stale-plan: bench-burnstate.json records plan_sha256 & snapshot_sha256 on arm-check
        bs_p = os.path.join(self.home, ".config", "cimp", "profiles", "default", "bench-burnstate.json")
        with open(bs_p) as f:
            bs_arm = json.load(f)
        self.assertEqual(bs_arm.get("plan_sha256"), fc.sha256_file(_outp))
        self.assertEqual(bs_arm.get("snapshot_sha256"), fc.sha256_file(self.SNAP))

        self._record_cold_cycle("boot-core-ext-2")
        rc, out = self._run_burn_on_pty(["burn", "run", "--card", "x"], dict(env_core, FAKE_BOOT_ID="boot-core-ext-2"))
        self.assertEqual(rc, 0, out)
        with open(os.path.join(self.home, "burn-ssh.log")) as f:
            core_log = f.read()
        core_vfi = [ln for ln in core_log.splitlines() if "vfi_burn.py" in ln and ("arm-check" in ln or " burn " in ln)]
        self.assertEqual(len(core_vfi), 2, core_log)
        for ln in core_vfi:
            self.assertNotIn("--allow-group", ln)
            self.assertNotIn("--media-keep-off", ln)

        # 3. Post-Green cold --ext snapshot (strict Red line 7: all core Green fields at target, block 9 at row 266,
        #    all 12 OPT_* regs incl. OPT_NVLINK_*, OPT_SYS_PIPE_DEFECTIVE=0x80).
        with open(self.SNAP) as f:
            base_obj = json.load(f)
        with open(self.PLAN) as f:
            green_pl = fc.load_plan(json.load(f))
        res_green = fc.check_plan(fc.load_snapshot(base_obj), green_pl)
        self.assertEqual(res_green["errors"], [])
        ext_obj = json.loads(json.dumps(base_obj))
        for rec in green_pl["records"]:
            ext_obj["rows"][rec["row"]] = "%#010x" % rec["word"]
        ext_obj["rows"][266] = "%#010x" % fc.encode(1, 9, 0x0004)
        ext_obj["rows_nonzero"] = sum(1 for x in ext_obj["rows"] if int(x, 16) != 0)
        for k, reg in fc.SNAP_FUSED.items():
            ext_obj["regs"][reg] = "%#010x" % res_green["final"][k]
        for i in range(8):
            ext_obj["per_gpc"]["tpc_disable"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
            ext_obj["per_gpc"]["tpc_status"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
        ext_obj["regs"]["GPC_STATUS"] = ext_obj["regs"]["GPC_DISABLE"]
        ext_obj["regs"]["FBP_STATUS"] = ext_obj["regs"]["FBP_DISABLE"]
        ext_obj["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        ext_obj["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(ext_obj["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        ext_obj["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        ext_obj["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        ext_obj["sm_status_now"] = res_green["summary"]["sm_ceiling_after"]
        ext_regs = {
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
        }
        ext_obj["regs"].update(ext_regs)
        ext_obj["row_read_watch"] = sorted(set(ext_obj["row_read_watch"]) | set(ext_regs))
        ext_snap = os.path.join(self.home, "ext-snap.json")
        with open(ext_snap, "w") as f:
            json.dump(ext_obj, f)

        sweep_p = os.path.join(self.home, "media-sweep-e.json")
        with open(sweep_p, "w") as f:
            json.dump({
                "schema": "ga100-media-sweep-v1",
                "mode": "log",
                "log_sha256": "aa" * 32,
                "die_id": fc.snap_die_id(ext_obj),
                "snapshot_sha256": fc.sha256_file(ext_snap),
                "utc": "2026-01-01T00:05:00Z",
                "tool": "volatile-media-sweep-test",
                "nvdec_mask": 2,
                "nvjpg_ofa": 0,
            }, f)

        pdir_e = os.path.join(self.home, "plans-ext")
        rdir_e = os.path.join(self.home, "remote-plans-ext")
        os.makedirs(rdir_e, exist_ok=True)
        plan_e = os.path.join(pdir_e, "e-plan.json")

        # Clear prior core burn verify_required from part 2 before planning card e (cimp plan is gated while verify is owed).
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        with self._patched_env({}):
            cp.clear_burnstate(cimp_mod, "default")

        # Combined core + extended on post-Green snapshot succeeds cleanly (core already at target).
        rc, out = run(["plan", ext_snap, "--card", "e", "--bdf", "05:00.0", "--compute", "--sys-pipe",
                       "--out", plan_e, "--yes"], self.home)
        self.assertEqual(rc, 0, out)

        # Missing --media-keep-off-nvdec or --media-sweep refuses cleanly for --nvdec.
        rc, out = run(["plan", ext_snap, "--card", "e", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
                       "--out", plan_e, "--yes"], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("media-keep-off-nvdec", out.lower())
        rc, out = run(["plan", ext_snap, "--card", "e", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
                       "--media-keep-off-nvdec", "0x02", "--out", plan_e, "--yes"], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("--media-sweep", out.lower())

        # Providing --media-keep-off-nvdec 0x02 + --media-sweep builds, cross-checks, registers, and emits brief cleanly.
        rc, out = run(["plan", ext_snap, "--card", "e", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
                       "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p,
                       "--out", plan_e, "--register", "--plan-remote", rdir_e, "--yes", "--json"], self.home)
        self.assertEqual(rc, 0, out)
        brief = json.loads(out)
        self.assertEqual(sorted(brief["groups"]), ["nvdec", "sys_pipe"])
        self.assertNotIn("nvjpg_ofa", brief["groups"])
        self.assertEqual(brief.get("media_keep_off"), {"nvdec": 2})
        self.assertEqual(brief.get("media_sweep", {}).get("sha256"), fc.sha256_file(sweep_p))
        with open(plan_e) as f:
            disk_pl = json.load(f)
        self.assertEqual(disk_pl.get("allow_extended_groups"), ["nvdec", "sys_pipe"])
        self.assertEqual(disk_pl.get("media_keep_off"), {"nvdec": 2})
        self.assertEqual(disk_pl.get("media_sweep", {}).get("sha256"), fc.sha256_file(sweep_p))
        self.assertEqual(disk_pl["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(disk_pl["targets"]["nvdec_disable"], "0x2")

        # 4. cimp burn check refuses without full --allow-group, --media-keep-off-nvdec, or --media-sweep, and passes when valid.
        rc, out = run(["burn", "check", "--card", "e"], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("--allow-group", out)
        rc, out = run(["burn", "check", "--card", "e", "--allow-group", "sys_pipe"], self.home)
        self.assertEqual(rc, 1, out)
        rc, out = run(["burn", "check", "--card", "e", "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                       "--media-keep-off-nvdec", "0", "--media-sweep", sweep_p], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("does not match", out)
        rc, out = run(["burn", "check", "--card", "e", "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                       "--media-keep-off-nvdec", "0x02"], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("--media-sweep", out)
        rc, out = run(["burn", "check", "--card", "e", "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                       "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p], self.home)
        self.assertEqual(rc, 0, out)

        # 5. cimp burn arm-check & run forward --allow-group, --media-keep-off-nvdec, AND --media-sweep; run enforces ENABLE SWEEP gate.
        ssh_log_p = os.path.join(self.home, "burn-ssh.log")
        if os.path.exists(ssh_log_p):
            os.unlink(ssh_log_p)
        env_e, _bdir_e = self._make_fake_ssh_scp(
            rdir_e,
            extra_cases='case "$cmd" in cd\\ *sha256sum*e-plan.json*) cd %s && sha256sum e-plan.json ext-snap.json; exit 0 ;; esac\n' % rdir_e,
        )
        self._record_cold_cycle("boot-ext-arm-1")
        # Omitting --allow-group refuses locally before touching SSH.
        rc, out = run(["burn", "arm-check", "--card", "e", "--sync-plan",
                       "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p], self.home,
                      dict(env_e, FAKE_BOOT_ID="boot-ext-arm-1"))
        self.assertEqual(rc, 1, out)
        self.assertFalse(os.path.exists(ssh_log_p))

        rc, out = run(["burn", "arm-check", "--card", "e", "--sync-plan",
                       "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                       "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p], self.home,
                      dict(env_e, FAKE_BOOT_ID="boot-ext-arm-1"))
        self.assertEqual(rc, 0, out)
        self._record_cold_cycle("boot-ext-burn-2")

        # Omitting --allow-group on burn run refuses locally.
        rc, out = self._run_burn_on_pty(
            ["burn", "run", "--card", "e", "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p],
            dict(env_e, FAKE_BOOT_ID="boot-ext-burn-2"),
        )
        self.assertEqual(rc, 1, out)

        # No separate ENABLE line any more: burn run warns, then BURN + GO per row cover the rows; it forwards
        # --allow-group, --media-keep-off-nvdec and --media-sweep, and never prints the literal mask token.
        rc, out = self._run_burn_on_pty(
            ["burn", "run", "--card", "e", "--allow-group", "sys_pipe", "--allow-group", "nvdec",
             "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p],
            dict(env_e, FAKE_BOOT_ID="boot-ext-burn-2"),
        )
        self.assertNotIn("Type exact confirmation: ENABLE", out)
        self.assertIn("there is no separate ENABLE line", out)
        self.assertNotIn("SWEEP nvdec=0x02", out)
        self.assertEqual(rc, 0, out)
        with open(bs_p) as f:
            bs_burn = json.load(f)
        self.assertEqual(bs_burn.get("armed_boot_id"), "boot-ext-burn-2")
        self.assertEqual(bs_burn.get("plan_sha256"), fc.sha256_file(plan_e))
        self.assertEqual(bs_burn.get("snapshot_sha256"), fc.sha256_file(ext_snap))

        with open(ssh_log_p) as f:
            ext_log = f.read()
        arm_lines = [ln for ln in ext_log.splitlines() if "vfi_burn.py" in ln and "arm-check" in ln]
        burn_lines = [ln for ln in ext_log.splitlines() if "vfi_burn.py" in ln and " burn " in ln]
        self.assertEqual(len(arm_lines), 1, ext_log)
        self.assertEqual(len(burn_lines), 1, ext_log)
        for ln in (arm_lines[0], burn_lines[0]):
            self.assertIn("--allow-group 'nvdec' --allow-group 'sys_pipe'", ln)
            self.assertIn("--media-keep-off-nvdec '2'", ln)
            self.assertIn("--media-sweep", ln)
            self.assertIn("media-sweep-e.json", ln)
            self.assertNotIn("nvjpg_ofa", ln)

        # 6. Post-burn verify with nvdec: refuses without --allow-group/--media-sweep; full returns RC_MEDIA_UNVERIFIED (7),
        #    and partial (only first record touching nvdec_disable burned) returns RC_MEDIA_PARTIAL_UNVERIFIED (8)!
        pl_l = fc.load_plan(disk_pl)
        res_e = fc.check_plan(fc.load_snapshot(ext_obj), pl_l, allowed_groups={"sys_pipe", "nvdec"})
        self.assertEqual(res_e["errors"], [])
        post = json.loads(json.dumps(ext_obj))
        for rec in pl_l["records"]:
            post["rows"][rec["row"]] = "%#010x" % rec["word"]
        post["regs"]["OPT_SYS_PIPE_DISABLE"] = "%#010x" % res_e["final"]["sys_pipe_disable"]
        post["regs"]["OPT_SYS_PIPE_STATUS"] = "%#010x" % res_e["final"]["sys_pipe_disable"]
        post["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % res_e["final"]["nvdec_disable"]
        post["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % res_e["final"]["nvdec_disable"]
        after_e = os.path.join(self.home, "ext-after.json")
        with open(after_e, "w") as f:
            json.dump(post, f)

        # Partial after-snapshot with ONLY the first record (nvdec) applied
        part_m = json.loads(json.dumps(ext_obj))
        rec0 = pl_l["records"][0]
        part_m["rows"][rec0["row"]] = "%#010x" % rec0["word"]
        part_m["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % res_e["final"]["nvdec_disable"]
        part_m["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % res_e["final"]["nvdec_disable"]
        after_part_m = os.path.join(self.home, "ext-after-part-media.json")
        with open(after_part_m, "w") as f:
            json.dump(part_m, f)

        rc, out = run(["burn", "verify", "--card", "e", "--after", after_e], self.home)
        self.assertEqual(rc, 1, out)
        self.assertIn("--allow-group", out)
        rc, out = run(["burn", "verify", "--card", "e", "--after", after_e,
                       "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                       "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p], self.home)
        self.assertEqual(rc, vb.RC_MEDIA_UNVERIFIED, out)
        self.assertIn("REGISTERS AT TARGET; ENGINES NOT VERIFIED", out)
        self.assertIn("fuseplan no-op check: OK", out)
        self.assertNotIn("COMPLETE:", out)

        rc_p8, out_p8 = run(["burn", "verify", "--card", "e", "--after", after_part_m,
                             "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                             "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p], self.home)
        self.assertEqual(rc_p8, vb.RC_MEDIA_PARTIAL_UNVERIFIED, out_p8)
        self.assertIn("PARTIAL", out_p8)
        self.assertIn("ENGINES NOT VERIFIED", out_p8)

    def test_capture_cold_snapshot_ext_flag_default_vs_explicit(self):
        """Default Green captures omit --ext; ext=True (and extended verify --capture) passes --ext."""
        import unittest.mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _outp, rdir = self._register_card()
        captured_scripts = []

        import cimp_burn as cb
        def _fake_run(cmd, *args, **kwargs):
            if cmd and cmd[0] == "ssh" and "CIMP_ANCHOR_BEGIN" in cmd[-1]:
                return subprocess.CompletedProcess(
                    cmd, 0,
                    stdout=_nonced(cmd[-1], (
                        "---CIMP_ANCHOR_BEGIN---\n"
                        "CIMP_ANCHOR_STATE=missing\n"
                        "---CIMP_ANCHOR_END---\n"
                        "---CIMP_MACS_BEGIN---\n"
                        "phys eth0 00:00:5e:00:00:01\n"
                        "---CIMP_MACS_END---\n"
                    )),
                    stderr="",
                )
            if cmd and cmd[0] == "ssh" and "sha256sum" in cmd[-1]:
                sdir = cb._stage_root(eff["bench_dir"])
                lines = [
                    "%s  %s/vfi_snap.py" % (cb.FROZEN_CORE_SHA256["tools/vfi_snap.py"], sdir),
                    "%s  %s/vfi_common.py" % (cb.FROZEN_CORE_SHA256["tools/vfi_common.py"], sdir),
                    "%s  %s/cardlock.py" % (cb.FROZEN_CORE_SHA256["tools/cardlock.py"], sdir),
                ]
                return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines) + "\n", stderr="")
            if cmd and cmd[0] == "ssh" and cmd[-1] == "bash -s":
                script = kwargs.get("input", "")
                captured_scripts.append(script)
                return subprocess.CompletedProcess(
                    cmd, 0,
                    stdout="  DSOV=0x00000001 CRC=0x55\nsaved /tmp/fake.json (0600)\nCIMP_SNAP_REMOTE=/tmp/fake.json\n",
                    stderr="",
                )
            if cmd and cmd[0] == "ssh" and "boot_id" in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, stdout="bid-cap-1\n", stderr="")
            if cmd and cmd[0] == "scp":
                dst = cmd[-1]
                if not dst.startswith("cimp-bench:"):
                    with open(self.SNAP, "rb") as rf, open(dst, "wb") as wf:
                        wf.write(rf.read())
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.home
        try:
            eff, _src, cards = cimp_mod.resolve("default")
            with unittest.mock.patch.object(cp.subprocess, "run", side_effect=_fake_run):
                cp.capture_cold_snapshot(
                    cimp_mod, "default", eff, cards, card_label="x",
                    out_path=os.path.join(self.home, "cap-default.json"),
                )
                cp.capture_cold_snapshot(
                    cimp_mod, "default", eff, cards, card_label="x",
                    out_path=os.path.join(self.home, "cap-ext.json"),
                    ext=True,
                )
        finally:
            if old_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = old_home

        self.assertEqual(len(captured_scripts), 2)
        self.assertIn("--rows --label", captured_scripts[0])
        self.assertNotIn("--ext", captured_scripts[0])
        self.assertIn("--rows --ext --label", captured_scripts[1])

        # Also pin cimp burn verify --capture: core-only plan passes ext=False; extended plan passes ext=True.
        import cimp_burn as cb
        seen_ext = []

        def _cap_stub(*args, **kwargs):
            seen_ext.append(bool(kwargs.get("ext", False)))
            return self.SNAP

        os.environ["HOME"] = self.home
        try:
            with unittest.mock.patch.object(cb, "verify_core_pin", return_value=True),                  unittest.mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_stub),                  unittest.mock.patch.object(cb.vb, "cmd_verify", return_value=cb.vb.RC_REFUSED):
                a_core = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
                a_core.profile = "default"
                cb.cmd_verify(cimp_mod, a_core)
                a_ext = cb.build_parser().parse_args(["verify", "--card", "x", "--capture", "--allow-group", "sys_pipe"])
                a_ext.profile = "default"
                cb.cmd_verify(cimp_mod, a_ext)
        finally:
            if old_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = old_home
        self.assertEqual(seen_ext, [False, True])

    def test_burnstate_optional_plan_and_snapshot_sha256_backward_compat(self):
        """extension-stale-plan: mark_boot_armed optionally records plan/snapshot SHA-256 without breaking 5-arg callers."""
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.home
        try:
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-compat-1", "arm-check")
            bs1 = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs1["armed_boot_id"], "bid-compat-1")
            self.assertNotIn("plan_sha256", bs1)
            self.assertNotIn("snapshot_sha256", bs1)

            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-compat-2", "burn",
                plan_sha256="A" * 64, snapshot_sha256="B" * 64,
            )
            bs2 = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs2["armed_boot_id"], "bid-compat-2")
            self.assertEqual(bs2["plan_sha256"], "a" * 64)
            self.assertEqual(bs2["snapshot_sha256"], "b" * 64)
        finally:
            if old_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = old_home

    def test_watch_phase_distinguishes_goldilocks_stall_and_crc44_holds(self):
        import cimp as cimp_mod
        with tempfile.TemporaryDirectory() as d:
            r1 = os.path.join(d, "run-stall")
            os.makedirs(r1)
            with open(os.path.join(r1, "run.log"), "w") as f:
                f.write("######## RUN slow: test, 1 steps, card a1 2026-01-01T00:00:00\n"
                        "######## boot 1: plan steps 0..0 of 1 00:00:01\n")
            with open(os.path.join(r1, "boot-01.log"), "w") as f:
                f.write("SHOT vd=375 td=62 | DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n"
                        ">>> STALL DSOV0 HELD (card a1)\n")
            w1 = cimp_mod.Watch({"log_dir": r1, "pinned_run_dir": r1, "run_screens": "", "bench_addr": "", "bench_host": "",
                                 "bench_py": "python3", "pico_port": "/dev/null", "ssh_bin": "", "ssh_auth": "key",
                                 "ssh_cred": None, "tmin_c": 39.5, "tstart_c": 40.6, "tmax_c": 41.8, "live_temp": False})
            s1 = w1.snapshot()
            self.assertEqual(s1["phase"][0], "HOLD")
            self.assertIn("STALL DSOV0 HOLD", s1["phase"][1])
            self.assertNotIn("GOLDILOCKS / HOLD", s1["phase"][1])

            r2 = os.path.join(d, "run-crc44")
            os.makedirs(r2)
            with open(os.path.join(r2, "run.log"), "w") as f:
                f.write("######## RUN slow: test, 1 steps, card a1 2026-01-01T00:00:00\n"
                        "######## boot 1: plan steps 0..0 of 1 00:00:01\n")
            with open(os.path.join(r2, "boot-01.log"), "w") as f:
                f.write("SHOT vd=375 td=62 | DSOV=0x00000000 CRC=0x00000044 PLM=0xffffffff\n"
                        ">>> CRC44 HELD (card a1)\n")
            w2 = cimp_mod.Watch({"log_dir": r2, "pinned_run_dir": r2, "run_screens": "", "bench_addr": "", "bench_host": "",
                                 "bench_py": "python3", "pico_port": "/dev/null", "ssh_bin": "", "ssh_auth": "key",
                                 "ssh_cred": None, "tmin_c": 39.5, "tstart_c": 40.6, "tmax_c": 41.8, "live_temp": False})
            s2 = w2.snapshot()
            self.assertEqual(s2["phase"][0], "HOLD")
            self.assertIn("NON-GOLDILOCKS HOLD", s2["phase"][1])
            self.assertNotIn("GOLDILOCKS / HOLD", s2["phase"][1])

    def test_cmd_hunt_execute_refuses_armed_or_corrupt_burnstate(self):
        import argparse
        import cimp as cimp_mod
        import cimp_plan as cp
        with self._patched_env({"HOME": self.home}):
            cimp_mod.save_file({"version": 1, "default_profile": "default", "profiles": {
                "default": {"bench_host": "198.51.100.10", "bench_user": "root", "ssh_auth": "key",
                            "bench_mac": "00:00:5e:00:00:01",
                            "ssh_key": "/dev/null", "power": "ipmi", "ipmi_host": "198.51.100.2",
                            "ipmi_user": "admin", "ipmi_passfile": "/dev/null", "log_dir": self.home,
                            "card": "a1", "cards": {}}
            }})
            plan_f = os.path.join(self.home, "dummy-hunt.json")
            with open(plan_f, "w") as f:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, f)
            cp.mark_boot_armed(cimp_mod, "default", "a1", "bid-armed-hunt", "burn")
            a = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm:
                cimp_mod.cmd_hunt(a, ["run", plan_f, "--execute"])
            self.assertIn("cimp cycle", str(cm.exception))
            cp.clear_burnstate(cimp_mod, "default")

    def test_core_pin_matches_repo_and_refuses_tamper_or_missing_before_ssh(self):
        import hashlib
        import io
        import shutil
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import vfi_burn as vb

        # 1. Recompute SHA-256 of every pinned file in the live repo tree and assert exact equality
        self.assertEqual(len(cb.FROZEN_CORE_SHA256), 18)
        self.assertIn("tools/burn/vfi_burn.py", cb.FROZEN_CORE_SHA256)
        self.assertIn("tools/burn/media_sweep.py", cb.FROZEN_CORE_SHA256)
        self.assertIn("tools/cardlock.py", cb.FROZEN_CORE_SHA256)
        recomputed = {}
        for rel in cb.FROZEN_CORE_SHA256:
            full = os.path.join(REPO, rel)
            self.assertTrue(os.path.isfile(full), "missing pinned core file: %s" % rel)
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            recomputed[rel] = h.hexdigest().lower()
        self.assertEqual(recomputed, cb.FROZEN_CORE_SHA256)
        self.assertTrue(cb.verify_core_pin(REPO))

        # 2. Verify tamper and missing file detection on a temp copy
        with tempfile.TemporaryDirectory() as tmp_copy:
            for rel in cb.FROZEN_CORE_SHA256:
                dst = os.path.join(tmp_copy, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(os.path.join(REPO, rel), dst)
            self.assertTrue(cb.verify_core_pin(tmp_copy))

            # Tamper with one pinned file -> returns False and prints the exact core-differs refusal
            target_rel = "tools/burn/vfi_burn.py"
            target_p = os.path.join(tmp_copy, target_rel)
            with open(target_p, "ab") as fh:
                fh.write(b"\n# tampered\n")
            buf_tamper = io.StringIO()
            with redirect_stdout(buf_tamper):
                ok_tamper = cb.verify_core_pin(tmp_copy)
            self.assertFalse(ok_tamper)
            self.assertIn("the burner core differs from the reviewed build", buf_tamper.getvalue())
            self.assertIn(target_rel, buf_tamper.getvalue())

            # Tamper with tools/cardlock.py -> verify_core_pin catches it too
            shutil.copy2(os.path.join(REPO, target_rel), target_p)
            cl_rel = "tools/cardlock.py"
            cl_p = os.path.join(tmp_copy, cl_rel)
            with open(cl_p, "ab") as fh:
                fh.write(b"\n# tampered cardlock\n")
            buf_cl = io.StringIO()
            with redirect_stdout(buf_cl):
                ok_cl = cb.verify_core_pin(tmp_copy)
            self.assertFalse(ok_cl)
            self.assertIn("the burner core differs from the reviewed build", buf_cl.getvalue())
            self.assertIn(cl_rel, buf_cl.getvalue())

            # Restore cardlock and remove another pinned file -> missing file also returns False
            shutil.copy2(os.path.join(REPO, cl_rel), cl_p)
            missing_rel = "tools/vfi_common.py"
            os.unlink(os.path.join(tmp_copy, missing_rel))
            buf_missing = io.StringIO()
            with redirect_stdout(buf_missing):
                ok_missing = cb.verify_core_pin(tmp_copy)
            self.assertFalse(ok_missing)
            self.assertIn("the burner core differs from the reviewed build", buf_missing.getvalue())
            self.assertIn("%s (missing)" % missing_rel, buf_missing.getvalue())

            # 3. cmd_run (and cmd_arm_check / cmd_status) refuse before touching controller lock or SSH
            self._register_card()
            orig_verify = cb.verify_core_pin

            def _pin_against_bad_copy(repo_root=tmp_copy, log=print):
                return orig_verify(tmp_copy, log=log)

            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            def _forbid_lock(*args, **kwargs):
                raise AssertionError("controller lock must not be acquired when core pin fails")

            def _forbid_ssh(*args, **kwargs):
                raise AssertionError("subprocess/SSH must not be called when core pin fails")

            with self._patched_env():
                cb.clear_burnstate(cimp_mod, "default")
                a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                a_run.profile = "default"
                buf_r = _tty_buf()
                with redirect_stdout(buf_r), \
                     mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch.object(cb, "verify_core_pin", side_effect=_pin_against_bad_copy), \
                     mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid_lock), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    rc_r = cb.cmd_run(cimp_mod, a_run)
                self.assertEqual(rc_r, vb.RC_REFUSED)
                self.assertIn("the burner core differs from the reviewed build", buf_r.getvalue())
                self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

                a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                a_arm.profile = "default"
                buf_a = io.StringIO()
                with redirect_stdout(buf_a), \
                     mock.patch.object(cb, "verify_core_pin", side_effect=_pin_against_bad_copy), \
                     mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid_lock), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    rc_a = cb.cmd_arm_check(cimp_mod, a_arm)
                self.assertEqual(rc_a, vb.RC_REFUSED)
                self.assertIn("the burner core differs from the reviewed build", buf_a.getvalue())

                a_st = cb.build_parser().parse_args(["status", "--card", "x"])
                a_st.profile = "default"
                buf_s = io.StringIO()
                with redirect_stdout(buf_s), \
                     mock.patch.object(cb, "verify_core_pin", side_effect=_pin_against_bad_copy), \
                     mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid_lock), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    rc_s = cb.cmd_status(cimp_mod, a_st)
                self.assertEqual(rc_s, vb.RC_REFUSED)
                self.assertIn("the burner core differs from the reviewed build", buf_s.getvalue())

                # 4. Direct _stage_burn_tools refuses tampered core before SSH (both verify_core_pin and TOCTOU local_shas check)
                eff, _s, cards = cimp_mod.resolve("default")
                shutil.copy2(os.path.join(REPO, missing_rel), os.path.join(tmp_copy, missing_rel))
                with open(os.path.join(tmp_copy, "tools/cardlock.py"), "ab") as fh:
                    fh.write(b"\n# direct stage tamper\n")
                with mock.patch.object(cb, "REPO_ROOT", tmp_copy), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    with self.assertRaises(SystemExit) as cm_st1:
                        cb._stage_burn_tools(cimp_mod, os.environ.copy(), [], eff, need_planner=True)
                self.assertIn("the burner core differs from the reviewed build", str(cm_st1.exception))
                self.assertIn("tools/cardlock.py", str(cm_st1.exception))

                # TOCTOU check: even if verify_core_pin returned True, local_shas vs FROZEN_CORE_SHA256 refuses before SSH
                with mock.patch.object(cb, "REPO_ROOT", tmp_copy), \
                     mock.patch.object(cb, "verify_core_pin", return_value=True), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    with self.assertRaises(SystemExit) as cm_st2:
                        cb._stage_burn_tools(cimp_mod, os.environ.copy(), [], eff, need_planner=True)
                self.assertIn("the burner core differs from the reviewed build", str(cm_st2.exception))
                self.assertIn("tools/cardlock.py", str(cm_st2.exception))

                # 5. capture_cold_snapshot refuses tampered core before acquiring lock or invoking SSH
                import cimp_plan as cp
                with mock.patch.object(cb, "verify_core_pin", side_effect=_pin_against_bad_copy), \
                     mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid_lock), \
                     mock.patch.object(cp.subprocess, "run", side_effect=_forbid_ssh):
                    with self.assertRaises(SystemExit) as cm_cap:
                        cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", label="cold", outdir=self.home,
                        )
                self.assertIn("the burner core differs from the reviewed build", str(cm_cap.exception))

                # 6. capture_cold_snapshot refuses remote sha256sum mismatch after scp before invoking bash/vfi_snap.py
                bash_called = []

                def _tampered_remote_sha(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                        remote = cmd[-1]
                        if "CIMP_ANCHOR_BEGIN" in remote or "bench_id" in remote:
                            return subprocess.CompletedProcess(
                                cmd, 0,
                                stdout=_nonced(remote, "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
                                       "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:00:01\n---CIMP_MACS_END---\n"),
                                stderr="",
                            )
                        if "boot_id" in remote:
                            return subprocess.CompletedProcess(cmd, 0, stdout="boot-sha-check-1\n", stderr="")
                        if remote.startswith("mkdir -p "):
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if remote.startswith("sha256sum "):
                            sdir = cb._stage_root(eff["bench_dir"])
                            out = (
                                "%s  %s/vfi_snap.py\n"
                                "%s  %s/vfi_common.py\n"
                                "%s  %s/cardlock.py\n"
                            ) % (
                                "0" * 64, sdir,
                                cb.FROZEN_CORE_SHA256["tools/vfi_common.py"], sdir,
                                cb.FROZEN_CORE_SHA256["tools/cardlock.py"], sdir,
                            )
                            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                        if remote == "bash -s":
                            bash_called.append(cmd)
                            raise AssertionError("bash -s / vfi_snap.py must not run when remote sha256sum mismatches")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(cp.subprocess, "run", side_effect=_tampered_remote_sha):
                    with self.assertRaises(SystemExit) as cm_rsha:
                        cp.capture_cold_snapshot(
                            cimp_mod, "default", eff, cards, card_label="x",
                            bdf="0000:05:00.0", label="cold", outdir=self.home,
                        )
                self.assertIn("REFUSED: bench snapshot tool SHA-256 mismatch after staging", str(cm_rsha.exception))
                self.assertIn("vfi_snap.py", str(cm_rsha.exception))
                self.assertEqual(bash_called, [])

    def test_cycle_sh_enforces_45s_offwait_floor(self):
        import shutil

        src_cycle = os.path.join(REPO, "tools", "runner", "cycle.sh")
        with tempfile.TemporaryDirectory() as td:
            dst_cycle = os.path.join(td, "cycle.sh")
            shutil.copy2(src_cycle, dst_cycle)
            with open(os.path.join(td, "power.sh"), "w") as fh:
                fh.write("power_cycle() {\n  echo \"POWER_CYCLE OFFWAIT=$OFFWAIT\"\n}\n")

            # cimp config --set offwait bounds validation (0..600)
            sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
            import cimp as cimp_mod
            for bad_ow in (601, -1):
                with self.assertRaises(ValueError) as cm_ow:
                    cimp_mod.convert("offwait", bad_ow)
                self.assertIn("between 0 and 600", str(cm_ow.exception))
                rc_ow, out_ow = run(["config", "--yes", "--set", "offwait=%d" % bad_ow], self.home)
                self.assertNotEqual(rc_ow, 0, out_ow)
                self.assertIn("between 0 and 600", out_ow)
            for ok_ow in (0, 600):
                self.assertEqual(cimp_mod.convert("offwait", ok_ow), ok_ow)
                rc_ow, out_ow = run(["config", "--yes", "--set", "offwait=%d" % ok_ow], self.home)
                self.assertEqual(rc_ow, 0, out_ow)

            cases = (
                ("conf_5", "5", None, 45, False),
                ("conf_60", "60", None, 60, False),
                ("conf_600_ceiling_ok", "600", None, 600, False),
                ("conf_bad", "bad", None, 45, False),
                ("conf_default_expr_15", "${OFFWAIT:-15}", None, 45, False),
                ("conf_default_expr_15_env_90", "${OFFWAIT:-15}", "90", 90, False),
                ("conf_default_expr_15_env_bogus", "${OFFWAIT:-15}", "bogus", 45, True),
                ("conf_leading_zero_08", "08", None, 45, False),
                ("env_leading_zero_08", "${OFFWAIT:-15}", "08", 45, False),
                ("conf_leading_zero_045", "045", None, 45, False),
                ("env_leading_zero_045", "${OFFWAIT:-15}", "045", 45, False),
                ("env_leading_zero_060", "${OFFWAIT:-15}", "060", 60, False),
                ("env_leading_zero_000", "${OFFWAIT:-15}", "000", 45, False),
                ("env_90_over_conf_15", "15", "90", 90, False),
                ("env_10_floor", "60", "10", 45, False),
                ("env_bogus_fallback_conf_90", "90", "bogus", 90, True),
                ("env_neg_fallback_conf_75", "75", "-10", 75, True),
                ("env_bogus_and_conf_bad", "bad", "bogus", 45, True),
            )
            for tag, conf_val, env_val, want, expect_warn in cases:
                with self.subTest(case=tag):
                    conf_p = os.path.join(td, "bench-%s.conf" % tag)
                    with open(conf_p, "w") as fh:
                        fh.write("BENCH_SSH=cimp-bench\nOFFWAIT=%s\n" % conf_val)
                    env = {k: v for k, v in os.environ.items() if k not in ("OFFWAIT", "BENCH_CONF")}
                    env["BENCH_CONF"] = conf_p
                    if env_val is not None:
                        env["OFFWAIT"] = env_val
                    p = subprocess.run(["bash", dst_cycle], env=env, stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                    lines = p.stdout.splitlines()
                    self.assertIn("offwait=%d" % want, lines, lines)
                    self.assertIn("POWER_CYCLE OFFWAIT=%d" % want, lines, lines)
                    if expect_warn:
                        self.assertIn("non-numeric env OFFWAIT", p.stderr)
                    else:
                        self.assertEqual(p.stderr, "", "unexpected stderr on valid case %s: %r" % (tag, p.stderr))

            ceiling_cases = (
                ("env_601", "60", "601"),
                ("env_leading_zero_0601", "${OFFWAIT:-15}", "0601"),
                ("conf_601", "601", None),
                ("env_huge", "60", "99999999999999999999999"),
            )
            for tag, conf_val, env_val in ceiling_cases:
                with self.subTest(ceiling=tag):
                    conf_p = os.path.join(td, "bench-%s.conf" % tag)
                    with open(conf_p, "w") as fh:
                        fh.write("BENCH_SSH=cimp-bench\nOFFWAIT=%s\n" % conf_val)
                    env = {k: v for k, v in os.environ.items() if k not in ("OFFWAIT", "BENCH_CONF")}
                    env["BENCH_CONF"] = conf_p
                    if env_val is not None:
                        env["OFFWAIT"] = env_val
                    p = subprocess.run(["bash", dst_cycle], env=env, stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                    self.assertIn("exceeds 600s ceiling", p.stderr)
                    self.assertNotIn("POWER_CYCLE", p.stdout)

    def test_flock_rc_map_ssh255_and_arm_check_marker_retention_vs_rollback(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import vfi_burn as vb

        # 1. Direct _map_flock_rc assertions: flock sysexits/busy/127 map to RC_REFUSED; ssh 255 & vfi_burn rcs return None
        msgs75 = []
        self.assertEqual(cb._map_flock_rc(75, "/tmp/test.lock", log=msgs75.append), vb.RC_REFUSED)
        self.assertTrue(any("Pico lock busy" in m for m in msgs75), msgs75)
        msgs_73 = []
        self.assertEqual(cb._map_flock_rc(73, "/tmp/test.lock", log=msgs_73.append), vb.RC_REFUSED)
        self.assertTrue(any("SHA-256 mismatch" in m and "rc 73" in m for m in msgs_73), msgs_73)
        msgs_74 = []
        self.assertEqual(cb._map_flock_rc(74, "/tmp/test.lock", log=msgs_74.append), vb.RC_REFUSED)
        self.assertTrue(any("lock open failed" in m and "rc 74" in m for m in msgs_74), msgs_74)
        for flock_rc in (64, 78, 127):
            msgs = []
            self.assertEqual(cb._map_flock_rc(flock_rc, "/tmp/test.lock", log=msgs.append), vb.RC_REFUSED)
            self.assertTrue(any("flock rc=%d" % flock_rc in m for m in msgs), msgs)
        for non_flock_rc in (255, 0, 1, 2, 130):
            msgs = []
            self.assertIsNone(cb._map_flock_rc(non_flock_rc, "/tmp/test.lock", log=msgs.append))
            self.assertEqual(msgs, [])

        pdir, outp, rdir = self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        # 2. cmd_arm_check rolls back newly written marker on flock rc 73 and 75 (and restores prior cycled_boot_id)
        for pre_rc in (73, 75):
            with self.subTest(arm_check_flock_rc=pre_rc):
                env, _bdir = self._make_fake_ssh_scp(
                    rdir,
                    extra_cases="case \"$cmd\" in *flock*arm-check*) exit %d ;; esac\n" % pre_rc,
                )
                with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-arm-flock-%d" % pre_rc}):
                    cb.record_cold_cycle(cimp_mod, "default", "bid-arm-flock-%d" % pre_rc, cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
                    a_arm.profile = "default"
                    with redirect_stdout(io.StringIO()):
                        rc_a = cb.cmd_arm_check(cimp_mod, a_arm)
                    self.assertEqual(rc_a, vb.RC_REFUSED)
                    bs = cb.load_burnstate(cimp_mod, "default")
                    self.assertEqual(bs.get("armed_boot_id", ""), "")
                    self.assertEqual(bs.get("cycled_boot_id"), "bid-arm-flock-%d" % pre_rc)

        # 3. cmd_arm_check KEEPS marker on vfi_burn rc 1 (refusal after exec)
        env_arm_rc1, _bdir = self._make_fake_ssh_scp(
            rdir,
            extra_cases="case \"$cmd\" in *vfi_burn.py*arm-check*) exit 1 ;; esac\n",
        )
        with self._patched_env({"PATH": env_arm_rc1["PATH"], "FAKE_BOOT_ID": "bid-arm-vfi-rc1"}):
            cb.clear_burnstate(cimp_mod, "default")
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"
            with redirect_stdout(io.StringIO()):
                rc_a1 = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_a1, 1)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-arm-vfi-rc1")

        # 4. SSH transport failure rc 255 does NOT falsely map to flock rollback on cmd_run OR cmd_arm_check
        env_255, _bdir = self._make_fake_ssh_scp(
            rdir,
            extra_cases="case \"$cmd\" in *vfi_burn.py*arm-check*) exit 255 ;; *vfi_burn.py*\\ burn\\ *) exit 255 ;; esac\n",
        )
        with self._patched_env({"PATH": env_255["PATH"], "FAKE_BOOT_ID": "bid-ssh-255-run"}):
            cb.clear_burnstate(cimp_mod, "default")
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_ssh255 = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_ssh255, 255)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-ssh-255-run")

        with self._patched_env({"PATH": env_255["PATH"], "FAKE_BOOT_ID": "bid-ssh-255-arm"}):
            cb.clear_burnstate(cimp_mod, "default")
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"
            with redirect_stdout(io.StringIO()):
                rc_a255 = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_a255, 255)
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-ssh-255-arm")

    def test_cimp_cycle_before_bid_armed_bid_and_unreachable_uuid_checks(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        self._register_card()
        armed_uuid = "11111111-1111-1111-1111-111111111111"
        other_uuid = "22222222-2222-2222-2222-222222222222"
        fresh_uuid = "33333333-3333-3333-3333-333333333333"

        fbin = os.path.join(self.home, "fbin-cycle-edge")
        os.makedirs(fbin, exist_ok=True)
        for name in ("ssh", "scp"):
            p = os.path.join(fbin, name)
            with open(p, "w") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(p, 0o755)

        def _make_runner(probe_rc, bid_seq, forbid_cycle=False):
            bids = list(bid_seq)
            cycle_calls = []

            def _fake_run(cmd, *args, **kwargs):
                if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                    cycle_calls.append((cmd, dict(kwargs)))
                    if forbid_cycle:
                        raise AssertionError("cycle.sh must not run when before_bid is empty on reachable bench")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                    remote = cmd[-1]
                    if "vfi-burn.lock" in remote:
                        return subprocess.CompletedProcess(cmd, probe_rc, stdout="", stderr="")
                    if "CIMP_ANCHOR_BEGIN" in remote or "bench_id" in remote:
                        if probe_rc == 255 and not cycle_calls:
                            return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="unreachable")
                        return subprocess.CompletedProcess(
                            cmd, 0,
                            stdout=_nonced(remote, "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
                                   "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:00:01\n---CIMP_MACS_END---\n"),
                            stderr="",
                        )
                    if "boot_id" in remote:
                        val = bids.pop(0) if bids else ""
                        if val is None:
                            return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="")
                        return subprocess.CompletedProcess(cmd, 0, stdout=(val + "\n" if val else ""), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            return _fake_run, cycle_calls

        with self._patched_env({"PATH": fbin + os.pathsep + os.environ["PATH"]}):
            # 1. Reachable bench where before_bid read returns empty -> refuses without running cycle.sh, keeps burnstate
            cb.mark_boot_armed(cimp_mod, "default", "x", armed_uuid, "burn")
            runner1, calls1 = _make_runner(0, [""], forbid_cycle=True)
            out1 = io.StringIO()
            with redirect_stdout(out1), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner1), \
                 mock.patch.object(cb.cp.subprocess, "run", side_effect=runner1):
                rc1 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc1, 1, out1.getvalue())
            self.assertEqual(calls1, [])
            self.assertIn("could not read bench /proc/sys/kernel/random/boot_id before cycle", out1.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), armed_uuid)

            # 2. Reachable bench where after_bid == before_bid (even when before_bid != armed_boot_id) -> refuses
            cb.mark_boot_armed(cimp_mod, "default", "x", armed_uuid, "burn")
            runner2, calls2 = _make_runner(0, [other_uuid, other_uuid])
            out2 = io.StringIO()
            with redirect_stdout(out2), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner2), \
                 mock.patch.object(cb.cp.subprocess, "run", side_effect=runner2):
                rc2 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc2, 1, out2.getvalue())
            self.assertEqual(len(calls2), 1)
            self.assertIn("COLD CYCLE NOT CONFIRMED", out2.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), armed_uuid)

            # 3. Armed bench where after_bid == armed_boot_id (even when after_bid != before_bid) -> refuses
            cb.mark_boot_armed(cimp_mod, "default", "x", armed_uuid, "burn")
            runner3, calls3 = _make_runner(0, [other_uuid, armed_uuid])
            out3 = io.StringIO()
            with redirect_stdout(out3), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner3), \
                 mock.patch.object(cb.cp.subprocess, "run", side_effect=runner3):
                rc3 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc3, 1, out3.getvalue())
            self.assertEqual(len(calls3), 1)
            self.assertIn("COLD CYCLE NOT CONFIRMED", out3.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), armed_uuid)

            # 4. Armed unreachable bench where after_bid is NOT a valid UUID -> refuses and keeps burnstate intact
            cb.mark_boot_armed(cimp_mod, "default", "x", armed_uuid, "burn")
            runner4, calls4 = _make_runner(255, [None, "not-a-valid-uuid"])
            out4 = io.StringIO()
            with redirect_stdout(out4), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner4), \
                 mock.patch.object(cb.cp.subprocess, "run", side_effect=runner4):
                rc4 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc4, 1, out4.getvalue())
            self.assertEqual(len(calls4), 1)
            self.assertIn("COLD CYCLE NOT CONFIRMED", out4.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), armed_uuid)

            # Positive control: armed unreachable bench returning a fresh valid UUID confirms cold cycle
            runner5, calls5 = _make_runner(255, [None, fresh_uuid])
            out5 = io.StringIO()
            with redirect_stdout(out5), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner5), \
                 mock.patch.object(cb.cp.subprocess, "run", side_effect=runner5):
                rc5 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc5, 0, out5.getvalue())
            self.assertEqual(len(calls5), 1)
            for _calls in (calls2, calls3, calls4, calls5):
                self.assertIs(_calls[0][1].get("start_new_session"), True)
            self.assertIn("COLD CYCLE VERIFIED", out5.getvalue())
            bs5 = cb.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs5.get("armed_boot_id", ""), "")
            self.assertEqual(bs5.get("cycled_boot_id"), fresh_uuid)

    def test_flush_stdin_real_body(self):
        import termios
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp_burn as cb

        fake_tty = mock.MagicMock()
        fake_tty.isatty.return_value = True
        fake_tty.fileno.return_value = 17
        with mock.patch.object(cb.sys, "stdin", fake_tty), \
             mock.patch.object(cb.termios, "tcflush") as m_flush:
            cb._flush_stdin()
        m_flush.assert_called_once_with(17, termios.TCIFLUSH)

        fake_pipe = mock.MagicMock()
        fake_pipe.isatty.return_value = False
        with mock.patch.object(cb.sys, "stdin", fake_pipe), \
             mock.patch.object(cb.termios, "tcflush") as m_flush:
            cb._flush_stdin()
        m_flush.assert_not_called()

        for exc in (termios.error("not a tty"), OSError("bad fd"), ValueError("closed")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(cb.sys, "stdin", fake_tty), \
                     mock.patch.object(cb.termios, "tcflush", side_effect=exc) as m_flush:
                    cb._flush_stdin()
                m_flush.assert_called_once_with(17, termios.TCIFLUSH)

    def test_burn_run_no_step_and_complete_partial_confirmation_gates(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import vfi_burn as vb

        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        ssh_log = os.path.join(self.home, "burn-ssh.log")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        def _forbid_lock(*args, **kwargs):
            raise AssertionError("controller lock must not be acquired when flag confirmation aborts")

        orig_run = cb.subprocess.run

        def _forbid_ssh(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] in ("ssh", "scp"):
                raise AssertionError("SSH/SCP must not run when flag confirmation aborts: %r" % (cmd,))
            return orig_run(cmd, *args, **kwargs)

        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import ffcheck as fc
        pj_path = os.path.join(self.home, "prior-partial.jsonl")
        with open(pj_path, "w", encoding="utf-8") as pjf:
            pjf.write(json.dumps({"event": "start", "plan_sha256": fc.sha256_file(outp)}) + "\n")
            pjf.write(json.dumps({"event": "program", "row": 251, "record": "0x040502c1"}) + "\n")
            pjf.write(json.dumps({"event": "fault", "why": "simulated partial fault", "programmed": 0}) + "\n")

        flag_cases = (
            (["--no-step"], "NO-STEP", "Aborted (--no-step not confirmed)", ("", "no-step", "YES")),
            (["--complete-partial", "--partial-journal", pj_path], "COMPLETE-PARTIAL",
             "Aborted (--complete-partial not confirmed)", ("", "complete-partial", "YES")),
        )
        for flag_args, token, abort_msg, bad_inputs in flag_cases:
            flag = flag_args[0]
            for bad in bad_inputs + (EOFError(),):
                with self.subTest(flag=flag, bad=repr(bad)):
                    with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-gate-abort"}):
                        cb.clear_burnstate(cimp_mod, "default")
                        a_run = cb.build_parser().parse_args(["run", "--card", "x"] + flag_args)
                        a_run.profile = "default"
                        buf = _tty_buf()
                        inp_patch = (
                            mock.patch("builtins.input", side_effect=bad)
                            if isinstance(bad, BaseException)
                            else mock.patch("builtins.input", return_value=bad)
                        )
                        with redirect_stdout(buf), inp_patch, \
                             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                             mock.patch.object(sys.stdin, "isatty", return_value=True), \
                             mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid_lock), \
                             mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                            rc = cb.cmd_run(cimp_mod, a_run)
                        self.assertEqual(rc, vb.RC_ABORTED, buf.getvalue())
                        self.assertIn(abort_msg, buf.getvalue())
                        self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

            # Exact token proceeds, invokes ssh -t burn, and writes burnstate
            with self.subTest(flag=flag, exact=token):
                if os.path.exists(ssh_log):
                    os.unlink(ssh_log)
                bid = "bid-gate-ok-" + token.lower()
                with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": bid}):
                    cb.clear_burnstate(cimp_mod, "default")
                    a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"] + flag_args)
                    a_run.profile = "default"
                    buf = _tty_buf()
                    with redirect_stdout(buf), \
                         mock.patch("builtins.input", return_value=token), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True):
                        rc = cb.cmd_run(cimp_mod, a_run)
                    self.assertEqual(rc, 0, buf.getvalue())
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id"), bid)
                    with open(ssh_log) as fh:
                        burn_lines = [ln for ln in fh.read().splitlines() if "vfi_burn.py" in ln and " burn " in ln]
                    self.assertEqual(len(burn_lines), 1, burn_lines)
                    if flag == "--no-step":
                        self.assertNotIn("--step", burn_lines[0])
                    else:
                        self.assertIn("--complete-partial", burn_lines[0])
                        self.assertIn("--partial-journal", burn_lines[0])
                        self.assertIn("prior-partial.jsonl", burn_lines[0])
                        self.assertIn("--step", burn_lines[0])

    def test_corrupt_burnstate_refusals_never_invite_deleting_file(self):
        import argparse
        import io
        import re
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        pdir, outp, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)

        def _assert_safe_corrupt_msg(msg, label):
            low = msg.lower()
            self.assertIn("corrupt", low, "%s: %r" % (label, msg))
            self.assertIn("cycle", low, "%s: %r" % (label, msg))
            self.assertIn("never delete bench-burnstate.json", low, "%s: %r" % (label, msg))
            self.assertIsNone(
                re.search(r"(?<!never )\b(?:delete|remove|rm)\b[^\n]*bench-burnstate\.json", msg, re.I),
                "%s invited deleting burnstate: %r" % (label, msg),
            )

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-corrupt-d5"}):
            bs_p = cb.burnstate_path(cimp_mod, "default", "x")
            with open(bs_p, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-json")
            os.chmod(bs_p, 0o600)

            # 1. check_boot_not_consumed
            eff, _s, cards = cimp_mod.resolve("default")
            _gen, benv, batch = cimp_mod.bench_env("default", eff, cards)
            msgs = []
            ok, _cur = cp.check_boot_not_consumed(cimp_mod, "default", "x", benv, batch, log=msgs.append)
            self.assertFalse(ok)
            self.assertTrue(msgs)
            _assert_safe_corrupt_msg("\n".join(msgs), "check_boot_not_consumed")

            # 2. cmd_arm_check
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm):
                rc_arm = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_arm, 1)
            _assert_safe_corrupt_msg(buf_arm.getvalue(), "cmd_arm_check")

            # 3. cmd_hunt --execute
            plan_f = os.path.join(self.home, "corrupt-hunt.json")
            with open(plan_f, "w") as fh:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)
            a_h = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                cimp_mod.cmd_hunt(a_h, ["run", plan_f, "--execute"])
            _assert_safe_corrupt_msg(str(cm_h.exception), "cmd_hunt")

            # 4. cmd_cycle when bench is unreachable (rc=255 and TimeoutExpired)
            def _ssh_255(cmd, *args, **kwargs):
                return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="")

            buf_c255 = io.StringIO()
            with redirect_stdout(buf_c255), mock.patch.object(cimp_mod.subprocess, "run", side_effect=_ssh_255):
                rc_c255 = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc_c255, 1)
            _assert_safe_corrupt_msg(buf_c255.getvalue(), "cmd_cycle rc=255")

            def _ssh_timeout(cmd, *args, **kwargs):
                raise subprocess.TimeoutExpired(cmd, 12)

            buf_cto = io.StringIO()
            with redirect_stdout(buf_cto), mock.patch.object(cimp_mod.subprocess, "run", side_effect=_ssh_timeout):
                rc_cto = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc_cto, 1)
            _assert_safe_corrupt_msg(buf_cto.getvalue(), "cmd_cycle timeout")


    def test_verify_required_lifecycle_across_cycle_hunt_burn_and_verify(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import goldilocks_hunt as gh
        import vfi_burn as vb

        pdir, plan_p, rdir = self._register_card()
        want_psha = fc.sha256_file(plan_p).lower()
        want_ssha = fc.sha256_file(self.SNAP).lower()

        # Build partial (rc 6) and complete (rc 0) cold post-burn snapshots matching plan_p
        with open(self.SNAP) as fh:
            base_snap = json.load(fh)
        with open(plan_p) as fh:
            pl = fc.load_plan(json.load(fh))
        snap_loaded = fc.load_snapshot(base_snap)
        res = fc.check_plan(snap_loaded, pl)

        part = json.loads(json.dumps(base_snap))
        r0 = pl["records"][0]
        part["rows"][r0["row"]] = "%#010x" % r0["word"]
        blocks_p, _ = fc.replay({i: int(v, 16) for i, v in enumerate(part["rows"])})
        now_p = fc.decode_fields(blocks_p, fc.FIELDS)
        for i in range(8):
            part["per_gpc"]["tpc_disable"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
            part["per_gpc"]["tpc_status"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
        partial_p = os.path.join(self.home, "verify-lifecycle-partial.json")
        with open(partial_p, "w") as fh:
            json.dump(part, fh)

        comp = json.loads(json.dumps(base_snap))
        for rec in pl["records"]:
            comp["rows"][rec["row"]] = "%#010x" % rec["word"]
        for k, reg in fc.SNAP_FUSED.items():
            comp["regs"][reg] = "%#010x" % res["final"][k]
        for i in range(8):
            comp["per_gpc"]["tpc_disable"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
            comp["per_gpc"]["tpc_status"][i] = "%#x" % res["final"]["tpc_gpc%d_disable" % i]
        comp["regs"]["GPC_STATUS"] = comp["regs"]["GPC_DISABLE"]
        comp["regs"]["FBP_STATUS"] = comp["regs"]["FBP_DISABLE"]
        comp["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        comp["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(comp["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        comp["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        comp["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        comp["sm_status_now"] = res["summary"]["sm_ceiling_after"]
        complete_p = os.path.join(self.home, "verify-lifecycle-complete.json")
        with open(complete_p, "w") as fh:
            json.dump(comp, fh)

        # Reformatted valid copies with different SHA-256 digests
        wrong_plan_p = os.path.join(self.home, "wrong-sha-plan.json")
        with open(plan_p, "rb") as fh:
            raw_plan = fh.read()
        with open(wrong_plan_p, "wb") as fh:
            fh.write(raw_plan + b"\n\n")
        self.assertNotEqual(fc.sha256_file(wrong_plan_p).lower(), want_psha)

        wrong_snap_p = os.path.join(self.home, "wrong-sha-snap.json")
        with open(self.SNAP, "rb") as fh:
            raw_snap = fh.read()
        with open(wrong_snap_p, "wb") as fh:
            fh.write(raw_snap + b"\n\n")
        self.assertNotEqual(fc.sha256_file(wrong_snap_p).lower(), want_ssha)

        hunt_plan_p = os.path.join(self.home, "verify-lifecycle-hunt.json")
        with open(hunt_plan_p, "w") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        bid_file = os.path.join(self.home, "verify-lifecycle-bid.txt")
        rc_file = os.path.join(self.home, "verify-lifecycle-burn-rc.txt")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        def set_burn_rc(val):
            with open(rc_file, "w") as fh:
                fh.write(str(val) + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        env, _bdir = self._make_fake_ssh_scp(
            rdir,
            extra_cases=(
                "case \"$cmd\" in\n"
                "  *flock*vfi-burn.lock*) exit 0 ;;\n"
                "  *vfi_burn.py*\\ burn\\ *) exit $(cat \"$FAKE_BURN_RC_FILE\") ;;\n"
                "esac\n"
            ),
        )

        with self._patched_env({
            "PATH": env["PATH"],
            "FAKE_BOOT_ID_FILE": bid_file,
            "FAKE_BURN_RC_FILE": rc_file,
        }):
            # 1. rc=3 burn persists verify_required (mode 0600)
            set_bid("bid-burn-1")
            set_burn_rc(3)
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_b = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_b, 3)
            bs_path = cp.burnstate_path(cimp_mod, "default", "x")
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            vr = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertIsNotNone(vr)
            self.assertEqual(vr["rc"], 3)
            self.assertEqual(vr["burn_boot_id"], "bid-burn-1")
            self.assertEqual(vr["plan_sha256"], want_psha)
            self.assertEqual(vr["snapshot_sha256"], want_ssha)
            self.assertEqual(vr["card"], "x")
            self.assertTrue(vr["ts"])

            # 2. cimp cycle clears armed_boot_id, records cycled_boot_id, and KEEPS verify_required intact
            orig_cimp_run = cimp_mod.subprocess.run

            def _cycle_to(new_bid):
                def _runner(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                        set_bid(new_bid)
                        return subprocess.CompletedProcess(cmd, 0)
                    return orig_cimp_run(cmd, *args, **kwargs)
                return _runner

            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_cycle_to("bid-cold-2")):
                rc_c = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc_c, 0)
            bs_after_cyc = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs_after_cyc.get("armed_boot_id", ""), "")
            self.assertEqual(bs_after_cyc.get("cycled_boot_id"), "bid-cold-2")
            self.assertEqual(cp.get_verify_required(cimp_mod, "default", "x"), vr)

            # 3. hunt --execute, burn run, and burn arm-check are ALL refused with "cold verify owed"
            def _forbid(*args, **kwargs):
                raise AssertionError("must not touch lock/ssh/hunter while cold verify is owed")

            a_hunt = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with redirect_stdout(io.StringIO()), mock.patch.object(gh, "main", side_effect=_forbid):
                    cimp_mod.cmd_hunt(a_hunt, ["run", hunt_plan_p, "--execute"])
            self.assertIn("cold verify owed", str(cm_h.exception))

            buf_r = _tty_buf()
            with redirect_stdout(buf_r), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                rc_ref_r = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_ref_r, vb.RC_REFUSED)
            self.assertIn("cold verify owed", buf_r.getvalue())

            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_a = io.StringIO()
            with redirect_stdout(buf_a), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                rc_ref_a = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_ref_a, vb.RC_REFUSED)
            self.assertIn("cold verify owed", buf_a.getvalue())

            # 4. Offline verify (no --capture) does NOT clear verify_required
            a_off = cb.build_parser().parse_args(["verify", "--card", "x", "--after", complete_p])
            a_off.profile = "default"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cb.cmd_verify(cimp_mod, a_off), 0)
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            # 5. verify --capture with wrong plan_sha256 or wrong snapshot_sha256 does NOT clear verify_required
            for bad_label, p_arg, s_arg in (
                ("wrong_plan", wrong_plan_p, self.SNAP),
                ("wrong_snap", plan_p, wrong_snap_p),
            ):
                with self.subTest(mismatch=bad_label):
                    a_badv = cb.build_parser().parse_args([
                        "verify", "--card", "x", "--plan", p_arg, "--snapshot", s_arg, "--capture",
                    ])
                    a_badv.profile = "default"
                    buf_bv = io.StringIO()
                    with redirect_stdout(buf_bv), \
                         mock.patch.object(cp, "capture_cold_snapshot", return_value=complete_p):
                        rc_bv = cb.cmd_verify(cimp_mod, a_badv)
                    self.assertEqual(rc_bv, vb.RC_REFUSED)
                    self.assertIn("does not match burned", buf_bv.getvalue())
                    self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            # Direct clear_verify_required guards: same boot_id, empty boot_id, bad rc=3
            self.assertFalse(cp.clear_verify_required(cimp_mod, "default", "x", 0, want_psha, want_ssha, "bid-burn-1"))
            self.assertFalse(cp.clear_verify_required(cimp_mod, "default", "x", 0, want_psha, want_ssha, ""))
            self.assertFalse(cp.clear_verify_required(cimp_mod, "default", "x", 3, want_psha, want_ssha, "bid-cold-2"))
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            # 6. verify --capture returning PARTIAL (rc 6) after fault rc=3 clears verify_required and sets suspect
            a_partv = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_partv.profile = "default"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=partial_p):
                rc_pv = cb.cmd_verify(cimp_mod, a_partv)
            self.assertEqual(rc_pv, vb.RC_PARTIAL)
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            self.assertEqual(cp.load_burnstate(cimp_mod, "default", "x").get("last_verified_rc"), 6)
            susp_p = cp.get_suspect(cimp_mod, "default", "x")
            self.assertIsNotNone(susp_p)
            self.assertEqual(susp_p.get("burn_rc"), 3)
            ok_ack, _ack_msg = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ack)
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))

            # 7. Clean rc=2 burn -> cycle -> verify --capture COMPLETE (rc 0) clears verify_required without suspect -> hunt & run allowed
            set_bid("bid-cold-2")
            set_burn_rc(2)
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 2)
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_cycle_to("bid-cold-3")):
                self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 0)
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            a_compv = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_compv.profile = "default"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=complete_p):
                rc_cv = cb.cmd_verify(cimp_mod, a_compv)
            self.assertEqual(rc_cv, 0)
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))
            bs_clean = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs_clean.get("last_verified_rc"), 0)
            self.assertTrue(bs_clean.get("last_verified_at"))
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)

            # Subsequent hunt --execute and burn run are now allowed
            hunt_called = []
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(gh, "main", side_effect=lambda argv: (hunt_called.append(argv), 0)[1]):
                self.assertEqual(cimp_mod.cmd_hunt(a_hunt, ["run", hunt_plan_p, "--execute"]), 0)
            self.assertEqual(len(hunt_called), 1)

            set_burn_rc(0)
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 0)

            # 8. Pre-arm rollback (flock rc 75 -> RC_REFUSED 1), vfi_burn rc 1, rc 4/5, and arm-check do NOT set verify_required
            for non_arm_rc, want_out_rc in ((75, 1), (1, 1), (4, 4), (5, 5)):
                with self.subTest(no_verify_rc=non_arm_rc):
                    cp.clear_burnstate(cimp_mod, "default")
                    set_bid("bid-no-vr-%d" % non_arm_rc)
                    set_burn_rc(non_arm_rc)
                    with redirect_stdout(_tty_buf()), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True):
                        rc_n = cb.cmd_run(cimp_mod, a_run)
                    self.assertEqual(rc_n, want_out_rc)
                    self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))

            cp.clear_burnstate(cimp_mod, "default")
            set_bid("bid-arm-no-vr")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), 0)
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))

    def test_stage_burn_tools_pin_and_tamper_refusals(self):
        import io
        import shutil
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb

        self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env():
            eff, _s, cards = cimp_mod.resolve("default")
            bdir = eff["bench_dir"]
            staged_rel = cb._staged_burn_items(bdir, need_planner=True)
            good_lines = ["%s  %s" % (cb.FROZEN_CORE_SHA256[rel], rpath) for rel, rpath in staged_rel]

            orig_run = subprocess.run

            def _make_stage_mock(mode):
                sha_calls = [0]
                forbidden_seen = []

                def _fake_run(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                        remote = cmd[-1]
                        if "boot_id" in remote:
                            return subprocess.CompletedProcess(cmd, 0, stdout="bid-pin2-1\n", stderr="")
                        if "CIMP_ANCHOR_BEGIN" in remote or "bench_id" in remote:
                            return subprocess.CompletedProcess(
                                cmd, 0,
                                stdout=_nonced(remote, "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
                                       "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:00:01\n---CIMP_MACS_END---\n"),
                                stderr="",
                            )
                        if remote.startswith("sha256sum "):
                            sha_calls[0] += 1
                            if mode == "ssh255_pre":
                                return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="ssh transport down")
                            if sha_calls[0] == 1:
                                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                            if mode == "ssh255_post":
                                return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="ssh transport down")
                            if mode == "wrong_hash":
                                bad = list(good_lines)
                                bad[0] = "%s  %s" % ("0" * 64, staged_rel[0][1])
                                return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(bad) + "\n", stderr="")
                            if mode == "missing_line":
                                partial_lines = [ln for ln in good_lines if "cardlock.py" not in ln]
                                return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(partial_lines) + "\n", stderr="")
                        if remote.startswith("mkdir -p "):
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if "lspci" in remote or "vfi_burn.py" in remote:
                            forbidden_seen.append(remote)
                            raise AssertionError("lspci/vfi_burn must not run after staging refusal: %s" % remote)
                    if isinstance(cmd, list) and cmd and cmd[0] == "scp":
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return orig_run(cmd, *args, **kwargs)

                return _fake_run, forbidden_seen

            # (a) wrong hash after scp, (b) missing file line in remote sha256sum, (c) ssh rc=255
            for mode, expect_frag in (
                ("wrong_hash", "REFUSED: bench burner tool SHA-256 mismatch after staging"),
                ("missing_line", "cardlock.py"),
                ("ssh255_pre", "ssh sha256sum on bench failed"),
                ("ssh255_post", "ssh post-copy sha256sum failed"),
            ):
                with self.subTest(stage_mode=mode):
                    # Direct _stage_burn_tools check
                    fake_fn, forbidden = _make_stage_mock(mode)
                    with mock.patch.object(cb.subprocess, "run", side_effect=fake_fn):
                        with self.assertRaises(SystemExit) as cm_direct:
                            cb._stage_burn_tools(cimp_mod, os.environ.copy(), [], eff, need_planner=True)
                    self.assertIn(expect_frag, str(cm_direct.exception))
                    self.assertEqual(forbidden, [])

                    # End-to-end cmd_run refuses BEFORE lspci / vfi_burn and leaves burnstate unarmed
                    cb.clear_burnstate(cimp_mod, "default")
                    fake_fn2, forbidden2 = _make_stage_mock(mode)
                    a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                    a_run.profile = "default"
                    with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(cb.subprocess, "run", side_effect=fake_fn2), \
                         mock.patch.object(cb.cp.subprocess, "run", side_effect=fake_fn2):
                        with self.assertRaises(SystemExit) as cm_run:
                            with redirect_stdout(_tty_buf()):
                                cb.cmd_run(cimp_mod, a_run)
                    self.assertIn(expect_frag, str(cm_run.exception))
                    self.assertEqual(forbidden2, [])
                    self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

            # Tamper pinned-but-unstaged file (tools/fuseplan/src/page.html)
            with tempfile.TemporaryDirectory() as tmp_copy:
                for rel in cb.FROZEN_CORE_SHA256:
                    dst = os.path.join(tmp_copy, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(os.path.join(REPO, rel), dst)
                unstaged_rel = "tools/fuseplan/src/page.html"
                with open(os.path.join(tmp_copy, unstaged_rel), "ab") as fh:
                    fh.write(b"\n<!-- tampered -->\n")

                buf_pin = io.StringIO()
                with redirect_stdout(buf_pin):
                    self.assertFalse(cb.verify_core_pin(tmp_copy))
                self.assertIn("the burner core differs from the reviewed build", buf_pin.getvalue())
                self.assertIn(unstaged_rel, buf_pin.getvalue())

                def _forbid_ssh(*args, **kwargs):
                    raise AssertionError("SSH must not run when pinned unstaged file is tampered")

                with mock.patch.object(cb, "REPO_ROOT", tmp_copy), \
                     mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                    with self.assertRaises(SystemExit) as cm_un:
                        cb._stage_burn_tools(cimp_mod, os.environ.copy(), [], eff, need_planner=True)
                self.assertIn("the burner core differs from the reviewed build", str(cm_un.exception))
                self.assertIn(unstaged_rel, str(cm_un.exception))

    def test_capture_cold_snapshot_cardlock_and_sha_failures(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        self._register_card()

        with self._patched_env():
            eff, _s, cards = cimp_mod.resolve("default")
            bdir = eff["bench_dir"]

            for mode, expect_frag in (
                ("missing_cardlock_line", "cardlock.py"),
                ("ssh_255", "ssh sha256sum on bench failed"),
            ):
                with self.subTest(cap_mode=mode):
                    scp_cmds = []
                    sha_cmds = []
                    bash_called = []

                    def _fake_cap_run(cmd, *args, **kwargs):
                        if isinstance(cmd, list) and cmd and cmd[0] == "scp":
                            scp_cmds.append(list(cmd))
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                            remote = cmd[-1]
                            if "CIMP_ANCHOR_BEGIN" in remote or "bench_id" in remote:
                                return subprocess.CompletedProcess(
                                    cmd, 0,
                                    stdout=_nonced(remote, "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
                                           "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:00:01\n---CIMP_MACS_END---\n"),
                                    stderr="",
                                )
                            if "boot_id" in remote:
                                return subprocess.CompletedProcess(cmd, 0, stdout="bid-cap-pin-1\n", stderr="")
                            if remote.startswith("mkdir -p "):
                                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                            if remote.startswith("sha256sum "):
                                sha_cmds.append(remote)
                                if mode == "ssh_255":
                                    return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="connection lost")
                                sdir = cb._stage_root(bdir)
                                out = (
                                    "%s  %s/vfi_snap.py\n"
                                    "%s  %s/vfi_common.py\n"
                                ) % (
                                    cb.FROZEN_CORE_SHA256["tools/vfi_snap.py"], sdir,
                                    cb.FROZEN_CORE_SHA256["tools/vfi_common.py"], sdir,
                                )
                                return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                            if remote == "bash -s":
                                bash_called.append(cmd)
                                raise AssertionError("bash -s must not run when snapshot staging check fails")
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                    with mock.patch.object(cp.subprocess, "run", side_effect=_fake_cap_run):
                        with self.assertRaises(SystemExit) as cm:
                            cp.capture_cold_snapshot(
                                cimp_mod, "default", eff, cards, card_label="x",
                                bdf="0000:05:00.0", label="cold", outdir=self.home,
                            )
                    self.assertIn(expect_frag, str(cm.exception))
                    self.assertEqual(len(scp_cmds), 1)
                    self.assertTrue(any(str(arg).endswith("tools/cardlock.py") for arg in scp_cmds[0]), scp_cmds[0])
                    self.assertEqual(len(sha_cmds), 1)
                    self.assertIn("cardlock.py", sha_cmds[0])
                    self.assertEqual(bash_called, [])

    def _make_post_green_ext_fixture(self, prefix="ext", sys_def=0x80, nvdec_mask=0x02, nvjpg_ofa=0):
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import ffcheck as fc

        with open(self.SNAP) as f:
            snap_obj = json.load(f)
        with open(self.PLAN) as f:
            green_pl = fc.load_plan(json.load(f))
        res_green = fc.check_plan(fc.load_snapshot(snap_obj), green_pl)
        for rec in green_pl["records"]:
            snap_obj["rows"][rec["row"]] = "%#010x" % rec["word"]
        for k, reg in fc.SNAP_FUSED.items():
            snap_obj["regs"][reg] = "%#010x" % res_green["final"][k]
        for i in range(8):
            snap_obj["per_gpc"]["tpc_disable"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
            snap_obj["per_gpc"]["tpc_status"][i] = "%#x" % res_green["final"]["tpc_gpc%d_disable" % i]
        snap_obj["regs"]["GPC_STATUS"] = snap_obj["regs"]["GPC_DISABLE"]
        snap_obj["regs"]["FBP_STATUS"] = snap_obj["regs"]["FBP_DISABLE"]
        snap_obj["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x0"
        snap_obj["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % (int(snap_obj["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25))
        snap_obj["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x0"
        snap_obj["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x0"
        snap_obj["sm_status_now"] = res_green["summary"]["sm_ceiling_after"]
        snap_obj["rows"][266] = "%#010x" % fc.encode(1, 9, 0x0004)
        snap_obj["rows_nonzero"] = sum(1 for x in snap_obj["rows"] if int(x, 16) != 0)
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
        snap_obj["regs"].update(ext_regs)
        snap_obj["row_read_watch"] = sorted(set(snap_obj["row_read_watch"]) | set(ext_regs))

        snap_p = os.path.join(self.home, "%s-snap.json" % prefix)
        with open(snap_p, "w", encoding="utf-8") as f:
            json.dump(snap_obj, f)
        os.chmod(snap_p, 0o600)

        sweep_p = os.path.join(self.home, "%s-sweep.json" % prefix)
        with open(sweep_p, "w", encoding="utf-8") as f:
            json.dump({
                "schema": "ga100-media-sweep-v1",
                "mode": "log",
                "log_sha256": "aa" * 32,
                "die_id": fc.snap_die_id(snap_obj),
                "snapshot_sha256": fc.sha256_file(snap_p),
                "utc": "2026-01-01T00:05:00Z",
                "tool": "nvdec-sweep-unit-test",
                "nvdec_mask": nvdec_mask,
                "nvjpg_ofa": nvjpg_ofa,
            }, f)
        os.chmod(sweep_p, 0o600)
        return snap_p, snap_obj, sweep_p

    def test_isolated_pin_tag_staging_and_bench_side_sha_recheck(self):
        """Isolated <bench_dir>/burn-<CORE_PIN_TAG> staging + inline sha256sum -c before exec."""
        import hashlib
        import io
        import shutil
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import vfi_burn as vb

        want_tag = hashlib.sha256(
            "\n".join("%s=%s" % kv for kv in sorted(cb.FROZEN_CORE_SHA256.items())).encode("ascii")
        ).hexdigest()[:8]
        self.assertEqual(cb.CORE_PIN_TAG, want_tag)
        self.assertEqual(len(cb.CORE_PIN_TAG), 8)

        bdir = os.path.join(self.home, "isolated-bench")
        stage_root = cb._stage_root(bdir)
        self.assertEqual(stage_root, os.path.join(bdir, "burn-" + want_tag))
        items = cb._staged_burn_items(bdir, need_planner=True)
        self.assertEqual(len(items), 6)
        for rel, rpath in items:
            self.assertTrue(rpath.startswith(stage_root + os.sep), (rel, rpath))
            self.assertNotEqual(os.path.dirname(rpath), os.path.join(bdir, "burn"))
            self.assertNotEqual(rpath, os.path.join(bdir, "cardlock.py"))
            self.assertNotEqual(rpath, os.path.join(bdir, "fuseplan", "fuseplan.html"))

        # Stage real repo files into <bdir>/burn-<CORE_PIN_TAG>/ and run real bash -c on _wrap_pico_lock
        for rel, rpath in items:
            os.makedirs(os.path.dirname(rpath), exist_ok=True)
            shutil.copy2(os.path.join(REPO, rel), rpath)
        pairs = cb._staged_verify_pairs(bdir, need_planner=True)
        lock_file = os.path.join(self.home, "pico-recheck.lock")
        with self._patched_env({"VFI_PICO_LOCK": lock_file}):
            wrapped = cb._wrap_pico_lock(cimp_mod, "echo INNER_EXEC_OK", verify_staged=pairs)
        self.assertIn("sha256sum -c --status -", wrapped)
        self.assertIn("exit 73", wrapped)
        self.assertNotIn("\n", wrapped)

        p_ok = subprocess.run(["bash", "-c", wrapped], capture_output=True, text=True)
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertIn("INNER_EXEC_OK", p_ok.stdout)

        # Tamper vfi_burn.py, cardlock.py, and fuseplan.html one by one -> rc 73 and inner cmd MUST NOT run
        for tamper_rel in ("tools/burn/vfi_burn.py", "tools/cardlock.py", "tools/fuseplan/fuseplan.html"):
            with self.subTest(tampered=tamper_rel):
                target_rpath = dict(items)[tamper_rel]
                with open(target_rpath, "ab") as fh:
                    fh.write(b"\n# bench-side tamper\n")
                try:
                    p_bad = subprocess.run(["bash", "-c", wrapped], capture_output=True, text=True)
                    self.assertEqual(p_bad.returncode, 73, (p_bad.stdout, p_bad.stderr))
                    self.assertIn("staged burner tool SHA-256 mismatch on bench before exec", p_bad.stderr)
                    self.assertNotIn("INNER_EXEC_OK", p_bad.stdout)
                finally:
                    shutil.copy2(os.path.join(REPO, tamper_rel), target_rpath)

        # End-to-end: cmd_arm_check and cmd_run roll back burnstate when bench returns rc 73 from inline sha256sum
        _pdir, _outp, rdir = self._register_card()
        env73, _bdir73 = self._make_fake_ssh_scp(
            rdir,
            extra_cases='case "$cmd" in *sha256sum\\ -c\\ --status\\ -*) exit 73 ;; esac\n',
        )
        with self._patched_env({"PATH": env73["PATH"], "FAKE_BOOT_ID": "bid-sha73"}):
            cb.clear_burnstate(cimp_mod, "default")
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"
            buf_a = io.StringIO()
            with redirect_stdout(buf_a):
                rc_a = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_a, vb.RC_REFUSED, buf_a.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            buf_r = io.StringIO()
            buf_r.isatty = lambda: True
            with redirect_stdout(buf_r), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_r = cb.cmd_run(cimp_mod, a_run)
            self.assertEqual(rc_r, vb.RC_REFUSED, buf_r.getvalue())
            self.assertEqual(cb.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

    def test_explicit_cli_media_args_no_step_and_partial_journal_local_refusals(self):
        """Explicit CLI media args, --no-step refused on extended groups, and local partial-journal validation."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import ffcheck as fc
        import vfi_burn as vb

        pdir_c, core_plan_p, rdir_c = self._register_card()
        ext_snap, _ext_obj, sweep_p = self._make_post_green_ext_fixture("wext", sys_def=0x80, nvdec_mask=0x02)
        pdir_m = os.path.join(self.home, "plans-media")
        rdir_m = os.path.join(self.home, "remote-media")
        os.makedirs(pdir_m, exist_ok=True)
        os.makedirs(rdir_m, exist_ok=True)
        media_plan_p = os.path.join(pdir_m, "m-plan.json")
        rc, out = run([
            "plan", ext_snap, "--card", "m", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
            "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p,
            "--out", media_plan_p, "--register", "--plan-remote", rdir_m, "--yes",
        ], self.home)
        self.assertEqual(rc, 0, out)

        sp_plan_p = os.path.join(pdir_m, "sp-plan.json")
        rc, out = run([
            "plan", ext_snap, "--card", "sp", "--bdf", "05:00.0", "--sys-pipe",
            "--out", sp_plan_p, "--register", "--plan-remote", rdir_m, "--yes",
        ], self.home)
        self.assertEqual(rc, 0, out)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        orig_sub_run = subprocess.run

        def _forbid(*args, **kwargs):
            raise AssertionError("must refuse locally before prompt/lock/ssh")

        def _forbid_ssh(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] in ("ssh", "scp"):
                raise AssertionError("SSH/SCP must not run on local refusal: %r" % (cmd,))
            return orig_sub_run(cmd, *args, **kwargs)

        with self._patched_env():
            # 1. CLI burn run & arm-check MUST NOT auto-fill --media-keep-off-* or --media-sweep from plan
            for subcmd in ("arm-check", "run"):
                for label, extra_args, want_frag in (
                    ("missing_mko", ["--allow-group", "sys_pipe", "--allow-group", "nvdec", "--media-sweep", sweep_p],
                     "--media-keep-off-nvdec"),
                    ("missing_sweep", ["--allow-group", "sys_pipe", "--allow-group", "nvdec", "--media-keep-off-nvdec", "0x02"],
                     "--media-sweep"),
                    ("wrong_mko", ["--allow-group", "sys_pipe", "--allow-group", "nvdec", "--media-keep-off-nvdec", "0", "--media-sweep", sweep_p],
                     "does not match"),
                ):
                    with self.subTest(explicit_media_cli=(subcmd, label)):
                        a = cb.build_parser().parse_args([subcmd, "--card", "m"] + extra_args)
                        a.profile = "default"
                        buf = _tty_buf()
                        with redirect_stdout(buf), \
                             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                             mock.patch.object(sys.stdin, "isatty", return_value=True), \
                             mock.patch("builtins.input", side_effect=_forbid), \
                             mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                             mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                            fn = cb.cmd_arm_check if subcmd == "arm-check" else cb.cmd_run
                            rc_w = fn(cimp_mod, a)
                        self.assertEqual(rc_w, vb.RC_REFUSED, buf.getvalue())
                        self.assertIn(want_frag, buf.getvalue())

            # 2. --no-step is now allowed for extended plans (passes local ext/media validation and proceeds to lock/burn,
            #    while still requiring explicit --allow-group and media args and never passing --yes).
            for card_lbl, ext_flags in (
                ("sp", ["--allow-group", "sys_pipe"]),
                ("m", ["--allow-group", "sys_pipe", "--allow-group", "nvdec", "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p]),
            ):
                with self.subTest(no_step_extended_card=card_lbl):
                    a = cb.build_parser().parse_args(["run", "--card", card_lbl, "--no-step"] + ext_flags)
                    a.profile = "default"
                    buf = _tty_buf()
                    lock_reached = []
                    def _stop_at_lock(*args, **kwargs):
                        lock_reached.append(True)
                        raise RuntimeError("reached_lock_ok")
                    with redirect_stdout(buf), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input", return_value="NO-STEP"), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_stop_at_lock), \
                         mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                        try:
                            cb.cmd_run(cimp_mod, a)
                        except RuntimeError as ex:
                            self.assertEqual(str(ex), "reached_lock_ok")
                    self.assertTrue(lock_reached, buf.getvalue())
                    self.assertNotIn("--no-step is forbidden", buf.getvalue())

            # 3. Local --complete-partial / --partial-journal validation before prompt/lock/ssh
            core_sha = fc.sha256_file(core_plan_p)
            j_wrong_sha = os.path.join(self.home, "pj-wrong-sha.jsonl")
            with open(j_wrong_sha, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"event": "start", "plan_sha256": "0" * 64}) + "\n")
                fh.write(json.dumps({"event": "program", "row": 251, "record": "0x040502c1"}) + "\n")
                fh.write(json.dumps({"event": "fault", "why": "bad sha", "programmed": 0}) + "\n")

            j_rc0 = os.path.join(self.home, "pj-clean-rc0.jsonl")
            with open(j_rc0, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"event": "start", "plan_sha256": core_sha}) + "\n")
                fh.write(json.dumps({"event": "program", "row": 251, "record": "0x040502c1"}) + "\n")
                fh.write(json.dumps({"event": "end", "rc": 0}) + "\n")

            j_crash = os.path.join(self.home, "pj-mid-crash.jsonl")
            with open(j_crash, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"event": "start", "plan_sha256": core_sha}) + "\n")
                fh.write(json.dumps({"event": "program", "row": 251, "record": "0x040502c1"}) + "\n")

            for pj_case, pj_args, want_frag in (
                ("missing_flag", ["--complete-partial"], "--partial-journal"),
                ("missing_file", ["--complete-partial", "--partial-journal", os.path.join(self.home, "no-such.jsonl")], "does not exist locally"),
                ("wrong_sha", ["--complete-partial", "--partial-journal", j_wrong_sha], "invalid"),
                ("clean_rc0", ["--complete-partial", "--partial-journal", j_rc0], "invalid"),
                ("without_cp", ["--partial-journal", j_crash], "without --complete-partial"),
            ):
                with self.subTest(pj_refuse=pj_case):
                    a = cb.build_parser().parse_args(["run", "--card", "x"] + pj_args)
                    a.profile = "default"
                    buf = _tty_buf()
                    with redirect_stdout(buf), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input", side_effect=_forbid), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                         mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                        rc_pj = cb.cmd_run(cimp_mod, a)
                    self.assertEqual(rc_pj, vb.RC_REFUSED, buf.getvalue())
                    self.assertIn(want_frag, buf.getvalue())

            # Positive control: mid-PROGRAM truncated crash journal passes local validation and reaches prompt
            a_ok = cb.build_parser().parse_args(["run", "--card", "x", "--complete-partial", "--partial-journal", j_crash])
            a_ok.profile = "default"
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="") as m_inp, \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid):
                rc_cr = cb.cmd_run(cimp_mod, a_ok)
            self.assertEqual(rc_cr, vb.RC_ABORTED, buf_ok.getvalue())
            self.assertEqual(m_inp.call_count, 1)

    def test_rc7_and_rc8_clear_verify_required_on_cold_capture_never_rc0(self):
        """rc=7 and rc=8 clear verify_required on cold --capture (DSOV=1 + new boot_id) without returning 0."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        self._register_card()
        ext_snap, ext_obj, sweep_p = self._make_post_green_ext_fixture("rc78", sys_def=0x80, nvdec_mask=0x02)
        pdir_e = os.path.join(self.home, "plans-rc78")
        rdir_e = os.path.join(self.home, "remote-rc78")
        os.makedirs(pdir_e, exist_ok=True)
        os.makedirs(rdir_e, exist_ok=True)
        plan_e = os.path.join(pdir_e, "rc78-plan.json")
        rc, out = run([
            "plan", ext_snap, "--card", "e78", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
            "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p,
            "--out", plan_e, "--register", "--plan-remote", rdir_e, "--yes",
        ], self.home)
        self.assertEqual(rc, 0, out)
        want_psha = fc.sha256_file(plan_e).lower()
        want_ssha = fc.sha256_file(ext_snap).lower()

        with open(plan_e) as fh:
            pl_l = fc.load_plan(json.load(fh))
        res_e = fc.check_plan(fc.load_snapshot(ext_obj), pl_l, allowed_groups={"sys_pipe", "nvdec"})
        self.assertEqual(res_e["errors"], [])

        # Build rc=7 (complete registers) and rc=8 (partial media registers) cold after-snapshots
        after7_obj = json.loads(json.dumps(ext_obj))
        for rec in pl_l["records"]:
            after7_obj["rows"][rec["row"]] = "%#010x" % rec["word"]
        after7_obj["regs"]["OPT_SYS_PIPE_DISABLE"] = "%#010x" % res_e["final"]["sys_pipe_disable"]
        after7_obj["regs"]["OPT_SYS_PIPE_STATUS"] = "%#010x" % res_e["final"]["sys_pipe_disable"]
        after7_obj["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % res_e["final"]["nvdec_disable"]
        after7_obj["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % res_e["final"]["nvdec_disable"]
        after7_p = os.path.join(self.home, "rc78-after7.json")
        with open(after7_p, "w", encoding="utf-8") as fh:
            json.dump(after7_obj, fh)

        after8_obj = json.loads(json.dumps(ext_obj))
        rec0 = pl_l["records"][0]
        after8_obj["rows"][rec0["row"]] = "%#010x" % rec0["word"]
        blocks_p8, _ = fc.replay({i: int(v, 16) for i, v in enumerate(after8_obj["rows"])})
        now_p8 = fc.decode_fields(blocks_p8, fc.FIELDS + fc.KEEP_FIELDS)
        after8_obj["regs"]["OPT_SYS_PIPE_DISABLE"] = "%#010x" % now_p8["sys_pipe_disable"]
        after8_obj["regs"]["OPT_SYS_PIPE_STATUS"] = "%#010x" % now_p8["sys_pipe_disable"]
        after8_obj["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % now_p8["nvdec_disable"]
        after8_obj["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % now_p8["nvdec_disable"]
        after8_p = os.path.join(self.home, "rc78-after8.json")
        with open(after8_p, "w", encoding="utf-8") as fh:
            json.dump(after8_obj, fh)

        with self._patched_env():
            # Direct clear_verify_required accepts (0, 6, 7, 8) and rejects (1, 2, 3, 4, 5)
            for bad_rc in (1, 2, 3, 4, 5):
                cp.record_burn_outcome(cimp_mod, "default", "e78", "bid-b-0", 3,
                                       plan_sha256=want_psha, snapshot_sha256=want_ssha)
                self.assertFalse(cp.clear_verify_required(
                    cimp_mod, "default", "e78", bad_rc, want_psha, want_ssha, "bid-c-1",
                ))
                self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "e78"))
            for ok_rc in (0, 6, 7, 8):
                cp.record_burn_outcome(cimp_mod, "default", "e78", "bid-b-0", 3,
                                       plan_sha256=want_psha, snapshot_sha256=want_ssha)
                self.assertTrue(cp.clear_verify_required(
                    cimp_mod, "default", "e78", ok_rc, want_psha, want_ssha, "bid-c-1",
                ))
                self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "e78"))
                self.assertEqual(cp.load_burnstate(cimp_mod, "default", "e78").get("last_verified_rc"), ok_rc)

            # cmd_verify --capture with rc=8 and rc=7 clears verify_required and returns 8 / 7 (never 0);
            # offline verify (no --capture) never clears verify_required.
            for want_rc, snap_after in ((vb.RC_MEDIA_PARTIAL_UNVERIFIED, after8_p), (vb.RC_MEDIA_UNVERIFIED, after7_p)):
                with self.subTest(verify_rc=want_rc):
                    cp.record_burn_outcome(cimp_mod, "default", "e78", "bid-burn-ext", 3,
                                           plan_sha256=want_psha, snapshot_sha256=want_ssha)
                    a_off = cb.build_parser().parse_args([
                        "verify", "--card", "e78", "--after", snap_after,
                        "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                        "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p,
                    ])
                    a_off.profile = "default"
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(cb.cmd_verify(cimp_mod, a_off), want_rc)
                    self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "e78"))

                    a_cap = cb.build_parser().parse_args([
                        "verify", "--card", "e78", "--capture",
                        "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                        "--media-keep-off-nvdec", "0x02", "--media-sweep", sweep_p,
                    ])
                    a_cap.profile = "default"
                    buf_v = io.StringIO()
                    with redirect_stdout(buf_v), \
                         mock.patch.object(cb, "verify_core_pin", return_value=True), \
                         mock.patch.object(cp, "capture_cold_snapshot", return_value=snap_after), \
                         mock.patch.object(cb, "read_bench_boot_id", return_value="bid-cold-after"):
                        got_rc = cb.cmd_verify(cimp_mod, a_cap)
                    self.assertEqual(got_rc, want_rc, buf_v.getvalue())
                    self.assertNotEqual(got_rc, 0)
                    self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "e78"))
                    self.assertEqual(cp.load_burnstate(cimp_mod, "default", "e78").get("last_verified_rc"), want_rc)

    def test_interactive_plan_rejects_bare_y_and_requires_sweep(self):
        """cimp plan --interactive rejects bare 'y' for extended groups; requires exact uppercase + sweep."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        ext_snap, _ext_obj, sweep_p = self._make_post_green_ext_fixture("wext05", sys_def=0x80, nvdec_mask=0x02)

        with self._patched_env():
            # 1. Bare 'y' on all 3 extended groups is rejected -> no groups selected -> rc=1
            out1_p = os.path.join(self.home, "wext05-bare-y.json")
            a1 = cp.build_parser().parse_args(["--interactive", "--out", out1_p, ext_snap])
            a1.profile = "default"
            buf1 = io.StringIO()
            ans1 = iter(["n", "n", "n", "y", "y", "y"])
            with redirect_stdout(buf1), mock.patch("builtins.input", side_effect=lambda _p="": next(ans1)):
                rc1 = cp.run_plan(cimp_mod, a1)
            self.assertEqual(rc1, 1, buf1.getvalue())
            self.assertIn("not accepted for opt-in group", buf1.getvalue())
            self.assertFalse(os.path.exists(out1_p))

            # 2. Exact SYS_PIPE accepted while bare 'y' on nvdec rejected -> builds sys_pipe-only plan
            out2_p = os.path.join(self.home, "wext05-syspipe.json")
            a2 = cp.build_parser().parse_args(["--interactive", "--out", out2_p, ext_snap])
            a2.profile = "default"
            buf2 = io.StringIO()
            ans2 = iter(["n", "n", "n", "SYS_PIPE", "y", "n"])
            with redirect_stdout(buf2), mock.patch("builtins.input", side_effect=lambda _p="": next(ans2)):
                rc2 = cp.run_plan(cimp_mod, a2)
            self.assertEqual(rc2, 0, buf2.getvalue())
            with open(out2_p) as fh:
                pl2 = json.load(fh)
            self.assertEqual(pl2["groups"], ["sys_pipe"])

            # 3. Exact NVDEC + sweep path + matching mask -> builds nvdec plan bound to sweep
            out3_p = os.path.join(self.home, "wext05-nvdec.json")
            a3 = cp.build_parser().parse_args(["--interactive", "--out", out3_p, ext_snap])
            a3.profile = "default"
            buf3 = io.StringIO()
            ans3 = iter(["n", "n", "n", "n", "NVDEC", "n", sweep_p, "0x02"])
            with redirect_stdout(buf3), mock.patch("builtins.input", side_effect=lambda _p="": next(ans3)):
                rc3 = cp.run_plan(cimp_mod, a3)
            self.assertEqual(rc3, 0, buf3.getvalue())
            with open(out3_p) as fh:
                pl3 = json.load(fh)
            self.assertEqual(pl3["groups"], ["nvdec"])
            self.assertEqual(pl3.get("media_keep_off"), {"nvdec": 2})
            self.assertTrue((pl3.get("media_sweep") or {}).get("sha256"))

    def test_plan_snap_omits_ext_by_default(self):
        """cimp plan --snap omits --ext by default and passes ext=True only with --ext or extended flags."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        seen_ext = []

        def _cap_stub(*args, **kwargs):
            seen_ext.append(bool(kwargs.get("ext", False)))
            return self.SNAP

        with self._patched_env():
            for argv in (
                ["--snap", "--inspect-only"],
                ["--snap", "--ext", "--inspect-only"],
                ["--snap", "--sys-pipe", "--inspect-only"],
            ):
                a = cp.build_parser().parse_args(argv)
                a.profile = "default"
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(cp, "capture_cold_snapshot", side_effect=_cap_stub):
                    self.assertEqual(cp.run_plan(cimp_mod, a), 0)
        self.assertEqual(seen_ext, [False, True, True])

    def test_sighup_mid_burn_persists_pending_verify_and_legacy_fallback(self):
        import io
        import pty
        import select
        import signal
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc

        _pdir, plan_p, rdir = self._register_card()
        want_psha = fc.sha256_file(plan_p).lower()
        want_ssha = fc.sha256_file(self.SNAP).lower()
        bs_path = os.path.join(self.home, ".config", "cimp", "profiles", "default", "bench-burnstate.json")
        pre_check_log = os.path.join(self.home, "sighup-precheck.txt")

        extra = (
            'case "$cmd" in\n'
            '  *vfi_burn.py*burn\\ --bdf*)\n'
            '    if [ -f %s ]; then cat %s > %s; fi\n'
            '    kill -HUP $PPID\n'
            '    exit 3\n'
            '    ;;\n'
            'esac\n'
        ) % (bs_path, bs_path, pre_check_log)
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases=extra)
        cimp_bin = self._burn_cimp_bin()

        # 1. Real SIGHUP mid-burn kills cimp before post-SSH handler; verify_required {rc: "pending"} already on disk
        master, slave = pty.openpty()
        try:
            e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
            e["HOME"] = self.home
            e["XDG_CONFIG_HOME"] = os.path.join(self.home, ".config")
            e["CIMP_BENCH_STATE_DIR"] = os.path.join(self.home, ".config", "cimp", "bench-state")
            e.update(env)
            e["FAKE_BOOT_ID"] = "bid-sighup-1"
            proc = subprocess.Popen(
                [sys.executable, "-I", cimp_bin, "burn", "run", "--card", "x", "--sync-plan"],
                env=e,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL),
            )
            os.close(slave)
            while True:
                r, _, _ = select.select([master], [], [], 10.0)
                if not r:
                    break
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
            rc_hup = proc.wait(timeout=15)
        finally:
            os.close(master)

        self.assertEqual(rc_hup, -signal.SIGHUP)
        self.assertTrue(os.path.isfile(pre_check_log))
        with open(pre_check_log, encoding="utf-8") as fh:
            pre_bs = json.load(fh)
        self.assertEqual(pre_bs.get("armed_boot_id"), "bid-sighup-1")
        self.assertEqual((pre_bs.get("verify_required") or {}).get("rc"), "pending")
        self.assertEqual((pre_bs.get("verify_required") or {}).get("burn_boot_id"), "bid-sighup-1")
        self.assertEqual((pre_bs.get("verify_required") or {}).get("plan_sha256"), want_psha)
        self.assertEqual((pre_bs.get("verify_required") or {}).get("snapshot_sha256"), want_ssha)

        with self._patched_env({"PATH": env["PATH"]}):
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            vr_hup = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertIsNotNone(vr_hup)
            self.assertEqual(vr_hup.get("rc"), "pending")

            # After cold cycle, verify_required ("pending") persists and check_verify_not_owed REFUSES
            cp.record_cold_cycle(cimp_mod, "default", "bid-sighup-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            ok_v, msg_v = cp.check_verify_not_owed(cimp_mod, "default", "x")
            self.assertFalse(ok_v)
            self.assertIn("cold verify owed", msg_v)
            self.assertIn("pending", msg_v)
            self.assertIn("./cimp burnstate clear-verify --card x", msg_v)

            # 2. record_cold_cycle fallback: legacy armed burnstate (reason=="burn" or empty, no verify_required) -> rc="unknown"
            for reason_val in ("burn", "", None):
                with self.subTest(legacy_reason=reason_val):
                    cp.clear_burnstate(cimp_mod, "default")
                    legacy = {
                        "armed_boot_id": "bid-leg-1",
                        "card": "x",
                        "plan_sha256": "aa" * 32,
                        "snapshot_sha256": "bb" * 32,
                    }
                    if reason_val is not None:
                        legacy["reason"] = reason_val
                    cp._write_private_bytes(bs_path, (json.dumps(legacy) + "\n").encode("utf-8"), mode=0o600)
                    cp.record_cold_cycle(cimp_mod, "default", "bid-leg-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                    vr_leg = cp.get_verify_required(cimp_mod, "default", "x")
                    self.assertIsNotNone(vr_leg)
                    self.assertEqual(vr_leg.get("rc"), "unknown")
                    self.assertEqual(vr_leg.get("burn_boot_id"), "bid-leg-1")
                    self.assertEqual(vr_leg.get("plan_sha256"), "aa" * 32)
                    self.assertEqual(vr_leg.get("snapshot_sha256"), "bb" * 32)
                    ok_leg, _m = cp.check_verify_not_owed(cimp_mod, "default", "x")
                    self.assertFalse(ok_leg)

            # 3. Clean refusal (rc in 1, 4, 5) removes pending verify_required and does NOT trigger fallback on cold cycle
            rc_file = os.path.join(self.home, "clean-ref-rc.txt")
            extra_rc = (
                'case "$cmd" in\n'
                '  *vfi_burn.py*burn\\ --bdf*) exit $(cat %s) ;;\n'
                'esac\n'
            ) % rc_file
            env_rc, _ = self._make_fake_ssh_scp(rdir, extra_cases=extra_rc)
            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "default"

            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            with self._patched_env({"PATH": env_rc["PATH"]}):
                for clean_rc in (1, 4, 5):
                    with self.subTest(clean_refusal_rc=clean_rc):
                        cp.clear_burnstate(cimp_mod, "default")
                        with open(rc_file, "w") as fh:
                            fh.write(str(clean_rc) + "\n")
                        os.environ["FAKE_BOOT_ID"] = "bid-ref-%d" % clean_rc
                        with redirect_stdout(_tty_buf()), \
                             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                             mock.patch.object(sys.stdin, "isatty", return_value=True):
                            self.assertEqual(cb.cmd_run(cimp_mod, a_run), clean_rc)
                        self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-ref-%d" % clean_rc)
                        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
                        cp.record_cold_cycle(cimp_mod, "default", "bid-ref-after-%d" % clean_rc, cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                        self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))

                # 4. Pre-exec flock rc 75 after prior cold-cycle restores prev_bs without leaving pending verify_required
                cp.clear_burnstate(cimp_mod, "default")
                cp.record_cold_cycle(cimp_mod, "default", "bid-flock-prev", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                with open(rc_file, "w") as fh:
                    fh.write("75\n")
                os.environ["FAKE_BOOT_ID"] = "bid-flock-prev"
                with redirect_stdout(_tty_buf()), \
                     mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True):
                    self.assertEqual(cb.cmd_run(cimp_mod, a_run), 1)
                bs_restored = cp.load_burnstate(cimp_mod, "default")
                self.assertEqual(bs_restored.get("armed_boot_id", ""), "")
                self.assertEqual(bs_restored.get("cycled_boot_id"), "bid-flock-prev")
                self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))

    def test_burnstate_clear_verify_cli_and_journal(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        jpath = os.path.join(self.home, ".config", "cimp", "profiles", "default", "burnstate-journal.jsonl")
        bs_path = os.path.join(self.home, ".config", "cimp", "profiles", "default", "bench-burnstate.json")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({}):
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-h2-1", "burn", plan_sha256="11" * 32, snapshot_sha256="22" * 32)
            cp.record_burn_outcome(cimp_mod, "default", "x", "bid-h2-1", 3, plan_sha256="11" * 32, snapshot_sha256="22" * 32)

            # 1. cimp burnstate show prints persisted state read-only
            buf_show = io.StringIO()
            with redirect_stdout(buf_show):
                self.assertEqual(cimp_mod.main(["burnstate", "show"]), 0)
            self.assertIn("bid-h2-1", buf_show.getvalue())
            self.assertIn("verify_required", buf_show.getvalue())

            # 2. --yes flag is rejected
            with self.assertRaises(SystemExit) as cm_yes:
                with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                    cimp_mod.main(["burnstate", "clear-verify", "--card", "x", "--yes"])
            self.assertEqual(cm_yes.exception.code, 2)

            # 3. Non-TTY refused without touching burnstate or journal
            buf_ntty = io.StringIO()
            with redirect_stdout(buf_ntty), mock.patch.object(sys.stdin, "isatty", return_value=False):
                rc_ntty = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
            self.assertEqual(rc_ntty, 1)
            self.assertIn("interactive terminal (TTY)", buf_ntty.getvalue())
            self.assertFalse(os.path.exists(jpath))

            # 4. Armed state refused on TTY
            buf_arm = _tty_buf()
            with redirect_stdout(buf_arm), mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_arm = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
            self.assertEqual(rc_arm, 1)
            self.assertIn("still armed", buf_arm.getvalue())
            self.assertFalse(os.path.exists(jpath))

            # 5. Uncycled (no cycled_boot_id or cycled_boot_id == burn_boot_id) refused on TTY
            for bad_cyc in ("", "bid-h2-1"):
                with self.subTest(bad_cycled_boot_id=bad_cyc):
                    cp.clear_burnstate(cimp_mod, "default")
                    raw = {
                        "armed_boot_id": "",
                        "cycled_boot_id": bad_cyc,
                        "verify_required": {"rc": 3, "burn_boot_id": "bid-h2-1", "card": "x", "ts": "2026-01-01T00:00:00Z"},
                    }
                    cp._write_private_bytes(bs_path, (json.dumps(raw) + "\n").encode("utf-8"), mode=0o600)
                    buf_nc = _tty_buf()
                    with redirect_stdout(buf_nc), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        rc_nc = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
                    self.assertEqual(rc_nc, 1)
                    self.assertIn("no verified cold cycle", buf_nc.getvalue())
                    self.assertFalse(os.path.exists(jpath))

            # 6. Record verified cold cycle -> refused before failed cold verify attempt, then unlocked after DSOV=1 rc=3
            cp.record_cold_cycle(cimp_mod, "default", "bid-h2-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            buf_nov = _tty_buf()
            with redirect_stdout(buf_nov), mock.patch.object(sys.stdin, "isatty", return_value=True):
                rc_nov = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
            self.assertEqual(rc_nov, 1)
            self.assertIn("burn verify", buf_nov.getvalue())
            cp.record_verify_attempt(
                cimp_mod, "default", verify_rc=3, after_boot_id="bid-h2-2", dsov=1,
                card_label="x", detail="cold mismatch",
            )
            for bad_tok in ("", "YES", "ABANDON", "abandon x", "ABANDON y", "ABANDON x ", " ABANDON x"):
                with self.subTest(bad_token=bad_tok):
                    buf_bad = _tty_buf()
                    with redirect_stdout(buf_bad), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input", return_value=bad_tok):
                        rc_bad = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
                    self.assertEqual(rc_bad, 1)
                    self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))
                    self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))
                    self.assertFalse(os.path.exists(jpath))

            # 7. Exact "ABANDON x" logs mode-0600 journal, clears verify_required, and sets suspect
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="ABANDON x"):
                rc_ok = cimp_mod.main(["burnstate", "clear-verify", "--card", "x"])
            self.assertEqual(rc_ok, 0, buf_ok.getvalue())
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            susp = cp.get_suspect(cimp_mod, "default", "x")
            self.assertIsNotNone(susp)
            self.assertEqual(susp.get("reason"), "abandoned_verify")
            self.assertEqual(susp.get("burn_rc"), 3)
            self.assertTrue(os.path.isfile(jpath))
            self.assertEqual(stat.S_IMODE(os.stat(jpath).st_mode), 0o600)
            with open(jpath, encoding="utf-8") as fh:
                jlines = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertEqual(len(jlines), 1)
            self.assertEqual(jlines[0]["event"], "abandon_verify")
            self.assertEqual(jlines[0]["card"], "x")
            self.assertEqual(jlines[0]["typed"], "ABANDON x")
            self.assertEqual(jlines[0]["verify_required"]["rc"], 3)

            # Still blocked by suspect until ack-suspect
            ok_s, msg_s = cp.check_not_suspect(cimp_mod, "default", "x")
            self.assertFalse(ok_s)
            self.assertIn("SUSPECT", msg_s)

            # 8. ack-suspect with exact SUSPECT unblocks card swap / bench actions
            buf_ack = _tty_buf()
            with redirect_stdout(buf_ack), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="SUSPECT"):
                rc_ack = cimp_mod.main(["burnstate", "ack-suspect", "--card", "x"])
            self.assertEqual(rc_ack, 0, buf_ack.getvalue())
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))
            self.assertTrue(cp.check_verify_not_owed(cimp_mod, "default", "x")[0])
            self.assertTrue(cp.check_not_suspect(cimp_mod, "default", "x")[0])
            with open(jpath, encoding="utf-8") as fh:
                jlines2 = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertEqual(len(jlines2), 2)
            self.assertEqual(jlines2[1]["event"], "ack_suspect")

    def test_corrupt_burnstate_salvage_primary_and_truncated(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        pd = os.path.join(self.home, ".config", "cimp", "profiles", "default")
        bs_path = os.path.join(pd, "bench-burnstate.json")
        stray_path = os.path.join(pd, "stray-burnstate.json")

        with self._patched_env({}):
            # Stray corrupt legacy alongside valid primary verify_required + suspect + stray corrupt legacy file -> salvaged across record_cold_cycle
            primary = {
                "armed_boot_id": "",
                "cycled_boot_id": "bid-salv-1",
                "reason": "cold-cycle",
                "verify_required": {
                    "rc": 3,
                    "burn_boot_id": "bid-salv-0",
                    "plan_sha256": "11" * 32,
                    "snapshot_sha256": "22" * 32,
                    "card": "x",
                    "ts": "2026-01-01T00:00:00Z",
                },
                "suspect": {
                    "burn_rc": 3,
                    "card": "x",
                    "reason": "prior_fault",
                    "ts": "2026-01-01T00:00:00Z",
                },
            }
            cp._write_private_bytes(bs_path, (json.dumps(primary) + "\n").encode("utf-8"), mode=0o600)
            with open(stray_path, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-legacy")
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "__corrupt__")
            ok_c, msg_c = cp.check_verify_not_owed(cimp_mod, "default", "x")
            self.assertFalse(ok_c)
            self.assertIn("preserves/sets verify_required", msg_c)
            self.assertIn("never delete bench-burnstate.json", msg_c)

            cp.record_cold_cycle(cimp_mod, "default", "bid-salv-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertFalse(os.path.exists(stray_path))
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            bs_salv = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs_salv.get("cycled_boot_id"), "bid-salv-2")
            self.assertEqual(bs_salv.get("verify_required"), primary["verify_required"])
            self.assertEqual(bs_salv.get("suspect"), primary["suspect"])
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "default", "x")[0])

            # Truncated corrupt primary file -> record_cold_cycle writes verify_required {rc: "unknown"}
            cp.clear_burnstate(cimp_mod, "default")
            with open(bs_path, "w", encoding="utf-8") as fh:
                fh.write('{"armed_boot_id": "bid-trunc')
            os.chmod(bs_path, 0o600)
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "__corrupt__")
            cp.record_cold_cycle(cimp_mod, "default", "bid-trunc-2", card_label="x", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertEqual(stat.S_IMODE(os.stat(bs_path).st_mode), 0o600)
            vr_trunc = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertIsNotNone(vr_trunc)
            self.assertEqual(vr_trunc.get("rc"), "unknown")
            self.assertIs(vr_trunc.get("corrupt"), True)
            self.assertEqual(vr_trunc.get("card"), "x")
            ok_trunc, msg_trunc = cp.check_verify_not_owed(cimp_mod, "default", "x")
            self.assertFalse(ok_trunc)
            self.assertIn("cold verify owed", msg_trunc)
            self.assertIn("./cimp burn resolve --card x", msg_trunc)

    def test_suspect_lifecycle_blocks_all_actions_until_ack(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import goldilocks_hunt as gh
        import vfi_burn as vb

        _pdir, plan_p, rdir = self._register_card()
        with open(self.SNAP) as fh:
            base_snap = json.load(fh)
        with open(plan_p) as fh:
            pl = fc.load_plan(json.load(fh))
        part = json.loads(json.dumps(base_snap))
        r0 = pl["records"][0]
        part["rows"][r0["row"]] = "%#010x" % r0["word"]
        blocks_p, _ = fc.replay({i: int(v, 16) for i, v in enumerate(part["rows"])})
        now_p = fc.decode_fields(blocks_p, fc.FIELDS)
        for i in range(8):
            part["per_gpc"]["tpc_disable"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
            part["per_gpc"]["tpc_status"][i] = "%#x" % now_p["tpc_gpc%d_disable" % i]
        partial_p = os.path.join(self.home, "med2-partial.json")
        with open(partial_p, "w") as fh:
            json.dump(part, fh)

        hunt_plan_p = os.path.join(self.home, "med2-hunt.json")
        with open(hunt_plan_p, "w") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        bid_file = os.path.join(self.home, "med2-bid.txt")
        rc_file = os.path.join(self.home, "med2-rc.txt")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        def set_rc(val):
            with open(rc_file, "w") as fh:
                fh.write(str(val) + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        extra = (
            'case "$cmd" in\n'
            '  *vfi_burn.py*burn\\ --bdf*) exit $(cat %s) ;;\n'
            'esac\n'
        ) % rc_file
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases=extra)

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID_FILE": bid_file}):
            # 1. Fault burn rc=3 -> cold cycle -> cold verify rc=6 replaces verify_required with suspect
            set_bid("bid-m2-1")
            set_rc(3)
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 3)

            cp.record_cold_cycle(cimp_mod, "default", "bid-m2-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            set_bid("bid-m2-2")
            a_ver = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_ver.profile = "default"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=partial_p):
                self.assertEqual(cb.cmd_verify(cimp_mod, a_ver), vb.RC_PARTIAL)

            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            susp = cp.get_suspect(cimp_mod, "default", "x")
            self.assertIsNotNone(susp)
            self.assertEqual(susp.get("burn_rc"), 3)
            self.assertEqual(susp.get("verify_rc"), 6)
            self.assertEqual(susp.get("reason"), "post_fault_verify")

            # 2. cmd_run, cmd_arm_check, and cmd_hunt --execute ALL refused BEFORE lock/SSH/hunter
            def _forbid(*args, **kwargs):
                raise AssertionError("must not acquire lock or touch SSH/hunter while SUSPECT")

            buf_r = _tty_buf()
            with redirect_stdout(buf_r), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
            self.assertIn("SUSPECT", buf_r.getvalue())
            self.assertIn("ack-suspect", buf_r.getvalue())

            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_a = io.StringIO()
            with redirect_stdout(buf_a), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("SUSPECT", buf_a.getvalue())

            a_h = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                     mock.patch.object(gh, "main", side_effect=_forbid):
                    cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
            self.assertIn("SUSPECT", str(cm_h.exception))

            # 3. ack-suspect refuses wrong words and accepts exact SUSPECT
            for bad in ("", "yes", "suspect", "Suspect", "SUSPECT "):
                buf_b = _tty_buf()
                with redirect_stdout(buf_b), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=bad):
                    self.assertEqual(cimp_mod.main(["burnstate", "ack-suspect", "--card", "x"]), 1)
                self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

            buf_ack = _tty_buf()
            with redirect_stdout(buf_ack), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="SUSPECT"):
                self.assertEqual(cimp_mod.main(["burnstate", "ack-suspect", "--card", "x"]), 0, buf_ack.getvalue())
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))

            # Now hunt --execute is allowed again
            called = []
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(gh, "main", side_effect=lambda argv: (called.append(argv), 0)[1]):
                self.assertEqual(cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"]), 0)
            self.assertEqual(len(called), 1)

            # 4. Positive control: clean rc=2 burn -> cycle -> verify rc=6 clears verify_required WITHOUT setting suspect
            set_rc(2)
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 2)
            cp.record_cold_cycle(cimp_mod, "default", "bid-m2-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            set_bid("bid-m2-3")
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=partial_p):
                self.assertEqual(cb.cmd_verify(cimp_mod, a_ver), vb.RC_PARTIAL)
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))

    def test_hunt_execute_prefix_bypass_refused(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import goldilocks_hunt as gh

        self._register_card()
        plan_f = os.path.join(self.home, "med3-plan.json")
        with open(plan_f, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        a = argparse.Namespace(profile="default", no_config=False)
        def _forbid(*args, **kwargs):
            raise AssertionError("must not invoke hunter or acquire lock on abbreviated --execute flag")

        with self._patched_env({}):
            for flag in ("--e", "--ex", "--exe", "--exec", "--execu", "--execut", "--exec=1", "--execute=1"):
                with self.subTest(flag=flag):
                    with self.assertRaises(SystemExit) as cm:
                        with redirect_stdout(io.StringIO()), \
                             mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                             mock.patch.object(gh, "main", side_effect=_forbid):
                            cimp_mod.cmd_hunt(a, ["run", plan_f, flag])
                    self.assertIn("spell --execute in full", str(cm.exception))

            # Direct goldilocks_hunt parser rejects --exec (allow_abbrev=False)
            for flag in ("--ex", "--exec", "--execut"):
                with self.subTest(direct_flag=flag):
                    with self.assertRaises(SystemExit) as cm_gh:
                        with redirect_stdout(io.StringIO()), \
                             mock.patch("sys.stderr", io.StringIO()), \
                             mock.patch.object(gh, "cmd_run", side_effect=_forbid):
                            gh.main(["run", plan_f, "--card", "x", flag])
                    self.assertEqual(cm_gh.exception.code, 2)

    def test_burn_status_refused_when_armed_or_corrupt_and_armcheck_timeout_msg(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        ssh_log = os.path.join(self.home, "burn-ssh.log")
        bs_path = os.path.join(self.home, ".config", "cimp", "profiles", "default", "bench-burnstate.json")

        a_st = cb.build_parser().parse_args(["status", "--card", "x"])
        a_st.profile = "default"

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-st-1"}):
            # 1. Armed boot refuses cimp burn status before touching BAR0/vfi_burn
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-st-1", "arm-check")
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm):
                rc_arm = cb.cmd_status(cimp_mod, a_st)
            self.assertEqual(rc_arm, 1)
            self.assertIn("already consumed", buf_arm.getvalue())
            log1 = ""
            if os.path.exists(ssh_log):
                with open(ssh_log, encoding="utf-8") as fh:
                    log1 = fh.read()
            self.assertNotIn("vfi_burn.py", log1)

            # 2. Corrupt burnstate refuses cimp burn status before touching BAR0/vfi_burn
            with open(bs_path, "w", encoding="utf-8") as fh:
                fh.write("{corrupt")
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            buf_cor = io.StringIO()
            with redirect_stdout(buf_cor):
                rc_cor = cb.cmd_status(cimp_mod, a_st)
            self.assertEqual(rc_cor, 1)
            self.assertIn("corrupt", buf_cor.getvalue().lower())
            self.assertIn("preserves/sets verify_required", buf_cor.getvalue())
            self.assertIn("never delete bench-burnstate.json", buf_cor.getvalue())
            log2 = ""
            if os.path.exists(ssh_log):
                with open(ssh_log, encoding="utf-8") as fh:
                    log2 = fh.read()
            self.assertNotIn("vfi_burn.py", log2)

            # 3. arm-check timeout text instructs Stage 7 [C] / ./cimp cycle, NOT cimp burn status
            cp.clear_burnstate(cimp_mod, "default")
            orig_run = cb.subprocess.run
            def _to_arm(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh" and any("arm-check" in str(x) for x in cmd):
                    raise subprocess.TimeoutExpired(cmd, 300)
                return orig_run(cmd, *args, **kwargs)
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x", "--sync-plan"])
            a_arm.profile = "default"
            buf_to = io.StringIO()
            with redirect_stdout(buf_to), mock.patch.object(cb.subprocess, "run", side_effect=_to_arm):
                rc_to = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_to, 3)
            self.assertIn("Stage 7 [C]", buf_to.getvalue())
            self.assertIn("./cimp cycle", buf_to.getvalue())
            self.assertNotIn("cimp burn status", buf_to.getvalue())

    def test_cross_profile_per_bench_burnstate(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import goldilocks_hunt as gh
        import vfi_burn as vb

        # Register card on default, then configure profiles card8, card9 (same bench_host), card10 (same ipmi_host only),
        # and other_bench (different bench_host & ipmi_host).
        _pdir, plan_p, rdir = self._register_card()
        hunt_plan_p = os.path.join(self.home, "med4-hunt.json")
        with open(hunt_plan_p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        def _forbid(*args, **kwargs):
            raise AssertionError("cross-profile bench gate failed: must not touch lock/SSH/hunter")

        with self._patched_env({}):
            cfg_data = cimp_mod.load_file()
            base_prof = dict(cfg_data["profiles"]["default"])
            base_prof["bench_host"] = "198.51.100.10"
            base_prof["ipmi_host"] = "198.51.100.2"
            base_prof["bench_mac"] = "00:00:5e:00:08:01"
            base_prof["wol_mac"] = ""
            base_prof["bench_id"] = "bench-shared-8"
            prof_card8 = dict(base_prof, card="x")
            self.assertEqual(cp._norm_bench_token("root@198.51.100.10"), "198.51.100.10")
            self.assertEqual(cp._norm_bench_token("User@Bench-One.Invalid"), "bench-one.invalid")
            prof_card9 = dict(base_prof, bench_host="198.51.100.11", ipmi_host="", bench_id="", bench_mac="00:00:5e:00:08:01", card="x")
            prof_card10 = dict(base_prof, bench_host="bench-alt.invalid", ipmi_host="", bench_id="bench-shared-8", bench_mac="", wol_mac="00:00:5e:00:08:01", card="x")
            prof_other = dict(base_prof, bench_host="198.51.100.10", ipmi_host="198.51.100.2", bench_id="bench-other-99", bench_mac="00:00:5e:00:99:01", card="x")
            cfg_data["profiles"].update({
                "card8": prof_card8,
                "card9": prof_card9,
                "card10": prof_card10,
                "other_bench": prof_other,
            })
            cimp_mod.save_file(cfg_data)
            # 1. Mark burn armed + verify_required on card8 -> bench_key/bench_id/mac_set stored (no endpoint leakage)
            bs8_path = cp.mark_boot_armed(
                cimp_mod, "card8", "x", "bid-m4-1", "burn",
                plan_sha256="11" * 32, snapshot_sha256="22" * 32,
                plan_path=plan_p, snapshot_path=self.SNAP,
            )
            with open(bs8_path, encoding="utf-8") as fh:
                raw8 = json.load(fh)
            self.assertEqual(raw8.get("bench_id"), "bench-shared-8")
            self.assertEqual(raw8.get("mac_set"), ["00:00:5e:00:08:01"])
            self.assertNotIn("bench_host", raw8)
            self.assertNotIn("ipmi_host", raw8)
            self.assertTrue(raw8.get("bench_key"))

            # Both card9 (same MAC) and card10 (same bench_id/wol_mac) are REFUSED before lock/SSH
            for other_prof in ("card9", "card10"):
                with self.subTest(phase="armed_and_verify", profile=other_prof):
                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = other_prof
                    buf_a = io.StringIO()
                    with redirect_stdout(buf_a), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                         mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                        self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                    self.assertIn("cold verify owed", buf_a.getvalue())

                    a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                    a_run.profile = other_prof
                    buf_r = _tty_buf()
                    with redirect_stdout(buf_r), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                         mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                        self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
                    self.assertIn("cold verify owed", buf_r.getvalue())

                    a_h = argparse.Namespace(profile=other_prof, no_config=False)
                    with self.assertRaises(SystemExit) as cm_h:
                        with redirect_stdout(io.StringIO()), \
                             mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                             mock.patch.object(gh, "main", side_effect=_forbid):
                            cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
                    self.assertIn("cimp cycle", str(cm_h.exception))

            # Unrelated bench profile is NOT blocked
            self.assertEqual(cp.load_burnstate(cimp_mod, "other_bench"), {})
            self.assertTrue(cp.check_verify_not_owed(cimp_mod, "other_bench", "x")[0])
            self.assertTrue(cp.check_not_suspect(cimp_mod, "other_bench", "x")[0])

            # 2. Cold cycle on card9 clears armed across card8/card9/card10 while keeping verify_required
            cp.record_cold_cycle(cimp_mod, "card9", "bid-m4-2", cycled_live_macs=_cyc_macs(cimp_mod, "card9"))
            self.assertEqual(cp.load_burnstate(cimp_mod, "card8").get("armed_boot_id", ""), "")
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "card9", "x"))
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "card10", "x"))

            # 3. Abandon on card9 requires one cold verify attempt on new boot when burned pair exists
            ok_pre, msg_pre = cp.abandon_verify_required(cimp_mod, "card9", "x", "ABANDON x", source="test")
            self.assertFalse(ok_pre)
            self.assertIn("burn verify", msg_pre)
            cp.record_verify_attempt(cimp_mod, "card9", verify_rc=1, after_boot_id="bid-m4-2", dsov=1, card_label="x")
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "card9", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab, msg_ab)
            for p_name in ("card8", "card9", "card10"):
                ok_s, msg_s = cp.check_not_suspect(cimp_mod, p_name, "x")
                self.assertFalse(ok_s, p_name)
                self.assertIn("SUSPECT", msg_s)

            # 4. ack_suspect on card8 clears suspect across card8, card9, and card10 while keeping replan_required & acked boot id
            ok_ack, msg_ack = cp.ack_suspect(cimp_mod, "card8", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ack, msg_ack)
            for p_name in ("card8", "card9", "card10"):
                self.assertTrue(cp.check_verify_not_owed(cimp_mod, p_name, "x")[0], p_name)
                self.assertTrue(cp.check_not_suspect(cimp_mod, p_name, "x")[0], p_name)
                self.assertTrue(cp.is_burn_suspect_acked(cimp_mod, p_name, "bid-m4-1"), p_name)
                self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, p_name, plan_sha256="11" * 32)[0], p_name)

    def test_burn_resolve_alias_and_failed_verify_gate(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({}):
            # 1. Normal burn rc=3 after cold cycle: burn resolve / clear-verify refused until DSOV=1 rc in (1, 3, 5)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-r-1", "burn")
            cp.record_burn_outcome(cimp_mod, "default", "x", "bid-r-1", 3)
            cp.record_cold_cycle(cimp_mod, "default", "bid-r-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))

            # Refused with no verify attempt
            buf1 = _tty_buf()
            with redirect_stdout(buf1), mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cimp_mod.main(["burn", "resolve", "--card", "x"]), 1)
            self.assertIn("burn verify", buf1.getvalue())

            # Refused with DSOV=0 or same boot_id or non-failure rc=0
            for bad_case in (
                {"verify_rc": 3, "after_boot_id": "bid-r-2", "dsov": 0},
                {"verify_rc": 3, "after_boot_id": "bid-r-1", "dsov": 1},
                {"verify_rc": 0, "after_boot_id": "bid-r-2", "dsov": 1},
            ):
                with self.subTest(bad_verify_attempt=bad_case):
                    cp.record_verify_attempt(cimp_mod, "default", card_label="x", **bad_case)
                    ok_b, msg_b = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x")
                    self.assertFalse(ok_b)
                    self.assertIn("burn verify", msg_b)

            # Allowed after DSOV=1 new-boot verify rc=3 via `cimp burn resolve --card x`
            rec = cp.record_verify_attempt(
                cimp_mod, "default", verify_rc=3, after_boot_id="bid-r-2", dsov=1,
                card_label="x", detail="row mismatch",
            )
            self.assertTrue(rec["last_verify_ts"].endswith("Z"))
            self.assertEqual(rec["last_verify_rc"], 3)
            self.assertEqual(rec["last_verify_dsov"], 1)

            # Unstripped space check on CLI input ("ABANDON x " and " ABANDON x" refused)
            for spaced in ("ABANDON x ", " ABANDON x"):
                buf_sp = _tty_buf()
                with redirect_stdout(buf_sp), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=spaced):
                    self.assertEqual(cimp_mod.main(["burn", "resolve", "--card", "x"]), 1)
                self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="ABANDON x"):
                self.assertEqual(cimp_mod.main(["burn", "resolve", "--card", "x"]), 0, buf_ok.getvalue())
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

            # Unstripped space check on ack-suspect ("SUSPECT " and " SUSPECT" refused)
            for spaced in ("SUSPECT ", " SUSPECT"):
                buf_sp = _tty_buf()
                with redirect_stdout(buf_sp), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=spaced):
                    self.assertEqual(cimp_mod.main(["burnstate", "ack-suspect", "--card", "x"]), 1)
                self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

            # Exact SUSPECT clears
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="SUSPECT"):
                self.assertEqual(cimp_mod.main(["burnstate", "ack-suspect", "--card", "x"]), 0)
            self.assertIsNone(cp.get_suspect(cimp_mod, "default", "x"))

            # 2. pending requires a recorded cold DSOV=1 verify attempt (any rc); corrupt with no burned pair allows abandon right after cold cycle
            cp.clear_burnstate(cimp_mod, "default")
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-u-1", "burn")
            cp.record_cold_cycle(cimp_mod, "default", "bid-u-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            ok_p0, msg_p0 = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertFalse(ok_p0)
            self.assertIn("DSOV=1", msg_p0)
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=4, after_boot_id="bid-u-2", dsov=1, card_label="x")
            ok_p1, msg_p1 = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_p1, msg_p1)
            self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

            cp.clear_burnstate(cimp_mod, "default")
            bs_p = cp.burnstate_path(cimp_mod, "default", "x")
            os.makedirs(os.path.dirname(bs_p), mode=0o700, exist_ok=True)
            with open(bs_p, "w", encoding="utf-8") as fh:
                fh.write("{corrupt")
            cp.record_cold_cycle(cimp_mod, "default", "bid-u-2", card_label="x", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            ok_c, msg_c = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_c, msg_c)
            self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

    def test_burned_plan_path_verify_defaults_mismatch_and_plan_gate(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        _pdir, plan_p, rdir = self._register_card()
        want_psha = fc.sha256_file(plan_p).lower()
        want_ssha = fc.sha256_file(self.SNAP).lower()

        # Build a mismatched-SHA copy of the plan and a corrupt post-burn snapshot (triggers verify rc=3)
        wrong_plan_p = os.path.join(self.home, "med5-other-plan.json")
        with open(plan_p, "rb") as fh:
            raw_plan = fh.read()
        with open(wrong_plan_p, "wb") as fh:
            fh.write(raw_plan + b"\n\n")

        with open(self.SNAP, encoding="utf-8") as fh:
            bad_after = json.load(fh)
        # Flip an unrelated row so vb.cmd_verify fails with RC_FAULT (3) on a cold DSOV=1 snapshot
        bad_after["rows"][300] = "0xdeadbeef"
        bad_after_p = os.path.join(self.home, "med5-bad-after.json")
        with open(bad_after_p, "w", encoding="utf-8") as fh:
            json.dump(bad_after, fh)

        env, _bdir = self._make_fake_ssh_scp(rdir)
        bid_file = os.path.join(self.home, "med5-bid.txt")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID_FILE": bid_file}):
            set_bid("bid-m5-1")
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 0)

            vr = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertIsNotNone(vr)
            self.assertEqual(vr.get("plan_path"), os.path.abspath(plan_p))
            self.assertEqual(vr.get("snapshot_path"), os.path.abspath(os.path.join(_pdir, "synth-snap.json")))
            self.assertEqual(vr.get("plan_sha256"), want_psha)
            self.assertEqual(vr.get("snapshot_sha256"), want_ssha)
            self.assertTrue(str(vr.get("ts") or "").endswith("Z"))

            cp.record_cold_cycle(cimp_mod, "default", "bid-m5-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            set_bid("bid-m5-2")

            # 1. cimp plan refuses writing/locking a plan while verify_required is owed (but --inspect-only is allowed)
            buf_pl = io.StringIO()
            with redirect_stdout(buf_pl):
                rc_pl = cimp_mod.main(["plan", self.SNAP, "--card", "x", "--yes", "--out", os.path.join(self.home, "blocked.json")])
            self.assertEqual(rc_pl, 1)
            self.assertIn("cold verify owed", buf_pl.getvalue())
            self.assertFalse(os.path.exists(os.path.join(self.home, "blocked.json")))

            buf_ins = io.StringIO()
            with redirect_stdout(buf_ins):
                rc_ins = cimp_mod.main(["plan", self.SNAP, "--inspect-only"])
            self.assertEqual(rc_ins, 0)

            # 2. cmd_verify refuses mismatched --plan and names the exact burned plan file
            a_mis = cb.build_parser().parse_args(["verify", "--card", "x", "--plan", wrong_plan_p, "--after", self.SNAP])
            a_mis.profile = "default"
            buf_mis = io.StringIO()
            with redirect_stdout(buf_mis):
                self.assertEqual(cb.cmd_verify(cimp_mod, a_mis), vb.RC_REFUSED)
            self.assertIn(os.path.abspath(plan_p), buf_mis.getvalue())

            # 3. Clear card profile plan_files so cmd_verify MUST default to vr["plan_path"] / vr["snapshot_path"],
            #    and failing verify --capture rc=3 persists last_verify_* via record_verify_attempt
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["cards"]["x"]["plan_files"] = ""
            cfg["profiles"]["default"]["cards"]["x"]["die_dump"] = ""
            cimp_mod.save_file(cfg)

            a_cap = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_cap.profile = "default"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=bad_after_p):
                rc_fail = cb.cmd_verify(cimp_mod, a_cap)
            self.assertEqual(rc_fail, vb.RC_FAULT)
            bs_after = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs_after.get("last_verify_rc"), vb.RC_FAULT)
            self.assertEqual(bs_after.get("last_verify_boot_id"), "bid-m5-2")
            self.assertEqual(bs_after.get("last_verify_dsov"), 1)
            self.assertTrue(str(bs_after.get("last_verify_ts") or "").endswith("Z"))
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

    def test_utc_timestamps_termios_restore_and_watch_log_hold_note(self):
        import termios
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        self._register_card()

        # 1. UTC ISO-8601 timestamps ending with Z across burnstate + journal
        with self._patched_env({}):
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-u1", "burn")
            bs_out = cp.record_burn_outcome(cimp_mod, "default", "x", "bid-u1", 3)
            self.assertTrue(bs_out["ts"].endswith("Z"))
            self.assertTrue(bs_out["verify_required"]["ts"].endswith("Z"))
            cp.record_cold_cycle(cimp_mod, "default", "bid-u2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            rec = cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-u2", dsov=1, card_label="x")
            self.assertTrue(rec["last_verify_ts"].endswith("Z"))
            ok_ab, _ = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab)
            susp = cp.get_suspect(cimp_mod, "default", "x")
            self.assertTrue(susp["ts"].endswith("Z"))
            ok_ak, _ = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ak)
            with open(cp.burnstate_journal_path(cimp_mod, "default"), encoding="utf-8") as fh:
                for ln in fh:
                    if ln.strip():
                        self.assertTrue(json.loads(ln)["ts"].endswith("Z"))

        # 2. _preserve_tty_termios saves & restores via tcsetattr(TCSADRAIN) even on exception
        sentinel = ["saved-termios-attrs"]
        restored = []
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sys.stdin, "fileno", return_value=99), \
             mock.patch.object(termios, "tcgetattr", return_value=sentinel) as m_get, \
             mock.patch.object(termios, "tcsetattr", side_effect=lambda fd, when, attrs: restored.append((fd, when, attrs))):
            with self.assertRaises(RuntimeError):
                with cb._preserve_tty_termios():
                    raise RuntimeError("simulated ssh failure")
        m_get.assert_called_once_with(99)
        self.assertEqual(restored, [(99, termios.TCSADRAIN, sentinel)])

        # 3. watch --live-temp --log prints "not polled during HOLD" when suppressed during HOLD
        S_hold = {
            "phase": ("HOLD", "GOLDILOCKS HOLD"),
            "shots": [],
            "temp": 400,
            "temp_age": 5.0,
            "temp_source": "log",
            "temp_stale": True,
            "live_temp_on": True,
            "live_temp_note": "not polled during HOLD",
            "tmin_c": 39.5,
            "tstart_c": 40.6,
            "tmax_c": 41.8,
        }
        line_hold = cimp_mod.log_line(S_hold)
        self.assertIn("not polled during HOLD", line_hold)
        S_off = dict(S_hold, live_temp_on=False, live_temp_note=None)
        self.assertNotIn("not polled during HOLD", cimp_mod.log_line(S_off))

    def test_hermetic_config_path_stays_inside_temp_dir(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        cfg_p = os.path.abspath(cimp_mod.config_path())
        self.assertTrue(cfg_p.startswith(os.path.abspath(self.tmp) + os.sep), cfg_p)

    def test_canonical_bench_identity_port_jump_ipv6_mac_and_conflict(self):
        import io
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        # Unit checks on _canon_host_port, _canon_jump_host, _canon_mac
        self.assertEqual(cp._canon_host_port("root@BENCH.EXAMPLE.LAN."), ("bench.example.lan", 22))
        self.assertEqual(cp._canon_host_port("root@[2001:0db8:0000:0000:0000:0000:0000:0001]:2222"), ("2001:db8::1", 2222))
        self.assertEqual(cp._canon_host_port("2001:0db8::0001"), ("2001:db8::1", 22))
        self.assertEqual(cp._canon_host_port("198.051.100.010:2201"), ("198.51.100.10", 2201))
        self.assertEqual(cp._canon_jump_host("admin@JumpA.Local.,root@[2001:0db8::1]:2222"), "jumpa.local:22,[2001:db8::1]:2222")
        self.assertEqual(cp._canon_mac("00-00-5E-DD-EE-FF"), "00:00:5e:dd:ee:ff")

        self._register_card()
        with self._patched_env({}):
            cfg_data = cimp_mod.load_file()
            base = dict(cfg_data["profiles"]["default"])
            base.pop("ipmi_host", None)
            base.pop("bench_mac", None)
            base.pop("wol_mac", None)
            base.pop("jump_host", None)

            # 1. Explicit (bench_id, mac_set) identity: distinct MACs stay distinct even on same host/IP/IPMI;
            #    matching MAC (bench_mac or wol_mac) or matching bench_id shares burnstate across IP moves!
            cfg_data["profiles"].update({
                "b_a": dict(base, bench_host="198.51.100.5", bench_port=22, bench_mac="00:00:5e:dd:ee:01", card="x"),
                "b_a_moved": dict(base, bench_host="198.51.100.32", bench_port=2222, wol_mac="00:00:5E:DD:EE:01", card="x"),
                "b_other_same_ip": dict(base, bench_host="198.51.100.5", bench_port=22, bench_mac="00:00:5e:dd:ee:02", card="x"),
                "id_one": dict(base, bench_host="2001:0db8:0000:0000:0000:0000:0000:0001", bench_id="bench-id-1", card="x"),
                "id_two": dict(base, bench_host="2001:db8::1", bench_id="bench-id-1", card="x"),
                "id_other": dict(base, bench_host="2001:db8::1", bench_id="bench-id-2", card="x"),
            })
            cimp_mod.save_file(cfg_data)

            cp.mark_boot_armed(cimp_mod, "b_a", "x", "bid-mac", "burn", plan_sha256="44" * 32)
            ok_mn, msg_mn = cp.check_verify_not_owed(cimp_mod, "b_a_moved", "x")
            self.assertFalse(ok_mn)
            self.assertIn("b_a", msg_mn)
            self.assertTrue(cp.check_verify_not_owed(cimp_mod, "b_other_same_ip", "x")[0])
            self.assertEqual(cp.load_burnstate(cimp_mod, "b_other_same_ip"), {})

            cp.mark_boot_armed(cimp_mod, "id_one", "x", "bid-v6", "burn", plan_sha256="33" * 32)
            ok_id, msg_id = cp.check_verify_not_owed(cimp_mod, "id_two", "x")
            self.assertFalse(ok_id)
            self.assertIn("id_one", msg_id)
            # id_one's record carries only a bench_id (no NIC MAC stamp): every OTHER profile fails closed on it
            # until id_one passes a live gate on its own bench, which stamps it with the live NICs.
            ok_io, msg_io = cp.check_verify_not_owed(cimp_mod, "id_other", "x")
            self.assertFalse(ok_io)
            self.assertIn("id_one", msg_io)
            self.assertIn("no NIC MAC stamp", msg_io)
            stamped_io = cp.stamp_own_unstamped_records(cimp_mod, "id_one", ["00:00:5e:00:66:01"])
            self.assertTrue(stamped_io)
            self.assertTrue(cp.check_verify_not_owed(cimp_mod, "id_other", "x")[0])

            # 2. Identity conflicts fail closed naming BOTH profiles:
            #    (a) different bench_id sharing NIC MAC
            #    (b) same bench_id with disjoint non-empty mac_set (cloned image)
            cfg_c = cimp_mod.load_file()
            cfg_c["profiles"]["conf_mac_a"] = dict(base, bench_host="198.51.100.41", bench_id="bench-ca", bench_mac="00:00:5e:dd:ee:11", card="x")
            cfg_c["profiles"]["conf_mac_b"] = dict(base, bench_host="198.51.100.42", bench_id="bench-cb", wol_mac="00:00:5e:dd:ee:11", card="x")
            cfg_c["profiles"]["conf_id_a"] = dict(base, bench_host="198.51.100.51", bench_id="bench-cloned", bench_mac="00:00:5e:dd:ee:51", card="x")
            cfg_c["profiles"]["conf_id_b"] = dict(base, bench_host="198.51.100.52", bench_id="bench-cloned", bench_mac="00:00:5e:dd:ee:52", card="x")
            cimp_mod.save_file(cfg_c)

            for p1, p2 in (("conf_mac_a", "conf_mac_b"), ("conf_id_a", "conf_id_b")):
                with self.subTest(conflict=(p1, p2)):
                    ok_v, msg_v = cp.check_verify_not_owed(cimp_mod, p1, "x")
                    self.assertFalse(ok_v)
                    self.assertIn("conflict", msg_v.lower())
                    self.assertIn(p1, msg_v)
                    self.assertIn(p2, msg_v)
                    with self.assertRaises(cp.BenchIdentityConflictError) as cm_l:
                        cimp_mod.acquire_controller_lock(p1)
                    self.assertIn(p1, str(cm_l.exception))
                    self.assertIn(p2, str(cm_l.exception))
                    self.assertIn("burnstate rebind --profile " + p1, str(cm_l.exception))
                    with self.assertRaises(cp.BenchIdentityConflictError):
                        cimp_mod.controller_lock_busy(p1)
                    buf_sh = io.StringIO()
                    with redirect_stdout(buf_sh):
                        self.assertEqual(cimp_mod.main(["--profile", p1, "burnstate", "show"]), 0)
                    self.assertIn("conflict", buf_sh.getvalue().lower())
                    self.assertIn(p2, buf_sh.getvalue())

                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = p1
                    buf_a = io.StringIO()
                    with redirect_stdout(buf_a):
                        self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                    self.assertIn("conflict", buf_a.getvalue().lower())

    def test_union_of_verify_required_and_suspect_across_copies(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg_data = cimp_mod.load_file()
            base = dict(cfg_data["profiles"]["default"], bench_host="198.51.100.60", ipmi_host="198.51.100.61")
            cfg_data["profiles"]["prof_a"] = dict(base, card="cardA")
            cfg_data["profiles"]["prof_b"] = dict(base, card="cardB")
            cimp_mod.save_file(cfg_data)

            pa_path = cp.burnstate_path(cimp_mod, "prof_a")
            pb_path = cp.burnstate_path(cimp_mod, "prof_b")
            vr_a = {"rc": 3, "burn_boot_id": "bid-a", "plan_sha256": "aa" * 32, "snapshot_sha256": "11" * 32, "card": "cardA", "ts": "2026-01-01T00:00:00Z"}
            vr_b = {"rc": 3, "burn_boot_id": "bid-b", "plan_sha256": "bb" * 32, "snapshot_sha256": "22" * 32, "card": "cardB", "ts": "2026-01-01T00:00:01Z"}
            cp._write_private_bytes(pa_path, (json.dumps({"armed_boot_id": "", "cycled_boot_id": "bid-cyc", "verify_required": vr_a}) + "\n").encode("utf-8"), 0o600)
            cp._write_private_bytes(pb_path, (json.dumps({"armed_boot_id": "", "cycled_boot_id": "bid-cyc", "verify_required": vr_b}) + "\n").encode("utf-8"), 0o600)

            bs = cp.load_burnstate(cimp_mod, "prof_a")
            vrs = bs.get("verify_required_list") or []
            self.assertEqual(len(vrs), 2)
            self.assertEqual({v["card"] for v in vrs}, {"cardA", "cardB"})

            self.assertTrue(cp.clear_verify_required(cimp_mod, "prof_a", "cardA", 6, plan_sha256="aa" * 32, snapshot_sha256="11" * 32, after_boot_id="bid-cyc"))
            vr_left = cp.get_verify_required(cimp_mod, "prof_b", "cardB")
            self.assertIsNotNone(vr_left)
            self.assertEqual(vr_left["card"], "cardB")
            self.assertIsNotNone(cp.get_suspect(cimp_mod, "prof_b", "cardA"))

            self.assertTrue(cp.clear_verify_required(cimp_mod, "prof_b", "cardB", 6, plan_sha256="bb" * 32, snapshot_sha256="22" * 32, after_boot_id="bid-cyc"))
            self.assertIsNone(cp.get_verify_required(cimp_mod, "prof_a"))
            bs2 = cp.load_burnstate(cimp_mod, "prof_a")
            self.assertEqual({s["card"] for s in (bs2.get("suspect_list") or [])}, {"cardA", "cardB"})

            ok_a, _ = cp.ack_suspect(cimp_mod, "prof_a", "cardA", "SUSPECT", source="test")
            self.assertTrue(ok_a)
            self.assertFalse(cp.check_not_suspect(cimp_mod, "prof_a", "cardB")[0])
            self.assertEqual(cp.get_suspect(cimp_mod, "prof_b", "cardB")["card"], "cardB")

            ok_b, _ = cp.ack_suspect(cimp_mod, "prof_b", "cardB", "SUSPECT", source="test")
            self.assertTrue(ok_b)
            self.assertTrue(cp.check_not_suspect(cimp_mod, "prof_a")[0])
            self.assertTrue(cp.check_not_suspect(cimp_mod, "prof_b")[0])

    def test_bench_keyed_flock_and_cas_restore_never_wipes_concurrent_session(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg_data = cimp_mod.load_file()
            base = dict(cfg_data["profiles"]["default"])
            cfg_data["profiles"].update({
                "lock_a": dict(base, bench_host="198.51.100.70", bench_port=22, bench_mac="00:00:5e:dd:ee:70", wol_mac="", card="x"),
                "lock_b": dict(base, bench_host="198.51.100.71", bench_port=22, bench_mac="", wol_mac="00:00:5e:dd:ee:70", card="x"),
                "lock_other": dict(base, bench_host="198.51.100.70", bench_port=22, bench_mac="00:00:5e:dd:ee:71", wol_mac="", card="x"),
            })
            cimp_mod.save_file(cfg_data)

            fd_a = cimp_mod.acquire_controller_lock("lock_a")
            try:
                self.assertTrue(cimp_mod.controller_lock_busy("lock_b"))
                with self.assertRaises(SystemExit) as cm:
                    cimp_mod.acquire_controller_lock("lock_b")
                self.assertIn("lock busy", str(cm.exception))
                fd_o = cimp_mod.acquire_controller_lock("lock_other")
                os.close(fd_o)
            finally:
                os.close(fd_a)
            self.assertFalse(cimp_mod.controller_lock_busy("lock_b"))

            cp.mark_boot_armed(cimp_mod, "lock_a", "x", "bid-sess-a", "burn", plan_sha256="aa" * 32, write_token="tok-A")
            cp.mark_boot_armed(cimp_mod, "lock_b", "x", "bid-sess-b", "burn", plan_sha256="bb" * 32, write_token="tok-B")
            cp.record_burn_outcome(cimp_mod, "lock_b", "x", "bid-sess-b", 3, plan_sha256="bb" * 32)

            reverted = cb._restore_burnstate_after_lock_refusal(cimp_mod, "lock_a", "x", {}, write_token="tok-A")
            self.assertFalse(reverted)
            bs_live = cp.load_burnstate(cimp_mod, "lock_b", "x")
            self.assertEqual(bs_live.get("armed_boot_id"), "bid-sess-b")
            vr_b = cp.get_verify_required(cimp_mod, "lock_b", "x")
            self.assertIsNotNone(vr_b)
            self.assertEqual(vr_b.get("rc"), 3)
            self.assertEqual(vr_b.get("burn_boot_id"), "bid-sess-b")
            self.assertEqual(len(bs_live.get("verify_required_list") or []), 1)

            cp.clear_burnstate(cimp_mod, "lock_other")
            cp.mark_boot_armed(cimp_mod, "lock_other", "x", "bid-o1", "burn", write_token="tok-O")
            self.assertTrue(cb._restore_burnstate_after_lock_refusal(cimp_mod, "lock_other", "x", {}, write_token="tok-O"))
            self.assertEqual(cp.load_burnstate(cimp_mod, "lock_other"), {})

    def test_sibling_legacy_burnstate_salvaged_and_unlinked_and_corrupt_path_named(self):
        import io
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg_data = cimp_mod.load_file()
            base = dict(cfg_data["profiles"]["default"], bench_host="198.51.100.80", ipmi_host="198.51.100.81")
            cfg_data["profiles"]["sib_a"] = dict(base, card="x")
            cfg_data["profiles"]["sib_b"] = dict(base, card="x")
            cimp_mod.save_file(cfg_data)

            sib_b_dir = cimp_mod.profile_dir("sib_b")
            os.makedirs(sib_b_dir, mode=0o700, exist_ok=True)
            sib_legacy_valid = os.path.join(sib_b_dir, "oldcard-burnstate.json")
            sib_legacy_corrupt = os.path.join(sib_b_dir, "broken-burnstate.json")
            legacy_vr = {"rc": 3, "burn_boot_id": "bid-sib-0", "plan_sha256": "cc" * 32, "snapshot_sha256": "dd" * 32, "card": "x", "ts": "2026-01-01T00:00:00Z"}
            cp._write_private_bytes(sib_legacy_valid, (json.dumps({"armed_boot_id": "bid-sib-0", "reason": "burn", "verify_required": legacy_vr}) + "\n").encode("utf-8"), 0o600)
            with open(sib_legacy_corrupt, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-sibling")

            ok_v, msg_v = cp.check_verify_not_owed(cimp_mod, "sib_a", "x")
            self.assertFalse(ok_v)
            self.assertIn(sib_legacy_corrupt, msg_v)
            buf_sh = io.StringIO()
            with redirect_stdout(buf_sh):
                self.assertEqual(cimp_mod.main(["--profile", "sib_a", "burnstate", "show"]), 0)
            self.assertIn(sib_legacy_corrupt, buf_sh.getvalue())

            cp.record_cold_cycle(cimp_mod, "sib_a", "bid-sib-2", cycled_live_macs=_cyc_macs(cimp_mod, "sib_a"))
            self.assertFalse(os.path.exists(sib_legacy_valid))
            self.assertFalse(os.path.exists(sib_legacy_corrupt))
            vr_after = cp.get_verify_required(cimp_mod, "sib_a", "x")
            self.assertIsNotNone(vr_after)
            self.assertEqual(vr_after["burn_boot_id"], "bid-sib-0")
            self.assertEqual(vr_after["plan_sha256"], "cc" * 32)

    def test_missing_or_drifted_burned_plan_still_captures_and_unlocks_resolve(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        _pdir, plan_p, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)
        bid_file = os.path.join(self.home, "missing-plan-bid.txt")

        def set_bid(val):
            with open(bid_file, "w") as fh:
                fh.write(val + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID_FILE": bid_file}):
            set_bid("bid-mp-1")
            a_run = cb.build_parser().parse_args(["run", "--card", "x", "--sync-plan"])
            a_run.profile = "default"
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), 0)

            cp.record_cold_cycle(cimp_mod, "default", "bid-mp-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            set_bid("bid-mp-2")

            os.unlink(plan_p)
            captured = []

            def _fake_capture(*args, **kwargs):
                captured.append(True)
                return self.SNAP

            a_cap = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_cap.profile = "default"
            buf_v = io.StringIO()
            with redirect_stdout(buf_v), mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_capture):
                rc_v = cb.cmd_verify(cimp_mod, a_cap)
            self.assertEqual(rc_v, vb.RC_REFUSED)
            self.assertEqual(len(captured), 1)
            self.assertIn("plan_remote", buf_v.getvalue())
            self.assertIn("x-plan.json", buf_v.getvalue())
            self.assertNotIn("/burn", buf_v.getvalue())
            self.assertIn("./cimp burn resolve --card x", buf_v.getvalue())
            self.assertIn("ABANDON x", buf_v.getvalue())

            bs = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(bs.get("last_verify_rc"), 1)
            self.assertEqual(bs.get("last_verify_dsov"), 1)
            self.assertEqual(bs.get("last_verify_boot_id"), "bid-mp-2")
            self.assertIn("burned pair unavailable", bs.get("last_verify_detail", ""))

            buf_res = _tty_buf()
            with redirect_stdout(buf_res), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="ABANDON x"):
                self.assertEqual(cimp_mod.main(["burn", "resolve", "--card", "x"]), 0, buf_res.getvalue())
            self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
            self.assertIsNotNone(cp.get_suspect(cimp_mod, "default", "x"))

    def test_burnstate_isolated_sources_core_gates_dsov0_abandon_card_and_tcflush(self):
        import io
        import shutil
        import termios
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        _pdir, _plan_p, rdir = self._register_card()
        env, _bdir = self._make_fake_ssh_scp(rdir)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"PATH": env["PATH"], "FAKE_BOOT_ID": "bid-iso-2"}):
            cfg_data = cimp_mod.load_file()
            base = dict(cfg_data["profiles"]["default"], bench_host="198.51.100.90", ipmi_host="")
            cfg_data["profiles"]["iso_a"] = dict(base, card="x")
            cfg_data["profiles"]["iso_b"] = dict(base, card="x")
            cimp_mod.save_file(cfg_data)

            # 1. Shared bench-state/ read works ALONE (no sibling profile dir exists)
            cp.mark_boot_armed(cimp_mod, "iso_a", "x", "bid-iso-1", "burn", plan_sha256="11" * 32)
            shutil.rmtree(cimp_mod.profile_dir("iso_a"))
            self.assertFalse(os.path.exists(cimp_mod.profile_dir("iso_a")))
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "iso_b", "x")[0])

            # 2. Sibling profile scan works ALONE (no shared bench-state/ file exists)
            cp.clear_burnstate(cimp_mod, "iso_b")
            bstate_dir = cp._bench_state_dir(cimp_mod, "iso_b")
            if bstate_dir and os.path.isdir(bstate_dir):
                shutil.rmtree(bstate_dir)
            pa_path = cp.burnstate_path(cimp_mod, "iso_a")
            cp._write_private_bytes(
                pa_path,
                (json.dumps({"armed_boot_id": "bid-sib-only", "reason": "burn", "verify_required": {"rc": 3, "burn_boot_id": "bid-sib-only", "card": "x", "ts": "2026-01-01T00:00:00Z"}}) + "\n").encode("utf-8"),
                0o600,
            )
            self.assertFalse(os.path.exists(bstate_dir))
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "iso_b", "x")[0])

            # 3. Direct core abandon_verify_required armed gate + cold-cycle gate
            ok_arm, msg_arm = cp.abandon_verify_required(cimp_mod, "iso_b", "x", "ABANDON x", last_verify_rc=3, last_verify_boot_id="bid-iso-2", last_verify_dsov=1)
            self.assertFalse(ok_arm)
            self.assertIn("still armed", msg_arm)

            cp.clear_burnstate(cimp_mod, "iso_b")
            cp._write_private_bytes(
                cp.burnstate_path(cimp_mod, "iso_b"),
                (json.dumps({"armed_boot_id": "", "cycled_boot_id": "", "verify_required": {"rc": 3, "burn_boot_id": "bid-nocyc", "card": "x", "ts": "2026-01-01T00:00:00Z"}}) + "\n").encode("utf-8"),
                0o600,
            )
            ok_nc, msg_nc = cp.abandon_verify_required(cimp_mod, "iso_b", "x", "ABANDON x", last_verify_rc=3, last_verify_boot_id="bid-iso-2", last_verify_dsov=1)
            self.assertFalse(ok_nc)
            self.assertIn("no verified cold cycle", msg_nc)

            # 4. Direct core ack_suspect verify-owed gate
            cp.record_cold_cycle(cimp_mod, "iso_b", "bid-iso-2", cycled_live_macs=_cyc_macs(cimp_mod, "iso_b"))
            ok_ack_v, msg_ack_v = cp.ack_suspect(cimp_mod, "iso_b", "x", "SUSPECT")
            self.assertFalse(ok_ack_v)
            self.assertIn("verify_required is still active", msg_ack_v)

            # 5. ABANDON wrong --card label refused when vr["card"] is set (both core and CLI)
            ok_wc, msg_wc = cp.abandon_verify_required(cimp_mod, "iso_b", "wrongcard", "ABANDON wrongcard", last_verify_rc=3, last_verify_boot_id="bid-iso-2", last_verify_dsov=1)
            self.assertFalse(ok_wc)
            self.assertIn("does not match verify_required card", msg_wc)
            buf_wc = _tty_buf()
            with redirect_stdout(buf_wc), mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cimp_mod.main(["--profile", "iso_b", "burn", "resolve", "--card", "wrongcard"]), 1)
            self.assertIn("does not match verify_required card", buf_wc.getvalue())

            # 6. cmd_verify --capture with DSOV=0 records last_verify_dsov == 0 and does NOT unlock abandon
            with open(self.SNAP, encoding="utf-8") as fh:
                dsov0_snap = json.load(fh)
            dsov0_snap["regs"]["DSOV"] = "0x00000000"
            dsov0_p = os.path.join(self.home, "dsov0-after.json")
            with open(dsov0_p, "w", encoding="utf-8") as fh:
                json.dump(dsov0_snap, fh)

            a_v = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
            a_v.profile = "iso_b"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cp, "capture_cold_snapshot", return_value=dsov0_p):
                rc_d0 = cb.cmd_verify(cimp_mod, a_v)
            self.assertNotEqual(rc_d0, vb.RC_OK)
            bs_d0 = cp.load_burnstate(cimp_mod, "iso_b", "x")
            self.assertEqual(bs_d0.get("last_verify_dsov"), 0)
            ok_d0, msg_d0 = cp.abandon_verify_required(cimp_mod, "iso_b", "x", "ABANDON x")
            self.assertFalse(ok_d0)
            self.assertIn("DSOV=1", msg_d0)

            # 7. tcflush called right before input() in clear-verify / resolve and ack-suspect
            cp.record_verify_attempt(cimp_mod, "iso_b", verify_rc=3, after_boot_id="bid-iso-2", dsov=1, card_label="x")
            flushes = []
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=77), \
                 mock.patch.object(termios, "tcflush", side_effect=lambda fd, q: flushes.append((fd, q))), \
                 mock.patch("builtins.input", return_value="ABANDON x"):
                self.assertEqual(cimp_mod.main(["--profile", "iso_b", "burn", "resolve", "--card", "x"]), 0)
            self.assertEqual(flushes, [(77, termios.TCIFLUSH)])

            flushes.clear()
            with redirect_stdout(_tty_buf()), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=77), \
                 mock.patch.object(termios, "tcflush", side_effect=lambda fd, q: flushes.append((fd, q))), \
                 mock.patch("builtins.input", return_value="SUSPECT"):
                self.assertEqual(cimp_mod.main(["--profile", "iso_b", "burnstate", "ack-suspect", "--card", "x"]), 0)
            self.assertEqual(flushes, [(77, termios.TCIFLUSH)])

    def test_pending_abandon_requires_cold_verify_and_blocks_reusing_abandoned_plan(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        self._register_card()
        pdir = os.path.join(self.home, "plans-replan")
        os.makedirs(pdir, exist_ok=True)
        plan_p = os.path.join(pdir, "x-plan.json")
        rc_p, out_p = run(["plan", self.SNAP, "--card", "x", "--yes", "--outdir", pdir, "--out", plan_p, "--register"], self.home)
        self.assertEqual(rc_p, 0, out_p)
        psha = fc.sha256_file(plan_p)
        ssha = fc.sha256_file(self.SNAP)

        def _forbid(*_a, **_k):
            raise AssertionError("abandoned plan/snapshot must be refused before lock/SSH")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({}):
            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-ab-1", "burn",
                plan_sha256=psha, snapshot_sha256=ssha,
                plan_path=plan_p, snapshot_path=self.SNAP,
                write_token="sess-ab-1", wrapper_pid=42424,
            )
            vr = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertEqual(vr.get("rc"), "pending")
            self.assertEqual(vr.get("wrapper_pid"), 42424)
            self.assertEqual(vr.get("session_id"), "sess-ab-1")

            cp.record_cold_cycle(cimp_mod, "default", "bid-ab-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))

            # Pending burn with burned pair MUST refuse ABANDON before a recorded cold DSOV=1 verify attempt
            ok_no_v, msg_no_v = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertFalse(ok_no_v)
            self.assertIn("DSOV=1", msg_no_v)

            # After one cold DSOV=1 verify attempt (even capture/missing-pair rc=1), ABANDON succeeds
            cp.record_verify_attempt(
                cimp_mod, "default", verify_rc=vb.RC_REFUSED, after_boot_id="bid-ab-2",
                dsov=1, card_label="x", detail="burned pair unavailable",
            )
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab, msg_ab)

            # Acknowledge SUSPECT: suspect clears, but replan_required survives
            ok_ack, msg_ack = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ack, msg_ack)
            self.assertTrue(cp.check_not_suspect(cimp_mod, "default", "x")[0])

            # Direct check_plan_not_abandoned (and cimp_burn re-export) refuses abandoned plan or snapshot
            ok_rp_p, msg_rp_p = cb.check_plan_not_abandoned(cimp_mod, "default", plan_sha256=psha)
            self.assertFalse(ok_rp_p)
            self.assertIn("abandoned without a verified cold match", msg_rp_p)
            ok_rp_s, _ = cp.check_plan_not_abandoned(cimp_mod, "default", snapshot_sha256=ssha)
            self.assertFalse(ok_rp_s)

            # Both cmd_arm_check and cmd_run refuse reusing the abandoned plan before lock/SSH
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("abandoned without a verified cold match", buf_arm.getvalue())

            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "default"
            buf_run = _tty_buf()
            with redirect_stdout(buf_run), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
            self.assertIn("abandoned without a verified cold match", buf_run.getvalue())

            # Re-planning from the SAME abandoned snapshot is refused
            a_old = cp.build_parser().parse_args([self.SNAP, "--card", "x", "--yes", "--outdir", pdir])
            a_old.profile = "default"
            buf_old = io.StringIO()
            with redirect_stdout(buf_old):
                self.assertEqual(cp.run_plan(cimp_mod, a_old), 1)
            self.assertIn("abandoned without a verified cold match", buf_old.getvalue())

            # A timestamp-only / reformatted copy of the abandoned snapshot MUST STILL be refused
            with open(self.SNAP, encoding="utf-8") as fh:
                reformatted_obj = json.load(fh)
            reformatted_obj["utc"] = "2000-01-01T00:00:00Z"
            reformatted_snap = os.path.join(pdir, "reformatted-abandoned.json")
            with open(reformatted_snap, "w", encoding="utf-8") as fh:
                json.dump(reformatted_obj, fh, indent=4, sort_keys=False)
            a_refmt = cp.build_parser().parse_args([reformatted_snap, "--card", "x", "--yes", "--outdir", pdir])
            a_refmt.profile = "default"
            buf_refmt = io.StringIO()
            with redirect_stdout(buf_refmt):
                self.assertEqual(cp.run_plan(cimp_mod, a_refmt), 1)
            self.assertIn("abandoned without a verified cold match", buf_refmt.getvalue())

            # A genuinely fresh post-abandon cold capture on a brand-new boot (with updated fuse row) clears replan_required
            with open(plan_p, encoding="utf-8") as fh:
                ab_plan_loaded = fc.load_plan(json.load(fh))
            with open(self.SNAP, encoding="utf-8") as fh:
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
            fresh_snap = os.path.join(pdir, "fresh-cold.json")
            with open(fresh_snap, "w", encoding="utf-8") as fh:
                json.dump(fresh_obj, fh)
            cp.record_fresh_cold_capture(
                cimp_mod, "default", snap_path=fresh_snap, boot_id="bid-ab-3", dsov=1, card_label="x",
            )
            fresh_plan = os.path.join(pdir, "fresh-plan.json")
            a_new = cp.build_parser().parse_args([
                fresh_snap, "--card", "x", "--yes", "--outdir", pdir, "--out", fresh_plan, "--register",
            ])
            a_new.profile = "default"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cp.run_plan(cimp_mod, a_new), 0)
            new_psha = fc.sha256_file(fresh_plan)
            new_ssha = fc.sha256_file(fresh_snap)
            self.assertTrue(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=new_psha, snapshot_sha256=new_ssha, snapshot_path=fresh_snap, card_label="x",
            )[0])
            # Retired abandoned plan SHA stays PERMANENTLY refused even after fresh replan succeeded
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", plan_sha256=psha)[0])

            # Corrupt burnstate with NO burned pair still allows ABANDON right after cold cycle without [V]
            cp.clear_burnstate(cimp_mod, "default")
            bs_p = cp.burnstate_path(cimp_mod, "default", "x")
            os.makedirs(os.path.dirname(bs_p), mode=0o700, exist_ok=True)
            with open(bs_p, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-json")
            cp.record_cold_cycle(cimp_mod, "default", "bid-cor-2", card_label="x", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            ok_cor, msg_cor = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_cor, msg_cor)

    def test_suspect_ack_boot_id_tracking_and_journal_tty_tmux_screen_audit(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({"TMUX": "/tmp/tmux-0/default,123,0", "STY": "456.pts-1.host"}):
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-ack-1", "burn")
            cp.record_burn_outcome(cimp_mod, "default", "x", "bid-ack-1", 3)
            cp.record_cold_cycle(cimp_mod, "default", "bid-ack-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-ack-2", dsov=1, card_label="x")
            self.assertFalse(cb.is_burn_suspect_acked(cimp_mod, "default", "bid-ack-1"))

            with mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=11), \
                 mock.patch.object(os, "ttyname", return_value="/dev/pts/7"):
                ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
                self.assertTrue(ok_ab, msg_ab)
                ok_ak, msg_ak = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
                self.assertTrue(ok_ak, msg_ak)

            self.assertTrue(cp.is_burn_suspect_acked(cimp_mod, "default", "bid-ack-1"))
            self.assertTrue(cb.is_burn_suspect_acked(cimp_mod, "default", "bid-ack-1"))
            self.assertFalse(cp.is_burn_suspect_acked(cimp_mod, "default", "bid-other"))

            # Survives subsequent cold cycle
            cp.record_cold_cycle(cimp_mod, "default", "bid-ack-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertTrue(cp.is_burn_suspect_acked(cimp_mod, "default", "bid-ack-1"))

            # Journal lines include tty, tmux, and screen fields
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            with open(jpath, encoding="utf-8") as fh:
                entries = [json.loads(ln) for ln in fh if ln.strip()]
            events = {e["event"]: e for e in entries}
            self.assertIn("abandon_verify", events)
            self.assertIn("ack_suspect", events)
            for ev_name in ("abandon_verify", "ack_suspect"):
                ev = events[ev_name]
                self.assertEqual(ev.get("tty"), "/dev/pts/7", ev_name)
                self.assertIs(ev.get("tmux"), True, ev_name)
                self.assertIs(ev.get("screen"), True, ev_name)

    def test_cycle_lock_busy_pending_burn_prints_stop_prompt_hint(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-cycp-1", "burn")
            a = argparse.Namespace(profile="default", yes=True, offwait=None)

            # 1. cycle.sh exits rc=10 ("bench burn lock busy") while verify_required is pending
            def _fake_subproc_rc10(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, 10, stdout="", stderr="")

            buf10 = io.StringIO()
            _fake_id_10 = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [], "live_macs": ["00:00:5e:00:00:01"], "err": ""}
            with redirect_stdout(buf10), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cp, "read_remote_bench_identity", return_value=_fake_id_10), \
                 mock.patch.object(cp, "read_bench_boot_id", return_value="bid-cycp-1"), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_subproc_rc10):
                self.assertEqual(cimp_mod.cmd_cycle(a), 1)
            self.assertIn("waiting at a GO prompt: answer STOP in that terminal", buf10.getvalue())

            # 2. Pre-cycle bench lock probe busy while verify_required is pending also prints the hint
            def _fake_probe_busy(cmd, *args, **kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

            buf_lp = io.StringIO()
            with redirect_stdout(buf_lp), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_probe_busy):
                self.assertEqual(cimp_mod.cmd_cycle(a), 1)
            self.assertIn("waiting at a GO prompt: answer STOP in that terminal", buf_lp.getvalue())

    def test_burn_verify_capture_defaults_into_profile_plans_and_gitignore(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        self._register_card()
        pdir = os.path.join(self.home, "plans-vdef")
        os.makedirs(pdir, exist_ok=True)
        plan_p = os.path.join(pdir, "x-plan.json")
        rc_p, out_p = run(["plan", self.SNAP, "--card", "x", "--yes", "--outdir", pdir, "--out", plan_p, "--register"], self.home)
        self.assertEqual(rc_p, 0, out_p)

        empty_cwd = os.path.join(self.home, "clean-cwd")
        os.makedirs(empty_cwd, exist_ok=True)
        seen_calls = []

        def _fake_capture(cm, prof, eff, cards, card_label="", bdf="", label="", out_path="", outdir=".", ext=False):
            seen_calls.append({"out_path": out_path, "outdir": outdir, "ext": ext})
            dst = out_path or os.path.join(outdir, "20000101T000000-post-burn.json")
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            with open(self.SNAP, "rb") as rf, open(dst, "wb") as wf:
                wf.write(rf.read())
            return dst

        orig_cwd = os.getcwd()
        with self._patched_env({}):
            try:
                os.chdir(empty_cwd)
                a = cb.build_parser().parse_args(["verify", "--card", "x", "--capture"])
                a.profile = "default"
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                     mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_capture), \
                     mock.patch.object(vb, "cmd_verify", return_value=vb.RC_PARTIAL):
                    self.assertEqual(cb.cmd_verify(cimp_mod, a), vb.RC_PARTIAL)
            finally:
                os.chdir(orig_cwd)

            want_dir = os.path.join(cimp_mod.profile_dir("default"), "plans")
            self.assertEqual(len(seen_calls), 1)
            self.assertEqual(seen_calls[0]["out_path"], "")
            self.assertEqual(os.path.abspath(seen_calls[0]["outdir"]), os.path.abspath(want_dir))
            self.assertEqual(os.listdir(empty_cwd), [])
            self.assertTrue(os.path.isfile(os.path.join(want_dir, "20000101T000000-post-burn.json")))

            # Explicit --out overrides default profile plans dir
            custom_out = os.path.join(self.home, "custom-post-burn.json")
            a2 = cb.build_parser().parse_args(["verify", "--card", "x", "--capture", "--out", custom_out])
            a2.profile = "default"
            with redirect_stdout(io.StringIO()), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cp, "capture_cold_snapshot", side_effect=_fake_capture), \
                 mock.patch.object(vb, "cmd_verify", return_value=vb.RC_PARTIAL):
                self.assertEqual(cb.cmd_verify(cimp_mod, a2), vb.RC_PARTIAL)
            self.assertEqual(seen_calls[1]["out_path"], custom_out)

        with open(os.path.join(REPO, ".gitignore"), encoding="utf-8") as fh:
            gi_lines = [ln.strip() for ln in fh]
        self.assertIn("*-post-burn.json", gi_lines)

    def test_bench_identity_moves_without_false_conflicts_and_rebind_recovery(self):
        import hashlib
        import io
        import termios
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({}):
            base = dict(cimp_mod.load_file()["profiles"]["default"])
            bstate_dir = cp._bench_state_dir(cimp_mod, "default")

            # 0. Legacy non-owing bench-state files (host-*.json / ep-*.json) with different bench_id/bench_mac are DISTINCT, never conflict
            os.makedirs(bstate_dir, mode=0o700, exist_ok=True)
            legacy_clean = {
                "armed_boot_id": "",
                "cycled_boot_id": "bid-old-clean",
                "bench_host": "198.51.100.70",
                "bench_mac": "00:00:5e:dd:ee:99",
                "bench_id": "legacy-other-bench",
                "ipmi_host": "198.51.100.71:623",
                "source_profile": "stale_old",
            }
            cp._write_private_bytes(
                os.path.join(bstate_dir, "host-legacyclean000000000000.json"),
                (json.dumps(legacy_clean) + "\n").encode("utf-8"),
                0o600,
            )
            cfg_data = cimp_mod.load_file()
            cfg_data["profiles"]["clean_move"] = dict(
                base, bench_host="198.51.100.70", bench_mac="00:00:5e:dd:ee:77",
                bench_id="bench-alpha", ipmi_host="198.51.100.72", card="x",
            )
            cimp_mod.save_file(cfg_data)
            self.assertEqual(cp.load_burnstate(cimp_mod, "clean_move"), {})
            self.assertFalse(cimp_mod.controller_lock_busy("clean_move"))

            # 1. DHCP IP swap, BMC DHCP move / hostname respelling, jump_host addition:
            #    BOTH without owed verify (no false conflict) AND with owed verify (owed verify enforced, no conflict!)
            for owed in (False, True):
                with self.subTest(owed=owed):
                    cp.clear_burnstate(cimp_mod, "clean_move")
                    cfg = cimp_mod.load_file()
                    cfg["profiles"]["clean_move"] = dict(
                        base, bench_host="198.51.100.80", bench_mac="00:00:5e:dd:ee:80",
                        ipmi_host="198.51.100.81", jump_host="", card="x",
                    )
                    cimp_mod.save_file(cfg)
                    if owed:
                        cp.mark_boot_armed(cimp_mod, "clean_move", "x", "bid-mv-1", "burn", plan_sha256="aa" * 32)
                        cp.record_cold_cycle(cimp_mod, "clean_move", "bid-mv-2", cycled_live_macs=_cyc_macs(cimp_mod, "clean_move"))
                    else:
                        cp.record_cold_cycle(cimp_mod, "clean_move", "bid-mv-clean", cycled_live_macs=_cyc_macs(cimp_mod, "clean_move"))

                    for label_case, changes in (
                        ("dhcp_swap", {"bench_host": "198.51.100.89"}),
                        ("bmc_dhcp_move", {"ipmi_host": "bmc-moved.example.invalid"}),
                        ("jump_host_add", {"jump_host": "jump.example.invalid:2222"}),
                    ):
                        with self.subTest(move=label_case, owed=owed):
                            cfg2 = cimp_mod.load_file()
                            cfg2["profiles"]["clean_move"].update(changes)
                            cimp_mod.save_file(cfg2)
                            bs_m = cp.load_burnstate(cimp_mod, "clean_move")
                            self.assertNotEqual(bs_m.get("armed_boot_id"), "__conflict__", bs_m)
                            self.assertFalse(cimp_mod.controller_lock_busy("clean_move"))
                            if owed:
                                self.assertFalse(cp.check_verify_not_owed(cimp_mod, "clean_move", "x")[0])
                            else:
                                self.assertTrue(cp.check_verify_not_owed(cimp_mod, "clean_move", "x")[0])
                            # Format 2 written with ONLY explicit (bench_id, mac_set) identity (zero endpoint leakage)
                            cp.record_cold_cycle(cimp_mod, "clean_move", "bid-mv-3", cycled_live_macs=_cyc_macs(cimp_mod, "clean_move"))
                            with open(cp.burnstate_path(cimp_mod, "clean_move"), encoding="utf-8") as fh:
                                raw_m = json.load(fh)
                            self.assertEqual(raw_m.get("burnstate_format"), 2)
                            self.assertEqual(raw_m.get("mac_set"), ["00:00:5e:dd:ee:80"])
                            self.assertNotIn("bench_host", raw_m)
                            self.assertNotIn("bench_endpoints", raw_m)

            # 2. MAC correction WITHOUT owed verify -> clean (distinct, no conflict)
            cp.clear_burnstate(cimp_mod, "clean_move")
            cfg = cimp_mod.load_file()
            cfg["profiles"]["clean_move"] = dict(
                base, bench_host="198.51.100.90", bench_mac="00:00:5e:dd:ee:90", ipmi_host="", jump_host="", card="x",
            )
            cimp_mod.save_file(cfg)
            cp.record_cold_cycle(cimp_mod, "clean_move", "bid-mac-clean", cycled_live_macs=_cyc_macs(cimp_mod, "clean_move"))
            cfg = cimp_mod.load_file()
            cfg["profiles"]["clean_move"]["bench_mac"] = "00:00:5e:dd:ee:91"
            cimp_mod.save_file(cfg)
            bs_mc_clean = cp.load_burnstate(cimp_mod, "clean_move")
            self.assertNotEqual(bs_mc_clean.get("armed_boot_id"), "__conflict__", bs_mc_clean)
            self.assertFalse(cimp_mod.controller_lock_busy("clean_move"))

            # 3. Same-MAC bench_id change WITH owed verify -> conflict -> owner-only TTY rebind unions everything
            cp.clear_burnstate(cimp_mod, "clean_move")
            cfg = cimp_mod.load_file()
            cfg["profiles"]["clean_move"] = dict(
                base, bench_host="198.51.100.95", bench_id="bench-rb-old", bench_mac="00:00:5e:dd:ee:95",
                ipmi_host="", jump_host="", card="x",
            )
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "clean_move", "x", "bid-rb-1", "burn", plan_sha256="bb" * 32, snapshot_sha256="cc" * 32)
            old_id_file = os.path.join(
                bstate_dir, "bench-%s.json" % hashlib.sha256(b"bench-rb-old").hexdigest()[:16],
            )
            self.assertTrue(os.path.isfile(old_id_file))

            # Operator changes bench_id on the SAME physical NIC MAC while burn is still armed + verify owed
            cfg = cimp_mod.load_file()
            cfg["profiles"]["clean_move"]["bench_id"] = "bench-rb-new"
            cimp_mod.save_file(cfg)
            bs_conf = cp.load_burnstate(cimp_mod, "clean_move")
            self.assertEqual(bs_conf.get("armed_boot_id"), "__conflict__")
            ok_v, msg_v = cp.check_verify_not_owed(cimp_mod, "clean_move", "x")
            self.assertFalse(ok_v)
            self.assertIn("./cimp burnstate rebind --profile clean_move", msg_v)
            with self.assertRaises(cp.BenchIdentityConflictError):
                cimp_mod.controller_lock_busy("clean_move")

            # Non-TTY rebind refused
            buf_nt = io.StringIO()
            with redirect_stdout(buf_nt):
                self.assertEqual(cimp_mod.main(["burnstate", "rebind", "--profile", "clean_move"]), 1)
            self.assertIn("TTY", buf_nt.getvalue())

            # Wrong/spaced token refused
            buf_bad = _tty_buf()
            with redirect_stdout(buf_bad), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="REBIND clean_move "):
                self.assertEqual(cimp_mod.main(["burnstate", "rebind", "--profile", "clean_move"]), 1)
            self.assertEqual(cp.load_burnstate(cimp_mod, "clean_move").get("armed_boot_id"), "__conflict__")

            # Exact REBIND clean_move with TTY flushes stdin, journals tty/tmux/screen, preserves armed+vr, unlinks old mirror
            flushes = []
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=88), \
                 mock.patch.object(termios, "tcflush", side_effect=lambda fd, q: flushes.append((fd, q))), \
                 mock.patch("builtins.input", return_value="REBIND clean_move"):
                self.assertEqual(cimp_mod.main(["burnstate", "rebind", "--profile", "clean_move"]), 0, buf_ok.getvalue())
            self.assertEqual(flushes, [(88, termios.TCIFLUSH)])
            self.assertFalse(os.path.exists(old_id_file))
            bs_after = cp.load_burnstate(cimp_mod, "clean_move")
            self.assertEqual(bs_after.get("armed_boot_id"), "bid-rb-1")
            self.assertEqual(bs_after.get("bench_id"), "bench-rb-new")
            self.assertEqual(bs_after.get("bench_mac"), "00:00:5e:dd:ee:95")
            self.assertEqual(bs_after.get("burnstate_format"), 2)
            self.assertEqual(len(bs_after.get("verify_required_list") or []), 1)
            with open(cp.burnstate_journal_path(cimp_mod, "clean_move"), encoding="utf-8") as fh:
                j_entries = [json.loads(ln) for ln in fh if ln.strip()]
            rb_ev = [e for e in j_entries if e.get("event") == "rebind_bench_identity"][-1]
            self.assertIn("tty", rb_ev)
            self.assertIn("tmux", rb_ev)
            self.assertIn("screen", rb_ev)

    def test_remote_bench_id_anchor_and_init_bench_id_cli(self):
        import argparse
        import hashlib
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        pdir, plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "fake-bench-id-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _bdir = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            # 0. Non-TTY --init-bench-id is REFUSED
            with self.assertRaises(SystemExit) as cm_nt:
                cimp_mod.main(["config", "--init-bench-id"])
            self.assertIn("TTY", str(cm_nt.exception))

            # 1. TTY cimp config --init-bench-id writes <bench_dir>/bench_id (0644) bound to NIC MACs and anchors profile
            def _confirm_init(prompt=""):
                return "INIT BENCH " + prompt.split("INIT BENCH ", 1)[1].split()[0]

            buf_init = _tty_buf()
            with redirect_stdout(buf_init), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=_confirm_init):
                self.assertEqual(cimp_mod.main(["config", "--init-bench-id"]), 0)
            bid_file = os.path.join(remote_bid_dir, "bench_id")
            self.assertTrue(os.path.isfile(bid_file))
            self.assertEqual(os.stat(bid_file).st_mode & 0o777, 0o644)
            with open(bid_file, encoding="utf-8") as fh:
                raw_anchor = fh.read().strip()
            created_id = raw_anchor.split()[0]
            self.assertTrue(created_id.startswith("bench-"))
            self.assertIn("00:00:5e:00:00:01", raw_anchor)
            eff_after, _, _ = cimp_mod.resolve("default")
            self.assertEqual(eff_after.get("bench_id"), created_id)
            self.assertEqual(eff_after.get("bench_id_anchored"), 1)

            # Re-running --init-bench-id keeps the exact existing ID
            buf_init2 = _tty_buf()
            with redirect_stdout(buf_init2), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=_confirm_init):
                self.assertEqual(cimp_mod.main(["config", "--init-bench-id"]), 0)
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip().split()[0], created_id)

            # 2. Seed verify_required under bench-<sha256(created_id)[:16]>.json via profile default
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-rid-1", "burn", plan_sha256="aa" * 32)
            cp.record_cold_cycle(cimp_mod, "default", "bid-rid-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            bstate_dir = cp._bench_state_dir(cimp_mod, "default")
            anchor_file = os.path.join(
                bstate_dir, "bench-%s.json" % hashlib.sha256(created_id.encode("utf-8")).hexdigest()[:16],
            )
            self.assertTrue(os.path.isfile(anchor_file))

            # 3. Profile with NO local bench_id (matching MAC) is REFUSED when bench reports remote anchor (naming remote ID!)
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["respelled"] = dict(
                cfg2["profiles"]["default"],
                bench_host="bench-alias.example.invalid",
                bench_id="",
                bench_id_anchored=0,
                bench_mac="00:00:5e:00:00:01",
                wol_mac="",
                ipmi_host="",
                jump_host="jump-alt.example.invalid",
                bench_dir=remote_bid_dir,
            )
            cimp_mod.save_file(cfg2)
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "respelled"
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm):
                rc_arm = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_arm, vb.RC_REFUSED)
            self.assertIn("cold verify owed", buf_arm.getvalue())

            # Clear burnstate: respelled STILL refused; 'default' already runs this anchored bench, so the refusal is
            # one profile per physical bench, never advice to pin the duplicate profile's bench_id.
            cp.clear_burnstate(cimp_mod, "default")
            buf_unpinned = io.StringIO()
            with redirect_stdout(buf_unpinned):
                rc_unpinned = cb.cmd_arm_check(cimp_mod, a_arm)
            self.assertEqual(rc_unpinned, vb.RC_REFUSED)
            self.assertIn("one profile per physical bench", buf_unpinned.getvalue())
            self.assertNotIn("pin it with", buf_unpinned.getvalue())

            hunt_plan_p = os.path.join(self.home, "hunt-rid.json")
            with open(hunt_plan_p, "w", encoding="utf-8") as fh:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)
            sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
            import goldilocks_hunt as gh
            a_h = argparse.Namespace(profile="respelled", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(gh, "main", side_effect=AssertionError("must refuse via remote bench_id")):
                    cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
            self.assertIn("one profile per physical bench", str(cm_h.exception))
            self.assertNotIn("pin it with", str(cm_h.exception))

            # 4. Explicit local bench_id mismatch against remote <bench_dir>/bench_id -> REFUSED naming BOTH IDs!
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["wrong_id"] = dict(
                cfg3["profiles"]["respelled"], bench_id="bench-wrong-999", bench_mac="",
            )
            cimp_mod.save_file(cfg3)
            a_mis = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_mis.profile = "wrong_id"
            buf_mis = io.StringIO()
            with redirect_stdout(buf_mis):
                rc_mis = cb.cmd_arm_check(cimp_mod, a_mis)
            self.assertEqual(rc_mis, vb.RC_REFUSED)
            self.assertIn("bench-wrong-999", buf_mis.getvalue())
            self.assertIn(created_id, buf_mis.getvalue())

            # 5. Default require_reach=True fails closed when SSH fails
            with mock.patch.object(cp.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 255, "", "refused")):
                ok_f2, msg_f2 = cp.check_remote_bench_id_gate(
                    cimp_mod, "wrong_id", "x", dict(os.environ), [],
                    {"bench_dir": remote_bid_dir, "bench_id": "bench-wrong-999"},
                )
            self.assertFalse(ok_f2)
            self.assertIn("could not read remote bench_id", msg_f2)

    def test_transitive_bench_equivalence_ssh_scheme_and_ipv4_mapped_ipv6(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        self._register_card()

        # 1. Canonicalizer & config validation strip ssh:// and trailing '/' and unwrap IPv4-mapped IPv6
        self.assertEqual(cp._canon_host_port("ssh://root@198.51.100.10:2222/"), ("198.51.100.10", 2222))
        self.assertEqual(cp._canon_host_port("SSH://bench.example.invalid."), ("bench.example.invalid", 22))
        self.assertEqual(cp._canon_host_port("::ffff:198.51.100.10"), ("198.51.100.10", 22))
        self.assertEqual(cp._canon_host_port("[::ffff:198.51.100.10]:2200"), ("198.51.100.10", 2200))
        self.assertEqual(cp._canon_jump_host("ssh://gw@[::ffff:198.51.100.2]:2222/"), "198.51.100.2:2222")
        self.assertEqual(cimp_mod.convert("bench_host", "ssh://bench.example.invalid/"), "bench.example.invalid")
        self.assertEqual(cimp_mod.convert("jump_host", "ssh://u@gw:22/"), "ssh://u@gw:22/")
        with self.assertRaises(ValueError):
            cimp_mod.convert("bench_host", "ssh://")

        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            # 2. Transitive chain strictly on (bench_id, mac_set): p1(bench_id) <-> bridge(bench_id+wol_mac) <-> p2(bench_mac)
            cfg["profiles"].update({
                "tr_p1": dict(base, bench_host="198.51.100.120", bench_id="bench-tr-1", bench_mac="", wol_mac="", ipmi_host="", card="x"),
                "tr_bridge": dict(base, bench_host="bench-tr.example.invalid", bench_id="bench-tr-1", bench_mac="", wol_mac="00:00:5E:DD:EE:C1", ipmi_host="", card="x"),
                "tr_p2": dict(base, bench_host="198.51.100.129", bench_id="", bench_mac="00:00:5e:dd:ee:c1", wol_mac="", ipmi_host="", card="x"),
                # Profile without bench_id or bench_mac/wol_mac for preflight warning check
                "host_unpinned": dict(base, bench_host="unpinned.example.invalid", bench_id="", bench_mac="", wol_mac="", card="x"),
            })
            cimp_mod.save_file(cfg)

            cp.mark_boot_armed(cimp_mod, "tr_p1", "x", "bid-tr-1", "burn", plan_sha256="aa" * 32)
            # tr_p2 (2 hops away via bench_id -> wol_mac -> bench_mac) MUST see armed + verify_required and share lock!
            self.assertEqual(cp.load_burnstate(cimp_mod, "tr_p2").get("armed_boot_id"), "bid-tr-1")
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "tr_p2", "x")[0])
            self.assertEqual(
                cp.controller_lock_path(cimp_mod, "tr_p1")[0],
                cp.controller_lock_path(cimp_mod, "tr_p2")[0],
            )
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "tr_p2"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)

            # tr_p1's bench_id-only record blocks every other profile until tr_p1 passes a live gate (stamping it)
            self.assertFalse(cp.check_unidentified_owed_records(cimp_mod, profile="host_unpinned")[0])
            self.assertTrue(cp.stamp_own_unstamped_records(cimp_mod, "tr_p1", ["00:00:5e:dd:ee:c1"]))
            self.assertTrue(cp.check_unidentified_owed_records(cimp_mod, profile="host_unpinned")[0])

            # Non-blocking preflight warning in run_checks and cimp plan for unpinned profile
            eff_u, _, cards_u = cimp_mod.resolve("host_unpinned")
            buf_chk = io.StringIO()
            with redirect_stdout(buf_chk), \
                 mock.patch.object(cimp_mod.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, "up pico py dir nonvidia hotplug_nocard:-\n", "")):
                cimp_mod.run_checks("host_unpinned", eff_u, cards_u)
            self.assertIn("bench_id", buf_chk.getvalue())
            self.assertIn("WARN:", buf_chk.getvalue())

            a_pl = cp.build_parser().parse_args([self.SNAP, "--card", "x", "--yes", "--outdir", os.path.join(self.home, "out-unpinned")])
            a_pl.profile = "host_unpinned"
            buf_pl = io.StringIO()
            with redirect_stdout(buf_pl):
                self.assertEqual(cp.run_plan(cimp_mod, a_pl), 0)
            self.assertIn("init-bench-id", buf_pl.getvalue())

    def test_unconditional_union_self_mirror_removal_and_cold_cycle_corrupt_salvage(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"], bench_host="198.51.100.140", bench_mac="00:00:5e:dd:ee:d0")
            cfg["profiles"]["u_prof"] = dict(base, card="cardA")
            cimp_mod.save_file(cfg)

            # 1. Self-mirror filter is GONE: clean primary + owed shared mirror with SAME source_profile MUST still union!
            cp.mark_boot_armed(cimp_mod, "u_prof", "cardA", "bid-sm-1", "burn", plan_sha256="11" * 32)
            primary_p = cp.burnstate_path(cimp_mod, "u_prof")
            cp._write_private_bytes(
                primary_p,
                (json.dumps({"armed_boot_id": "", "cycled_boot_id": "bid-sm-2", "source_profile": "u_prof"}) + "\n").encode("utf-8"),
                0o600,
            )
            bs_sm = cp.load_burnstate(cimp_mod, "u_prof")
            self.assertEqual(bs_sm.get("armed_boot_id"), "bid-sm-1")
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "u_prof", "cardA")[0])

            # 2. Unconditional corrupt + armed-burn union in record_cold_cycle EVEN when another vr was already salvaged!
            cp.clear_burnstate(cimp_mod, "u_prof")
            pd = cimp_mod.profile_dir("u_prof")
            os.makedirs(pd, mode=0o700, exist_ok=True)
            # Primary has an existing verify_required for cardA
            cp._write_private_bytes(
                primary_p,
                (json.dumps({
                    "armed_boot_id": "bid-ab-raw",
                    "reason": "burn",
                    "card": "cardB",
                    "cycled_boot_id": "",
                    "verify_required_list": [{
                        "rc": 3, "burn_boot_id": "bid-prev-A", "plan_sha256": "aa" * 32,
                        "snapshot_sha256": "bb" * 32, "card": "cardA", "ts": "2000-01-01T00:00:00Z",
                    }],
                    "replan_required": [{
                        "abandoned_plan_sha256": "cc" * 32, "abandoned_snapshot_sha256": "dd" * 32,
                        "card": "cardC", "burn_boot_id": "bid-old-C", "ts": "2000-01-01T00:00:00Z",
                    }],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            # Legacy corrupt file sits alongside it
            legacy_corrupt = os.path.join(pd, "cardZ-burnstate.json")
            with open(legacy_corrupt, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-legacy")

            cp.record_cold_cycle(cimp_mod, "u_prof", "bid-cyc-new", card_label="cardB", cycled_live_macs=_cyc_macs(cimp_mod, "u_prof"))
            self.assertFalse(os.path.exists(legacy_corrupt))
            bs_after = cp.load_burnstate(cimp_mod, "u_prof")
            vrs = bs_after.get("verify_required_list") or []
            # MUST contain ALL THREE: salvaged cardA vr, armed-burn unknown for cardB, AND corrupt unknown!
            self.assertTrue(any(v.get("card") == "cardA" and v.get("burn_boot_id") == "bid-prev-A" for v in vrs), vrs)
            self.assertTrue(any(v.get("card") == "cardB" and v.get("burn_boot_id") == "bid-ab-raw" and v.get("rc") == "unknown" for v in vrs), vrs)
            self.assertTrue(any(v.get("corrupt") is True and v.get("rc") == "unknown" for v in vrs), vrs)
            # replan_required preserved across cold cycle
            self.assertEqual(len(bs_after.get("replan_required") or []), 1)

            # 3. Abandoning cardA removes ONLY cardA while preserving the other owed entries
            cp.record_verify_attempt(cimp_mod, "u_prof", verify_rc=3, after_boot_id="bid-cyc-new", dsov=1, card_label="cardA")
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "u_prof", "cardA", "ABANDON cardA", source="test")
            self.assertTrue(ok_ab, msg_ab)
            vrs_left = cp.load_burnstate(cimp_mod, "u_prof").get("verify_required_list") or []
            self.assertFalse(any(v.get("card") == "cardA" for v in vrs_left))
            self.assertTrue(any(v.get("card") == "cardB" for v in vrs_left))

    def test_conflict_detection_on_shared_and_sibling_files_never_swallowed_as_lock_busy(self):
        import fcntl
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["sh_cur"] = dict(
                base, bench_host="198.51.100.150", bench_id="bench-sh-1", bench_mac="00:00:5e:dd:ee:e1", ipmi_host="", card="x",
            )
            cfg["profiles"]["sib_cur"] = dict(
                base, bench_host="198.51.100.155", bench_id="bench-sib-1", bench_mac="00:00:5e:dd:ee:e5", ipmi_host="", card="x",
            )
            cimp_mod.save_file(cfg)

            # 1. Owing shared bench-state file conflict raises BenchIdentityConflictError (never swallowed as lock busy!)
            bstate_dir = cp._bench_state_dir(cimp_mod, "sh_cur")
            os.makedirs(bstate_dir, mode=0o700, exist_ok=True)
            sh_conf_p = os.path.join(bstate_dir, "bench-conflicting00000000.json")
            cp._write_private_bytes(
                sh_conf_p,
                (json.dumps({
                    "armed_boot_id": "bid-sh-owed",
                    "reason": "burn",
                    "bench_id": "bench-sh-other",
                    "bench_mac": "00:00:5e:dd:ee:e1",
                    "source_profile": "other_shared",
                }) + "\n").encode("utf-8"),
                0o600,
            )
            with self.assertRaises(cp.BenchIdentityConflictError) as cm_sh:
                cimp_mod.controller_lock_busy("sh_cur")
            self.assertIn(sh_conf_p, cm_sh.exception.files)
            self.assertIn("burnstate rebind --profile sh_cur", cm_sh.exception.rebind_cmd)
            os.unlink(sh_conf_p)

            # 2. Owing sibling profile burnstate file conflict (cloned bench_id with disjoint MAC) raises BenchIdentityConflictError!
            orphan_sib_dir = cimp_mod.profile_dir("orphan_sib")
            os.makedirs(orphan_sib_dir, mode=0o700, exist_ok=True)
            sib_conf_p = os.path.join(orphan_sib_dir, "bench-burnstate.json")
            cp._write_private_bytes(
                sib_conf_p,
                (json.dumps({
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-sib-c",
                    "bench_id": "bench-sib-1",
                    "bench_mac": "00:00:5e:dd:ee:e6",
                    "verify_required": {"rc": 3, "burn_boot_id": "bid-sib-1", "card": "x", "ts": "2000-01-01T00:00:00Z"},
                }) + "\n").encode("utf-8"),
                0o600,
            )
            with self.assertRaises(cp.BenchIdentityConflictError) as cm_sib:
                cimp_mod.controller_lock_busy("sib_cur")
            self.assertIn("orphan_sib", cm_sib.exception.profiles)
            self.assertIn(sib_conf_p, cm_sib.exception.files)
            os.unlink(sib_conf_p)

            # 3. cp.bench_locked() holds BOTH bench lock and legacy per-profile lock, is re-entrant, and blocks external holder
            bench_lp, prof_lp = cp.controller_lock_path(cimp_mod, "sh_cur")
            self.assertNotEqual(os.path.abspath(bench_lp), os.path.abspath(prof_lp))
            with cp.bench_locked(cimp_mod, "sh_cur", non_blocking=True):
                # Re-entrant inside nested bench_locked
                with cp.bench_locked(cimp_mod, "sh_cur", non_blocking=True):
                    # External flock probe on BOTH lock files MUST see them locked!
                    for lp in (bench_lp, prof_lp):
                        p_probe = subprocess.run(
                            [sys.executable, "-c",
                             "import fcntl, os, sys; fd=os.open(sys.argv[1], os.O_RDWR); "
                             "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)", lp],
                            capture_output=True, text=True,
                        )
                        self.assertNotEqual(p_probe.returncode, 0, "expected lock held on %s" % lp)

            # Re-entrant inside acquire_controller_lock + raw os.close(lock_fd)
            lfd = cimp_mod.acquire_controller_lock("sh_cur")
            try:
                cp.mark_boot_armed(cimp_mod, "sh_cur", "x", "bid-reent-1", "arm-check")
            finally:
                os.close(lfd)
            # After raw os.close(lfd), bench_locked acquires cleanly again
            with cp.bench_locked(cimp_mod, "sh_cur", non_blocking=True):
                pass

    def test_cas_restore_preserves_armed_boot_id_when_other_session_pending(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"], bench_host="198.51.100.160", bench_mac="00:00:5e:dd:ee:f0")
            cfg["profiles"]["cas_p"] = dict(base, card="cardA")
            cimp_mod.save_file(cfg)

            # Session 1 marks cardA burn pending
            cp.mark_boot_armed(
                cimp_mod, "cas_p", "cardA", "bid-cas-1", "burn",
                plan_sha256="11" * 32, write_token="tok-sess-1",
            )
            # Session 2 writes its own armed marker + pending vr on top (so top-level write_token == tok-sess-2,
            # while verify_required_list contains BOTH tok-sess-1 pending AND tok-sess-2 pending)
            cp.mark_boot_armed(
                cimp_mod, "cas_p", "cardB", "bid-cas-1", "burn",
                plan_sha256="22" * 32, write_token="tok-sess-2",
            )
            # Session 2 gets remote flock refusal and attempts CAS restore with empty prev_bs:
            # MUST NOT clear armed_boot_id and MUST keep Session 1's pending entry!
            restored = cp.cas_restore_burnstate_after_lock_refusal(
                cimp_mod, "cas_p", "cardB", {}, write_token="tok-sess-2",
            )
            self.assertFalse(restored)
            bs = cp.load_burnstate(cimp_mod, "cas_p")
            self.assertEqual(bs.get("armed_boot_id"), "bid-cas-1")
            vrs = bs.get("verify_required_list") or []
            self.assertEqual(len(vrs), 1)
            self.assertEqual(vrs[0].get("write_token"), "tok-sess-1")
            self.assertEqual(vrs[0].get("card"), "cardA")

    def test_replan_required_canonical_snapshot_retired_shas_and_hunt_gate(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        pdir, plan_p, _rdir = self._register_card()
        psha = fc.sha256_file(plan_p)
        ssha = fc.sha256_file(self.SNAP)
        canon_orig = cp.canonical_snapshot_sha256(self.SNAP)
        self.assertEqual(len(canon_orig), 64)

        # 1. Whitespace, key-order, and utc reformatting yields IDENTICAL canonical SHA
        with open(self.SNAP, encoding="utf-8") as fh:
            orig_obj = json.load(fh)
        refmt_obj = dict(orig_obj)
        refmt_obj["utc"] = "2000-01-05T00:00:00Z"
        refmt_p = os.path.join(pdir, "snap-reformatted.json")
        with open(refmt_p, "w", encoding="utf-8") as fh:
            json.dump(refmt_obj, fh, indent=4, sort_keys=False)
        self.assertNotEqual(fc.sha256_file(refmt_p), ssha)
        self.assertEqual(cp.canonical_snapshot_sha256(refmt_p), canon_orig)

        # Build an older/different pre-burn snapshot (row 0 untouched, row from plan not applied, distinct unused row)
        with open(plan_p, encoding="utf-8") as fh:
            plan_loaded = fc.load_plan(json.load(fh))
        rec0 = plan_loaded["records"][0]
        newer_obj = json.loads(json.dumps(orig_obj))
        newer_obj["rows"][rec0["row"]] = "%#010x" % rec0["word"]
        blks_n, _ = fc.replay(fc.load_snapshot(newer_obj)["rows"])
        dec_n = fc.decode_fields(blks_n)
        for gi in range(8):
            fk = "tpc_gpc%d_disable" % gi
            if fk in dec_n:
                newer_obj["per_gpc"]["tpc_disable"][gi] = "%#x" % dec_n[fk]
                newer_obj["per_gpc"]["tpc_status"][gi] = "%#x" % dec_n[fk]
        newer_obj["utc"] = "2000-01-06T00:00:00Z"
        newer_p = os.path.join(pdir, "snap-fresh-post.json")
        with open(newer_p, "w", encoding="utf-8") as fh:
            json.dump(newer_obj, fh)
        canon_newer = cp.canonical_snapshot_sha256(newer_p)
        self.assertNotEqual(canon_newer, canon_orig)

        with self._patched_env({}):
            # Burn, cycle, verify attempt, abandon, ack suspect
            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-h2-1", "burn",
                plan_sha256=psha, snapshot_sha256=ssha, plan_path=plan_p, snapshot_path=self.SNAP,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-h2-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-h2-2", dsov=1, card_label="x")
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab, msg_ab)
            ok_ak, msg_ak = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ak, msg_ak)

            # 2. Refuses cmd_hunt --execute on abandoned plan
            hunt_plan_p = os.path.join(self.home, "hunt-h2.json")
            with open(hunt_plan_p, "w", encoding="utf-8") as fh:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)
            sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
            import goldilocks_hunt as gh
            a_h = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(gh, "main", side_effect=AssertionError("hunt must refuse abandoned plan")):
                    cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
            self.assertIn("abandoned without a verified cold match", str(cm_h.exception))

            # 3. Loading an older/unproven snapshot (not in fresh_cold_captures) CANNOT clear replan_required
            self.assertFalse(cp.clear_replan_required_for_new_plan(
                cimp_mod, "default", new_plan_sha256="99" * 32,
                new_snapshot_sha256=fc.sha256_file(newer_p), new_snapshot_path=newer_p, card_label="x",
            ))
            # Capture on a previously seen boot_id (bid-h2-1 or bid-h2-2) CANNOT clear replan_required
            self.assertFalse(cp.clear_replan_required_for_new_plan(
                cimp_mod, "default", new_plan_sha256="99" * 32,
                new_snapshot_sha256=fc.sha256_file(newer_p), new_snapshot_path=newer_p, card_label="x",
                fresh_capture=True, captured_boot_id="bid-h2-2", captured_ts="2099-01-01T00:00:00Z",
            ))
            # Whitespace-reformatted copy of abandoned snapshot is REFUSED by check_plan_not_abandoned
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", snapshot_sha256=fc.sha256_file(refmt_p), snapshot_path=refmt_p, card_label="x",
            )[0])

            # 4. Recording a fresh cold capture on a brand-new boot unlocks replan and clears replan_required
            cp.record_fresh_cold_capture(
                cimp_mod, "default", snap_path=newer_p, boot_id="bid-h2-3", dsov=1, card_label="x",
            )
            fresh_plan_p = os.path.join(pdir, "x-plan-new.json")
            a_new = cp.build_parser().parse_args([
                newer_p, "--card", "x", "--yes", "--outdir", pdir, "--out", fresh_plan_p, "--register",
            ])
            a_new.profile = "default"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cp.run_plan(cimp_mod, a_new), 0)
            new_psha = fc.sha256_file(fresh_plan_p)
            new_ssha = fc.sha256_file(newer_p)
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("replan_required") or [], [])
            self.assertTrue(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=new_psha, snapshot_sha256=new_ssha, snapshot_path=newer_p, card_label="x",
            )[0])

            # 5. Even AFTER fresh replan succeeds, retired abandoned plan SHA and retired abandoned canonical snapshot SHA
            #    remain PERMANENTLY refused!
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", plan_sha256=psha, card_label="x")[0])
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", snapshot_sha256=fc.sha256_file(refmt_p), snapshot_path=refmt_p, card_label="x",
            )[0])

    def test_per_entry_verify_attempt_isolation_plan_remote_hint_and_cycle_stop_details(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        pdir, plan_p, _rdir = self._register_card()

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"TMUX_PANE": "%7"}):
            # 1. Per-entry [V] attempt check: attempt recorded for cardA does NOT unlock ABANDON for cardB!
            cp._write_private_bytes(
                cp.burnstate_path(cimp_mod, "default"),
                (json.dumps({
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-pe-3",
                    "verify_required_list": [
                        {"rc": 3, "burn_boot_id": "bid-pe-1", "plan_sha256": "aa" * 32, "snapshot_sha256": "11" * 32,
                         "card": "cardA", "ts": "2000-01-01T00:00:00Z"},
                        {"rc": 3, "burn_boot_id": "bid-pe-2", "plan_sha256": "bb" * 32, "snapshot_sha256": "22" * 32,
                         "card": "cardB", "ts": "2000-01-01T00:00:01Z"},
                    ],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            cp.record_verify_attempt(
                cimp_mod, "default", verify_rc=3, after_boot_id="bid-pe-3", dsov=1,
                card_label="cardA", plan_sha256="aa" * 32,
            )
            # cardB MUST remain refused in both core and CLI!
            ok_b, msg_b = cp.abandon_verify_required(cimp_mod, "default", "cardB", "ABANDON cardB", source="test")
            self.assertFalse(ok_b)
            self.assertIn("DSOV=1", msg_b)
            buf_cli_b = _tty_buf()
            with redirect_stdout(buf_cli_b), mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cimp_mod.main(["burn", "resolve", "--card", "cardB"]), 1)
            self.assertIn("DSOV=1", buf_cli_b.getvalue())

            # cardA IS unlocked!
            ok_a, msg_a = cp.abandon_verify_required(cimp_mod, "default", "cardA", "ABANDON cardA", source="test")
            self.assertTrue(ok_a, msg_a)

            # 2. Unconditional recovery hint points to plan_remote (with staged filename), NEVER /opt/vfi/burn
            cp.clear_burnstate(cimp_mod, "default")
            missing_plan = os.path.join(pdir, "deleted-plan.json")
            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-m7-1", "burn",
                plan_sha256="aa" * 32, snapshot_sha256="bb" * 32,
                plan_path=missing_plan, snapshot_path=self.SNAP,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-m7-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            a_ver = cb.build_parser().parse_args(["verify", "--card", "x"])
            a_ver.profile = "default"
            buf_m7 = io.StringIO()
            with redirect_stdout(buf_m7):
                self.assertEqual(cb.cmd_verify(cimp_mod, a_ver), vb.RC_REFUSED)
            out_m7 = buf_m7.getvalue()
            self.assertIn("deleted-plan.json", out_m7)
            self.assertNotIn("/opt/vfi/burn", out_m7)

            # 3. Pending verify_required stores tty & tmux_pane alongside wrapper_pid, and cmd_cycle rc=10 prints them
            cp.clear_burnstate(cimp_mod, "default")
            with mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sys.stdin, "fileno", return_value=5), \
                 mock.patch.object(os, "ttyname", return_value="/dev/pts/9"):
                cp.mark_boot_armed(cimp_mod, "default", "x", "bid-stp-1", "burn", wrapper_pid=51515)
            vr_p = cp.get_verify_required(cimp_mod, "default", "x")
            self.assertEqual(vr_p.get("wrapper_pid"), 51515)
            self.assertEqual(vr_p.get("tty"), "/dev/pts/9")
            self.assertEqual(vr_p.get("tmux_pane"), "%7")

            a_cyc = argparse.Namespace(profile="default", yes=True, offwait=None)

            def _fake_rc10(cmd, *args, **kwargs):
                if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 10, "", "")

            buf_c10 = io.StringIO()
            _fake_id_c10 = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [], "live_macs": ["00:00:5e:00:00:01"], "err": ""}
            with redirect_stdout(buf_c10), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cp, "read_remote_bench_identity", return_value=_fake_id_c10), \
                 mock.patch.object(cp, "read_bench_boot_id", return_value="bid-stp-1"), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_rc10):
                self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
            out_c10 = buf_c10.getvalue()
            self.assertIn("waiting at a GO prompt: answer STOP in that terminal", out_c10)
            self.assertIn("pid=51515", out_c10)
            self.assertIn("tty=/dev/pts/9", out_c10)
            self.assertIn("tmux_pane=%7", out_c10)

    def test_wrong_card_die_id_sweep_refused_and_no_enable_prompt(self):
        """Wrong-card die_id sweep refused locally before lock/SSH; burn prompt never echoes literal SWEEP mask."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import ffcheck as fc
        import vfi_burn as vb

        self._register_card()
        ext_snap, ext_obj, good_sweep = self._make_post_green_ext_fixture("msweep", sys_def=0x80, nvdec_mask=0x02)
        pdir_m = os.path.join(self.home, "plans-msweep")
        rdir_m = os.path.join(self.home, "remote-msweep")
        os.makedirs(pdir_m, exist_ok=True)
        os.makedirs(rdir_m, exist_ok=True)
        plan_m = os.path.join(pdir_m, "msweep-plan.json")
        rc, out = run([
            "plan", ext_snap, "--card", "e3", "--bdf", "05:00.0", "--sys-pipe", "--nvdec",
            "--media-keep-off-nvdec", "0x02", "--media-sweep", good_sweep,
            "--out", plan_m, "--register", "--plan-remote", rdir_m, "--yes",
        ], self.home)
        self.assertEqual(rc, 0, out)

        # Build a wrong-card sweep file with a different 64-hex die_id (valid non-zero, non-poisoned hex)
        wrong_die = "12" * 32
        self.assertNotEqual(wrong_die, fc.snap_die_id(ext_obj))
        wrong_sweep = os.path.join(self.home, "msweep-wrong-die-sweep.json")
        with open(wrong_sweep, "w", encoding="utf-8") as fh:
            json.dump({
                "schema": "ga100-media-sweep-v1",
                "mode": "log",
                "log_sha256": "bb" * 32,
                "die_id": wrong_die,
                "snapshot_sha256": fc.sha256_file(ext_snap),
                "utc": "2026-01-01T00:05:00Z",
                "tool": "nvdec-sweep-unit-test",
                "nvdec_mask": 2,
                "nvjpg_ofa": 0,
            }, fh)

        orig_sub_run = subprocess.run

        def _forbid(*args, **kwargs):
            raise AssertionError("must refuse before prompt/lock/ssh")

        def _forbid_ssh(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] in ("ssh", "scp"):
                raise AssertionError("SSH/SCP must not run: %r" % (cmd,))
            return orig_sub_run(cmd, *args, **kwargs)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({}):
            # 1. Wrong-card die_id sweep file refused locally on both burn run and burn arm-check before prompt/lock/SSH
            for subcmd in ("arm-check", "run"):
                with self.subTest(wrong_die_subcmd=subcmd):
                    a = cb.build_parser().parse_args([
                        subcmd, "--card", "e3",
                        "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                        "--media-keep-off-nvdec", "0x02", "--media-sweep", wrong_sweep,
                    ])
                    a.profile = "default"
                    buf = _tty_buf()
                    with redirect_stdout(buf), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input", side_effect=_forbid), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                         mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                        rc_w = (cb.cmd_arm_check if subcmd == "arm-check" else cb.cmd_run)(cimp_mod, a)
                    self.assertEqual(rc_w, vb.RC_REFUSED, buf.getvalue())
                    self.assertIn("die_id", buf.getvalue())

            # 2. cimp burn run asks for no ENABLE line: it reaches the controller lock without any prompt, and the
            #    warning it prints never echoes the literal mask token.
            class _StopAtLock(Exception):
                pass

            seen_prompts = []
            a_ok = cb.build_parser().parse_args([
                "run", "--card", "e3",
                "--allow-group", "sys_pipe", "--allow-group", "nvdec",
                "--media-keep-off-nvdec", "0x02", "--media-sweep", good_sweep,
            ])
            a_ok.profile = "default"
            buf_p = _tty_buf()
            with redirect_stdout(buf_p), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=lambda p="": (seen_prompts.append(p), "")[1]), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_StopAtLock()), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_forbid_ssh):
                with self.assertRaises(_StopAtLock):
                    cb.cmd_run(cimp_mod, a_ok)
            self.assertEqual(seen_prompts, [], buf_p.getvalue())
            combined = buf_p.getvalue()
            self.assertIn("there is no separate ENABLE line", combined)
            self.assertNotIn("SWEEP nvdec=0x02", combined)
            self.assertNotIn("nvdec=0x02", combined)
            self.assertNotIn("media_keep_off=", combined)

    def test_plan_brief_omits_raw_media_sweep_die_id_and_uses_sha256_prefix(self):
        """Plan verification brief JSON and text never include raw 64-hex die_id; stores die_id_sha256[:16]."""
        import hashlib
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp_plan as cp
        import ffcheck as fc

        self._register_card()
        ext_snap, ext_obj, sweep_p = self._make_post_green_ext_fixture("briefpriv", sys_def=0x80, nvdec_mask=0x02)
        raw_die_id = fc.snap_die_id(ext_obj)
        want_prefix = hashlib.sha256(raw_die_id.encode("ascii")).hexdigest()[:16]

        info = cp.inspect_snapshot(ext_snap)
        groups = {g: (g in ("sys_pipe", "nvdec")) for g in cp.ALL_BURNABLE_GROUPS}
        built = cp.build_plan_from_snapshot(info, groups, media_keep_off={"nvdec": 2}, media_sweep_path=sweep_p)
        self.assertEqual(built["state"], "ok", built.get("detail"))
        brief = cp.build_brief_dict(
            "ok", info, ext_snap, os.path.join(self.home, "bp.json"),
            built["plan"], built["check"], hashlib.sha256(built["plan_bytes"]).hexdigest(),
            groups, crosscheck_ok=True, card="bp", media_sweep_path=sweep_p,
        )
        self.assertTrue(brief["invariants"]["die_id_omitted"])
        self.assertIn("media_sweep", brief)
        self.assertNotIn("die_id", brief["media_sweep"])
        self.assertEqual(brief["media_sweep"].get("die_id_sha256"), want_prefix)
        brief_json = json.dumps(brief, sort_keys=True)
        self.assertNotIn(raw_die_id, brief_json)
        self.assertNotIn(raw_die_id, cp.format_brief_text(brief))

    def test_media_functional_owed_persists_blocks_plans_burns_and_clears_on_exact_media_ok(self):
        """rc=7/8 cold verify persists media_functional_owed across cold cycles/restarts, blocks plan/arm-check/burn, clears only on exact 'MEDIA OK <card>'."""
        import io
        import termios
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        _pdir, plan_p, _rdir = self._register_card()
        psha = fc.sha256_file(plan_p)
        ssha = fc.sha256_file(self.SNAP)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env({"TMUX": "/tmp/tmux-0/default,123,0", "STY": "456.pts-1.host"}):
            for vrc in (7, 8):
                with self.subTest(verify_rc=vrc):
                    cp.clear_burnstate(cimp_mod, "default")
                    cp.mark_boot_armed(
                        cimp_mod, "default", "x", "bid-mf-burn-%d" % vrc, "burn",
                        plan_sha256=psha, snapshot_sha256=ssha, plan_path=plan_p, snapshot_path=self.SNAP,
                    )
                    cp.record_burn_outcome(
                        cimp_mod, "default", "x", "bid-mf-burn-%d" % vrc, 0 if vrc == 7 else 2,
                        plan_sha256=psha, snapshot_sha256=ssha, plan_path=plan_p, snapshot_path=self.SNAP,
                    )
                    cp.record_cold_cycle(cimp_mod, "default", "bid-mf-cyc-%d" % vrc, cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                    self.assertTrue(cp.clear_verify_required(
                        cimp_mod, "default", "x", vrc,
                        plan_sha256=psha, snapshot_sha256=ssha, after_boot_id="bid-mf-cyc-%d" % vrc,
                    ))
                    self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
                    mf = cp.get_media_functional_owed(cimp_mod, "default", "x")
                    self.assertIsNotNone(mf)
                    self.assertEqual(mf["card"], "x")
                    self.assertEqual(mf["verify_rc"], vrc)
                    self.assertEqual(mf["plan_sha256"], psha)

                    # Preserved across cold cycle
                    cp.record_cold_cycle(cimp_mod, "default", "bid-mf-cyc2-%d" % vrc, cycled_live_macs=_cyc_macs(cimp_mod, "default"))
                    self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x"))

                    # Blocks cimp plan, arm-check, and burn run on card x (before lock/SSH)
                    a_pl = cp.build_parser().parse_args([self.SNAP, "--card", "x", "--yes"])
                    a_pl.profile = "default"
                    buf_pl = io.StringIO()
                    with redirect_stdout(buf_pl):
                        self.assertEqual(cp.run_plan(cimp_mod, a_pl), 1)
                    self.assertIn("media_functional_owed", buf_pl.getvalue())

                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = "default"
                    buf_arm = io.StringIO()
                    with redirect_stdout(buf_arm), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=AssertionError("must refuse before lock")):
                        self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                    self.assertIn("media_functional_owed", buf_arm.getvalue())

                    a_run = cb.build_parser().parse_args(["run", "--card", "x"])
                    a_run.profile = "default"
                    buf_run = _tty_buf()
                    with redirect_stdout(buf_run), \
                         mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=AssertionError("must refuse before lock")):
                        self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
                    self.assertIn("media_functional_owed", buf_run.getvalue())

                    # Surfaced in cimp burnstate show
                    buf_sh = io.StringIO()
                    with redirect_stdout(buf_sh):
                        self.assertEqual(cimp_mod.main(["burnstate", "show"]), 0)
                    self.assertIn("media_functional_owed", buf_sh.getvalue())
                    self.assertIn("MEDIA OK x", buf_sh.getvalue())

                    # Wrong token (leading/trailing space or lowercase) refused; exact unstripped MEDIA OK x clears & journals
                    ok_bad, _ = cp.ack_media_functional(cimp_mod, "default", "x", " MEDIA OK x ", source="test")
                    self.assertFalse(ok_bad)
                    ok_low, _ = cp.ack_media_functional(cimp_mod, "default", "x", "media ok x", source="test")
                    self.assertFalse(ok_low)
                    self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x"))

                    flushes = []
                    buf_ak = _tty_buf()
                    with redirect_stdout(buf_ak), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(sys.stdin, "fileno", return_value=55), \
                         mock.patch.object(os, "ttyname", return_value="/dev/pts/8"), \
                         mock.patch.object(termios, "tcflush", side_effect=lambda fd, q: flushes.append((fd, q))), \
                         mock.patch("builtins.input", return_value="MEDIA OK x"):
                        self.assertEqual(cimp_mod.main(["burnstate", "ack-media", "--card", "x"]), 0, buf_ak.getvalue())
                    self.assertEqual(flushes, [(55, termios.TCIFLUSH)])
                    self.assertIsNone(cp.get_media_functional_owed(cimp_mod, "default", "x"))

                    jpath = cp.burnstate_journal_path(cimp_mod, "default")
                    with open(jpath, encoding="utf-8") as fh:
                        entries = [json.loads(ln) for ln in fh if ln.strip()]
                    am_ev = [e for e in entries if e.get("event") == "ack_media_functional"][-1]
                    self.assertEqual(am_ev.get("card"), "x")
                    self.assertEqual(am_ev.get("tty"), "/dev/pts/8")
                    self.assertIs(am_ev.get("tmux"), True)
                    self.assertIs(am_ev.get("screen"), True)

    def test_capture_cold_snapshot_isolated_pin_dir_and_inline_sha_guard_rc73(self):
        """capture_cold_snapshot stages vfi_snap/vfi_common/cardlock under <bench_dir>/burn-<CORE_PIN_TAG>/ and fails rc 73 on inline bench-side tamper."""
        import shutil
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            eff, _src, cards = cimp_mod.resolve("default")
            bdir = os.path.join(self.home, "snap-pin-bench")
            eff = dict(eff, bench_dir=bdir)
            sdir = cb._stage_root(bdir)
            self.assertEqual(sdir, os.path.join(bdir, "burn-" + cb.CORE_PIN_TAG))

            seen_scp_dsts = []
            seen_scripts = []
            real_run = subprocess.run

            def _fake_run(cmd, *args, **kwargs):
                if cmd and cmd[0] == "scp":
                    seen_scp_dsts.append(cmd[-1])
                    os.makedirs(sdir, exist_ok=True)
                    for src_f in cmd[2:-1]:
                        shutil.copy2(src_f, os.path.join(sdir, os.path.basename(src_f)))
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if cmd and cmd[0] == "ssh":
                    remote = cmd[-1]
                    if "CIMP_ANCHOR_BEGIN" in remote:
                        return subprocess.CompletedProcess(
                            cmd, 0,
                            stdout=_nonced(remote, (
                                "---CIMP_ANCHOR_BEGIN---\n"
                                "CIMP_ANCHOR_STATE=missing\n"
                                "---CIMP_ANCHOR_END---\n"
                                "---CIMP_MACS_BEGIN---\n"
                                "phys eth0 00:00:5e:00:00:01\n"
                                "---CIMP_MACS_END---\n"
                            )),
                            stderr="",
                        )
                    if "boot_id" in remote:
                        return subprocess.CompletedProcess(cmd, 0, stdout="bid-snap-iso-1\n", stderr="")
                    if remote.startswith("mkdir -p "):
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    if remote.startswith("sha256sum "):
                        out = "\n".join(
                            "%s  %s" % (cb.FROZEN_CORE_SHA256[rel], os.path.join(sdir, os.path.basename(rel)))
                            for rel in ("tools/vfi_snap.py", "tools/vfi_common.py", "tools/cardlock.py")
                        ) + "\n"
                        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                    if remote == "bash -s":
                        script = kwargs.get("input", "")
                        seen_scripts.append(script)
                        # Tamper vfi_snap.py AFTER staging sha256sum to exercise the inline bench-side guard (rc 73)!
                        with open(os.path.join(sdir, "vfi_snap.py"), "ab") as fh:
                            fh.write(b"\n# tampered\n")
                        # Run ONLY the inline sha256sum guard line in real bash to verify rc 73
                        guard_lines = [ln for ln in script.splitlines() if "sha256sum -c --status -" in ln]
                        self.assertEqual(len(guard_lines), 1)
                        return real_run(["bash", "-c", guard_lines[0]], capture_output=True, text=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(cp.subprocess, "run", side_effect=_fake_run):
                with self.assertRaises(SystemExit) as cm:
                    cp.capture_cold_snapshot(
                        cimp_mod, "default", eff, cards, card_label="x",
                        bdf="0000:05:00.0", label="cold", outdir=self.home,
                    )
            self.assertIn("staged snapshot tool SHA-256 mismatch on bench before exec", str(cm.exception))
            self.assertIn("rc 73", str(cm.exception))
            self.assertEqual(seen_scp_dsts, ["cimp-bench:%s/" % sdir])
            self.assertEqual(len(seen_scripts), 1)
            self.assertIn(sdir, seen_scripts[0])
            self.assertIn("sha256sum -c --status -", seen_scripts[0])

    def test_missing_bench_identity_refused_at_all_executing_gates(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import goldilocks_hunt as gh
        import vfi_burn as vb

        self._register_card()
        hunt_plan_p = os.path.join(self.home, "noid-hunt.json")
        with open(hunt_plan_p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        def _forbid(*args, **kwargs):
            raise AssertionError("profile without bench_id or MAC must be refused before lock/SSH/hunter")

        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["noid"] = dict(
                cfg["profiles"]["default"],
                bench_id="", bench_mac="", wol_mac="",
            )
            cimp_mod.save_file(cfg)

            # 1. cmd_hunt --execute
            a_h = argparse.Namespace(profile="noid", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid), \
                     mock.patch.object(gh, "main", side_effect=_forbid):
                    cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
            self.assertIn("no bench_id or bench_mac/wol_mac", str(cm_h.exception))

            # 2. cmd_arm_check
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "noid"
            buf_a = io.StringIO()
            with redirect_stdout(buf_a), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("no bench_id or bench_mac/wol_mac", buf_a.getvalue())

            # 3. cmd_run
            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "noid"
            buf_r = _tty_buf()
            with redirect_stdout(buf_r), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
            self.assertIn("no bench_id or bench_mac/wol_mac", buf_r.getvalue())

            # 4. cmd_cycle
            a_cyc = argparse.Namespace(profile="noid", yes=True, offwait=None)
            buf_c = io.StringIO()
            with redirect_stdout(buf_c), \
                 mock.patch.object(cimp_mod, "acquire_controller_lock", side_effect=_forbid):
                self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
            self.assertIn("no bench_id or bench_mac/wol_mac", buf_c.getvalue())

            # 5. burnstate writers: clear-verify, ack-suspect, rebind
            for sub_argv in (
                ["--profile", "noid", "burnstate", "clear-verify", "--card", "x"],
                ["--profile", "noid", "burnstate", "ack-suspect", "--card", "x"],
                ["--profile", "noid", "burnstate", "ack-media", "--card", "x"],
                ["--profile", "noid", "burnstate", "rebind", "--profile", "noid"],
            ):
                with self.subTest(argv=sub_argv):
                    buf_bs = _tty_buf()
                    with redirect_stdout(buf_bs), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        self.assertEqual(cimp_mod.main(sub_argv), 1)
                    self.assertIn("no bench_id or bench_mac/wol_mac", buf_bs.getvalue())

    def test_dhcp_ip_swap_with_owed_state_on_both_benches_no_conflict_or_cross_clear(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["bench_a"] = dict(
                base, bench_host="198.51.100.11", ipmi_host="198.51.100.201",
                bench_id="", bench_mac="00:00:5e:00:aa:01", wol_mac="", card="x",
            )
            cfg["profiles"]["bench_b"] = dict(
                base, bench_host="198.51.100.12", ipmi_host="198.51.100.202",
                bench_id="", bench_mac="00:00:5e:00:bb:01", wol_mac="", card="x",
            )
            cimp_mod.save_file(cfg)

            cp.mark_boot_armed(cimp_mod, "bench_a", "x", "bid-a-1", "burn", plan_sha256="aa" * 32)
            cp.mark_boot_armed(cimp_mod, "bench_b", "x", "bid-b-1", "burn", plan_sha256="bb" * 32)

            # Swap IPs and even share an IPMI address across both benches while BOTH owe armed + verify_required
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["bench_a"]["bench_host"] = "198.51.100.12"
            cfg2["profiles"]["bench_b"]["bench_host"] = "198.51.100.11"
            cfg2["profiles"]["bench_a"]["ipmi_host"] = "198.51.100.250"
            cfg2["profiles"]["bench_b"]["ipmi_host"] = "198.51.100.250"
            cimp_mod.save_file(cfg2)

            bs_a = cp.load_burnstate(cimp_mod, "bench_a")
            bs_b = cp.load_burnstate(cimp_mod, "bench_b")
            self.assertEqual(bs_a.get("armed_boot_id"), "bid-a-1")
            self.assertEqual(bs_b.get("armed_boot_id"), "bid-b-1")
            self.assertNotEqual(bs_a.get("armed_boot_id"), "__conflict__")
            self.assertNotEqual(bs_b.get("armed_boot_id"), "__conflict__")

            # Locks are independent: locking bench_a never blocks bench_b
            fd_a = cimp_mod.acquire_controller_lock("bench_a")
            try:
                self.assertFalse(cimp_mod.controller_lock_busy("bench_b"))
                fd_b = cimp_mod.acquire_controller_lock("bench_b")
                os.close(fd_b)
            finally:
                os.close(fd_a)

            # Cold cycling bench_a clears ONLY bench_a armed marker; bench_b stays armed + verify owed!
            cp.record_cold_cycle(cimp_mod, "bench_a", "bid-a-2", cycled_live_macs=_cyc_macs(cimp_mod, "bench_a"))
            self.assertEqual(cp.load_burnstate(cimp_mod, "bench_a").get("armed_boot_id"), "")
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "bench_a", "x")[0])
            bs_b2 = cp.load_burnstate(cimp_mod, "bench_b")
            self.assertEqual(bs_b2.get("armed_boot_id"), "bid-b-1")
            self.assertEqual(cp.get_verify_required(cimp_mod, "bench_b", "x").get("plan_sha256"), "bb" * 32)

    def test_cross_build_retirement_sidecar_and_unsupported_burnstate_format(self):
        import argparse
        import glob
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        self._register_card()
        with self._patched_env({}):
            bstate_dir = cp._bench_state_dir(cimp_mod, "default")
            bs_path = cp.burnstate_path(cimp_mod, "default")
            psha = "de" * 32
            ssha = "ad" * 32
            # 1. Seed a legacy-format state with replan_required and NO retired sidecar
            legacy_doc = {
                "armed_boot_id": "",
                "cycled_boot_id": "bid-leg-2",
                "bench_mac": "00:00:5e:00:00:01",
                "source_profile": "default",
                "replan_required": [{
                    "abandoned_plan_sha256": psha,
                    "abandoned_snapshot_sha256": ssha,
                    "card": "x",
                    "burn_boot_id": "bid-leg-1",
                    "abandon_ts": "2025-01-01T00:00:00Z",
                    "ts": "2025-01-01T00:00:00Z",
                }],
            }
            cp._write_private_bytes(bs_path, (json.dumps(legacy_doc) + "\n").encode("utf-8"), 0o600)
            self.assertEqual(glob.glob(os.path.join(bstate_dir, "retired-*.json")), [])

            # Loading folds replan_required into permanent retired-*.json sidecar (mode 0600)
            bs_loaded = cp.load_burnstate(cimp_mod, "default")
            self.assertIn(psha, bs_loaded.get("retired_plan_shas") or [])
            self.assertIn(ssha, bs_loaded.get("retired_snapshot_raw_shas") or [])
            sidecars = glob.glob(os.path.join(bstate_dir, "retired-*.json"))
            self.assertTrue(sidecars)
            self.assertEqual(os.stat(sidecars[0]).st_mode & 0o777, 0o600)

            # 2. Simulate an older build overwriting burnstate (stripping replan_required and retired_*)
            stripped = {
                "armed_boot_id": "",
                "cycled_boot_id": "bid-leg-3",
                "bench_mac": "00:00:5e:00:00:01",
                "source_profile": "default",
            }
            cp._write_private_bytes(bs_path, (json.dumps(stripped) + "\n").encode("utf-8"), 0o600)
            for p_sh in glob.glob(os.path.join(bstate_dir, "mac-*.json")):
                cp._write_private_bytes(p_sh, (json.dumps(stripped) + "\n").encode("utf-8"), 0o600)

            # Current build STILL refuses the retired plan & raw snapshot from the sidecar!
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", plan_sha256=psha, card_label="x")[0])
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", snapshot_sha256=ssha, card_label="x")[0])

            # Even if burnstate files are cleared via clear_burnstate, sidecar survives and STILL refuses!
            cp.clear_burnstate(cimp_mod, "default")
            self.assertTrue(glob.glob(os.path.join(bstate_dir, "retired-*.json")))
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", plan_sha256=psha, card_label="x")[0])

            # 3. Unsupported burnstate_format (99, "3", True) fails closed everywhere!
            for bad_fmt in (99, "3", True):
                with self.subTest(bad_fmt=bad_fmt):
                    cp._write_private_bytes(
                        bs_path,
                        (json.dumps({
                            "burnstate_format": bad_fmt,
                            "armed_boot_id": "",
                            "cycled_boot_id": "bid-fmt",
                            "bench_mac": "00:00:5e:00:00:01",
                        }) + "\n").encode("utf-8"),
                        0o600,
                    )
                    bs_f = cp.load_burnstate(cimp_mod, "default")
                    self.assertEqual(bs_f.get("armed_boot_id"), "__unsupported_format__")
                    ok_v, msg_v = cp.check_verify_not_owed(cimp_mod, "default", "x")
                    self.assertFalse(ok_v)
                    self.assertIn("unsupported burnstate_format", msg_v)
                    self.assertFalse(cp.check_not_suspect(cimp_mod, "default", "x")[0])
                    self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "default", card_label="x")[0])

                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = "default"
                    buf_a = io.StringIO()
                    with redirect_stdout(buf_a):
                        self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                    self.assertIn("unsupported burnstate_format", buf_a.getvalue())

                    a_cyc = argparse.Namespace(profile="default", yes=True, offwait=None)
                    buf_c = io.StringIO()
                    with redirect_stdout(buf_c):
                        self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
                    self.assertIn("unsupported burnstate_format", buf_c.getvalue())

                    ok_rb, msg_rb = cp.rebind_bench_identity(cimp_mod, "default", "REBIND default")
                    self.assertFalse(ok_rb)
                    self.assertIn("unsupported burnstate_format", msg_rb)

    def test_remote_anchor_fail_closed_ssh_missing_anchor_and_executing_gates(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import goldilocks_hunt as gh
        import vfi_burn as vb

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "anchor-fc-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        hunt_plan_p = os.path.join(self.home, "anchor-hunt.json")
        with open(hunt_plan_p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        # 1. Failed SSH anchor read fails CLOSED at cmd_hunt --execute (even with --bootrun!), cmd_arm_check, cmd_run
        extra_fail = (
            "case \"$cmd\" in\n"
            "  *bench_id*) echo 'ssh anchor down' >&2; exit 255 ;;\n"
            "esac\n"
        )
        env_fail, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra_fail)
        with self._patched_env(env_fail):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_a = io.StringIO()
            with redirect_stdout(buf_a):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("could not read remote bench_id", buf_a.getvalue())

            a_run = cb.build_parser().parse_args(["run", "--card", "x"])
            a_run.profile = "default"
            buf_r = _tty_buf()
            with redirect_stdout(buf_r), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
            self.assertIn("could not read remote bench_id", buf_r.getvalue())

            a_h = argparse.Namespace(profile="default", no_config=False)
            with self.assertRaises(SystemExit) as cm_h:
                with redirect_stdout(io.StringIO()), \
                     mock.patch.object(gh, "main", side_effect=AssertionError("must refuse when anchor SSH fails")):
                    cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute", "--bootrun", "/bin/true"])
            self.assertIn("could not read remote bench_id", str(cm_h.exception))

        # 2. Previously anchored bench whose anchor file disappears -> REFUSED (via anchor-cache & bench_id_anchored)
        extra_real = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_real, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra_real)
        with self._patched_env(env_real):
            def _confirm_init(prompt=""):
                return "INIT BENCH " + prompt.split("INIT BENCH ", 1)[1].split()[0]

            buf_init = _tty_buf()
            with redirect_stdout(buf_init), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=_confirm_init):
                self.assertEqual(cimp_mod.main(["config", "--init-bench-id"]), 0)
            bid_file = os.path.join(remote_bid_dir, "bench_id")
            self.assertTrue(os.path.isfile(bid_file))
            # Delete remote anchor AND clear local bench_id/bench_id_anchored: anchor-cache STILL catches missing anchor!
            os.unlink(bid_file)
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["default"]["bench_id"] = ""
            cfg2["profiles"]["default"]["bench_id_anchored"] = 0
            cimp_mod.save_file(cfg2)
            eff_d, _, cards_d = cimp_mod.resolve("default")
            _g, benv, batch = cimp_mod.bench_env("default", eff_d, cards_d)
            ok_miss, msg_miss = cp.check_remote_bench_id_gate(
                cimp_mod, "default", "x", benv, batch, eff_d, require_reach=True,
            )
            self.assertFalse(ok_miss)
            self.assertIn("previously anchored", msg_miss)

            # 3. Remote anchor armed state blocks check_remote_bench_id_gate directly
            with open(bid_file, "w", encoding="utf-8") as fh:
                fh.write("bench-arm-remote 00:00:5e:00:00:01\n")
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["default"]["bench_id"] = "bench-arm-remote"
            cimp_mod.save_file(cfg3)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-rem-arm", "arm-check")
            eff_a, _, cards_a = cimp_mod.resolve("default")
            _g, benv_a, batch_a = cimp_mod.bench_env("default", eff_a, cards_a)
            ok_arm, msg_arm = cp.check_remote_bench_id_gate(
                cimp_mod, "default", "x", benv_a, batch_a, eff_a, require_reach=True,
            )
            self.assertFalse(ok_arm)
            self.assertIn("bid-rem-arm", msg_arm)

    def test_unchanged_card_abandon_recovery_replan_cleared_journal_and_capture_cap(self):
        import io
        import shutil
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        pdir, plan_p, _rdir = self._register_card()
        with self._patched_env({"TMUX": "/tmp/tmux-0/default,1,0", "STY": "99.pts-1.host"}):
            snap0 = os.path.join(pdir, "snap-orig.json")
            shutil.copy2(self.SNAP, snap0)
            psha = fc.sha256_file(plan_p)
            s0_sha = fc.sha256_file(snap0)
            s0_canon = cp.canonical_snapshot_sha256(snap0)

            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-uc-1", "burn",
                plan_sha256=psha, snapshot_sha256=s0_sha, plan_path=plan_p, snapshot_path=snap0,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-uc-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-uc-2", dsov=1, card_label="x")
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab, msg_ab)
            ok_ack, msg_ack = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ack, msg_ack)

            # Actionable CLI refusal names Stage 1 [R] and ./cimp plan --card x --snap
            ok_pre, msg_pre = cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, snapshot_sha256=s0_sha, snapshot_path=snap0, card_label="x",
            )
            self.assertFalse(ok_pre)
            self.assertIn("Stage 1 [R]", msg_pre)
            self.assertIn("./cimp plan --card x --snap", msg_pre)

            # Unchanged-card fresh capture on brand-new boot: 0 rows changed -> IDENTICAL canonical SHA, NEW raw SHA!
            with open(snap0, encoding="utf-8") as fh:
                obj_fresh = json.load(fh)
            obj_fresh["utc"] = "2025-02-02T00:00:00Z"
            snap_fresh = os.path.join(pdir, "snap-unchanged-fresh.json")
            with open(snap_fresh, "w", encoding="utf-8") as fh:
                json.dump(obj_fresh, fh)
            s1_sha = fc.sha256_file(snap_fresh)
            self.assertNotEqual(s1_sha, s0_sha)
            self.assertEqual(cp.canonical_snapshot_sha256(snap_fresh), s0_canon)

            # Reformatted copy of old snapshot (NEVER captured fresh)
            snap_reformat = os.path.join(pdir, "snap-reformat.json")
            with open(snap_reformat, "w", encoding="utf-8") as fh:
                json.dump(obj_fresh, fh, indent=4, sort_keys=True)
            s_refmt_sha = fc.sha256_file(snap_reformat)
            self.assertNotEqual(s_refmt_sha, s1_sha)
            self.assertEqual(cp.canonical_snapshot_sha256(snap_reformat), s0_canon)

            cp.record_fresh_cold_capture(
                cimp_mod, "default", snap_path=snap_fresh, boot_id="bid-uc-3", dsov=1, card_label="x",
            )

            # Before re-planning, burning/locking is still refused because replan_required is active
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, snapshot_sha256=s1_sha, snapshot_path=snap_fresh,
                card_label="x", allow_fresh_replan=False,
            )[0])

            # Running cimp plan on the unchanged-card fresh capture SUCCEEDS even though deterministic plan SHA == psha!
            plan_new = os.path.join(pdir, "x-plan-unchanged.json")
            a_pl = cp.build_parser().parse_args([
                snap_fresh, "--card", "x", "--yes", "--outdir", pdir, "--out", plan_new, "--register",
            ])
            a_pl.profile = "default"
            buf_pl = io.StringIO()
            with redirect_stdout(buf_pl):
                self.assertEqual(cp.run_plan(cimp_mod, a_pl), 0, buf_pl.getvalue())
            p1_sha = fc.sha256_file(plan_new)
            self.assertEqual(p1_sha, psha)

            # replan_required is now cleared AND journaled with event=replan_cleared (mode 0600, tty/tmux/screen)
            self.assertEqual(cp.get_replan_required(cimp_mod, "default", "x"), [])
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            self.assertEqual(os.stat(jpath).st_mode & 0o777, 0o600)
            with open(jpath, encoding="utf-8") as fh:
                jevts = [json.loads(ln) for ln in fh if ln.strip()]
            cleared_evts = [e for e in jevts if e.get("event") == "replan_cleared"]
            self.assertTrue(cleared_evts)
            self.assertIn("tty", cleared_evts[-1])
            self.assertTrue(cleared_evts[-1].get("tmux"))
            self.assertTrue(cleared_evts[-1].get("screen"))

            # Proven fresh unchanged pair (p1_sha, s1_sha) is NOW ALLOWED to lock/burn!
            self.assertTrue(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=p1_sha, snapshot_sha256=s1_sha,
                snapshot_path=snap_fresh, card_label="x",
            )[0])
            # Old file s0_sha ([L]) -> STILL REFUSED!
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, snapshot_sha256=s0_sha,
                snapshot_path=snap0, card_label="x",
            )[0])
            # Reformatted copy (not in fresh_cold_captures) -> STILL REFUSED!
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, snapshot_sha256=s_refmt_sha,
                snapshot_path=snap_reformat, card_label="x",
            )[0])
            # Re-lock of retired plan SHA without proven fresh capture -> STILL REFUSED!
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, card_label="x",
            )[0])

            # fresh_cold_captures is capped at the 32 most recent entries sorted by ts
            caps_40 = [
                {
                    "snapshot_sha256": "%064x" % i,
                    "canonical_sha256": "%064x" % (1000 + i),
                    "boot_id": "bid-cap-%d" % i,
                    "dsov": 1,
                    "card": "x",
                    "ts": "2025-03-01T00:%02d:00Z" % i,
                }
                for i in range(40)
            ]
            capped = cp._union_fresh_captures(caps_40)
            self.assertEqual(len(capped), 32)
            self.assertEqual(capped[0]["boot_id"], "bid-cap-8")
            self.assertEqual(capped[-1]["boot_id"], "bid-cap-39")

    def test_cloned_bench_id_disjoint_mac_init_guards_and_record_cold_cycle_mac_guard(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "clone-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            # 1. --init-bench-id refuses while armed
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-init-arm", "arm-check")
            with self.assertRaises(SystemExit) as cm_a:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                    cimp_mod.main(["config", "--init-bench-id"])
            self.assertIn("armed", str(cm_a.exception))

            # 2. --init-bench-id refuses while verify_required owed
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-init-v", "burn", plan_sha256="aa" * 32)
            cp.record_cold_cycle(cimp_mod, "default", "bid-init-v2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            with self.assertRaises(SystemExit) as cm_v:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                    cimp_mod.main(["config", "--init-bench-id"])
            self.assertIn("unresolved", str(cm_v.exception))
            cp.clear_burnstate(cimp_mod, "default")

            # 3. --init-bench-id refuses if profile already has a different bench_id than remote anchor
            bid_file = os.path.join(remote_bid_dir, "bench_id")
            with open(bid_file, "w", encoding="utf-8") as fh:
                fh.write("bench-real-1 00:00:5e:00:00:01\n")
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["default"]["bench_id"] = "bench-different-2"
            cimp_mod.save_file(cfg2)
            with self.assertRaises(SystemExit) as cm_m:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                    cimp_mod.main(["config", "--init-bench-id"])
            self.assertIn("differs from remote anchor", str(cm_m.exception))

            # 4. --init-bench-id refuses adopting remote ID already bound to another profile with disjoint MAC
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["default"]["bench_id"] = "bench-real-1"
            cfg3["profiles"]["cloned_box"] = dict(
                cfg3["profiles"]["default"],
                bench_id="", bench_mac="00:00:5e:00:00:99", wol_mac="",
            )
            cimp_mod.save_file(cfg3)
            with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="00:00:5e:00:00:99")):
                with self.assertRaises(SystemExit) as cm_cl:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        cimp_mod.main(["--profile", "cloned_box", "config", "--init-bench-id"])
                self.assertIn("disjoint from live physical NIC", str(cm_cl.exception))

            # Even if remote anchor is ID-only (no MACs in file), --init-bench-id refuses ID-only anchor outright!
            with open(bid_file, "w", encoding="utf-8") as fh:
                fh.write("bench-real-1\n")
            with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="00:00:5e:00:00:99")):
                with self.assertRaises(SystemExit) as cm_cl2:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        cimp_mod.main(["--profile", "cloned_box", "config", "--init-bench-id"])
                self.assertIn("ID-only", str(cm_cl2.exception))

            # 5. Live cloned-image check in check_remote_bench_id_gate refuses disjoint anchor_macs vs live_macs!
            with open(bid_file, "w", encoding="utf-8") as fh:
                fh.write("bench-real-1 00:00:5e:00:00:01\n")
            eff_d, _, cards_d = cimp_mod.resolve("default")
            _g, benv_cl, batch_cl = cimp_mod.bench_env("default", eff_d, cards_d)
            benv_cl["FAKE_LIVE_MACS"] = "00:00:5e:00:00:88"
            ok_cl, msg_cl = cp.check_remote_bench_id_gate(
                cimp_mod, "default", "x", benv_cl, batch_cl, eff_d, require_reach=True,
            )
            self.assertFalse(ok_cl)
            self.assertIn("cloned image", msg_cl)

            # 6. record_cold_cycle refuses clearing armed_boot_id recorded for a disjoint non-empty mac_set!
            cfg4 = cimp_mod.load_file()
            cfg4["profiles"]["mac_owner"] = dict(
                cfg4["profiles"]["default"],
                bench_id="", bench_mac="00:00:5e:00:11:01", wol_mac="",
            )
            cimp_mod.save_file(cfg4)
            bs_owner = cp.burnstate_path(cimp_mod, "mac_owner")
            cp._write_private_bytes(
                bs_owner,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-other-mac",
                    "reason": "burn",
                    "bench_mac": "00:00:5e:00:22:02",
                    "mac_set": ["00:00:5e:00:22:02"],
                    "source_profile": "other_mac_box",
                }) + "\n").encode("utf-8"),
                0o600,
            )
            with self.assertRaises(cp.BenchIdentityConflictError) as cm_rc:
                cp.record_cold_cycle(cimp_mod, "mac_owner", "bid-cyc-try", cycled_live_macs=_cyc_macs(cimp_mod, "mac_owner"))
            self.assertIn("disjoint NIC MAC", str(cm_rc.exception))
            with open(bs_owner, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh).get("armed_boot_id"), "bid-other-mac")

    def test_mac_set_wol_sharing_die_id_replan_legacy_migration_and_synthesized_suspect(self):
        import shutil
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        pdir, plan_p, _rdir = self._register_card()
        with self._patched_env({}):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])

            # 1. bench_mac NEVER shadows wol_mac: dual-NIC profile shares burnstate & lock with wol_mac-only profile
            cfg["profiles"]["dual_nic"] = dict(
                base, bench_id="", bench_mac="00:00:5e:00:aa:11", wol_mac="00:00:5e:00:bb:22", card="x",
            )
            cfg["profiles"]["wol_only"] = dict(
                base, bench_id="", bench_mac="", wol_mac="00:00:5e:00:bb:22", card="x",
            )
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "dual_nic", "x", "bid-wol-1", "burn", plan_sha256="11" * 32)
            self.assertEqual(cp.load_burnstate(cimp_mod, "wol_only").get("armed_boot_id"), "bid-wol-1")
            with cp.bench_locked(cimp_mod, "dual_nic", non_blocking=True):
                # Subprocess probing wol_only's lock MUST see it held!
                w_locks = cp.controller_lock_paths(cimp_mod, "wol_only")
                mac_locks = [p for p in w_locks if os.path.basename(p).startswith("mac-")]
                self.assertTrue(mac_locks)
                p_chk = subprocess.run(
                    [sys.executable, "-c",
                     "import fcntl, os, sys; fd=os.open(sys.argv[1], os.O_RDWR); "
                     "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)", mac_locks[0]],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(p_chk.returncode, 0)

            # 2. Replan is keyed by die_id_sha256: renaming card label CANNOT bypass replan_required,
            #    while a genuinely different physical card (different die-ID row) is NOT blocked!
            snap_orig = os.path.join(pdir, "die-orig.json")
            shutil.copy2(self.SNAP, snap_orig)
            s_orig_sha = fc.sha256_file(snap_orig)
            p_orig_sha = fc.sha256_file(plan_p)
            cp.mark_boot_armed(
                cimp_mod, "default", "card_orig", "bid-die-1", "burn",
                plan_sha256=p_orig_sha, snapshot_sha256=s_orig_sha,
                plan_path=plan_p, snapshot_path=snap_orig,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-die-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-die-2", dsov=1, card_label="card_orig")
            self.assertTrue(cp.abandon_verify_required(cimp_mod, "default", "card_orig", "ABANDON card_orig")[0])
            self.assertTrue(cp.ack_suspect(cimp_mod, "default", "card_orig", "SUSPECT")[0])

            # Same physical card (same die-ID rows 8..15), different snapshot file & renamed label "card_renamed" -> REFUSED!
            with open(snap_orig, encoding="utf-8") as fh:
                same_die_obj = json.load(fh)
            same_die_obj["rows"][100] = "0x00000001"
            snap_same_die = os.path.join(pdir, "die-same-renamed.json")
            with open(snap_same_die, "w", encoding="utf-8") as fh:
                json.dump(same_die_obj, fh)
            self.assertEqual(cp.snapshot_die_id_sha256(snap_same_die), cp.snapshot_die_id_sha256(snap_orig))
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256="99" * 32,
                snapshot_sha256=fc.sha256_file(snap_same_die), snapshot_path=snap_same_die,
                card_label="card_renamed",
            )[0])

            # Different physical card (mutated die-ID row 8) -> ALLOWED!
            with open(snap_orig, encoding="utf-8") as fh:
                diff_die_obj = json.load(fh)
            diff_die_obj["rows"][8] = "0xdeadbeef"
            snap_diff_die = os.path.join(pdir, "die-different-card.json")
            with open(snap_diff_die, "w", encoding="utf-8") as fh:
                json.dump(diff_die_obj, fh)
            self.assertNotEqual(cp.snapshot_die_id_sha256(snap_diff_die), cp.snapshot_die_id_sha256(snap_orig))
            self.assertTrue(cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256="88" * 32,
                snapshot_sha256=fc.sha256_file(snap_diff_die), snapshot_path=snap_diff_die,
                card_label="card_other",
            )[0])

            # 3. Migrated legacy abandoned_verify suspect (with NO replan_required in JSON) synthesizes replan_required!
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["mig_susp"] = dict(base, bench_id="", bench_mac="00:00:5e:00:cc:33", wol_mac="", card="x")
            cimp_mod.save_file(cfg2)
            mig_bs_p = cp.burnstate_path(cimp_mod, "mig_susp")
            cp._write_private_bytes(
                mig_bs_p,
                (json.dumps({
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-ms-2",
                    "bench_mac": "00:00:5e:00:cc:33",
                    "suspect": {
                        "burn_rc": 3, "burn_boot_id": "bid-ms-1", "after_boot_id": "bid-ms-2",
                        "card": "x", "reason": "abandoned_verify", "ts": "2025-01-01T00:00:00Z",
                    },
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_ms = cp.load_burnstate(cimp_mod, "mig_susp")
            rp_ms = bs_ms.get("replan_required") or []
            self.assertEqual(len(rp_ms), 1)
            self.assertTrue(rp_ms[0].get("synthesized_from_suspect"))
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "mig_susp", card_label="x")[0])

            # 4. Legacy ep-*.json migration: owed state loaded without IPMI conflict, then stale ep-*.json unlinked on write!
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["mig_ep"] = dict(
                base, bench_id="", bench_mac="00:00:5e:00:dd:44", wol_mac="",
                ipmi_host="198.51.100.244", card="x",
            )
            cimp_mod.save_file(cfg3)
            bstate_dir = cp._bench_state_dir(cimp_mod, "mig_ep")
            os.makedirs(bstate_dir, mode=0o700, exist_ok=True)
            ep_legacy_p = os.path.join(bstate_dir, "ep-legacy000000000000000000.json")
            cp._write_private_bytes(
                ep_legacy_p,
                (json.dumps({
                    "armed_boot_id": "bid-ep-1",
                    "reason": "burn",
                    "bench_host": "198.51.100.44",
                    "ipmi_host": "198.51.100.200:623",
                    "source_profile": "mig_ep",
                    "verify_required": {"rc": "pending", "burn_boot_id": "bid-ep-1", "card": "x", "ts": "2025-01-01T00:00:00Z"},
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_ep = cp.load_burnstate(cimp_mod, "mig_ep")
            self.assertEqual(bs_ep.get("armed_boot_id"), "bid-ep-1")
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "mig_ep", "x")[0])
            cp.record_cold_cycle(cimp_mod, "mig_ep", "bid-ep-2", cycled_live_macs=_cyc_macs(cimp_mod, "mig_ep"))
            self.assertFalse(os.path.exists(ep_legacy_p))
            self.assertFalse(cp.check_verify_not_owed(cimp_mod, "mig_ep", "x")[0])

    def test_stored_capture_mutations_rebind_unions_merges_cycle_msg_show_header_and_lock_fd_cleanup(self):
        import argparse
        import fcntl
        import hashlib
        import io
        import shutil
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        pdir, plan_p, rdir = self._register_card()
        env_patch, _ = self._make_fake_ssh_scp(rdir)
        with self._patched_env(env_patch):
            # 1. Stored-capture freshness mutations (ts, boot_id, snapshot_sha256, dsov each tested individually)
            snap0 = os.path.join(pdir, "mut-orig.json")
            shutil.copy2(self.SNAP, snap0)
            s0_sha = fc.sha256_file(snap0)
            p0_sha = fc.sha256_file(plan_p)
            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-mut-1", "burn",
                plan_sha256=p0_sha, snapshot_sha256=s0_sha, plan_path=plan_p, snapshot_path=snap0,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-mut-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-mut-2", dsov=1, card_label="x")
            self.assertTrue(cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x")[0])
            self.assertTrue(cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT")[0])

            with open(snap0, encoding="utf-8") as fh:
                f_obj = json.load(fh)
            f_obj["utc"] = "2025-05-05T00:00:00Z"
            snap_good = os.path.join(pdir, "mut-fresh.json")
            with open(snap_good, "w", encoding="utf-8") as fh:
                json.dump(f_obj, fh)
            good_sha = fc.sha256_file(snap_good)
            good_canon = cp.canonical_snapshot_sha256(snap_good)
            good_die = cp.snapshot_die_id_sha256(snap_good)
            bs_base = cp.load_burnstate(cimp_mod, "default")
            rp_one = bs_base["replan_required"][0]

            good_cap = {
                "snapshot_sha256": good_sha,
                "canonical_sha256": good_canon,
                "die_id_sha256": good_die,
                "boot_id": "bid-mut-3",
                "dsov": 1,
                "card": "x",
                "ts": "2099-01-01T00:00:00Z",
            }
            bs_with_good = dict(bs_base, fresh_cold_captures=[good_cap])
            self.assertTrue(cp._snapshot_proven_fresh_for_replan(
                bs_with_good, rp_one, snapshot_sha256=good_sha, snapshot_canonical_sha256=good_canon,
                die_id_sha256=good_die, card_label="x",
            ))
            for field, bad_val in (
                ("ts", "2000-01-01T00:00:00Z"),
                ("boot_id", "bid-mut-2"),
                ("snapshot_sha256", "77" * 32),
                ("dsov", 0),
            ):
                with self.subTest(mutated_capture_field=field):
                    bad_cap = dict(good_cap)
                    bad_cap[field] = bad_val
                    bs_mut = dict(bs_base, fresh_cold_captures=[bad_cap])
                    self.assertFalse(cp._snapshot_proven_fresh_for_replan(
                        bs_mut, rp_one, snapshot_sha256=good_sha, snapshot_canonical_sha256=good_canon,
                        die_id_sha256=good_die, card_label="x",
                    ))

            # 2. Multi-entry replan_required union + seen_boot_ids union + stricter-precedence verify_required merge
            rp_list_a = [
                {"abandoned_plan_sha256": "11" * 32, "abandoned_snapshot_sha256": "a1" * 32,
                 "card": "c1", "burn_boot_id": "b1", "seen_boot_ids": ["b1", "b2"]},
            ]
            rp_list_b = [
                {"abandoned_plan_sha256": "11" * 32, "abandoned_snapshot_sha256": "a1" * 32,
                 "card": "c1", "burn_boot_id": "b1", "seen_boot_ids": ["b2", "b3"]},
                {"abandoned_plan_sha256": "22" * 32, "abandoned_snapshot_sha256": "a2" * 32,
                 "card": "c2", "burn_boot_id": "b4", "seen_boot_ids": ["b4"]},
            ]
            u_rp = cp._union_replan_lists(rp_list_a, rp_list_b)
            self.assertEqual(len(u_rp), 2)
            self.assertEqual(u_rp[0]["seen_boot_ids"], ["b1", "b2", "b3"])

            vr_clean = {"rc": 0, "burn_boot_id": "bm1", "plan_sha256": "aa" * 32, "card": "x"}
            vr_fault = {"rc": 3, "burn_boot_id": "bm1", "plan_sha256": "aa" * 32, "card": "x"}
            vr_pend = {"rc": "pending", "burn_boot_id": "bm1", "plan_sha256": "aa" * 32, "card": "x"}
            vr_unk = {"rc": "unknown", "burn_boot_id": "bm1", "plan_sha256": "aa" * 32, "card": "x"}
            for weaker, stronger in ((vr_clean, vr_fault), (vr_fault, vr_pend), (vr_pend, vr_unk)):
                self.assertEqual(cp._union_vr_lists([weaker], [stronger])[0]["rc"], stronger["rc"])
                self.assertEqual(cp._union_vr_lists([stronger], [weaker])[0]["rc"], stronger["rc"])

            # 3. Cold cycle preserves retired_plan_shas
            cp.record_cold_cycle(cimp_mod, "default", "bid-mut-4", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertIn(p0_sha, cp.load_burnstate(cimp_mod, "default").get("retired_plan_shas") or [])

            # 4. REBIND individual unions (suspect, replan_required, retired_plan_shas, corrupt) + refuses disjoint-MAC bench
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            bstate_dir = cp._bench_state_dir(cimp_mod, "default")
            for idx, (case_name, extra_payload) in enumerate((
                ("suspect", {"suspect": {"burn_rc": 3, "burn_boot_id": "b-rb-s", "card": "x", "reason": "post_fault_verify", "ts": "2025-01-01T00:00:00Z"}}),
                ("replan", {"replan_required": [{"abandoned_plan_sha256": "55" * 32, "abandoned_snapshot_sha256": "66" * 32, "card": "x", "burn_boot_id": "b-rb-r"}]}),
                ("retired", {"retired_plan_shas": ["77" * 32], "verify_required": {"rc": 3, "burn_boot_id": "b-rb-ret", "card": "x"}}),
            )):
                with self.subTest(rebind_union=case_name):
                    pname = "rb_%s" % case_name
                    mac_u = "00:00:5e:00:e%d:01" % idx
                    cfg_u = cimp_mod.load_file()
                    cfg_u["profiles"][pname] = dict(base, bench_id="bid-new-%d" % idx, bench_mac=mac_u, wol_mac="", card="x")
                    cimp_mod.save_file(cfg_u)
                    old_bid = "bid-old-%d" % idx
                    old_f = os.path.join(bstate_dir, "bench-%s.json" % hashlib.sha256(old_bid.encode("utf-8")).hexdigest()[:16])
                    doc_old = {"armed_boot_id": "", "cycled_boot_id": "b-cyc", "bench_id": old_bid, "bench_mac": mac_u, "source_profile": pname}
                    doc_old.update(extra_payload)
                    cp._write_private_bytes(old_f, (json.dumps(doc_old) + "\n").encode("utf-8"), 0o600)
                    ok_rb, msg_rb = cp.rebind_bench_identity(cimp_mod, pname, "REBIND " + pname)
                    self.assertTrue(ok_rb, msg_rb)
                    bs_rb = cp.load_burnstate(cimp_mod, pname)
                    if case_name == "suspect":
                        self.assertTrue(bs_rb.get("suspect_list"))
                    elif case_name == "replan":
                        self.assertTrue(bs_rb.get("replan_required"))
                    elif case_name == "retired":
                        self.assertIn("77" * 32, bs_rb.get("retired_plan_shas") or [])

            # REBIND preserves corrupt file as corrupt verify_required
            cfg_cor = cimp_mod.load_file()
            cfg_cor["profiles"]["rb_cor"] = dict(base, bench_id="bid-cor", bench_mac="00:00:5e:00:e9:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg_cor)
            rb_cor_p = cp.burnstate_path(cimp_mod, "rb_cor")
            os.makedirs(os.path.dirname(rb_cor_p), mode=0o700, exist_ok=True)
            with open(rb_cor_p, "w", encoding="utf-8") as fh:
                fh.write("{broken-json")
            ok_rbc, msg_rbc = cp.rebind_bench_identity(cimp_mod, "rb_cor", "REBIND rb_cor")
            self.assertTrue(ok_rbc, msg_rbc)
            self.assertTrue(any(v.get("corrupt") for v in (cp.load_burnstate(cimp_mod, "rb_cor").get("verify_required_list") or [])))

            # REBIND refuses absorbing a conflicting file belonging to a disjoint MAC bench!
            cfg_dis = cimp_mod.load_file()
            cfg_dis["profiles"]["rb_dis"] = dict(base, bench_id="bid-shared-clone", bench_mac="00:00:5e:00:f1:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg_dis)
            other_f = os.path.join(bstate_dir, "mac-%s.json" % hashlib.sha256(b"00:00:5e:00:f2:02").hexdigest()[:24])
            cp._write_private_bytes(
                other_f,
                (json.dumps({
                    "armed_boot_id": "bid-other-box",
                    "reason": "burn",
                    "bench_id": "bid-shared-clone",
                    "bench_mac": "00:00:5e:00:f2:02",
                    "mac_set": ["00:00:5e:00:f2:02"],
                    "source_profile": "other_box",
                }) + "\n").encode("utf-8"),
                0o600,
            )
            ok_dis, msg_dis = cp.rebind_bench_identity(cimp_mod, "rb_dis", "REBIND rb_dis")
            self.assertFalse(ok_dis)
            self.assertIn("another physical bench", msg_dis)
            self.assertTrue(os.path.isfile(other_f))
            os.unlink(other_f)

            # 5. Arm-check-only cmd_cycle prints clear no-fuse-verify-owed message alongside COLD CYCLE VERIFIED
            cfg_ac = cimp_mod.load_file()
            cfg_ac["profiles"]["ac_only"] = dict(base, bench_id="", bench_mac="00:00:5e:00:ac:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg_ac)
            cp.mark_boot_armed(cimp_mod, "ac_only", "x", "bid-ac-1", "arm-check")
            a_cyc = argparse.Namespace(profile="ac_only", yes=True, offwait=None)
            bids = iter(["bid-ac-1", "bid-ac-2"])

            def _fake_cyc_run(cmd, *args, **kwargs):
                return subprocess.CompletedProcess(cmd, 0, "", "")

            buf_ac = io.StringIO()
            _fake_id_ac = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [], "live_macs": ["00:00:5e:00:ac:01"], "err": ""}
            with redirect_stdout(buf_ac), \
                 mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                 mock.patch.object(cp, "read_remote_bench_identity", return_value=_fake_id_ac), \
                 mock.patch.object(cp, "read_bench_boot_id", side_effect=lambda *a, **k: next(bids)), \
                 mock.patch.object(cimp_mod.subprocess, "run", side_effect=_fake_cyc_run):
                self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 0, buf_ac.getvalue())
            out_ac = buf_ac.getvalue()
            self.assertIn("COLD CYCLE VERIFIED", out_ac)
            self.assertIn("Cold boot verified; arm-check cleared (no fuse verify owed)", out_ac)

            # 6. burnstate show prints concise readable summary header and DISTINCT per-file source labels
            cfg_sh = cimp_mod.load_file()
            cfg_sh["profiles"]["show_p"] = dict(base, bench_id="bench-show-1", bench_mac="00:00:5e:00:55:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg_sh)
            cp.mark_boot_armed(cimp_mod, "show_p", "x", "bid-shw-1", "burn", plan_sha256="aa" * 32)
            buf_shw = io.StringIO()
            with redirect_stdout(buf_shw):
                self.assertEqual(cimp_mod.main(["--profile", "show_p", "burnstate", "show"]), 0)
            out_shw = buf_shw.getvalue()
            self.assertIn("bench_id: bench-show-1", out_shw)
            self.assertIn("mac_set: 00:00:5e:00:55:01", out_shw)
            self.assertIn("profile/show_p/local", out_shw)
            self.assertIn("shared/bench-id:", out_shw)
            self.assertIn("shared/mac:", out_shw)

            # 7. bench_locked leaks ZERO file descriptors if KeyboardInterrupt hits fcntl.flock!
            def _count_open_fds():
                return len(os.listdir("/proc/self/fd"))

            before_fds = _count_open_fds()
            orig_flock = fcntl.flock
            calls = [0]

            def _interrupt_second_flock(fd, op):
                calls[0] += 1
                if calls[0] == 2:
                    raise KeyboardInterrupt("simulated ctrl-c during flock")
                return orig_flock(fd, op)

            with mock.patch.object(cp.fcntl, "flock", side_effect=_interrupt_second_flock):
                with self.assertRaises(KeyboardInterrupt):
                    with cp.bench_locked(cimp_mod, "show_p"):
                        pass
            after_fds = _count_open_fds()
            self.assertEqual(before_fds, after_fds)

    def test_unidentified_owed_profile_alias_fails_closed_until_identity_or_rebind(self):
        import argparse
        import hashlib
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import goldilocks_hunt as gh
        import vfi_burn as vb

        _pdir, _plan_p, rdir = self._register_card()
        env_patch, _ = self._make_fake_ssh_scp(rdir)
        hunt_plan_p = os.path.join(self.home, "hunt-unid.json")
        with open(hunt_plan_p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="00:00:5e:00:aa:11")):
            base = dict(cimp_mod.load_file()["profiles"]["default"])
            # Two legacy profiles on the same host with NO bench_mac/wol_mac/bench_id
            cfg = cimp_mod.load_file()
            cfg["profiles"]["p1"] = dict(
                base, bench_host="198.51.100.60", bench_id="", bench_mac="", wol_mac="", card="x",
            )
            cfg["profiles"]["p2"] = dict(
                base, bench_host="198.51.100.60", bench_id="", bench_mac="", wol_mac="", card="x",
            )
            cimp_mod.save_file(cfg)

            # Simulate legacy p2 arm-check / burn writing profile-local + ep-* mirror with NO identity
            bdir = cp._bench_state_dir(cimp_mod, "p2")
            os.makedirs(bdir, exist_ok=True)
            p2_bs_path = cp.burnstate_path(cimp_mod, "p2")
            os.makedirs(os.path.dirname(p2_bs_path), exist_ok=True)
            ep_hash = hashlib.sha256(b"host:198.51.100.60:22").hexdigest()[:16]
            ep_path = os.path.join(bdir, "ep-%s.json" % ep_hash)
            legacy_doc = {
                "armed_boot_id": "bid-legacy-p2",
                "reason": "burn",
                "card": "x",
                "source_profile": "p2",
                "verify_required": {
                    "rc": "pending",
                    "burn_boot_id": "bid-legacy-p2",
                    "plan_sha256": "aa" * 32,
                    "snapshot_sha256": "bb" * 32,
                    "card": "x",
                },
            }
            raw_legacy = (json.dumps(legacy_doc) + "\n").encode("utf-8")
            cp._write_private_bytes(p2_bs_path, raw_legacy, 0o600)
            cp._write_private_bytes(ep_path, raw_legacy, 0o600)

            # Owner upgrades and sets bench_mac on p1, and also creates fresh profile p_new with same bench_mac
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["p1"]["bench_mac"] = "00:00:5e:00:aa:11"
            cfg2["profiles"]["p_new"] = dict(
                base, bench_host="198.51.100.60", bench_id="", bench_mac="00:00:5e:00:aa:11", wol_mac="", card="x",
            )
            cimp_mod.save_file(cfg2)

            # Must FAIL CLOSED naming p2 and BOTH exits (--set bench_mac and burnstate rebind)
            ok_u, msg_u = cp.check_unidentified_owed_records(cimp_mod, profile="p1")
            self.assertFalse(ok_u)
            self.assertIn("p2", msg_u)
            self.assertIn("--set bench_mac=", msg_u)
            self.assertIn("burnstate rebind", msg_u)

            for pname in ("p1", "p_new"):
                bs = cp.load_burnstate(cimp_mod, pname)
                self.assertEqual(bs.get("armed_boot_id"), "__conflict__", bs)
                self.assertIn("p2", bs.get("conflict", ""))

                eff_p, _, cards_p = cimp_mod.resolve(pname)
                gate = cp.enforce_bench_gate(
                    cimp_mod, pname, eff_p, allow_cached=False, require_reach=True, action="burn",
                    cards=cards_p,
                )
                self.assertFalse(gate["ok"])
                self.assertIn("p2", gate["error"])
                self.assertIn("--set bench_mac=", gate["error"])
                self.assertIn("burnstate rebind", gate["error"])

                a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                a_arm.profile = pname
                buf_a = io.StringIO()
                with redirect_stdout(buf_a):
                    self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                self.assertIn("p2", buf_a.getvalue())

                a_h = argparse.Namespace(profile=pname, no_config=False)
                with self.assertRaises(SystemExit) as cm_h:
                    with redirect_stdout(io.StringIO()), \
                         mock.patch.object(gh, "main", side_effect=AssertionError("hunt must refuse")):
                        cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
                self.assertIn("p2", str(cm_h.exception))

                a_cyc = argparse.Namespace(profile=pname, yes=True, offwait=None)
                buf_c = io.StringIO()
                with redirect_stdout(buf_c):
                    self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
                self.assertIn("p2", buf_c.getvalue())

                with self.assertRaises(SystemExit) as cm_cap:
                    cp.capture_cold_snapshot(
                        cimp_mod, pname, eff_p, cards_p, card_label="x",
                        bdf="0000:05:00.0", outdir=self.home,
                    )
                self.assertIn("p2", str(cm_cap.exception))

            # A CONFIG identity on p2 (right MAC, bench_id only, or a mistyped MAC) is never proof of where p2's
            # unstamped legacy records came from: p1 and p_new stay refused at every gate.
            live_a = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                      "live_macs": ["00:00:5e:00:aa:11"], "err": ""}
            for p2_ident in ({"bench_mac": "00:00:5e:00:aa:11"}, {"bench_id": "bench-p2-only"},
                             {"bench_mac": "00:00:5e:00:aa:99"}):
                with self.subTest(p2_ident=p2_ident):
                    cfg3 = cimp_mod.load_file()
                    cfg3["profiles"]["p2"].update(dict({"bench_mac": "", "bench_id": ""}, **p2_ident))
                    cimp_mod.save_file(cfg3)
                    ok_u2, msg_u2 = cp.check_unidentified_owed_records(cimp_mod, profile="p1")
                    self.assertFalse(ok_u2)
                    self.assertIn("p2", msg_u2)
                    for pname in ("p1", "p_new"):
                        eff_p, _, cards_p = cimp_mod.resolve(pname)
                        gate_x = cp.enforce_bench_gate(
                            cimp_mod, pname, eff_p, action="burn", cards=cards_p,
                            backend_fn=lambda *a, **k: live_a,
                        )
                        self.assertFalse(gate_x["ok"])
                        self.assertIn("p2", gate_x["error"])
                        self.assertTrue(cp.load_burnstate(cimp_mod, pname).get("armed_boot_id"))

            # Exit A: p2 alone on the bench passes the live identity gate, which stamps its own records with the live
            # NICs (journaled); the armed/verify state then unions into any profile seeing those NICs.
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["p2"].update(bench_mac="00:00:5e:00:aa:11", bench_id="")
            cfg3["profiles"]["p1"]["bench_mac"] = ""
            cfg3["profiles"]["p_new"]["bench_mac"] = ""
            cimp_mod.save_file(cfg3)
            eff_p2, _, cards_p2 = cimp_mod.resolve("p2")
            gate_p2 = cp.enforce_bench_gate(
                cimp_mod, "p2", eff_p2, action="burn", cards=cards_p2, backend_fn=lambda *a, **k: live_a,
            )
            self.assertFalse(gate_p2["ok"])
            self.assertIn("armed", gate_p2["error"])
            with open(cp.burnstate_journal_path(cimp_mod, "p2"), encoding="utf-8") as fh:
                ev_p2 = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertTrue(any(e.get("event") == "stamp_live_macs" and os.path.abspath(ep_path) in e.get("paths", [])
                                for e in ev_p2), ev_p2)
            ok_u3, _ = cp.check_unidentified_owed_records(cimp_mod, profile="p1")
            self.assertTrue(ok_u3)
            # Once stamped, the record follows the NICs, not p2's config: with p2 pointed elsewhere, p_new on these
            # NICs still unions the armed + verify state.
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["p2"]["bench_mac"] = "00:00:5e:00:bb:99"
            cfg3["profiles"]["p_new"]["bench_mac"] = "00:00:5e:00:aa:11"
            cimp_mod.save_file(cfg3)
            bs_unioned = cp.load_burnstate(cimp_mod, "p_new", live_macs=["00:00:5e:00:aa:11"])
            self.assertEqual(bs_unioned.get("armed_boot_id"), "bid-legacy-p2", bs_unioned)
            self.assertEqual(len(cp._extract_vr_list(bs_unioned)), 1)
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["p1"]["bench_mac"] = "00:00:5e:00:aa:11"
            cfg3["profiles"]["p2"]["bench_mac"] = "00:00:5e:00:aa:11"
            cimp_mod.save_file(cfg3)

            # Exit B: reset p2 to unidentified and absorb via rebind_bench_identity under lock
            cfg4 = cimp_mod.load_file()
            cfg4["profiles"]["p2"]["bench_mac"] = ""
            cimp_mod.save_file(cfg4)
            cp._write_private_bytes(p2_bs_path, raw_legacy, 0o600)
            cp._write_private_bytes(ep_path, raw_legacy, 0o600)
            self.assertFalse(cp.check_unidentified_owed_records(cimp_mod, profile="p1")[0])

            ok_rb, msg_rb = cp.rebind_bench_identity(cimp_mod, "p1", "REBIND p1")
            self.assertTrue(ok_rb, msg_rb)
            self.assertTrue(cp.check_unidentified_owed_records(cimp_mod, profile="p1")[0])
            bs_after_rb = cp.load_burnstate(cimp_mod, "p1")
            self.assertEqual(bs_after_rb.get("armed_boot_id"), "bid-legacy-p2")
            self.assertEqual(len(cp._extract_vr_list(bs_after_rb)), 1)
            self.assertFalse(os.path.exists(ep_path))

    def test_physical_nic_identity_id_only_virtual_nic_empty_macs_and_cold_cycle_guard(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "phys-nic-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)

        _N = "ab" * 16

        def _parse_n(text):
            return cp._parse_remote_identity_stdout(_nonced("CIMP_N=%s;" % _N, text), _N)

        # 1. Verify _parse_remote_identity_stdout prefers non-USB physical NICs, handles empty/unreadable/newline-less anchors
        parsed_pref = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\n"
            "usb enx01 00:00:5e:00:ee:01\n"
            "phys enp3s0 00:00:5e:00:aa:01\n"
            "---CIMP_MACS_END---\n"
        )
        self.assertEqual(parsed_pref["live_macs"], ["00:00:5e:00:aa:01"])
        self.assertEqual(parsed_pref["usb_macs"], ["00:00:5e:00:ee:01"])
        self.assertEqual(parsed_pref["err"], "")

        parsed_usb_only = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\nusb enx01 00:00:5e:00:ee:01\n---CIMP_MACS_END---\n"
        )
        self.assertEqual(parsed_usb_only["live_macs"], ["00:00:5e:00:ee:01"])

        # Empty, unreadable, and merged legacy ANCHOR=/LIVE_MACS= all fail cleanly without merging
        parsed_empty_a = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=present\n\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:01\n---CIMP_MACS_END---\n"
        )
        self.assertIn("empty", parsed_empty_a["err"])
        self.assertEqual(parsed_empty_a["live_macs"], ["00:00:5e:00:aa:01"])

        parsed_unr = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=unreadable\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:01\n---CIMP_MACS_END---\n"
        )
        self.assertIn("unreadable", parsed_unr["err"])
        self.assertEqual(parsed_unr["live_macs"], ["00:00:5e:00:aa:01"])

        # Test-shim formats are not production formats: bare ANCHOR=/LIVE_MACS= output and fixed (nonce-less) markers
        # are refused, as are bare one-token MAC lines, duplicate markers, and markers carrying another call's nonce
        parsed_merged = cp._parse_remote_identity_stdout("ANCHOR=bench-1 LIVE_MACS=00:00:5e:00:aa:01\n", _N)
        self.assertIn("unrecognized", parsed_merged["err"])
        self.assertEqual(parsed_merged["live_macs"], [])
        parsed_fixed = cp._parse_remote_identity_stdout(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:01\n---CIMP_MACS_END---\n", _N,
        )
        self.assertIn("unrecognized", parsed_fixed["err"])
        self.assertEqual(parsed_fixed["live_macs"], [])
        parsed_bare = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\n00:00:5e:00:aa:01\n---CIMP_MACS_END---\n"
        )
        self.assertIn("malformed NIC line", parsed_bare["err"])
        self.assertEqual(parsed_bare["live_macs"], [])
        parsed_dup = _parse_n(
            "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
            "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:01\n---CIMP_MACS_END---\n"
            "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:02\n---CIMP_MACS_END---\n"
        )
        self.assertIn("duplicated", parsed_dup["err"])
        self.assertEqual(parsed_dup["live_macs"], [])
        other_n = "cd" * 16
        parsed_other = cp._parse_remote_identity_stdout(
            _nonced("CIMP_N=%s;" % other_n, "---CIMP_ANCHOR_BEGIN---\nCIMP_ANCHOR_STATE=missing\n---CIMP_ANCHOR_END---\n"
                    "---CIMP_MACS_BEGIN---\nphys eth0 00:00:5e:00:aa:01\n---CIMP_MACS_END---\n"), _N,
        )
        self.assertIn("unrecognized", parsed_other["err"])

        # 2. Run the REAL shell probe snippet against a fake /sys/class/net tree (virtual, random-assign, USB, PCI + newline-less anchor)
        fake_net = os.path.join(self.home, "fake-sys-net")
        fake_devs = os.path.join(self.home, "fake-sys-devices")
        pci_dev = os.path.join(fake_devs, "pci0000:00", "0000:00:1f.6")
        usb_dev = os.path.join(fake_devs, "pci0000:00", "usb1", "1-1")
        os.makedirs(pci_dev, exist_ok=True)
        os.makedirs(usb_dev, exist_ok=True)

        def _mk_nic(name, mac, assign_type, dev_target=None):
            d = os.path.join(fake_net, name)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "address"), "w") as fh:
                fh.write(mac + "\n")
            if assign_type is not None:
                with open(os.path.join(d, "addr_assign_type"), "w") as fh:
                    fh.write(str(assign_type) + "\n")
            if dev_target is not None:
                os.symlink(dev_target, os.path.join(d, "device"))

        _mk_nic("lo", "00:00:00:00:00:00", 0, None)
        _mk_nic("docker0", "02:42:ac:11:00:02", 0, None)          # virtual bridge (no /device)
        _mk_nic("veth_rand", "00:00:5e:00:99:99", 1, pci_dev)     # addr_assign_type != 0
        _mk_nic("enxusb0", "00:00:5e:00:77:01", 0, usb_dev)       # transient USB NIC
        _mk_nic("enp2s0", "00:00:5e:00:00:01", 0, pci_dev)        # real permanent physical PCI NIC

        # Write anchor file with NO trailing newline
        bid_file = os.path.join(remote_bid_dir, "bench_id")
        with open(bid_file, "wb") as fh:
            fh.write(b"bench-nl-1 00:00:5e:00:00:01")

        orig_subproc_run = cp.subprocess.run

        def _local_sysnet_ssh(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                remote = cmd[-1].replace("/sys/class/net/*", fake_net + "/*")
                return orig_subproc_run(["/bin/sh", "-c", remote], capture_output=True, text=True, timeout=10)
            return orig_subproc_run(cmd, *args, **kwargs)

        with mock.patch.object(cp.subprocess, "run", side_effect=_local_sysnet_ssh):
            ok_s, rid, amacs, lmacs, err = cp.read_remote_bench_anchor(
                dict(os.environ), [], {"bench_dir": remote_bid_dir},
            )
        self.assertTrue(ok_s, err)
        self.assertEqual(err, "")
        self.assertEqual(rid, "bench-nl-1")
        self.assertEqual(amacs, ["00:00:5e:00:00:01"])
        # docker0, veth_rand, lo ignored; PCI physical NIC preferred over USB enxusb0!
        self.assertEqual(lmacs, ["00:00:5e:00:00:01"])

        # An anchor file body cannot forge the delimiters or the NIC block: the probe's markers carry a per-call random
        # nonce, so a body copying fixed markers and another bench's NIC stays inside the anchor block (garbled, refused)
        with open(bid_file, "w", encoding="utf-8") as fh:
            fh.write(
                "bench-forged 00:00:5e:00:66:66\n---CIMP_ANCHOR_END---\n---CIMP_MACS_BEGIN---\n"
                "phys eth9 00:00:5e:00:66:66\n---CIMP_MACS_END---\n---CIMP_ANCHOR_BEGIN---\n"
                "CIMP_ANCHOR_STATE=missing\n"
            )
        with mock.patch.object(cp.subprocess, "run", side_effect=_local_sysnet_ssh):
            ok_f, rid_f, amacs_f, lmacs_f, err_f = cp.read_remote_bench_anchor(
                dict(os.environ), [], {"bench_dir": remote_bid_dir},
            )
        self.assertTrue(ok_f)
        self.assertIn("garbled", err_f)
        self.assertEqual((rid_f, amacs_f), ("", []))
        self.assertEqual(lmacs_f, ["00:00:5e:00:00:01"])
        with open(bid_file, "wb") as fh:
            fh.write(b"bench-nl-1 00:00:5e:00:00:01")

        # 3. ID-only anchor refused at every live gate and --init-bench-id; empty live MACs refused everywhere
        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir)
        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cfg["profiles"]["default"]["bench_id"] = "bench-idonly-1"
            cfg["profiles"]["default"]["bench_mac"] = "00:00:5e:00:00:01"
            cimp_mod.save_file(cfg)
            eff_d, _, cards_d = cimp_mod.resolve("default")

            # ID-only anchor (no bound MACs)
            id_only_res = {
                "ok_ssh": True, "anchor_present": True, "bench_id": "bench-idonly-1",
                "anchor_macs": [], "live_macs": ["00:00:5e:00:00:01"], "err": "",
            }
            gate_io = cp.enforce_bench_gate(
                cimp_mod, "default", eff_d, action="burn", cards=cards_d,
                backend_fn=lambda *a, **k: id_only_res,
            )
            self.assertFalse(gate_io["ok"])
            self.assertIn("ID-only", gate_io["error"])

            with mock.patch.object(cp, "read_remote_bench_identity", return_value=id_only_res):
                a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                a_arm.profile = "default"
                buf_a = io.StringIO()
                with redirect_stdout(buf_a):
                    self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                self.assertIn("ID-only", buf_a.getvalue())

                with self.assertRaises(SystemExit) as cm_init_io:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        cimp_mod.main(["config", "--init-bench-id"])
                self.assertIn("ID-only", str(cm_init_io.exception))

            # Empty live physical NICs -> refused at live gates AND --init-bench-id (refuses writing ID-only)
            empty_mac_res = {
                "ok_ssh": True, "anchor_present": False, "bench_id": "",
                "anchor_macs": [], "live_macs": [], "err": "",
            }
            gate_em = cp.enforce_bench_gate(
                cimp_mod, "default", eff_d, action="burn", cards=cards_d,
                backend_fn=lambda *a, **k: empty_mac_res,
            )
            self.assertFalse(gate_em["ok"])
            self.assertIn("no physical NIC MACs", gate_em["error"])

            with mock.patch.object(cp, "read_remote_bench_identity", return_value=empty_mac_res):
                with self.assertRaises(SystemExit) as cm_init_em:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        cimp_mod.main(["config", "--init-bench-id"])
                self.assertIn("no physical NIC MACs", str(cm_init_em.exception))

                with self.assertRaises(SystemExit) as cm_cap_em:
                    cp.capture_cold_snapshot(
                        cimp_mod, "default", eff_d, cards_d, card_label="x",
                        bdf="0000:05:00.0", outdir=self.home,
                    )
                self.assertIn("no physical NIC MACs", str(cm_cap_em.exception))

            # 4. Cloned bench sharing previously cached bench_id on disjoint physical NICs -> refused
            cp.record_anchor_cache(
                cimp_mod, "default", "bench-orig-9",
                live_macs=["00:00:5e:00:00:01"], anchor_macs=["00:00:5e:00:00:01"],
                mac_set=["00:00:5e:00:00:01"],
            )
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["clone_b"] = dict(
                cfg2["profiles"]["default"],
                bench_id="bench-orig-9", bench_mac="00:00:5e:00:bb:02", wol_mac="",
            )
            cimp_mod.save_file(cfg2)
            eff_cb, _, cards_cb = cimp_mod.resolve("clone_b")
            clone_res = {
                "ok_ssh": True, "anchor_present": True, "bench_id": "bench-orig-9",
                "anchor_macs": ["00:00:5e:00:bb:02"], "live_macs": ["00:00:5e:00:bb:02"], "err": "",
            }
            gate_cl = cp.enforce_bench_gate(
                cimp_mod, "clone_b", eff_cb, action="burn", cards=cards_cb,
                backend_fn=lambda *a, **k: clone_res,
            )
            self.assertFalse(gate_cl["ok"])
            self.assertIn("cloned image", gate_cl["error"])

            # 5. record_cold_cycle refuses clearing armed marker whose armed_live_macs is disjoint from cycled_live_macs
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["cyc_guard"] = dict(
                cfg3["profiles"]["default"],
                bench_id="", bench_mac="00:00:5e:00:33:01", wol_mac="",
            )
            cimp_mod.save_file(cfg3)
            cp.mark_boot_armed(
                cimp_mod, "cyc_guard", "x", "bid-armed-physA", "burn",
                live_macs=["00:00:5e:00:33:01"],
            )
            with self.assertRaises(cp.BenchIdentityConflictError) as cm_cyc:
                cp.record_cold_cycle(
                    cimp_mod, "cyc_guard", "bid-cycled-physB",
                    cycled_live_macs=["00:00:5e:00:44:02"],
                )
            self.assertIn("refusing to clear armed_boot_id", str(cm_cyc.exception))
            self.assertEqual(cp.load_burnstate(cimp_mod, "cyc_guard").get("armed_boot_id"), "bid-armed-physA")

    def test_one_profile_per_bench_usb_nic_sibling_env_override_and_usb_only_warning(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a = "00:00:5e:00:20:01"   # onboard NIC
        nic_u = "00:00:5e:00:20:0e"   # USB NIC (BMC host interface or dongle)
        onboard_usb = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                       "live_macs": [nic_a], "usb_macs": [nic_u], "err": ""}
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            for k in ("bench_mac", "wol_mac", "bench_id"):
                cfg["profiles"]["default"].pop(k, None)
            cfg["profiles"]["pU"] = dict(base, bench_id="", bench_mac=nic_u, wol_mac="", card="x")
            cimp_mod.save_file(cfg)
            # pU armed the bench while it was USB-only (record stamped with the USB NIC only)
            cp.mark_boot_armed(cimp_mod, "pU", "x", "bid-usb-armed", "burn", plan_sha256="ab" * 32,
                               live_macs=[nic_u])

            # pU alone: its USB bench_mac matches a PRESENT NIC, so it is not refused as 'do not match'
            eff_u, _, cards_u = cimp_mod.resolve("pU")
            gate_u = cp.enforce_bench_gate(cimp_mod, "pU", eff_u, action="burn", cards=cards_u,
                                           backend_fn=lambda *a, **k: onboard_usb)
            self.assertFalse(gate_u["ok"])
            self.assertNotIn("do not match", gate_u["error"])
            self.assertIn("armed", gate_u["error"])
            self.assertIn(nic_u, gate_u["live_macs"])
            cache = cp.load_anchor_cache(cimp_mod, "pU")
            self.assertEqual(cache["profiles"]["pU"]["live_macs"], [nic_a])
            self.assertEqual(cache["profiles"]["pU"]["usb_macs"], [nic_u])

            # A sibling profile on the onboard NIC is refused, naming pU and the exit
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["pNew"] = dict(base, bench_id="", bench_mac=nic_a, wol_mac="", card="x")
            cimp_mod.save_file(cfg2)
            eff_n, _, cards_n = cimp_mod.resolve("pNew")
            for act in ("burn", "arm-check", "hunt", "cycle"):
                with self.subTest(action=act):
                    with self.assertRaises(cp.BenchIdentityConflictError) as cm_n:
                        cp.enforce_bench_gate(cimp_mod, "pNew", eff_n, action=act, cards=cards_n,
                                              backend_fn=lambda *a, **k: onboard_usb)
                    self.assertIn("one profile per physical bench", str(cm_n.exception))
                    self.assertIn("'pU'", str(cm_n.exception))
                    self.assertIn("--profile pU config --unset bench_mac", str(cm_n.exception))
                    self.assertIn("pU", cm_n.exception.profiles)
            # The cached-NIC (offline cold cycle) path is refused the same way
            with self.assertRaises(cp.BenchIdentityConflictError):
                cp.enforce_bench_gate(cimp_mod, "pU", eff_u, action="cycle", cards=cards_u, allow_cached=True,
                                      backend_fn=lambda *a, **k: {"ok_ssh": False, "err": "unreachable"})
            # The pU cached path alone is fine (pNew removed below), so first clear pU's identity as the exit says
            cfg3 = cimp_mod.load_file()
            for k in ("bench_mac", "wol_mac", "bench_id"):
                cfg3["profiles"]["pU"].pop(k, None)
            cimp_mod.save_file(cfg3)
            # pU's armed state, stamped with the USB NIC, is unioned through the present-NIC set
            gate_n = cp.enforce_bench_gate(cimp_mod, "pNew", eff_n, action="burn", cards=cards_n,
                                           backend_fn=lambda *a, **k: onboard_usb)
            self.assertFalse(gate_n["ok"])
            self.assertIn("bid-usb-armed"[:12], gate_n["error"])
            # the controller locks of pNew cover the USB NIC too
            lock_names = [os.path.basename(x) for x in cp.controller_lock_paths(
                cimp_mod, "pNew", cfg=eff_n, live_macs=gate_n["live_macs"])]
            import hashlib
            self.assertIn("mac-%s.lock" % hashlib.sha256(nic_u.encode("utf-8")).hexdigest()[:24], lock_names)

            # CIMP_BENCH_MAC overriding pNew's configured onboard NIC with the USB NIC of the same bench is refused
            with self._patched_env({"CIMP_BENCH_MAC": nic_u}):
                eff_e, _, cards_e = cimp_mod.resolve("pNew")
                with self.assertRaises(cp.BenchIdentityConflictError) as cm_e:
                    cp.enforce_bench_gate(cimp_mod, "pNew", eff_e, action="burn", cards=cards_e,
                                          backend_fn=lambda *a, **k: onboard_usb)
                self.assertIn("CIMP_BENCH_MAC", str(cm_e.exception))

            # USB-only bench: allowed, with a warning that identity is bound to a removable adapter
            cp.clear_burnstate(cimp_mod, "pNew")
            for p_clear in ("pU",):
                cp.clear_burnstate(cimp_mod, p_clear)
            cfg4 = cimp_mod.load_file()
            cfg4["profiles"]["pNew"]["bench_mac"] = nic_u
            cimp_mod.save_file(cfg4)
            usb_only = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                        "live_macs": [nic_u], "usb_macs": [nic_u], "err": ""}
            eff_n2, _, cards_n2 = cimp_mod.resolve("pNew")
            gate_usb = cp.enforce_bench_gate(cimp_mod, "pNew", eff_n2, action="status", cards=cards_n2,
                                             check_owed=False, backend_fn=lambda *a, **k: usb_only)
            self.assertTrue(gate_usb["ok"], gate_usb)
            self.assertIn("removable adapter", gate_usb["warning"])
            gate_mixed = cp.enforce_bench_gate(cimp_mod, "pNew", eff_n2, action="status", cards=cards_n2,
                                               check_owed=False, backend_fn=lambda *a, **k: onboard_usb)
            self.assertTrue(gate_mixed["ok"], gate_mixed)
            self.assertEqual(gate_mixed["warning"], "")

    def test_bench_id_only_owing_record_and_bond_slave_probe(self):
        import hashlib
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a = "00:00:5e:00:30:01"
        live_a = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                  "live_macs": [nic_a], "usb_macs": [], "err": ""}
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            for k in ("bench_mac", "wol_mac", "bench_id"):
                cfg["profiles"]["default"].pop(k, None)
            cfg["profiles"]["p2"] = dict(base, bench_id="benchA", bench_mac="", wol_mac="", card="x")
            cfg["profiles"]["p1"] = dict(base, bench_id="", bench_mac=nic_a, wol_mac="", card="x")
            cimp_mod.save_file(cfg)
            # Earlier-build state: p2 (bench_id only) armed, written with a bench_id stamp and no NIC MACs, and the
            # bench's anchor has since gone missing.
            doc = {"burnstate_format": 2, "armed_boot_id": "bid-p2-benchA", "reason": "burn", "card": "x",
                   "bench_id": "benchA", "source_profile": "p2",
                   "verify_required": {"rc": "2", "burn_boot_id": "bid-p2-benchA", "plan_sha256": "cd" * 32,
                                       "snapshot_sha256": "ef" * 32, "card": "x"}}
            raw = (json.dumps(doc) + "\n").encode("utf-8")
            bdir = cp._bench_state_dir(cimp_mod, "p1")
            os.makedirs(bdir, exist_ok=True)
            shared = os.path.join(bdir, "bench-%s.json" % hashlib.sha256(b"benchA").hexdigest()[:16])
            own = cp.burnstate_path(cimp_mod, "p2")
            os.makedirs(os.path.dirname(own), exist_ok=True)
            cp._write_private_bytes(shared, raw, 0o600)
            cp._write_private_bytes(own, raw, 0o600)

            eff_1, _, cards_1 = cimp_mod.resolve("p1")
            gate_1 = cp.enforce_bench_gate(cimp_mod, "p1", eff_1, action="burn", cards=cards_1,
                                           backend_fn=lambda *a, **k: live_a)
            self.assertFalse(gate_1["ok"])
            self.assertIn("p2", gate_1["error"])
            self.assertIn("no NIC MAC stamp", gate_1["error"])
            self.assertIn("burnstate rebind --profile p1", gate_1["error"])
            self.assertEqual(cp.load_burnstate(cimp_mod, "p1").get("armed_boot_id"), "__conflict__")

            # A brand-new MAC profile on the same NIC is refused the same way (p1 removed first: one per bench)
            cfg2 = cimp_mod.load_file()
            del cfg2["profiles"]["p1"]
            cfg2["profiles"]["pN"] = dict(base, bench_id="", bench_mac=nic_a, wol_mac="", card="x")
            cimp_mod.save_file(cfg2)
            eff_n, _, cards_n = cimp_mod.resolve("pN")
            gate_n = cp.enforce_bench_gate(cimp_mod, "pN", eff_n, action="burn", cards=cards_n,
                                           backend_fn=lambda *a, **k: live_a)
            self.assertFalse(gate_n["ok"])
            self.assertIn("p2", gate_n["error"])

            # Owner REBIND absorbs them and stamps the live NICs; the armed state then holds pN.
            self.assertFalse(cp.rebind_bench_identity(cimp_mod, "pN", "REBIND pn", cfg=eff_n,
                                                      live_macs=[nic_a])[0])
            ok_rb, msg_rb = cp.rebind_bench_identity(cimp_mod, "pN", "REBIND pN", cfg=eff_n, live_macs=[nic_a])
            self.assertTrue(ok_rb, msg_rb)
            with open(cp.burnstate_path(cimp_mod, "pN"), encoding="utf-8") as fh:
                rb_doc = json.load(fh)
            self.assertEqual(rb_doc.get("live_macs"), [nic_a])
            gate_n2 = cp.enforce_bench_gate(cimp_mod, "pN", eff_n, action="burn", cards=cards_n,
                                            backend_fn=lambda *a, **k: live_a)
            self.assertFalse(gate_n2["ok"])
            self.assertIn("armed", gate_n2["error"])

            # A bench_id-only profile next to a MAC profile on the same NICs gets a one-profile message, not a
            # bare rebind steer.
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["pD"] = dict(base, bench_id="bench-d", bench_mac="", wol_mac="", card="x")
            cimp_mod.save_file(cfg3)
            eq_d = cp._resolve_bench_equivalence(cimp_mod, "pD", cp._identity_from_dict(cfg3["profiles"]["pD"]),
                                                 live_macs=[nic_a])
            msg_d = "; ".join(eq_d["conflicts"])
            self.assertIn("has no bench_mac", msg_d)
            self.assertIn("use profile 'pN'", msg_d)
            self.assertNotIn("MACs none", msg_d)
            err_d = str(cp.BenchIdentityConflictError(msg_d, profiles=["pN"], profile="pD"))
            self.assertIn("rebind does not merge two profiles of one bench", err_d)

        # Bond slaves (addr_assign_type 3) are read by their permanent address; the bond itself stays ignored.
        fake_net = os.path.join(self.home, "fake-bond-net")
        pci_dev = os.path.join(self.home, "fake-bond-devs", "pci0000:00", "0000:00:1f.6")
        os.makedirs(pci_dev, exist_ok=True)

        def _mk(name, mac, assign, dev=None, perm=None):
            d = os.path.join(fake_net, name)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "address"), "w") as fh:
                fh.write(mac + "\n")
            with open(os.path.join(d, "addr_assign_type"), "w") as fh:
                fh.write("%d\n" % assign)
            if dev:
                os.symlink(dev, os.path.join(d, "device"))
            if perm:
                os.makedirs(os.path.join(d, "bonding_slave"), exist_ok=True)
                with open(os.path.join(d, "bonding_slave", "perm_hwaddr"), "w") as fh:
                    fh.write(perm + "\n")

        _mk("bond0", "00:00:5e:00:40:01", 3)                                     # virtual bond: no device
        _mk("enp1s0", "00:00:5e:00:40:01", 3, pci_dev, perm="00:00:5e:00:40:01")
        _mk("enp2s0", "00:00:5e:00:40:01", 3, pci_dev, perm="00:00:5e:00:40:02")  # slave carrying the bond MAC
        _mk("enp3s0", "00:00:5e:00:40:09", 3, pci_dev)                           # cloned MAC, not a bond slave
        orig_run = cp.subprocess.run

        def _local_ssh(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                remote = cmd[-1].replace("/sys/class/net/*", fake_net + "/*")
                return orig_run(["/bin/sh", "-c", remote], capture_output=True, text=True, timeout=10)
            return orig_run(cmd, *args, **kwargs)

        with mock.patch.object(cp.subprocess, "run", side_effect=_local_ssh):
            res = cp.read_remote_bench_identity(dict(os.environ), [], {"bench_dir": os.path.join(self.home, "nb")})
        self.assertTrue(res["ok_ssh"], res)
        self.assertEqual(res["live_macs"], ["00:00:5e:00:40:01", "00:00:5e:00:40:02"])
        self.assertEqual(res["usb_macs"], [])

    def test_dual_physical_nic_bench_split_and_env_override_refused(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a = "00:00:5e:00:10:01"
        nic_b = "00:00:5e:00:10:02"
        dual_live = {
            "ok_ssh": True, "anchor_present": False, "bench_id": "",
            "anchor_macs": [], "live_macs": [nic_a, nic_b], "err": "",
        }

        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["pA"] = dict(base, bench_id="", bench_mac=nic_a, wol_mac="", card="x")
            cimp_mod.save_file(cfg)

            # pA arms the dual-NIC bench (with verify_required pending)
            cp.mark_boot_armed(
                cimp_mod, "pA", "x", "bid-dual-1", "burn",
                plan_sha256="aa" * 32, live_macs=[nic_a, nic_b],
            )

            # Now configure pB pointing at the second physical NIC of the same bench
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["pB"] = dict(base, bench_id="", bench_mac="", wol_mac=nic_b, card="x")
            cimp_mod.save_file(cfg2)

            # pB targeting the second physical NIC on the same bench MUST raise BenchIdentityConflictError naming both!
            eff_b, _, cards_b = cimp_mod.resolve("pB")
            with self.assertRaises(cp.BenchIdentityConflictError) as cm_ab:
                cp.enforce_bench_gate(
                    cimp_mod, "pB", eff_b, action="burn", cards=cards_b,
                    backend_fn=lambda *a, **k: dual_live,
                )
            self.assertIn("pA", str(cm_ab.exception))
            self.assertIn("pB", str(cm_ab.exception))

            # load_burnstate with live_macs also detects the split conflict and surfaces owed summaries
            bs_b = cp.load_burnstate(cimp_mod, "pB", cfg=eff_b, live_macs=[nic_a, nic_b])
            self.assertEqual(bs_b.get("armed_boot_id"), "__conflict__")
            self.assertTrue(
                any((s.get("armed_boot_id") == "bid-dual-1") for s in (bs_b.get("_conflict_owed_summaries") or [])),
                bs_b,
            )

            # Env overrides CIMP_WOL_MAC / CIMP_BENCH_MAC with a fresh profile also raise BenchIdentityConflictError!
            for env_key in ("CIMP_WOL_MAC", "CIMP_BENCH_MAC"):
                with self.subTest(env_override=env_key):
                    with self._patched_env({env_key: nic_b}):
                        eff_f, _, cards_f = cimp_mod.resolve("fresh_env_split")
                        with self.assertRaises(cp.BenchIdentityConflictError) as cm_env:
                            cp.enforce_bench_gate(
                                cimp_mod, "fresh_env_split", eff_f, action="hunt", cards=cards_f,
                                backend_fn=lambda *a, **k: dual_live,
                            )
                        self.assertIn("pA", str(cm_env.exception))
                        self.assertIn("fresh_env_split", str(cm_env.exception))

    def test_legacy_replan_die_id_backfill_journal_and_missing_snapshot_fail_closed(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        self._register_card()
        with open(self.SNAP, encoding="utf-8") as fh:
            snap_obj = json.load(fh)
        snap_copy = os.path.join(self.home, "legacy-a1-snap.json")
        with open(snap_copy, "w", encoding="utf-8") as fh:
            json.dump(snap_obj, fh)
        snap_raw_sha = fc.sha256_file(snap_copy).lower()
        snap_canon_sha = cp.canonical_snapshot_sha256(snap_copy)
        snap_die_sha = cp.snapshot_die_id_sha256(snap_copy)
        self.assertTrue(snap_canon_sha)
        self.assertTrue(snap_die_sha)

        # Build a genuinely different die snapshot (distinct rows 8..15)
        other_obj = json.loads(json.dumps(snap_obj))
        other_obj["rows"][8] = "0x12345678"
        other_obj["rows"][9] = "0x9abcdef0"
        other_snap = os.path.join(self.home, "other-die-snap.json")
        with open(other_snap, "w", encoding="utf-8") as fh:
            json.dump(other_obj, fh)
        other_die_sha = cp.snapshot_die_id_sha256(other_snap)
        self.assertNotEqual(other_die_sha, snap_die_sha)

        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])

            # (a) Legacy replan_required missing die_id_sha256 & canonical_sha256 WITH local snapshot present
            cfg["profiles"]["leg_backfill"] = dict(base, bench_id="", bench_mac="00:00:5e:00:51:01", wol_mac="", card="a1")
            cimp_mod.save_file(cfg)
            bs_path = cp.burnstate_path(cimp_mod, "leg_backfill")
            os.makedirs(os.path.dirname(bs_path), exist_ok=True)
            legacy_rp_doc = {
                "armed_boot_id": "",
                "cycled_boot_id": "bid-leg-2",
                "bench_mac": "00:00:5e:00:51:01",
                "mac_set": ["00:00:5e:00:51:01"],
                "replan_required": [{
                    "abandoned_plan_sha256": "11" * 32,
                    "abandoned_snapshot_sha256": snap_raw_sha,
                    "abandoned_snapshot_path": snap_copy,
                    "card": "a1",
                    "burn_boot_id": "bid-leg-1",
                    "abandon_ts": "2026-01-01T00:00:00Z",
                }],
            }
            cp._write_private_bytes(bs_path, (json.dumps(legacy_rp_doc) + "\n").encode("utf-8"), 0o600)

            bf_bs = cp.backfill_legacy_retirement_shas(cimp_mod, "leg_backfill", legacy_rp_doc)
            bf_rps = cp._extract_replan_list(bf_bs)
            self.assertEqual(len(bf_rps), 1)
            self.assertEqual(bf_rps[0].get("die_id_sha256"), snap_die_sha)
            self.assertEqual(bf_rps[0].get("abandoned_snapshot_canonical_sha256"), snap_canon_sha)

            # Renamed card label + changed group selection (new plan SHA) on SAME die -> REFUSED!
            ok_ren, msg_ren = cp.check_plan_not_abandoned(
                cimp_mod, "leg_backfill",
                plan_sha256="22" * 32,
                snapshot_sha256="33" * 32,
                snapshot_canonical_sha256="44" * 32,
                card_label="a1_renamed",
                die_id_sha256=snap_die_sha,
            )
            self.assertFalse(ok_ren)
            self.assertIn("abandoned", msg_ren)

            # Genuinely DIFFERENT die -> ALLOWED!
            ok_diff, msg_diff = cp.check_plan_not_abandoned(
                cimp_mod, "leg_backfill",
                plan_sha256="55" * 32,
                snapshot_path=other_snap,
                card_label="card_b",
                die_id_sha256=other_die_sha,
            )
            self.assertTrue(ok_diff, msg_diff)

            # Unknown die_id on another card label -> REFUSED naming the blocking card 'a1'
            ok_unk, msg_unk = cp.check_plan_not_abandoned(
                cimp_mod, "leg_backfill",
                plan_sha256="55" * 32,
                card_label="card_b",
            )
            self.assertFalse(ok_unk)
            self.assertIn("a1", msg_unk)

            # (b) Already-SUSPECT-acked legacy abandon present ONLY in burnstate-journal.jsonl
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["leg_journal"] = dict(base, bench_id="", bench_mac="00:00:5e:00:52:01", wol_mac="", card="a1")
            cimp_mod.save_file(cfg2)
            cp.append_burnstate_journal(cimp_mod, "leg_journal", {
                "event": "abandon_verify",
                "card": "a1",
                "verify_required": {
                    "rc": 2,
                    "burn_boot_id": "bid-j-1",
                    "plan_sha256": "66" * 32,
                    "snapshot_sha256": snap_raw_sha,
                    "snapshot_path": snap_copy,
                    "card": "a1",
                },
                "ts": "2026-01-01T01:00:00Z",
            })
            bs_j = cp.load_burnstate(cimp_mod, "leg_journal")
            self.assertIn("66" * 32, cp._extract_retired_plan_shas(bs_j))
            self.assertIn(snap_canon_sha, cp._extract_retired_snap_canon_shas(bs_j))
            # Renamed card reusing the abandoned snapshot (even reformatted with same canonical SHA) -> REFUSED!
            ok_j_reuse, _ = cp.check_plan_not_abandoned(
                cimp_mod, "leg_journal",
                plan_sha256="77" * 32,
                snapshot_sha256="88" * 32,
                snapshot_canonical_sha256=snap_canon_sha,
                card_label="renamed_j",
                die_id_sha256=snap_die_sha,
            )
            self.assertFalse(ok_j_reuse)

            # (c) Missing/deleted local snapshot -> empty die_id_sha256 fails closed bench-wide on EVERY card!
            os.unlink(snap_copy)
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["leg_nosnap"] = dict(base, bench_id="", bench_mac="00:00:5e:00:53:01", wol_mac="", card="a1")
            cimp_mod.save_file(cfg3)
            bs_ns_path = cp.burnstate_path(cimp_mod, "leg_nosnap")
            os.makedirs(os.path.dirname(bs_ns_path), exist_ok=True)
            cp._write_private_bytes(
                bs_ns_path,
                (json.dumps({
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-ns-2",
                    "bench_mac": "00:00:5e:00:53:01",
                    "mac_set": ["00:00:5e:00:53:01"],
                    "replan_required": [{
                        "abandoned_plan_sha256": "99" * 32,
                        "abandoned_snapshot_sha256": "aa" * 32,
                        "abandoned_snapshot_path": snap_copy,
                        "card": "a1",
                        "burn_boot_id": "bid-ns-1",
                    }],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            ok_other_card, msg_other_card = cp.check_plan_not_abandoned(
                cimp_mod, "leg_nosnap",
                plan_sha256="cc" * 32,
                snapshot_path=other_snap,
                card_label="totally_different_card",
                die_id_sha256=other_die_sha,
            )
            self.assertFalse(ok_other_card)
            self.assertIn("legacy replan_required", msg_other_card)
            self.assertIn("blocks bench-wide", msg_other_card)

    def test_legacy_dieless_replan_needs_typed_bind_and_retires_older_snapshots_of_die(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        self._register_card()
        with open(self.SNAP, encoding="utf-8") as fh:
            base_obj = json.load(fh)

        def _snap(name, rows=None, utc=None):
            obj = json.loads(json.dumps(base_obj))
            for i, v in (rows or {}).items():
                obj["rows"][i] = v
            if utc:
                obj["utc"] = utc
            p = os.path.join(self.home, name)
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(obj, fh)
            return p

        a1_pre = _snap("a1-preburn.json", utc="2025-12-31T00:00:00Z")
        a1_older = _snap("a1-older.json", rows={100: "0x00000001"})
        a1_fresh = _snap("a1-fresh.json", rows={100: "0x00000003"}, utc="2026-02-02T00:00:00Z")
        x_snap = _snap("x-other-die.json", rows={8: "0x12345678", 9: "0x9abcdef0"})
        die_a1 = cp.snapshot_die_id_sha256(a1_pre)
        self.assertTrue(die_a1)
        self.assertEqual(cp.snapshot_die_id_sha256(a1_older), die_a1)
        self.assertEqual(cp.snapshot_die_id_sha256(a1_fresh), die_a1)
        self.assertNotEqual(cp.snapshot_die_id_sha256(x_snap), die_a1)
        pre_sha = fc.sha256_file(a1_pre).lower()

        def _check(path, card, allow=False):
            return cp.check_plan_not_abandoned(
                cimp_mod, "leg_bind", plan_sha256="cd" * 32, snapshot_path=path, card_label=card,
                allow_fresh_replan=allow,
            )

        def _journal(event):
            jp = cp.burnstate_journal_path(cimp_mod, "leg_bind")
            if not os.path.isfile(jp):
                return []
            with open(jp, encoding="utf-8") as fh:
                return [e for e in (json.loads(ln) for ln in fh if ln.strip()) if e.get("event") == event]

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["leg_bind"] = dict(
                cfg["profiles"]["default"], bench_id="", bench_mac="00:00:5e:00:54:01", wol_mac="", card="a1",
            )
            cimp_mod.save_file(cfg)
            bs_path = cp.burnstate_path(cimp_mod, "leg_bind")
            os.makedirs(os.path.dirname(bs_path), exist_ok=True)
            # Old-format abandon of a1 whose snapshot is gone: no die_id can be recovered. a1 also has a pre-burn
            # Stage 1 [R] capture recorded BEFORE the abandon.
            cp._write_private_bytes(bs_path, (json.dumps({
                "armed_boot_id": "",
                "cycled_boot_id": "bid-lb-2",
                "bench_mac": "00:00:5e:00:54:01",
                "mac_set": ["00:00:5e:00:54:01"],
                "replan_required": [{
                    "abandoned_plan_sha256": "99" * 32,
                    "abandoned_snapshot_sha256": "aa" * 32,
                    "abandoned_snapshot_path": os.path.join(self.home, "gone-a1.json"),
                    "card": "a1",
                    "burn_boot_id": "bid-lb-1",
                    "abandon_ts": "2026-01-01T00:00:00Z",
                }],
                "fresh_cold_captures": [{
                    "snapshot_sha256": pre_sha,
                    "canonical_sha256": cp.canonical_snapshot_sha256(a1_pre),
                    "die_id_sha256": die_a1,
                    "boot_id": "bid-lb-0",
                    "dsov": 1,
                    "card": "a1",
                    "ts": "2025-12-31T00:00:00Z",
                }],
            }) + "\n").encode("utf-8"), 0o600)

            # 1. A fresh capture of a DIFFERENT card never clears the die-less a1 entry.
            cp.record_fresh_cold_capture(cimp_mod, "leg_bind", snap_path=x_snap, boot_id="bid-lb-3", card_label="x")
            ok_x, msg_x = _check(x_snap, "x", allow=True)
            self.assertFalse(ok_x)
            self.assertIn("bind-replan --card a1", msg_x)
            self.assertIn("REPLAN a1", msg_x)
            self.assertFalse(cp.clear_replan_required_for_new_plan(
                cimp_mod, "leg_bind", new_plan_sha256="cd" * 32, new_snapshot_path=x_snap, card_label="x",
            ))
            self.assertFalse(cp.clear_replan_required_for_new_plan(
                cimp_mod, "leg_bind", new_plan_sha256="cd" * 32, new_snapshot_path=x_snap, card_label="x",
                fresh_capture=True, captured_boot_id="bid-lb-3b", captured_ts=cp._utc_now_iso(),
            ))
            self.assertEqual(len(cp.get_replan_required(cimp_mod, "leg_bind", "x")), 1)
            self.assertEqual(_journal("replan_cleared"), [])

            # 2. Binding needs the abandoned card's own post-abandon capture (the pre-burn capture does not count).
            ok_bx, msg_bx = cp.bind_legacy_replan(cimp_mod, "leg_bind", "x", "REPLAN x", source="test")
            self.assertFalse(ok_bx)
            self.assertIn("no die-less legacy replan_required for card 'x'", msg_bx)
            ok_b0, msg_b0 = cp.bind_legacy_replan(cimp_mod, "leg_bind", "a1", "REPLAN a1", source="test")
            self.assertFalse(ok_b0)
            self.assertIn("no fresh cold capture of card 'a1'", msg_b0)

            # 3. Owner-only, TTY-only, exact unstripped REPLAN <card>.
            cp.record_fresh_cold_capture(cimp_mod, "leg_bind", snap_path=a1_fresh, boot_id="bid-lb-4", card_label="a1")
            buf_nt = io.StringIO()
            with redirect_stdout(buf_nt), mock.patch.object(sys.stdin, "isatty", return_value=False), \
                 mock.patch("builtins.input", side_effect=AssertionError("prompted without a TTY")):
                self.assertEqual(
                    cimp_mod.main(["--profile", "leg_bind", "burnstate", "bind-replan", "--card", "a1"]), 1)
            self.assertIn("interactive terminal", buf_nt.getvalue())
            for bad in ("", "REPLAN", "REPLAN x", "replan a1", "REPLAN a1 ", " REPLAN a1", "REPLAN  a1"):
                buf_b = _tty_buf()
                with redirect_stdout(buf_b), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=bad):
                    self.assertEqual(
                        cimp_mod.main(["--profile", "leg_bind", "burnstate", "bind-replan", "--card", "a1"]), 1)
                self.assertIn("REPLAN a1", buf_b.getvalue())
            self.assertEqual(_journal("replan_bound"), [])
            self.assertFalse(_check(x_snap, "x")[0])
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="REPLAN a1"):
                self.assertEqual(
                    cimp_mod.main(["--profile", "leg_bind", "burnstate", "bind-replan", "--card", "a1"]), 0,
                    buf_ok.getvalue())
            bound_evts = _journal("replan_bound")
            self.assertEqual(len(bound_evts), 1)
            self.assertEqual(bound_evts[0]["typed"], "REPLAN a1")
            self.assertEqual(bound_evts[0]["capture"]["snapshot_sha256"], fc.sha256_file(a1_fresh).lower())
            self.assertEqual(os.stat(cp.burnstate_journal_path(cimp_mod, "leg_bind")).st_mode & 0o777, 0o600)
            rps = cp._extract_replan_list(cp.load_burnstate(cimp_mod, "leg_bind"))
            self.assertEqual(len(rps), 1)
            self.assertEqual(cp._replan_entry_die(rps[0]), die_a1)

            # The bound entry is die-scoped: the other card plans freely, a1's older snapshot is still refused.
            ok_x2, msg_x2 = _check(x_snap, "x")
            self.assertTrue(ok_x2, msg_x2)
            self.assertFalse(_check(a1_older, "a1")[0])

            # 4. The a1 fresh capture clears it; the retired copy is bound to a1's die.
            ok_f, msg_f = _check(a1_fresh, "a1", allow=True)
            self.assertTrue(ok_f, msg_f)
            self.assertTrue(cp.clear_replan_required_for_new_plan(
                cimp_mod, "leg_bind", new_plan_sha256="ef" * 32, new_snapshot_path=a1_fresh, card_label="a1",
            ))
            self.assertEqual(cp.get_replan_required(cimp_mod, "leg_bind", "a1"), [])
            self.assertEqual(len(_journal("replan_cleared")), 1)
            bs_after = cp.load_burnstate(cimp_mod, "leg_bind")
            self.assertTrue(any(
                str(e.get("die_id_sha256") or "") == die_a1 for e in cp._extract_retired_entries(bs_after)
            ))

            # 5. Every older snapshot of the abandoned die stays retired after the clear, under any label.
            for path in (a1_pre, a1_older):
                for card in ("a1", "a1r"):
                    ok_old, msg_old = _check(path, card)
                    self.assertFalse(ok_old, (path, card))
                    self.assertIn("Stage 1 [R]", msg_old)
            self.assertTrue(_check(a1_fresh, "a1")[0])
            self.assertTrue(_check(x_snap, "x")[0])

    def _legacy_replan_env(self, profile, mac, state, journal=None):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp

        with open(self.SNAP, encoding="utf-8") as fh:
            base_obj = json.load(fh)

        def _snap(name, rows=None, utc=None):
            obj = json.loads(json.dumps(base_obj))
            for i, v in (rows or {}).items():
                obj["rows"][i] = v
            if utc:
                obj["utc"] = utc
            p = os.path.join(self.home, "%s-%s" % (profile, name))
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(obj, fh)
            return p

        cfg = cimp_mod.load_file()
        cfg["profiles"][profile] = dict(
            cfg["profiles"]["default"], bench_id="", bench_mac=mac, wol_mac="", card="a1",
        )
        cimp_mod.save_file(cfg)
        bs_path = cp.burnstate_path(cimp_mod, profile)
        os.makedirs(os.path.dirname(bs_path), exist_ok=True)
        data = {"armed_boot_id": "", "bench_mac": mac, "mac_set": [mac]}
        data.update(state)
        cp._write_private_bytes(bs_path, (json.dumps(data) + "\n").encode("utf-8"), 0o600)
        if journal:
            jp = cp.burnstate_journal_path(cimp_mod, profile)
            cp._write_private_bytes(jp, "".join(json.dumps(e) + "\n" for e in journal).encode("utf-8"), 0o600)
        return cimp_mod, cp, _snap

    def test_bound_legacy_replan_survives_clean_verify_of_another_die_under_its_label(self):
        self._register_card()
        with self._patched_env():
            die_a1 = "a1" * 32
            die_x = "d0" * 32
            bound = {
                "abandoned_plan_sha256": "91" * 32, "abandoned_snapshot_sha256": "92" * 32, "card": "a1",
                "burn_boot_id": "bid-l1-1", "abandon_ts": "2026-01-01T00:00:00Z",
                "bound_die_id_sha256": die_a1, "bound_snapshot_sha256": "93" * 32, "bound_boot_id": "bid-l1-2",
            }
            vr = {"plan_sha256": "94" * 32, "snapshot_sha256": "95" * 32, "die_id_sha256": die_x, "card": "a1",
                  "burn_boot_id": "bid-l1-3", "rc": 0}
            cimp_mod, cp, _snap = self._legacy_replan_env("rp_l1", "00:00:5e:00:54:11", {
                "cycled_boot_id": "bid-l1-4", "replan_required": [bound], "verify_required": vr,
            })
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "rp_l1", "a1", 0, plan_sha256="94" * 32, snapshot_sha256="95" * 32,
                after_boot_id="bid-l1-4",
            ))
            bs = cp.load_burnstate(cimp_mod, "rp_l1")
            self.assertEqual(cp._extract_vr_list(bs), [])
            rps = cp._extract_replan_list(bs)
            self.assertEqual(len(rps), 1)
            self.assertEqual(cp._replan_entry_die(rps[0]), die_a1)

            # A clean verify of the bound die itself still retires the entry.
            cimp_mod, cp, _snap = self._legacy_replan_env("rp_l1b", "00:00:5e:00:54:12", {
                "cycled_boot_id": "bid-l1-4", "replan_required": [bound],
                "verify_required": dict(vr, die_id_sha256=die_a1),
            })
            self.assertTrue(cp.clear_verify_required(
                cimp_mod, "rp_l1b", "a1", 0, plan_sha256="94" * 32, snapshot_sha256="95" * 32,
                after_boot_id="bid-l1-4",
            ))
            self.assertEqual(cp._extract_replan_list(cp.load_burnstate(cimp_mod, "rp_l1b")), [])

    def test_legacy_bind_refuses_capture_on_journal_abandon_boot_like_the_post_bind_gate(self):
        self._register_card()
        with self._patched_env():
            legacy = {"abandoned_plan_sha256": "81" * 32, "abandoned_snapshot_sha256": "82" * 32, "card": "a1",
                      "burn_boot_id": "bid-l2-1", "abandon_ts": "2026-01-01T00:00:00Z"}
            cimp_mod, cp, _snap = self._legacy_replan_env("rp_l2", "00:00:5e:00:54:21", {
                "cycled_boot_id": "bid-l2-ab", "replan_required": [legacy],
            }, journal=[{
                "event": "abandon_verify", "card": "a1", "burn_boot_id": "bid-l2-1",
                "plan_sha256": "81" * 32, "snapshot_sha256": "82" * 32,
                "last_verify_boot_id": "bid-l2-ab", "ts": "2026-01-01T00:00:00Z",
            }])
            fresh_ab = _snap("fresh-ab.json", rows={100: "0x00000005"}, utc="2026-02-02T00:00:00Z")
            fresh_new = _snap("fresh-new.json", rows={100: "0x00000007"}, utc="2026-02-03T00:00:00Z")
            self.assertTrue(cp.record_fresh_cold_capture(
                cimp_mod, "rp_l2", snap_path=fresh_ab, boot_id="bid-l2-ab", card_label="a1"))
            # The post-bind gate refuses this capture, so the bind must not offer it.
            ok_ab, msg_ab = cp.bind_legacy_replan(cimp_mod, "rp_l2", "a1", "REPLAN a1", source="test")
            self.assertFalse(ok_ab, msg_ab)
            self.assertIn("no fresh cold capture of card 'a1'", msg_ab)
            self.assertEqual(len(cp._extract_replan_list(cp.load_burnstate(cimp_mod, "rp_l2"))), 1)
            self.assertFalse(cp._replan_entry_die(cp._extract_replan_list(cp.load_burnstate(cimp_mod, "rp_l2"))[0]))

            self.assertTrue(cp.record_fresh_cold_capture(
                cimp_mod, "rp_l2", snap_path=fresh_new, boot_id="bid-l2-new", card_label="a1"))
            ok_b, msg_b = cp.bind_legacy_replan(cimp_mod, "rp_l2", "a1", "REPLAN a1", source="test")
            self.assertTrue(ok_b, msg_b)
            ok_p, msg_p = cp.check_plan_not_abandoned(
                cimp_mod, "rp_l2", plan_sha256="83" * 32, snapshot_path=fresh_new, card_label="a1",
                allow_fresh_replan=True,
            )
            self.assertTrue(ok_p, msg_p)
            self.assertFalse(cp.check_plan_not_abandoned(
                cimp_mod, "rp_l2", plan_sha256="83" * 32, snapshot_path=fresh_ab, card_label="a1",
                allow_fresh_replan=True,
            )[0])

    def test_unlabeled_dieless_legacy_replan_has_a_working_typed_exit(self):
        self._register_card()
        with self._patched_env():
            unlabeled = {"abandoned_plan_sha256": "71" * 32, "abandoned_snapshot_sha256": "72" * 32, "card": "",
                         "burn_boot_id": "bid-l3-1", "abandon_ts": "2026-01-01T00:00:00Z"}
            labeled = {"abandoned_plan_sha256": "73" * 32, "abandoned_snapshot_sha256": "74" * 32, "card": "b2",
                       "burn_boot_id": "bid-l3-0", "abandon_ts": "2026-01-01T00:00:00Z"}
            cimp_mod, cp, _snap = self._legacy_replan_env("rp_l3", "00:00:5e:00:54:31", {
                "cycled_boot_id": "bid-l3-2", "replan_required": [unlabeled, labeled],
            })
            a1_fresh = _snap("a1-fresh.json", rows={100: "0x00000009"}, utc="2026-02-02T00:00:00Z")
            x_snap = _snap("x-other.json", rows={8: "0x12345678", 9: "0x9abcdef0"})
            die_a1 = cp.snapshot_die_id_sha256(a1_fresh)
            ok_x, msg_x = cp.check_plan_not_abandoned(
                cimp_mod, "rp_l3", plan_sha256="75" * 32, snapshot_path=x_snap, card_label="x")
            self.assertFalse(ok_x)
            self.assertTrue(cp.record_fresh_cold_capture(
                cimp_mod, "rp_l3", snap_path=a1_fresh, boot_id="bid-l3-3", card_label="a1"))
            # Ambiguous while a labeled die-less entry is also active: refused with what to do first.
            ok_amb, msg_amb = cp.bind_legacy_replan(cimp_mod, "rp_l3", "a1", "REPLAN a1", source="test")
            self.assertFalse(ok_amb)
            self.assertIn("bind the labeled entries first", msg_amb)

            cimp_mod, cp, _snap = self._legacy_replan_env("rp_l3b", "00:00:5e:00:54:32", {
                "cycled_boot_id": "bid-l3-2", "replan_required": [unlabeled],
            })
            ok_x, msg_x = cp.check_plan_not_abandoned(
                cimp_mod, "rp_l3b", plan_sha256="75" * 32, snapshot_path=x_snap, card_label="x")
            self.assertFalse(ok_x)
            self.assertIn("no recorded card label", msg_x)
            self.assertIn("bind-replan --card <label>", msg_x)
            self.assertNotIn("'<card>'", msg_x)
            self.assertTrue(cp.record_fresh_cold_capture(
                cimp_mod, "rp_l3b", snap_path=a1_fresh, boot_id="bid-l3-3", card_label="a1"))
            ok_b, msg_b = cp.bind_legacy_replan(cimp_mod, "rp_l3b", "a1", "REPLAN a1", source="test")
            self.assertTrue(ok_b, msg_b)
            rps = cp._extract_replan_list(cp.load_burnstate(cimp_mod, "rp_l3b"))
            self.assertEqual(len(rps), 1)
            self.assertEqual(cp._replan_entry_die(rps[0]), die_a1)
            self.assertEqual(rps[0].get("bound_card"), "a1")
            self.assertEqual(rps[0].get("card"), "")
            self.assertTrue(cp.check_plan_not_abandoned(
                cimp_mod, "rp_l3b", plan_sha256="75" * 32, snapshot_path=x_snap, card_label="x")[0])
            ok_f, msg_f = cp.check_plan_not_abandoned(
                cimp_mod, "rp_l3b", plan_sha256="76" * 32, snapshot_path=a1_fresh, card_label="a1",
                allow_fresh_replan=True)
            self.assertTrue(ok_f, msg_f)
            self.assertTrue(cp.clear_replan_required_for_new_plan(
                cimp_mod, "rp_l3b", new_plan_sha256="76" * 32, new_snapshot_path=a1_fresh, card_label="a1",
            ))
            self.assertEqual(cp._extract_replan_list(cp.load_burnstate(cimp_mod, "rp_l3b")), [])

    def test_replan_clear_waits_for_suspect_ack_and_older_die_snapshots_stay_retired(self):
        import io
        import shutil
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_plan as cp
        import ffcheck as fc

        pdir, plan_p, _rdir = self._register_card()
        with self._patched_env():
            snap0 = os.path.join(pdir, "snap-orig.json")
            shutil.copy2(self.SNAP, snap0)
            psha = fc.sha256_file(plan_p)
            s0_sha = fc.sha256_file(snap0)
            with open(snap0, encoding="utf-8") as fh:
                obj0 = json.load(fh)
            older = json.loads(json.dumps(obj0))
            older["rows"][100] = "0x00000001"
            snap_older = os.path.join(pdir, "snap-older-preburn.json")
            with open(snap_older, "w", encoding="utf-8") as fh:
                json.dump(older, fh)
            fresh = json.loads(json.dumps(obj0))
            fresh["utc"] = "2026-02-02T00:00:00Z"
            snap_fresh = os.path.join(pdir, "snap-fresh.json")
            with open(snap_fresh, "w", encoding="utf-8") as fh:
                json.dump(fresh, fh)
            die0 = cp.snapshot_die_id_sha256(snap0)
            self.assertEqual(cp.snapshot_die_id_sha256(snap_older), die0)

            cp.mark_boot_armed(
                cimp_mod, "default", "x", "bid-m1-1", "burn",
                plan_sha256=psha, snapshot_sha256=s0_sha, plan_path=plan_p, snapshot_path=snap0,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-m1-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            cp.record_verify_attempt(cimp_mod, "default", verify_rc=3, after_boot_id="bid-m1-2", dsov=1, card_label="x")
            ok_ab, msg_ab = cp.abandon_verify_required(cimp_mod, "default", "x", "ABANDON x", source="test")
            self.assertTrue(ok_ab, msg_ab)
            cp.record_fresh_cold_capture(cimp_mod, "default", snap_path=snap_fresh, boot_id="bid-m1-3", card_label="x")

            def _cleared_events():
                jp = cp.burnstate_journal_path(cimp_mod, "default")
                with open(jp, encoding="utf-8") as fh:
                    return [e for e in (json.loads(ln) for ln in fh if ln.strip()) if e.get("event") == "replan_cleared"]

            # Fresh capture BEFORE the SUSPECT ack: refused with the SUSPECT exit, nothing cleared or journaled.
            ok_pre, msg_pre = cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=psha, snapshot_path=snap_fresh, card_label="x",
                allow_fresh_replan=True,
            )
            self.assertFalse(ok_pre)
            self.assertIn("type SUSPECT first", msg_pre)
            self.assertIn("./cimp burnstate ack-suspect --card x", msg_pre)
            self.assertFalse(cp.clear_replan_required_for_new_plan(
                cimp_mod, "default", new_plan_sha256=psha, new_snapshot_path=snap_fresh, card_label="x",
            ))
            self.assertEqual(_cleared_events(), [])
            self.assertEqual(len(cp.get_replan_required(cimp_mod, "default", "x")), 1)
            plan_new = os.path.join(pdir, "x-plan-before-ack.json")
            a_pl = cp.build_parser().parse_args([
                snap_fresh, "--card", "x", "--yes", "--outdir", pdir, "--out", plan_new, "--register",
            ])
            a_pl.profile = "default"
            buf_pl = io.StringIO()
            with redirect_stdout(buf_pl):
                self.assertEqual(cp.run_plan(cimp_mod, a_pl), 1, buf_pl.getvalue())
            self.assertIn("type SUSPECT first", buf_pl.getvalue())
            self.assertFalse(os.path.exists(plan_new))
            self.assertEqual(_cleared_events(), [])

            # After the ack the same fresh capture clears it, and it does not come back on reload.
            ok_ack, msg_ack = cp.ack_suspect(cimp_mod, "default", "x", "SUSPECT", source="test")
            self.assertTrue(ok_ack, msg_ack)
            self.assertEqual(len(cp.get_replan_required(cimp_mod, "default", "x")), 1)
            buf_pl2 = io.StringIO()
            with redirect_stdout(buf_pl2):
                self.assertEqual(cp.run_plan(cimp_mod, a_pl), 0, buf_pl2.getvalue())
            self.assertEqual(len(_cleared_events()), 1)
            self.assertEqual(cp.get_replan_required(cimp_mod, "default", "x"), [])
            self.assertEqual(cp._extract_replan_list(cp.load_burnstate(cimp_mod, "default")), [])

            # An older pre-burn snapshot of the same die (new canonical and raw SHA) stays retired under any label.
            for card in ("x", "x2"):
                ok_old, msg_old = cp.check_plan_not_abandoned(
                    cimp_mod, "default", plan_sha256="ab" * 32, snapshot_path=snap_older, card_label=card,
                )
                self.assertFalse(ok_old, card)
                self.assertIn("Stage 1 [R]", msg_old)
            ok_new, msg_new = cp.check_plan_not_abandoned(
                cimp_mod, "default", plan_sha256=fc.sha256_file(plan_new), snapshot_path=snap_fresh, card_label="x",
            )
            self.assertTrue(ok_new, msg_new)

    def test_identityless_retired_sidecar_outside_glob_and_legacy_migration(self):
        import fnmatch
        import glob as glob_mod
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["no_id_prof"] = dict(base, bench_id="", bench_mac="", wol_mac="", card="x")
            cimp_mod.save_file(cfg)

            ident = cp._bench_identity(cimp_mod, "no_id_prof")
            sc_paths = cp._retired_sidecar_paths(cimp_mod, "no_id_prof", ident)
            self.assertEqual(len(sc_paths), 1)
            self.assertEqual(os.path.basename(sc_paths[0]), "burnstate.retired.json")
            self.assertFalse(fnmatch.fnmatch(os.path.basename(sc_paths[0]), "*-burnstate.json"))

            # Seed pre-existing legacy retired-burnstate.json -> loaded and migrated to burnstate.retired.json
            pdir = cimp_mod.profile_dir("no_id_prof")
            os.makedirs(pdir, exist_ok=True)
            legacy_sc = os.path.join(pdir, "retired-burnstate.json")
            cp._write_private_bytes(
                legacy_sc,
                (json.dumps({
                    "burnstate_format": 2,
                    "retired_plan_shas": ["ab" * 32],
                    "retired_snapshot_raw_shas": ["cd" * 32],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_loaded = cp.load_burnstate(cimp_mod, "no_id_prof")
            self.assertIn("ab" * 32, cp._extract_retired_plan_shas(bs_loaded))
            self.assertIn("cd" * 32, cp._extract_retired_snap_raw_shas(bs_loaded))

            # Explicit write creates burnstate.retired.json outside *-burnstate.json
            cp._write_retired_sidecar(
                cimp_mod, "no_id_prof", ident, None,
                ["ab" * 32], ["cd" * 32], [], [],
            )
            new_sc = os.path.join(pdir, "burnstate.retired.json")
            self.assertTrue(os.path.isfile(new_sc))

            # Simulate older-build *-burnstate.json salvage/unlink -> burnstate.retired.json survives!
            for old_match in glob_mod.glob(os.path.join(pdir, "*-burnstate.json")):
                if os.path.basename(old_match) != "bench-burnstate.json":
                    os.unlink(old_match)
            self.assertFalse(os.path.exists(legacy_sc))
            self.assertTrue(os.path.isfile(new_sc))
            ok_ret, _ = cp.check_plan_not_abandoned(cimp_mod, "no_id_prof", plan_sha256="ab" * 32, card_label="x")
            self.assertFalse(ok_ret)

    def test_legacy_retired_sidecar_beside_current_sidecars_is_migrated_on_first_read(self):
        import glob as glob_mod
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["mig"] = dict(base, bench_id="", bench_mac="00:00:5e:00:71:01", wol_mac="", card="m")
            cimp_mod.save_file(cfg)
            ident = cp._bench_identity(cimp_mod, "mig")
            live = ["00:00:5e:00:71:01"]
            cp._write_retired_sidecar(cimp_mod, "mig", ident, None, ["ab" * 32], [], [], [], live_macs=live)
            pdir = cimp_mod.profile_dir("mig")
            os.makedirs(pdir, exist_ok=True)
            legacy_sc = os.path.join(pdir, "retired-burnstate.json")
            cp._write_private_bytes(
                legacy_sc,
                (json.dumps({"burnstate_format": 2, "retired_plan_shas": ["ee" * 32]}) + "\n").encode("utf-8"),
                0o600,
            )
            bs = cp.load_burnstate(cimp_mod, "mig", live_macs=live)
            self.assertIn("ee" * 32, cp._extract_retired_plan_shas(bs))
            self.assertFalse(os.path.lexists(legacy_sc))
            self.assertTrue(os.path.isfile(legacy_sc + ".migrated"))
            # An older build unlinking every *-burnstate.json in the profile dir no longer loses the retirement
            for old_match in glob_mod.glob(os.path.join(pdir, "*-burnstate.json")):
                if os.path.basename(old_match) != "bench-burnstate.json":
                    os.unlink(old_match)
            bs2 = cp.load_burnstate(cimp_mod, "mig", live_macs=live)
            self.assertIn("ee" * 32, cp._extract_retired_plan_shas(bs2))
            self.assertIn("ab" * 32, cp._extract_retired_plan_shas(bs2))

    def test_per_entry_abandon_pops_top_level_verify_exact_matching_and_cli_confirm(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["pe_iso"] = dict(base, bench_id="", bench_mac="00:00:5e:00:61:01", wol_mac="", card="y")
            cimp_mod.save_file(cfg)

            # Seed TWO entries: unlabeled legacy entry (card="") and labeled entry (card="y")
            bs_path = cp.burnstate_path(cimp_mod, "pe_iso")
            os.makedirs(os.path.dirname(bs_path), exist_ok=True)
            cp._write_private_bytes(
                bs_path,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-pe-2",
                    "bench_mac": "00:00:5e:00:61:01",
                    "mac_set": ["00:00:5e:00:61:01"],
                    "verify_required": {
                        "rc": 2, "burn_boot_id": "bid-pe-1a", "card": "",
                        "plan_sha256": "11" * 32, "snapshot_sha256": "22" * 32,
                    },
                    "verify_required_list": [
                        {
                            "rc": 2, "burn_boot_id": "bid-pe-1a", "card": "",
                            "plan_sha256": "11" * 32, "snapshot_sha256": "22" * 32,
                        },
                        {
                            "rc": 2, "burn_boot_id": "bid-pe-1b", "card": "y",
                            "plan_sha256": "33" * 32, "snapshot_sha256": "44" * 32,
                        },
                    ],
                }) + "\n").encode("utf-8"),
                0o600,
            )

            # Record cold verify attempt ONLY for entry y
            cp.record_verify_attempt(
                cimp_mod, "pe_iso", verify_rc=1, after_boot_id="bid-pe-2", dsov=1,
                card_label="y", plan_sha256="33" * 32, snapshot_sha256="44" * 32,
                detail="verify failed for y",
            )

            # CLI confirm screen for y shows y's per-entry metadata, and for x shows 'none'
            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            buf_y = _tty_buf()
            with redirect_stdout(buf_y), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="no"):
                cimp_mod.main(["--profile", "pe_iso", "burnstate", "clear-verify", "--card", "y"])
            self.assertIn("Last verify attempt (this entry): rc=1 dsov=1 boot=bid-pe-2", buf_y.getvalue())

            buf_x = _tty_buf()
            with redirect_stdout(buf_x), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="no"):
                rc_cli_x = cimp_mod.main(["--profile", "pe_iso", "burnstate", "clear-verify", "--card", "x"])
            self.assertEqual(rc_cli_x, 1)
            self.assertIn("cold DSOV=1 verify", buf_x.getvalue())

            # Abandon y -> MUST pop top-level last_verify_* keys from raw burnstate JSON!
            ok_ab_y, msg_ab_y = cp.abandon_verify_required(cimp_mod, "pe_iso", "y", "ABANDON y")
            self.assertTrue(ok_ab_y, msg_ab_y)
            with open(bs_path, encoding="utf-8") as fh:
                raw_after_y = json.load(fh)
            for k in ("last_verify_rc", "last_verify_boot_id", "last_verify_dsov", "last_verify_card"):
                self.assertNotIn(k, raw_after_y)

            # Remaining unlabeled entry x CANNOT borrow y's [V] attempt -> REFUSED!
            ok_ab_x, msg_ab_x = cp.abandon_verify_required(cimp_mod, "pe_iso", "x", "ABANDON x")
            self.assertFalse(ok_ab_x)
            self.assertIn("cold DSOV=1 verify", msg_ab_x)

            # Single-entry fallback in _resolve_vr_verify_meta requires card match even if top-level metadata exists
            fake_bs_single = {
                "verify_required": {"rc": 2, "burn_boot_id": "b1", "card": "", "plan_sha256": "11" * 32},
                "verify_required_list": [{"rc": 2, "burn_boot_id": "b1", "card": "", "plan_sha256": "11" * 32}],
                "last_verify_rc": 1, "last_verify_boot_id": "b2", "last_verify_dsov": 1, "last_verify_card": "y",
            }
            self.assertEqual(cp._resolve_vr_verify_meta(fake_bs_single, fake_bs_single["verify_required"]), (None, "", None))

            # record_verify_attempt refuses attaching to an unrelated single owed entry
            cp.clear_burnstate(cimp_mod, "pe_iso")
            cp.mark_boot_armed(cimp_mod, "pe_iso", "card_a", "bid-single-1", "burn", plan_sha256="aa" * 32)
            cp.record_cold_cycle(cimp_mod, "pe_iso", "bid-single-2", cycled_live_macs=_cyc_macs(cimp_mod, "pe_iso"))
            cp.record_verify_attempt(
                cimp_mod, "pe_iso", verify_rc=1, after_boot_id="bid-single-2", dsov=1,
                card_label="card_other", detail="unrelated card",
            )
            vr_a = cp.get_verify_required(cimp_mod, "pe_iso", "card_a")
            self.assertIsNotNone(vr_a)
            self.assertNotIn("last_verify_rc", vr_a)
            # Also refuses when plan_sha256 mismatches
            cp.record_verify_attempt(
                cimp_mod, "pe_iso", verify_rc=1, after_boot_id="bid-single-2", dsov=1,
                card_label="card_a", plan_sha256="ff" * 32, detail="wrong plan",
            )
            vr_a2 = cp.get_verify_required(cimp_mod, "pe_iso", "card_a")
            self.assertNotIn("last_verify_rc", vr_a2)
            # And refuses when card_label is empty for a labeled single entry
            cp.record_verify_attempt(
                cimp_mod, "pe_iso", verify_rc=1, after_boot_id="bid-single-2", dsov=1,
                card_label="", detail="empty label",
            )
            vr_a3 = cp.get_verify_required(cimp_mod, "pe_iso", "card_a")
            self.assertNotIn("last_verify_rc", vr_a3)

            # Corrupt unpaired entry reaches CLI confirm screen and prints 'Last verify (this entry): none'
            cp._write_private_bytes(
                bs_path,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-cor-2",
                    "bench_mac": "00:00:5e:00:61:01",
                    "mac_set": ["00:00:5e:00:61:01"],
                    "verify_required": {"rc": "unknown", "corrupt": True, "card": "z"},
                    "verify_required_list": [{"rc": "unknown", "corrupt": True, "card": "z"}],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            buf_z = _tty_buf()
            with redirect_stdout(buf_z), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="no"):
                cimp_mod.main(["--profile", "pe_iso", "burnstate", "clear-verify", "--card", "z"])
            self.assertIn("Last verify (this entry): none", buf_z.getvalue())

    def test_reanchor_bench_id_recovery_on_armed_bench_preserves_state(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "reanchor-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        def _confirm_init(prompt=""):
            return "INIT BENCH " + prompt.split("INIT BENCH ", 1)[1].split()[0]

        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            # Anchor cleanly while idle
            with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", side_effect=_confirm_init):
                self.assertEqual(cimp_mod.main(["config", "--init-bench-id"]), 0)
            bid_file = os.path.join(remote_bid_dir, "bench_id")
            with open(bid_file, encoding="utf-8") as fh:
                orig_bid = fh.read().strip().split()[0]

            # Arm bench with burn (armed_boot_id + verify_required pending)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-reanc-1", "burn", plan_sha256="aa" * 32)

            # Corrupt/delete remote anchor -> BOTH cmd_cycle and --init-bench-id refuse AND name --reanchor-bench-id
            for corrupt_mode in ("missing", "garbled"):
                if corrupt_mode == "missing":
                    if os.path.exists(bid_file):
                        os.unlink(bid_file)
                else:
                    with open(bid_file, "w", encoding="utf-8") as fh:
                        fh.write("line1\nline2-garbled\n")

                a_cyc = argparse.Namespace(profile="default", yes=True, offwait=None)
                buf_cyc = io.StringIO()
                with redirect_stdout(buf_cyc):
                    self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
                self.assertIn("--reanchor-bench-id", buf_cyc.getvalue())

                with self.assertRaises(SystemExit) as cm_init:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        cimp_mod.main(["config", "--init-bench-id"])
                self.assertIn("--reanchor-bench-id", str(cm_init.exception))

            # --reanchor-bench-id refuses non-TTY
            with self.assertRaises(SystemExit) as cm_nt:
                cimp_mod.main(["config", "--reanchor-bench-id"])
            self.assertIn("TTY", str(cm_nt.exception))

            # --reanchor-bench-id refuses wrong typed phrase
            with self.assertRaises(SystemExit) as cm_wp:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value="REANCHOR wrong"):
                    cimp_mod.main(["config", "--reanchor-bench-id"])
            self.assertIn("REANCHOR default", str(cm_wp.exception))

            # --reanchor-bench-id refuses disjoint live NICs (never merges another bench!)
            with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="00:00:5e:00:99:99")):
                with self.assertRaises(SystemExit) as cm_dis:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input", return_value="REANCHOR default"):
                        cimp_mod.main(["config", "--reanchor-bench-id"])
                self.assertIn("do not match", str(cm_dis.exception))

            # --reanchor-bench-id succeeds on TTY with matching NICs + exact REANCHOR default, preserving armed + verify_required!
            os.unlink(bid_file)
            buf_ra = _tty_buf()
            with redirect_stdout(buf_ra), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="REANCHOR default"):
                self.assertEqual(cimp_mod.main(["config", "--reanchor-bench-id"]), 0)
            self.assertIn("burnstate preserved", buf_ra.getvalue())
            self.assertTrue(os.path.isfile(bid_file))
            with open(bid_file, encoding="utf-8") as fh:
                rewritten = fh.read().strip()
            self.assertEqual(rewritten, "%s 00:00:5e:00:00:01" % orig_bid)

            # Verify burnstate-journal.jsonl recorded reanchor_bench_id and armed/verify-owed state is untouched!
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            with open(jpath, encoding="utf-8") as fh:
                events = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertTrue(any(ev.get("event") == "reanchor_bench_id" and ev.get("bench_id") == orig_bid for ev in events))
            bs_after = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs_after.get("armed_boot_id"), "bid-reanc-1")
            self.assertEqual(len(cp._extract_vr_list(bs_after)), 1)

    def test_reanchor_nic_replacement_on_armed_bench_readback_and_exact_tokens(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        a1, a2, a3 = "00:00:5e:00:00:01", "00:00:5e:00:00:02", "00:00:5e:00:00:03"
        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "nic-swap-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); "
            "printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -d %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=unreadable\\n'; "
            "elif [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)
        bid_file = os.path.join(remote_bid_dir, "bench_id")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        def _typed(answer, *argv):
            buf = _tty_buf()
            with redirect_stdout(buf), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value=answer):
                rc = cimp_mod.main(["config"] + list(argv))
            return rc, buf.getvalue()

        def _events():
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            if not os.path.exists(jpath):
                return []
            with open(jpath, encoding="utf-8") as fh:
                return [json.loads(ln) for ln in fh if ln.strip()]

        with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="%s,%s" % (a1, a2))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            # INIT BENCH is exact and unstripped like every other owner token
            for sloppy in ("INIT BENCH %s ", " INIT BENCH %s"):
                with self.assertRaises(SystemExit) as cm_sl:
                    with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch("builtins.input",
                                    side_effect=lambda pr="", f=sloppy: f % pr.split("INIT BENCH ", 1)[1].split()[0]):
                        cimp_mod.main(["config", "--init-bench-id"])
                self.assertIn("must type exact", str(cm_sl.exception))
            self.assertFalse(os.path.exists(bid_file))
            with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input",
                            side_effect=lambda pr="": "INIT BENCH " + pr.split("INIT BENCH ", 1)[1].split()[0]):
                self.assertEqual(cimp_mod.main(["config", "--init-bench-id"]), 0)
            with open(bid_file, encoding="utf-8") as fh:
                bid = fh.read().split()[0]
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-nic-1", "burn", plan_sha256="ab" * 32)

        # NIC a2 fails and is replaced by a3 while the bench is armed and owes a verify
        with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="%s,%s" % (a1, a3))):
            gate = cp.enforce_bench_gate(cimp_mod, "default", action="cycle", check_owed=False)
            self.assertFalse(gate["ok"])
            self.assertIn("diverge", gate["error"])
            self.assertIn("REPLACE NICS default", gate["error"])
            self.assertIn("--reanchor-bench-id", gate["error"])

            # The ordinary REANCHOR token is not enough for a NIC replacement; sloppy tokens are refused
            for wrong in ("REANCHOR default", " REPLACE NICS default", "REPLACE NICS default ", "replace nics default"):
                with self.assertRaises(SystemExit) as cm_w:
                    _typed(wrong, "--reanchor-bench-id")
                self.assertIn("must type exact 'REPLACE NICS default'", str(cm_w.exception))

            # A new NIC already recorded on another bench is never moved into this one
            cache_p = cp.anchor_cache_path(cimp_mod, "default")
            with open(cache_p, encoding="utf-8") as fh:
                cache_raw = json.load(fh)
            planted = json.loads(json.dumps(cache_raw))
            planted.setdefault("by_mac", {})[a3] = ["bench-elsewhere-1"]
            with open(cache_p, "w", encoding="utf-8") as fh:
                json.dump(planted, fh)
            with self.assertRaises(SystemExit) as cm_other:
                _typed("REPLACE NICS default", "--reanchor-bench-id")
            self.assertIn("bench-elsewhere-1", str(cm_other.exception))
            with open(cache_p, "w", encoding="utf-8") as fh:
                json.dump(cache_raw, fh)

            # ...nor one that another configured profile names (one profile per bench)
            cfg_o = cimp_mod.load_file()
            cfg_o["profiles"]["other"] = dict(cfg_o["profiles"]["default"], bench_id="", bench_mac=a3, wol_mac="")
            cimp_mod.save_file(cfg_o)
            with self.assertRaises(SystemExit) as cm_prof:
                _typed("REPLACE NICS default", "--reanchor-bench-id")
            self.assertIn("'other'", str(cm_prof.exception))
            cfg_o = cimp_mod.load_file()
            del cfg_o["profiles"]["other"]
            cimp_mod.save_file(cfg_o)

            # ...nor one that another bench's owed burnstate is stamped with (its profile since removed)
            cfg_e = cimp_mod.load_file()
            cfg_e["profiles"]["elsewhere"] = dict(cfg_e["profiles"]["default"], bench_id="bench-else-1",
                                                  bench_mac=a3, wol_mac="")
            cimp_mod.save_file(cfg_e)
            cp.mark_boot_armed(cimp_mod, "elsewhere", "x", "bid-else-1", "burn", plan_sha256="cd" * 32,
                               live_macs=[a3])
            cfg_e = cimp_mod.load_file()
            del cfg_e["profiles"]["elsewhere"]
            cimp_mod.save_file(cfg_e)
            with self.assertRaises(SystemExit) as cm_owed:
                _typed("REPLACE NICS default", "--reanchor-bench-id")
            self.assertIn("bench-else-1", str(cm_owed.exception))
            bdir_st = cp._bench_state_dir(cimp_mod, "default")
            pdir_e = cimp_mod.profile_dir("elsewhere")
            for fp in [os.path.join(bdir_st, fn) for fn in os.listdir(bdir_st)] + \
                    [os.path.join(pdir_e, fn) for fn in os.listdir(pdir_e)]:
                fn = os.path.basename(fp)
                if fn.endswith(".json") and fn != "anchor-cache.json":
                    with open(fp, encoding="utf-8") as fh:
                        if json.load(fh).get("bench_id") == "bench-else-1":
                            os.unlink(fp)
            with open(cache_p, "w", encoding="utf-8") as fh:
                json.dump(cache_raw, fh)
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "%s %s,%s" % (bid, a1, a2))
            self.assertFalse(any(ev.get("event") == "reanchor_bench_id" for ev in _events()))

            # Exact REPLACE NICS <profile>: anchor moved, journaled, read back, owed state untouched
            rc_ok, out_ok = _typed("REPLACE NICS default", "--reanchor-bench-id")
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertIn("NIC REPLACEMENT", out_ok)
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "%s %s,%s" % (bid, a1, a3))
            ev = [e for e in _events() if e.get("event") == "reanchor_bench_id"][-1]
            self.assertTrue(ev["nic_replacement"])
            self.assertEqual((ev["old_macs"], ev["removed_macs"], ev["added_macs"]), ([a1, a2], [a2], [a3]))
            self.assertEqual(ev["typed"], "REPLACE NICS default")
            bs = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs.get("armed_boot_id"), "bid-nic-1")
            self.assertEqual(len(cp._extract_vr_list(bs)), 1)

            # The identity gate now passes; the armed marker still blocks until a real cold cycle
            gate2 = cp.enforce_bench_gate(cimp_mod, "default", action="burn")
            self.assertFalse(gate2["ok"])
            self.assertIn("armed/burned", gate2["error"])
            gate3 = cp.enforce_bench_gate(cimp_mod, "default", action="cycle", check_owed=False)
            self.assertTrue(gate3["ok"], gate3["error"])

            self.assertTrue(ev["restamped_paths"])
            for rp in ev["restamped_paths"]:
                with open(rp, encoding="utf-8") as fh:
                    stamp = json.load(fh)
                for k in ("armed_live_macs", "live_macs"):
                    if stamp.get(k):
                        self.assertTrue({a1, a2} <= set(stamp[k]) or {a1, a3} == set(stamp[k]), (rp, k, stamp[k]))

            # Cold cycle on the new NIC set clears the armed marker and keeps verify owed
            cp.record_cold_cycle(cimp_mod, "default", "bid-nic-2", cfg=gate3["eff_live"],
                                 cycled_live_macs=gate3["live_macs"])
            bs2 = cp.load_burnstate(cimp_mod, "default", cfg=gate3["eff_live"], live_macs=gate3["live_macs"])
            self.assertEqual(bs2.get("armed_boot_id", ""), "")
            self.assertEqual(len(cp._extract_vr_list(bs2)), 1)

        # Every NIC replaced (a1 and a2 gone): cannot be told from a clone, refused with the refit exit
        with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="00:00:5e:00:00:09")):
            with self.assertRaises(SystemExit) as cm_all:
                _typed("REPLACE NICS default", "--reanchor-bench-id")
            self.assertIn("refusing to re-anchor a different physical bench", str(cm_all.exception))

        # Read-back: a directory at <bench_dir>/bench_id is never reported as a successful re-anchor
        with self._patched_env(dict(env_patch, FAKE_LIVE_MACS="%s,%s" % (a1, a3))):
            os.unlink(bid_file)
            os.makedirs(bid_file)
            n_before = len(_events())
            cfg_before = cimp_mod.load_file()
            with self.assertRaises(SystemExit) as cm_dir:
                _typed("REANCHOR default", "--reanchor-bench-id")
            self.assertIn("is a directory", str(cm_dir.exception))
            self.assertEqual(len(_events()), n_before)
            self.assertEqual(os.listdir(bid_file), [])
            self.assertEqual(cimp_mod.load_file(), cfg_before)

            # A write that lands but reads back differently is refused before anything is journaled or saved
            os.rmdir(bid_file)
            orig_read = cp.read_remote_bench_identity
            calls = []

            def _stale_readback(*a, **k):
                res = orig_read(*a, **k)
                calls.append(1)
                if len(calls) >= 2:
                    res = dict(res, bench_id="bench-stale-1")
                return res

            with mock.patch.object(cp, "read_remote_bench_identity", side_effect=_stale_readback):
                with self.assertRaises(SystemExit) as cm_rb:
                    _typed("REANCHOR default", "--reanchor-bench-id")
            self.assertIn("did not read back as written", str(cm_rb.exception))
            self.assertIn("--reanchor-bench-id", str(cm_rb.exception))
            self.assertEqual(len(_events()), n_before)
            rc_fin, out_fin = _typed("REANCHOR default", "--reanchor-bench-id")
            self.assertEqual(rc_fin, 0, out_fin)

    def test_burnstate_rebind_nonzero_refusal_and_show_under_conflict(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            cfg["profiles"]["conf_a"] = dict(base, bench_id="bench-conf-7", bench_mac="00:00:5e:00:71:01", wol_mac="", card="x")
            cfg["profiles"]["conf_b"] = dict(base, bench_id="bench-conf-7", bench_mac="00:00:5e:00:72:02", wol_mac="", card="x")
            cimp_mod.save_file(cfg)

            # Seed owed state directly under conf_a's profile burnstate
            bs_a = cp.burnstate_path(cimp_mod, "conf_a")
            os.makedirs(os.path.dirname(bs_a), exist_ok=True)
            cp._write_private_bytes(
                bs_a,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-conf-arm",
                    "reason": "burn",
                    "bench_id": "bench-conf-7",
                    "bench_mac": "00:00:5e:00:71:01",
                    "mac_set": ["00:00:5e:00:71:01"],
                    "verify_required": {"rc": "pending", "burn_boot_id": "bid-conf-arm", "card": "x"},
                    "verify_required_list": [{"rc": "pending", "burn_boot_id": "bid-conf-arm", "card": "x"}],
                }) + "\n").encode("utf-8"),
                0o600,
            )

            # CLI burnstate rebind refusal exits rc != 0 (exact 1) with clear reason
            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            buf_rb = _tty_buf()
            with redirect_stdout(buf_rb), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="REBIND conf_a"):
                rc_rb = cimp_mod.main(["--profile", "conf_a", "burnstate", "rebind", "--profile", "conf_a"])
            self.assertEqual(rc_rb, 1, buf_rb.getvalue())
            self.assertIn("REFUSED", buf_rb.getvalue())
            self.assertIn("disjoint NIC MAC", buf_rb.getvalue())

            # CLI burnstate show prints owed state even under an active identity conflict!
            buf_sh = io.StringIO()
            with redirect_stdout(buf_sh):
                cimp_mod.main(["--profile", "conf_a", "burnstate", "show"])
            out_sh = buf_sh.getvalue()
            self.assertIn("owed state across conflicting/related files", out_sh)
            self.assertIn("armed=bid-conf-arm", out_sh)
            self.assertIn("verify_required=1", out_sh)

    def test_plan_snap_refuses_existing_file_and_missing_identity_before_ssh(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        env_patch, _ = self._make_fake_ssh_scp(rdir)
        ssh_log = os.path.join(self.home, "burn-ssh.log")
        existing_snap = os.path.join(self.home, "existing-evidence.json")
        sentinel = b'{"evidence":"do-not-overwrite"}\n'
        with open(existing_snap, "wb") as fh:
            fh.write(sentinel)

        # 1. cimp plan --snap <existing> refuses without overwriting file or touching SSH
        for argv in (
            ["plan", "--snap", existing_snap, "--card", "x"],
            ["plan", "--snap", "--snapshot", existing_snap, "--card", "x"],
        ):
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            rc, out = run(argv, self.home, env_patch)
            self.assertEqual(rc, 1, out)
            self.assertIn("already exists; never overwrite existing snapshot evidence", out)
            with open(existing_snap, "rb") as fh:
                self.assertEqual(fh.read(), sentinel)
            self.assertFalse(os.path.exists(ssh_log))

        # Direct capture_cold_snapshot(out_path=existing_snap) also refuses before SSH
        with self._patched_env(env_patch):
            eff, _, cards = cimp_mod.resolve("default")
            with self.assertRaises(SystemExit) as cm_ex:
                cp.capture_cold_snapshot(
                    cimp_mod, "default", eff, cards, card_label="x", out_path=existing_snap,
                )
            self.assertIn("already exists", str(cm_ex.exception))
            self.assertFalse(os.path.exists(ssh_log))

            # 2. Missing identity fails closed before SSH capture
            cfg = cimp_mod.load_file()
            cfg["profiles"]["noid_snap"] = dict(
                cfg["profiles"]["default"], bench_id="", bench_mac="", wol_mac="",
            )
            cimp_mod.save_file(cfg)
            eff_n, _, cards_n = cimp_mod.resolve("noid_snap")
            with self.assertRaises(SystemExit) as cm_nid, \
                    mock.patch.object(cimp_mod, "ensure_session_ssh_password",
                                      side_effect=AssertionError("password prompt before identity check")), \
                    mock.patch.object(cimp_mod, "acquire_controller_lock",
                                      side_effect=AssertionError("controller lock before identity check")):
                cp.capture_cold_snapshot(
                    cimp_mod, "noid_snap", eff_n, cards_n, card_label="x",
                    out_path=os.path.join(self.home, "fresh-out.json"),
                )
            self.assertIn("no bench_id or bench_mac/wol_mac", str(cm_nid.exception))
            self.assertFalse(os.path.exists(ssh_log))

            # 3. An unidentified owed record refuses before the password prompt and the controller lock too
            with self.assertRaises(SystemExit) as cm_unid, \
                    mock.patch.object(cp, "check_unidentified_owed_records",
                                      return_value=(False, "REFUSED: unidentified owed record (test)")), \
                    mock.patch.object(cimp_mod, "ensure_session_ssh_password",
                                      side_effect=AssertionError("password prompt before owed-record check")), \
                    mock.patch.object(cimp_mod, "acquire_controller_lock",
                                      side_effect=AssertionError("controller lock before owed-record check")):
                cp.capture_cold_snapshot(
                    cimp_mod, "default", eff, cards, card_label="x",
                    out_path=os.path.join(self.home, "fresh-out-2.json"),
                )
            self.assertIn("unidentified owed record (test)", str(cm_unid.exception))
            self.assertFalse(os.path.exists(ssh_log))

        rc_cli, out_cli = run(
            ["--profile", "noid_snap", "plan", "--snap", "--card", "x", "--outdir", self.home],
            self.home, env_patch,
        )
        self.assertEqual(rc_cli, 1, out_cli)
        self.assertIn("no bench_id or bench_mac/wol_mac", out_cli)
        self.assertFalse(os.path.exists(ssh_log))

    def test_identity_config_edits_refused_under_lock_and_init_bench_id_atomicity(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "atomic-init-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\nphys eth0 00:00:5e:00:00:01\\n---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)

            # 1. Hold bench lock in a child process -> config --set/--unset of identity fields MUST refuse!
            lock_paths = cp.controller_lock_paths(cimp_mod, "default")
            self.assertTrue(lock_paths)
            target_lock = lock_paths[0]
            os.makedirs(os.path.dirname(target_lock), exist_ok=True)
            holder = subprocess.Popen(
                [sys.executable, "-I", "-c",
                 "import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR|os.O_CREAT, 0o600); "
                 "fcntl.flock(fd, fcntl.LOCK_EX); print('LOCKED', flush=True); sys.stdin.readline()",
                 target_lock],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(holder.stdout.readline().strip(), "LOCKED")
                for argv in (
                    ["config", "--yes", "--set", "bench_mac=00:00:5e:00:aa:99"],
                    ["config", "--yes", "--set", "bench_id=bench-locked-edit"],
                    ["config", "--yes", "--set", "wol_mac=00:00:5e:00:aa:88"],
                    ["config", "--yes", "--unset", "bench_mac"],
                ):
                    with self.assertRaises(SystemExit) as cm_lk:
                        cimp_mod.main(argv)
                    self.assertIn("cannot edit bench identity while controller bench lock is busy", str(cm_lk.exception))
                # Original bench_mac untouched
                self.assertEqual(cimp_mod.load_file()["profiles"]["default"].get("bench_mac"), "00:00:5e:00:00:01")
                # Non-identity edit still succeeds while locked
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cimp_mod.main(["config", "--yes", "--set", "tmin_c=38.5"]), 0)
            finally:
                holder.stdin.write("done\n")
                holder.stdin.close()
                holder.stdout.close()
                holder.wait(timeout=10)

            # 2. Refused --init-bench-id does NOT persist --set bench_id from the same command!
            with self.assertRaises(SystemExit) as cm_cancel:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value="WRONG"):
                    cimp_mod.main(["config", "--set", "bench_id=bench-unsaved-99", "--init-bench-id"])
            self.assertIn("INIT BENCH bench-unsaved-99", str(cm_cancel.exception))
            self.assertEqual(cimp_mod.load_file()["profiles"]["default"].get("bench_id", ""), "")
            self.assertFalse(os.path.exists(os.path.join(remote_bid_dir, "bench_id")))

            # 3. Exact typed INIT BENCH <id> succeeds, saves bench_id, writes anchor, and journals init_bench_id!
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="INIT BENCH bench-saved-99"):
                self.assertEqual(cimp_mod.main(["config", "--set", "bench_id=bench-saved-99", "--init-bench-id"]), 0)
            self.assertEqual(cimp_mod.load_file()["profiles"]["default"].get("bench_id"), "bench-saved-99")
            self.assertEqual(cimp_mod.load_file()["profiles"]["default"].get("bench_id_anchored"), 1)
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            with open(jpath, encoding="utf-8") as fh:
                events = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertTrue(any(ev.get("event") == "init_bench_id" and ev.get("bench_id") == "bench-saved-99" for ev in events))

    def test_extended_branch_state_fails_closed_and_preserves_unknown_keys(self):
        import argparse
        import hashlib
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        sys.path.insert(0, os.path.join(REPO, "tools", "hunter"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import goldilocks_hunt as gh
        import vfi_burn as vb

        _pdir, _plan_p, rdir = self._register_card()
        env_patch, _ = self._make_fake_ssh_scp(rdir)
        hunt_plan_p = os.path.join(self.home, "hunt-ext.json")
        with open(hunt_plan_p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)

        with self._patched_env(env_patch):
            eff_d, _, cards_d = cimp_mod.resolve("default")
            bs_path = cp.burnstate_path(cimp_mod, "default")
            bdir = cp._bench_state_dir(cimp_mod, "default")
            os.makedirs(os.path.dirname(bs_path), exist_ok=True)
            os.makedirs(bdir, exist_ok=True)
            mac_h24 = hashlib.sha256(b"00:00:5e:00:00:01").hexdigest()[:24]
            shared_media_sc = os.path.join(bdir, "media-owed-mac-%s.json" % mac_h24)
            local_media_sc = os.path.join(cimp_mod.profile_dir("default"), "burnstate.media-owed.json")

            def _clean_ext_files():
                cp.clear_burnstate(cimp_mod, "default")
                for p in (shared_media_sc, local_media_sc):
                    if os.path.exists(p):
                        os.unlink(p)

            cases = (
                ("media_functional_owed", lambda: cp._write_private_bytes(
                    bs_path,
                    (json.dumps({
                        "burnstate_format": 2, "armed_boot_id": "", "bench_mac": "00:00:5e:00:00:01",
                        "mac_set": ["00:00:5e:00:00:01"],
                        "media_functional_owed": [{"die_id_sha256": "aa" * 32}],
                    }) + "\n").encode("utf-8"), 0o600,
                )),
                ("partial_pending", lambda: cp._write_private_bytes(
                    bs_path,
                    (json.dumps({
                        "burnstate_format": 2, "armed_boot_id": "", "bench_mac": "00:00:5e:00:00:01",
                        "mac_set": ["00:00:5e:00:00:01"],
                        "partial_pending": {"row": 317, "plan_sha256": "bb" * 32},
                    }) + "\n").encode("utf-8"), 0o600,
                )),
                ("shared_media_sidecar", lambda: cp._write_private_bytes(
                    shared_media_sc,
                    (json.dumps({"media_functional_owed": [{"die_id_sha256": "cc" * 32}]}) + "\n").encode("utf-8"), 0o600,
                )),
                ("local_media_sidecar", lambda: cp._write_private_bytes(
                    local_media_sc,
                    (json.dumps({"media_functional_owed": [{"die_id_sha256": "dd" * 32}]}) + "\n").encode("utf-8"), 0o600,
                )),
            )

            for tag, setup_fn in cases:
                with self.subTest(ext_case=tag):
                    _clean_ext_files()
                    setup_fn()
                    ok_e, _msg_e = cp.check_no_extended_state(cimp_mod, "default")
                    self.assertTrue(ok_e)

                    want_kw = "PARTIAL ROW PENDING" if tag == "partial_pending" else "media_functional_owed"
                    gate = cp.enforce_bench_gate(cimp_mod, "default", eff_d, action="burn", cards=cards_d)
                    self.assertFalse(gate["ok"])
                    self.assertIn(want_kw, gate["error"])

                    a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
                    a_arm.profile = "default"
                    buf_a = io.StringIO()
                    with redirect_stdout(buf_a):
                        self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
                    self.assertIn(want_kw, buf_a.getvalue())

                    a_h = argparse.Namespace(profile="default", no_config=False)
                    with self.assertRaises(SystemExit) as cm_h:
                        with redirect_stdout(io.StringIO()), \
                             mock.patch.object(gh, "main", side_effect=AssertionError("hunt must refuse")):
                            cimp_mod.cmd_hunt(a_h, ["run", hunt_plan_p, "--execute"])
                    self.assertIn(want_kw, str(cm_h.exception))

                    if tag == "partial_pending":
                        a_cyc = argparse.Namespace(profile="default", yes=True, offwait=None)
                        buf_c = io.StringIO()
                        with redirect_stdout(buf_c):
                            self.assertEqual(cimp_mod.cmd_cycle(a_cyc), 1)
                        self.assertIn("FORCE CYCLE PARTIAL", buf_c.getvalue())

            _clean_ext_files()
            cp._write_private_bytes(
                shared_media_sc,
                (json.dumps({"burnstate_format": 2, "future_ext_gate": [{"x": 1}]}) + "\n").encode("utf-8"), 0o600,
            )
            ok_unk, msg_unk = cp.check_no_extended_state(cimp_mod, "default")
            self.assertFalse(ok_unk)
            self.assertIn("future_ext_gate", msg_unk)

            # Unknown top-level keys are preserved on burnstate writes AND extended sidecars are never unlinked!
            _clean_ext_files()
            cp._write_private_bytes(
                shared_media_sc,
                (json.dumps({"media_functional_owed": [{"die_id_sha256": "ee" * 32}]}) + "\n").encode("utf-8"), 0o600,
            )
            cp._write_private_bytes(
                bs_path,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-unk-1",
                    "reason": "arm-check",
                    "bench_mac": "00:00:5e:00:00:01",
                    "mac_set": ["00:00:5e:00:00:01"],
                    "custom_ext_marker": {"kept": True},
                }) + "\n").encode("utf-8"),
                0o600,
            )
            cp.record_cold_cycle(cimp_mod, "default", "bid-unk-2", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            with open(bs_path, encoding="utf-8") as fh:
                raw_after = json.load(fh)
            self.assertEqual(raw_after.get("custom_ext_marker"), {"kept": True})
            self.assertTrue(os.path.isfile(shared_media_sc))

    def test_safety_mutant_pins_transitive_fixpoint_replan_retired_sidecars_and_init(self):
        import hashlib
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "mutant-pin-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)

        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"], bench_dir=remote_bid_dir)
            bdir = cp._bench_state_dir(cimp_mod, "default")
            os.makedirs(bdir, exist_ok=True)

            # 1. Config-profile transitive fixpoint (a_chain_target introduces mac_a0 and sits alphabetically BEFORE m_chain_bridge)
            mac_a0 = "00:00:5e:00:a1:00"
            mac_a = "00:00:5e:00:a1:01"
            mac_b = "00:00:5e:00:a1:02"
            cfg["profiles"]["a_chain_target"] = dict(base, bench_id="bench-fp-1", bench_mac=mac_a0, wol_mac=mac_a, card="x")
            cfg["profiles"]["m_chain_bridge"] = dict(base, bench_id="bench-fp-1", bench_mac=mac_a, wol_mac=mac_b, card="x")
            cfg["profiles"]["z_chain_start"] = dict(base, bench_id="", bench_mac=mac_b, wol_mac="", card="x")
            cimp_mod.save_file(cfg)

            # Write armed state ONLY in a_chain_target's local profile burnstate
            a_bs = cp.burnstate_path(cimp_mod, "a_chain_target")
            os.makedirs(os.path.dirname(a_bs), exist_ok=True)
            cp._write_private_bytes(
                a_bs,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-fp-cfg",
                    "reason": "burn",
                    "bench_id": "bench-fp-1",
                    "bench_mac": mac_a0,
                    "mac_set": [mac_a0, mac_a],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_z = cp.load_burnstate(cimp_mod, "z_chain_start")
            self.assertEqual(bs_z.get("armed_boot_id"), "bid-fp-cfg")
            z_locks = cp.controller_lock_paths(cimp_mod, "z_chain_start")
            self.assertTrue(any(os.path.basename(p).startswith("id-") for p in z_locks), z_locks)
            self.assertTrue(any(hashlib.sha256(mac_a0.encode()).hexdigest()[:24] in p for p in z_locks), z_locks)
            self.assertTrue(any(hashlib.sha256(mac_a.encode()).hexdigest()[:24] in p for p in z_locks), z_locks)
            self.assertTrue(any(hashlib.sha256(mac_b.encode()).hexdigest()[:24] in p for p in z_locks), z_locks)

            # 2. On-disk burnstate transitive fixpoint (2-hop reverse-sorted shared files require fixpoint iteration)
            mac_c0 = "00:00:5e:00:a2:00"
            mac_c = "00:00:5e:00:a2:01"
            mac_d = "00:00:5e:00:a2:02"
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["a_disk_target"] = dict(base, bench_id="", bench_mac=mac_c0, wol_mac="", card="x")
            cfg2["profiles"]["z_disk_start"] = dict(base, bench_id="", bench_mac=mac_d, wol_mac="", card="x")
            cimp_mod.save_file(cfg2)

            ad_bs = cp.burnstate_path(cimp_mod, "a_disk_target")
            os.makedirs(os.path.dirname(ad_bs), exist_ok=True)
            cp._write_private_bytes(
                ad_bs,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-fp-disk",
                    "reason": "burn",
                    "bench_mac": mac_c0,
                    "mac_set": [mac_c0],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bridge_shared_1 = os.path.join(bdir, "01-bridge.json")
            bridge_shared_2 = os.path.join(bdir, "99-bridge.json")
            cp._write_private_bytes(
                bridge_shared_1,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-bridge-cyc1",
                    "mac_set": [mac_c0, mac_c],
                    "suspect": {"burn_boot_id": "bid-bridge-s1", "card": "y1", "reason": "fault"},
                    "suspect_list": [{"burn_boot_id": "bid-bridge-s1", "card": "y1", "reason": "fault"}],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            cp._write_private_bytes(
                bridge_shared_2,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-bridge-cyc2",
                    "mac_set": [mac_c, mac_d],
                    "suspect": {"burn_boot_id": "bid-bridge-s2", "card": "y2", "reason": "fault"},
                    "suspect_list": [{"burn_boot_id": "bid-bridge-s2", "card": "y2", "reason": "fault"}],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_zd = cp.load_burnstate(cimp_mod, "z_disk_start")
            self.assertEqual(bs_zd.get("armed_boot_id"), "bid-fp-disk")

            # 3. Retired raw snapshot SHA MUST be refused inside _proven_post_abandon_fresh_capture even with fresh ts & boot
            ret_raw = "1a" * 32
            ret_canon = "1b" * 32
            bs_raw_test = {
                "retired_snapshot_raw_shas": [ret_raw],
                "replan_required": [{
                    "abandoned_plan_sha256": "1c" * 32,
                    "abandoned_snapshot_sha256": ret_raw,
                    "abandoned_snapshot_canonical_sha256": ret_canon,
                    "die_id_sha256": "1d" * 32,
                    "card": "x",
                    "burn_boot_id": "bid-old-1",
                    "abandon_ts": "2026-01-01T00:00:00Z",
                }],
                "fresh_cold_captures": [{
                    "snapshot_sha256": ret_raw,
                    "canonical_sha256": ret_canon,
                    "die_id_sha256": "1d" * 32,
                    "boot_id": "bid-brand-new",
                    "dsov": 1,
                    "card": "x",
                    "ts": "2026-01-05T00:00:00Z",
                }],
            }
            self.assertIsNone(
                cp._proven_post_abandon_fresh_capture(
                    bs_raw_test, snapshot_sha256=ret_raw, snapshot_canonical_sha256=ret_canon,
                    die_id_sha256="1d" * 32, card_label="x",
                    fresh_capture=True, captured_boot_id="bid-brand-new", captured_ts="2026-01-05T00:00:00Z",
                )
            )

            # 4. Multi-replan load union: TWO distinct replan_required entries MUST BOTH survive load and cold cycle!
            cfg3 = cimp_mod.load_file()
            cfg3["profiles"]["multi_rp"] = dict(base, bench_id="", bench_mac="00:00:5e:00:a3:01", wol_mac="", card="cardA")
            cimp_mod.save_file(cfg3)
            mrp_bs = cp.burnstate_path(cimp_mod, "multi_rp")
            os.makedirs(os.path.dirname(mrp_bs), exist_ok=True)
            cp._write_private_bytes(
                mrp_bs,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-mrp-arm",
                    "reason": "arm-check",
                    "bench_mac": "00:00:5e:00:a3:01",
                    "mac_set": ["00:00:5e:00:a3:01"],
                    "replan_required": [
                        {
                            "abandoned_plan_sha256": "2a" * 32, "abandoned_snapshot_sha256": "2b" * 32,
                            "abandoned_snapshot_canonical_sha256": "2c" * 32, "die_id_sha256": "2d" * 32,
                            "card": "cardA", "burn_boot_id": "bid-a1", "abandon_ts": "2026-01-01T00:00:00Z",
                        },
                        {
                            "abandoned_plan_sha256": "3a" * 32, "abandoned_snapshot_sha256": "3b" * 32,
                            "abandoned_snapshot_canonical_sha256": "3c" * 32, "die_id_sha256": "3d" * 32,
                            "card": "cardB", "burn_boot_id": "bid-b1", "abandon_ts": "2026-01-01T00:00:00Z",
                        },
                    ],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            bs_mrp = cp.load_burnstate(cimp_mod, "multi_rp")
            self.assertEqual(len(cp._extract_replan_list(bs_mrp)), 2)
            ok_cb, _ = cp.check_plan_not_abandoned(
                cimp_mod, "multi_rp", plan_sha256="99" * 32, snapshot_sha256="88" * 32,
                card_label="cardB", die_id_sha256="3d" * 32,
            )
            self.assertFalse(ok_cb)
            # Cold cycle preserves BOTH replans AND preserves retired_plan_shas + retired_entries in the RAW burnstate JSON!
            cp.record_cold_cycle(cimp_mod, "multi_rp", "bid-mrp-cyc", cycled_live_macs=_cyc_macs(cimp_mod, "multi_rp"))
            with open(mrp_bs, encoding="utf-8") as fh:
                raw_mrp_after = json.load(fh)
            self.assertEqual(len(cp._extract_replan_list(raw_mrp_after)), 2)
            self.assertIn("2a" * 32, raw_mrp_after.get("retired_plan_shas") or [])
            self.assertIn("3a" * 32, raw_mrp_after.get("retired_plan_shas") or [])
            self.assertEqual(len(raw_mrp_after.get("retired_entries") or []), 2)

            # 5. Sidecar load is UNION across multiple sidecars (retired-id-* + retired-mac-*), NOT last-wins!
            sc_bid = "bench-sc-union"
            sc_mac = "00:00:5e:00:a4:01"
            cfg4 = cimp_mod.load_file()
            cfg4["profiles"]["sc_union"] = dict(base, bench_id=sc_bid, bench_mac=sc_mac, wol_mac="", card="x")
            cimp_mod.save_file(cfg4)
            sc_id_p = os.path.join(bdir, "retired-id-%s.json" % hashlib.sha256(sc_bid.encode()).hexdigest()[:16])
            sc_mac_p = os.path.join(bdir, "retired-mac-%s.json" % hashlib.sha256(sc_mac.encode()).hexdigest()[:24])
            cp._write_private_bytes(
                sc_id_p,
                (json.dumps({"burnstate_format": 2, "retired_plan_shas": ["4a" * 32]}) + "\n").encode("utf-8"),
                0o600,
            )
            cp._write_private_bytes(
                sc_mac_p,
                (json.dumps({"burnstate_format": 2, "retired_plan_shas": ["4b" * 32]}) + "\n").encode("utf-8"),
                0o600,
            )
            bs_sc = cp.load_burnstate(cimp_mod, "sc_union")
            self.assertIn("4a" * 32, cp._extract_retired_plan_shas(bs_sc))
            self.assertIn("4b" * 32, cp._extract_retired_plan_shas(bs_sc))
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "sc_union", plan_sha256="4a" * 32, card_label="x")[0])
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "sc_union", plan_sha256="4b" * 32, card_label="x")[0])

            # 6. Legacy replan_required folded into permanent retired lists + sidecar BEFORE clear!
            cfg5 = cimp_mod.load_file()
            cfg5["profiles"]["fold_clr"] = dict(base, bench_id="", bench_mac="00:00:5e:00:a5:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg5)
            fc_bs = cp.burnstate_path(cimp_mod, "fold_clr")
            os.makedirs(os.path.dirname(fc_bs), exist_ok=True)
            cp._write_private_bytes(
                fc_bs,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "",
                    "cycled_boot_id": "bid-fc-2",
                    "bench_mac": "00:00:5e:00:a5:01",
                    "mac_set": ["00:00:5e:00:a5:01"],
                    "replan_required": [{
                        "abandoned_plan_sha256": "5a" * 32,
                        "abandoned_snapshot_sha256": "5b" * 32,
                        "abandoned_snapshot_canonical_sha256": "5c" * 32,
                        "die_id_sha256": "5d" * 32,
                        "card": "x",
                        "burn_boot_id": "bid-fc-1",
                        "abandon_ts": "2026-01-01T00:00:00Z",
                    }],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            # Feed un-folded legacy burnstate directly into clear_replan_required_for_new_plan so its own pre-clear fold is required!
            unfolded_legacy_bs = {
                "burnstate_format": 2,
                "armed_boot_id": "",
                "cycled_boot_id": "bid-fc-2",
                "bench_mac": "00:00:5e:00:a5:01",
                "mac_set": ["00:00:5e:00:a5:01"],
                "replan_required": [{
                    "abandoned_plan_sha256": "5a" * 32,
                    "abandoned_snapshot_sha256": "5b" * 32,
                    "abandoned_snapshot_canonical_sha256": "5c" * 32,
                    "die_id_sha256": "5d" * 32,
                    "card": "x",
                    "burn_boot_id": "bid-fc-1",
                    "abandon_ts": "2026-01-01T00:00:00Z",
                }],
            }
            with mock.patch.object(cp, "load_burnstate", return_value=dict(unfolded_legacy_bs)):
                cleared = cp.clear_replan_required_for_new_plan(
                    cimp_mod, "fold_clr",
                    new_plan_sha256="6a" * 32,
                    new_snapshot_sha256="6b" * 32,
                    new_snapshot_canonical_sha256="6c" * 32,
                    die_id_sha256="5d" * 32,
                    card_label="x",
                    fresh_capture=True,
                    captured_boot_id="bid-fc-3",
                    captured_ts="2026-01-02T00:00:00Z",
                )
            self.assertTrue(cleared)
            with open(fc_bs, encoding="utf-8") as fh:
                raw_fc_after = json.load(fh)
            self.assertEqual(cp._extract_replan_list(raw_fc_after), [])
            self.assertIn("5a" * 32, raw_fc_after.get("retired_plan_shas") or [])
            self.assertIn("5b" * 32, raw_fc_after.get("retired_snapshot_raw_shas") or [])
            self.assertEqual(len(raw_fc_after.get("retired_entries") or []), 1)
            self.assertFalse(cp.check_plan_not_abandoned(cimp_mod, "fold_clr", plan_sha256="5a" * 32, card_label="x")[0])

            # 7. Shared-file-only conflict layer (_bench_shared_paths): conflicting record ONLY in bench-state/
            cfg6 = cimp_mod.load_file()
            cfg6["profiles"]["sh_only"] = dict(base, bench_id="bench-sh-only", bench_mac="00:00:5e:00:a6:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg6)
            sh_conf_file = os.path.join(
                bdir, "bench-%s.json" % hashlib.sha256(b"bench-sh-only").hexdigest()[:16],
            )
            cp._write_private_bytes(
                sh_conf_file,
                (json.dumps({
                    "burnstate_format": 2,
                    "armed_boot_id": "bid-sh-other",
                    "reason": "burn",
                    "bench_id": "bench-sh-only",
                    "bench_mac": "00:00:5e:00:a6:99",
                    "mac_set": ["00:00:5e:00:a6:99"],
                }) + "\n").encode("utf-8"),
                0o600,
            )
            sh_ident = cp._bench_identity(cimp_mod, "sh_only")
            _sp, sh_confs, sh_cfiles = cp._bench_shared_paths(cimp_mod, "sh_only", sh_ident, include_existing_matches=True)
            self.assertTrue(sh_confs, "shared-file conflict layer must report conflict directly")
            self.assertIn(os.path.abspath(sh_conf_file), [os.path.abspath(p) for p in sh_cfiles])
            with self.assertRaises(cp.BenchIdentityConflictError):
                cp.controller_lock_paths(cimp_mod, "sh_only")
            self.assertEqual(cp.load_burnstate(cimp_mod, "sh_only").get("armed_boot_id"), "__conflict__")
            os.unlink(sh_conf_file)

            # 8. --init-bench-id pre-SSH refusal when armed/owed (SSH log MUST stay empty!), non-TTY, wrong word, empty MACs, clone, journal
            def _tty_buf():
                b = io.StringIO()
                b.isatty = lambda: True
                return b

            ssh_log = os.path.join(self.home, "burn-ssh.log")
            cfg7 = cimp_mod.load_file()
            cfg7["profiles"]["init_g"] = dict(base, bench_id="", bench_mac="00:00:5e:00:00:01", wol_mac="", card="x")
            cimp_mod.save_file(cfg7)
            cp.mark_boot_armed(cimp_mod, "init_g", "x", "bid-ig-1", "arm-check")
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            with self.assertRaises(SystemExit) as cm_ig_a:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                    cimp_mod.main(["--profile", "init_g", "config", "--init-bench-id"])
            self.assertIn("armed", str(cm_ig_a.exception))
            self.assertFalse(os.path.exists(ssh_log), "init-bench-id armed refusal must happen BEFORE SSH")

            # Also verify --init-bench-id refuses while verify_required is owed BEFORE touching SSH
            cp.mark_boot_armed(cimp_mod, "init_g", "x", "bid-ig-2", "burn", plan_sha256="aa" * 32)
            cp.record_cold_cycle(cimp_mod, "init_g", "bid-ig-3", cycled_live_macs=_cyc_macs(cimp_mod, "init_g"))
            if os.path.exists(ssh_log):
                os.unlink(ssh_log)
            with self.assertRaises(SystemExit) as cm_ig_v:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True):
                    cimp_mod.main(["--profile", "init_g", "config", "--init-bench-id"])
            self.assertIn("unresolved", str(cm_ig_v.exception))
            self.assertFalse(os.path.exists(ssh_log), "init-bench-id owed refusal must happen BEFORE SSH")

            cp.clear_burnstate(cimp_mod, "init_g")
            # Clear prior armed profiles from subtests 1 & 2 so bench is clean for positive init check
            for clean_p in ("a_chain_target", "a_disk_target", "multi_rp"):
                cp.clear_burnstate(cimp_mod, clean_p)
            for bp in (bridge_shared_1, bridge_shared_2):
                if os.path.exists(bp):
                    os.unlink(bp)

            # One profile per physical bench: init refuses while 'default' also names this bench's live NIC
            with self.assertRaises(SystemExit) as cm_one:
                with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value="INIT BENCH bench-ig-ok"):
                    cimp_mod.main(["--profile", "init_g", "config", "--set", "bench_id=bench-ig-ok", "--init-bench-id"])
            self.assertIn("one profile per physical bench", str(cm_one.exception))
            self.assertIn("'default'", str(cm_one.exception))
            self.assertIn("--unset bench_mac", str(cm_one.exception))
            cfg_one = cimp_mod.load_file()
            for k_one in ("bench_mac", "wol_mac", "bench_id"):
                cfg_one["profiles"]["default"].pop(k_one, None)
            cimp_mod.save_file(cfg_one)

            # Positive init-bench-id journals init_bench_id
            with redirect_stdout(_tty_buf()), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="INIT BENCH bench-ig-ok"):
                self.assertEqual(cimp_mod.main(["--profile", "init_g", "config", "--set", "bench_id=bench-ig-ok", "--init-bench-id"]), 0)
            jpath_ig = cp.burnstate_journal_path(cimp_mod, "init_g")
            with open(jpath_ig, encoding="utf-8") as fh:
                evs_ig = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertTrue(any(ev.get("event") == "init_bench_id" and ev.get("bench_id") == "bench-ig-ok" for ev in evs_ig))

    def test_partial_pending_persistence_and_force_cycle_partial_gate(self):
        """partial_pending persists on --complete-partial abort/fault/refusal, replaces cold-cycle advice, and gates cycle behind exact FORCE CYCLE PARTIAL <card>."""
        import argparse
        import io
        import shutil
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import vfi_burn as vb

        _pdir_pp, reg_plan_pp, _rdir_reg = self._register_card()
        rdir = os.path.join(self.home, "r-pp")
        bdir = os.path.join(self.home, "b-pp")
        os.makedirs(rdir, exist_ok=True)
        os.makedirs(bdir, exist_ok=True)
        shutil.copy2(self.PLAN, os.path.join(rdir, "plan.json"))
        shutil.copy2(self.SNAP, os.path.join(rdir, "snap.json"))
        import ffcheck as fc
        pj_path = os.path.join(self.home, "pp-prior-partial.jsonl")
        with open(pj_path, "w", encoding="utf-8") as pjf:
            pjf.write(json.dumps({"event": "start", "plan_sha256": fc.sha256_file(reg_plan_pp)}) + "\n")
            pjf.write(json.dumps({"event": "program", "row": 251, "record": "0x040502c1"}) + "\n")
            pjf.write(json.dumps({"event": "fault", "why": "simulated partial fault", "programmed": 0}) + "\n")

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        _real_subp_run = subprocess.run
        def _run_complete_partial_with_rc(burn_rc):
            def _ssh_only_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "ssh":
                    remote = str(cmd[-1])
                    if "CIMP_ANCHOR_BEGIN" in remote:
                        return subprocess.CompletedProcess(
                            cmd, 0,
                            stdout=_nonced(remote, (
                                "---CIMP_ANCHOR_BEGIN---\n"
                                "CIMP_ANCHOR_STATE=missing\n"
                                "---CIMP_ANCHOR_END---\n"
                                "---CIMP_MACS_BEGIN---\n"
                                "phys eth0 00:00:5e:00:00:01\n"
                                "---CIMP_MACS_END---\n"
                            )),
                            stderr="",
                        )
                    if "boot_id" in remote:
                        return subprocess.CompletedProcess(cmd, 0, stdout="bid-pp-burn\n", stderr="")
                    return subprocess.CompletedProcess(cmd, burn_rc, stdout="", stderr="")
                return _real_subp_run(cmd, *args, **kwargs)
            with mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(cb, "_stage_burn_tools", return_value={}), \
                 mock.patch.object(cb, "_ensure_remote_plan_files", return_value=(
                     os.path.join(rdir, "plan.json"), os.path.join(rdir, "snap.json")
                 )), \
                 mock.patch.object(cb, "_stage_extra_remote_file", return_value=pj_path), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_ssh_only_run), \
                 mock.patch.object(cp, "read_bench_boot_id", return_value="bid-pp-burn"), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="COMPLETE-PARTIAL"):
                a = cb.build_parser().parse_args(["run", "--card", "x", "--complete-partial", "--partial-journal", pj_path])
                a.profile = "default"
                buf = _tty_buf()
                with redirect_stdout(buf):
                    rc = cb.cmd_run(cimp_mod, a)
                return rc, buf.getvalue()

        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = bdir
            cfg["profiles"]["default"]["cards"]["x"]["plan_remote"] = rdir
            cimp_mod.save_file(cfg)

            # 1. --complete-partial abort (rc=2), fault (rc=3), and refusal (rc=1) each persist partial_pending
            #    in burnstate AND in dedicated mode-0600 sidecars, with do-NOT-cold-boot warning.
            for brc in (vb.RC_ABORTED, vb.RC_FAULT, vb.RC_REFUSED):
                cp.clear_burnstate(cimp_mod, "default")
                cp.clear_partial_pending(cimp_mod, "default", "x")
                rc_out, txt_out = _run_complete_partial_with_rc(brc)
                self.assertEqual(rc_out, brc)
                self.assertIn("do NOT cold-boot on your own", txt_out)
                pp_list = cp.get_partial_pending(cimp_mod, "default", "x")
                self.assertTrue(pp_list, "expected partial_pending for rc=%d" % brc)
                self.assertEqual(pp_list[0].get("card"), "x")
                self.assertEqual(pp_list[0].get("rc"), brc)
                sc_paths = cp._media_owed_sidecar_paths(cimp_mod, "default", cp._bench_identity(cimp_mod, "default"))
                self.assertTrue(sc_paths)
                for scp in sc_paths:
                    self.assertTrue(os.path.isfile(scp), "missing sidecar %s" % scp)
                    self.assertEqual(os.stat(scp).st_mode & 0o777, 0o600)
                    with open(scp, encoding="utf-8") as fh:
                        sc_obj = json.load(fh)
                    self.assertTrue(sc_obj.get("partial_pending"))

            # 2. Burnstate show, hunt --execute, arm-check, and burn run all refuse with do-NOT-cold-boot text.
            buf_sh = io.StringIO()
            with redirect_stdout(buf_sh):
                self.assertEqual(cimp_mod.cmd_burnstate(argparse.Namespace(profile="default"), ["show"]), 0)
            self.assertIn("partial_pending", buf_sh.getvalue())
            self.assertIn("do NOT cold-boot on your own", buf_sh.getvalue())

            hunt_plan_p = os.path.join(self.home, "pp-hunt.json")
            with open(hunt_plan_p, "w", encoding="utf-8") as fh:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)
            with self.assertRaises(SystemExit) as cm_h:
                cimp_mod.cmd_hunt(argparse.Namespace(profile="default", no_config=False), ["run", hunt_plan_p, "--execute"])
            self.assertIn("do NOT cold-boot on your own", str(cm_h.exception))

            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "x"])
            a_arm.profile = "default"
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("do NOT cold-boot on your own", buf_arm.getvalue())

            # 3. cimp cycle refuses --yes, non-TTY, normal CYCLE, and space-padded FORCE CYCLE PARTIAL.
            a_cy_yes = argparse.Namespace(profile="default", yes=True, offwait=None)
            buf_y = _tty_buf()
            with redirect_stdout(buf_y), mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cimp_mod.cmd_cycle(a_cy_yes), 1)
            self.assertIn("FORCE CYCLE PARTIAL x", buf_y.getvalue())
            self.assertIn("do NOT cold-boot on your own", buf_y.getvalue())

            a_cy = argparse.Namespace(profile="default", yes=False, offwait=None)
            buf_nt = io.StringIO()
            with redirect_stdout(buf_nt), mock.patch.object(sys.stdin, "isatty", return_value=False):
                self.assertEqual(cimp_mod.cmd_cycle(a_cy), 1)
            self.assertIn("TTY", buf_nt.getvalue())

            for bad_phrase in ("CYCLE", "force cycle partial x", "FORCE CYCLE PARTIAL x ", " FORCE CYCLE PARTIAL x"):
                buf_bad = _tty_buf()
                with redirect_stdout(buf_bad), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=bad_phrase):
                    self.assertEqual(cimp_mod.cmd_cycle(a_cy), 1)
                self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "x"))

            # 4. Exact FORCE CYCLE PARTIAL x where boot_id does NOT change -> partial_pending stays set!
            fake_id4 = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [], "live_macs": ["00:00:5e:00:00:01"], "err": ""}
            buf_same = _tty_buf()
            with redirect_stdout(buf_same), \
                 mock.patch.object(cp, "read_remote_bench_identity", return_value=fake_id4), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="FORCE CYCLE PARTIAL x"), \
                 mock.patch.object(cp, "read_bench_boot_id", side_effect=["bid-pp-burn", "bid-pp-burn"]), \
                 mock.patch.object(cimp_mod.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)):
                self.assertEqual(cimp_mod.cmd_cycle(a_cy), 1)
            self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "x"))

            # 5. Exact FORCE CYCLE PARTIAL x with verified boot_id change -> journals force_cycle_partial & clears partial_pending!
            fake_id = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [], "live_macs": ["00:00:5e:00:00:01"], "err": ""}
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(cp, "read_remote_bench_identity", return_value=fake_id), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="FORCE CYCLE PARTIAL x"), \
                 mock.patch.object(cp, "read_bench_boot_id", side_effect=["bid-pp-burn", "bid-pp-after-force"]), \
                 mock.patch.object(cimp_mod.subprocess, "run", return_value=subprocess.CompletedProcess(["bash"], 0)):
                self.assertEqual(cimp_mod.cmd_cycle(a_cy), 0, buf_ok.getvalue())
            self.assertEqual(cp.get_partial_pending(cimp_mod, "default", "x"), [])
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            with open(jpath, encoding="utf-8") as fh:
                evs = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertTrue(any(ev.get("event") == "force_cycle_partial" and ev.get("card") == "x" for ev in evs))

            # 6. --complete-partial refuses mismatched plan partial_pending, allows matching plan, and rc=0 clears it!
            cp.clear_burnstate(cimp_mod, "default")
            cp.record_partial_pending(
                cimp_mod, "default", "x", rc=2, burn_boot_id="bid-pp-burn",
                plan_sha256="ff" * 32, journal="other-plan.jsonl",
            )
            rc_mis, out_mis = _run_complete_partial_with_rc(vb.RC_OK)
            self.assertEqual(rc_mis, vb.RC_REFUSED)
            self.assertIn("do NOT cold-boot on your own", out_mis)

            cp.clear_partial_pending(cimp_mod, "default", "x")
            cp.clear_burnstate(cimp_mod, "default")
            cp.record_partial_pending(
                cimp_mod, "default", "x", rc=2, burn_boot_id="",
                plan_sha256=fc.sha256_file(reg_plan_pp), journal=pj_path,
            )
            self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "x"))
            rc0, out0 = _run_complete_partial_with_rc(vb.RC_OK)
            self.assertEqual(rc0, vb.RC_OK, out0)
            self.assertEqual(cp.get_partial_pending(cimp_mod, "default", "x"), [])

    def test_media_owed_sidecars_survive_base_burnstate_overwrite(self):
        """media_functional_owed and partial_pending live in dedicated mode-0600 sidecars outside *-burnstate.json and survive base-repo overwrites."""
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        snap_p, _snap_obj_sc, _sweep_p = self._make_post_green_ext_fixture("sc-surv", nvdec_mask=0x02, nvjpg_ofa=0)
        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_id"] = "bench-sidecar-1"
            cfg["profiles"]["default"]["bench_mac"] = "00:00:5e:00:00:01"
            cimp_mod.save_file(cfg)

            cp.clear_verify_required(
                cimp_mod, "default", "x", verify_rc=7, after_boot_id="bid-sc-1",
                after_snapshot_path=snap_p, snapshot_path=snap_p,
            )
            cp.record_partial_pending(cimp_mod, "default", "x", rc=2, burn_boot_id="bid-sc-1", die_id_sha256=cp.snapshot_die_id_sha256(snap_p))

            sc_paths = cp._media_owed_sidecar_paths(cimp_mod, "default", cp._bench_identity(cimp_mod, "default"))
            basenames = {os.path.basename(p) for p in sc_paths}
            self.assertIn("burnstate.media-owed.json", basenames)
            self.assertTrue(any(b.startswith("media-owed-id-") and b.endswith(".json") for b in basenames))
            self.assertTrue(any(b.startswith("media-owed-mac-") and b.endswith(".json") for b in basenames))
            for p in sc_paths:
                self.assertFalse(os.path.basename(p).endswith("-burnstate.json"))
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

            # Simulate an older/base build overwriting bench-burnstate.json without media_functional_owed or partial_pending.
            bs_p = cp.burnstate_path(cimp_mod, "default", "x")
            with open(bs_p, "w", encoding="utf-8") as fh:
                json.dump({"burnstate_format": 2, "source_profile": "default", "armed_boot_id": "", "cycled_boot_id": "bid-base-clean"}, fh)
            os.chmod(bs_p, 0o600)

            # Union from sidecars MUST still enforce both media_functional_owed and partial_pending!
            bs_loaded = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertTrue(cp._extract_media_owed_list(bs_loaded))
            self.assertTrue(cp._extract_partial_pending_list(bs_loaded))
            ok_mf, msg_mf = cp.check_media_functional_not_owed(cimp_mod, "default", "x", snapshot_path=snap_p)
            self.assertFalse(ok_mf)
            self.assertIn("media_functional_owed", msg_mf)
            pp_loaded = cp.get_partial_pending(cimp_mod, "default", "x")
            self.assertTrue(pp_loaded)
            self.assertIn("do NOT cold-boot on your own", cp.format_partial_pending_warning(pp_loaded[0]))

            # Normal burnstate writes (record_cold_cycle / mark_boot_armed) preserve both sidecars & re-hydrate them.
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-sc-2", "arm-check")
            cp.record_cold_cycle(cimp_mod, "default", "bid-sc-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertTrue(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_p))
            self.assertTrue(cp.get_partial_pending(cimp_mod, "default", "x"))

    def test_media_functional_owed_die_id_keyed_rename_and_legacy_fail_closed(self):
        """media_functional_owed is keyed by die_id_sha256: renaming a card on the same die stays blocked, a distinct die passes, and legacy die-less entries fail closed bench-wide."""
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        self._register_card()
        snap_a, _obj_a, _sw_a = self._make_post_green_ext_fixture("die-a", nvdec_mask=0x02, nvjpg_ofa=0)
        # Build snap_b with distinct die-ID words in rows 8..15
        with open(snap_a, encoding="utf-8") as fh:
            obj_b = json.load(fh)
        obj_b["rows"][8] = "0x12345678"
        obj_b["rows"][9] = "0x9abcdef0"
        snap_b = os.path.join(self.home, "die-b-snap.json")
        with open(snap_b, "w", encoding="utf-8") as fh:
            json.dump(obj_b, fh)
        os.chmod(snap_b, 0o600)

        die_a_sha = cp.snapshot_die_id_sha256(snap_a)
        die_b_sha = cp.snapshot_die_id_sha256(snap_b)
        self.assertTrue(die_a_sha)
        self.assertTrue(die_b_sha)
        self.assertNotEqual(die_a_sha, die_b_sha)

        with self._patched_env():
            cfg = cimp_mod.load_file()
            cards = cfg["profiles"]["default"]["cards"]
            cards["x"]["die_dump"] = snap_a
            cards["y"] = dict(cards["x"], die_dump=snap_a)   # renamed label, SAME physical die A
            cards["z"] = dict(cards["x"], die_dump=snap_b)   # DIFFERENT physical die B
            cimp_mod.save_file(cfg)

            # Record rc=7 verify on card x -> die_id_sha256 = die_a_sha
            cp.clear_verify_required(
                cimp_mod, "default", "x", verify_rc=7, after_boot_id="bid-die-1",
                after_snapshot_path=snap_a, snapshot_path=snap_a,
            )
            mf_x = cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a)
            self.assertIsNotNone(mf_x)
            self.assertEqual(mf_x.get("die_id_sha256"), die_a_sha)

            # Renamed card y (same die A) MUST be blocked everywhere:
            ok_y, msg_y = cp.check_media_functional_not_owed(cimp_mod, "default", "y", snapshot_path=snap_a)
            self.assertFalse(ok_y)
            self.assertIn("media_functional_owed", msg_y)

            # CLI cimp plan on y refuses
            a_pl = cp.build_parser().parse_args([snap_a, "--card", "y", "--yes"])
            a_pl.profile = "default"
            buf_pl = io.StringIO()
            with redirect_stdout(buf_pl):
                self.assertEqual(cp.run_plan(cimp_mod, a_pl), 1)
            self.assertIn("media_functional_owed", buf_pl.getvalue())

            # CLI cimp hunt --execute on y refuses (MED 5 + MED 4)
            hunt_p = os.path.join(self.home, "die-hunt.json")
            with open(hunt_p, "w", encoding="utf-8") as fh:
                json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "slow", "columns": []}, fh)
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["default"]["card"] = "y"
            cimp_mod.save_file(cfg2)
            with self.assertRaises(SystemExit) as cm_hy:
                cimp_mod.cmd_hunt(argparse.Namespace(profile="default", no_config=False), ["run", hunt_p, "--execute"])
            self.assertIn("media_functional_owed", str(cm_hy.exception))
            self.assertIn("ack-media", str(cm_hy.exception))

            # CLI cimp burn arm-check and run on y refuse
            a_arm = cb.build_parser().parse_args(["arm-check", "--card", "y"])
            a_arm.profile = "default"
            buf_arm = io.StringIO()
            with redirect_stdout(buf_arm):
                self.assertEqual(cb.cmd_arm_check(cimp_mod, a_arm), vb.RC_REFUSED)
            self.assertIn("media_functional_owed", buf_arm.getvalue())

            a_run = cb.build_parser().parse_args(["run", "--card", "y"])
            a_run.profile = "default"
            buf_run = io.StringIO()
            buf_run.isatty = lambda: True
            with redirect_stdout(buf_run), \
                 mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cb.cmd_run(cimp_mod, a_run), vb.RC_REFUSED)
            self.assertIn("media_functional_owed", buf_run.getvalue())

            # Different physical die B (card z) MUST NOT be blocked by card x's die-keyed entry!
            ok_z, msg_z = cp.check_media_functional_not_owed(cimp_mod, "default", "z", snapshot_path=snap_b)
            self.assertTrue(ok_z, msg_z)

            # ack-media on x clears matching die_id_sha256 across burnstate & sidecars so y is unblocked!
            ok_ack, msg_ack = cp.ack_media_functional(cimp_mod, "default", "x", "MEDIA OK x", die_id_sha256=die_a_sha)
            self.assertTrue(ok_ack, msg_ack)
            ok_y2, msg_y2 = cp.check_media_functional_not_owed(cimp_mod, "default", "y", snapshot_path=snap_a)
            self.assertTrue(ok_y2, msg_y2)

            # Legacy die-less media_functional_owed (no die_id_sha256 and no local snapshot for legacy label) fails closed bench-wide even on die B!
            bs_p = cp.burnstate_path(cimp_mod, "default", "legacy_card")
            with open(bs_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "burnstate_format": 2, "profile": "default", "armed_boot_id": "",
                    "media_functional_owed": [{
                        "card": "unknown_legacy_card", "verify_rc": 7, "verify_boot_id": "bid-leg",
                        "plan_sha256": "11" * 32, "recorded_at": "2026-01-01T00:00:00Z",
                    }],
                }, fh)
            os.chmod(bs_p, 0o600)
            ok_leg, msg_leg = cp.check_media_functional_not_owed(cimp_mod, "default", "z", snapshot_path=snap_b)
            self.assertFalse(ok_leg)
            self.assertIn("media_functional_owed", msg_leg)

    def test_ext_wrapper_mutants_ack_media_tty_verify_preserve_and_union(self):
        """Kill ext-wrapper mutants: ack-media TTY gate, verify_required/armed guard, cross-card preservation, and multi-profile/sidecar union."""
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        snap_a, _mut_obj_a, _mut_sw_a = self._make_post_green_ext_fixture("mut-a", nvdec_mask=0x02, nvjpg_ofa=0)
        with open(snap_a, encoding="utf-8") as fh:
            obj_b = json.load(fh)
        obj_b["rows"][8] = "0x55667788"
        snap_b = os.path.join(self.home, "mut-b-snap.json")
        with open(snap_b, "w", encoding="utf-8") as fh:
            json.dump(obj_b, fh)
        os.chmod(snap_b, 0o600)
        die_a = cp.snapshot_die_id_sha256(snap_a)
        die_b = cp.snapshot_die_id_sha256(snap_b)

        def _tty_buf():
            b = io.StringIO()
            b.isatty = lambda: True
            return b

        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_id"] = "bench-mut-1"
            cfg["profiles"]["default"]["bench_mac"] = "00:00:5e:00:00:01"
            cfg["profiles"]["default"]["cards"]["x"]["die_dump"] = snap_a
            cfg["profiles"]["default"]["cards"]["z"] = dict(cfg["profiles"]["default"]["cards"]["x"], die_dump=snap_b)
            cfg["profiles"]["sib"] = dict(cfg["profiles"]["default"], card="x")
            cimp_mod.save_file(cfg)

            cp.clear_verify_required(
                cimp_mod, "default", "x", verify_rc=7, after_boot_id="bid-m-1",
                after_snapshot_path=snap_a, snapshot_path=snap_a,
            )

            # Mutant 1: ack-media TTY gate (refuses non-TTY stdin/stdout, wrong phrase, trailing/leading space)
            a_bs = argparse.Namespace(profile="default")
            buf1 = io.StringIO()
            with redirect_stdout(buf1), mock.patch.object(sys.stdin, "isatty", return_value=False):
                self.assertEqual(cimp_mod.cmd_burnstate(a_bs, ["ack-media", "--card", "x"]), 1)
            self.assertIn("TTY", buf1.getvalue())
            self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a))

            buf2 = io.StringIO()
            buf2.isatty = lambda: False
            with redirect_stdout(buf2), mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(cimp_mod.cmd_burnstate(a_bs, ["ack-media", "--card", "x"]), 1)
            self.assertIn("TTY", buf2.getvalue())

            for bad_in in ("", "MEDIA OK", "media ok x", "MEDIA OK x ", " MEDIA OK x", "YES"):
                buf_b = _tty_buf()
                with redirect_stdout(buf_b), \
                     mock.patch.object(sys.stdin, "isatty", return_value=True), \
                     mock.patch("builtins.input", return_value=bad_in):
                    self.assertEqual(cimp_mod.cmd_burnstate(a_bs, ["ack-media", "--card", "x"]), 1)
                self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a))

            # Mutant 2: ack-media refuses while verify_required OR armed_boot_id is active (both by label and by die_id)
            cp.record_burn_outcome(
                cimp_mod, "default", "x", "bid-m-2", 0,
                plan_sha256="aa" * 32, snapshot_sha256="bb" * 32,
                plan_path=self.PLAN, snapshot_path=snap_a,
            )
            ok_arm_ref, msg_arm_ref = cp.ack_media_functional(cimp_mod, "default", "x", "MEDIA OK x", die_id_sha256=die_a)
            self.assertFalse(ok_arm_ref)
            self.assertIn("armed", msg_arm_ref.lower())

            cp.record_cold_cycle(cimp_mod, "default", "bid-m-3", cycled_live_macs=_cyc_macs(cimp_mod, "default"))  # clears armed, keeps verify_required
            ok_vr_ref, msg_vr_ref = cp.ack_media_functional(cimp_mod, "default", "x", "MEDIA OK x", die_id_sha256=die_a)
            self.assertFalse(ok_vr_ref)
            self.assertIn("cold verify", msg_vr_ref.lower())
            # Also refuses CLI ack-media while verify_required is owed!
            buf_vr = _tty_buf()
            with redirect_stdout(buf_vr), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="MEDIA OK x"):
                self.assertEqual(cimp_mod.cmd_burnstate(a_bs, ["ack-media", "--card", "x"]), 1)
            self.assertIn("cold verify", buf_vr.getvalue().lower())
            self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a))

            # Mutant 3: ack-media on card z preserves card x's media_functional_owed, verify_required, and suspect!
            cp.clear_verify_required(
                cimp_mod, "default", "z", verify_rc=8, after_boot_id="bid-m-3",
                after_snapshot_path=snap_b, snapshot_path=snap_b,
            )
            self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "z", snapshot_path=snap_b))
            ok_z_ack, msg_z_ack = cp.ack_media_functional(cimp_mod, "default", "z", "MEDIA OK z", die_id_sha256=die_b)
            self.assertTrue(ok_z_ack, msg_z_ack)
            self.assertIsNone(cp.get_media_functional_owed(cimp_mod, "default", "z", snapshot_path=snap_b))
            self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a))
            self.assertIsNotNone(cp.get_verify_required(cimp_mod, "default", "x"))

            # Clear x's verify_required with rc=0, then verify record_cold_cycle / mark_boot_armed preserve x's media_functional_owed
            cp.clear_verify_required(cimp_mod, "default", "x", 0, plan_sha256="aa" * 32, snapshot_sha256="bb" * 32, after_boot_id="bid-m-3")
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-m-4", "arm-check")
            cp.record_cold_cycle(cimp_mod, "default", "bid-m-5", cycled_live_macs=_cyc_macs(cimp_mod, "default"))
            self.assertIsNotNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_a))

            # Mutant 4: multi-profile / sidecar union (sibling profile has empty local burnstate; media_functional_owed STILL enforced)
            sib_bs_p = cp.burnstate_path(cimp_mod, "sib", "x")
            os.makedirs(os.path.dirname(sib_bs_p), exist_ok=True)
            with open(sib_bs_p, "w", encoding="utf-8") as fh:
                json.dump({"burnstate_format": 2, "source_profile": "sib", "armed_boot_id": "", "cycled_boot_id": "bid-sib-clean", "media_functional_owed": []}, fh)
            os.chmod(sib_bs_p, 0o600)
            ok_sib, msg_sib = cp.check_media_functional_not_owed(cimp_mod, "sib", "x", snapshot_path=snap_a)
            self.assertFalse(ok_sib)
            self.assertIn("media_functional_owed", msg_sib)

            # Union across files: an entry held only by a sibling burnstate file (absent from the sidecar) is enforced.
            with open(sib_bs_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "burnstate_format": 2, "source_profile": "sib", "armed_boot_id": "",
                    "cycled_boot_id": "bid-sib-clean", "bench_mac": "00:00:5e:00:00:01",
                    "media_functional_owed": [{
                        "card": "z", "die_id_sha256": die_b, "verify_rc": 7, "after_boot_id": "bid-sib-z",
                    }],
                }, fh)
            os.chmod(sib_bs_p, 0o600)
            ok_z_sib, msg_z_sib = cp.check_media_functional_not_owed(cimp_mod, "default", "z", snapshot_path=snap_b)
            self.assertFalse(ok_z_sib)
            self.assertIn("media_functional_owed", msg_z_sib)
            self.assertFalse(cp.check_media_functional_not_owed(cimp_mod, "default", "x", snapshot_path=snap_a)[0])
            bs_union = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertEqual(
                sorted((m.get("card") or "") for m in cp._extract_media_owed_list(bs_union)), ["x", "z"],
            )

            # Finally, valid CLI ack-media with exact MEDIA OK x clears it across both profiles!
            buf_ok = _tty_buf()
            with redirect_stdout(buf_ok), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch("builtins.input", return_value="MEDIA OK x"):
                self.assertEqual(cimp_mod.cmd_burnstate(a_bs, ["ack-media", "--card", "x"]), 0, buf_ok.getvalue())
            self.assertTrue(cp.check_media_functional_not_owed(cimp_mod, "default", "x", snapshot_path=snap_a)[0])
            self.assertTrue(cp.check_media_functional_not_owed(cimp_mod, "sib", "x", snapshot_path=snap_a)[0])
            self.assertFalse(cp.check_media_functional_not_owed(cimp_mod, "default", "z", snapshot_path=snap_b)[0])

    def test_wrapper_lows_brief_mask_strip_sweep_mode_rc73_74_75_staging_rc7_no_owed_and_poisoned_die(self):
        """Cover wrapper LOWs: text brief hides masks + prints sweep mode, distinct rc 73/74/75, cmd_status sha guard, per-pin hunt staging, rc 7/8 with no verify_required, and poisoned die-ID Green planning."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        sys.path.insert(0, os.path.join(REPO, "tools", "burn"))
        import cimp as cimp_mod
        import cimp_burn as cb
        import cimp_plan as cp
        import ffcheck as fc
        import vfi_burn as vb

        self._register_card()
        snap_p, _lows_obj, sweep_log_p = self._make_post_green_ext_fixture("lows", nvdec_mask=0x06, nvjpg_ofa=1)

        # Build a Mode B (owner_attestation) sweep fixture as well
        with open(snap_p, encoding="utf-8") as fh:
            snap_obj = json.load(fh)
        sweep_att_p = os.path.join(self.home, "lows-att-sweep.json")
        with open(sweep_att_p, "w", encoding="utf-8") as fh:
            json.dump({
                "schema": "ga100-media-sweep-v1",
                "mode": "owner_attestation",
                "attested_card": "x",
                "attestation_phrase": "I RAN THE SWEEP x",
                "die_id": fc.snap_die_id(snap_obj),
                "snapshot_sha256": fc.sha256_file(snap_p),
                "utc": "2026-01-01T00:05:00Z",
                "tool": "owner-attestation",
                "nvdec_mask": 0x06,
                "nvjpg_ofa": 1,
                "note": "verified nvdec 1 and 2 off",
            }, fh)

        # 1. Text brief hides exact media_keep_off mask values AND prints sweep mode for both log & owner_attestation.
        for mode_label, spath, expect_tok in (
            ("log", sweep_log_p, "mode=log"),
            ("owner_attestation", sweep_att_p, "mode=owner_attestation"),
        ):
            info_lows = cp.inspect_snapshot(snap_p)
            res = cp.build_plan_from_snapshot(
                info_lows, {"nvdec": True, "nvjpg_ofa": True},
                media_keep_off={"nvdec": 0x06, "nvjpg_ofa": 1},
                media_sweep_path=spath,
            )
            self.assertEqual(res["state"], "ok", res.get("detail"))
            brief = cp.build_brief_dict(
                "ok", info_lows, snap_p, None, res["plan"], res["check"], None,
                {"nvdec": True, "nvjpg_ofa": True}, True, card="x",
                media_sweep_path=spath,
            )
            txt = cp.format_brief_text(brief)
            self.assertIn("values not shown", txt)
            self.assertNotIn("nvdec=0x06", txt)
            self.assertNotIn("nvdec=0x6", txt)
            self.assertNotIn("media_keep_off.nvdec (0x6)", txt)
            self.assertIn(expect_tok, txt)

        # 2. Distinct exit codes: 73 = sha guard, 74 = lock open failure, 75 = lock busy; cmd_status & probe use sha guard.
        self.assertEqual(cb.RC_SHA_GUARD_MISMATCH, 73)
        self.assertEqual(cb.RC_PICO_LOCK_OPEN, 74)
        self.assertEqual(cb.RC_PICO_LOCK_BUSY, 75)
        wrapped = cb._wrap_pico_lock(cimp_mod, "echo hi")
        self.assertIn("exit 74", wrapped)
        self.assertIn("-E 75", wrapped)
        self.assertNotIn("exit 73", wrapped)

        with self._patched_env():
            # Per-pin hunt staging in bench.conf & bootrun.sh
            eff, _src, cards = cimp_mod.resolve("default")
            gen = cimp_mod.generate("default", eff, cards)
            with open(gen["bench_conf"], encoding="utf-8") as fh:
                bconf = fh.read()
            self.assertIn("BENCH_STAGE_DIR=", bconf)
            self.assertIn("burn-%s" % cb.CORE_PIN_TAG, bconf)
            with open(os.path.join(REPO, "tools", "runner", "bootrun.sh"), encoding="utf-8") as fh:
                bsh = fh.read()
            self.assertIn("BENCH_STAGE_DIR", bsh)
            self.assertIn("STAGE_DIR", bsh)

            # cmd_status inline sha256sum guard fails cleanly on rc 73
            seen_status_cmds = []

            def _fake_status_run(cmd, **kwargs):
                seen_status_cmds.append(cmd)
                rem = str(cmd[-1]) if cmd else ""
                if "CIMP_ANCHOR_BEGIN" in rem:
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        stdout=_nonced(rem, (
                            "---CIMP_ANCHOR_BEGIN---\n"
                            "CIMP_ANCHOR_STATE=missing\n"
                            "---CIMP_ANCHOR_END---\n"
                            "---CIMP_MACS_BEGIN---\n"
                            "phys eth0 00:00:5e:00:00:01\n"
                            "---CIMP_MACS_END---\n"
                        )),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 73, stdout="", stderr="")

            a_st = cb.build_parser().parse_args(["status"])
            a_st.profile = "default"
            buf_st = io.StringIO()
            with redirect_stdout(buf_st), \
                 mock.patch.object(cb, "_stage_burn_tools", return_value={}), \
                 mock.patch.object(cb.subprocess, "run", side_effect=_fake_status_run):
                rc_st = cb.cmd_status(cimp_mod, a_st)
            self.assertEqual(rc_st, vb.RC_REFUSED)
            self.assertIn("SHA-256 mismatch", buf_st.getvalue())
            self.assertTrue(any("sha256sum -c --status -" in str(c[-1]) for c in seen_status_cmds))

            # 3. Cold verify rc 7 / rc 8 records media_functional_owed even when NO verify_required was owed!
            for vrc in (7, 8):
                cp.clear_burnstate(cimp_mod, "default")
                cp.ack_media_functional(cimp_mod, "default", "x", "MEDIA OK x")
                self.assertIsNone(cp.get_verify_required(cimp_mod, "default", "x"))
                self.assertIsNone(cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_p))
                cp.clear_verify_required(
                    cimp_mod, "default", "x", verify_rc=vrc, after_boot_id="bid-no-vr-%d" % vrc,
                    after_snapshot_path=snap_p, snapshot_path=snap_p,
                )
                mf = cp.get_media_functional_owed(cimp_mod, "default", "x", snapshot_path=snap_p)
                self.assertIsNotNone(mf, "expected media_functional_owed for rc=%d with empty verify_required" % vrc)
                self.assertEqual(mf.get("verify_rc"), vrc)
                self.assertTrue(mf.get("die_id_sha256"))

        # 4. Poisoned die-ID word (0xffffffff in row 8): Green planning succeeds; media planning refuses cleanly (no uncaught PlanError!).
        with open(self.SNAP, encoding="utf-8") as fh:
            poison_green = json.load(fh)
        poison_green["rows"][8] = "0xffffffff"
        poison_green_p = os.path.join(self.home, "poison-green-snap.json")
        with open(poison_green_p, "w", encoding="utf-8") as fh:
            json.dump(poison_green, fh)
        os.chmod(poison_green_p, 0o600)

        res_pg = cp.build_plan_from_snapshot(cp.inspect_snapshot(poison_green_p), {"compute": True, "memory": True, "pcie": True})
        self.assertEqual(res_pg["state"], "ok", res_pg.get("detail"))

        with open(snap_p, encoding="utf-8") as fh:
            poison_media = json.load(fh)
        poison_media["rows"][8] = "0xffffffff"
        poison_media_p = os.path.join(self.home, "poison-media-snap.json")
        with open(poison_media_p, "w", encoding="utf-8") as fh:
            json.dump(poison_media, fh)
        os.chmod(poison_media_p, 0o600)

        res_pm = cp.build_plan_from_snapshot(
            cp.inspect_snapshot(poison_media_p), {"nvdec": True},
            media_keep_off={"nvdec": 0x06},
            media_sweep_path=sweep_log_p,
        )
        self.assertEqual(res_pm["state"], "refused")
        self.assertIn("die", res_pm["detail"].lower())

    def _seed_retired_state(self, cimp_mod, cp, nic):
        cp.mark_boot_armed(cimp_mod, "default", "x", "bid-sc-armed", "arm-check", live_macs=[nic])
        cp.record_cold_cycle(cimp_mod, "default", "bid-sc-cycled", cycled_live_macs=[nic])
        bs_p = cp.burnstate_path(cimp_mod, "default")
        with open(bs_p, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["retired_plan_shas"] = ["77" * 32]
        cp._write_private_bytes(bs_p, (json.dumps(doc) + "\n").encode("utf-8"), 0o600)

    def test_sidecar_sync_error_is_shown_and_refuses_burn_and_arm_check(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic = "00:00:5e:00:00:01"
        live = {"ok_ssh": True, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                "live_macs": [nic], "usb_macs": [], "err": ""}
        with self._patched_env():
            self._seed_retired_state(cimp_mod, cp, nic)
            eff, _, cards = cimp_mod.resolve("default")
            for exc, want in ((OSError(28, "No space left on device"), "No space left on device"),
                              (SystemExit("REFUSED: controller bench lock busy (held elsewhere)"), "lock busy")):
                with self.subTest(exc=type(exc).__name__), \
                        mock.patch.object(cp, "_write_retired_sidecar", side_effect=exc):
                    bs = cp.load_burnstate(cimp_mod, "default")
                    self.assertIn(want, bs.get("_sidecar_sync_error") or "")
                    self.assertIn("77" * 32, bs.get("retired_plan_shas") or [])
                    self.assertNotIn("_sidecar_sync_error", cp._strip_runtime_keys(bs))
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        self.assertEqual(cimp_mod.main(["burnstate", "show"]), 0)
                    self.assertIn("WARNING: the permanent retired-plan sidecar", buf.getvalue())
                    self.assertIn(want, buf.getvalue())
                    for act in ("burn", "arm-check"):
                        g = cp.enforce_bench_gate(cimp_mod, "default", eff, action=act, cards=cards,
                                                  backend_fn=lambda *a, **k: live)
                        self.assertFalse(g["ok"], act)
                        self.assertIn("retired-plan sidecar", g["error"])
                        self.assertIn("./cimp burnstate show", g["error"])
                    g_st = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards,
                                                 backend_fn=lambda *a, **k: live)
                    self.assertNotIn("sidecar", g_st["error"])
            # Once the write succeeds nothing is reported and the burn gate passes on this state
            bs_ok = cp.load_burnstate(cimp_mod, "default")
            self.assertNotIn("_sidecar_sync_error", bs_ok)
            self.assertTrue(bs_ok.get("_retired_sidecar_paths"))
            g_ok = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                         backend_fn=lambda *a, **k: live)
            self.assertTrue(g_ok["ok"], g_ok)

    def test_offline_ipmi_cycle_needs_the_recorded_bmc_lan_mac(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        pw = os.path.join(self.home, "ipmi.pass")
        with open(pw, "w") as fh:
            fh.write("x\n")
        os.chmod(pw, 0o600)
        rc, out = run(["config", "--yes", "--set", "power=ipmi", "--set", "ipmi_host=192.0.2.10",
                       "--set", "ipmi_user=admin", "--set", "ipmi_passfile=" + pw], self.home)
        self.assertEqual(rc, 0, out)
        nic = "00:00:5e:00:00:01"
        bmc_a, bmc_b = "00:00:5e:00:0b:01", "00:00:5e:00:0b:02"
        state = {"bmc": bmc_b}
        calls = []

        def _run(cmd, *args, **kwargs):
            line = " ".join(str(c) for c in cmd)
            calls.append(line)
            if cmd and cmd[0] == "ipmitool":
                self.assertIn("lan print", line)
                return subprocess.CompletedProcess(cmd, 0, stdout="IP Address : 192.0.2.10\nMAC Address             : %s\n"
                                                   % state["bmc"], stderr="")
            return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="")

        with self._patched_env():
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-bmc-armed", "burn", live_macs=[nic])
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic], mac_set=[nic])
            eff, _, _ = cimp_mod.resolve("default")

            def _cli():
                calls.clear()
                buf = io.StringIO()
                with redirect_stdout(buf), mock.patch.object(cimp_mod.subprocess, "run", side_effect=_run):
                    rc_c = cimp_mod.main(["cycle", "--yes"])
                return rc_c, buf.getvalue()

            # No BMC recorded yet: refuse with the manual-power exit, never touch cycle.sh
            rc_c, out_c = _cli()
            self.assertEqual(rc_c, 1, out_c)
            self.assertIn("needs the BMC LAN MAC recorded", out_c)
            self.assertIn("power the bench fully off and on by hand", out_c)
            self.assertFalse([c for c in calls if "cycle.sh" in c], calls)
            # A different BMC answers at ipmi_host: refuse
            with mock.patch.object(cp.subprocess, "run", side_effect=_run):
                state["bmc"] = bmc_a
                self.assertTrue(cp.bmc_cycle_precheck(cimp_mod, "default", eff, offline=False)[0])
                cp.record_bmc_identity(cimp_mod, "default", eff, bmc_a)
            state["bmc"] = bmc_b
            rc_c, out_c = _cli()
            self.assertEqual(rc_c, 1, out_c)
            self.assertIn("reports LAN MAC %s" % bmc_b, out_c)
            self.assertIn("recorded as %s" % bmc_a, out_c)
            self.assertFalse([c for c in calls if "cycle.sh" in c], calls)
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-bmc-armed")
            # A live gate rewriting the NIC cache keeps the BMC record
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic], mac_set=[nic])
            self.assertEqual(cp.load_anchor_cache(cimp_mod, "default")["bmc"]["default"]["mac"], bmc_a)
            # The recorded BMC answers: the offline cycle runs (and is not confirmed while SSH stays down)
            state["bmc"] = bmc_a
            rc_c, out_c = _cli()
            self.assertIn("matches the recorded LAN MAC", out_c)
            self.assertTrue([c for c in calls if "cycle.sh" in c], calls)
            self.assertIn("COLD CYCLE NOT CONFIRMED", out_c)
            # BMC unreadable offline: refuse
            with mock.patch.object(cp.subprocess, "run", side_effect=OSError("no route")):
                ok_b, why_b, _m = cp.bmc_cycle_precheck(cimp_mod, "default", eff, offline=True)
            self.assertFalse(ok_b)
            self.assertIn("could not read the BMC LAN MAC", why_b)
            # power != ipmi never calls ipmitool
            with mock.patch.object(cp.subprocess, "run", side_effect=AssertionError("no ipmitool")):
                self.assertEqual(cp.bmc_cycle_precheck(cimp_mod, "default", dict(eff, power="manual"), offline=True),
                                 (True, "", ""))
            # Online too: a recorded BMC that differs refuses BEFORE the typed CYCLE prompt, with the ipmi_host exit
            state["bmc"] = bmc_b
            for argv in (["cycle"], ["cycle", "--yes"]):
                with self.subTest(argv=argv):
                    calls.clear()
                    buf = io.StringIO()
                    with redirect_stdout(buf), mock.patch.object(cimp_mod.subprocess, "run", side_effect=_run), \
                            mock.patch.object(cp.subprocess, "run", side_effect=_run), \
                            mock.patch.object(sys.stdin, "isatty", return_value=True), \
                            mock.patch.object(sys.stdout, "isatty", return_value=True, create=True), \
                            mock.patch("builtins.input", side_effect=AssertionError("prompted before the BMC check")):
                        rc_c = cimp_mod.main(argv)
                    out_c = buf.getvalue()
                    self.assertEqual(rc_c, 1, out_c)
                    self.assertIn("recorded as %s" % bmc_a, out_c)
                    self.assertIn("--profile default config --set ipmi_host=", out_c)
                    self.assertEqual([c for c in calls if not c.startswith("ipmitool")], [], calls)
            with mock.patch.object(cp.subprocess, "run", side_effect=_run):
                ok_on, why_on, _m = cp.bmc_cycle_precheck(cimp_mod, "default", eff, offline=False)
            self.assertFalse(ok_on)
            self.assertIn("config --set ipmi_host=", why_on)
            # The named exit works: setting ipmi_host forgets the recorded BMC, so the next verified cycle records anew
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cimp_mod.main(["--profile", "default", "config", "--set", "ipmi_host=192.0.2.11"]), 0)
            self.assertNotIn("default", cp.load_anchor_cache(cimp_mod, "default").get("bmc") or {})
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-bmc-armed")
            # A locally administered BMC LAN MAC is a BMC identity and is recordable; multicast never is
            for rep_mac, want in (("02:00:00:00:0b:01", "02:00:00:00:0b:01"), ("03:00:00:00:0b:01", "")):
                state["bmc"] = rep_mac
                with mock.patch.object(cp.subprocess, "run", side_effect=_run):
                    self.assertEqual(cp.read_bmc_lan_mac(eff)[0], want)

    def test_ssh_control_path_fits_the_socket_limit_for_a_long_home(self):
        long_home = os.path.join(self.tmp, "h" * 120)
        os.makedirs(long_home)
        # Independent of TMPDIR: a short runtime dir inside the suite's own sandbox
        rt = tempfile.mkdtemp(dir=_short_runtime_dir(), prefix="r")
        env = {"XDG_RUNTIME_DIR": rt}
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "power=manual"],
                      long_home, env)
        self.assertEqual(rc, 0, out)
        rc, out = run(["config", "--write-bench-conf", os.path.join(long_home, "b.conf")], long_home, env)
        self.assertEqual(rc, 0, out)
        cfg = os.path.join(long_home, ".config", "cimp", "profiles", "default", "ssh_config")
        with open(cfg) as fh:
            cp_lines = [ln.split(None, 1)[1] for ln in fh.read().splitlines() if ln.strip().startswith("ControlPath ")]
        self.assertEqual(len(cp_lines), 1)
        cpath = cp_lines[0]
        want_d = os.path.join(env["XDG_RUNTIME_DIR"], "cimp-%d" % os.getuid())
        if len(want_d) > cimp_mod_for_control_dir_max():   # a long TMPDIR: the short /tmp fallback is the contract
            want_d = os.path.join("/tmp", "cimp-%d" % os.getuid())
        self.assertTrue(cpath.startswith(want_d + "/"), cpath)
        self.assertLessEqual(len(cpath.replace("%C", "c" * 40)) + 17, 103)
        cdir = os.path.dirname(cpath)
        self.assertEqual(stat.S_IMODE(os.lstat(cdir).st_mode), 0o700)
        self.assertEqual(os.lstat(cdir).st_uid, os.getuid())
        real_ssh = _HW_GUARD.real_tool_path("ssh")  # offline config parse only; network ssh is stubbed in tests
        if real_ssh:
            g = subprocess.run([real_ssh, "-G", "-F", cfg, "cimp-bench"], capture_output=True, text=True, timeout=20)
            self.assertEqual(g.returncode, 0, g.stderr)
            got = [ln.split(None, 1)[1] for ln in g.stdout.splitlines() if ln.startswith("controlpath ")]
            self.assertTrue(got and len(got[0]) + 17 <= 103, got)
        # No safe short directory: multiplexing is switched off instead of writing an over-long path
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import unittest.mock as mock
        import cimp as cimp_mod
        with mock.patch.object(cimp_mod, "control_dir", return_value=""):
            self.assertEqual(cimp_mod._control_lines(long_home), ["  ControlMaster no"])

    def test_cycle_offline_pregate_needs_cached_nics_not_configured_macs(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic = "00:00:5e:00:00:01"
        unreach = {"ok_ssh": False, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                   "live_macs": [], "err": "ssh timeout"}
        with self._patched_env():
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-offline-armed", "burn", live_macs=[nic])
            cache_p = cp.anchor_cache_path(cimp_mod, "default")
            if os.path.exists(cache_p):
                os.unlink(cache_p)
            eff, _, cards = cimp_mod.resolve("default")
            # The configured bench_mac is never substituted for the live NIC set
            for req in (False, True):
                g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                          require_reach=req, check_owed=False,
                                          backend_fn=lambda *a, **k: unreach)
                self.assertFalse(g["ok"], g)
                self.assertIn("no cached physical NIC identity", g["error"])
                self.assertIn("./cimp --profile default cycle", g["error"])

            # CLI cycle on the armed, unreachable bench refuses before cycle.sh and keeps the armed marker
            calls = []

            def _ssh_255(cmd, *args, **kwargs):
                calls.append(" ".join(str(c) for c in cmd))
                return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="")

            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch.object(cimp_mod.subprocess, "run", side_effect=_ssh_255):
                rc = cimp_mod.main(["cycle", "--yes"])
            self.assertEqual(rc, 1, buf.getvalue())
            self.assertIn("trying an offline IPMI cold cycle", buf.getvalue())
            self.assertIn("no cached physical NIC identity", buf.getvalue())
            self.assertFalse([c for c in calls if "cycle.sh" in c], calls)
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-offline-armed")

            # With a cached entry for this bench, the offline pre-gate uses the cached physical NICs
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic], mac_set=[nic])
            g_c = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                        require_reach=False, check_owed=False,
                                        backend_fn=lambda *a, **k: unreach)
            self.assertTrue(g_c["ok"], g_c)
            self.assertTrue(g_c["from_cache"])
            self.assertEqual(g_c["live_macs"], [nic])

    # ---- Direct pins: each safety check below is killed on its own by a single-point mutant ----

    def _pin_live(self, macs, anchor_id="", anchor_macs=None, present=None, usb=None):
        return {"ok_ssh": True, "anchor_present": bool(anchor_id if present is None else present),
                "bench_id": anchor_id, "anchor_macs": list(anchor_macs or []), "live_macs": list(macs),
                "usb_macs": list(usb or []), "err": ""}

    def test_pin_configured_macs_must_intersect_live_nic_set(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        nic_a, nic_b = "00:00:5e:00:00:01", "00:00:5e:00:0b:01"
        other_bench = self._pin_live([nic_b])
        with self._patched_env():
            eff, _, cards = cimp_mod.resolve("default")
            for act in ("status", "capture", "hunt", "arm-check", "burn", "cycle", "cycle-post", "live-temp"):
                with self.subTest(action=act):
                    g = cp.enforce_bench_gate(cimp_mod, "default", eff, action=act, cards=cards,
                                              backend_fn=lambda *a, **k: other_bench)
                    self.assertFalse(g["ok"], g)
                    self.assertIn("do not match profile 'default' configured MAC(s) (%s)" % nic_a, g["error"])
            # The same live set that carries the configured NIC passes (positive control)
            g_ok = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards,
                                         backend_fn=lambda *a, **k: self._pin_live([nic_a, nic_b]))
            self.assertTrue(g_ok["ok"], g_ok)

            # Cached path: a cached NIC set disjoint from the configured MACs is never used, and a matching per-MAC
            # record still is.
            unreach = {"ok_ssh": False, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                       "live_macs": [], "err": "ssh timeout"}
            cache_p = cp.anchor_cache_path(cimp_mod, "default")
            if os.path.exists(cache_p):
                os.unlink(cache_p)
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic_b], mac_set=[nic_b])
            g_c = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                        require_reach=False, check_owed=False,
                                        backend_fn=lambda *a, **k: unreach)
            self.assertFalse(g_c["ok"], g_c)
            self.assertNotIn(nic_b, g_c["live_macs"])
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic_a], mac_set=[nic_a])
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic_b], mac_set=[nic_b])
            g_m = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                        require_reach=False, check_owed=False,
                                        backend_fn=lambda *a, **k: unreach)
            self.assertTrue(g_m["ok"], g_m)
            self.assertEqual(g_m["live_macs"], [nic_a])
            os.unlink(cache_p)

        # CLI: arm-check and status on a bench whose live NICs are another machine's exit 1 before vfi_burn runs
        env, _bdir = self._make_fake_ssh_scp(rdir)
        for args in (["burn", "arm-check", "--card", "x", "--sync-plan"], ["burn", "status", "--card", "x"]):
            with self.subTest(cli=args[1]):
                rc, out = run(args, self.home, dict(env, FAKE_LIVE_MACS=nic_b, FAKE_BOOT_ID="boot-pin-1"))
                self.assertEqual(rc, 1, out)
                self.assertIn("do not match profile 'default'", out)
                with open(os.path.join(self.home, "burn-ssh.log")) as fh:
                    self.assertNotIn("vfi_burn.py", fh.read())

    def test_pin_arm_check_and_burn_never_use_cached_nics(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        nic_a = "00:00:5e:00:00:01"
        unreach = {"ok_ssh": False, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                   "live_macs": [], "err": "ssh timeout"}
        with self._patched_env():
            cp.record_anchor_cache(cimp_mod, "default", "", live_macs=[nic_a], mac_set=[nic_a])
            eff, _, cards = cimp_mod.resolve("default")
            # The cache is good enough for the offline cold-cycle pre-gate (positive control) ...
            g_cyc = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                          require_reach=False, check_owed=False, backend_fn=lambda *a, **k: unreach)
            self.assertTrue(g_cyc["ok"], g_cyc)
            # ... and never for any action that reads, arms or burns a card, even when a caller asks for it
            for act in ("arm-check", "burn", "status", "capture", "hunt", "live-temp", "cycle-post", "preburn"):
                with self.subTest(action=act):
                    g = cp.enforce_bench_gate(cimp_mod, "default", eff, action=act, cards=cards, allow_cached=True,
                                              backend_fn=lambda *a, **k: unreach)
                    self.assertFalse(g["ok"], g)
                    self.assertIn("only accepted for the offline cold-cycle pre-gate", g["error"])
                    self.assertFalse(g["from_cache"])
                    g2 = cp.enforce_bench_gate(cimp_mod, "default", eff, action=act, cards=cards,
                                               backend_fn=lambda *a, **k: unreach)
                    self.assertFalse(g2["ok"], g2)
                    self.assertIn("could not read remote bench_id over SSH", g2["error"])

        # CLI: with a cached identity and the live identity read failing, arm-check, status and burn run refuse
        # on the live read itself before any vfi_burn call.
        env, _bdir = self._make_fake_ssh_scp(rdir, extra_cases="case \"$cmd\" in *CIMP_ANCHOR_BEGIN*) exit 255 ;; esac\n")
        env = dict(env, FAKE_BOOT_ID="boot-pin-2")
        for args in (["burn", "arm-check", "--card", "x", "--sync-plan"], ["burn", "status", "--card", "x"]):
            with self.subTest(cli=args[1]):
                rc, out = run(args, self.home, env)
                self.assertEqual(rc, 1, out)
                self.assertIn("could not read remote bench_id over SSH", out)
        rc_b, out_b = self._run_burn_on_pty(["burn", "run", "--card", "x"], env)
        self.assertNotEqual(rc_b, 0, out_b)
        self.assertIn("could not read remote bench_id over SSH", out_b)
        with open(os.path.join(self.home, "burn-ssh.log")) as fh:
            self.assertNotIn("vfi_burn.py", fh.read())

    def _pin_cycle_runner(self, before_res, after_res, bids):
        """Fake ssh/cycle.sh for cmd_cycle: identity answer before and after cycle.sh, then boot_id sequence."""
        state = {"cycled": False}
        seq = list(bids)

        def _ident(remote, res):
            anc = ("CIMP_ANCHOR_STATE=present\n%s %s\n" % (res["bench_id"], ",".join(res["anchor_macs"]))
                   if res["bench_id"] else "CIMP_ANCHOR_STATE=missing\n")
            macs = "".join("phys eth0 %s\n" % m for m in res["live_macs"])
            return _nonced(remote, "---CIMP_ANCHOR_BEGIN---\n%s---CIMP_ANCHOR_END---\n"
                                   "---CIMP_MACS_BEGIN---\n%s---CIMP_MACS_END---\n" % (anc, macs))

        def _fake_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[1]).endswith("cycle.sh"):
                state["cycled"] = True
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                remote = cmd[-1]
                if "vfi-burn.lock" in remote:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "CIMP_ANCHOR_BEGIN" in remote:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=_ident(remote, after_res if state["cycled"] else before_res), stderr="")
                if "boot_id" in remote:
                    return subprocess.CompletedProcess(cmd, 0, stdout=(seq.pop(0) if seq else "") + "\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        return _fake_run, state

    def test_pin_cli_cycle_post_boot_live_nic_gate_keeps_armed(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a, nic_b = "00:00:5e:00:00:01", "00:00:5e:00:0b:01"
        armed = "11111111-1111-1111-1111-11111111aaaa"
        before = "22222222-2222-2222-2222-22222222bbbb"
        after = "33333333-3333-3333-3333-33333333cccc"
        fbin = os.path.join(self.home, "fbin-pin-cycle")
        os.makedirs(fbin, exist_ok=True)
        for name in ("ssh", "scp"):
            with open(os.path.join(fbin, name), "w") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(os.path.join(fbin, name), 0o755)
        cases = (
            ("disjoint-nics", self._pin_live([nic_b]), "do not match profile 'default' configured MAC(s)"),
            ("cloned-anchor", self._pin_live([nic_a], anchor_id="bench-clone-1", anchor_macs=[nic_b]),
             "failed physical NIC verification"),
        )
        with self._patched_env({"PATH": fbin + os.pathsep + os.environ["PATH"]}):
            for label, post_res, want in cases:
                with self.subTest(case=label):
                    cp.mark_boot_armed(cimp_mod, "default", "x", armed, "burn", live_macs=[nic_a])
                    runner, st = self._pin_cycle_runner(self._pin_live([nic_a]), post_res, [before, after])
                    buf = io.StringIO()
                    with redirect_stdout(buf), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner), \
                            mock.patch.object(cp.subprocess, "run", side_effect=runner):
                        rc = cimp_mod.main(["cycle", "--yes"])
                    self.assertTrue(st["cycled"], buf.getvalue())
                    self.assertEqual(rc, 1, buf.getvalue())
                    self.assertIn(want, buf.getvalue())
                    self.assertNotIn("COLD CYCLE VERIFIED", buf.getvalue())
                    self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), armed)
            # Positive control: the same bench answering on its own NICs after the boot clears the marker
            runner_ok, _st = self._pin_cycle_runner(self._pin_live([nic_a]), self._pin_live([nic_a]), [before, after])
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok), mock.patch.object(cimp_mod.subprocess, "run", side_effect=runner_ok), \
                    mock.patch.object(cp.subprocess, "run", side_effect=runner_ok):
                self.assertEqual(cimp_mod.main(["cycle", "--yes"]), 0, buf_ok.getvalue())
            self.assertIn("COLD CYCLE VERIFIED", buf_ok.getvalue())
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id", ""), "")

    def test_pin_cold_cycle_keeps_retired_shas_and_entries_in_burnstate_file(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic = "00:00:5e:00:00:01"
        ret_entry = {"abandoned_plan_sha256": "66" * 32, "abandoned_snapshot_sha256": "55" * 32, "card": "x",
                     "burn_boot_id": "bid-pin-ret-old"}
        with self._patched_env():
            self._seed_retired_state(cimp_mod, cp, nic)
            bs_p = cp.burnstate_path(cimp_mod, "default")
            with open(bs_p, encoding="utf-8") as fh:
                doc = json.load(fh)
            cp._set_retired_entries(doc, [ret_entry])
            cp._set_retired_snap_raw_shas(doc, ["44" * 32])
            cp._set_retired_snap_canon_shas(doc, ["33" * 32])
            cp._write_private_bytes(bs_p, (json.dumps(doc) + "\n").encode("utf-8"), 0o600)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-pin-ret-armed", "arm-check", live_macs=[nic])
            cp.record_cold_cycle(cimp_mod, "default", "bid-pin-ret-cycled", cycled_live_macs=[nic])
            # Read the burnstate file itself: load_burnstate would re-merge the sidecar and hide a dropped list
            with open(bs_p, encoding="utf-8") as fh:
                raw = json.load(fh)
            self.assertEqual(raw.get("cycled_boot_id"), "bid-pin-ret-cycled")
            self.assertIn("77" * 32, cp._extract_retired_plan_shas(raw))
            self.assertIn("66" * 32, [e.get("abandoned_plan_sha256") for e in cp._extract_retired_entries(raw)])
            self.assertIn("44" * 32, cp._extract_retired_snap_raw_shas(raw))
            self.assertIn("33" * 32, cp._extract_retired_snap_canon_shas(raw))

    def test_pin_reanchor_refuses_anchor_bound_to_another_bench(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        _pdir, _plan_p, rdir = self._register_card()
        remote_bid_dir = os.path.join(self.home, "pin-reanchor-bid-dir")
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)
        bid_file = os.path.join(remote_bid_dir, "bench_id")
        cloned = "bench-pin-clone 00:00:5e:00:0b:01"
        with open(bid_file, "w", encoding="utf-8") as fh:
            fh.write(cloned + "\n")
        out = io.StringIO()
        out.isatty = lambda: True
        with self._patched_env(env_patch):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = remote_bid_dir
            cimp_mod.save_file(cfg)
            with self.assertRaises(SystemExit) as cm:
                with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                        mock.patch("builtins.input", return_value="REANCHOR default"):
                    cimp_mod.main(["config", "--reanchor-bench-id"])
            self.assertIn("is bound to another bench's NICs (00:00:5e:00:0b:01)", str(cm.exception))
            self.assertIn("refit one original NIC", str(cm.exception))
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), cloned)
            jpath = cp.burnstate_journal_path(cimp_mod, "default")
            if os.path.exists(jpath):
                with open(jpath, encoding="utf-8") as fh:
                    self.assertNotIn("reanchor_bench_id", fh.read())

    def test_pin_record_cold_cycle_nic_refusals_each_layer(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a, nic_b = "00:00:5e:00:00:01", "00:00:5e:00:0b:01"
        nic_c, nic_d = "00:00:5e:00:0c:01", "00:00:5e:00:0d:01"
        with self._patched_env():
            bs_p = cp.burnstate_path(cimp_mod, "default")
            os.makedirs(os.path.dirname(bs_p), exist_ok=True)

            def _arm(extra):
                doc = dict({"burnstate_format": 2, "armed_boot_id": "bid-pin-rcc-armed", "reason": "burn",
                            "card": "x"}, **extra)
                cp._write_private_bytes(bs_p, (json.dumps(doc) + "\n").encode("utf-8"), 0o600)

            def _still_armed():
                with open(bs_p, encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh).get("armed_boot_id"), "bid-pin-rcc-armed")

            cases = (
                # armed record stamped with mac_set only (no live_macs), cycled bench on disjoint NICs
                ("disjoint-physical", {"mac_set": [nic_a]}, [nic_b], cp.BenchIdentityConflictError,
                 "recorded for physical NIC MAC(s) %s from cycled bench %s" % (nic_a, nic_b)),
                # armed record bound to NICs disjoint from this profile's configured MACs
                ("disjoint-config", {"mac_set": [nic_c]}, [nic_a, nic_c], cp.BenchIdentityConflictError,
                 "recorded for disjoint NIC MAC(s) %s (profile 'default' has %s)" % (nic_c, nic_a)),
                # armed record whose live NICs diverge from the cycled set (shares one NIC, each has another)
                ("diverging-live", {"mac_set": [nic_a], "live_macs": [nic_a, nic_c]}, [nic_a, nic_d],
                 cp.BenchIdentityConflictError, "recorded for diverging physical NIC MAC(s)"),
                # no post-boot live NIC identity at all
                ("no-live-nics", {"mac_set": [nic_a], "live_macs": [nic_a]}, [], SystemExit,
                 "without the post-boot live physical NIC identity"),
            )
            for label, extra, cyc, exc, want in cases:
                with self.subTest(case=label):
                    _arm(extra)
                    with self.assertRaises(exc) as cm:
                        cp.record_cold_cycle(cimp_mod, "default", "bid-pin-rcc-cycled", cfg={},
                                             cycled_live_macs=cyc)
                    self.assertIn(want, str(cm.exception))
                    _still_armed()
            # Positive control: the cycled bench answering on the recorded NICs clears the marker
            _arm({"mac_set": [nic_a], "live_macs": [nic_a]})
            cp.record_cold_cycle(cimp_mod, "default", "bid-pin-rcc-cycled", cycled_live_macs=[nic_a])
            with open(bs_p, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh).get("armed_boot_id"), "")

    def test_pin_id_only_anchor_and_anchor_nic_binding_each_layer(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a, nic_b = "00:00:5e:00:00:01", "00:00:5e:00:0b:01"
        self.assertEqual(cp._anchor_macs_match_live(set(), {nic_a})[0], False)
        self.assertIn("ID-only anchor refused", cp._anchor_macs_match_live(set(), {nic_a})[1])
        self.assertFalse(cp._anchor_macs_match_live({nic_b}, {nic_a})[0])
        self.assertTrue(cp._anchor_macs_match_live({nic_a}, {nic_a})[0])
        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_id"] = "bench-pin-anc"
            cimp_mod.save_file(cfg)
            eff, _, cards = cimp_mod.resolve("default")
            g_id = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                         backend_fn=lambda *a, **k: self._pin_live([nic_a], anchor_id="bench-pin-anc"))
            self.assertFalse(g_id["ok"], g_id)
            self.assertIn("is ID-only (no bound physical NIC MACs)", g_id["error"])
            self.assertIn("--reanchor-bench-id", g_id["error"])
            g_cl = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                         backend_fn=lambda *a, **k: self._pin_live(
                                             [nic_a], anchor_id="bench-pin-anc", anchor_macs=[nic_b]))
            self.assertFalse(g_cl["ok"], g_cl)
            self.assertIn("failed physical NIC verification", g_cl["error"])
            g_ok = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                         backend_fn=lambda *a, **k: self._pin_live(
                                             [nic_a], anchor_id="bench-pin-anc", anchor_macs=[nic_a]))
            self.assertTrue(g_ok["ok"], g_ok)

    def test_pin_profile_anti_split_each_layer(self):
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a, nic_c = "00:00:5e:00:00:01", "00:00:5e:00:0c:01"
        live = self._pin_live([nic_a])
        no_eq = {"conflicts": [], "conflict_profiles": [], "conflict_files": []}
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            # pOther is configured on NIC C (not fitted here) but was last seen live on this bench's NIC A
            cfg["profiles"]["pOther"] = dict(base, bench_id="", bench_mac=nic_c, wol_mac="", card="x")
            cimp_mod.save_file(cfg)
            cp.record_anchor_cache(cimp_mod, "pOther", "", live_macs=[nic_a], mac_set=[nic_c])
            eff, _, cards = cimp_mod.resolve("default")
            # Layer 1: the enforce_bench_gate profile scan alone (equivalence layer stubbed out)
            with mock.patch.object(cp, "_resolve_bench_equivalence", return_value=no_eq):
                with self.assertRaises(cp.BenchIdentityConflictError) as cm1:
                    cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                          backend_fn=lambda *a, **k: live)
            self.assertIn("target different NICs of the same physical bench", str(cm1.exception))
            self.assertIn("pOther", cm1.exception.profiles)

            # Layer 2: a profile pinned to this bench's anchor bench_id on disjoint NICs, with the one-profile check
            # stubbed out, is refused by the gate's bench_id scan
            cfg2 = cimp_mod.load_file()
            cfg2["profiles"]["pOther"] = dict(base, bench_id="bench-pin-split", bench_mac=nic_c, wol_mac="", card="x")
            cfg2["profiles"]["default"]["bench_id"] = "bench-pin-split"
            cimp_mod.save_file(cfg2)
            eff2, _, cards2 = cimp_mod.resolve("default")
            anchored = self._pin_live([nic_a], anchor_id="bench-pin-split", anchor_macs=[nic_a])
            with mock.patch.object(cp, "one_profile_per_bench_conflict", return_value=("", [])), \
                    mock.patch.object(cp, "_resolve_bench_equivalence", return_value=no_eq):
                with self.assertRaises(cp.BenchIdentityConflictError) as cm2:
                    cp.enforce_bench_gate(cimp_mod, "default", eff2, action="burn", cards=cards2,
                                          backend_fn=lambda *a, **k: anchored)
            self.assertIn("conflicts with profile 'pOther' (bound to disjoint MAC(s)", str(cm2.exception))
            # The one-profile check refuses the same configuration on its own
            with self.assertRaises(cp.BenchIdentityConflictError) as cm3:
                cp.enforce_bench_gate(cimp_mod, "default", eff2, action="burn", cards=cards2,
                                      backend_fn=lambda *a, **k: anchored)
            self.assertIn("one profile per physical bench", str(cm3.exception))
            detail, names = cp.one_profile_per_bench_conflict(cimp_mod, "default", eff2, [nic_a],
                                                              remote_id="bench-pin-split")
            self.assertIn("profile 'pOther' (bench_id bench-pin-split)", detail)
            self.assertEqual(names, ["pOther"])
            detail_m, names_m = cp.one_profile_per_bench_conflict(cimp_mod, "default", eff2, [nic_c])
            self.assertIn("profile 'pOther' (MAC %s)" % nic_c, detail_m)
            self.assertEqual(cp.one_profile_per_bench_conflict(cimp_mod, "default", eff2, ["00:00:5e:00:0e:01"]),
                             ("", []))

    def test_pin_identity_probe_marker_order_and_live_temp_devnull_config(self):
        import argparse
        import unittest.mock as mock
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        nonce = "ab" * 16
        a0, a1, m0, m1 = cp._identity_markers(nonce)
        good = "\n".join([a0, "CIMP_ANCHOR_STATE=missing", a1, m0, "phys eth0 00:00:5e:00:00:01", m1]) + "\n"
        self.assertEqual(cp._parse_remote_identity_stdout(good, nonce)["err"], "")
        swapped = "\n".join([m0, "phys eth0 00:00:5e:00:00:01", m1, a0, "CIMP_ANCHOR_STATE=missing", a1]) + "\n"
        res = cp._parse_remote_identity_stdout(swapped, nonce)
        self.assertEqual(res["err"], "malformed remote bench identity delimiters")
        self.assertEqual(res["live_macs"], [])

        self._register_card()
        with self._patched_env():
            eff, _, cards = cimp_mod.resolve("default")
            a = argparse.Namespace(profile="default", here=False)
            with mock.patch.object(cimp_mod, "config_path", return_value=os.devnull):
                why, macs, _gen, _env = cimp_mod._watch_live_temp_gate(a, eff, cards)
            self.assertIn("CIMP_CONFIG=/dev/null has none", why)
            self.assertEqual(macs, [])

    def test_pin_legacy_replan_bind_refusals_each_layer(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        old = {"abandoned_plan_sha256": "61" * 32, "abandoned_snapshot_sha256": "62" * 32, "card": "x",
               "burn_boot_id": "bid-pin-lr-old", "abandon_ts": "2026-01-01T00:00:00Z"}
        cap = {"dsov": 1, "card": "x", "snapshot_sha256": "63" * 32, "boot_id": "bid-pin-lr-new",
               "ts": "2026-01-02T00:00:00Z", "die_id_sha256": "64" * 32}
        rp, got, err = cp.find_legacy_replan_bind({"replan_required": [old], "fresh_cold_captures": [cap]}, "x")
        self.assertEqual(err, "")
        self.assertEqual(got["snapshot_sha256"], "63" * 32)
        # A capture with no die ID never binds
        cap_nodie = dict(cap)
        cap_nodie.pop("die_id_sha256")
        _rp, got_nd, err_nd = cp.find_legacy_replan_bind(
            {"replan_required": [old], "fresh_cold_captures": [cap_nodie]}, "x")
        self.assertIsNone(got_nd)
        self.assertIn("no fresh cold capture of card 'x'", err_nd)
        # Two die-less entries for one card are refused outright
        old2 = dict(old, abandoned_plan_sha256="65" * 32, abandoned_snapshot_sha256="66" * 32,
                    burn_boot_id="bid-pin-lr-old2")
        _rp2, got2, err2 = cp.find_legacy_replan_bind(
            {"replan_required": [old, old2], "fresh_cold_captures": [cap]}, "x")
        self.assertIsNone(got2)
        self.assertIn("2 die-less legacy replan_required entries for card 'x'", err2)

        # Two or more die-less entries that all lack a card label bind one at a time, oldest abandon first
        un_new = {"abandoned_plan_sha256": "67" * 32, "abandoned_snapshot_sha256": "68" * 32, "card": "",
                  "burn_boot_id": "bid-pin-lr-un2", "abandon_ts": "2026-01-01T06:00:00Z"}
        un_old = {"abandoned_plan_sha256": "69" * 32, "abandoned_snapshot_sha256": "6a" * 32, "card": "",
                  "burn_boot_id": "bid-pin-lr-un1", "abandon_ts": "2026-01-01T03:00:00Z"}
        cap_a1 = dict(cap, card="a1")
        rp_u, got_u, err_u = cp.find_legacy_replan_bind(
            {"replan_required": [un_new, un_old], "fresh_cold_captures": [cap_a1]}, "a1")
        self.assertEqual(err_u, "")
        self.assertEqual(rp_u["abandoned_plan_sha256"], "69" * 32)
        self.assertEqual(got_u["snapshot_sha256"], "63" * 32)
        # With a labeled die-less entry also active, the unlabeled ones still wait for it
        _rp_m, got_m, err_m = cp.find_legacy_replan_bind(
            {"replan_required": [un_new, un_old, old], "fresh_cold_captures": [cap_a1]}, "a1")
        self.assertIsNone(got_m)
        self.assertIn("bind the labeled entries first", err_m)
        # With no unlabeled entry, the refusal never points at labeled entries as a fix for unlabeled ones
        _rp_n, _got_n, err_n = cp.find_legacy_replan_bind(
            {"replan_required": [old], "fresh_cold_captures": [cap_a1]}, "a1")
        self.assertNotIn("bind the labeled entries first", err_n)

        # bind-replan is refused while the bench is armed, before anything else is looked at
        self._register_card()
        with self._patched_env():
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-pin-lr-armed", "burn", live_macs=["00:00:5e:00:00:01"])
            ok, msg = cp.bind_legacy_replan(cimp_mod, "default", "x", "REPLAN x",
                                            live_macs=["00:00:5e:00:00:01"])
            self.assertFalse(ok)
            self.assertIn("bench is still armed", msg)

    def _pin_reanchor_env(self, rdir, tag):
        remote_bid_dir = os.path.join(self.home, "pin-reanchor-%s" % tag)
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-00:00:5e:00:00:01}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)
        return env_patch, remote_bid_dir, os.path.join(remote_bid_dir, "bench_id")

    def _pin_reanchor_refused(self, cimp_mod, token, bid_file, before):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        out = io.StringIO()
        out.isatty = lambda: True
        with self.assertRaises(SystemExit) as cm:
            with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                    mock.patch("builtins.input", return_value=token):
                cimp_mod.main(["config", "--reanchor-bench-id"])
        if before is None:
            self.assertFalse(os.path.exists(bid_file))
        else:
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), before)
        return str(cm.exception)

    def test_pin_reanchor_one_profile_nic_replacement_and_clone_cache_refusals(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        nic_a, nic_a2, nic_a3 = "00:00:5e:00:00:01", "00:00:5e:00:00:02", "00:00:5e:00:00:03"
        nic_c = "00:00:5e:00:0c:01"
        _pdir, _plan_p, rdir = self._register_card()

        # 1. A second profile on the same NIC: REANCHOR refuses under the one-profile rule
        env1, bdir1, bid1 = self._pin_reanchor_env(rdir, "one")
        with self._patched_env(env1):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = bdir1
            cfg["profiles"]["pTwin"] = dict(cfg["profiles"]["default"], card="x")
            cimp_mod.save_file(cfg)
            msg1 = self._pin_reanchor_refused(cimp_mod, "REANCHOR default", bid1, None)
            self.assertIn("one profile per physical bench", msg1)
            self.assertIn("pTwin", msg1)
            cfg = cimp_mod.load_file()
            del cfg["profiles"]["pTwin"]
            cimp_mod.save_file(cfg)

        # 2. bench_id recorded in anchor-cache.json on another bench's NICs: REANCHOR refuses to adopt it
        env2, bdir2, bid2 = self._pin_reanchor_env(rdir, "clone")
        with self._patched_env(env2):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = bdir2
            cfg["profiles"]["default"]["bench_id"] = "bench-pin-cl"
            cimp_mod.save_file(cfg)
            cp.record_anchor_cache(cimp_mod, "pGone", "bench-pin-cl", live_macs=[nic_c], anchor_macs=[nic_c])
            msg2 = self._pin_reanchor_refused(cimp_mod, "REANCHOR default", bid2, None)
            self.assertIn("cannot be told from a clone", msg2)
            os.unlink(cp.anchor_cache_path(cimp_mod, "default"))

        # 3. NIC replacement on a profile with no configured NIC still fitted: refused with the bench_mac exit
        env3, bdir3, bid3 = self._pin_reanchor_env(rdir, "replace")
        with open(bid3, "w", encoding="utf-8") as fh:
            fh.write("bench-pin-rn %s,%s\n" % (nic_a, nic_a2))
        with self._patched_env(dict(env3, FAKE_LIVE_MACS="%s,%s" % (nic_a2, nic_a3))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = bdir3
            cfg["profiles"]["default"]["bench_id"] = "bench-pin-rn"
            for k in ("bench_mac", "wol_mac"):
                cfg["profiles"]["default"].pop(k, None)
            cimp_mod.save_file(cfg)
            cp.record_anchor_cache(cimp_mod, "default", "bench-pin-rn", live_macs=[nic_a, nic_a2],
                                   anchor_macs=[nic_a, nic_a2])
            msg3 = self._pin_reanchor_refused(cimp_mod, "REPLACE NICS default", bid3,
                                              "bench-pin-rn %s,%s" % (nic_a, nic_a2))
            self.assertIn("NIC replacement needs the configured bench_mac/wol_mac of profile 'default' (none)", msg3)

    # ---- Identity cluster pins ----

    def test_pin_rebind_probe_must_match_profile_bench_id(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_w, nic_own = "00:00:5e:00:77:01", "00:00:5e:00:78:01"
        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_id"] = "bench-rbp-a"
            for k in ("bench_mac", "wol_mac"):
                cfg["profiles"]["default"].pop(k, None)
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-rbp-armed", "burn")
            sdir = cp._bench_state_dir(cimp_mod, "default")
            pdir = cimp_mod.profile_dir("default")

            def _rebind(probe):
                out = io.StringIO()
                out.isatty = lambda: True
                with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                        mock.patch.object(cimp_mod, "bench_env", return_value=(None, {}, [])), \
                        mock.patch.object(cp, "read_remote_bench_identity", return_value=probe), \
                        mock.patch("builtins.input", return_value="REBIND default"):
                    rc = cimp_mod.main(["burnstate", "rebind", "--profile", "default"])
                return rc, out.getvalue()

            def _stamped(mac):
                for d in (sdir, pdir):
                    for fn in os.listdir(d):
                        if fn.endswith(".json") and mac in open(os.path.join(d, fn), encoding="utf-8").read():
                            return True
                return False

            # Another bench answers (different anchor bench_id): its NICs are never stamped
            rc, out = _rebind(self._pin_live([nic_w], anchor_id="bench-other", anchor_macs=[nic_w]))
            self.assertIn("Live bench NIC probe NOT used", out)
            self.assertIn("'bench-other'", out)
            self.assertNotIn("Live bench NICs to stamp", out)
            self.assertFalse(_stamped(nic_w), out)
            self.assertFalse(os.path.exists(os.path.join(sdir, "mac-%s.json" % nic_w.replace(":", ""))))
            # A bench with no anchor is not proof either
            rc, out = _rebind(self._pin_live([nic_w]))
            self.assertIn("Live bench NIC probe NOT used", out)
            self.assertFalse(_stamped(nic_w), out)
            # A cloned drive: the matching anchor is bound to other NICs, or carries no NICs at all
            for label, amacs in (("cloned", [nic_own]), ("id-only", [])):
                with self.subTest(anchor=label):
                    rc, out = _rebind(self._pin_live([nic_w], anchor_id="bench-rbp-a", anchor_macs=amacs))
                    self.assertIn("Live bench NIC probe NOT used", out)
                    self.assertIn("cloned image or moved drive" if amacs else "ID-only", out)
                    self.assertNotIn("Live bench NICs to stamp", out)
                    self.assertFalse(_stamped(nic_w), out)
            # Positive control: the profile's own anchor bench_id answers, so its NICs are stamped
            rc, out = _rebind(self._pin_live([nic_own], anchor_id="bench-rbp-a", anchor_macs=[nic_own]))
            self.assertEqual(rc, 0, out)
            self.assertIn("Live bench NICs to stamp: %s" % nic_own, out)
            self.assertIn("'bench-rbp-a'", out)
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-rbp-armed")

    def test_pin_corrupt_owing_record_of_identified_sibling_blocks_gate(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        nic_a = "00:00:5e:00:00:01"
        live = self._pin_live([nic_a])
        for label, p2_ident in (("bench_id-only", {"bench_id": "bench-h1-a"}),
                                ("mac", {"bench_mac": "00:00:5e:00:0e:01"})):
            with self.subTest(p2=label), self._patched_env():
                cfg = cimp_mod.load_file()
                base = dict(cfg["profiles"]["default"])
                for k in ("bench_mac", "wol_mac", "bench_id"):
                    base.pop(k, None)
                cfg["profiles"]["p2"] = dict(base, bench_host="198.51.100.62", **p2_ident)
                cimp_mod.save_file(cfg)
                p2dir = cimp_mod.profile_dir("p2")
                os.makedirs(p2dir, exist_ok=True)
                fp = os.path.join(p2dir, "bench-burnstate.json")
                cp._write_private_bytes(fp, b'{"armed_boot_id": "bid-trunc", "verify_required": {"rc": "pend', 0o600)
                eff, _, cards = cimp_mod.resolve("default")
                g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                          backend_fn=lambda *a, **k: live)
                self.assertFalse(g["ok"], g)
                self.assertIn("p2", g["error"])
                # Positive control: once the unreadable record is gone the same gate passes
                os.unlink(fp)
                g_ok = cp.enforce_bench_gate(cimp_mod, "default", eff, action="burn", cards=cards,
                                             backend_fn=lambda *a, **k: live)
                self.assertTrue(g_ok["ok"], g_ok)
                cfg = cimp_mod.load_file()
                del cfg["profiles"]["p2"]
                cimp_mod.save_file(cfg)

    def test_pin_locally_administered_and_multicast_macs_never_identify_a_bench(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        # NIC table shaped like a real bench: two onboard PCI NICs plus a BMC USB host interface whose MAC is
        # locally administered (and so may repeat on every board of the model).
        pci1, pci2, usb_laa = "00:00:5e:00:53:34", "00:00:5e:00:53:80", "02:00:00:00:62:8c"
        mcast = "03:00:00:00:00:01"
        nonce = "ab" * 16
        a0, a1, m0, m1 = cp._identity_markers(nonce)
        text = "\n".join([a0, "CIMP_ANCHOR_STATE=missing", a1, m0, "phys enp16s0 %s" % pci1,
                          "phys enp17s0 %s" % pci2, "usb enx02000000628c %s" % usb_laa, "phys eth9 %s" % mcast, m1])
        parsed = cp._parse_remote_identity_stdout(text, nonce)
        self.assertEqual(parsed["err"], "")
        self.assertEqual(parsed["live_macs"], [pci1, pci2])
        self.assertEqual(parsed["usb_macs"], [])
        # A bench whose only NIC is locally administered has no identity NIC at all
        text2 = "\n".join([a0, "CIMP_ANCHOR_STATE=missing", a1, m0, "usb enx0 %s" % usb_laa, m1])
        self.assertEqual(cp._parse_remote_identity_stdout(text2, nonce)["live_macs"], [])
        self.assertEqual(cp._canon_mac_list([usb_laa, mcast, pci1]), [pci1])
        self.assertEqual(cp._identity_from_dict({"bench_mac": usb_laa, "wol_mac": mcast})["mac_set"], [])
        self.assertEqual(cp._parse_anchor_line("bench-laa %s,%s" % (pci1, usb_laa)), ("bench-laa", [pci1], ""))
        self.assertIn("locally administered", cp.identity_mac_problem(usb_laa))
        self.assertIn("multicast", cp.identity_mac_problem(mcast))
        self.assertEqual(cp.identity_mac_problem(pci1), "")

        # Config time: such a MAC is refused as bench_mac / wol_mac with a clear reason
        for key, mac, why in (("bench_mac", usb_laa, "locally administered"), ("wol_mac", mcast, "multicast"),
                              ("bench_mac", "06-00-00-00-00-8C", "locally administered")):
            with self.subTest(key=key, mac=mac):
                with self.assertRaises(ValueError) as cm:
                    cimp_mod.convert(key, mac)
                self.assertIn(why, str(cm.exception))
        self.assertEqual(cimp_mod.convert("bench_mac", pci1.upper()), pci1)
        self._register_card()
        rc, out = run(["config", "--yes", "--set", "bench_mac=%s" % usb_laa], self.home)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("locally administered", out)

        # A shared locally administered NIC never ties another bench's cold cycle to this bench's armed marker
        nic_a = "00:00:5e:00:00:01"
        with self._patched_env():
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-laa-armed", "burn", live_macs=[nic_a, usb_laa])
            rec = json.load(open(cp.burnstate_path(cimp_mod, "default"), encoding="utf-8"))
            self.assertNotIn(usb_laa, json.dumps(rec))
            with self.assertRaises((SystemExit, cp.BenchIdentityConflictError)):
                cp.record_cold_cycle(cimp_mod, "default", "bid-laa-other", cycled_live_macs=[usb_laa])
            self.assertEqual(cp.load_burnstate(cimp_mod, "default").get("armed_boot_id"), "bid-laa-armed")
            # Gate: the shared USB MAC does not make another machine's NICs this bench's
            eff, _, cards = cimp_mod.resolve("default")
            g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards, check_owed=False,
                                      backend_fn=lambda *a, **k: self._pin_live(["00:00:5e:00:0b:01"], usb=[usb_laa]))
            self.assertFalse(g["ok"], g)
            self.assertNotIn(usb_laa, g["live_macs"])

    def test_pin_split_nic_exit_commands_clear_the_conflict(self):
        import shlex
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        a1, a2 = "00:00:5e:00:00:01", "00:00:5e:00:00:02"
        live = self._pin_live([a1, a2])
        with self._patched_env():
            cfg = cimp_mod.load_file()
            base = dict(cfg["profiles"]["default"])
            base.pop("bench_mac", None)
            cfg["profiles"]["pB"] = dict(base, wol_mac=a2)
            cimp_mod.save_file(cfg)
            eff, _, cards = cimp_mod.resolve("default")
            try:
                g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards, check_owed=False,
                                          backend_fn=lambda *a, **k: live)
                msgs = [g["error"]]
                self.assertFalse(g["ok"], g)
            except cp.BenchIdentityConflictError as e:
                msgs = [str(e)]
            msgs += cp.inspect_bench_conflicts(cimp_mod, "default", cfg=eff, live_macs=[a1, a2])["conflicts"]
            text = "\n".join(msgs)
            self.assertIn(cp.ONE_PROFILE_PHRASE, text)
            self.assertIn(cp.split_nic_exit("default", "pB", [a1]), text)
            cmds = sorted({c for c in re.findall(r"`\./cimp ([^`]*)`", text) if " config " in c})
            self.assertTrue(cmds, text)
            self.assertFalse([c for c in cmds if "--set bench_mac" in c], cmds)
            for c in cmds:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cimp_mod.main(shlex.split(c)), 0, c)
            eff, _, cards = cimp_mod.resolve("default")
            g2 = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards, check_owed=False,
                                       backend_fn=lambda *a, **k: live)
            self.assertTrue(g2["ok"], g2)

    def test_pin_stored_invalid_mac_can_be_repaired_with_config_set_and_unset(self):
        # A profile saved before the locally administered / multicast refusal must not strand the owner: every
        # command refuses with the fix text, and that fix text (config --set / --unset) works without a traceback.
        self._register_card()

        def _load():
            with open(self.cfg, encoding="utf-8") as f:
                return json.load(f)

        ga = "00:00:5e:00:53:09"
        for key, bad in (("bench_mac", "02:00:00:00:62:8c"), ("wol_mac", "02:00:00:00:00:ff"),
                         ("bench_mac", "03:00:00:00:00:01")):
            for how in ("set", "unset"):
                with self.subTest(key=key, bad=bad, how=how):
                    data = _load()
                    data["profiles"]["default"][key] = bad
                    with open(self.cfg, "w", encoding="utf-8") as f:
                        json.dump(data, f)
                    rc, out = run(["config", "--json"], self.home)
                    self.assertNotEqual(rc, 0, out)
                    self.assertNotIn("Traceback", out)
                    self.assertIn("--profile default config --set %s=" % key, out)
                    args = ["--set", "%s=%s" % (key, ga)] if how == "set" else ["--unset", key]
                    rc, out = run(["--profile", "default", "config"] + args, self.home)
                    self.assertEqual(rc, 0, out)
                    self.assertNotIn("Traceback", out)
                    rc, out = run(["config", "--json"], self.home)
                    self.assertEqual(rc, 0, out)
                    stored = _load()["profiles"]["default"]
                    self.assertEqual(stored.get(key), ga if how == "set" else None)
                    # A second invalid MAC still fails closed with its own fix text, never a traceback
                    data = _load()
                    other = "wol_mac" if key == "bench_mac" else "bench_mac"
                    data["profiles"]["default"][other] = "02:00:00:00:00:8d"
                    with open(self.cfg, "w", encoding="utf-8") as f:
                        json.dump(data, f)
                    rc, out = run(["--profile", "default", "config", "--set", "%s=%s" % (key, ga)], self.home)
                    self.assertNotIn("Traceback", out)
                    self.assertIn("--unset %s" % other, out)
                    rc, out = run(["--profile", "default", "config", "--unset", other], self.home)
                    self.assertEqual(rc, 0, out)

    def test_pin_usb_only_identity_warning_in_config_test(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        usb = "00:00:5e:00:0a:01"
        probe = self._pin_live([usb], usb=[usb])
        with self._patched_env():
            eff, _, cards = cimp_mod.resolve("default")
            note = None
            with mock.patch.object(cp, "read_remote_bench_identity", return_value=probe):
                note = cimp_mod._usb_only_identity_note(eff, {}, [])
            self.assertIn("only Ethernet NIC(s) are USB", note)
            with mock.patch.object(cp, "read_remote_bench_identity",
                                   return_value=self._pin_live(["00:00:5e:00:00:01"], usb=[usb])):
                self.assertEqual(cimp_mod._usb_only_identity_note(eff, {}, []), "")
            with mock.patch.object(cp, "read_remote_bench_identity", side_effect=OSError("x")):
                self.assertEqual(cimp_mod._usb_only_identity_note(eff, {}, []), "")
            # run_checks prints it as an informational SKIP line that never counts as a failure
            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch.object(cimp_mod, "_usb_only_identity_note", return_value="WARN-USB"), \
                    mock.patch.object(cimp_mod.subprocess, "run",
                                      return_value=subprocess.CompletedProcess([], 0, stdout="up pico py dir nonvidia nonode hotplug_nocard:-", stderr="")):
                fails = cimp_mod.run_checks("default", eff, cards)
            self.assertIn("SKIP  bench identity NICs", buf.getvalue())
            self.assertIn("WARN-USB", buf.getvalue())
            buf2 = io.StringIO()
            with redirect_stdout(buf2), mock.patch.object(cimp_mod, "_usb_only_identity_note", return_value=""), \
                    mock.patch.object(cimp_mod.subprocess, "run",
                                      return_value=subprocess.CompletedProcess([], 0, stdout="up pico py dir nonvidia nonode hotplug_nocard:-", stderr="")):
                fails2 = cimp_mod.run_checks("default", eff, cards)
            self.assertEqual(fails, fails2)
            self.assertNotIn("bench identity NICs", buf2.getvalue())

    def test_pin_reanchor_divergent_anchor_needs_replace_nics_token(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        nic_a, nic_a2, nic_a3 = "00:00:5e:00:00:01", "00:00:5e:00:00:02", "00:00:5e:00:00:03"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid = self._pin_reanchor_env(rdir, "diverge")
        before = "bench-pin-rn %s,%s" % (nic_a, nic_a2)
        with open(bid, "w", encoding="utf-8") as fh:
            fh.write(before + "\n")
        with self._patched_env(dict(env, FAKE_LIVE_MACS="%s,%s" % (nic_a, nic_a3))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_dir"] = bdir
            cfg["profiles"]["default"]["bench_id"] = "bench-pin-rn"
            cimp_mod.save_file(cfg)
            cache_p = cp.anchor_cache_path(cimp_mod, "default")
            if os.path.exists(cache_p):
                os.unlink(cache_p)
            msg = self._pin_reanchor_refused(cimp_mod, "REANCHOR default", bid, before)
            self.assertIn("must type exact 'REPLACE NICS default'", msg)
            out = io.StringIO()
            out.isatty = lambda: True
            with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                    mock.patch("builtins.input", return_value="REPLACE NICS default"):
                self.assertEqual(cimp_mod.main(["config", "--reanchor-bench-id"]), 0, out.getvalue())
            self.assertIn("NIC REPLACEMENT", out.getvalue())
            with open(bid, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "bench-pin-rn %s,%s" % (nic_a, nic_a3))

    def _nic_move_reanchor(self, cimp_mod, token):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        out = io.StringIO()
        out.isatty = lambda: True
        with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", return_value=token):
            rc = cimp_mod.main(["config", "--reanchor-bench-id"])
        return rc, out.getvalue()

    def _nic_move_set_mac(self, cimp_mod, mac):
        cfg = cimp_mod.load_file()
        cfg["profiles"]["default"]["bench_mac"] = mac
        cimp_mod.save_file(cfg)

    def test_pin_replaced_configured_nic_exit_ends_in_cold_cycle_keeping_verify(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        a1, a2, a3 = "00:00:5e:00:00:01", "00:00:5e:00:00:02", "00:00:5e:00:00:03"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid = self._pin_reanchor_env(rdir, "cfgnic")
        with open(bid, "w", encoding="utf-8") as fh:
            fh.write("bench-va %s,%s\n" % (a1, a2))
        with self._patched_env(dict(env, FAKE_LIVE_MACS="%s,%s" % (a1, a3))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_id="bench-va", bench_mac=a2)
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-va-armed", "burn", live_macs=[a1, a2])
            # The configured NIC a2 was replaced by a3: the refusal names the set-bench_mac exit
            with self.assertRaises(SystemExit) as cm:
                self._nic_move_reanchor(cimp_mod, "REPLACE NICS default")
            self.assertIn("--set bench_mac=%s`" % a1, str(cm.exception))
            self.assertIn("no longer fitted", str(cm.exception))
            self._nic_move_set_mac(cimp_mod, a1)
            rc, out = self._nic_move_reanchor(cimp_mod, "REPLACE NICS default")
            self.assertEqual(rc, 0, out)
            cp.record_cold_cycle(cimp_mod, "default", "bid-va-cycled", cycled_live_macs=[a1, a3])
            bs = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs.get("armed_boot_id", ""), "")
            self.assertTrue(bs.get("verify_required_list") or bs.get("verify_required"), bs)

    def test_pin_replaced_nics_hint_names_the_refitted_original_nic(self):
        # S3: both NICs of {a1,a2} replaced by a3,a4 and the original a1 refitted; bench_mac=a2 is gone. The hint names
        # a1 (bound to the anchor), not "a NIC that stays fitted", which would steer the owner to the new a3 and a
        # disjoint-bench conflict.
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        a1, a2, a3, a4 = ("00:00:5e:00:00:%02x" % i for i in (1, 2, 3, 4))
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid = self._pin_reanchor_env(rdir, "s3nic")
        with open(bid, "w", encoding="utf-8") as fh:
            fh.write("bench-s3 %s,%s\n" % (a1, a2))
        with self._patched_env(dict(env, FAKE_LIVE_MACS="%s,%s,%s" % (a1, a3, a4))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_id="bench-s3", bench_mac=a2)
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-s3-armed", "burn", live_macs=[a1, a2])
            with self.assertRaises(SystemExit) as cm:
                self._nic_move_reanchor(cimp_mod, "REPLACE NICS default")
            self.assertIn("--set bench_mac=%s`" % a1, str(cm.exception))
            self.assertNotIn("bench_mac=%s" % a3, str(cm.exception))
            # The named sequence works: original NIC, REPLACE NICS, then the new NIC; the cycle keeps verify owed
            self._nic_move_set_mac(cimp_mod, a1)
            rc, out = self._nic_move_reanchor(cimp_mod, "REPLACE NICS default")
            self.assertEqual(rc, 0, out)
            self._nic_move_set_mac(cimp_mod, a3)
            cp.record_cold_cycle(cimp_mod, "default", "bid-s3-cycled", cycled_live_macs=[a1, a3, a4])
            bs = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs.get("armed_boot_id", ""), "")
            self.assertTrue(bs.get("verify_required_list") or bs.get("verify_required"), bs)

    def test_pin_every_nic_replaced_refit_exit_ends_in_cold_cycle_keeping_verify(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        a1, a3 = "00:00:5e:00:00:01", "00:00:5e:00:00:03"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid = self._pin_reanchor_env(rdir, "allnic")
        with open(bid, "w", encoding="utf-8") as fh:
            fh.write("bench-vb %s\n" % a1)
        with self._patched_env(dict(env, FAKE_LIVE_MACS="%s,%s" % (a1, a3))):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_id="bench-vb", bench_mac=a1)
            cimp_mod.save_file(cfg)
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-vb-armed", "burn", live_macs=[a1])
            # Original a1 refitted beside the new a3: re-anchor, then point bench_mac at the new NIC
            rc, out = self._nic_move_reanchor(cimp_mod, "REANCHOR default")
            self.assertEqual(rc, 0, out)
            self._nic_move_set_mac(cimp_mod, a3)
        # a1 removed: the gate passes on a3 alone and the cold cycle clears armed while verify stays owed
        with self._patched_env(dict(env, FAKE_LIVE_MACS=a3)):
            eff, _, cards = cimp_mod.resolve("default")
            g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, check_armed=False,
                                      check_verify=False, backend_fn=lambda *a, **k: self._pin_live([a3], anchor_id="bench-vb",
                                                                                anchor_macs=[a1, a3]))
            self.assertTrue(g["ok"], g)
            cp.record_cold_cycle(cimp_mod, "default", "bid-vb-cycled", cycled_live_macs=[a3])
            bs = cp.load_burnstate(cimp_mod, "default")
            self.assertEqual(bs.get("armed_boot_id", ""), "")
            self.assertTrue(bs.get("verify_required_list") or bs.get("verify_required"), bs)

    def test_pin_cached_per_mac_record_must_name_the_configured_mac(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        self._register_card()
        unreach = {"ok_ssh": False, "anchor_present": False, "bench_id": "", "anchor_macs": [],
                   "live_macs": [], "err": "ssh timeout"}
        with self._patched_env():
            cache_p = cp.anchor_cache_path(cimp_mod, "default")
            if os.path.exists(cache_p):
                os.unlink(cache_p)
            # A per-MAC record keyed by the configured MAC whose live NICs omit it is another bench's NIC set
            cp.record_anchor_cache(cimp_mod, "pGone", live_macs=["00:00:5e:00:0b:01"], mac_set=["00:00:5e:00:00:01"])
            rec = (cp.load_anchor_cache(cimp_mod, "default").get("macs") or {}).get("00:00:5e:00:00:01")
            self.assertIsInstance(rec, dict)
            self.assertNotIn("00:00:5e:00:00:01", rec.get("live_macs") or rec.get("nic_macs") or [])
            eff, _, cards = cimp_mod.resolve("default")
            g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="cycle", cards=cards, allow_cached=True,
                                      require_reach=False, check_owed=False, backend_fn=lambda *a, **k: unreach)
            self.assertFalse(g["ok"], g)
            self.assertIn("no cached physical NIC identity is available", g["error"])
            self.assertNotIn("00:00:5e:00:0b:01", g["live_macs"])

    def _quarantine_setup(self):
        for sub in ("cimp", "burn", "hunter"):
            sys.path.insert(0, os.path.join(REPO, "tools", sub))
        import cimp as cimp_mod
        import cimp_plan as cp
        _pdir, _plan_p, rdir = self._register_card()
        env_patch, _ = self._make_fake_ssh_scp(rdir)
        return cimp_mod, cp, env_patch

    def test_cycle_quarantines_corrupt_media_owed_sidecar_and_keeps_gate_closed(self):
        cimp_mod, cp, env_patch = self._quarantine_setup()
        macs = ["00:00:5e:00:00:01"]
        with self._patched_env(env_patch):
            eff, _, _ = cimp_mod.resolve("default")
            sc = os.path.join(cimp_mod.profile_dir("default"), "burnstate.media-owed.json")
            os.makedirs(os.path.dirname(sc), exist_ok=True)
            with open(sc, "w", encoding="utf-8") as fh:
                fh.write('{"burnstate_format": 2, "media_functional_ow')
            bs = cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs)
            self.assertEqual(bs.get("armed_boot_id"), "__corrupt__")
            ok, msg = cp.check_no_extended_state(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertFalse(ok)
            self.assertIn("quarantines", msg)
            self.assertIn(".corrupt-<utc>", msg)
            ok_c, msg_c = cp.check_no_extended_state(cimp_mod, "default", "x", cfg=eff, live_macs=macs, for_cycle=True)
            self.assertTrue(ok_c, msg_c)
            for _ in range(2):
                cp.record_cold_cycle(cimp_mod, "default", "boot-after-1", card_label="x", cfg=eff,
                                     cycled_live_macs=macs)
            self.assertFalse(os.path.exists(sc) and open(sc, encoding="utf-8").read().startswith('{"burnstate_format": 2, "media_functional_ow'))
            q = [p for p in os.listdir(os.path.dirname(sc)) if p.startswith("burnstate.media-owed.json.corrupt-")]
            self.assertEqual(len(q), 1, q)
            qp = os.path.join(os.path.dirname(sc), q[0])
            self.assertEqual(os.stat(qp).st_mode & 0o777, 0o600)
            with open(qp, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), '{"burnstate_format": 2, "media_functional_ow')
            bs2 = cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs)
            self.assertNotIn(bs2.get("armed_boot_id"), cp._SENTINEL_ARMED)
            mf = cp.get_media_functional_owed(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertTrue(mf and not mf.get("corrupt"), mf)
            ok_m, msg_m = cp.check_media_functional_not_owed(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertFalse(ok_m)
            self.assertIn("MEDIA OK x", msg_m)
            ok_v, _msg_v = cp.check_verify_not_owed(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertFalse(ok_v)
            jp = cp.burnstate_journal_path(cimp_mod, "default")
            with open(jp, encoding="utf-8") as fh:
                evs = [json.loads(ln) for ln in fh if ln.strip()]
            qev = [e for e in evs if e.get("event") == "quarantine_sidecar"]
            self.assertEqual(len(qev), 1, evs)
            self.assertEqual(qev[0]["kind"], "media_owed")
            self.assertEqual(qev[0]["quarantined_to"], qp)

    def test_cycle_quarantines_corrupt_retired_sidecar_with_suspect_and_replan(self):
        cimp_mod, cp, env_patch = self._quarantine_setup()
        macs = ["00:00:5e:00:00:01"]
        with self._patched_env(env_patch):
            eff, _, _ = cimp_mod.resolve("default")
            ident = cp._bench_identity(cimp_mod, "default", cfg=eff)
            eq = cp._resolve_bench_equivalence(cimp_mod, "default", ident, live_macs=macs)
            targets = cp._retired_sidecar_paths(cimp_mod, "default", ident, eq=eq, live_macs=macs)
            sc = targets[0]
            os.makedirs(os.path.dirname(sc), exist_ok=True)
            with open(sc, "w", encoding="utf-8") as fh:
                fh.write("[")
            self.assertEqual(cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs).get("armed_boot_id"), "__corrupt__")
            cp.record_cold_cycle(cimp_mod, "default", "boot-after-1", card_label="x", cfg=eff, cycled_live_macs=macs)
            q = [p for p in os.listdir(os.path.dirname(sc)) if p.startswith(os.path.basename(sc) + ".corrupt-")]
            self.assertEqual(len(q), 1, q)
            bs2 = cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs)
            self.assertNotIn(bs2.get("armed_boot_id"), cp._SENTINEL_ARMED)
            ok_s, _ = cp.check_not_suspect(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertFalse(ok_s)
            self.assertTrue(cp.get_replan_required(cimp_mod, "default", "x", cfg=eff, live_macs=macs))

    def test_cycle_quarantines_unsupported_keyed_media_sidecar(self):
        import hashlib
        cimp_mod, cp, env_patch = self._quarantine_setup()
        macs = ["00:00:5e:00:00:01"]
        with self._patched_env(env_patch):
            eff, _, _ = cimp_mod.resolve("default")
            bdir = cp._bench_state_dir(cimp_mod, "default")
            os.makedirs(bdir, exist_ok=True)
            sc = os.path.join(bdir, "media-owed-mac-%s.json" % hashlib.sha256(b"00:00:5e:00:00:01").hexdigest()[:24])
            with open(sc, "w", encoding="utf-8") as fh:
                json.dump({"burnstate_format": 99, "media_functional_owed": [{"card": "x"}]}, fh)
            bs = cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs)
            self.assertEqual(bs.get("armed_boot_id"), "__unsupported_format__")
            self.assertIn("Stage 7 [C]", cp._format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths")))
            cp.record_cold_cycle(cimp_mod, "default", "boot-after-1", card_label="x", cfg=eff, cycled_live_macs=macs)
            self.assertTrue([p for p in os.listdir(bdir) if p.startswith(os.path.basename(sc) + ".corrupt-")])
            bs2 = cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs)
            self.assertNotIn(bs2.get("armed_boot_id"), cp._SENTINEL_ARMED)
            ok_m, _ = cp.check_media_functional_not_owed(cimp_mod, "default", "x", cfg=eff, live_macs=macs)
            self.assertFalse(ok_m)

    def test_cycle_refuses_to_quarantine_unkeyed_shared_sidecar(self):
        cimp_mod, cp, env_patch = self._quarantine_setup()
        macs = ["00:00:5e:00:00:01"]
        with self._patched_env(env_patch):
            eff, _, _ = cimp_mod.resolve("default")
            bdir = cp._bench_state_dir(cimp_mod, "default")
            os.makedirs(bdir, exist_ok=True)
            sc = os.path.join(bdir, "media-owed-mac-%s.json" % ("0" * 24))
            with open(sc, "w", encoding="utf-8") as fh:
                fh.write("{")
            ok_c, _ = cp.check_no_extended_state(cimp_mod, "default", "x", cfg=eff, live_macs=macs, for_cycle=True)
            self.assertFalse(ok_c)
            with self.assertRaises(SystemExit) as cm:
                cp.record_cold_cycle(cimp_mod, "default", "boot-after-1", card_label="x", cfg=eff, cycled_live_macs=macs)
            self.assertIn("not keyed to this bench", str(cm.exception))
            with open(sc, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "{")
            self.assertEqual(cp.load_burnstate(cimp_mod, "default", cfg=eff, live_macs=macs).get("armed_boot_id"), "__corrupt__")

    def test_plan_snap_inspect_only_takes_owed_pre_gate(self):
        cimp_mod, cp, env_patch = self._quarantine_setup()
        with self._patched_env(env_patch):
            bs_path = cp.burnstate_path(cimp_mod, "default")
            os.makedirs(os.path.dirname(bs_path), exist_ok=True)
            cp._write_private_bytes(bs_path, (json.dumps({
                "burnstate_format": 2, "armed_boot_id": "", "bench_mac": "00:00:5e:00:00:01",
                "mac_set": ["00:00:5e:00:00:01"],
                "verify_required_list": [{"rc": 0, "card": "x", "burn_boot_id": "boot-burn-1",
                                          "plan_sha256": "ab" * 32}],
            }) + "\n").encode("utf-8"), 0o600)
        ssh_log = os.path.join(self.home, "burn-ssh.log")
        if os.path.exists(ssh_log):
            os.unlink(ssh_log)
        rc, out = run(["plan", "--card", "x", "--snap", "--inspect-only"], self.home, env_patch)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("REFUSED", out)
        self.assertFalse(os.path.exists(ssh_log), out)

    def _pin_usb_env(self, rdir, tag):
        remote_bid_dir = os.path.join(self.home, "pin-usb-%s" % tag)
        os.makedirs(remote_bid_dir, exist_ok=True)
        extra = (
            "case \"$cmd\" in\n"
            "  *CIMP_ANCHOR_BEGIN*) n=$(expr \"$cmd\" : 'CIMP_N=\\([0-9a-f]*\\)'); printf -- '---CIMP_ANCHOR_BEGIN-'\"$n\"'---\\n'; "
            "if [ -f %s/bench_id ]; then printf 'CIMP_ANCHOR_STATE=present\\n'; cat %s/bench_id; printf '\\n'; "
            "else printf 'CIMP_ANCHOR_STATE=missing\\n'; fi; "
            "printf -- '---CIMP_ANCHOR_END-'\"$n\"'---\\n---CIMP_MACS_BEGIN-'\"$n\"'---\\n'; "
            "for _m in $(printf '%%s' \"${FAKE_LIVE_MACS:-}\" | tr ',' ' '); do "
            "printf 'phys eth0 %%s\\n' \"$_m\"; done; "
            "for _m in $(printf '%%s' \"${FAKE_USB_MACS:-}\" | tr ',' ' '); do "
            "printf 'usb enx0 %%s\\n' \"$_m\"; done; "
            "printf -- '---CIMP_MACS_END-'\"$n\"'---\\n'; exit 0 ;;\n"
            "  *bench_id*) sh -c \"$cmd\"; exit $? ;;\n"
            "esac\n"
        ) % (remote_bid_dir, remote_bid_dir)
        env_patch, _ = self._make_fake_ssh_scp(rdir, bdir=remote_bid_dir, extra_cases=extra)
        return env_patch, remote_bid_dir, os.path.join(remote_bid_dir, "bench_id")

    def _pin_config_cmd(self, cimp_mod, flag, answer):
        """Run `config <flag>` on a fake TTY; answer(prompt) types; returns (exit message or '', stdout, prompts)."""
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        out = io.StringIO()
        out.isatty = lambda: True
        prompts = []

        def _inp(p=""):
            prompts.append(p)
            return answer(p)
        msg = ""
        with redirect_stdout(out), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=_inp):
            try:
                cimp_mod.main(["config", flag])
            except SystemExit as e:
                msg = "" if e.code in (0, None) else str(e)
        return msg, out.getvalue(), prompts

    def test_pin_usb_anchored_bench_gains_nonusb_nic_replace_nics_exit(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        nic_u, nic_p = "00:00:5e:00:0e:01", "00:00:5e:00:0e:02"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid_file = self._pin_usb_env(rdir, "add")
        with open(bid_file, "w", encoding="utf-8") as fh:
            fh.write("bench-pin-usb %s\n" % nic_u)
        backend_after = {"ok_ssh": True, "anchor_present": True, "bench_id": "bench-pin-usb", "anchor_macs": [nic_u],
                         "live_macs": [nic_p], "usb_macs": [nic_u], "err": ""}
        with self._patched_env(dict(env, FAKE_LIVE_MACS=nic_p, FAKE_USB_MACS=nic_u)):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_id="bench-pin-usb", bench_mac=nic_u,
                                              bench_id_anchored=1)
            cimp_mod.save_file(cfg)
            cp.record_anchor_cache(cimp_mod, "default", "bench-pin-usb", live_macs=[nic_u], anchor_macs=[nic_u],
                                   usb_macs=[nic_u])
            eff, _s, cards = cimp_mod.resolve("default")

            # The gate counts the still-plugged USB NIC as fitted and names REPLACE NICS as the way to move the anchor
            g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards,
                                      backend_fn=lambda *a, **k: dict(backend_after))
            self.assertTrue(g["ok"], g["error"])
            self.assertIn("REPLACE NICS default", g.get("warning", ""))

            # --init-bench-id refuses and routes to typed REPLACE NICS; the anchor is untouched
            msg_i, _o, pr_i = self._pin_config_cmd(cimp_mod, "--init-bench-id", lambda p: "")
            self.assertIn("REPLACE NICS default", msg_i)
            self.assertEqual(pr_i, [])
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "bench-pin-usb %s" % nic_u)

            # Armed on the USB-only identity
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-armed-usb", "burn", live_macs=[nic_u])

            # REANCHOR is not enough: moving the anchor off a NIC is a NIC replacement
            msg_r, _o, pr_r = self._pin_config_cmd(cimp_mod, "--reanchor-bench-id", lambda p: "REANCHOR default")
            self.assertIn("must type exact 'REPLACE NICS default'", msg_r)
            self.assertEqual(len(pr_r), 1)
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "bench-pin-usb %s" % nic_u)

            msg_ok, out_ok, _p = self._pin_config_cmd(cimp_mod, "--reanchor-bench-id",
                                                      lambda p: "REPLACE NICS default")
            self.assertEqual(msg_ok, "", out_ok)
            self.assertIn("NIC REPLACEMENT", out_ok)
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "bench-pin-usb %s" % nic_p)

        # USB adapter unplugged afterwards: the gate passes on the non-USB NIC and still sees the armed marker
        backend_gone = {"ok_ssh": True, "anchor_present": True, "bench_id": "bench-pin-usb", "anchor_macs": [nic_p],
                        "live_macs": [nic_p], "usb_macs": [], "err": ""}
        with self._patched_env(env):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_mac"] = nic_p
            cimp_mod.save_file(cfg)
            eff2, _s, cards2 = cimp_mod.resolve("default")
            g2 = cp.enforce_bench_gate(cimp_mod, "default", eff2, action="cycle", cards=cards2,
                                       check_owed=False, check_armed=False,
                                       backend_fn=lambda *a, **k: dict(backend_gone))
            self.assertTrue(g2["ok"], g2["error"])
            bs = cp.load_burnstate(cimp_mod, "default", cfg=g2["eff_live"], live_macs=[nic_p])
            self.assertEqual(bs.get("armed_boot_id"), "bid-armed-usb")
            self.assertIn(nic_p, bs.get("armed_live_macs") or bs.get("live_macs") or [])

    def test_pin_reanchor_one_profile_rule_counts_usb_nics(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        nic_p, nic_u = "00:00:5e:00:00:01", "00:00:5e:00:0e:09"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid_file = self._pin_usb_env(rdir, "one")
        with open(bid_file, "w", encoding="utf-8") as fh:
            fh.write("bench-pin-one %s\n" % nic_p)
        with self._patched_env(dict(env, FAKE_LIVE_MACS=nic_p, FAKE_USB_MACS=nic_u)):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_id="bench-pin-one", bench_id_anchored=1)
            cfg["profiles"]["pUsb"] = {"bench_host": "bench2.example.lan", "power": "manual", "bench_mac": nic_u}
            cimp_mod.save_file(cfg)

            def _never(p):
                raise AssertionError("prompted: %s" % p)
            msg, _o, prompts = self._pin_config_cmd(cimp_mod, "--reanchor-bench-id", _never)
            self.assertEqual(prompts, [])
            self.assertIn("one profile per physical bench", msg)
            self.assertIn("pUsb", msg)

    def test_pin_cloned_drive_clone_exit_then_init(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp

        a1, a2, b1 = "00:00:5e:00:0a:01", "00:00:5e:00:0a:02", "00:00:5e:00:0b:01"
        _pdir, _plan_p, rdir = self._register_card()
        env, bdir, bid_file = self._pin_usb_env(rdir, "clone")
        with open(bid_file, "w", encoding="utf-8") as fh:
            fh.write("bench-orig %s,%s\n" % (a1, a2))
        with self._patched_env(dict(env, FAKE_LIVE_MACS=b1)):
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"].update(bench_dir=bdir, bench_mac=b1)
            cfg["profiles"]["default"].pop("bench_id", None)
            cimp_mod.save_file(cfg)
            eff, _s, cards = cimp_mod.resolve("default")
            g = cp.enforce_bench_gate(cimp_mod, "default", eff, action="status", cards=cards)
            self.assertFalse(g["ok"])
            for m in (g["error"],):
                self.assertIn("cloned (or moved) from bench bench-orig", m)
                self.assertIn("on THIS bench only (never on the original bench)", m)
                self.assertIn("./cimp --profile default config --init-bench-id", m)

            msg_i, _o, pr_i = self._pin_config_cmd(cimp_mod, "--init-bench-id", lambda p: "")
            self.assertIn("on THIS bench only", msg_i)
            self.assertEqual(pr_i, [])
            msg_r, _o, pr_r = self._pin_config_cmd(cimp_mod, "--reanchor-bench-id", lambda p: "")
            self.assertIn("refusing to overwrite a cloned anchor", msg_r)
            self.assertIn("on THIS bench only", msg_r)
            self.assertEqual(pr_r, [])
            with open(bid_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "bench-orig %s,%s" % (a1, a2))

            # The documented exit works: remove bench_id on the clone only, then --init-bench-id
            os.unlink(bid_file)
            msg_ok, out_ok, pr_ok = self._pin_config_cmd(
                cimp_mod, "--init-bench-id",
                lambda p: p.split("Type ", 1)[1].split(" to confirm", 1)[0])
            self.assertEqual(msg_ok, "", out_ok)
            self.assertEqual(len(pr_ok), 1)
            with open(bid_file, encoding="utf-8") as fh:
                new_id, new_macs = fh.read().split()
            self.assertNotEqual(new_id, "bench-orig")
            self.assertEqual(new_macs, b1)
            eff2, _s, cards2 = cimp_mod.resolve("default")
            g2 = cp.enforce_bench_gate(cimp_mod, "default", eff2, action="status", cards=cards2,
                                       check_owed=False, check_armed=False)
            self.assertTrue(g2["ok"], g2["error"])
        with open(os.path.join(REPO, "docs", "CIMP.md"), encoding="utf-8") as fh:
            self.assertIn("remove `<bench_dir>/bench_id` on THIS bench only", " ".join(fh.read().split()))

    def test_run_checks_fails_bench_mac_not_on_live_nics(self):
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod

        def fake_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "ssh":
                rc_cmd = cmd[-1]
                if "CIMP_ANCHOR_BEGIN" in rc_cmd:
                    n = rc_cmd.split("CIMP_N=", 1)[1].split(";", 1)[0]
                    out = "\n".join([
                        "---CIMP_ANCHOR_BEGIN-%s---" % n, "CIMP_ANCHOR_STATE=missing", "---CIMP_ANCHOR_END-%s---" % n,
                        "---CIMP_MACS_BEGIN-%s---" % n, "phys eth0 00:00:5e:00:10:80", "usb enx0 00:00:5e:00:10:34",
                        "---CIMP_MACS_END-%s---" % n, ""])
                    return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="up pico py dir nonvidia hotplug_nocard:-\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with self._patched_env():
            for mac, want in (("00:00:5e:00:10:81", "FAIL"), ("00:00:5e:00:10:80", "PASS")):
                cimp_mod.save_file({"version": 1, "default_profile": "default", "profiles": {"default": {
                    "bench_host": "bench.example.lan", "bench_addr": "", "power": "manual", "log_dir": self.home,
                    "bench_mac": mac}}})
                eff, _s, cards = cimp_mod.resolve("default")
                buf = io.StringIO()
                with mock.patch.object(cimp_mod.subprocess, "run", side_effect=fake_run), redirect_stdout(buf):
                    fails = cimp_mod.run_checks("default", eff, cards)
                line = [ln for ln in buf.getvalue().splitlines() if "bench_mac is a live NIC" in ln]
                self.assertEqual(len(line), 1, buf.getvalue())
                self.assertTrue(line[0].startswith(want), line[0])
                if want == "FAIL":
                    self.assertGreaterEqual(fails, 1)
                    self.assertIn("00:00:5e:00:10:80", line[0].split("live physical NIC(s):", 1)[1])
                    self.assertIn("--set bench_mac=", line[0])


class TestPrintedRemediationCommandsParse(unittest.TestCase):
    """Every printed `./cimp ... config|burnstate|cycle ...` remediation must parse through the real argparse."""

    SUBS = {
        "%s": "default", "%r": "default", "<mac>": "00:00:5e:00:00:a1", "<p>": "default", "<profile>": "default",
        "<other>": "default", "<src-profile>": "default", "<label>": "a1", "<card>": "a1", "<id>": "b1",
        "<name>": "default",
    }

    @classmethod
    def setUpClass(cls):
        d = os.path.join(REPO, "tools", "cimp")
        if d not in sys.path:
            sys.path.insert(0, d)
        import cimp as cimp_m  # noqa: E402
        import cimp_plan as cp_m  # noqa: E402
        cls.cimp_m = cimp_m
        cls.cp_m = cp_m

    def _parse(self, cmd):
        import shlex
        argv = shlex.split(cmd)[1:]
        i = 0
        while i < len(argv) and (argv[i] == "--profile" or argv[i].startswith("--profile=")):
            i += 2 if argv[i] == "--profile" else 1
        self.assertLess(i, len(argv), cmd)
        sub = argv[i]
        with redirect_stderr(io.StringIO()) as err:
            try:
                if sub == "burnstate":
                    self.cimp_m.build_parser().parse_args(argv[:i + 1])
                    self.cimp_m.burnstate_parser().parse_args(argv[i + 1:])
                else:
                    self.cimp_m.build_parser().parse_args(argv)
            except SystemExit as e:
                self.fail("printed command does not parse (rc=%s): %s\n%s" % (e.code, cmd, err.getvalue()))

    def _commands(self, text):
        out = []
        for m in re.finditer(r"""(?:[`'"]|recovery: )(\./cimp (?:--profile \S+ )?(?:config|burnstate|cycle)\b[^`'"\n]*)""", text):
            c = m.group(1)
            if "..." in c or "KEY=VALUE" in c or "|" in c or "#" in c:
                continue
            c = c.replace("config %s", "config --init-bench-id")
            c = re.split(r" \(|, | then | and |; ", c)[0].rstrip(" ;,.)")
            for k, v in self.SUBS.items():
                c = c.replace(k, v)
            out.append(c)
        return out

    def test_every_printed_command_parses(self):
        files = [os.path.join(REPO, "tools", "cimp", f) for f in ("cimp.py", "cimp_plan.py", "cimp_ui.py")]
        files += [os.path.join(REPO, f) for f in ("docs/CIMP.md", "README.md", "AGENTS.md")]
        seen = 0
        for fp in files:
            with open(fp, encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("cimp config --profile", text, fp)
            for c in self._commands(text):
                self._parse(c)
                seen += 1
        self.assertGreater(seen, 20)

    def test_runtime_refusals_print_parseable_commands(self):
        cp_m = self.cp_m
        msgs = [
            cp_m.split_nic_exit("pa", "pb", {"00:00:5e:00:00:a1"}),
            cp_m._format_unidentified_owed_refusal([{"profile": "pb", "path": "/x/ep-1-burnstate.json"}], profile="pa"),
            str(cp_m.BenchIdentityConflictError("x", profile="pa")),
        ]
        for msg in msgs:
            cmds = self._commands(msg)
            self.assertTrue(cmds, msg)
            for c in cmds:
                self.assertNotIn("<profile>", c)
                self._parse(c)
        exit_txt = cp_m.split_nic_exit("pa", "pb", {"00:00:5e:00:00:a1"})
        self.assertIn(cp_m.ONE_PROFILE_PHRASE, exit_txt)
        self.assertIn("./cimp --profile pb config --unset bench_mac --unset wol_mac --unset bench_id", exit_txt)
        # Pointing pb at a NIC pa names leaves two profiles on one bench, which the same rule refuses: never offered
        self.assertNotIn("--set bench_mac", exit_txt)
        self.assertNotIn("distinct bench_id", exit_txt)

    def test_config_takes_profile_before_or_after_the_subcommand(self):
        import unittest.mock as mock
        seen = []
        with mock.patch.object(self.cimp_m, "cmd_config", side_effect=lambda a: seen.append(a.profile) or 0):
            for argv in (["config", "--profile", "p1", "--reanchor-bench-id"],
                         ["config", "--profile=p1", "--init-bench-id"],
                         ["--profile", "p1", "config", "--set", "bench_id=b1"],
                         ["--profile", "other", "config", "--profile", "p1", "--unset", "bench_mac"]):
                self.assertEqual(self.cimp_m.main(argv), 0, argv)
        self.assertEqual(seen, ["p1"] * 4)
        self.assertIsNone(self.cimp_m.build_parser().parse_args(["config", "--show"]).profile)

    def _run_through_main(self, cmd, want_profile):
        """Run a printed command through cimp.main with the command bodies stubbed; it must parse and keep the profile."""
        import shlex
        import unittest.mock as mock
        argv = shlex.split(cmd)[1:]
        seen = []

        def _rec(a, *rest):
            seen.append(a.profile)
            return 0
        with mock.patch.object(self.cimp_m, "cmd_config", side_effect=_rec), \
             mock.patch.object(self.cimp_m, "cmd_cycle", side_effect=_rec), \
             mock.patch.object(self.cimp_m, "cmd_burnstate", side_effect=_rec), \
             redirect_stderr(io.StringIO()) as err:
            try:
                rc = self.cimp_m.main(argv)
            except SystemExit as e:
                self.fail("printed command does not run (rc=%s): %s\n%s" % (e.code, cmd, err.getvalue()))
        self.assertEqual(rc, 0, cmd)
        self.assertEqual(seen, [want_profile], cmd)

    def test_every_emitted_identity_hint_runs_through_main(self):
        import unittest.mock as mock
        cp_m = self.cp_m
        m1, m2 = "00:00:5e:00:00:a1", "00:00:5e:00:00:a2"
        texts = [
            cp_m._anchor_recovery_hint("pa"),
            cp_m._nic_replacement_hint("pa"),
            cp_m._clone_anchor_hint("pa", "/opt/vfi", "b1"),
            cp_m.anchor_identity_hint("pa", [m1], [m2]),
            cp_m.anchor_identity_hint("pa", [m1], [m1, m2]),
            cp_m.usb_anchor_moved_warning("pa", [m1], [m2]),
            cp_m.split_nic_exit("pa", "pa", {m1}),
            self.cimp_m.find_bench_by_mac("pa", {}, {})["detail"],
        ]
        rb = {"ok_ssh": True, "err": "", "bench_id": "b-stale", "anchor_macs": [m1]}
        for opt in ("--profile pa config --reanchor-bench-id", "--profile pa config --init-bench-id"):
            with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=rb):
                with self.assertRaises(SystemExit) as cm:
                    self.cimp_m._read_back_bench_id_anchor(cp_m, {}, [], {"bench_dir": "/opt/vfi"}, "b1", [m1], opt)
            texts.append(str(cm.exception))
        n = 0
        for txt in texts:
            cmds = self._commands(txt)
            self.assertTrue(cmds, txt)
            for c in cmds:
                self.assertIn("--profile pa ", c, txt)
                self._run_through_main(c, "pa")
                n += 1
        self.assertGreaterEqual(n, len(texts))


class TestLocalEnableRead(unittest.TestCase):
    """The local ENABLE confirmation is read without echo on a TTY and compared exactly as typed."""

    def _cb(self):
        for sub in ("cimp", "burn"):
            d = os.path.join(REPO, "tools", sub)
            if d not in sys.path:
                sys.path.insert(0, d)
        import cimp_burn  # noqa: E402
        return cimp_burn

    def test_tty_read_is_not_echoed_and_keeps_spaces(self):
        import pty
        import select
        import termios
        import threading
        import unittest.mock as mock
        from contextlib import redirect_stdout
        cb = self._cb()
        mfd, sfd = pty.openpty()
        tin = io.TextIOWrapper(io.FileIO(sfd, "r", closefd=False))
        typed = b" ENABLE nvdec SWEEP nvdec=0x02 \n"

        def _type_when_quiet():
            for _ in range(500):
                if not (termios.tcgetattr(sfd)[3] & termios.ECHO):
                    os.write(mfd, typed)
                    return
                time.sleep(0.01)
        t = threading.Thread(target=_type_when_quiet)
        try:
            t.start()
            with mock.patch.object(sys, "stdin", tin), redirect_stdout(io.StringIO()):
                got = cb._input_exact_no_echo("Type exact confirmation: ")
            t.join(10)
            self.assertEqual(got, " ENABLE nvdec SWEEP nvdec=0x02 ")
            self.assertTrue(termios.tcgetattr(sfd)[3] & termios.ECHO)   # echo restored after the read
            echoed = b""
            while select.select([mfd], [], [], 0.2)[0]:
                chunk = os.read(mfd, 4096)
                if not chunk:
                    break
                echoed += chunk
            self.assertNotIn(b"0x02", echoed)
            self.assertNotIn(b"ENABLE", echoed)
        finally:
            t.join(10)
            os.close(sfd)
            os.close(mfd)

    def test_non_tty_read_keeps_spaces(self):
        import unittest.mock as mock
        from contextlib import redirect_stdout
        cb = self._cb()
        with mock.patch.object(sys, "stdin", io.StringIO(" ENABLE sys_pipe \n")), redirect_stdout(io.StringIO()):
            self.assertEqual(cb._input_exact_no_echo("x: "), " ENABLE sys_pipe ")
        with mock.patch.object(sys, "stdin", io.StringIO("")), redirect_stdout(io.StringIO()):
            with self.assertRaises(EOFError):
                cb._input_exact_no_echo("x: ")


class WalkthroughSafety(_HermeticTestCase):
    """Fixes from the novice walkthrough: driver preflight, plan output location, refusal wording."""
    SNAP = Burn.SNAP
    _register_card = Burn._register_card
    _patched_env = Burn._patched_env
    _pin_live = Burn._pin_live

    def _mods(self):
        sys.path.insert(0, os.path.join(REPO, "tools", "cimp"))
        import cimp as cimp_mod
        import cimp_plan as cp
        return cimp_mod, cp

    def test_driver_probe_reads_proc_modules_refuses_nvidia_and_nouveau_and_fails_closed(self):
        cimp_mod, _cp = self._mods()
        mods = os.path.join(self.home, "modules")
        cases = (
            ("snd 1 0 - Live 0x0\n", "nonvidia"),
            ("nvidia 100 0 - Live 0x0\nsnd 1 0 - Live 0x0\n", "nvidia"),
            ("nvidia_uvm 1 0 - Live 0x0\nnouveau 100 0 - Live 0x0\n", "nouveau"),
            ("nvidia 1 0 - Live 0x0\nnouveau 1 0 - Live 0x0\n", "nvidia nouveau"),
            ("", "modunknown"),
        )
        for body, want in cases:
            with open(mods, "w") as f:
                f.write(body)
            p = subprocess.run(["sh", "-c", cimp_mod.driver_probe(mods)], capture_output=True, text=True)
            self.assertEqual(p.stdout.strip(), want, body)
        p = subprocess.run(["sh", "-c", cimp_mod.driver_probe(os.path.join(self.home, "missing"))],
                           capture_output=True, text=True)
        self.assertEqual(p.stdout.strip(), "modunknown")
        self.assertNotIn("lsmod", cimp_mod.driver_probe())
        self.assertIn("/proc/modules", cimp_mod.driver_probe())
        self.assertTrue(cimp_mod.driver_probe_verdict(["up", "nonvidia"])[0])
        for toks in (["nouveau"], ["nvidia"], ["modunknown"], ["up"], ["nonvidia", "nouveau"]):
            ok, detail = cimp_mod.driver_probe_verdict(toks)
            self.assertFalse(ok, toks)
        self.assertIn("unknown", cimp_mod.driver_probe_verdict(["modunknown"])[1])
        base = dict(CIMP_BENCH_HOST="bench.example.lan", CIMP_POWER="manual", CIMP_LOG_DIR=self.home)
        for reply in ("up pico py dir modunknown hotplug_nocard:-", "up pico py dir nouveau hotplug_nocard:-",
                      "up pico py dir hotplug_nocard:-"):
            env = dict(Config.fake_bin_reply(self, reply), **base)
            rc, out = run(["config", "--test"], self.home, env)
            self.assertEqual(rc, 1, out)
            self.assertIn("FAIL  no nvidia/nouveau driver on bench", out)
            self.assertNotIn("PASS  no nvidia", out)
        env = dict(Config.fake_bin_reply(self, "up pico py dir nonvidia hotplug_nocard:-"), **base)
        rc, out = run(["config", "--test"], self.home, env)
        self.assertIn("PASS  no nvidia/nouveau driver on bench", out)

    def _run_cwd(self, args, cwd):
        e = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
        e.update(HOME=self.home, XDG_CONFIG_HOME=os.path.join(self.home, ".config"), XDG_RUNTIME_DIR=self.home,
                 CIMP_BENCH_STATE_DIR=os.path.join(self.home, ".config", "cimp", "bench-state"))
        p = subprocess.run([sys.executable, "-I", CIMP] + args, env=e, cwd=cwd, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def test_plan_default_outdir_is_profile_plans_dir_never_cwd_and_git_checkout_refused(self):
        cimp_mod, _cp = self._mods()
        cwd = os.path.join(self.home, "work")
        os.makedirs(cwd)
        rc, out = self._run_cwd(["plan", self.SNAP, "--card", "wt", "--yes"], cwd)
        self.assertEqual(rc, 0, out)
        self.assertEqual(os.listdir(cwd), [], "plan must never write into the current directory by default")
        plans = os.path.join(self.home, ".config", "cimp", "profiles", "default", "plans")
        self.assertTrue(os.path.isfile(os.path.join(plans, "wt-plan.json")), out)
        self.assertEqual(stat.S_IMODE(os.stat(plans).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(plans, "wt-plan.json")).st_mode), 0o600)

        repo = os.path.join(self.home, "checkout")
        os.makedirs(os.path.join(repo, "ign"))
        subprocess.run(["git", "init", "-q", repo], check=True)
        with open(os.path.join(repo, ".gitignore"), "w") as f:
            f.write("ign/\n")
        for args in (["--outdir", repo], ["--outdir", os.path.join(repo, "sub")],
                     ["--out", os.path.join(repo, "x.json")]):
            rc, out = self._run_cwd(["plan", self.SNAP, "--card", "wt2", "--yes"] + args, cwd)
            self.assertEqual(rc, 1, out)
            self.assertIn("inside the git checkout", out)
            self.assertIn("not gitignored", out)
        self.assertEqual(sorted(os.listdir(repo)), [".git", ".gitignore", "ign"])
        rc, out = self._run_cwd(["plan", self.SNAP, "--card", "wt3", "--yes", "--outdir",
                                 os.path.join(repo, "ign")], cwd)
        self.assertEqual(rc, 0, out)
        self.assertTrue(os.path.isfile(os.path.join(repo, "ign", "wt3-plan.json")))
        # The --snap capture shares the same refusal before any bench contact.
        rc, out = self._run_cwd(["plan", "--snap", "--card", "wt4", "--outdir", repo], cwd)
        self.assertEqual(rc, 1, out)
        self.assertIn("inside the git checkout", out)

    def test_stray_git_dir_without_head_is_not_a_checkout_but_a_real_one_is(self):
        _cimp_mod, cp = self._mods()
        top = os.path.join(self.home, "stray")
        os.makedirs(os.path.join(top, ".git", "info"))
        out_dir = os.path.join(top, "a", "b")
        os.makedirs(out_dir)
        self.assertFalse(cp._git_checkout_root(out_dir).startswith(top))
        self.assertNotIn("checkout %s " % top,
                         cp.untracked_output_refusal(os.path.join(out_dir, "x-plan.json"), is_dir=False, what="--out"))
        with open(os.path.join(top, ".git", "HEAD"), "w") as f:
            f.write("ref: refs/heads/main\n")
        self.assertEqual(cp._git_checkout_root(out_dir), top)
        self.assertIn("REFUSED", cp.untracked_output_refusal(os.path.join(out_dir, "x-plan.json"), is_dir=False,
                                                              what="--out"))
        link = os.path.join(self.home, "linked")
        os.makedirs(os.path.join(link, "c"))
        with open(os.path.join(link, ".git"), "w") as f:
            f.write("gitdir: /nonexistent\n")
        self.assertEqual(cp._git_checkout_root(os.path.join(link, "c")), link)

    def test_repo_gitignore_covers_plan_snapshot_and_brief_outputs(self):
        names = ["20261202T000000-cold.json", "x-cold-ext-20261202.json", "x-plan.json", "verify-brief-x-preburn.txt"]
        p = subprocess.run(["git", "-C", REPO, "check-ignore", "--no-index", "--"] + names,
                           capture_output=True, text=True)
        self.assertEqual(sorted(p.stdout.split()), sorted(names), p.stderr)
        p2 = subprocess.run(["git", "-C", REPO, "check-ignore", "--no-index", "--",
                             "tests/burn_fixtures/synth-plan.json"], capture_output=True, text=True)
        self.assertEqual(p2.stdout.strip(), "")

    def test_cycle_non_tty_refusal_never_suggests_yes(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        cimp_mod, cp = self._mods()
        self._register_card()
        with self._patched_env({}):
            a = argparse.Namespace(profile="default", yes=False, offwait=None)
            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                    mock.patch.object(sys.stdin, "isatty", return_value=False):
                self.assertEqual(cimp_mod.cmd_cycle(a), 1)
        out = buf.getvalue()
        self.assertIn("requires an interactive terminal (TTY)", out)
        self.assertNotIn("or --yes", out)
        self.assertIn("owner-only", out)

    def test_cycle_checks_controller_lock_before_cycle_prompt(self):
        import argparse
        import io
        import unittest.mock as mock
        from contextlib import redirect_stdout
        cimp_mod, cp = self._mods()
        self._register_card()
        with self._patched_env({}):
            a = argparse.Namespace(profile="default", yes=False, offwait=None)
            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                    mock.patch.object(cimp_mod, "controller_lock_busy", return_value=True), \
                    mock.patch.object(sys.stdin, "isatty", return_value=True), \
                    mock.patch("builtins.input", side_effect=AssertionError("must refuse before the CYCLE prompt")):
                self.assertEqual(cimp_mod.cmd_cycle(a), 1)
        self.assertIn("another burn or hunt is live in another session", buf.getvalue())

    def test_verify_owed_refusals_name_live_burn_and_half_take_rule(self):
        cimp_mod, cp = self._mods()
        self._register_card()
        with self._patched_env({}):
            cp.mark_boot_armed(cimp_mod, "default", "x", "bid-wt-1", "burn")
            ok, msg = cp.check_verify_not_owed(cimp_mod, "default", "x")
            self.assertFalse(ok)
            self.assertIn("cold verify owed", msg)
            bs = cp.load_burnstate(cimp_mod, "default", "x")
            self.assertIn("BURN NOT FINISHED", cp.burn_fault_uncycled(cimp_mod, "default", bs))
            live = subprocess.Popen(["sleep", "30"])
            try:
                vr = dict(cp.get_verify_required(cimp_mod, "default", "x"))
                vr["wrapper_pid"] = live.pid
                import unittest.mock as mock
                with mock.patch.object(cp, "_extract_vr_list", return_value=[vr]):
                    ok_free, msg_free = cp.check_verify_not_owed(cimp_mod, "default", "x")
                    with mock.patch.object(cimp_mod, "controller_lock_busy", return_value=True):
                        ok_l, msg_l = cp.check_verify_not_owed(cimp_mod, "default", "x")
                        note_l = cp.burn_fault_uncycled(cimp_mod, "default", bs)
            finally:
                live.kill()
                live.wait()
            self.assertFalse(ok_free)
            self.assertIn("cold verify owed", msg_free)
            self.assertFalse(ok_l)
            self.assertIn("another burn is live in another session (pid %d" % live.pid, msg_l)
            self.assertIn("still open in another window (pid %d)" % live.pid, note_l)
            import argparse
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch.object(cimp_mod, "ensure_session_ssh_password"), \
                    mock.patch.object(sys.stdin, "isatty", return_value=False):
                self.assertEqual(cimp_mod.cmd_cycle(argparse.Namespace(profile="default", yes=False, offwait=None)), 1)
            self.assertIn("WARNING: KEEP THE POWER ON: BURN NOT FINISHED", buf.getvalue())
            self.assertIn("do not cycle, verify or ABANDON", msg_l)
            self.assertNotIn("clear-verify", msg_l)
            for rc_v, want in ((3, True), (2, True), (255, True), (-9, True), (137, True), ("pending", True), (0, False), (6, False)):
                self.assertEqual(bool(cp.half_take_note(rc_v)), want, rc_v)
            note = cp.half_take_note(3)
            self.assertIn("do NOT cold-boot", note)
            self.assertIn("keep the window open", note)
            self.assertIn("owner", note)

    def test_unpinned_duplicate_profile_gets_one_profile_refusal_not_pin_advice(self):
        cimp_mod, cp = self._mods()
        self._register_card()
        nic_a = "00:00:5e:00:00:01"
        with self._patched_env():
            cfg = cimp_mod.load_file()
            cfg["profiles"]["default"]["bench_id"] = "bench-dup"
            cfg["profiles"]["spare"] = dict(cfg["profiles"]["default"], bench_id="", card="x")
            cimp_mod.save_file(cfg)
            eff, _, cards = cimp_mod.resolve("spare")
            anchored = self._pin_live([nic_a], anchor_id="bench-dup", anchor_macs=[nic_a])
            with self.assertRaises(cp.BenchIdentityConflictError) as cm:
                cp.enforce_bench_gate(cimp_mod, "spare", eff, action="status", cards=cards,
                                      backend_fn=lambda *a, **k: anchored)
            self.assertIn("one profile per physical bench", str(cm.exception))
            self.assertNotIn("pin it with", str(cm.exception))
            self.assertIn("default", cm.exception.profiles)
            cfg["profiles"].pop("spare")
            cfg["profiles"]["default"]["bench_id"] = ""
            cimp_mod.save_file(cfg)
            eff1, _, cards1 = cimp_mod.resolve("default")
            g = cp.enforce_bench_gate(cimp_mod, "default", eff1, action="status", cards=cards1,
                                      backend_fn=lambda *a, **k: anchored)
            self.assertFalse(g["ok"], g)
            self.assertIn("if another profile already runs this bench, do NOT pin", g["error"])


class NoviceSetupUx(_HermeticTestCase):
    """First-time setup: identity line in --test, no internal flags asked, gpc/smc optional, ssh_config after config."""

    def _mods(self):
        global redirect_stdout
        from contextlib import redirect_stdout
        d = os.path.join(REPO, "tools", "cimp")
        if d not in sys.path:
            sys.path.insert(0, d)
        import cimp as cimp_m  # noqa: E402
        import cimp_plan as cp_m  # noqa: E402
        return cimp_m, cp_m

    def _id(self, live, anchor_id="", anchor_macs=None, ok_ssh=True, err=""):
        return {"ok_ssh": ok_ssh, "anchor_present": bool(anchor_id), "bench_id": anchor_id,
                "anchor_macs": list(anchor_macs or []), "live_macs": list(live), "usb_macs": [], "err": err}

    def test_config_test_identity_line_compares_live_and_configured_macs(self):
        import unittest.mock as mock
        cimp_m, cp_m = self._mods()
        eff = {"bench_mac": "00:00:5e:00:00:01", "wol_mac": "", "bench_id": "", "bench_dir": "/opt/vfi"}
        with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=self._id(["00:00:5e:00:00:01"])):
            ok, detail = cimp_m._identity_preflight(eff, {}, [])
        self.assertIs(ok, True, detail)
        self.assertIn("match live NIC MAC(s) 00:00:5e:00:00:01", detail)
        with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=self._id(["00:00:5e:00:00:02"])):
            ok, detail = cimp_m._identity_preflight(eff, {}, [])
        self.assertIs(ok, False, detail)
        self.assertIn("00:00:5e:00:00:01", detail)
        self.assertIn("00:00:5e:00:00:02", detail)
        self.assertIn("do NOT match", detail)
        with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=self._id([], ok_ssh=False, err="x")):
            self.assertIsNone(cimp_m._identity_preflight(eff, {}, [])[0])
        with mock.patch.object(cp_m, "read_remote_bench_identity", side_effect=OSError("x")):
            self.assertIsNone(cimp_m._identity_preflight(eff, {}, [], r=cimp_m._read_bench_identity(eff, {}, []))[0])
        # run_checks reads the identity once and feeds both identity lines (one extra ssh, not two)
        probe = self._id(["00:00:5e:00:00:02"])
        with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=probe) as m_rd, \
                mock.patch.object(cimp_m.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, stdout="up pico py dir nonvidia nonode hotplug_nocard:-", stderr="")), \
                redirect_stdout(io.StringIO()) as buf:
            eff_full, _src, cards = cimp_m.resolve("default")
            eff_full = dict(eff_full, bench_host="bench.example.lan", bench_mac="00:00:5e:00:00:01", power="manual")
            fails = cimp_m.run_checks("default", eff_full, cards)
        self.assertEqual(m_rd.call_count, 1)
        self.assertIn("FAIL  bench identity matches profile", buf.getvalue())
        self.assertGreaterEqual(fails, 1)
        eff_id = dict(eff, bench_id="b1")
        with mock.patch.object(cp_m, "read_remote_bench_identity",
                               return_value=self._id(["00:00:5e:00:00:01"], "b1", ["00:00:5e:00:00:01"])):
            ok, detail = cimp_m._identity_preflight(eff_id, {}, [])
        self.assertIs(ok, True, detail)
        self.assertIn("anchor 'b1' present", detail)
        with mock.patch.object(cp_m, "read_remote_bench_identity", return_value=self._id(["00:00:5e:00:00:01"])):
            ok, detail = cimp_m._identity_preflight(eff_id, {}, [])
        self.assertIs(ok, False, detail)
        self.assertIn("anchor /opt/vfi/bench_id missing", detail)
        with mock.patch.object(cp_m, "read_remote_bench_identity",
                               return_value=self._id(["00:00:5e:00:00:01"], "b2", ["00:00:5e:00:00:01"])):
            self.assertIs(cimp_m._identity_preflight(eff_id, {}, [])[0], False)

    def test_interactive_config_hides_internal_identity_flags_and_words_bench_mac_required(self):
        import unittest.mock as mock
        cimp_m, _cp = self._mods()
        prompts = []

        def _inp(p=""):
            prompts.append(p)
            return ""
        with mock.patch("builtins.input", side_effect=_inp), redirect_stdout(io.StringIO()) as out:
            res = cimp_m.interactive("default", {"bench_id_anchored": 1, "bench_id": "b1"})
        joined = "\n".join(prompts)
        self.assertNotIn("bench_id was anchored", joined)
        self.assertNotIn("explicit bench identifier", joined)
        self.assertEqual(res["bench_id_anchored"], 1)                  # kept, never re-asked
        self.assertEqual(res["bench_id"], "b1")
        mac_p = [p for p in prompts if "NIC MAC" in p and "bench onboard" in p]
        self.assertTrue(mac_p, joined)
        self.assertIn("required unless bench_id is anchored", mac_p[0])
        self.assertNotIn("optional bench NIC MAC", joined)
        self.assertIn("--init-bench-id", out.getvalue())
        # card questions: gpc/smc say they are optional on a first card
        labels = iter(["c1"])
        prompts.clear()

        def _inp2(p=""):
            prompts.append(p)
            return next(labels, "") if p.startswith("add or change a card") else ""
        with mock.patch("builtins.input", side_effect=_inp2), redirect_stdout(io.StringIO()):
            cimp_m.interactive("default", {})
        gp = [p for p in prompts if "GPC_DISABLE" in p]
        sp = [p for p in prompts if "SM line" in p]
        self.assertTrue(gp and sp, prompts)
        self.assertIn("optional on a first card", gp[0])
        self.assertIn("optional on a first card", sp[0])

    def test_first_card_without_gpc_smc_passes_settings_and_writes_ssh_config(self):
        cimp_m, _cp = self._mods()
        rc, out = run(["config", "--yes", "--set", "bench_host=bench.example.lan", "--set", "wol_mac=00:00:5E:DD:EE:FF",
                       "--set", "card.c1.tag=card C1"], self.home)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("needs gpc", out)
        self.assertNotIn("needs smc", out)
        self.assertIn("card c1 has no gpc/smc yet: expected on a first card", out)
        ssh_cfg = os.path.join(self.home, ".config", "cimp", "profiles", "default", "ssh_config")
        self.assertTrue(os.path.isfile(ssh_cfg), out)
        self.assertIn("host-key enrollment", out)
        eff = {"bench_host": "h", "power": "manual", "wol_mac": "", "ssh_auth": "agent", "ssh_key": "",
               "tstart_c": 0, "tmin_c": 0, "ipmi_host": "", "ipmi_user": "", "ipmi_passfile": ""}
        cards = {"c1": {"tag": "card C1"}}
        self.assertEqual(cimp_m.check_required(eff, cards, need_card_read=False), [])
        # a hunt still needs them
        self.assertEqual(cimp_m.check_required(eff, cards), ["card c1 needs gpc", "card c1 needs smc"])
        self.assertEqual(cimp_m.cards_awaiting_first_read(cards), ["c1"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
