# CiMP: one command for the glitch bench

`tools/cimp/cimp.py` (or `./cimp` at the repository root) puts the bench's pieces behind one command: an interactive
7-stage terminal console (`start` / `ui`), a configurator that works across machines and benches, a live status panel,
the cold-snapshot fuse planner, the goldilocks hunter (`NO_ON_HOLD=1`, never burns), a safe interactive burner CLI
wrapper, an HBM bad-block triage helper, and the outcome ladder. The burner core is verified end-to-end on silicon
across Green, Yellow, and Red native A100 tiers; only a person at an interactive terminal can run it (`cimp hunt` never burns, `NO_ON_HOLD=1`).
Standard library Python only on the controller, plus Node.js on the controller for `plan` and `burn check`
cross-checks and **Node.js on the bench host** for `arm-check` and `burn` cross-checks.

```sh
./cimp start --card <label>   # unified 7-stage terminal UI (alias: ./cimp ui); --summary for non-interactive text
./cimp config                 # set up this machine's bench profile (asked on first use if there is no config)
./cimp config --test          # checks: settings (incl. the smc format), controller tools, log dir, ping, ssh, Pico port, bench python, no nvidia/nouveau, HotPlug+
./cimp config --find-bench    # find bench IP by bench_mac with strict host-key verification and update profile
./cimp config --init-bench-id     # TTY-only (type INIT BENCH <id>): write physical-NIC-bound <bench_dir>/bench_id
./cimp config --reanchor-bench-id # TTY-only (type REANCHOR <profile>, or REPLACE NICS <profile> after a NIC swap)
./cimp plan cold.json --out plan.json --register --brief   # inspect, calculate, cross-check, save 0600, brief
./cimp watch                  # live panel; --log for one line per change, --live-temp to poll idle temp (never during HOLD/TUI)
./cimp hunt overlap --out plan-overlap.json          # any goldilocks_hunt.py command, with this profile's settings
./cimp hunt run plan-overlap.json --card <label>     # dry run; add --execute to power-cycle and shoot (never burns)
./cimp burn status --card <label>                    # read-only window check on the bench
./cimp burn arm-check --card <label>                 # full pre-burn checks + volatile arming (uses up the hold)
./cimp burn run --card <label>                       # interactive TTY burn over ssh -t (--step default; never --yes)
./cimp cycle                                         # cold power-cycle (cycle.sh), verify boot_id, clear armed marker (keeps verify_required)
./cimp burn verify --card <label> --capture          # cold post-burn capture + verify (or --after cold-after.json); clears verify_required
./cimp burnstate show|clear-verify|ack-suspect|bind-replan|rebind # inspect burnstate; owner-only clear-verify (alias: cimp burn resolve), ack-suspect, bind-replan, rebind
./cimp mem run --temp-driver --card <label> --snapshot cold.json  # pinned memtest_vulkan v0.5.0 runner + IFTTT verdict
./cimp mem topo cold.json     # read-only GA100 6-stack HBM2e physical topology decoder
./cimp mem plan memtest.log   # read-only HBM bad-block triage and 64 KiB / 256 KiB / 2 MiB retirement ranges
./cimp mem compare before.json after.json  # side-by-side card-bound memory receipt comparison
./cimp mem diag-snippet       # print temporary read-only HBM_DIAG kernel trace snippet
./cimp a100 fetch-kit         # download & SHA-256 verify A100 ROM, OC payload, nvflashk-k4, nvflash
./cimp media test --card <label> --groups all  # in-app GA100 NVDEC/NVJPG/OFA + HBM2e ECC sweep
./cimp media fetch-ffmpeg [--push-bench]       # download static CUDA ffmpeg (integrity-checked via BtbN checksums.sha256)
./cimp pico status            # inspect RP2350 Pico 2 firmware, BOOTSEL state, and verified UF2s
./cimp observe --logs ./hunt-logs --json  # summarize recorded boot events (--logs optional with --profile)
./cimp support-bundle         # export private (0600) redacted .tar.gz support archive
./cimp version --check        # show local version/build badge and compare against repo HEAD
./cimp update --check         # check repo for newer builds and optionally fast-forward via git pull --ff-only
./cimp ladder                 # what each frame means
./cimp classify boot-01.log   # name the outcome of every shot in a runner log
```

## watch

A panel redrawn every second (the clock in the header ticks, so you can see it is alive):

- **PHASE** in plain words: POWER CYCLE (the bench is off on purpose between boots, usually 60 to 90 s), BENCH
  BOOTING, PREFLIGHT, TEMP GATE, SHOOTING (shot n of this boot), TRIPPED (with the reason in words), BOOT ENDED,
  FINISHED, IDLE, and a HOLD banner with a terminal bell when a goldilocks is held. How long it has been in that phase.
- **TEMP**: the last reading (READ_TEMP1 / 10, in °C), how old it is, rising or falling per minute, the gate band and
  the cap.
- **FAN**: a direct cue for whoever runs the fan by hand: fan DOWN a notch, fan UP, leave it, or "no live reading
  while the bench is off".
- **The last eight shots** as words (light, light-PLM, CRC44, over, CRC fault, under, lost, POISON, GOLDILOCKS) with
  depth, restore, delay and temperature, and a tally for the whole run. A poison the runner cleared with
  `POISON_RESET=1` shows as "POISON, cleared by a 100 ms reset", and the RUN line counts poison resets.

By default it reads only log files and pings the bench address while there is no log for the current boot (that is how
it tells a power cycle from a booting bench); it never opens the Pico's serial port. Whenever the run is idle,
finished, stopped, between boots, or held (or when a reading is older than 60 s), the TEMP line and `--log` output
explicitly flag the log reading as `STALE` with its age so an old reading never masquerades as live.

Pass `--live-temp` (opt-in, default poll interval 5 s via `--live-temp-interval`) to poll live `READ_TEMP1` over ssh
while idle (never during `SHOOTING`, `TEMP GATE`, or `PREFLIGHT`). **Never** use `--live-temp` while a `HOLD` is up or
while a `cimp start` TUI is open: the poll takes `/run/lock/vfi-pico.lock` and would contend with `[R]`/`[A]`/`[B]` or
`cimp burn`. Because it takes a strictly non-blocking exclusive lock on `/run/lock/vfi-pico.lock` (the same lock taken
by `bisect_shots.py`, `preflight.py`, `park.py`, and `bootrun.sh`'s temperature gate), it yields `BUSY` immediately if
any tool holds the Pico port, so it never collides with an active shot.

`--live-temp` opens the Pico, so it passes the same gates as the other bench actions before the first poll: the profile
needs `bench_id` or `bench_mac`/`wol_mac`, the live physical NICs must match it (no cached identity), and the bench must
not be armed or owe anything bench-wide. It is refused after an arm-check or burn until the cold cycle (Stage 7 `[C]` or
`./cimp cycle`) and, after a burn, the cold verify (Stage 7 `[V]` or `./cimp burn verify --card <card> --capture`) are
recorded. Before every later poll it rechecks the local bench state; if the bench was armed or now owes state, polling
stops for good (rerun the command once the state is clear). It needs the local cimp config, so it is refused with
`CIMP_CONFIG=/dev/null` (built-in defaults only; generated `ssh_config`, shims, and `bench.conf` use a private
per-process temporary directory removed on exit instead of modifying `~/.config/cimp`, while persistent bench locks,
burnstate, and verified records stay in the persistent config root, and `config --test` skips writing generated files) or when `runner_host` would move `cimp watch` to another machine: drop `--live-temp` there.

Log layouts it reads: the hunter's (`<log_dir>/<run>/run.log` and `boot-NN.log`, written by `cimp hunt run` and
`goldilocks_hunt.py run`) and a queue layout (`<log_dir>/<name>.log` with `######## <name> boot N [...]` headers and
`<name>-bNN.raw` boot logs). It follows the newest run. If the logs live on another machine, set `runner_host`: `cimp
watch` then streams itself over ssh and runs there (it needs only `python3` on that machine). `runner_host` does
not move the hunt: `cimp hunt run` runs where you start it, so start it on that machine.

Gate lines: `tools/runner/bootrun.sh` prints one `gate temp_raw=... want [TMIN, TSTART]` line per poll, so the panel
shows the card warming or cooling into the band.

## config

`cimp config` asks for every value the runner, the launchers and `watch` use, shows the default or current value in
brackets, validates each answer (port range, MAC format, choices) and asks again on a bad one. Enter keeps the value,
`-` clears it. Then it offers to add cards (the `card_<label>` functions `bootrun.sh` reads). It is offered
automatically the first time you run `watch` or `hunt` on a terminal with no config and no `CIMP_*` variables set.

| Command | What it does |
|---|---|
| `cimp config --show` | the effective settings and where each came from (default, profile, env, flag); secrets masked |
| `cimp config --json` | the same as JSON, for agents |
| `cimp config --test` | checks (below); rewrites the generated files; exit 1 if any fails |
| `cimp config --find-bench` | locate the bench IP by `bench_mac` (or `wol_mac`) with strict host-key verification and update the profile |
| `cimp config --init-bench-id` | interactive TTY only (prompts for exact `INIT BENCH <id>`): read permanent physical NIC MACs over SSH, write `<bench_dir>/bench_id` (`<id> <sorted_physical_nic_macs>`), save `bench_id`, and log `init_bench_id` to `burnstate-journal.jsonl` (refuses while armed/owed, on empty physical NICs, on ID-only/mismatched/cloned anchors, or on conflict; a refused or cancelled init never persists a `--set bench_id=...` from the same command) |
| `cimp config --reanchor-bench-id` | owner-only interactive TTY recovery (prompts for exact `REANCHOR <profile>`, or `REPLACE NICS <profile>` after a NIC replacement): rewrite a missing, garbled, or ID-only `<bench_dir>/bench_id`, or move the anchor to a replaced NIC set, on an armed or owing bench without clearing burnstate, after verifying live physical NICs against configured/cached MACs (refuses merging another bench's disjoint NICs; reads the anchor back before logging `reanchor_bench_id`) |
| `cimp config --set KEY=VALUE` | set a value without questions; repeatable; `card.<label>.<key>=...` for cards (editing identity keys `bench_id`, `bench_mac`, `wol_mac`, or `bench_id_anchored` is refused while the controller bench lock is held) |
| `cimp config --unset KEY` | back to the default (unsetting identity keys is refused while the controller bench lock is held) |
| `cimp config --yes` | no questions: save what `--set` gave, defaults for the rest (agents, CI) |
| `cimp --profile NAME config ...` | work on another profile; `cimp config --list` lists them |
| `cimp config --write-bench-conf [PATH]` | generate `bench.conf`, `ssh_config` and the `ssh`/`scp` shims |
| `cimp config --store-password` | keep the ssh password in the system keyring (optional `keyring` module) |

Settings are read in this order, highest first: command-line flags (`watch --log-dir`), `CIMP_<KEY>` environment
variables (`CIMP_LOG_DIR`, `CIMP_BENCH_HOST`, `CIMP_TMIN_C`, ...), the profile, the defaults. `CIMP_PROFILE` picks the
profile, `CIMP_CONFIG` the config file (a regular file: cimp refuses to save onto anything else).

The config is `~/.config/cimp/config.json` (`$XDG_CONFIG_HOME` is honoured), written with mode 0600 in a 0700
directory. The generated files go to `~/.config/cimp/profiles/<name>/` with the same modes (under special configs such as
`CIMP_CONFIG=/dev/null`, generated files use a private temporary directory removed on exit while persistent locks,
burnstate, and verified records stay in the persistent config root). None of it belongs in a
repository; `tools/cimp/config.example.json` shows the format with placeholders. Redirecting `CIMP_CONFIG`,
`CIMP_BENCH_STATE_DIR`, or `XDG_CONFIG_HOME` does not reset hardware state or burnstate gates; the real bench state
remains owed.

### Settings

| Key | Default | What |
|---|---|---|
| `bench_host` | `` | bench hostname or IP address (no `ssh://` scheme; the machine with the card, the Pico and the glitch boot) |
| `bench_user` | `root` | ssh user on the bench host (bootrun needs root there) |
| `bench_port` | `22` | ssh port of the bench host |
| `ssh_auth` | `key` | ssh login: key (a key file), agent (ssh-agent), password |
| `ssh_key` | `~/.ssh/id_ed25519` | ssh private key file (ssh_auth = key) |
| `jump_host` | `` | optional comma-separated SSH ProxyJump hops, `[ssh://][user@]host[:port]` |
| `ssh_host_keys` | `strict` | host key check: strict (known_hosts must have the bench) or accept-new (trust on first use) |
| `bench_id` | `` | explicit bench identifier expectation (`[A-Za-z0-9._:@-]{1,128}`); every profile must set `bench_mac` / `wol_mac` or `bench_id` before running bench commands (`hunt --execute`, `plan --snap`, `status`, `arm-check`, `burn run`, `cycle`). Machine-bound `<bench_dir>/bench_id` anchors are created with `cimp config --init-bench-id` and recovered on an armed bench with `--reanchor-bench-id` |
| `bench_mac` | `` | expected bench physical NIC MAC (required unless `wol_mac` or explicit `bench_id` is set; verified against live permanent physical NICs at every gate, and used for DHCP IP lookup via `cimp config --find-bench`, strict host-key verified) |
| `bench_host_key_alias` | `` | optional SSH `HostKeyAlias` to pin strict host-key checks across DHCP IP moves (use `[host]:port` for non-22 ports) |
| `bench_addr` | `` | address to ping the bench at (default: bench_host) |
| `power` | `wol` | power control: wol, ipmi or manual (someone presses the button) |
| `wol_mac` | `` | bench NIC MAC address (power = wol) |
| `wol_broadcast` | `255.255.255.255` | Wake-on-LAN broadcast address(es), space separated |
| `ipmi_host` | `` | BMC address (power = ipmi) |
| `ipmi_user` | `` | BMC user (power = ipmi) |
| `ipmi_passfile` | `` | a 0600 file ipmitool -f reads the BMC password from (power = ipmi) |
| `ipmi_opts` | `-I lanplus` | extra ipmitool options |
| `offwait` | `15` | seconds the bench stays off before power on (`0..600` accepted in config; `cycle.sh` enforces a `45s` post-burn floor, `45..600s`) |
| `manual_wait` | `600` | power = manual: seconds to wait for the power button |
| `bench_dir` | `/opt/vfi` | directory on the bench host bootrun copies the runner into |
| `bench_py` | `/opt/vfi/venv/bin/python` | python on the bench host with the ga100vfi host package |
| `bench_taskset` | `` | optional CPU pinning prefix on the bench, e.g. taskset -c 2-7 |
| `pico_port` | `/dev/ttyACM0` | Pico serial device on the bench host (a /dev/serial/by-id link is better) |
| `glitch_cmdline` | `` | optional word that must be on the bench's /proc/cmdline (the glitch boot entry) |
| `mask_pciehp` | `0` | 1: mask pciehp interrupts on a hotplug root port before the run |
| `fresh_max` | `900` | refuse a run when the bench has been up longer than this, seconds |
| `runner_host` | `local` | where the hunter's logs live: local, or an ssh destination; it moves `cimp watch` only (`cimp hunt` runs where you start it: run cimp on that host) |
| `repo_dir` | `` | path of this repository on the runner host (empty: local relative `log_dir` resolves from the current working directory) |
| `log_dir` | `hunt-logs` | runner log directory (relative paths are relative to `repo_dir`, or to the current working directory when `repo_dir` is empty) |
| `run_screens` | `` | screen/tmux session names that mean a run is active (empty: judge by log activity) |
| `on_hold` | `` | command run on the controller when a goldilocks is held (empty: stop and report); `cimp hunt run` never runs it (`NO_ON_HOLD=1`), only a direct `bootrun.sh`, `campaign.sh` or `firstshot.sh` |
| `card` | `` | default card label (the bench.conf function card_<label>) |
| `tmin_c` | `39.5` | temperature gate, lowest start temperature, C (READ_TEMP1 / 10) |
| `tstart_c` | `40.6` | temperature gate, highest start temperature, C (0 = no upper bound) |
| `tmax_c` | `41.8` | watch: above this the fan cue says fan up now, C |
| `tcap_s` | `900` | seconds the gate waits for the band before giving up |
| `refresh_s` | `1.0` | watch refresh period, seconds |
| `diag_min_pcie_gen` | `3` | minimum PCIe generation required by Stage 7 `[D]` Diag (`1..4`; use `1` on Gen1 risers, `2` on Gen2 benches) |
| `diag_min_pcie_width` | `4` | minimum PCIe link width required by Stage 7 `[D]` Diag (`1`, `4`, `8`, or `16`) |
| `diag_idle_settle_s` | `600` | maximum cool-down wait in seconds before Stage 7 `[D]` Diag idle power check (`0..3600`; `0` disables wait) |

Cards (one set per card label; `tag`, `gpc` and `smc` are required, the rest optional):

| Key | What |
|---|---|
| `card.<label>.tag` | label in the runner's log, e.g. card E |
| `card.<label>.gpc` | GPC_DISABLE as vfi_snap.py prints it on a cold boot, e.g. 0x00000023 |
| `card.<label>.smc` | the SM line vfi_snap.py prints, e.g. SM now=70 ceiling=110 |

On a first card you cannot know `gpc` and `smc` yet: the card has never been read. Leave both empty (Enter) in
`./cimp config`. Until the first plan is locked, `./cimp config` prints `note: card <label> has no gpc/smc yet` and
`config --test` (and Stage 1 `[T]`) shows a `SKIP  card values from first read` line; that is expected, not a failure.
CiMP fills both from the Stage 1 cold read when you lock the Stage 2 plan (no `UPDATE` is asked the first time), or
from `./cimp plan --card <label> --snap --register` on the CLI. `cimp hunt run --execute` still needs them.

The interactive `./cimp config` does not ask for `bench_id` or the internal `bench_id_anchored` flag:
`./cimp config --init-bench-id` sets and anchors them. `bench_mac` is asked as required (or `wol_mac`, or an anchored
`bench_id`): every bench command verifies it against the bench's live NICs.
| `card.<label>.bdf` | optional PCI address on the bench (empty: the only 10de:20c2 card) |
| `card.<label>.sentinel_expect` | optional healthy value of the 0x820410 fuse alias on a fresh boot, e.g. 0x1 |
| `card.<label>.plan_local` | optional dir of reviewed burn-plan files on the controller |
| `card.<label>.plan_remote` | optional bench dir whose copies must match them by sha256 |
| `card.<label>.plan_files` | optional plan file names, space separated |
| `card.<label>.die_dump` | the 512-row dump among `plan_files` the plan was made from (a dump with `ff_rows`, or the file `vfi_snap.py --rows` writes, refused when its two passes differed): its fuse rows 8-15 (the die ID) must match the card at preflight, or the run stops (exit 5) |
| `card.<label>.plan_sha256` | optional SHA-256 of the checked burn plan JSON (populated by `cimp plan --register`) |
| `card.<label>.snapshot_sha256` | optional SHA-256 of the cold snapshot JSON the plan was made from |
| `card.<label>.media_sweep` | optional path to the `ga100-media-sweep-v1` JSON sweep artifact (for `nvdec` / `nvjpg_ofa` plans) |
| `card.<label>.diag_min_pcie_gen` | optional per-card Stage 7 `[D]` Diag minimum PCIe generation override (`1..4`) |
| `card.<label>.diag_min_pcie_width` | optional per-card Stage 7 `[D]` Diag minimum PCIe link width override (`1`, `4`, `8`, or `16`) |
| `card.<label>.diag_idle_settle_s` | optional per-card Stage 7 `[D]` Diag cool-down wait override in seconds (`0..3600`) |

### ssh, keys and passwords

CiMP writes an ssh config for the bench (host alias `cimp-bench`: host, user, port, key, jump host, a ControlMaster
so the many short ssh calls of a boot reuse one connection) and two shims. The ControlMaster socket lives in a short
private directory, `$XDG_RUNTIME_DIR/cimp-<uid>` or else `/tmp/cimp-<uid>` (mode 0700, owned by you, never a symlink),
named `cm-<profile hash>-%C`, so it fits the unix socket length limit for any `HOME`; when neither directory is usable
CiMP switches multiplexing off instead. The shims, `ssh` and `scp`, call the real tools
with that config. `cimp hunt run` puts the shims first on `PATH` and points `BENCH_CONF` at the generated
`bench.conf`, so the launchers need no change.

- **Key (recommended)** or **agent**: password logins are switched off for the bench alias.
- **Password**: never written anywhere by CiMP, and `cimp config --set ssh_password=...` is refused. At run time CiMP
  takes it from `CIMP_SSH_PASSWORD` or, if the optional `keyring` module is installed and you ran
  `cimp config --store-password`, from the system keyring, and hands it to `sshpass` through `SSHPASS` in the launcher's environment
  only. On an interactive CLI terminal when neither `CIMP_SSH_PASSWORD` nor the keyring has a password, CiMP prompts once
  via `getpass` and keeps the password in memory for that session only. Whenever `SSHPASS` is absent, CiMP keeps
  `BatchMode=yes` and closes stdin (`DEVNULL`) on background probes so checks never hang waiting on a prompt. Use a key
  for unattended runs.
- **Host keys**: `ssh_host_keys` is `strict` by default (the bench and every `jump_host` hop must be in `known_hosts`).
  Verify the bench host key fingerprint on its console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then run
  `ssh -F ~/.config/cimp/profiles/<name>/ssh_config -o StrictHostKeyChecking=ask cimp-bench true` once. `./cimp config`
  writes that `ssh_config` when it saves a profile with a `bench_host` (it prints the path); if the file is missing, run
  `./cimp config --test` once first (it rewrites the generated files; its `ssh to the bench` check fails with
  `Host key verification failed` until you enroll the key). When using
  `jump_host`, enroll each jump host key first with `ssh -o StrictHostKeyChecking=ask <jump>` (each jump hop gets its own
  `Host` block in the generated `ssh_config` with `BatchMode yes`, `PasswordAuthentication no`,
  `KbdInteractiveAuthentication no`, and your `IdentityFile` when using key auth). When using a non-22 SSH port with
  `bench_host_key_alias`, use the `[host]:port` form matching `known_hosts`.
- The IPMI password stays in its own 0600 file (`ipmi_passfile`), as in `bench.conf`.

### config --test

It first rewrites the profile's generated `ssh_config`, `ssh`/`scp` shims and `bench.conf`; the checks themselves
are read-only: the settings are complete, the generated files and the config file are private, the hunter and runner
are present, the controller tools (`bash`, `python3`, `ssh`, `scp`) are on `PATH` (`bootrun.sh` runs on this machine), the
log directory is readable (here or on the runner host; a missing local log directory is a SKIP, the
first run creates it), the bench answers ping (a miss is a SKIP: the bench may be off), ssh to the bench works with
this profile, and on the bench: the Pico port exists (`test -e`, the port is not
opened), the bench python exists, the bench directory exists, no NVIDIA driver is loaded (a glitched card must
never meet the driver), and whether the GPU's PCIe root port advertises `HotPlug+` while `mask_pciehp=0` (if so,
the check fails and instructs you to run `cimp config --set mask_pciehp=1` so `pciehp` does not tear down the card
on link loss). When any bench NIC carries an OS-set or cloned MAC (`addr_assign_type != 0`), `config --test` prints a `bench NICs read via permaddr` line naming the interfaces whose permanent hardware MAC was read via `ip -o link` (`permaddr`) or `ethtool -P`. The `bench identity matches profile` line reads the bench's live physical NIC MACs (read-only) and
compares them with `bench_mac`/`wol_mac`, and, when `bench_id` is set or the bench has an anchor, checks that
`<bench_dir>/bench_id` is present, names the same `bench_id` and is bound to the live NICs. It prints both MAC lists and
fails on a mismatch, so a mistyped MAC shows up here instead of at the first bench command. A card with no `gpc`/`smc`
yet shows `SKIP  card values from first read` (expected on a first card, see above). An `smc` that is set but is not
the SM line vfi_snap.py prints fails `settings complete`: a typo like `celing` would otherwise surface as
`IDENTITY MISMATCH` at the first boot.

## hunt

`cimp hunt <anything>` is `tools/hunter/goldilocks_hunt.py <anything>`. For `run` it also generates the profile's
files, puts the ssh shims first on `PATH`, sets `BENCH_CONF`, the gate (`TMIN`/`TSTART` from `tmin_c`/`tstart_c`, raw
= °C x 10, unless already set), `TCAP`, the card (`--card` from `card` unless given) and a time-stamped log directory
under `log_dir`, which is what `cimp watch` follows. The hunter's `run` drops inherited `SHOOT_THROUGH_STALLS`,
`PARTIAL_CONTINUE`, `SENT0_CONTINUE`, `POISON_RESET`, `CLASSIFY_WRITE` and `RUNNER` values unless the plan sets
them, so a variable left in the shell from a hand run does not change the hunt.

## plan

`cimp plan` inspects a cold `vfi_snap.py --rows` snapshot (or captures one from the bench with `--snap`, saved under
`<profile_dir>/plans/` by default just like TUI captures, plus `--ext` when planning opt-in extended groups; `--snap`
checks configured bench identity and unidentified owed records before any password prompt, controller lock, or SSH, and
refuses to overwrite any existing local file path, so omit the path for a fresh timestamped file or pass a new path), displays
the card's current floorsweep, defects, SM ceiling, FBP mask / 80 GB check, PCIe fuses, and free FF rows (never
printing die IDs; plan briefs strip raw `media_sweep.die_id` and store only a 16-hex `die_id_sha256` prefix), lets you
choose core unlock groups (`--compute`/`--no-compute`, `--memory`/`--no-memory`, `--pcie`/`--no-pcie`, all three ON by
default) plus optional green-tier extended groups (`--allow-group <group>` or `--mig`/`--sys-pipe`, `--nvdec`,
`--nvjpg-ofa`, all OFF by default; interactive prompts on a TTY when no group flags or `--yes` are given), generates
the plan via `tools/burn/fuseplan_export.js`, verifies it with `vfi_burn.py check` (Python `ffcheck` plus Node
cross-check), saves the plan with mode 0600, and prints both SHA-256 hashes.

### Fuse groups and opt-in safety gates

| Group | Key | Tier | Default | Requirements and notes |
|---|---|---|---|---|
| Compute / SM Unlock | `compute` | Green (Core) | ON | Targets per-GPC/TPC/PES defective words; GPC block 8 burned last. |
| Memory / 80 GB HBM Unlock | `memory` | Green (Core) | ON | Expands 8/12 FBPs (64 GB) to 10/12 FBPs (80 GB) with pair-expand check; FBP burned last. |
| PCIe Gen3 / Gen4 Unlock | `pcie` | Green (Core) | ON | Clears the 4 PCIe disable bits (preserves all other `PCIE_MAGIC_BITS_D` bits). |
| MIG / SYS_PIPE Unlock | `sys_pipe` | Opt-in (Yellow) | OFF | Separate post-Green pass only (verified on silicon); `OPT_SYS_PIPE_DISABLE` targets `OPT_SYS_PIPE_DEFECTIVE & 0xFF` directly (never OR `GPC_DISABLE`, so primary `SYS_PIPE 0` stays enabled on `GPC 0`-defective dies and avoids a GFW `0x01` halt); requires `--ext` snapshot (incl. `OPT_NVLINK_*`) + `--allow-group sys_pipe`. |
| NVDEC Video Decode (5x) | `nvdec` | Opt-in (Yellow) | OFF | Verified on silicon; defect state unreadable before burning; requires `--ext` snapshot and post-burn functional verification (`cimp media test` or Stage 7 `[T]` -> `[K] MEDIA OK`). |
| NVJPG + OFA Media Pair | `nvjpg_ofa` | Opt-in (Yellow) | OFF | Verified on silicon; defect state unreadable before burning; requires `--ext` snapshot and post-burn functional verification (`cimp media test` or Stage 7 `[T]` -> `[K] MEDIA OK`). |
| Compute Speed Selects | `speed_select` | Red (Opt-in) | OFF | Clears CMP compute speed-select throttles (chain 2 blocks 78-79); required before `a100_devid` (`--speed-select` / Stage 2 `[R]`). |
| 4-SM TPC RECONFIG | `reconfig` | Red (Opt-in) | OFF | Clears non-zero `TPC_RECONFIG` overrides (chain 1 blocks 24-28) for native full SM ceiling; required before `a100_devid` (`--reconfig` / Stage 2 `[R]`). |
| ECC Column Enable | `col_ecc` | Red (Opt-in) | OFF | One-shot delta-only column write setting `OPT_ECC_EN` (rows 6/7 bit 28; never touches `ECC_EN_CONTROL` bit 29); pairs with A100 VBIOS + InfoROM `EEN`/`ECC` (`--col-ecc` / Stage 2 `[R]`). |
| Hardware Row Remapper Column | `col_row_remap` | Red (Opt-in) | OFF | One-shot delta-only column write setting `OPT_ROW_REMAPPER_EN` (rows 48/49 bit 5) for GA100 hardware HBM2e bad-row remapping (`--col-row-remap` / Stage 2 `[R]`). |
| FP64 Full-Rate Column | `col_fp64` | Red (Opt-in) | OFF | One-shot delta-only column write setting the DP speed-select undo bit (rows 6/7 bit 27) to lift the FP64 rate cap (`--col-fp64` / Stage 2 `[R]`). |
| Workstation OpenGL Column | `col_opengl` | Red (Opt-in) | OFF | One-shot delta-only column write setting `OPT_OPENGL_EN` (rows 6/7 bit 18; unused on headless GA100/A100, leave OFF unless needed; `--col-opengl`). |
| NVLink Enable | `nvlink` | Red (Opt-in) | OFF | Opt-in Red FF group (`--nvlink` / `--allow-group nvlink`); clears `OPT_NVLINK_DISABLE` (CMP boards lack physical NVLink fingers and bridge reference clock). |
| A100 `PCIE_MAGIC_BITS_D` Full Word | `a100_magic` | Red (Locked) | Locked | Never offered: untested; core PCIe unlock clears only bit 25. |
| A100 PCIe DevID (`0x20B5` / `0x20F5`) | `a100_devid` | Red (Opt-in) | OFF | Final step after `speed_select` + `reconfig` and verified stock backup (Stage 2 `[K]` / `cimp a100 remote-backup`); boots `10de:20b5` recovery until Stage 7 `[F]` flashes the signed A100 VBIOS and patches InfoROM. |

**Tier status (verified on silicon):** Green Core (`compute`, `memory`, `pcie`), Yellow Opt-in (`sys_pipe`, `nvdec`,
`nvjpg_ofa`), and Red Opt-in native A100 conversion groups (`speed_select`, `reconfig`, `col_fp64`, `col_ecc`,
`col_row_remap`, `a100_devid`) are verified end-to-end on silicon. For `sys_pipe`, `OPT_SYS_PIPE_DISABLE` targets
`OPT_SYS_PIPE_DEFECTIVE & 0xFF` directly (never ORing `GPC_DISABLE`, preserving primary `SYS_PIPE 0` on `GPC 0`-defective
dies). Because media engine defect state (`nvdec`, `nvjpg_ofa`) cannot be read before burning, run post-burn
functional verification (`./cimp media test` or Stage 7 `[T]` -> `[K] MEDIA OK`) after cold boot.

Extended groups (`sys_pipe`, `nvdec`, `nvjpg_ofa`) are protected by layered opt-in gates:

1. **Strict separate post-Green pass**: extended groups can never be mixed with core Green groups (`compute`, `memory`,
   `pcie`) and are refused until every core Green field already equals its Green target in a cold post-Green snapshot.
2. **Fresh cold `--ext` snapshot with live registers**: default core captures (`cimp plan --snap`, Stage 1 `[R]`) omit
   `--ext` (keeping standard Green reads minimal). Planning or verifying any extended group requires a cold
   `vfi_snap.py --rows --ext` capture (via `cimp plan --snap --ext`, Stage 1 `[E]`, or automatic `--ext` on
   `cimp burn verify --capture` for extended plans) that captures and watches all 12 extended registers
   (`OPT_SYS_PIPE_*`, `OPT_NVDEC_*`, `OPT_NVJPG_*`, `OPT_OFA_*`, and `OPT_NVLINK_*`). Snapshot, burner, and hunt-runner tools (`vfi_snap.py`, `vfi_common.py`, `cardlock.py`, `vfi_burn.py`, and
   `bootrun.sh` runner files via `BENCH_STAGE_DIR`) are staged into the isolated per-pin `<bench_dir>/burn-<pin8>/`
   directory (never the shared `<bench_dir>` root; when `BENCH_STAGE_DIR` is unset and the `CORE_PIN_TAG` import fails,
   `bootrun.sh` stops with exit 4 instead of falling back to the root). Snapshot, status (`cmd_status` and Stage 5 status probe), arm-check,
   and burn invocations re-verify staged tool SHA-256 digests on the bench immediately before execution (`rc 73` on
   SHA-256 mismatch, distinct from `rc 74` Pico lock-open failure and `rc 75` Pico lock busy). Older or non-`--ext` snapshots
   are refused for extended groups.
3. **Volatile functional media sweep procedure and `tools/burn/media_sweep.py` (Mode A vs Mode B)**:
   - Because GA100 `OPT_NVDEC_DISABLE`, `OPT_NVJPG_DISABLE`, and `OPT_OFA_DISABLE` hide engine defect state before
     burning, the **owner** must first exercise each target engine on the bench under a volatile software override
     (per-engine HEVC decode across NVDEC0..NVDEC4, JPEG decode on NVJPG, and optical-flow encode/check on OFA) to learn
     which engines are healthy and which must remain masked off in `media_keep_off`.
   - Record the result in a card-bound `ga100-media-sweep-v1` JSON artifact using `tools/burn/media_sweep.py` (strict
     ISO-8601 UTC timestamp, `die_id` from snapshot `rows[8..15]`, required `snapshot_sha256`, `tool`, and integer
     `nvdec_mask` in `0..31` / `nvjpg_ofa` in `0..1`), choosing one of two explicit modes (running without either is
     refused with exit 2):
     - **Mode A (`--log <probe.log> --card <label>`, `mode: "log"`):** parses the structured volatile functional
       sweep probe log, verifies `DIE_ID` and per-engine pass/fail masks against the cold snapshot, requires the same
       interactive TTY **`I RAN THE SWEEP <card>`** confirmation (journaled to
       `media-sweep-attestations.jsonl`), and binds `log_path` and `log_sha256` (re-hashed on load when the log is on
       disk; a recorded `log_path` that is not on disk is accepted, and the burn warning then says
       that the probe log was NOT re-hashed). This binds a structured probe log matching the card's die ID and snapshot to those exact keep-off masks;
       it does not re-execute GPU media frames itself and does not prove the sweep ran.
     - **Mode B (`--owner-attest --card <label>`, `mode: "owner_attestation"`):** owner acceptance on an interactive
       TTY: the owner types exact unstripped **`ACCEPT UNTESTED <card>`** (recorded as the required
       `attestation_phrase` and appended to `media-sweep-attestations.jsonl`; files made by earlier builds with
       `I RAN THE SWEEP <card>` stay valid). On an 8 GB card the media engines cannot be tested before burning: an
       unburned (volatile) test needs the glitch window and the nvidia driver at the same time, which is not safe. Mode
       B therefore records that the owner accepts enabling them untested, bound to the card's `die_id` and
       `snapshot_sha256`. The real check is after the burn: Stage 7 `[V]` reports rc 7/8 until a decode test passes
       and the owner types `MEDIA OK <card>`; an engine that fails can be switched off later with another record.
   - Note that the `ga100-media-sweep-v1` JSON is a plain, unauthenticated, card-bound record (no in-repo tool produces
     the Mode A probe log, and neither mode proves a sweep ran or that the TTY phrase was typed); the owner gate is the
     Stage 2 opt-in plus `BURN <n>` and `GO <row>` for every row at burn.
   - Only the **owner** can waive a volatile functional sweep, and only in their own words (never waived or generated
     by an agent on the owner's behalf).
4. **Explicit opt-in + card-bound `ga100-media-sweep-v1` artifact + `media_keep_off` at plan creation**: extended groups
   stay OFF by default in both CLI and `cimp start` Stage 2 (and startup never auto-enables extended groups from an
   existing plan). `cimp plan --interactive` requires typing the exact uppercase group name
   (`SYS_PIPE`, `NVDEC`, or `NVJPG_OFA`; bare `y` is refused). For `nvdec` or `nvjpg_ofa`, pass `--media-sweep <file>`
   and the matching `--media-keep-off-nvdec` / `--media-keep-off-nvjpg-ofa` value (the Stage 2 and Stage 6 TUI screens
   never print the mask as a number above the confirmation prompt, but they are not secret: the planned record words
   shown for `GO <row>` (`before -> after`) encode the `nvdec` / `nvjpg_ofa` bit fields, so read the mask from your
   sweep file, never off the screen). Wrong-card `die_id` or mismatched `snapshot_sha256`
   sweep files are refused locally before any lock or SSH call. The exported plan records `"allow_extended_groups"`,
   `"media_keep_off"`, and `"media_sweep"` (raw SHA-256, `die_id`, `snapshot_sha256`, `mode`, `utc`, `tool`,
   `log_sha256` or `attested_card`, and matching mask(s)); plan verification briefs strip raw `die_id` and record only
   `die_id_sha256` (16-hex prefix).
5. **Explicit CLI `--allow-group`, `--media-keep-off-*`, `--media-sweep` and `--step` at burn and verify; the same
   typed words as Green**: `cimp burn check`, `arm-check`, `run`, and `verify` enforce `--allow-group <group>` and never
   silently auto-fill `--media-keep-off-*` or `--media-sweep` from the plan JSON on CLI (all required flags must be
   passed explicitly). `--yes` is strictly forbidden whenever any extended (Yellow) or Red group is in the plan (`--no-step` / Stage 6 `[A]` BurnAll is allowed after typed `NO-STEP` or `BURN ALL` and a single `BURN <n>` on the live TTY)
   (`--step` is required). There is no separate `ENABLE` line: `cimp burn run` / Stage 6 and `vfi_burn.py` on the bench
   print a warning naming the extended groups and the media record (sha256 prefix, mode, utc, source; never the mask
   value), and the owner's `BURN <n>` plus `GO <row>` for every row are the confirmation, exactly as for Green.

- `--inspect-only`: inspect the cold snapshot without writing a plan.
- `--snap [--ext]`: capture a fresh cold snapshot on the bench first (omit `--ext` for standard core Green reads; pass
  `--ext` to capture the 12 extended MIG/Media/NVLink registers).
- `--allow-group <sys_pipe|nvdec|nvjpg_ofa>` (repeatable), `--mig`/`--sys-pipe`, `--nvdec`, `--nvjpg-ofa`: explicitly
  include opt-in extended green groups (all OFF by default; separate post-Green pass only).
- `--media-sweep <file>`: path to a card-bound `ga100-media-sweep-v1` JSON sweep artifact generated by
  `tools/burn/media_sweep.py` (bound to `die_id` from `rows[8..15]` and `snapshot_sha256`; required whenever planning
  `nvdec` or `nvjpg_ofa`).
- `--media-keep-off-nvdec <0..31|0x00..0x1f>` and `--media-keep-off-nvjpg-ofa <0|1>`: required whenever planning
  `nvdec` or `nvjpg_ofa` and must match the `--media-sweep` file (`0` enables all engines after a passing sweep).
- `--register [--card LABEL] [--plan-remote DIR] [--sync-bench]`: save `gpc`, `smc`, `plan_local`, `plan_remote`,
  `plan_files`, `die_dump`, `plan_sha256`, `snapshot_sha256`, and (for media plans) `media_sweep` into the CiMP profile
  (and with `--sync-bench`, copy them to the bench with mode 0600 and verify `sha256sum`).
- `--brief` / `--json`: emit a compact verification summary (die IDs omitted) listing feature deltas, safety
  invariants, FF records, any `allow_extended_groups` / `media_keep_off` / `media_sweep` digest, and SHA-256 hashes for
  review by the person at the bench and/or a second reviewer (human or LLM) before hunting or burning.
- `--all-fuses`: with `--inspect-only`, also display all 9 catalog fuse groups (Green core, Green opt-in, Red locked)
  decoded read-only from the snapshot's 512-row FF replay, noting whether live `--ext` MIG/Media/NVLink registers are
  present, followed by the ECC column fuse bits: rows 6/7 bit 28 (`OPT_ECC_EN`) and bit 29 (`ECC_EN_CONTROL`), rows
  48/49 bit 5 (row remapper), with the raw words of those four rows. In Stage 2, Red opt-in groups (`col_ecc`, `col_row_remap`, `col_fp64`, `col_opengl`, plus Red FF groups) remain
  locked until Green Core completes and the owner explicitly unlocks Red via `[R]` (or passes explicit CLI `--col-*` /
  `--allow-red-group` flags); `ECC_EN_CONTROL` (bit 29) is never written (see `docs/FUSES.md`, Column fuses).
- **Planner tests:** run `tools/fuseplan/tests/mutants.js` through `bash tools/fuseplan/tests/run_all.sh <ffcalc>`
  (passing a `cmp170hx-ffcalc` checkout path, or setting `FFCALC=<path>`), not standalone without `FFCALC`.

## burn

The core burner is verified end-to-end on silicon across Green, Yellow, and Red native A100 tiers; only a person at an interactive terminal can run it
(`cimp hunt` never burns, `NO_ON_HOLD=1`). `cimp burn` wraps [`tools/burn/vfi_burn.py`](../tools/burn/README.md) with
profile auto-resolution, local pre-checks, 18-file runtime core SHA-256 pinning (`FROZEN_CORE_SHA256`, including
`tools/burn/media_sweep.py`), isolated bench staging
under `<bench_dir>/burn-<pin8>` (where `<pin8>` is the 8-hex-character `CORE_PIN_TAG` hash of `FROZEN_CORE_SHA256`, so
different core checkouts never overwrite each other's staged files), inline bench-side `sha256sum -c` re-verification
immediately before `exec vfi_burn.py` (failing closed with rc 73 on tamper), explicit CLI `--allow-group`,
`--media-keep-off-*`, and `--media-sweep` enforcement, and `bench_taskset` pinning. Node.js is required on the
**bench host** for `arm-check` and `burn` cross-checks (and on the controller for `plan` and `burn check`).
Always pass `--card <label>` explicitly.

- `cimp burn check --card <label> [--allow-group <g> ...] [--media-keep-off-nvdec <v>] [--media-keep-off-nvjpg-ofa <0|1>] [--media-sweep <file>]`:
  offline `ffcheck` + Node cross-check + SHA-256 check. Refuses any plan containing an extended group not explicitly
  authorized or a missing/mismatched `media_keep_off` or `--media-sweep`.
- `cimp burn status --card <label>`: read-only fuse controller status on the bench (window open/closed), staged under
  `<bench_dir>/burn-<pin8>`.
- `cimp burn arm-check --card <label> [--sync-plan] [--allow-group <g> ...] [--media-keep-off-* ...] [--media-sweep <file>]`:
  full pre-burn checks plus volatile arming on the bench (cannot program, but **uses up the held window**), requiring
  explicit `--allow-group`, `--media-keep-off-*`, and `--media-sweep` on CLI for media plans (never auto-filled from
  plan JSON), holding `/run/lock/vfi-pico.lock` non-blocking via fd 9 (`flock -n -E 75 9`, refuses if busy),
  re-verifying staged tool SHA-256 digests on the bench immediately before exec (rc 73 on mismatch), persisting the
  bench `boot_id` (plus `plan_sha256` and `snapshot_sha256`) to
  `~/.config/cimp/profiles/<name>/bench-burnstate.json` (mode 0600, fsynced with parent-directory fsync) before arming
  so a verified cold cycle is required before re-arming, burning, or cold snapshotting, and SHA-256 verifying staged
  burner files in `<bench_dir>/burn-<pin8>` (copying only on mismatch).
- `cimp burn run --card <label> [--step] [--sync-plan] [--allow-group <g> ...] [--media-keep-off-* ...] [--media-sweep <file>]`:
  opens an interactive `ssh -t` session running `vfi_burn.py burn --step` (the default and standard path: prompts for
  `BURN <n>` and a typed `GO <row>` per record) on the bench under `/run/lock/vfi-pico.lock` with an inline bench-side
  `sha256sum -c` check before `exec`. Requires a local interactive TTY, refuses non-git checkouts or uncommitted edits
  under `CLEAN_TREE_PATHS` (`tools/burn`, `tools/cardlock.py`, `tools/fuseplan`, `tools/cimp`, `cimp`,
  `tools/vfi_snap.py`, and `tools/vfi_common.py`), verifies `FROZEN_CORE_SHA256`, prints `git rev-parse HEAD` alongside
  tool SHA-256 sums, SHA-256 verifies staged burner tools in `<bench_dir>/burn-<pin8>` and plan/snapshot/sweep files,
  requires explicit `--allow-group`, `--media-keep-off-*`, and `--media-sweep` on CLI for media plans (never
  auto-filled from plan JSON, and bound to snapshot `die_id` and `snapshot_sha256`), prints a warning naming the
  extended groups and the media record whenever extended groups are enabled (no separate `ENABLE` line: `BURN <n>` and
  per-row `GO <row>` cover them, as for Green), and never accepts or passes `--yes`. At `GO <row>`, typos re-prompt cleanly; typing `STOP`,
  `ABORT`, EOF, or pressing Ctrl-C stops cleanly between rows (`rc=2`).
  - **Owner-only advanced CLI flags (never available in the `cimp start` TUI; never equal choices to default `--step`;
    never run, script, or suggest as an agent):**
    - `--no-step`: **WARNING:** allowed for Green, Yellow, Red, and Combined 1-shot plans (requires typed `NO-STEP` on CLI or `BURN ALL` in Stage 6 plus a single `BURN <n>` on the live `vfi_burn` TTY, with per-row read-back and health checks; `--yes` remains strictly **forbidden** for any Yellow or Red plan). Skips per-row `GO <row>` prompts so all remaining rows program back-to-back without
      stopping once `BURN <n>` is entered. Requires typing `NO-STEP` before the SSH session opens.
    - `--complete-partial --partial-journal PATH`: **WARNING:** programs remaining 1 bits into a half-programmed fuse
      row (unproven on a card). `PATH` is validated locally against `plan_sha256` before SSH (`verify_partial_journal`,
      requiring a failed, interrupted, or mid-PROGRAM-crashed journal for the partial row) and staged to the bench with
      SHA-256 verification. **Do NOT cold-boot** if a PROGRAM half-took and the journal is missing or refused: a cold
      boot applies the partial record of the partial row; keep the window, copy the prior burn journal from the bench
      (`--outdir`, default `vfi-burns`), else stop for an owner decision. Requires typing `COMPLETE-PARTIAL` before the
      SSH session opens. After a burn exits `3` (fault) or `2` (stop), the cold-verify-owed gate refuses every further
      burn, `--complete-partial` included, and its refusal ends with the same rule: if the faulting row may have
      half-taken, do NOT cold-boot, cycle or verify; stop, keep the window open, copy the journal, and leave the next step
      to the owner. The gate itself is unchanged; only the owner decides between a cold verify and other recovery.
  - **Owner-only single-record option (never run, script, or suggest as an agent):** `--test-row-only` (also Stage 6
    `[X]` in `cimp start`) burns only the next record and stops; burning the remaining rows afterward requires a cold
    cycle and a new hold.
- `cimp burn verify --card <label> (--after PATH | --capture [--ext]) [--allow-group <g> ...] [--media-keep-off-* ...] [--media-sweep <file>]`:
  offline when given an existing `--after` cold snapshot; with `--capture`, stages `vfi_snap.py`, `vfi_common.py`, and
  `cardlock.py` under `<bench_dir>/burn-<pin8>/` (re-verifying their SHA-256 on the bench before exec, `rc 73` on
  mismatch) and reads 512 fuse rows under `/run/lock/vfi-pico.lock` (passing `--ext` automatically when the plan
  includes extended groups, and omitting `--ext` for default core Green plans; run `./cimp cycle` first; rejects any
  capture still at `DSOV=0`). Both CLI (`cimp burn verify --capture`, `cimp plan --snap`) and TUI (`Stage 1 [R]`/`[E]`,
  `Stage 7 [V]`) save captured snapshots under `<profile_dir>/plans/` (`~/.config/cimp/profiles/<name>/plans/`, mode
  0700, not the repo root or current working directory); `cimp plan` also writes `<card>-plan.json` there unless
  `--out`/`--outdir` is given, and refuses an `--out`/`--outdir`/snapshot path inside a git checkout unless that path is
  gitignored (snapshots hold die-ID fuse rows). When a cold verify is owed, defaults to the burned plan and snapshot paths
  recorded in `verify_required` and refuses mismatched files. If the burned plan or snapshot was deleted or overwritten
  locally, `--capture` (and Stage 7 `[V]`) still captures the cold boot and records the failed verify attempt (`rc=1`)
  so `ABANDON` is not dead-ended, and notes the bench copy under `plan_remote` (default `/opt/vfi/plans/<card>`, not
  `/opt/vfi/burn` or `<bench_dir>/burn-<pin8>`, which hold tools only) as a recovery source. Runs `vfi_burn.py verify`
  and (on full-plan completion) checks that `fuseplan_export.js` returns `noop` for the burned groups (passing
  `--allow-postburn-snap-sha` when a media sweep file is bound). A matching cold capture verify (`DSOV=1`, new
  `boot_id`, matching plan/snapshot SHA-256) clears bench-wide `verify_required` for exit codes `0` (`COMPLETE`), `6`
  (`PARTIAL`), `7` (`RC_MEDIA_UNVERIFIED`: `REGISTERS AT TARGET; ENGINES NOT VERIFIED`), and `8`
  (`RC_MEDIA_PARTIAL_UNVERIFIED`: `PARTIAL (REGISTERS AT TARGET FOR DONE ROWS; ENGINES NOT VERIFIED)`). Exit codes `7`
  and `8` never return `0` because register bits alone do not prove healthy media engines; clearing `verify_required`
  with `rc 7` or `8` persists a `media_functional_owed` gate on that card (cleared only by `./cimp burnstate ack-media --card <card>`
  or Stage 7 `[K]` after bench functional media testing), and if the prior burn ended with any `rc` other than `0`, `2`,
  or `6`, clearing `verify_required` also persists a `suspect` record until acknowledged.

`cimp hunt run` always forces `NO_ON_HOLD=1` and can never invoke a burn.

Bench-keyed `~/.config/cimp/profiles/<name>/bench-burnstate.json` state (`burnstate_format: 2`) tracks four durable
post-burn gates across restarts (regardless of card label): `armed_boot_id`, `verify_required`, `suspect`, and
`replan_required`. All four gates are enforced **bench-wide across profiles** targeting the same bench, not isolated per
profile:

- **Live physical-NIC machine identity (no endpoint inference):** every profile **must** configure `bench_mac` / `wol_mac`
  (or an explicit `bench_id`) before running bench commands (`hunt --execute`, `plan --snap`, `status`, `arm-check`,
  `burn run`, `cycle`). At every live gate, CiMP reads the bench's permanent physical NIC MACs over SSH
  (`/sys/class/net/<if>/device` present with `addr_assign_type == 0`, bond slave `bonding_slave/perm_hwaddr`, or the
  permanent hardware address from `ip -o link show dev <if>` `permaddr` / `ethtool -P <if>` when the OS sets or clones a
  MAC; preferring non-USB physical NICs over transient USB NICs, skipping all-zero/locally administered/multicast MACs,
  and ignoring loopback and virtual bridges such as `docker0`) and **fails closed** if the physical NIC set is
  empty. Configured `bench_mac` / `wol_mac` and `bench_id` act as expectations verified against the live physical NIC set
  with **no endpoint, IP, or DNS inference**: DHCP IP swaps never conflict or cross-block different physical benches,
  while two profiles targeting different physical NICs of the same physical bench or cloned bench images sharing a
  `bench_id` on disjoint physical NICs fail closed as an identity conflict. Cached physical NICs (`anchor-cache.json`)
  are used **only** for offline or hung cold IPMI recovery (`./cimp cycle` / Stage 7 `[C]`, and only while the bench is
  armed and its lock probe finds SSH unreachable), never for gates that power up, read, arm, or burn a card: the
  identity gate itself refuses a cached identity for any action other than that offline cold-cycle pre-gate. Configured
  `bench_mac` / `wol_mac` never stand in for the live NICs: with no cached entry for the bench, the offline cycle refuses;
  power the bench fully off and on by hand (BMC/IPMI console or the power switch) until SSH answers, then rerun
  `./cimp --profile <p> cycle` (Stage 7 `[C]`), which cycles it again on the live NIC gate before the armed marker clears.
  With `power = ipmi` the offline cycle must also find the same BMC: a cold cycle that verifies on the live NIC gate
  records the BMC LAN MAC that `ipmitool lan print` reported at `ipmi_host` just before it (`anchor-cache.json`), and an
  offline `./cimp cycle` / Stage 7 `[C]` (same rule for both) refuses unless the BMC answering at `ipmi_host` reports that
  MAC, with the same exit: power the bench by hand, then `[C]` while it is reachable. A reachable cycle reads the BMC too
  and only records it once the cycle verifies. The `[C]` confirmation shows `ipmi_host`. Once a BMC LAN MAC is recorded,
  `[C]` and `./cimp cycle` read the BMC before the typed `CYCLE` confirmation (and before `--yes` runs anything) and
  refuse, reachable or not, when it reports another MAC: that BMC may power another machine. The exit: point `ipmi_host`
  at this bench's BMC with `./cimp --profile <p> config --set ipmi_host=<address>`; any `--set ipmi_host=...` (or
  `--unset ipmi_host`) forgets the recorded BMC LAN MAC, so a really replaced BMC is re-learned by the next verified
  reachable cold cycle. The BMC LAN MAC is only a BMC identity, so a locally administered one is recorded too.
  Editing identity keys (`bench_id`, `bench_mac`, `wol_mac`, `bench_id_anchored`) via `cimp config --set`/`--unset` is
  refused while the controller bench lock is held.
- **One profile per physical bench:** every live gate (and `--init-bench-id`) refuses while any OTHER configured profile
  names a NIC that is present on this bench (onboard, other physical, or USB) or this bench's anchor `bench_id`, and
  while a `CIMP_BENCH_MAC` / `CIMP_WOL_MAC` / `CIMP_BENCH_ID` override replaces this profile's configured identity that
  also names this bench. The refusal names the other profile. To fix it, run the bench as that profile, or clear that
  profile's identity with `./cimp --profile <other> config --unset bench_mac --unset wol_mac --unset bench_id` and point
  it at its own bench only once nothing is owed here. Any state the other profile owes stays enforced here through its
  NIC stamps.
- **State follows the live NICs, not the config:** every owing record anywhere under the config root (profile files,
  `bench-state/` files, and legacy files) whose recorded NICs (`mac_set` or `live_macs`) intersect the present NICs is
  unioned into the gate. An owing record with **no NIC MAC stamp** (identity-less, or `bench_id`-only from earlier
  builds) that belongs to ANOTHER profile blocks every live gate on every profile, even if that profile now configures
  an identity, until that profile passes one live gate on its own bench (for example
  `./cimp --profile <other> burn status --card <label>`) or the owner absorbs it with owner-only
  `./cimp burnstate rebind --profile <p>`. Either way the records are stamped with the live NICs. A profile's OWN
  unstamped records are self-attributed and stamped with the live NICs at its next live gate that passes the identity
  checks (journaled as `stamp_live_macs` in `burnstate-journal.jsonl`).
- **USB and bonded NICs:** the anchor and anchor-cache bind to the non-USB physical NICs whenever the bench has one; USB
  NICs still count as present NICs for `bench_mac` / `wol_mac` matching, the one-profile rule, and owed-state union. A
  bench whose only Ethernet is USB is allowed, but `./cimp burn status` and `--init-bench-id` print a warning that the
  identity is bound to a removable adapter: keep that adapter on the bench (a cloned drive moved together with it carries
  the identity), or add a non-USB NIC and re-anchor. When a USB-anchored bench gains a non-USB NIC (added by hand, or
  an onboard NIC a kernel update now drives), the gates keep counting the anchored USB NIC as fitted while it stays
  plugged in and warn; move the anchor with `./cimp --profile <p> config --reanchor-bench-id` (typed `REPLACE NICS
  <profile>`, USB adapter still plugged in): it rewrites the anchor to the non-USB NICs and adds them to the NIC stamp
  of the owed records, after which the adapter can be removed. `--init-bench-id` refuses that case and names the same
  command. A `bench_mac` that is a USB NIC is accepted on a board that also has an onboard NIC. Bond slaves (`addr_assign_type == 3`) are read by their permanent address (`bonding_slave/perm_hwaddr`). Other NICs
  with an OS-set or cloned MAC (`addr_assign_type != 0`, for example netplan `macaddress:` or NetworkManager
  `cloned-mac-address`) are read by their permanent hardware MAC via `ip -o link show dev <if>` (`permaddr` /
  `IFLA_PERM_ADDRESS`), falling back to `ethtool -P <if>`; NICs where neither reports a non-zero, globally administered
  permanent MAC (such as random `addr_assign_type == 1` interfaces or locally administered `permaddr`) are skipped.
  **Troubleshooting cloned MACs:** always set `bench_mac` to the NIC's permanent hardware MAC (`ip -o link show dev
  <if>` `permaddr` or `ethtool -P <if>`), not the cloned/override MAC, and run `./cimp config --test` once while the
  bench is reachable on its current IP (this prints `bench NICs read via permaddr` and caches the observed wire MAC for
  this profile). For DHCP IP discovery (`./cimp config --find-bench` / Stage 1 `[F]`), CiMP searches `bench_mac`,
  `wol_mac`, and any wire MACs cached by the last verified identity probe for this profile, then verifies both strict
  SSH host-key pinning and the permanent hardware MAC identity before accepting a candidate IP. Set `wol_mac` to the
  cloned wire MAC only if it is a globally administered address (locally administered MACs are refused by
  `config --set`, and `wol_mac` is also the Wake-on-LAN target; locally administered clones rely on the cached wire MAC
  from `./cimp config --test`). If a NIC driver exposes no non-zero global permanent MAC at all, remove the MAC override
  on at least one physical NIC.
- **Machine-bound `<bench_dir>/bench_id` anchor and `--reanchor-bench-id`:** `./cimp config --init-bench-id` requires an
  interactive TTY plus exact typed `INIT BENCH <id>` confirmation, refuses while the bench is armed or while any gate
  (`verify_required`, `suspect`, `replan_required`) is owed (before SSH), refuses empty live physical NIC sets or
  ID-only anchors, refuses overwriting a different existing `bench_id` or adopting an ID bound to disjoint physical
  NICs, never persists a `--set bench_id=...` from the same command if refused or cancelled, writes `<bench_dir>/bench_id`
  bound to `<id> <sorted_physical_nic_macs>`, and logs `init_bench_id` to `burnstate-journal.jsonl`. ID-only anchors
  (no bound physical NIC MACs) and missing or garbled anchors **fail closed** at every live gate. To recover a missing,
  garbled, or ID-only `<bench_dir>/bench_id` on an armed or owing bench without clearing burnstate, run owner-only
  `./cimp --profile <p> config --reanchor-bench-id` (TTY-only, exact typed `REANCHOR <profile>`, verifies live physical
  NICs against configured/cached MACs, refuses merging another bench's disjoint NICs, and logs `reanchor_bench_id`).
  Both commands read `<bench_dir>/bench_id` back after writing it and refuse, journaling and saving nothing, when it
  does not read back as written (for example when `<bench_dir>/bench_id` is a directory: remove it on the bench by hand
  and rerun). The anchor probe delimits its output with markers carrying a random per-call nonce, so the anchor file's
  content cannot forge the NIC list.
- **NIC replacement:** a bench whose NIC set changed (a failed NIC swapped for a new one) fails every gate with
  "diverge ... (NIC swap or cloned bench)", armed or not. If you replaced the NIC yourself and at least one original
  NIC is still fitted, run owner-only `./cimp --profile <p> config --reanchor-bench-id`: it shows the recorded and live
  NIC sets and asks for exact typed `REPLACE NICS <profile>` instead of `REANCHOR <profile>`. It refuses unless the
  profile's `bench_mac` / `wol_mac` is still fitted (set it to a surviving NIC first), and refuses when a new NIC is
  named by another configured profile, recorded for another `bench_id` in `anchor-cache.json`, or attributed to
  another bench's owed records. On success it rewrites and reads back the anchor, marks the old NIC sets superseded in
  `anchor-cache.json` (kept for audit), adds the new NICs to the NIC stamp of this bench's owed burnstate records (it
  never removes a NIC, an owed entry, or the armed marker), and journals `reanchor_bench_id` with
  `nic_replacement`, `old_macs`, `removed_macs`, `added_macs`, and the restamped paths. Every re-anchor (typed
  `REANCHOR` or `REPLACE NICS`) also adds the live NICs to the recorded MAC set and NIC stamp of this bench's owed
  records, so a `bench_mac` / `wol_mac` moved to a fitted NIC still matches them. If the configured NIC is the one
  replaced, the command names an original NIC that is still fitted (one the anchor is bound to): set `bench_mac` to it,
  rerun with `REPLACE NICS`, and only then set `bench_mac` to a new NIC (a new NIC alone is refused as another bench). The armed marker and every
  owed verify stay in force: cold-cycle and capture-verify as usual. A bench whose every NIC was replaced cannot be told
  apart from a cloned drive and is refused: refit one original NIC beside the new ones, run `--reanchor-bench-id`,
  set `bench_mac` to a new NIC, then remove the original NIC (the anchor and the owed records then carry the new NIC).
- **Identity NICs:** only globally administered unicast MACs identify a bench. Locally administered MACs (first octet
  bit `0x02`, for example a BMC USB host interface, a virtual or a randomized NIC; such MACs are often identical on
  every board of one model) and multicast MACs are ignored in the live NIC set, anchors, owed-record stamps, locks and
  cold-cycle checks, and `config --set bench_mac=` / `wol_mac=` refuses them. A profile saved earlier with such a MAC
  refuses every command with the fix text, and that fix (`./cimp --profile <p> config --set bench_mac=<mac>` or
  `--unset bench_mac`, same for `wol_mac`) always runs. A globally administered MAC that more than one bench reports
  (for example a BMC USB interface whose vendor burned one global MAC into every board) still counts as identity: two
  benches that both report it fail closed as a bench identity conflict, and the other bench's armed marker is kept.
  Keep such an interface out of `bench_mac` / `wol_mac`. The refused bench stays blocked while the other bench's owed
  records carry that MAC: finish them on that bench (cold cycle and verify as usual), or remove the interface from the
  refused bench (BMC or BIOS setting, or unplug it) so it no longer reports the MAC.
- **Drive cloned from another bench:** a new bench booted from a copy (or a moved drive) of an anchored bench carries
  that bench's `<bench_dir>/bench_id`, bound to NICs this board does not have, so every gate, `--init-bench-id` and
  `--reanchor-bench-id` refuse it. If it really is a different physical bench, remove `<bench_dir>/bench_id` on THIS
  bench only (never on the original bench), then run `./cimp --profile <p> config --init-bench-id` with a profile used
  only for this bench. Removing it on the original bench by mistake is caught there: its profile's `bench_id` then
  reports the anchor missing and asks for `--reanchor-bench-id`.
- **Checking `bench_mac`:** `./cimp --profile <p> config --test` and Stage 1 `[T]` read the bench's NICs (read-only) and
  FAIL when the configured `bench_mac` / `wol_mac` is not among them, listing the live physical NICs, so a mistyped MAC
  is caught before any gate. An open TUI reloads the profile on `[T]`, so a `bench_mac` set in another terminal is
  picked up.
- **Fail-closed unidentified legacy state and extended-branch state:** if any configured profile without identity or any
  legacy `ep-`/`host-`/`ipmi-` bench-state file owes state, bench commands fail closed naming that profile until you
  set `bench_mac` on it (so its state unions cleanly) or absorb it under lock with `./cimp burnstate rebind --profile <p>`.
  This extended build natively persists and enforces `media_functional_owed` and `partial_pending` in both burnstate
  files and dedicated mode-0600 sidecars (`<bench_state_dir>/media-owed-id-<sha>.json`,
  `<bench_state_dir>/media-owed-mac-<sha>.json`, and `<profile_dir>/burnstate.media-owed.json` outside
  `*-burnstate.json` globs so writes from base/older builds never erase them), while failing closed on corrupt or
  unknown future sidecars.
- **Format compatibility (`burnstate_format: 2`):** do **not** drive current (`burnstate_format: 2`) burnstate files
  with older checkouts (older checkouts read only the first entry and ignore `replan_required`), and `load_burnstate`
  fails closed on unknown future `burnstate_format` versions. Running an older build (for example the `0835124` tag)
  on state this build wrote is **unsupported**: its cold cycle can record a corrupt `verify_required` entry (which then
  needs `[V]` or a typed `ABANDON`) and write legacy `ep-*` mirror files again, and `./cimp burnstate show` prints a
  `WARNING` when such mirrors reappear. Older builds also have **no live-temp gate**: with one, never use
  `cimp watch --live-temp` or Stage 1 `[O]` after an arm-check or burn until the cold cycle (`[C]`) and, after a burn,
  the cold verify (`[V]`) are recorded.
- Warm reboots or glitched hunt boots never clear any gate; redirecting `CIMP_CONFIG`, `CIMP_BENCH_STATE_DIR`, or
  `XDG_CONFIG_HOME` does not reset hardware state or burnstate gates (the real bench state remains owed); and **never
  delete `bench-burnstate.json` (or any legacy `*-burnstate.json`) manually.**

- **`verify_required` (bench-wide across profiles):** written atomically as `"pending"` together with `armed_boot_id`
  and the burned plan and snapshot paths before `ssh -t` opens on every burn, then updated with the burn `rc` on return
  (removed only on clean pre-burn refusals `1`, `4`, or `5`, or on pre-exec wrapper rollback such as `rc 73` staged-file
  SHA-256 mismatch, `rc 74` Pico lock-open failure, or `rc 75` Pico lock busy before `vfi_burn.py` executes, while
  holding the controller lock). Cold cycling (`./cimp cycle` or Stage 7 `[C]`) clears
  `armed_boot_id` **while preserving `verify_required`** (and records `verify_required: unknown` if burnstate was
  corrupt or a legacy armed burn had no `verify_required`). While a cold verify is owed, CiMP blocks all hunts,
  arm-checks, and burns across restarts and across profiles for that bench, and in `cimp start` also refuses Stage 1
  `[R]`/`[L]`, plan re-lock, and Stage 7 `[U]`. Both Stage 7 `[V]` and `./cimp burn verify` default to the recorded
  burned plan and snapshot pair and refuse mismatched files (if the local burned plan or snapshot was deleted or
  overwritten, `--capture` / `[V]` still captures the cold boot, records the failed `rc=1` attempt for that entry so
  `ABANDON` is not dead-ended, and points to `plan_remote`, default `/opt/vfi/plans/<card>`, on the bench as a recovery
  source; `/opt/vfi/burn` and `<bench_dir>/burn-<pin8>` hold tools only). `verify_required` clears only on a matching
  cold capture verify (`./cimp burn verify --card <label> --capture` or Stage 7 `[V]` with `DSOV=1`, new `boot_id`,
  `rc 0`, `6`, `7`, or `8`, and matching plan/snapshot SHA-256), or via owner-only `./cimp burnstate clear-verify --card <label>`
  (alias `./cimp burn resolve`), whose `[V]`-attempt prerequisite is tracked **per owed verify entry**.
- **`media_functional_owed` (bench-wide across profiles, keyed by `die_id_sha256` with sidecars):** persisted in both
  burnstate and mode-0600 sidecars (`<bench_state_dir>/media-owed-id-<sha>.json`, `media-owed-mac-<sha>.json`, and
  `<profile_dir>/burnstate.media-owed.json`) whenever a cold `DSOV=1` verify returns `rc 7` (`RC_MEDIA_UNVERIFIED`) or
  `rc 8` (`RC_MEDIA_PARTIAL_UNVERIFIED`) (even when no `verify_required` was previously owed), and unioned/preserved
  across restarts, `cimp cycle`, `rebind`, `ack-suspect`, sibling profiles, and lock rollbacks. Entries record
  `die_id_sha256` so renaming a card label on the same physical die cannot bypass the gate, and legacy entries lacking
  `die_id_sha256` backfill from matching local snapshots or fail closed bench-wide. It blocks CLI `cimp hunt run --execute`,
  `cimp plan`, `arm-check`, `burn run`, Stage 2/3 plan locking, Stage 4 `[G]`, Stage 5 `[R]`/`[A]`, Stage 6 `[B]`/`[X]`,
  and Stage 7 `[U]` until the owner runs functional NVDEC / NVJPG / OFA decode tests on the bench and clears it by typing
  exact unstripped `MEDIA OK <card>` via Stage 7 `[K]` or `./cimp burnstate ack-media --card <card>` (requires unarmed
  bench and no matching `verify_required`; logged to `burnstate-journal.jsonl`).
- **`partial_pending` (half-taken / partial row guard, persisted in burnstate and `media-owed-*.json` sidecars):**
  persisted if a `--complete-partial` burn aborts, faults, or is refused before completion (recording `row`,
  `plan_sha256`, `journal`, `card`, and `die_id_sha256`). While `partial_pending` is non-empty, every CLI and TUI
  cold-cycle hint and `NEXT:` banner is replaced with an explicit warning: do NOT cold-boot on your own (a cold boot
  applies the half-programmed record permanently); keep the window and journal and stop for an owner decision. Both
  Stage 7 `[C]` and `./cimp cycle` (including `--yes`) refuse normal `CYCLE` and require an interactive TTY plus exact
  unstripped **`FORCE CYCLE PARTIAL <card>`** (journaled as `force_cycle_partial` before cycling, clearing
  `partial_pending` only once the cold boot is verified with a changed `boot_id`).
- **`suspect` (bench-wide across profiles):** persisted when `verify_required` is cleared after a faulted burn (any burn
  `rc` other than `0`, `2`, or `6`, including `3`, `255`, signals, `"pending"`, or `"unknown"`) or when an owed verify is
  abandoned via Stage 7 `[A]` / `./cimp burnstate clear-verify --card <label>` / `./cimp burn resolve`. It blocks all hunts,
  arm-checks, and burns across restarts and across profiles for that bench until the owner explicitly acknowledges it by
  typing exact unstripped `SUSPECT` (Stage 7 `[U]`/`[S]` or `./cimp burnstate ack-suspect --card <label>`).
- **`replan_required` and permanent retirement sidecars (bench-wide across profiles):** persisted after an unverified
  `ABANDON` together with permanent mode-0600 retirement sidecars (`<bench_state_dir>/retired-id-<sha>.json`,
  `<bench_state_dir>/retired-mac-<sha>.json`, and `<profile_dir>/burnstate.retired.json` when no identity is present,
  deliberately outside legacy `*-burnstate.json` globs so older builds never unlink it; a pre-existing profile-local
  `retired-burnstate.json` is copied into the current sidecar names on the first load that can take the bench lock and
  then renamed to `retired-burnstate.json.migrated`, outside that glob) carrying snapshot `die_id_sha256` and canonical
  SHA-256 (so renaming a card label cannot bypass replan). Legacy `replan_required` and journal `abandon_verify` entries
  missing `die_id_sha256` backfill from matching local snapshots when present and fail closed bench-wide on every card
  when the local snapshot is missing; a fresh capture alone never clears such a die-less entry: seat the abandoned
  card, capture it fresh, then bind the entry to that capture's die with owner-only
  `./cimp burnstate bind-replan --card <label>` (typed `REPLAN <label>`), after which it blocks only that die.
  `replan_required` blocks hunts (`Stage 4 [G]`, `./cimp hunt run --execute`), Stage 3
  lock/sync, Stage 5, and Stage 6; once `SUSPECT` is acknowledged, a proven post-abandon fresh cold `DSOV=1` capture on a
  new boot (`Stage 1 [R]` or `./cimp plan --card <card> --snap`) clears `replan_required` cleanly even if 0 rows changed
  (a plan locked before the `SUSPECT` ack is refused and nothing is cleared), while loading (`Stage 1 [L]`)
  an older or reformatted retired snapshot stays refused (showing a red `RETIRED SNAPSHOT` banner in the TUI) and the
  retired-SHA sidecars remain permanent. After the clear, every snapshot of the abandoned die that is not a proven cold
  capture recorded after the abandon (pre-burn snapshots, older plans' snapshots, copies under any label) stays refused;
  plan that die again from a fresh `Stage 1 [R]` / `./cimp plan --snap` capture.
  When a load cannot rewrite the permanent sidecar (another session holds the bench lock, an identity conflict, or a
  write error such as a full disk), `./cimp burnstate show` and the TUI activity log print a `WARNING` naming the cause,
  and burn, arm-check and pre-burn gates refuse until a load with the bench lock free writes it.

## cycle

`cimp cycle [--yes]` performs a verified cold power cycle of the bench from the CLI:

1. Prompts for exact uppercase (case-sensitive) `CYCLE` confirmation on an interactive TTY. `--yes` skips the
   prompt and is **owner-only** (never run, script, or suggest `cimp cycle --yes` as an agent; the non-TTY refusal says
   so and never offers `--yes`). Before the prompt, `cimp cycle` refuses if the controller bench lock is held, because a
   burn or hunt is live in another session (answer GO or STOP there; never cycle mid-burn). A second session's burn or
   verify refused with `another burn is live in another session (pid N)` means the same: do not cycle, verify or
   ABANDON while that burn runs.
2. Acquires the controller `bench.lock` and checks that neither `/run/lock/vfi-burn.lock` nor `/run/lock/vfi-pico.lock`
   is held on the bench.
3. Reads the bench `/proc/sys/kernel/random/boot_id`, runs `tools/runner/cycle.sh` with the profile's generated
   `bench.conf` (`offwait` accepts `0..600` in config while `cycle.sh` enforces a `45s` post-burn floor, `45..600s`), and
   reads `boot_id` again once the bench returns.
4. Only when `cycle.sh` exits 0 and `boot_id` actually changed from both the pre-cycle boot and any recorded armed boot
   does it clear `armed_boot_id` and write the verified cold-cycle receipt into `bench-burnstate.json` (removing any
   legacy `*-burnstate.json` files) **while preserving `verify_required`, `suspect`, and `replan_required`**. If burnstate was
   corrupt or a legacy armed burn lacked `verify_required`, `cycle` records `verify_required: unknown` so the post-burn
   gate stays closed. Run `./cimp burn verify --card <label> --capture` (or Stage 7 `[V]`) afterward to clear
   `verify_required`. Otherwise `cimp cycle` leaves `bench-burnstate.json` unchanged and exits 1.

## burnstate

`cimp burnstate` inspects `bench-burnstate.json` and exposes the owner-only interactive TTY escape hatches when a
post-burn gate cannot clear through normal cold verification:

- `cimp burnstate show`: read-only view of `bench-burnstate.json` (`burnstate_format: 2`, `bench_id` /
  `<bench_dir>/bench_id` anchor, cached physical NICs, `armed_boot_id`, `verify_required`, `suspect`, `replan_required`,
  retired sidecars, extended-state markers, and the last verified cold-cycle receipt). Even when an identity conflict or
  unidentified legacy owed record is active, `burnstate show` prints the owed state across conflicting/related and
  unidentified files, listing unidentified records by the same profile-aware rule the gates enforce. It prints a
  `WARNING` when legacy `ep-*` / `host-*` / `ipmi-*` mirror files reappear (an older build wrote this bench state,
  which is unsupported).
- `cimp burnstate clear-verify --card <label>` (CLI alias: `cimp burn resolve --card <label>`; **owner-only**,
  interactive TTY; also Stage 7 `[A]` in `cimp start`): escape hatch when cold capture verify cannot succeed or the card
  has been swapped out. Prerequisite: the bench must be unarmed and cold-cycled since the burn; the cold `[V]` /
  `cimp burn verify --capture` attempt prerequisite (`DSOV=1` on the new boot, returning `rc 1`, `3`, or `5`) is tracked
  **per owed verify entry** whenever that entry has a recorded burned plan/snapshot pair (including `"pending"`; only
  corrupt records with no recorded burned pair allow immediate abandon after `[C]` / `./cimp cycle`). The confirmation
  screen displays that entry's own verify metadata, and abandoning clears stale top-level `last_verify_*` fields so
  remaining entries cannot inherit another entry's verify attempt. Prompts for exact unstripped **`ABANDON <label>`**
  (`ABANDON ` plus the exact card label, with no leading or trailing spaces), appends a mode-0600 entry to
  `~/.config/cimp/profiles/<name>/burnstate-journal.jsonl`, replaces that `verify_required` entry with a persisted
  **`suspect`** record, and records **`replan_required`** plus permanent mode-0600 retirement sidecars
  (`retired-id-<sha>.json`, `retired-mac-<sha>.json`, or `<profile_dir>/burnstate.retired.json` outside
  `*-burnstate.json`) carrying snapshot `die_id_sha256` (renaming a card label cannot bypass replan). `replan_required`
  blocks hunts (`Stage 4 [G]`, `./cimp hunt run --execute`), Stage 3 lock/sync, Stage 5, and Stage 6; a proven
  post-abandon fresh cold `DSOV=1` capture on a new boot (`Stage 1 [R]` or `./cimp plan --card <card> --snap`) clears
  `replan_required` cleanly even if 0 rows changed, while Stage 1 `[L]` of older or reformatted retired snapshots stays
  refused with a red `RETIRED SNAPSHOT` banner.
- `cimp burnstate ack-suspect --card <label>` (**owner-only**, interactive TTY; also Stage 7 `[U]`/`[S]` in
  `cimp start`): clears a persisted **`suspect`** record (persisted when `verify_required` clears after a faulted burn
  with `rc` other than `0`, `2`, or `6`, including `3`, `255`, signals, `"pending"`, or `"unknown"`, or when an owed
  verify is abandoned via `ABANDON`) after owner review. Requires exact unstripped **`SUSPECT`** and appends a mode-0600
  entry to `burnstate-journal.jsonl`.
- `cimp burnstate ack-media --card <label>` (**owner-only**, interactive TTY; also Stage 7 `[K]` in `cimp start`):
  clears a persisted **`media_functional_owed`** record (persisted when cold verify returns `rc 7` or `rc 8`) after the
  owner confirms functional NVDEC / NVJPG / OFA decode tests passed on the bench. Requires an unarmed bench with no
  active `verify_required` for that card, prompts for exact unstripped **`MEDIA OK <label>`** (`tcflush` before read),
  and appends a mode-0600 entry to `burnstate-journal.jsonl`.
- `cimp burnstate bind-replan --card <label>` (**owner-only**, interactive TTY, CLI only): for a legacy die-less
  `replan_required` of exactly that card label, shows the entry and the latest fresh cold `DSOV=1` capture of that label
  taken on a new boot after the abandon, and binds the entry to that capture's die. Requires exact unstripped
  **`REPLAN <label>`** and appends a mode-0600 `replan_bound` entry to `burnstate-journal.jsonl`. Confirm only when that
  capture is the abandoned card itself; a plan from the capture then clears the entry the normal way. An entry that
  recorded no card label binds under the label you give only once no labeled die-less entry is active (bind the
  labeled ones first); several unlabeled entries bind one at a time, oldest abandon first (the prompt shows which); a clean cold verify of another die under the same label never drops a bound entry.
- `cimp burnstate rebind --profile <p>` (**owner-only**, interactive TTY): rebinds a profile's canonical bench identity
  after intentional bench hardware or MAC changes, or absorbs unidentified legacy owed records under the bench lock,
  stamping them with the bench's present NICs (read over SSH, read-only; the cached NICs are used when the bench is
  unreachable). It does not merge two profiles of one bench: that is fixed in `cimp config` (one profile per bench).
  Prompts for exact unstripped **`REBIND <profile>`** (`REBIND ` plus the exact profile name, with no leading or trailing
  spaces), appends a mode-0600 entry to `burnstate-journal.jsonl`, unions `armed`, `verify_required`, `suspect`,
  `replan_required`, `media_functional_owed`, `partial_pending`, and retired/media-owed sidecars so no active gate is
  dropped, and exits non-zero with a clear reason if refused (for example on disjoint physical NIC MACs or an unresolved
  `config.json` profile conflict).

Every profile must configure `bench_mac` / `wol_mac` (or explicit `bench_id`) as an expectation verified against the
bench's live permanent physical NIC set (`/sys/class/net/<if>/device` with `addr_assign_type == 0`, bond slave
`perm_hwaddr`, or `ip -o link` `permaddr` / `ethtool -P` for OS-set/cloned MACs, preferring non-USB NICs; cached NICs
are used only for hung/offline cold IPMI cycling) with no endpoint/IP/DNS inference.
`./cimp config --init-bench-id` (TTY-only, typed `INIT BENCH <id>`, refused while armed/owed or on empty NICs/ID-only
anchor/conflict, journals `init_bench_id`) writes a physical-NIC-bound `<bench_dir>/bench_id`, and
`./cimp config --reanchor-bench-id` (owner-only TTY recovery, typed `REANCHOR <profile>` or, after a NIC replacement,
`REPLACE NICS <profile>`, journals `reanchor_bench_id`) rewrites a missing, garbled, or ID-only anchor, or moves it to a
replaced NIC set, on an armed/owing bench without clearing burnstate. Unidentified legacy
owed records and extended-branch state (`media_functional_owed`, `partial_pending`, `media-owed-*.json`,
`burnstate.media-owed.json`) both fail closed. Do **not** drive current (`burnstate_format: 2`) burnstate files with
older checkouts (older checkouts read only the first entry and ignore `replan_required`), and `load_burnstate` fails
closed on unknown future `burnstate_format` versions.

Agents may run `./cimp burnstate show`, but must **never** run, script, or suggest `clear-verify`, `cimp burn resolve`,
`ack-suspect`, `ack-media`, `bind-replan`, `rebind`, `--init-bench-id`, or `--reanchor-bench-id`.

## mem

`cimp mem` delegates to [`tools/cimp/cimp_mem.py`](../tools/cimp/cimp_mem.py), providing three integrated HBM tools
(also reachable in `./cimp start` Stage 2 / Stage 7 via `[M] HBM Repair`):

1. **Offline triage & page-retirement planner (`./cimp mem ...`):** delegates to
   [`tools/mem/badblk_plan.py`](../tools/mem/badblk_plan.py) (`docs/HBM_BAD_BLOCKS.md`). Parses `memtest_vulkan` and
   `cuda_memtest` error logs (or explicit `--addr` hex offsets), classifies fixed single-bit vs clustered vs scattered
   errors, maps `HBM_DIAG` logical offsets to physical 64 KiB PMA pages, compares card-bound baseline receipts, and
   exports private (`0600`) per-card retirement kits (up to 512 x 64 KiB pages / 32 MiB GA100 cap).
2. **SHA-256-pinned `memtest_vulkan` runner & IFTTT loop (`./cimp mem run`):** delegates to
   [`tools/mem/mem_runner.py`](../tools/mem/mem_runner.py). Verifies the pinned `memtest_vulkan` v0.5.0 Linux x86-64
   ELF SHA-256 (`eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760`, 846,136 bytes; `--fetch` downloads
   and atomically caches into `~/.cache/cimp/memtest_vulkan/`). Supports `--local`, `--host user@host`, `--mock-log`
   offline replay, and guarded bench `--temp-driver` mode:
   - Across all live execution modes (`--local`, `--host`, and `--temp-driver`), acquires canonical
     `/run/lock/vfi-burn.lock` then `/run/lock/vfi-pico.lock` (`O_NOFOLLOW | O_CLOEXEC`, `0600`) and verifies the
     pinned `memtest_vulkan` binary SHA-256 and exact byte size before starting the worker (unless `--allow-unpinned`).
   - Under `--temp-driver`, additionally enforces cold-boot `DSOV == 1` and `EN_SW == 0` (or, on 10 GB `0x20F1`/`0x2082`
    cards only, permanent RIR-unlocked `DSOV == 0` proven on silicon via rows 0 and 1 bit 5 with `EN_SW == 0` and an
    idle fuse engine; 8 GB dies keep `DSOV == 1` strict), checks kernel `/proc/cmdline` `module_blacklist=` before any
    sysfs or taint change, checks the live canonical
     16-hex die-ID against `--snapshot`, refuses pre-loaded `nvidia` without `--allow-loaded-nvidia`, and fails
     closed (`ok=false`, non-zero exit, preserved `0600` `.failed-restore-evidence.json`, no verified receipt) if
     driver restoration fails or is missing.
   - Auto-generates a private headless Vulkan ICD (`vk_egl_icd.json` with `libEGL_nvidia.so.0` and
     `api_version: "1.4.351"`) when `--vk-dir` (or `<driver_dir>/../vk*`) is present, and creates missing
     `/dev/nvidiactl`, `/dev/nvidia0`, `/dev/nvidia-modeset`, and `/dev/nvidia-uvm` device nodes under `--temp-driver`.
   - Streams `memtest_vulkan` progress live (unbuffered stderr with an explicit 30-second soak notice before the first
     iteration summary prints) inside a dedicated PTY process group with multi-GPU `Bus=0xBB:DD` target selection and
     post-run BDF/UUID/capacity identity reconciliation (refusing conflicting or unattributed multi-GPU evidence).
     Accepts the `memtest_vulkan` v0.5.0 pass banner (`Standard 5-minute test PASSed!`, exit `72`) or `--duration`
     timeout cleanly via `Ctrl+C` (`0x03`) -> 2s grace -> `os.killpg(pgid, SIGTERM)` -> 3s grace -> `SIGKILL`.
   - Pressing `Ctrl+C` during a live `--temp-driver` run cancels the remote `memtest_vulkan` process cleanly, drains
     open `/dev/nvidia*` handles before unbinding, wakes PCI runtime PM as needed, and restores `pci-stub`.
   - Stock `0x20C2` CMP 170HX cards do not expose A100 Hardware Row Remapper fields in `nvidia-smi -q`
     (`Remapped Rows` reports `N/A`), so `cimp mem run` accepts complete post-test volatile ECC counters alongside
     unbroken `dmesg` Xid coverage to emit `UNLOCK_READY_RETEST_80GB`; converted native `0x20B5` A100 cards require full
     Hardware Row Remapper fields (`Pending=No`, `Failure=No`) alongside 80 GiB telemetry for `VERIFIED_CLEAN_80GB`.
   - Live 80 GiB `nvidia-smi` detection automatically overrides a stale pre-burn 64 GiB snapshot in the HBM header, while
     unlockable stock 64 GiB snapshots display `VRAM:64->80GiB` in Stage 2 `[M]`.
   - Keeps application pass status separate from `device_health` (target-attributed kernel Xids, volatile uncorrectable
     ECC, and remapped rows), saves a card-bound private (`0600`) receipt (`--save-receipt`), and emits a structured
     IFTTT Next-Step verdict:
     - `UNLOCK_READY_RETEST_80GB`: clean verified 64 GiB baseline with affirmative CMP 170HX device evidence (`DevId=0x20C2` or corroborated unlockable snapshot) plus complete post-test `nvidia-smi -q` and confirmed `dmesg` telemetry; proceed to 80 GiB / native A100 unlock and re-test on 80 GiB.
     - `VERIFIED_CLEAN_80GB`: clean verified 80 GiB pass with 0 errors, confirmed pass banner, post-test `nvidia-smi -q` telemetry, and confirmed kernel `dmesg` Xid coverage. Non-`--temp-driver` runs require a durable `gpu_uuid` match before attaching `card_identity.die_id_sha256` from `--snapshot` (otherwise the snapshot is labeled separately in `snapshot_context` as uncorroborated).
     - `RESET_TO_ACTIVATE_HW_REMAP`: clean pass with GA100 Hardware Row Remapper `Pending: Yes` (correctable or uncorrectable) or target `Xid 63`; reset or cold-boot the GPU once so the on-die spare row activates, then re-run to confirm `Pending: No`.
     - `DEVICE_HEALTH_FAULT`: serious device fault recorded during the run (fatal target Xid such as Xid 79/48/94/95, or volatile uncorrectable ECC > 0); clearance withheld even if application output passed.
     - `CAPACITY_UNVERIFIED`: clean pass where active VRAM capacity could not be verified from telemetry, workload header, snapshot topology, or `--vram-gib`; hardware-change and clearance recommendations withheld.
     - `VERIFIED_CLEAN`: clean pass on verified non-80 GiB geometry where 64->80 GiB CMP unlock does not apply (e.g. 40 GiB A100, 48 GiB 10 GB CMP, or a 64 GiB card already at its non-defective FBP ceiling) with healthy device telemetry.
     - `HEALTH_EVIDENCE_INCOMPLETE`: application test passed, but affirmative `nvidia-smi -q` device-health telemetry or an unbroken kernel `dmesg` capture window is missing/incomplete; production clearance withheld.
     - `RESTORE_FAILED` / `WORKER_FAILED`: `--temp-driver` host driver restoration failed/unconfirmed or `memtest_vulkan` exited non-zero without a confirmed pass; diagnostic evidence preserved without marking success or writing a verified receipt, and preserved across receipt save/reopen.
     - `RETIRE_64K_PAGES`: localized fault (`<= 512` x 64 KiB pages); retire pages in software or self-heal via native
       A100 HW ECC + Row Remapper.
     - `ITERATE_CAPTURE`: incomplete capture, missing pass banner, or failed `HBM_DIAG` mapping.
     - `FBP_FUSE_LAST_RESORT`: exceeds 512-page limit, scattered faults, `remap_failure=Yes`, or target `Xid 64`; inspect
       `cimp mem topo` before considering any FBP-disable fuse.
3. **Read-only GA100 HBM stack topology decoder (`./cimp mem topo [SNAPSHOT | --snapshot SNAPSHOT]`):** delegates to
   [`tools/mem/hbm_topo.py`](../tools/mem/hbm_topo.py). Maps `FBP_DISABLE`, `FBP_DEFECTIVE`, `FBPA_DISABLE`
   (`FBP_R_820368`), `FBPA_DEFECTIVE`, `FBIO_DISABLE`, `FBIO_DEFECTIVE`, `ROP_L2_DISABLE`, and `ROP_L2_DEFECTIVE` onto
   the 6 physical GA100 HBM2e stack sites (`Site 0..5`, 2 FBPs = 16 GiB per site, 12 FBPs = 96 GiB physical),
   classifying each FBP and stack (`ACTIVE`, `DEFECTIVE`, `HARVESTED_UNLOCKABLE`, `PARTIAL_STACK`) with ASCII die
   layout and `--json` output. Works from any `vfi_snap.py` JSON snapshot or explicit `--fbp-disable`/`--fbp-defective`
   hex masks.

```sh
./cimp mem run --temp-driver --card <label> --snapshot cold.json --save-receipt hbm.json
./cimp mem run --mock-log memtest.log --mock-nsmi nsmi.txt --mock-dmesg dmesg.log --json
./cimp mem topo cold.json
./cimp mem plan memtest.log --diag-log hbm_diag.log --vram-gib 80 --export-dir ./kit --gpu-uuid GPU-...
./cimp mem compare before.json after.json
./cimp mem diag-snippet
```

Offline replay supports `--mock-log`, `--mock-nsmi`, and `--mock-dmesg` together so saved runs can be re-evaluated
deterministically without hardware access.

![Stage 2 HBM 6-Stack Physical Topology](walkthrough/img/10-v22-features/10-v22-features-04-stage2-hbm-topo.png)

![Stage 2 memtest_vulkan v0.5.0 Live Pass and VERIFIED_CLEAN_80GB IFTTT](walkthrough/img/10-v22-features/10-v22-features-05-stage2-mem-run.png)

### Stage 2 `[M]` HBM Overlay Hotkeys

Inside `./cimp start` Stage 2 (or Stage 7), press `[M]` to open the HBM Memory Repair & Triage overlay:
- `[R]` RunMemtest: prompts for `bench` (`--temp-driver`, requiring typed `TEMP DRIVER`), `local`, or `user@host`,
  suspends curses to stream `cimp mem run`, auto-loads the saved `0600` receipt, and displays the color-coded IFTTT
  Next-Step banner.
- `[T]` Topo: decodes the active card snapshot (or prompted snapshot / `FBP_DIS/FBP_DEF` hex pair) into the read-only
  6-stack GA100 HBM2e physical layout view.
- `[L]` Log: load a `memtest_vulkan` or `cuda_memtest` log file for offline triage.
- `[A]` Addr: add an explicit failing hexadecimal offset or range (`0x...` or `START..END`).
- `[D]` Diag: attach one or more `HBM_DIAG` `dmesg` logs to map Vulkan buffer offsets to 64 KiB physical pages.
- `[O]` Open: open a saved private (`0600`) card-bound memory receipt JSON.
- `[W]` Save: atomically save the current card-bound triage report as a private (`0600`) receipt JSON.
- `[B]` Base: load a baseline receipt for side-by-side before/after comparison (`cimp mem compare`).
- `[S]` Snip: view the read-only `HBM_DIAG` kernel trace snippet (`cimp mem diag-snippet`).
- `[G]` 64/80G: toggle visible VRAM geometry (`64` vs `80` GiB) for bounds checking and cost reporting.
- `[P]` Phys: toggle whether explicit addresses/logs are already mapped physical HBM addresses (`--physical`).
- `[E]` Export: export a fail-closed private (`0700`/`0600`) per-card GA100 retirement kit + rollback checklist.
- `[C]` Clear: reset loaded logs, addresses, baseline, and overlay state.
- `[Esc]`: close the HBM overlay and return to the active stage.

### Stock CMP 170HX Software Page Retirement vs Native A100 Hardware Self-Healing

- On stock CMP 170HX (`0x20C2`), `OPT_ECC_EN` and `OPT_ROW_REMAPPER_EN` are fused off, so even a single weak HBM cell
  causes visible errors unless retired in software via `cimp mem` (64 KiB driver page retirement).
- After full native A100 conversion (`0x20B5` + `col_ecc` + `col_row_remap` + A100 VBIOS + InfoROM `EEN/ECC/RRL`),
  hardware SEC-DED ECC corrects single-bit errors live and the GA100 Hardware Row Remapper automatically logs repeated
  weak rows into the InfoROM RRL table (`Xid 63`, `Pending: Yes`) and swaps them out for on-die physical spare rows
  (up to 8 per bank across 640 banks) on the next GPU reset/cold boot, with zero driver patches, zero FBP fuse loss,
  and full 80 GiB capacity intact.
- Software page retirement via `cimp mem` is therefore intended for cards staying on CMP 170HX (no HW ECC or row
  remapper) or cards whose HBM bank has exhausted all 8 hardware spare rows; native A100 conversion + `memtest_vulkan`
  soak + 1 reset can permanently self-heal isolated weak rows in hardware.

## pico

`cimp pico` delegates to [`tools/cimp/cimp_pico.py`](../tools/cimp/cimp_pico.py) (`docs/PICO_FLASH.md`), providing
end-to-end fresh-Pico firmware verification (`status`, `list`, `verify-uf2`), safe BOOTSEL flashing (`flash`, via
`picotool load -v -x` or `RP2350` USB mass-storage fallback with live post-flash `v` banner verification),
HTTPS release fetching (`fetch`), reproducible from-source builds (`build`), and patched `ga100vfi` host setup
(`setup-host`). Also reachable from Stage 1 and Stage 4 in `./cimp start` via `[U]`.

## a100

`cimp a100` delegates to [`tools/cimp/cimp_a100.py`](../tools/cimp/cimp_a100.py), automating software-only conversion
from a stock CMP 170HX 8 GB (`0x20C2`) to a native A100 80GB PCIe (`0x20B5`):

- `cimp a100 fetch-kit`: download and SHA-256 verify the signed A100 ROM (`92.00.A0.00.03`), runtime OC payload,
  `nvflashk-k4`, and `nvflash` into `~/.config/cimp/a100-kit` (TUI equivalent: Stage 2 `[D]`).
- `cimp a100 remote-backup --snapshot cold.json [--card <label>]`: capture the card's stock CMP `.rom` and `.ifr` over
  SSH on the bench and pull verified `0600` backups + die-ID-bound `manifest.json` locally (TUI equivalent: Stage 2 `[K]`).
- `cimp a100 backup --bdf <BDF> [--snapshot cold.json]`: local-host SPI `.rom` + `.ifr` backup with SHA-256 manifest.
- `cimp a100 preflight --bdf <BDF> [--snapshot cold.json]`: verify 128 GiB 64-bit MMIO, ReBAR, driverless `0x0302`
  device class, ELF64 flasher, signed ROM, and die-ID-matched stock backups before flashing.
- `cimp a100 stage7-flash --bdf <BDF> [--auto-ecc | --enable-ecc]`: atomic single-lock Stage 7 `[F]` flow holding `/run/lock/vfi-burn.lock` (Stage 7 `[F]` uses `--auto-ecc` by default: enables `EEN=ON` when live BAR0 ECC fuses are active, and keeps `EEN=OFF` on `(1,1)` ECC-locked or non-ECC cards so A100 VBIOS still flashes cleanly without GSP Booter `0x57`; explicit `--enable-ecc` refuses without active ECC fuses; if `--auto-ecc` runs before a post-burn cold cycle latched `OPT_ECC_EN=1` or while on stock CMP subsystem, it safely patches `EEN=OFF` and prints the follow-up command to turn ECC on after cold-boot: `cimp a100 patch-inforom --bdf <BDF> --backup-dir <dir> --nvflash <nvflash> --enable-ecc`)
  continuously across runtime-PM / PCI memory-decode wake (`COMMAND=0x0002:0x0002`), InfoROM preflight, VBIOS flash
  (`--protectoff` + `nvflashk -6`), and live InfoROM patch + readback verification (live 10 GB `0x2082`/`0x20F1` runs require a full CiMP repo checkout with non-symlinked `tools/ten_gb`).
- `cimp a100 flash-vbios --bdf <BDF> [--dry-run]`: re-run preflight + ROM verification under `/run/lock/vfi-burn.lock`,
  execute `--protectoff`, and flash the signed A100 VBIOS via `nvflashk -6`. When running standalone CLI steps instead of
  `stage7-flash`, run `cimp a100 patch-inforom --bdf <BDF> --enable-ecc --preflight-only` before `flash-vbios`.
- `cimp a100 patch-inforom --bdf <BDF> [--auto-ecc | --enable-ecc] [--preflight-only]` (or offline `--input`/`--output`): pure-Python ROM
  v1.2 InfoROM parser/patcher waking PCI BAR0 decode, verifying SW-IFF and OTP rows 6/7 ECC fuses (refusing all-ones reads), and synchronizing `IMG`
  PCI device ID (`0x20C2 -> 0x20B5`) and `EEN`/`ECC` with post-toggle EEN verification and full readback verification (if `--auto-ecc` chose `EEN=OFF` before a post-burn cold cycle latched `OPT_ECC_EN=1`, cold-boot and run `patch-inforom --bdf <BDF> --backup-dir <dir> --nvflash <nvflash> --enable-ecc`; live 10 GB `0x2082`/`0x20F1` runs require a full CiMP repo checkout with non-symlinked `tools/ten_gb`).
- `cimp a100 oc-payload --payload <bin> [--spi-rom <rom>]`: inspect a `0x55AA` runtime OC payload against the signed SPI
  ROM and emit the `modprobe` snippet.
- `cimp a100 verify-live [--bdf <BDF>] [--gib 75] [--patterns 4] [--allow-ecc-disabled]`: verify a converted native A100 80GB/40GB/48GB PCIe under
  unmodified `nvidia-open` with `128 GiB` BAR1, PCIe Gen4, SM count, Xid checks, and a 300 GiB HBM2e ECC sweep (`--bdf`
  requires an exact PCI BDF `[DDDD:]BB:DD.F`; unrelated or non-BDF unreadable sibling lines are tolerated while any unreadable or
  warning line naming the target BDF fails, and auto-detect mode without `--bdf` refuses any unreadable row).
- `cimp a100 bridge-check --bdf <BDF> [--repair --yes]`: inspect upstream PCIe bridge MEM32/PREF64 windows and clamp
  `LnkCtl2` to Gen1 before `nvflashk` on unbooted Gen1 links (requires a full CiMP repo checkout).
- `cimp a100 blackbox (--rom <path> | --bdf <BDF>)`: decode InfoROM Blackbox objects (`BBX`/`DEM`/`OMS`/`EEN`/`ECC`/`RPR`/`IMG`;
  requires a full CiMP repo checkout).

## diag

`cimp diag` delegates to [`tools/cimp/cimp_diag.py`](../tools/cimp/cimp_diag.py) for post-unlock GA100 diagnostics across
both 8 GB (`0x20C2`/`0x20B5`) and 10 GB (`0x2082`/`0x20F1`) cards (see [`docs/TEN_GB.md`](TEN_GB.md)):

- `cimp diag sm-check (--bdf <BDF> | --gpu N | --all) [--iters 3] [--self-test] [--snapshot <snap.json>]`: builds and runs
  `tools/diag/sm_health_check.cu` across 100% of SMs and all 4 warp subpartitions (IMC, constant bank, SMEM, RegFile,
  INT32/FP32/FP64, FP16/BF16 WMMA), pinning by GPU UUID when `--bdf` is given, and maps failing `%smid`s to candidate `(GPC, TPC)` pairs when `--snapshot` is given.
- `cimp diag vram-stress (--bdf <BDF> | --gpu N) [--fraction 0.94] [--passes 2]`: full-VRAM multi-pattern and checked pinned H2D/D2H Copy Engine stress (`tools/diag/vram_stress.cu`), requiring explicit target selection.
- `cimp diag pramin --bdf <BDF> [--sweep-mib 64]`: driverless pure-C L2-evicting (`52..512 MiB`) BAR0 PRAMIN sweep (`tools/diag/pramin_probe.c`), enforcing `require_driverless` and `hardware_lock`.
- `cimp diag qualify [--gpu N | --bdf <BDF> | --all | --all-gpus] [--skip-vram] [--vram-fraction 0.94] [--idle-settle S] [--min-pcie-gen 3] [--min-pcie-width 4] [--allow-ecc-disabled] [--allow-partial-vram] [--allow-unverified-sm-count] [--snapshot <snap.json>] [--remediate --swiff-verified-receipt <json>]`: unified qualification gate
  filtering to GA100 devices by default including explicit `--gpu`/`--bdf` unless `--all-gpus` is passed (requires the NVIDIA driver loaded and `nvcc` on the target host; cannot run on a driverless `pci-stub` bench), isolating `sm_health_check` and `vram_stress` by GPU UUID + ordinal 0 + BDF verification and intersecting caller `CUDA_VISIBLE_DEVICES` across `sm-check --all`, `qualify --all`, and bare `qualify` (accepting numeric indices only when `CUDA_DEVICE_ORDER=PCI_BUS_ID` is set, otherwise requiring GPU UUIDs), applying fixed per-model `P8`/`P0` idle power limits (40 GB: P8 48/60 W, P0 52/60 W; 80 GB: P8 60/75 W, P0 68/75 W; CMP: P8 48/60 W, P0 info 55/75 W; no thermal inflation on fail limits; `--idle-settle S` waits until warm GPUs cool below 50 C and records core temperature alongside power), checking expected SM count/VRAM/PCIe link (`min` of observed pre/post/lspci speed and width, `LnkCap` gen/width comparison, degradation checks, `--min-pcie-gen` for Gen1/Gen2 risers or `diag_min_pcie_gen` in Stage 7 `[D]`, and `--min-pcie-width 16` for cap-modded cards), enforcing a 50 percent minimum VRAM coverage floor, capturing `dmesg` before SM testing (failing any new target Xid across wraps), failing closed on post-stress telemetry errors or native A100 ECC disabled, checking PCIe AER, and supporting live-ECID-bound SW-IFF-verified TPC-only FF remediation.
- `cimp diag blackbox (--rom <path> | --bdf <BDF>)`: read-only InfoROM Blackbox decoder.
- `cimp diag bridge --bdf <BDF> [--repair --yes | --restore-lnkctl2 [HEX] --yes]`: inspect, clamp (saving original `LnkCtl2`), or restore upstream PCIe bridge windows and `LnkCtl2` (permitting only the saved pre-clamp value or `LnkCap` max speed).

## 10g

`cimp 10g` delegates to [`tools/cimp/cimp_10g.py`](../tools/cimp/cimp_10g.py) for software-only 10 GB CMP 170HX (`0x2082`)
unlock, volatile diagnostic stack probing, strict-order burning, and two-pass A100-PCIE-40GB (`0x20F1`) conversion (full guide in
[`docs/TEN_GB.md`](TEN_GB.md)):

- `cimp 10g intake [--bdf <BDF>] [--live-peek]`: capture 512+8-row dump under `/run/lock/vfi-burn.lock`, decode RIR slots, `(1,1)` ECC lock, and 40/48 GiB HBM topology (blocked during a volatile-probe tainted boot, active burn-in-progress marker, or when live silicon SW-IFF registers are set).
- `cimp 10g probe48g screen` / `cimp 10g probe48g run --bdf <BDF> [--fbp-mask 0x000] [--execute]`: screen saved intakes or run
  zero-OTP diagnostic volatile SW-IFF + strict GPU-only FLR + fail-closed `STATUS_OPT_FBP`/`FBPA_NUM_ACTIVE` check + PRAMIN sweep (taints the host boot under `/var/lib/cimp/taint` until cold reboot).
- `cimp 10g rir open-plm|plan|burn`: software RIR DSOV unlock via `gpu_unlock.ko` using the lab-proven `ga100_rir.c` direct write
  (`FUSEADDR == 0`, blank RIR row 0 `0x00950015`, allow-listing `0x2082` only everywhere; locked end-to-end; sets host-global ECID hold on stray writes).
- `cimp 10g plan [--ecid <ECID>] [--48g] [--a100-40g --pass 1|2]`: build and independently verify a strict-order FF and single-bit
  column plan (two-pass A100-40GB flow with zero Pass-1 columns, Pass-2-only `ecc`/`row_remap`/`fp64`, `C2/39` bit 1 preserved,
  unmasking factory-defective FBPs disabled, pure-direction enable/disable ordering with mixed-direction plans refused).
- `cimp 10g tpc-matrix [--ecid <ECID>]`: interactive 8x8 `GPC x TPC` exclusion editor with defective cells locked.
- `cimp 10g burn --bdf <BDF> --plan <plan.json> [--yes-burn]`: dry-run or execute a live-rebuilt, simulator-verified 10 GB burn
  re-checking every policy gate from live silicon, sharing `/run/lock/vfi-burn.lock`, and persisting host-global ECID holds and crash journals under `/var/lib/cimp/`.
- `cimp 10g verify-cold --bdf <BDF> --plan <plan.json>`: cold-boot 512-row, native `OPT_*`, and column fuse verification (recording a host-global Pass-1 cold-verify receipt for Pass 2).
- `cimp 10g clear-hold --ecid <ECID> [--yes-clear-hold]`: inspect or explicitly clear an ECID partial-burn hold after journal review.
- `cimp 10g a100 preflight|bridge|flash|inforom`: A100-PCIE-40GB (`0x20F1` / `92.00.90.00.08`) preflight, bridge clamp/restore, BDF-verified
  `nvflashk` adapter indexing with zero-Falcon BAR0 `NV_PROM` backup, and fuse-derived InfoROM `IMG` + `EEN`/`ECC` updates (sharing `/run/lock/vfi-burn.lock`).

## media

`cimp media test` runs in-app GA100 hardware verification for unlocked media engines and HBM2e ECC:

```sh
./cimp media test --card <label> --groups all --host root@gpu-host
./cimp media test --card <label> --groups nvdec,nvjpg_ofa,ecc --temp-driver --snapshot postburn.json
```

- Exercises real hardware NVDEC (up to 5 concurrent decode streams across `h264`/`hevc`/`vp9`), NVJPG JPEG decode, OFA
  optical flow (`--skip-ofa` optional), and a multi-pattern HBM2e ECC sweep (`--ecc-gib`, `--ecc-patterns`).
- **Opt-in static `ffmpeg` fetch & staging:** When `nvdec` is requested and `ffmpeg` is absent on the target host
  (`PATH`, `/opt/cimp-tools/ffmpeg`, or `~/.config/cimp/tools/ffmpeg/ffmpeg`), interactive `cimp media test` and Stage 7
  TUI prompt `[y/N]` before downloading the newest static Linux x86_64 GPL `ffmpeg` build from GitHub
  (`BtbN/FFmpeg-Builds`, selected dynamically from and integrity-checked against the upstream `checksums.sha256` release
  manifest; override with `--ffmpeg-url` or `CIMP_FFMPEG_URL`, opt in non-interactively with `--fetch-ffmpeg`, or suppress
  prompting with `--no-fetch-ffmpeg` / `CIMP_NO_FETCH_FFMPEG=1`). Non-interactive runs without `--fetch-ffmpeg` do not
  download automatically and print the explicit `./cimp media fetch-ffmpeg [--push-bench | --push-host user@host]`
  command instead.
- **CMP firmware (`0x20C2` / `0x2082`) & older `nvidia-smi` support:** Automatically falls back to `nvidia-smi -q` when
  older `nvidia-smi` versions reject CSV `remapped_rows.*` query fields, accepts `N/A` A100 Row Remapper telemetry on
  CMP firmware (while keeping strict `No`/`0` enforcement on native A100 `0x20B5`/`0x20F1`/`0x20F5`), accepts `N/A` ECC
  mode on stock CMP firmware for `--groups media` or `--allow-ecc-disabled`, and cross-checks GA100 BAR0 hardware ECC
  registers (`NV_FUSE_FEATURE_READOUT` `0x823814` bit 16 and unicast `NV_PFB_FBPA_n_ECC_CONTROL` `0x900470 + n*0x4000`
  bit 0 across every live non-floorswept FBPA unit) whenever HW ECC reports `Enabled`, failing closed on CMP device IDs
  if BAR0 verification is unavailable. Note: `--temp-driver` supports `0x20C2`, `0x20B5`, `0x20F1`, and `0x20F5`; on
  `0x2082` (10 GB CMP), load the driver manually and run without `--temp-driver`.
- Writes private (`0600`) card-bound JSON receipts (`--save-receipt`) and supports `--local`, `--host`, `--mock-json`
  offline replay, and bench `--temp-driver` mode (cold-boot `DSOV=1` / `EN_SW=0` temporary `nvidia`/`nvidia-uvm` load
  with automatic `pci-stub` restoration).
- Reachable inside `./cimp start` Stage 7 via `[T]` TestMedia (requiring typed `TEMP DRIVER` on a `pci-stub` bench) and
  offered immediately after a `rc=7`/`rc=8` verify via `[Y] TestNow` / `[N] Later` before acknowledging with `[K]`
  (`MEDIA OK <label>`).
- **Mandatory native A100 ordering for `col_ecc` + `col_row_remap`:** Once `col_ecc` and `col_row_remap` are burned,
  complete `a100_devid` (`0x20B5`) plus signed A100 VBIOS flashing and InfoROM patching (`IMG` `0x20C2 -> 0x20B5`,
  `EEN`/`ECC`/`RRL` via Stage 7 `[F]` or `cimp a100`) and cold-boot **before** loading `nvidia.ko` for Media/ECC tests.
  Stock `0x20C2` CMP VBIOS/InfoROM lacks the A100 ECC/RRL tables expected when hardware ECC fuses are active.
- **Post-driver `RECONFIG_OVERRIDE` cold-cycle guard:** Loading `nvidia.ko` via `--temp-driver` writes GA100
  `RECONFIG_OVERRIDE[0..7]` (`0x820A40..0x820A5C`, shifting `TPC_STATUS`/SM counts) and stamps
  `/run/cimp-temp-driver-tainted.boot_id`. Both `bootrun.sh` (`NOCYCLE=auto`, forcing a cold cycle on
  `CYCLE:RECONFIG_OVERRIDE_DIRTY` or `CYCLE:TEMP_DRIVER_TAINTED`) and Stage 1 `[R]`/`[E]` (refusing dirty snapshots and
  directing you to press `[7]` then `[C]`) prevent a tainted boot from polluting a cold snapshot or glitch run.

## support-bundle

`cimp support-bundle` exports an atomic private (`0600`) redacted `.tar.gz` diagnostic archive with zero MAC addresses,
IP addresses, GPU serial numbers, hostnames, die IDs, or private keys:

```sh
./cimp support-bundle [--out ./cimp-support.tar.gz] [--logs DIR] [--max-logs 20] [--json]
```

Use it to share sanitized profile metadata, burnstate status, and recent scrubbed logs when filing an issue or asking
for review.

## telemetry

`cimp telemetry` manages strictly opt-in glitch physics telemetry (default OFF). On first interactive launch of
`./cimp start` (or `./cimp hunt run --execute`), CiMP asks once up front (`[y/N]`, default `N`) and stores your choice
in `~/.config/cimp/config.json` (mode `0600`). You can also toggle it anytime in Stage 2/4 `[X]` Advanced Options.
Setting `CIMP_TELEMETRY=0` or `DO_NOT_TRACK=1` blocks both automatic and manual (`./cimp telemetry send`) network sends.

```sh
./cimp telemetry status
./cimp telemetry on [--endpoint https://...]
./cimp telemetry off
./cimp telemetry preview <hunt-log-dir> [--json]
./cimp telemetry export <hunt-log-dir> --out ./telemetry.json
./cimp telemetry send <hunt-log-dir> [--dry-run] [--yes] [--force]
```

Payloads (`cimp-glitch-telemetry-v1`) include only strict schema-allowlisted glitch data: CiMP version/build/commit,
Pico firmware tag, a random per-install ID (not derived from hardware, used so repeat runs from the same install can be
grouped; submissions are pseudonymous rather than unlinkable), adaptive plan bounds, boot PMBus registers, boot
temperature, `d_card_mv`, per-shot parameters/outcomes, timing summary, and winning shot. Each log directory uses a
stable `run_id` and reuses its saved `telemetry-payload.json` so `preview` matches `send` and retries deduplicate
cleanly (`send` skips directories already marked sent unless `--force` is passed). Every payload passes client and
server strict schema allowlists plus a fail-closed privacy firewall blocking IPs, MACs, paths, credentials, GPU
serials, card labels, boot IDs, and die IDs.

## start (All-in-One Single-Screen Terminal UI)

`cimp start` (alias `cimp ui`) opens a single-screen 7-stage terminal console (`curses`, standard library Python only)
built on top of the guarded burner core (verified end-to-end on silicon across Green, Yellow, and Red native A100 tiers;
only a person at an interactive terminal can run burns, and `cimp hunt` never burns, `NO_ON_HOLD=1`).

### Launching, flags, terminal size, and navigation

```sh
./cimp start [--card <label>] [--snapshot <cold.json>] [--plan <plan.json>] \
             [--hunt-plan <hunt.json>] [--stage 1..7] [--summary]
```

| Flag | What it does |
|---|---|
| `--card <label>` | Optional explicit card label in the CiMP profile. When omitted, zero-flag `./cimp start` auto-selects your sole configured profile (or `default_profile`), starts with a neutral `card` placeholder when no card is configured, and auto-identifies the seated GPU by silicon Die ID (rows 8-15 SHA-256) on Stage 1 `[R]`/`[E]`/`[L]` or Stage 2 `[M]` live HBM run, switching cleanly to a matching registered card (clearing stale card state) or minting `die_<8hex>` for new silicon. (Note: read-only BAR0 reads in Stage 1 `[R]` / Stage 5 `[R]` leave volatile PCI memory decode `COMMAND 0x0002` enabled on the bench; this is harmless and resets on power cycle.) Explicit `--card` is respected with a note if seated silicon matches a different card label. |
| `--snapshot <cold.json>` | Pre-load an existing cold 512-row `vfi_snap.py --rows` (or `--rows --ext`) snapshot JSON. |
| `--plan <plan.json>` | Pre-load an existing checked burn plan JSON (startup restores core groups only; extended groups always start OFF). |
| `--hunt-plan <hunt.json>` | Custom hunt plan JSON for Stage 4 (overrides the built-in presets; see below). |
| `--stage 1..7` | Open directly at a specific stage (default `1`). |
| `--summary` (`--no-curses`) | Print a non-interactive text summary (all 9 fuse groups + live Green-tier plan preview) and exit. |

- **Terminal size:** use at least **`100x30`** (`120x40` recommended so both panes, briefs, and gate lines display
  cleanly); **`80x24`** is the hard minimum. Below 100 columns the right-hand preview and brief panes are omitted; use
  `--summary` on smaller or non-interactive terminals.
- **Navigation:** `[Backspace]` steps back one stage; `[1]`..`[7]` jumps directly to a stage (except in Stage 4, where
  `[1]`..`[6]` pick hunt presets and direct jumps to Stage 6 or 7 are blocked); `[?]` opens the interactive help
  overlay with keys, typed confirmation words, and file paths; `Up`/`Down` move cursors or scroll briefs; `[Q]` quits.
- **Typed confirmation words:** type the exact word prompted (typing anything else, pressing Esc, or pressing empty
  Enter cancels without changing bench state, except at `GO <row>` where typos re-prompt cleanly and `STOP` / `ABORT`
  / Ctrl-C aborts cleanly between rows). Inside `vfi_burn`, per-row `GO <row>` accepts case-insensitive spacing (for
  example `go 251` or `GO  251`), while **all other safety prompts** (`BURN`, `ABANDON`, `SUSPECT`, `REBIND`,
  `REPLAN`, `INIT BENCH`, `REANCHOR`, `REPLACE NICS`, `MEDIA OK`, `ACCEPT UNTESTED`, `I RAN THE SWEEP`, `POWERON`, `UPDATE`, `HUNT`,
  `DISCARD HOLD`, `ARM-CHECK`, `BURN ALL`, `TEMP DRIVER`, `A100`, `OVERRIDE`, `CYCLE`, `QUIT`) are matched
  **exact and unstripped uppercase** (no leading or trailing spaces), except Stage 3 `SYNC` / `SKIP` and the `[Q]`
  running-hunt `D` / `S` / `C` choice, which are **case-insensitive**. The interactive `[?]` help overlay lists the
  active TUI confirmation words (`POWERON`, `SYS_PIPE/...`, `A100`, `OVERRIDE`, `UPDATE`, `SYNC` / `SKIP`, `HUNT`,
  `DISCARD HOLD`, `ARM-CHECK`, `BURN ALL`, `BURN <n>`, `GO <row>`, `TEMP DRIVER`, `CYCLE`, `ABANDON <label>`,
  `SUSPECT`, `MEDIA OK <label>`, `QUIT`):

| Confirmation word | Case rule | Where prompted | Plain-English meaning |
|---|---|---|---|
| `POWERON` | Exact uppercase | Stage 1 `[P]` | Send IPMI chassis power ON to boot the bench. |
| `SYS_PIPE` / `NVDEC` / `NVJPG_OFA` | Exact unstripped uppercase | `cimp plan --interactive` only (the TUI Stage 2 `[Space]` / `[Y]` need no typed word) | Confirm opting into an extended group on the CLI planner. |
| `A100` | Exact unstripped uppercase | Stage 2 `[R]` (when Red is already unlocked) | Select pending items from the Red A100 conversion preset (skipping fuses already at target or ineligible on silicon). |
| `OVERRIDE` | Exact unstripped uppercase | Stage 2 `[Space]` (on a group already at target) | Override the already-at-target guard if you deliberately need to re-select a fuse group. |
| `UPDATE` | Exact unstripped uppercase | Stage 2 `[Enter]` | Confirm updating the registered card's profile identity (`gpc` / `smc`) when the loaded snapshot differs (backs up any existing plan file first; not prompted when Stage 7 `[U]` directly loads a verified partial post-burn snapshot). |
| `SYNC` / `SKIP` | Case-insensitive | Stage 3 `[Enter]` (when unsynced) | `SYNC` locks and copies the plan and cold snapshot to the bench with SHA-256 verification before entering Stage 4; `SKIP` opens Stage 4 view-only without syncing (hunting stays refused until you press `[S]` in Stage 3). |
| `HUNT` | Exact uppercase | Stage 4 `[G]` | Launch the selected goldilocks hunt (`NO_ON_HOLD=1`, never burns). |
| `DISCARD HOLD` | Exact uppercase | Stage 1 `[P]`, Stage 4 `[G]`, Stage 7 `[C]` (active hold) | Explicitly drop the currently held goldilocks frame to power on, launch a new hunt, or cold-cycle the bench. |
| `ARM-CHECK` | Exact uppercase | Stage 5 `[A]` | Run non-destructive volatile arming on the bench (`vfi_burn.py arm-check`); writes no fuses, but uses up the held window and requires a cold cycle afterward. |
| `BURN ALL` | Exact unstripped uppercase | Stage 6 `[A]` BurnAll (Green, Yellow, Red, or Combined plans) | Confirm continuous burn of all locked column writes and FF rows without per-row `GO <row>` prompts (still requires one `BURN <n>` inside `vfi_burn`; `--yes` remains forbidden for Yellow and Red). |
| `BURN <n>` | Exact uppercase | Stage 6 `[B]` / `[A]` / `[X]` or `cimp burn run` | Confirm starting the fuse burn of `<n>` records (where `<n>` is the record count printed on screen). |
| `GO <row>` | Case-insensitive spacing (`go <row>` / `GO  <row>`) | Stage 6 `[B]` / `[X]` or `cimp burn run --step` | Confirm programming the single fuse row `<row>` printed on screen (the actual fuse row number, for example `GO 251`, not the 1-based list index; typos re-prompt, `STOP`/`ABORT` stops cleanly). |
| `NO-STEP` | Exact unstripped uppercase | CLI `cimp burn run --no-step` (owner-only; TUI uses Stage 6 `[A]` `BURN ALL` instead) | Confirm skipping per-row `GO <row>` prompts so all remaining column writes and FF rows program back-to-back after `BURN <n>` (allowed for Green, Yellow, Red, and Combined plans; `--yes` stays forbidden for Yellow/Red). |
| `TEMP DRIVER` | Exact unstripped uppercase | Stage 7 `[T]` TestMedia on bench | Confirm cold-boot (`DSOV=1`, `EN_SW=0`) temporary `nvidia`/`nvidia-uvm` load on a `pci-stub` bench with automatic `pci-stub` restoration on exit. |
| `COMPLETE-PARTIAL` | Exact unstripped uppercase | CLI `cimp burn run --complete-partial` only (owner-only; never in TUI) | Confirm programming remaining 1 bits into a half-programmed fuse row (unproven on a card; requires locally verified `--partial-journal`). |
| `CYCLE` | Exact uppercase | Stage 7 `[C]` or `cimp cycle` | Confirm a cold power-off and power-on via `cycle.sh` (`45s` post-burn `offwait` floor), verifying `boot_id` changed before clearing `armed_boot_id` in `bench-burnstate.json` while preserving `verify_required`, `suspect`, `replan_required`, and `media_functional_owed`. Refused when `partial_pending` is active. |
| `FORCE CYCLE PARTIAL <card>` | Exact unstripped uppercase `FORCE CYCLE PARTIAL ` + card label | Stage 7 `[C]` or `cimp cycle` when `partial_pending` is active (owner-only; interactive TTY; `--yes` refused) | Explicit owner override to cold power-cycle while a half-taken / partial fuse row is pending (cold boot permanently applies the partial record); logs `force_cycle_partial` to `burnstate-journal.jsonl` and clears `partial_pending` only once `boot_id` changes. |
| `INIT BENCH <id>` | Exact unstripped uppercase `INIT BENCH ` + bench_id | CLI `cimp config --init-bench-id` only (interactive TTY) | Confirm writing `<bench_dir>/bench_id` bound to the bench's live permanent physical NIC MACs and pinning `bench_id` in the profile; logs `init_bench_id` to `burnstate-journal.jsonl` (refused while armed/owed or on empty NICs/ID-only anchor/conflict; cancelled init never saves a `--set bench_id` from the same command). |
| `REANCHOR <profile>` | Exact unstripped uppercase `REANCHOR ` + profile name | CLI `cimp config --reanchor-bench-id` only (owner-only; interactive TTY) | Recover a missing, garbled, or ID-only `<bench_dir>/bench_id` on an armed or owing bench after verifying live physical NICs against configured/cached MACs (refuses disjoint NICs); logs `reanchor_bench_id` and preserves all armed and verify-owed state untouched. |
| `REPLACE NICS <profile>` | Exact unstripped uppercase `REPLACE NICS ` + profile name | CLI `cimp config --reanchor-bench-id` only (owner-only; interactive TTY), asked instead of `REANCHOR` when the recorded NIC set diverges from the live one | Move the anchor to a replaced NIC set (see "NIC replacement"); logs `reanchor_bench_id` with `nic_replacement` and preserves all armed and verify-owed state. |
| `ABANDON <label>` | Exact unstripped uppercase `ABANDON ` + card label | Stage 7 `[A]`, `cimp burnstate clear-verify --card <label>`, or `cimp burn resolve --card <label>` (owner-only) | Requires unarmed bench cold-cycled since the burn plus one cold `[V]`/`--capture` verify attempt on the new boot (`DSOV=1`, `rc 1`/`3`/`5`) tracked per owed verify entry whenever that entry has a recorded burned pair (including `"pending"`; only corrupt records with no burned pair allow immediate abandon after `[C]`); clears stale top-level `last_verify_*` fields, writes a mode-0600 entry to `burnstate-journal.jsonl`, persists `suspect`, and sets `replan_required` plus permanent sidecars (`retired-id-*.json`, `retired-mac-*.json`, or `burnstate.retired.json`) carrying `die_id_sha256` (clears only on a fresh post-abandon cold `DSOV=1` capture on a new boot, even if 0 rows changed). |
| `SUSPECT` | Exact unstripped uppercase | Stage 7 `[U]` / `[S]` or `cimp burnstate ack-suspect --card <label>` (owner-only) | Acknowledge a persisted `suspect` record (persisted when `verify_required` clears after a faulted burn with `rc` other than `0`, `2`, or `6`, including `3`, `255`, signals, `"pending"`, or `"unknown"`, or when an owed verify is abandoned via `ABANDON`) once reviewed by the owner; logs to `burnstate-journal.jsonl` and unlocks hunting, arm-checking, burning, or Stage 7 `[U]` partial reload (prompted on `[U]` only if the burn faulted and has not already been acknowledged via `[S]` or `ack-suspect`). |
| `MEDIA OK <label>` | Exact unstripped uppercase `MEDIA OK ` + card label | Stage 7 `[K]` or `cimp burnstate ack-media --card <label>` (owner-only) | Acknowledge that bench functional NVDEC / NVJPG / OFA decode tests passed after a `rc 7` or `rc 8` cold verify; clears matching `die_id_sha256` `media_functional_owed` entries in burnstate and `media-owed-*.json` sidecars and writes a mode-0600 entry to `burnstate-journal.jsonl`. |
| `ACCEPT UNTESTED <label>` | Exact unstripped uppercase | `tools/burn/media_sweep.py --owner-attest` run by hand (owner-only; the TUI Stage 2 `[Space]` / `[Y]` write the same record with no typed phrase) | Owner accepts enabling the media engines untested (they cannot be tested before burning on an 8 GB card); writes the card-bound `ga100-media-sweep-v1` record (logged to `media-sweep-attestations.jsonl`). The real check is the post-burn decode test and `MEDIA OK`. |
| `I RAN THE SWEEP <label>` | Exact unstripped uppercase | `tools/burn/media_sweep.py --log` (owner-only) | Owner TTY confirmation when recording a structured probe log in Mode A (logged to `media-sweep-attestations.jsonl`; not automated hardware proof). |
| `REPLAN <label>` | Exact unstripped uppercase `REPLAN ` + card label | CLI `cimp burnstate bind-replan --card <label>` only (owner-only; interactive TTY) | Bind a legacy die-less `replan_required` of exactly that card label to the die of its latest fresh cold `DSOV=1` capture taken on a new boot after the abandon, so it blocks only that die; writes a mode-0600 `replan_bound` entry to `burnstate-journal.jsonl`. A fresh capture alone never clears a die-less entry. |
| `REBIND <profile>` | Exact unstripped uppercase `REBIND ` + profile name | CLI `cimp burnstate rebind --profile <p>` only (owner-only; interactive TTY) | Rebind a profile's canonical bench identity or absorb unidentified legacy owed records under bench lock; writes a mode-0600 entry to `burnstate-journal.jsonl`, unions `armed`, `verify_required`, `suspect`, `replan_required`, `media_functional_owed`, `partial_pending`, and sidecars, and exits non-zero when refused. |
| `QUIT` | Exact unstripped uppercase | `[Q]` (when a hold, armed boot, owed `verify_required`, or active burn is present) | Exit the terminal UI without changing bench state (the active hold or `bench-burnstate.json` markers stay preserved). When a hunt is actively running, `[Q]` instead prompts for `D` / `S` / `C` (case-insensitive). |

### Stage-by-stage walkthrough

1. **Stage 1: Welcome & bench check**
   - Keys: `[T]` run read-only bench checks (`config --test`), `[F]` MAC-pinned DHCP lookup (`bench_mac` +
     `HostKeyAlias`, always `StrictHostKeyChecking=yes`), `[U]` open the Pico firmware verify/flash overlay (`cimp pico`),
     `[W]` check the repo for newer CiMP builds and optionally pull via `git pull --ff-only`, `[P]` send IPMI power ON (requires typed `POWERON`, or
     `DISCARD HOLD` if a hold is active), `[R]` capture a standard cold 512-row snapshot (`vfi_snap.py --rows`, core
     Green default without `--ext`; auto-identifies the seated GPU by silicon Die ID when `--card` was not forced,
     refuses dirty post-`nvidia.ko` `RECONFIG_OVERRIDE` boots by quarantining `.dirty-post-driver` and instructing you
     to press `[7]` then `[C]` to cold-cycle first, and a fresh post-abandon cold `DSOV=1` capture on a new boot clears
     `replan_required` even if 0 rows changed), `[E]` capture an extended cold 512-row snapshot (`vfi_snap.py --rows --ext`
     with all 12 MIG/Media/NVLink registers, subject to the same Die-ID auto-identification and `RECONFIG_OVERRIDE` cold-cycle guard), `[L]` load an existing local snapshot JSON (`[R]`, `[E]`, and `[L]` are all refused
     while a cold verify is owed; loading a retired post-abandon snapshot is refused with a red `RETIRED SNAPSHOT`
     banner), `[0]` switch seamlessly to the 6-stage 10 GB Software AIO TUI (`tools/cimp/cimp_10g_ui.py`; auto-detected on local 10 GB benches or after Stage 1 `[T]` bench check when `0x2082`/`0x20F1` is seated, with `[8]` switching back; refused while an 8 GB hunt is active), `[O]` toggle opt-in live temperature polling (off by default; automatically turns OFF when entering
     `HOLD` and is refused while a `HOLD` is up or while the controller is armed because it takes
     `/run/lock/vfi-pico.lock` and would contend with `[R]`/`[E]`/`[A]`/`[B]`; turning it ON in any stage first runs
     the same bench identity, live physical-NIC and armed/owed gate as `[R]`, so it is refused until Stage 7 `[C]`, and
     `[V]` after a burn, and every refresh rechecks the local state and turns it OFF with the reason), `[Enter]` move
     to Stage 2 once a snapshot is loaded.
   ![Stage 1 Zero-Flag Auto-Profile and Silicon Die-ID Auto-Identification](walkthrough/img/10-v22-features/10-v22-features-03-stage1-auto-id.png)

2. **Stage 2: Card X-Ray & interactive fuse checkboxes**
   - Decodes all 9 fuse groups read-only from the card's 512-row FF replay across three sections:
     - **Green Core (default ON)**: Compute/SM (`compute`), 80 GB Memory (`memory`), PCIe Gen3/Gen4 (`pcie`). Pressing
       `[A]` selects only these Core 3 groups and clears any opt-in extended selections.
     - **Green Opt-in (default OFF; separate post-Green pass)**: MIG/SYS_PIPE (`sys_pipe`), NVDEC Video Decode 5x
       (`nvdec`), NVJPG + OFA Media Pair (`nvjpg_ofa`). Startup never auto-enables extended groups from an existing
       plan. Extended groups cannot be mixed with core Green groups and require a completed cold-verified Green burn
       plus a Stage 1 `[E]` (`--ext`) cold snapshot. `[Space]` on an opt-in group turns it ON directly (no typed
       group word, no file path, no mask). For `nvdec` or `nvjpg_ofa` CiMP uses the media record
       `<snapshot-stem>-media-sweep.json` next to the loaded snapshot (validated against this snapshot's die ID and
       sha256; its keep-off masks apply). If there is none yet, selecting the row writes it (keep-off masks 0, every
       engine on; `media_sweep.py --owner-attest --selected`, journaled with `via: stage2-select`). There is no typed
       phrase: selecting the row is the acceptance, and the engines are checked after the burn (Stage 7 `[V]` rc 7,
       a decode test, then `[K]` `MEDIA OK <card>`).
       To keep specific engines off, make the record yourself with `tools/burn/media_sweep.py --owner-attest
       --nvdec-mask <m> --nvjpg-ofa <0|1> --out <snapshot-stem>-media-sweep.json` before toggling; the TUI then uses it.
     - **All Yellow in one step (`[Y]`)**: on a Green-complete card with a fresh Stage 1 `[E]` (`--ext`) read, `[Y]`
       turns on all three opt-in groups (MIG/SYS_PIPE, NVDEC, NVJPG+OFA) together and turns the Core 3 groups off. If no
       media record exists next to the loaded snapshot, CiMP writes one for that snapshot (keep-off masks 0: every
       engine enabled; no typed phrase) as `<snapshot-stem>-media-sweep.json` (mode 0600) next to the snapshot,
       validated like any other sweep file. If a valid record already exists there it is reused (its masks apply).
       Agents never select Yellow groups for the owner.
     - **Red Opt-in (unlocked via `[R]`)**: Speed Selects (`speed_select`), 4-SM RECONFIG (`reconfig`), FP64/ECC/Row-Remap one-shot columns (`col_fp64`, `col_ecc`, `col_row_remap`), NVLink (`nvlink`), OpenGL (`col_opengl`), and final-step A100 PCIe DevID (`a100_devid`). **Red Locked**: A100 `MAGIC_D` (`a100_magic`).
   - Keys: `[Up/Down]` move cursor, `[Space]` toggle a Green/Yellow/unlocked-Red group (already-at-target groups prompt
     `OVERRIDE`), `[A]` select Core 3 Green groups, `[Y]` turn on all three Yellow groups (Green-complete card, `--ext`
     read), `[R]` unlock the Red tier after Green completes (press `[R]` again and type `A100` to select pending Red A100
     conversion groups), `[X]` open the Advanced Options drawer for CLI overrides (for example `--devid-target`), `[D]` Kit (fetch and SHA-256 verify the A100 kit via `cimp a100 fetch-kit`, shown when Red is unlocked), `[K]` Backup
     (back up stock CMP VBIOS + InfoROM over SSH via `cimp a100 remote-backup`, shown when Red is unlocked), `[M]` open the interactive HBM
     Memory Repair & Triage overlay (`cimp mem`), `[Backspace]` back to Stage 1, `[Enter]` save the checked plan locally
     and advance to Stage 3.
   - Pressing `[Enter]` saves a backup of any existing plan file before updating it, and asks for confirmation before
     changing a registered card's identity.
3. **Stage 3: Plan lock, required bench sync & pre-hunt brief**
   - Keys: `[L]` lock and cross-check the plan locally (Python `ffcheck` + Node, validating any opted-in extended
     groups, `--media-sweep`, and `media_keep_off`), `[S]` lock locally **and sync the plan and cold snapshot to the
     bench with SHA-256 verification** (plan re-lock is refused while a cold verify is owed), `[Up/Down]` scroll the
     brief, `[Backspace]` back to Stage 2, `[Enter]` advance to Stage 4, `[5]` jump to Hold Gate.
   - **Bench sync (`[S]`) is required before hunting:** Stage 4 refuses to launch a hunt until the remote plan and
     snapshot files on the bench match the local SHA-256 sums. Press `[S]` whenever a plan is created or updated.
   - Writes mode-0600 `verify-brief-<card>-prehunt.txt` and `.json` (zero die IDs, home paths and IPs scrubbed) for
     review by the person at the bench and/or a second reviewer (human or LLM) before glitching.
4. **Stage 4: Live Goldilocks auto-hunt dashboard**
   - Keys: `[1]`..`[6]` select a preset (`1` Adaptive Turbo: Thompson 3D + Slow + Push3, `2` Slow Single-Dip `375 mV`,
     `3` Community Train `400..350 mV`, `4` Init-Phase Scan `s1 -47..-97`, `5` Push3 Overlap `381 mV`, `6` Watch Active
     Run read-only dashboard), `[A]` cycle Adaptive Turbo SubMode (`turbo`, `trough`, `fast3d`, `slow`, `overlap`),
     `[X]` open the Advanced Options drawer (`fast-shot`, `--on-poison continue`, `POISON_RESET`, shot cap), `[U]` open
     the PicoFW verify/flash overlay (`cimp pico`), `[G]` launch the selected hunt (requires typed `HUNT`, or
     `DISCARD HOLD` if a hold is already active), `[T]` toggle `PROBE-OFF` (default) vs `PROBE-ON / TRACE` (calibration
     only), `[O]` toggle opt-in live temperature (off by default, never polled while shooting, automatically turns OFF
     when entering `HOLD`, and refused while a `HOLD` is up or while the controller is armed because it takes
     `/run/lock/vfi-pico.lock` and would contend with `[R]`/`[A]`/`[B]`),
     `[P]`/`[K]` write the run's `STOP` file for a clean stop after the current boot, `[V]`/`[Enter]` open Stage 5 Hold
     Gate (refused on non-burnable CRC `0x44` or GFW stall holds), `[Backspace]` back to Stage 3.
   - Every hunt runs in its own session (`stdin=DEVNULL`, `NO_ON_HOLD=1`), shows the live `0x55`/`0x57`/`0x44`/`0x00`
     and `DSOV` compass and fan cue, and auto-advances to Stage 5 **only** on a live-session `^>>> GOLDILOCKS HELD`
     (never on CRC `0x44` or a stall hold).
5. **Stage 5: Hold re-verification, arm-check & pre-burn brief**
   - Keys: `[R]` probe live `vfi_burn.py status` (`window: open`), verify clean git tree (refusing uncommitted edits in
     `CLEAN_TREE_PATHS` or non-git checkouts), record `git rev-parse HEAD`, verify bench tool and plan/snapshot SHA-256
     sums (deriving `--allow-group` and `media_keep_off` only from groups checked in Stage 2 and present in the locked
     plan), and write mode-0600 `verify-brief-<card>-preburn.txt`/`.json` (die IDs omitted; home paths and IPs scrubbed)
     for review by the person and/or a second reviewer; `[Up/Down]` scroll the brief; `[C]` confirm operator sign-off
     bound to the exact SHA-256 of the brief file on disk; `[A]` run `arm-check` (requires typed `ARM-CHECK`); `[O]`
     toggle live temp (automatically turns OFF when entering `HOLD` and is refused while a `HOLD` is up or while the
     controller is armed because it takes `/run/lock/vfi-pico.lock` and would contend with `[R]`/`[A]`/`[B]`);
     `[B]`/`[Enter]` advance to Stage 6 once all
     gates and `[C]` sign-off pass;
     `[Backspace]` back to Stage 4.
   - **Warning on `[A]` (`arm-check`):** `arm-check` is **not** a zero-cost dry run. It performs volatile arming on the
     controller and **USES UP THE HOLD** (recording `bench-burnstate.json`). Stage 6 stays locked after `[A]` until you
     run a `boot_id`-confirmed cold power cycle (Stage 7 `[C]`) and hunt a new hold.
6. **Stage 6: Interactive terminal burn**
   - Keys: `[B]` launch full step-by-step interactive burn (`cimp burn run --step`), `[A]` BurnAll continuous burn
     (works for Green, Yellow, Red, and Combined 1-shot plans; requires typed `BURN ALL`, then a single `BURN <n>`
     inside `vfi_burn` without per-row `GO <row>` prompts; `--yes` stays forbidden for Yellow and Red), `[X]` burn only the next record
     (`--test-row-only`; burning the remaining rows afterward requires a cold cycle and a new hold), `[Enter]` move to
     Stage 7, `[5]`/`[Backspace]` back to Stage 5.
   - Flushes queued terminal input, suspends curses, and hands the real TTY directly to `cimp burn run --step`
     (forwarding `--allow-group`, `--media-keep-off-*`, and `--media-sweep` only for extended groups checked in Stage 2,
     present in the locked plan, and present in the confirmed Pre-Burn Brief) under
     `stty quit undef susp undef; exec 9>>/run/lock/vfi-pico.lock; flock -n -E 75 9; printf ... | sha256sum -c --status - || exit 73; exec ...`
     (keeping Ctrl-C routed to `vfi_burn`'s Guard; never `--yes`).
   - At the burner prompts, type **`BURN <n>`** (where `<n>` is the record count shown), and **`GO <row>`** per record (using the fuse row
     number printed on screen, for example `GO 251`, not the 1-based list index). At `GO <row>`, typos re-prompt cleanly
     without aborting; type `STOP`, `ABORT`, or press Ctrl-C to stop cleanly between rows.
   ![Stage 6 BurnAll Green Core Confirmation Modal](walkthrough/img/10-v22-features/10-v22-features-06-stage6-burnall.png)

   - **Calm recovery on `rc=2` (aborted/interrupted) or `rc=6` (partial burn):** pressing Ctrl-C or typing `STOP`
     between rows stops cleanly without a hardware fault. Do **not** reboot casually, press Stage 5 `[R]`, start a new
     hunt, or delete `bench-burnstate.json`. Go directly to **Stage 7 `[C]`** (cold power cycle), then **Stage 7 `[V]`**
     (cold post-burn verify) to confirm exactly which rows landed on silicon. If only part of the plan burned, use
     Stage 7 `[U]` to reload the verified cold post-burn snapshot into Stage 2 so the planner generates a clean plan for
     the remaining rows.
7. **Stage 7: Cold cycle, verification receipt & partial-burn reload**
   - Keys: `[C]` run `tools/runner/cycle.sh` (`45s` post-burn `offwait` floor; requires typed `CYCLE`, or
     `DISCARD HOLD` if dropping an active hold) to perform a cold power-off and power-on into the default glitch boot
     entry (which must not load a GPU driver; no manual park is needed, and do **not** press Ctrl-C during `cycle.sh`).
     Confirms `/proc/sys/kernel/random/boot_id` changed before clearing `armed_boot_id` while preserving
     `verify_required` (recording `verify_required: unknown` if burnstate was corrupt or a legacy armed burn had no
     `verify_required`) and any `suspect` record.
   - `[V]` capture a fresh cold 512-row post-burn snapshot under `<profile_dir>/plans/`
     (`<card>-postburn-<stamp>.json`; automatically passing `--ext` when the plan includes extended groups and omitting
     `--ext` for core-only plans) and run `cimp burn verify --capture` (defaults to the burned plan and snapshot paths
     recorded in `verify_required` and refuses mismatched files; if the local burned plan or snapshot was deleted or
     overwritten, `[V]` still captures the cold boot, records the failed `rc=1` verify attempt for that entry so
     `ABANDON` is not dead-ended, and notes the bench copy under `plan_remote`, default `/opt/vfi/plans/<card>`, as a
     recovery source, not `/opt/vfi/burn` or `<bench_dir>/burn-<pin8>` which hold tools only; after a TUI restart on an
     extended plan, Stage 7 `[V]` automatically forwards `--allow-group` from the burned/locked plan and resolves or
     prompts for `--media-sweep`; rejects any after-snapshot still at `DSOV=0`, verifies target registers and rows,
     checks that `fuseplan_export.js` returns `noop` for completed groups with `--allow-postburn-snap-sha`, and clears
     `verify_required` on a matching `rc 0`, `6`, `7`, or `8` cold verify with a new `boot_id`, persisting
     `media_functional_owed` on `rc 7`/`8` and a `suspect` record if the prior burn `rc` was not in `0`/`2`/`6`).
     - When `nvdec` or `nvjpg_ofa` is in the plan and all cold registers match targets, `vfi_burn verify` returns exit
       code `7` (`RC_MEDIA_UNVERIFIED`), persists `media_functional_owed`, and Stage 7 displays **`[REGISTERS AT TARGET;
       ENGINES NOT VERIFIED]`** (never `COMPLETE`, and `[U]` is explicitly refused because all rows are already at
       target): run functional NVDEC / NVJPG / OFA media decode tests after cold boot, then press **`[K]` AckMedia**
       (typing exact `MEDIA OK <label>`).
     - When a partial burn touched media bits (`nvdec_disable`, `nvjpg_ofa_bit146`, or `nvjpg_ofa_bit371`),
       `vfi_burn verify` returns exit code `8` (`RC_MEDIA_PARTIAL_UNVERIFIED`), persists `media_functional_owed`, and
       Stage 7 displays **`[PARTIAL; MEDIA ENGINES NOT VERIFIED]`** (or **`[PARTIAL AFTER FAULT ...; MEDIA ENGINES NOT
       VERIFIED]`** if the prior burn faulted or `suspect` is active): never `COMPLETE`, and **`[U]` is explicitly
       refused** (no Green-only resume after a partial media burn). Run functional media tests, press **`[K]` AckMedia**
       (`MEDIA OK <label>`), and load the verified post-burn snapshot in Stage 1 `[L]` to plan remaining media rows in a
       separate extended pass with a verified sweep.
     - After a successful `[K]`, the receipt reads `[REGISTERS AT TARGET; MEDIA ACKNOWLEDGED (MEDIA OK <label>)]` and
       NEXT says the media were acknowledged; the `[K]` key disappears.
     - The right pane (COLD VERIFY OUTPUT) starts with a line such as `0000:05:00.0 driver=None verdict: under/stock
       (DSOV=1)`. That verdict describes the boot: a normal un-glitched cold boot, which is what a verify needs. It says
       nothing about whether the unlock took. The result is the left-pane receipt (`[COMPLETE] ALL TARGETS VERIFIED`,
       `[PARTIAL ...]`, ...) and the `fuseplan no-op check: OK` line.
     - On a restart while a verify is owed, Stage 1 labels the loaded snapshot `LAST VERIFIED (before the unverified
       burn)` and hides `next row`: rows burned since are not in it until `[V]` runs.
   - `[A]` also retires the plan and its cold snapshot permanently (`RETIRED SNAPSHOT`, `replan_required`): after
     `SUSPECT`, cold cycle (`[C]`) and take a fresh Stage 1 `[R]` read on the new boot to make a new plan. A read on the
     same boot as the abandon does not count; Stage 1, NEXT and the plan lock say so. A refused Stage 1 `[L]` of a
     retired snapshot shows `REFUSED (RETIRED): <file>` and Enter does not open Stage 2.
   - `[A]` (owner-only; CLI equivalent `cimp burnstate clear-verify --card <label>` or `cimp burn resolve --card <label>`)
     requires the bench to be unarmed and cold-cycled since the burn; the cold `[V]` capture attempt prerequisite on the
     new boot (`DSOV=1`, returning `rc 1`, `3`, or `5`) is tracked **per owed verify entry** whenever that entry has a
     recorded burned pair (including `"pending"`; only corrupt records with no recorded burned pair allow immediate
     abandon after `[C]`). Type exact unstripped `ABANDON <label>` to clear that `verify_required` entry, append a
     mode-0600 entry to `burnstate-journal.jsonl`, persist a `suspect` record, and record `replan_required` plus the
     permanent mode-0600 sidecars (`retired-id-<sha>.json`, `retired-mac-<sha>.json`, or `<profile_dir>/burnstate.retired.json`) carrying `die_id_sha256` (`replan_required`
     blocks Stage 3 lock/sync, Stage 4 `[G]` / `./cimp hunt run --execute`, Stage 5, and Stage 6 until cleared by a
     proven post-abandon fresh cold `DSOV=1` capture via Stage 1 `[R]` or `./cimp plan --card <card> --snap` on a new
     boot, even if 0 rows changed; Stage 1 `[L]` of older or reformatted retired files stays refused with a red
     `RETIRED SNAPSHOT` banner).
   - `[S]` (owner-only) acknowledge a persisted `suspect` record (persisted when `verify_required` clears after a
     faulted burn with `rc` other than `0`, `2`, or `6`, including `3`, `255`, signals, `"pending"`, or `"unknown"`, or
     when an owed verify is abandoned via `ABANDON`) by typing exact unstripped `SUSPECT` (logged to
     `burnstate-journal.jsonl`).
   - `[F]` FlashA100 (shown when `10de:20b5` recovery mode is detected after burning `a100_devid`): runs A100 preflight,
     flashes the signed A100 VBIOS (`nvflashk -6`), and patches InfoROM (`IMG` PCI device ID + `EEN`/`ECC`) with full
     readback verification; follow with `[C]` ColdCycle and `[V]` Verify.
   - `[T]` TestMedia (CLI equivalent `cimp media test`): run in-app GA100 NVDEC / NVJPG / OFA decode and HBM2e ECC sweep
     tests (saving a `0600` receipt; also offered right after verify via `[Y] TestNow` / `[N] Later`; requires typed
     `TEMP DRIVER` when temporarily loading `nvidia` on a cold-boot `pci-stub` bench).
   - `[K]` (owner-only; CLI equivalent `cimp burnstate ack-media --card <label>`) acknowledge a persisted
     `media_functional_owed` record (persisted when cold verify returns `rc 7` or `rc 8`) after bench functional NVDEC /
     NVJPG / OFA decode tests pass, by typing exact unstripped `MEDIA OK <label>` (logged to `burnstate-journal.jsonl`).
   - `[U]` after a verified core partial burn (`rc=6` only; refused while a cold verify or `media_functional_owed` is
     owed, and **explicitly refused on both `rc=7` and `rc=8`**), directly loads the verified post-burn snapshot into
     Stage 2 and updates the remaining plan (no `UPDATE` prompt), requiring exact unstripped `SUSPECT` confirmation only
     if the burn faulted and has not already been acknowledged via `[S]` or `cimp burnstate ack-suspect`.
   - `[M]` open the interactive HBM Memory Repair & Triage overlay (`cimp mem`).
   - `[D]` run **Diag** (`cimp diag qualify --skip-vram` on the configured bench host or local host: SM/BF16 silicon health, per-model idle leakage check, PCIe AER, and ECC/Xid). Requires the NVIDIA driver loaded and `nvcc` on the target host (a standard driverless `pci-stub` glitch bench cannot run CUDA diagnostics; boot with the NVIDIA driver loaded or run `cimp diag qualify` on the target host). Automatically reuses the persisted verified post-burn `DSOV=1` snapshot across TUI restarts (and omits `--snapshot` whenever no verified snapshot exists or a verify, suspect, replan, or newer unverified burn is pending).

### Picking a hunt preset and `--hunt-plan`

Ask the bench owner for the card's hunt history or existing hunt plan before choosing a Stage 4 mode:

- **Stock card (`SM now=70`):** try `[1]` (`adaptive` Turbo; press `[A]` for submodes `turbo`/`trough`/`fast3d`/`slow`/`overlap`)
  or `[3]` (`train`, capped at 100 to 200 shots) first, then follow the search order in
  [`docs/SWEET_SPOT.md`](SWEET_SPOT.md) (`readmap`, `[4]` `init`, `[2]` `slow`, and `[5]` push3 `overlap`).
- **Already-burned card (`SM now > 70`, for example remaining rows or GEN23):** use `[1]` (`adaptive`) or `[2]` (`slow`
  single-dip), or pass a tuned custom hunt plan via `--hunt-plan`.
- **Custom `--hunt-plan` example:**

  ```sh
  ./cimp hunt slow --v 381,375,368,362,356 --s1-from -55 --s1-to -55 --reps 3 \
        --continue-sent0 --poison-reset --out /path/to/card-slow.json
  ./cimp start --card <label> --hunt-plan /path/to/card-slow.json
  ```

  Stage 4 displays the custom plan name and passes it directly to `cimp hunt run --execute`.
- **TRACE and the NVVDD probe (`[T]`):** keep `[T]` at `PROBE-OFF` (default) for production hunts, and take the NVVDD
  probe lead physically off the card while glitching (an attached lead shifted one card's crash threshold by 30 to
  70 mV). Use `PROBE-ON / TRACE` only for short calibration runs to measure trough offset; TRACE requires debug Pico
  firmware (`fw=lab-psr1-push3-debug`) and an attached NVVDD lead. If a custom `--hunt-plan` enables `TRACE=1`, Stage 4
  refuses to launch until you toggle `[T]` to `PROBE-ON`.

### Files, logs, and `bench-burnstate.json`

| Path | What it holds |
|---|---|
| `<log_dir>/aio-<mode>-<stamp>/` | Per-hunt run directory created by Stage 4 (`run.log`, `boot-NN.log`, `boot-NN.out`, generated `hunt-plan-<mode>.json`, `cimp-ui-launcher.out`, and `STOP`). |
| `<plan_dir>/verify-brief-<card>-prehunt.txt` / `.json` | Mode-0600 pre-hunt verification brief (zero die IDs; home paths and IPs scrubbed). |
| `<plan_dir>/verify-brief-<card>-preburn.txt` / `.json` | Mode-0600 pre-burn verification brief written by Stage 5 `[R]` (zero die IDs; home paths and IPs scrubbed). |
| `<profile_dir>/plans/<card>-cold-<stamp>.json` | Mode-0600 cold 512-row snapshot captured by Stage 1 `[R]` or `cimp plan --snap` (`<card>-cold-ext-<stamp>.json` for Stage 1 `[E]`; both CLI and TUI save captured snapshots under `<profile_dir>/plans/`). Keep private. |
| `<profile_dir>/plans/<card>-postburn-<stamp>.json` (TUI) or `<stamp>-<card>-post-burn.json` (CLI `vfi_snap`) | Mode-0600 cold 512-row post-burn snapshot captured by Stage 7 `[V]` or `cimp burn verify --capture` after a fuse burn (embeds an ISO-8601 UTC `utc` field). |
| `~/.config/cimp/profiles/<name>/bench-burnstate.json` | Mode-0600 durable gate file (`burnstate_format: 2`; `armed_boot_id`, `verify_required`, `suspect`, `replan_required`, `media_functional_owed`, `partial_pending`, cold-cycle receipt), verified against the bench's live permanent physical NICs (`/sys/class/net/<if>/device` and `addr_assign_type == 0`, preferring non-USB NICs; cached NICs used only for offline/hung cold IPMI `[C]`) with no endpoint/IP/DNS inference. Every profile must set `bench_mac` / `wol_mac` or `bench_id`; multi-NIC profile splits, cloned images, ID-only anchors, and unidentified legacy owed records fail closed. Do **not** drive current files with older checkouts (they read only the first entry and ignore `replan_required`); `load_burnstate` fails closed on unknown future `burnstate_format` versions. **Never delete this file manually** (and redirecting `CIMP_CONFIG`, `CIMP_BENCH_STATE_DIR`, or `XDG_CONFIG_HOME` does not reset hardware state or burnstate gates). Stage 7 `[C]` / `./cimp cycle` clears `armed_boot_id` while preserving `verify_required`, `suspect`, `replan_required`, and `media_functional_owed` (and refuses normal `CYCLE` while `partial_pending` is set, requiring `FORCE CYCLE PARTIAL <card>`); clear `verify_required` via Stage 7 `[V]` / `./cimp burn verify --capture` (or owner-only Stage 7 `[A]` / `./cimp burnstate clear-verify --card <label>` / `./cimp burn resolve`), acknowledge `suspect` via Stage 7 `[U]`/`[S]` or `./cimp burnstate ack-suspect --card <label>`, acknowledge `media_functional_owed` via Stage 7 `[K]` or `./cimp burnstate ack-media --card <label>` (`MEDIA OK <label>`), clear `replan_required` only via a proven post-abandon fresh cold `DSOV=1` capture on a new boot after `SUSPECT` is acknowledged (a die-less legacy entry first needs owner-only `./cimp burnstate bind-replan --card <label>`), rebind changed bench identity via owner-only `./cimp burnstate rebind --profile <p>`, and recover a missing or garbled anchor on an armed bench via owner-only `./cimp --profile <p> config --reanchor-bench-id`. |
| `<bench_state_dir>/retired-id-<sha>.json`, `retired-mac-<sha>.json`, `<profile_dir>/burnstate.retired.json` | Mode-0600 permanent retirement sidecars carrying snapshot `die_id_sha256` and canonical SHA-256 (outside the legacy `*-burnstate.json` glob so older builds never unlink them; a pre-existing profile-local `retired-burnstate.json` is migrated on first load and renamed to `retired-burnstate.json.migrated`). Populated on unverified `ABANDON` so abandoned plans/snapshots cannot be reused even after renaming a card label; Stage 1 `[L]` shows a red `RETIRED SNAPSHOT` banner. |
| `<bench_state_dir>/media-owed-id-<sha>.json`, `media-owed-mac-<sha>.json`, `<profile_dir>/burnstate.media-owed.json` | Mode-0600 extended-state sidecars persisting `die_id_sha256`-keyed `media_functional_owed` and `partial_pending` outside `*-burnstate.json` globs; unioned on every `load_burnstate`. Older builds can still overwrite the `<bench_state_dir>` copies with a plain burnstate record (no `media_functional_owed` / `partial_pending`), so the profile-local `burnstate.media-owed.json` is the durable copy; never drive format-2 state with an older checkout. An unreadable or unsupported-format media-owed or retired sidecar of this bench refuses every gate until a cold cycle (Stage 7 `[C]` / `./cimp cycle`): under the bench lock it renames the file to `<name>.corrupt-<utc>` (mode 0600, kept, journaled as `quarantine_sidecar`) and records conservative owed state in its place (a corrupt `verify_required`, plus a die-less `media_functional_owed` for a media-owed sidecar that clears only with `MEDIA OK <card>`, or an abandoned-verify `suspect` plus a die-less `replan_required` for a retired sidecar). A bad shared sidecar whose name is not keyed to this bench is never quarantined: the cycle refuses and names it. |
| `~/.config/cimp/profiles/<name>/burnstate-journal.jsonl` | Mode-0600 append-only audit log of `init_bench_id` (`INIT BENCH <id>`), `reanchor_bench_id` (`REANCHOR <profile>` or `REPLACE NICS <profile>`), `force_cycle_partial` (`FORCE CYCLE PARTIAL <card>`), `clear-verify` (`ABANDON <label>`), `ack-suspect` (`SUSPECT`), `ack-media` (`MEDIA OK <label>`), `bind-replan` (`replan_bound`, `REPLAN <label>`), `replan_cleared`, and `rebind` (`REBIND <profile>`) actions. |

### Quitting, detaching, Ctrl-C, and `STOP`

- Pressing `[Q]` with no hunt active exits the TUI cleanly, except it requires exact unstripped `QUIT` while
  `verify_required` is owed, a hold is active, the bench is armed, or a burn is active.
- Pressing `[Q]` (or Ctrl-C) while a hunt is running requires typing the full word `DETACH` (leaves the hunt running
  in its own session) or `STOP` (writes `<run_dir>/STOP` so the hunter finishes the current boot cleanly and exits);
  pressing Esc, empty Enter, or any other text cancels so stray keypresses cannot abort a hunt.
- If you detach or exit via Ctrl-C while a hunt is running, the hunt keeps running in the background and holds the
  controller bench lock. Stop it cleanly with `touch <run_dir>/STOP` (never delete the lock file), or monitor it with
  `./cimp watch` or Stage 4 mode `[6]` Watch.
- During Stage 6 (`cimp burn run --step`), Ctrl-C goes directly to `vfi_burn`'s Guard to stop cleanly between rows.
  During Stage 7 `[C]` (`cycle.sh`), do **not** press Ctrl-C while the bench is power-cycling.

## For agents

```sh
export CIMP_BENCH_HOST=bench.example.lan CIMP_WOL_MAC=00:00:5e:dd:ee:ff CIMP_LOG_DIR=/srv/hunt-logs
./cimp config --yes --set card=x --set card.x.tag="card X" --set card.x.gpc=0x00000023 \
      --set "card.x.smc=SM now=70 ceiling=110"
./cimp config --json             # masked; read it back
./cimp config --test             # exit 1 on any failed check
./cimp watch --log               # one line per change, easy to read in a loop
```

The stop rules in `docs/AUTONOMOUS_AGENT.md` apply unchanged: stop and report on any hold, latch or outcome you do not
know, and leave every burn decision to people.

## Single-Pane Observer v2 (`./cimp observe`)

Run `./cimp observe` with zero flags on the controller machine holding your logs and profile state (it auto-resolves
your sole configured profile or `default_profile` `log_dir` and private profile directory, or pass `--logs`,
`--profile`, `--profile-dir`, and `--run-prefix` explicitly). The server is strictly read-only with zero bench SSH
connections, zero external CDN requests, and automatic redaction of credentials, GPU serials, MACs, private paths, and
raw boot IDs. It binds to `127.0.0.1:8766` loopback by default (override `--host` only if needed; for remote viewing
prefer `ssh -N -L 8766:localhost:8766 WORKSTATION` and open `http://localhost:8766`). Polling automatically pauses while
the browser tab is hidden and refreshes immediately when you return.

![Single-Pane Observer v2 Desktop Overview](walkthrough/img/10-v22-features/10-v22-features-01-observer-overview.png)

### What Single-Pane Observer v2 displays

- **Header identity strip & safety pills:** active card label, short die ID, PCI BDF, product name, SM / VRAM geometry,
  active run duration, and live safety pills (`HOLD`, `ARMED`, `VERIFY_OWED`, `MEDIA_OWED`, `SUSPECT`, `COLD_CYCLED`,
  `CLEAN`, or `NO_BENCH_STATE` when profile burnstate is absent).
- **7-stage bench workflow stepper:** tracks Stages 1 through 7 (`Setup`, `Inspect & HBM`, `Fuse Plan`, `Glitch Hunt`,
  `Hold & Review`, `Fuse Burn`, `Cold Verify & Media`). Stage 7 turns `DONE` only when affirmative post-burn cold
  verification (`DSOV=1`, `rc=0`) and same-card Media/ECC evidence corroborate the active silicon identity.
- **Glitch hunt & shots bay:** live shot count, shots/sec, holds, poisons, reboots, best rail trough mV, `d_card`,
  latest temperature, shot mode badge (`fast-shot` vs `standard`, warm-start voltage vs cold search), dual-axis SVG
  rail-trough & thermal trace sparkline, and scrollable shot ledger.
- **Fuse plan, burn progress & silicon geometry:** live completion bar across IFF and column ops, tier-colored group
  chips, row state table, and post-burn cold snapshot geometry (`Active SMs`, `VRAM / FBPs`, `GPCs active`, `DSOV /
  EN_SW`, `GFW / FB_LMR`, `DEVID / SYS_PIPE`).
- **Stage 7 Media & ECC receipt + HBM (`cimp mem`) & IFTTT:** displays 5x NVDEC, NVJPG, OFA, and HBM2e ECC sweep
  bandwidth/errors/Xids/driver-restore status alongside the card-bound HBM receipt (`VERIFIED_CLEAN_80GB`,
  `UNLOCK_READY_RETEST_80GB`, `RESET_TO_ACTIVATE_HW_REMAP`, etc.) and GA100 Hardware Row Remapper telemetry
  (`C / U / Pend`). Cross-card or uncorroborated receipts are strictly withheld from granting HBM clearance.
- **Unified activity timeline:** merges shots, fuse burns, burnstate transitions, power cycles, and Media/HBM receipts
  with one-click category filters (`All`, `Shots`, `Burn`, `Power/Boot`, `Mem/Media`, `AI`).
- **Collapsible Boot & Power Cycle Inspector:** preserves full boot-cycle evidence drilldown (`boot-NN.out` taking
  precedence over runner logs), distinct counts for shutdown requests, BMC power-off confirmations, and consecutive boot
  ID changes, monotonic request-to-power-on and SSH-readiness timings, cycle cause breakdowns, and optional local-model
  report review (`--model MODEL_ID`, `--model-url`, `--reports`). `--json` dumps the full telemetry snapshot offline
  with no HTTP server or model required.

![Single-Pane Observer v2 Verification and Boot Cycle Inspector](walkthrough/img/10-v22-features/10-v22-features-02-observer-verify.png)


## Build Number & Repo Update Checker (`./cimp version`, `./cimp update`)

The CiMP terminal UI (`./cimp start`) displays the local version, build number (git commit count), and short
commit SHA in the top-right corner of the header bar (for example `v2.2.0 b249 (abc1234)`). On startup, it runs
a non-blocking background check against the configured git remote (or the public GitHub repository if no remote
is configured).

- If a newer commit exists on the tracked branch and the working tree is clean, the top-right badge highlights
  `[UPD->sha]` and Stage 1 prompts once asking if you want to pull via `git pull --ff-only` (never touching
  `~/.config/cimp/` profiles or burnstate, verifying all 18 frozen core SHA-256 pins on the fetched commit BEFORE advancing HEAD, holding exclusive repo/bench locks, and exiting the TUI cleanly on update so you restart on the new build).
- Press **`[W]`** from Stage 1 anytime to check for updates or pull on demand.
- Set `CIMP_NO_UPDATE_CHECK=1` to disable the startup network check completely.

CLI equivalents:

```sh
./cimp --version                  # print version + build number + short SHA
./cimp version --check [--json]   # compare local build against remote repo HEAD
./cimp update [--check] [--yes]   # check and interactively run git pull --ff-only
```

### Bypassing updates & manual core updates

- **Skipping an update:** Updates are always optional. Press `Esc` or `Enter` on the startup prompt to keep
  running your current build for the session, or set `CIMP_NO_UPDATE_CHECK=1` to disable startup checks.
- **Reviewed frozen-core updates:** Because `./cimp update` verifies all 18 frozen core files (`tools/burn/*`,
  `tools/fuseplan/*`, `tools/cardlock.py`, `tools/vfi_common.py`, `tools/vfi_snap.py`) against your currently
  installed trusted hashes before advancing `HEAD`, any future release that intentionally changes one of those
  pinned files will be refused by `./cimp update`. To install a reviewed core update manually, inspect the diff
  and fast-forward with git:
  ```sh
  git fetch origin main
  REVIEW_SHA=$(git rev-parse FETCH_HEAD)
  git diff "HEAD..${REVIEW_SHA}" -- tools/burn/ tools/fuseplan/ tools/cardlock.py tools/vfi_common.py tools/vfi_snap.py tools/cimp/cimp_burn.py
  git merge --ff-only "${REVIEW_SHA}"
  ```


## setup (`./cimp setup`)

Guided bench profile creation for first-time setup and travel benches:

```bash
./cimp setup
./cimp setup --profile travel --find
```

- Recommends setting a router DHCP reservation for the bench's permanent NIC MAC (for example `192.0.2.10` on a travel router) so the bench keeps a stable address across power cycles.
- Scans live IPv4 LAN neighbors (`ip neigh show`) or accepts a direct IP/hostname.
- Fetches the bench SSH public host key via `ssh-keyscan`, displays its `SHA256:...` fingerprint for explicit confirmation (never trusting silently, and refusing any conflicting entry already in `~/.ssh/known_hosts`), and pins `ssh_host_keys=strict`.
- Supports `key`, `agent`, or `password` SSH auth and `wol`, `ipmi`, or `manual` power control. Optional SSH and IPMI passwords are read without echo and stored in `0600` files (`ssh.pass` / `ipmi.pass`), never in `config.json`.
- Runs a strict read-only SSH probe to auto-fill permanent NIC MAC (`bench_mac` / `wol_mac`), stable Pico `/dev/serial/by-id/...` path, BMC IP address (via `ipmitool lan print` when `power=ipmi`), and any existing `<bench_dir>/bench_id` anchor.
- Enforces the existing identity-edit lock, anchored `bench_id`, and one-profile-per-bench gates before saving, generates `ssh_config` / shims / `bench.conf`, and runs `./cimp config --test`.

## doctor (`./cimp doctor`)

Read-only "What's wrong?" bench diagnostic (also available on every 8 GB and 10 GB TUI stage via `[!]`):

```bash
./cimp doctor                  # run all 9 checks for Stage 1 (default)
./cimp doctor --stage 4        # check driver state against Stage 4 (glitch hunt)
./cimp doctor --json           # structured JSON output
```

- Runs strictly read-only checks in order: settings, bench reachability (using the local `/24` sweep to detect DHCP moves without auto-saving), strict SSH host key, power control (WoL NIC MAC + `Wake-on: g`, or read-only BMC `chassis power status`), card presence and 8 GB vs 10 GB family, driver state for the stage, Pico presence (8 GB only; `not needed for 10 GB`), temperature, and persisted burnstate.
- Reports `OK`, `PROBLEM`, or `NOT CHECKED`, followed by one concrete next step for the first blocking problem.
- Safe during active hunts/burns (never touches GPU or Pico while a lock is held) and redacts serials, UUIDs, die IDs, ECIDs, and secrets so output can be pasted into an issue.
- Exit codes: `0` (no blocking problem), `1` (problem found), `2` (could not finish).

## demo (`./cimp demo`)

Offline isolated `SIMULATED EXAMPLE` that walks through a synthetic CMP 170HX 8 GB -> 80 GiB Green Core example (`intake -> hunt -> hold -> burn -> verify`) through the real CiMP AIO TUI and Mission Control Observer:

```bash
./cimp demo                     # interactive TUI + loopback Observer with SIMULATED EXAMPLE banner
./cimp demo --scene hold        # start on Goldilocks Hold & Pre-Burn Gates
./cimp demo --all-scenes --summary
./cimp demo --observer-only --port 8766
```

- Displays `SIMULATED EXAMPLE` prominently on every TUI screen (header bar, dedicated banner row, help overlay, and summary) and at the top of the Observer web UI.
- Uses an ephemeral temporary state directory cleaned up on exit and enforces fail-closed isolation across environment variables, blocked-tool `PATH` shims, sockets, file opens, and subprocess execution so SSH, serial, IPMI, WoL, `/dev/mem`, telemetry, and real user profiles/burnstate cannot be reached.
- Uses synthetic example data only: zero serials, GPU UUIDs, real ECIDs, or private LAN IPs.
- In interactive demo TUI mode: press `[N]`/`[P]` to step scenes, `[S]` to step shots in Scene 2, `[1-7]` to inspect any stage, `[Space]` to toggle auto-play, `[?]` for help, and `[Q]` to quit.

### Windows / WSL Launcher (`cimp.cmd`) & Demo Playbook

- **Recommended on Windows:** clone the repository directly inside WSL (Ubuntu) so Linux scripts keep LF line endings:
  ```bash
  git clone https://github.com/darkmaniac7/cmp170hx-8gb-vfi-tools.git ~/cimp
  ```
- Launch a WSL-resident checkout from a Windows desktop shortcut, Run dialog, or PowerShell via `wsl.exe --cd`:
  ```powershell
  wsl.exe --cd ~/cimp -- ./cimp demo --open-browser
  wsl.exe --cd ~/cimp -- ./cimp start
  wsl.exe --cd ~/cimp -- ./cimp setup
  ```
- For checkouts on a Windows drive, double-click `cimp.cmd` (or run `cimp.cmd demo`, `cimp.cmd setup`, `cimp.cmd observe`, `cimp.cmd start`) without silent installs. `.gitattributes` enforces LF on Linux scripts and CRLF on `*.cmd`, and `cimp.cmd` detects CRLF line endings in `./cimp` with exact fix instructions.
- `cimp observe --open` (and `cimp.cmd observe` / `cimp.cmd demo`) opens the loopback Mission Control Observer directly in the Windows browser.
- Shallow clones (`git clone --depth 1`) report `unknown (shallow clone)` instead of `b1`.
- See [DEMO_PLAYBOOK.md](DEMO_PLAYBOOK.md) for the one-page live demo script and troubleshooting card (hAP LAN, VPN routes, WoL, Pico, no hold).
- See [WINDOWS.md](WINDOWS.md) for the from-scratch Windows + WSL2 setup guide (mirrored networking, Ubuntu packages, `./cimp setup`, desktop shortcuts, updating, and uninstalling).
- See [ONE_MACHINE.md](ONE_MACHINE.md) for running everything directly on one bench machine (10 GB local workflow, 8 GB local limits, and manual cold-cycle behavior).
- See [SECOND_BENCH.md](SECOND_BENCH.md) for copying a bench drive safely onto a second bench (unique hostname, `machine-id`, SSH host keys, Netplan MAC/IP, and `/opt/vfi/bench_id`).
