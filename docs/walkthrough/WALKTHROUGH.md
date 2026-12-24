# CiMP walkthrough: unlocking CMP 170HX (8 GB & 10 GB) cards, step by step

CiMP is the unified toolkit for converting both **8 GB CMP 170HX** (`10de:20c2`, Pico 2 voltage-glitch VFI) and
**10 GB CMP 170HX** (`10de:2082`, software RIR unlock, no Pico required) cards into native NVIDIA A100 GPUs. Chapters
1 to 9 follow the 8 GB Pico VFI workflow from a fresh bench install to the rare bad day, with a screenshot for every
screen you meet. Chapter 10 covers the unified v2.2 platform: 8 GB 1-shot full A100 conversion + all-tier BurnAll,
Single-Pane Observer v2, the 6-stage 10 GB Software AIO TUI (no Pico), and `./cimp diag` post-conversion qualification.

Chapters 1 to 9 retain their original 8 GB bench simulator captures (where v2.2 prints updated text, italic notes and
Chapter 10 show the live v2.2 screens). Chapter 10's screenshots come directly from the live v2.2 8 GB and 10 GB TUIs
and Single-Pane Observer v2. The safety rules below apply to every release and both card families.

<a id="read-this-first"></a>

> **READ THIS FIRST**
>
> 1. **Fuses are permanent.** Every `GO <row>` you type burns one fuse row forever. Nothing in CiMP, and nothing
>    anyone else can do, turns a burned fuse back. Everything before the first `GO` can be cancelled; nothing after
>    it can.
> 2. **Only the human at the keyboard types confirmation words.** `GO`, `BURN`, `CYCLE`, `ABANDON`, `SUSPECT`,
>    `ENABLE` and the rest are typed by a person, by hand, after reading the screen. Never paste them from a script,
>    never pipe them in, and never let a helper program or an AI agent type them for you. If you are unsure, press
>    Esc or Enter on an empty line: that cancels and nothing changes.
> 3. **One profile per bench.** Each physical bench gets exactly one CiMP profile. Do not make a second profile for
>    a bench that already has one, and do not copy a profile folder between controllers.
> 4. **Stop and ask when unsure.** If a screen shows something this guide does not describe, a red line you do not
>    understand, or a word you were not expecting to type, stop. Leave the bench exactly as it is and ask the bench
>    owner. A paused bench costs nothing; a wrong guess can cost the card.
>
> Also, always: never let the NVIDIA driver near a glitched card; never press Ctrl-C while the bench is power
> cycling; after any burn (even a stopped one) do a cold cycle and then a cold verify before anything else, except
> when a row may have half-taken (a fault during a row, or a screen that says "Do NOT cold-boot"): then touch
> nothing, keep the window open, copy the burn journal and let the owner decide; never delete or edit CiMP's state
> files or journals to make a message go away.

## How to use this guide

- New to CiMP? Read [QUICKSTART.md](QUICKSTART.md) first. It is one page and points into this guide.
- Something went wrong? [RECOVERY.md](RECOVERY.md) lists every banner, refusal and exit code with what to do, and
  how to back out a software change safely.
- Something looks odd but this guide says it is expected? Check [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

**About the screenshots.** Every screenshot was taken against a simulated bench and a synthetic card, so no real
hardware was touched. The addresses (`192.0.2.x` and `198.51.100.x`) are documentation example addresses and the card
is always labelled `card1`. The screenshots show the made-up bench MAC `02:00:00:00:00:a1`. That is a **locally
administered** MAC (first octet bit `0x02`), and this release ignores such MACs for bench identity and refuses them
as `bench_mac` / `wol_mac`, so the text of this guide uses the globally administered example MAC `00:00:5e:00:53:a1`
instead. Use the MAC printed on (or read from) your bench's own onboard port. Your addresses, MAC, card label, row
numbers, checksums and times will differ; the keys you press and the words you type are the same. Lines that say
`[FAKE ...]` appear only on the simulator. Paths that start with `/tmp/...` or `/home/operator/...` in a screenshot
are where the practice setup kept its files; on your machine they live under `~/.config/cimp/`. Use a terminal of at
least 120 columns by 40 rows.

**Commands for a named profile.** When you have more than one profile, `--profile <name>` goes right after `./cimp`,
before the subcommand: `./cimp --profile bench1 config --test`, `./cimp --profile bench1 burn status --card card1`.
Every fix command CiMP prints uses this form, so you can copy it as printed (after replacing any `<placeholder>`).
With one profile called `default` you can leave `--profile` out.

**Words used throughout.**

| Word | Meaning |
|---|---|
| Controller | The computer you sit at and run `./cimp` on. |
| Bench | The computer that holds the card and the Pico glitcher. The controller talks to it over ssh. |
| Profile | One saved set of settings for one bench (most people have one, called `default`). |
| Card label | The short name you give a card, for example `card1`. |
| Console | `./cimp start`, the seven-stage full-screen interface (some screens and messages call it the TUI). |
| Hold, window | The short state after a glitch boot in which the card accepts fuse writes. `DSOV=0` means open, `DSOV=1` closed. |
| Cold cycle | A full power off (at least 45 seconds after a burn) and power on of the bench: Stage 7 `[C]` or `./cimp cycle`. |
| Cold verify | A fresh read of all 512 fuse rows after a cold cycle, compared with the plan: Stage 7 `[V]` or `./cimp burn verify --capture`. |
| Owner | The person responsible for the bench and the card. Owner-only words below are theirs alone. |

**What the release changed since the screenshots were taken** (each is explained where it appears):

- Every fix command CiMP prints is in the working `./cimp --profile <p> config ...` order.
- `./cimp config` asks for `bench_mac` as required, no longer asks for `bench_id` or `bench_id_anchored`, and lets a
  first card leave `gpc` / `smc` empty until the first cold read (Section 1).
- Locally administered and multicast MACs never count as bench identity and are refused as `bench_mac` / `wol_mac`
  (Sections 1 and 6).
- `config --test` and Stage 1 `[T]` check for both `nvidia` and `nouveau` (failing closed when they cannot tell) and
  compare the bench's live NICs and anchor with the profile (Section 1).
- `cimp plan` writes snapshots and plans to the private profile `plans/` folder by default and refuses an output path
  inside a git checkout unless it is gitignored (Section 8).
- Stage 2 shows the card's ECC column fuse bits as one read-only red line (Section 2).
- The one-profile-per-bench refusal and panel print the `--unset` commands that fix it; a cloned drive, a replaced
  NIC (`REPLACE NICS`) and a USB-bound anchor each get their own working exit (Section 6).
- With `power = ipmi`, a cold cycle checks the BMC's LAN MAC before the typed `CYCLE` (Section 6, Step 8c).
- After a fault or a stop, refusals carry the half-taken row rule instead of plain cold-cycle advice, and a second
  session's burn is refused as `another burn is live in another session` (Section 4).
- Media sweep Mode A (`--log`) needs the same typed `I RAN THE SWEEP <card>` as Mode B (Section 7).
- Yellow and Red can now be combined with Green Core in a single-pass 1-shot plan (Stage 2 `[R]` -> `ALL`) or burned in a separate Pass 2 after Green
  (Section 7).

## Every typed word in one table

Each word is case sensitive and must be typed exactly, with no extra spaces. Anything else cancels and changes
nothing, except at a `GO <row>` prompt, where a typo just asks again.

| You type | Where | What it confirms | Who |
|---|---|---|---|
| `INIT BENCH <id>` | `./cimp --profile <p> config --init-bench-id` | Write the bench identity file on an idle bench and pin it in the profile | Operator (setup) |
| `HUNT` | Stage 4 `[G]` | Start a glitch hunt. Hunting never burns. | Operator |
| `DISCARD HOLD` | Stage 4 `[G]` while a hold is held | Throw away the current hold | Operator, rarely |
| `SYNC` / `SKIP` | Stage 3, Enter without syncing | Sync the plan now, or look at Stage 4 without hunting | Operator |
| `UPDATE` | Stage 2 lock | The profile's record of the card changes to the new snapshot (no fuse writes) | Operator, after checking the box |
| `POWERON` | Stage 1 `[P]` | Power the bench on | Operator |
| `SYS_PIPE`, `NVDEC`, `NVJPG_OFA` | Stage 2, `Space` on an opt-in group | Opt in to that extended group | Owner |
| `ALL` / `A100` | Stage 2 `[R]` (second press, 8 GB) | Select 1-shot full A100 (`ALL`: pending Green + Yellow + Red + `0x20B5`, writes `ACCEPT UNTESTED` media record) or Red A100 (`A100`) preset | Owner |
| `I RAN THE SWEEP <card>` | `tools/burn/media_sweep.py` | The owner personally ran the media sweep on this card | Owner |
| `ENABLE <groups> [SWEEP <masks>]` | Legacy extended-group prompt (superseded in v2.2 by standard `BURN <n>` + `GO <row>`) | Confirm extended groups and keep-off masks | Owner |
| `BURN ALL` | Stage 6 `[A]` (8 GB) | Confirm continuous BurnAll across all locked Green, Yellow, Red, or 1-shot rows (followed by `BURN <n>`) | Operator / Owner |
| `NO-STEP` | `./cimp burn run --no-step` (all tiers, including Green) | Confirm continuous CLI BurnAll without per-row `GO <row>` prompts | Owner |
| `BURN <n>` | Stage 6 or `./cimp burn run` | Start burning these n writes | Operator |
| `GO <row>` | Stage 6 or `./cimp burn run`, once per write | Burn exactly this one row or column write, permanently | Operator |
| `STOP` (or Ctrl-C) | At a `GO <row>` prompt | End the burn cleanly (`rc=2`, verify owed) between writes | Operator |
| `CYCLE` | Stage 7 `[C]` or `./cimp cycle` | Power the bench fully off and on | Operator (human only, always, after a burn) |
| `FLASH VBIOS <BDF>` | Stage 7 `[F]` or `./cimp a100 flash-vbios` (8 GB) | Flash signed A100-80GB VBIOS (`92.00.A0.00.03`) onto `<BDF>` | Owner |
| `TEMP DRIVER` | Stage 7 `[T]` on bench (8 GB) | Temporarily load `nvidia` for Media/ECC verification, then restore `pci-stub` | Operator |
| `QUIT` | `[Q]` while armed or a verify is owed | Close the console anyway; the owed work stays recorded | Operator |
| `MEDIA OK <card>` | Stage 7 `[K]` or `./cimp burnstate ack-media --card <card>` | The functional media tests passed after the burn | Owner |
| `SUSPECT` | Stage 7 `[S]`/`[U]` or `./cimp burnstate ack-suspect --card <card>` | The owner reviewed a faulted or abandoned burn | Owner |
| `ABANDON <card>` | Stage 7 `[A]` or `./cimp burnstate clear-verify --card <card>` | Give up on a verify that can never pass; card becomes suspect and must be re-planned | Owner |
| `REANCHOR <profile>` | `./cimp --profile <p> config --reanchor-bench-id` | Rewrite a missing or damaged bench identity file, keeping everything owed | Owner |
| `REPLACE NICS <profile>` | `./cimp --profile <p> config --reanchor-bench-id` after a NIC swap, or to move a USB-bound anchor to a new onboard NIC | Accept a replaced network card (one original must remain fitted) | Owner |
| `REBIND <profile>` | `./cimp burnstate rebind --profile <p>` | Re-stamp saved bench records after a deliberate hardware change | Owner |
| `REPLAN <card>` | `./cimp burnstate bind-replan --card <card>` | Rare legacy repair | Owner |
| `COMPLETE-PARTIAL` | `./cimp burn run --complete-partial` | Try to finish a half-written row (needs the prior burn journal) | Owner |
| `FORCE CYCLE PARTIAL <card>` | `./cimp cycle` with a partial row pending | Cold cycle even though it makes a half-written row permanent | Owner |
| `OPENPLM` | 10 GB TUI Stage 2 `[O]` | Load/unload `gpu_unlock.ko` on stock `0x2082` to open BAR0 PLMs for RIR | Operator |
| `BURN RIR <BDF>` | `./cimp 10g rir burn --yes-burn` / 10 GB Stage 2 `[B]` | Burn irreversible proven row-0 `0x00950015` RIR DSOV record on `0x2082` | Operator |
| `DRY` / `EXEC` | 10 GB TUI Stage 1 `[V]` | Run dry-run or live volatile 48 GiB diagnostic stack probe (0 OTP writes) | Operator |
| `BURN 10G <ECID>` | `./cimp 10g burn --yes-burn` / 10 GB Stage 4 `[B]` | Burn strict-order 10 GB Pass-1 FF or Pass-2 column OTP plan | Operator |
| `REPAIR` / `RESTORE` | 10 GB TUI Stage 5 `[W]` / `[L]` | Clamp upstream PCIe bridge `LnkCtl2` for `nvflashk`, or restore saved speed | Operator |
| `FLASH <PROFILE> <BDF>` | `./cimp 10g a100 flash --execute` / 10 GB Stage 5 `[F]` | Flash signed A100-PCIE-40GB VBIOS (e.g. `FLASH A100-40G 0000:01:00.0`) | Owner |
| `INFOROM <BDF>` | `./cimp 10g a100 inforom --execute` / 10 GB Stage 5 `[K]` | Write A100 InfoROM `IMG` (`EEN OFF` after Pass 1; toggle `[E]` for `EEN ON` after Pass 2) | Owner |
| `CLEAR HOLD <ECID>` | `./cimp 10g clear-hold --yes-clear-hold` / 10 GB Stage 4 `[H]` | Owner-only clearance of a host-global `/var/lib/cimp/holds/` ECID hold after journal review | Owner |
| `RECOVER <ECID>` | `./cimp 10g plan --acknowledge-partial-recovery` | Owner-only acknowledgement of unexpected/garbled rows before recovery planning | Owner |

<a id="contents"></a>

## Contents

| # | Section | What it covers |
|---|---|---|
| 1 | [Install and set up CiMP](#s1) | Prerequisites, `./cimp config`, finding the bench, preflight checks, the bench identity anchor |
| 2 | [A full Green card, start to finish](#s2) | All seven console stages on a stock card: cold read, plan, lock and sync, hunt, sign-off, burn, cold verify |
| 3 | [An interrupted burn, and how to resume it](#s3) | `STOP`, Ctrl-C, quitting with work owed, `PARTIAL` verifies and finishing the rest |
| 4 | [When a burn does not go to plan](#s4) | Every burner exit code, the SUSPECT gate, lock busy, the half-taken row |
| 5 | [When the cold verify cannot clear](#s5) | `ABANDON`, `SUSPECT`, retired snapshots and a fresh plan |
| 6 | [Bench identity and recovery](#s6) | Missing MAC, two profiles on one bench, missing or damaged anchor, DHCP moves, bench offline, missing plan file |
| 7 | [The Yellow (extended) tier](#s7) | MIG and media engines on a Green-complete card: extended snapshot, media sweep, `ENABLE`, `MEDIA OK` |
| 8 | [The advanced command line](#s8) | The whole Green flow without the console, files, environment variables, exit codes, scripting rules |
| 9 | [Working with an AI agent](#s9) | What an agent may do, what only you do, a worked session, what the agent must refuse |
| 10 | [Unified v2.2 Platform: 1-Shot A100-80GB, 10 GB Software AIO & Qualification](#s10) | Zero-flag auto-detect, 8 GB 1-shot `ALL` & BurnAll, live `trough` hunter, Observer v2, 6-stage 10 GB Software AIO (no Pico), 8x8 TPC matrix, A100-40GB flash, and `cimp diag qualify` |

Companion documents: [QUICKSTART.md](QUICKSTART.md), [RECOVERY.md](RECOVERY.md), [KNOWN_ISSUES.md](KNOWN_ISSUES.md).


---

<a id="s1"></a>

## 1. Install and set up CiMP

This section takes you from nothing to a controller that knows your bench, can reach it, and has the bench's identity
pinned. Nothing in this section burns a fuse, arms the bench or opens the Pico's serial port. The worst a mistake here
can do is make a later command refuse to run, which is exactly what you want.

All screenshots in this guide were taken against a simulated bench. The addresses (198.51.100.x), the MAC, the Pico
name and the card values are made-up examples. The screenshots show the MAC `02:00:00:00:00:a1`, which this release
refuses because it is locally administered; the text uses `00:00:5e:00:53:a1`. Use your own bench's values.

### Words used in this guide

- **Controller**: the computer you sit at and run `./cimp` on.
- **Bench**: the computer that holds the card and the Pico. The controller talks to it over ssh.
- **Profile**: one saved set of settings for one bench. Most people have one profile, called `default`.
- **Card label**: the short name you give a card, for example `card1`. You type it in many commands.

### About typed confirmation words (read this once)

Some CiMP steps cannot be undone, or change what CiMP believes about the bench. Before those steps CiMP stops and asks
you to type an exact phrase. Only a person types these phrases, at the keyboard, while reading the screen. Never paste
them from a script, never put them in a chat for someone else to type, and never let an automated helper or agent type
them for you. If you are not sure, type anything else (or just press Enter): that cancels and nothing changes.

The phrases are exact: upper case, the spaces shown, no extra spaces before or after. In this section you meet one of
them, `INIT BENCH <id>`. The others come up in later sections; here is what each one is for so none of them surprises
you:

| You type | What it confirms |
|---|---|
| `INIT BENCH <id>` | Write the bench identity file (`bench_id`) on the bench and pin it in your profile. Covered below. |
| `REANCHOR <profile>` | Owner recovery: rewrite a missing or damaged bench identity file without clearing anything owed. |
| `GO <row>` | Burn one fuse row or column write, the row number printed on screen. One `GO` per write. |
| `ENABLE <groups>` | Legacy v2.1 extended-group confirmation (superseded in v2.2 by standard `BURN <n>` + `GO <row>`). |
| `I RAN THE SWEEP <label>` | You personally ran the media sweep test on that card and the file you are giving is its result. |
| `MEDIA OK <label>` | You checked the video decode engines on that card after a burn and they work. |
| `ABANDON <label>` | Owner escape hatch: give up on a verify that cannot finish. The card is then marked suspect and must be re-planned. |
| `SUSPECT` | Owner acknowledgement that you reviewed a burn that ended badly. |
| `REBIND <profile>` | Owner recovery: re-attach saved burn records to this bench after a deliberate hardware or MAC change. |

### Step 1: Check the prerequisites

On the **controller** you need:

- Python 3 (any current 3.x; CiMP uses only the standard library, nothing to `pip install`).
- An ssh client and an ssh key that can log in to the bench as `root` (a key is strongly recommended over a password).
- Node.js, only if you will run `./cimp plan` or `./cimp burn check` on the controller.

On the **bench** you need (the main README's Setup section has the details):

- Secure Boot off, booted with `pci=noaer`, and no NVIDIA driver anywhere near the card (the card is bound to
  `pci-stub`, `nvidia` and `nouveau` blacklisted on the glitch boot).
- The Pico flashed and plugged in by USB.
- The host package installed into a Python virtual environment (by default `/opt/vfi/venv`).
- Node.js (the burn steps use it for a cross-check).
- Wake-on-LAN enabled in the BIOS, or a BMC you can reach with `ipmitool`, or a person ready to press the power button.

Also write down, from the bench itself:

- its IP address (or host name),
- the MAC address of its **built-in** network port (on the bench: `ip link`, the `link/ether` value of the onboard
  port; not a USB adapter, not `docker0` or a bridge),
- the Pico's stable device name (`ls /dev/serial/by-id/`), which is better than `/dev/ttyACM0` because it never moves.

### Step 2: Get the release

Get the release folder from wherever your team publishes it (a git checkout of the release tag, or an archive), and go
into it. Then check that Python works and CiMP starts:

```sh
cd cimp                 # the release folder
python3 --version
ls
./cimp --help | head -5
```

![Checking Python and the unpacked release](img/01-install-setup/01-install-setup-01-release-check.png)

**What it means:** Python 3 is there, the folder has `cimp`, `docs`, `tools` and friends, and `./cimp --help` prints
its usage line. `./cimp` is a tiny launcher for `tools/cimp/cimp.py`; always run it from the release folder.

**If you see something else:**
- `python3: command not found`: install Python 3 on the controller.
- `Permission denied` on `./cimp`: run `chmod +x cimp` once, or use `python3 tools/cimp/cimp.py` instead.

### Step 3: Make your profile with `./cimp config`

```sh
./cimp config
```

CiMP asks one question per setting. The value in square brackets is the current (or default) value. Press **Enter** to
keep it, type a new value to change it, or type `-` to clear it. If an answer is not valid (a bad MAC, a port out of
range) CiMP says why and asks again. Passwords are never asked for here.

#### 3a. Bench address and ssh

![cimp config: bench address and ssh questions](img/01-install-setup/01-install-setup-02-config-ssh.png)

| Question | What to answer |
|---|---|
| bench host name or IP | The bench's IP or host name, for example `198.51.100.20`. No `ssh://` in front. |
| ssh user `[root]` | Enter. The bench tools need root. |
| ssh port `[22]` | Enter, unless your bench's ssh listens elsewhere. |
| ssh login `[key]` | Enter for `key` (recommended). `agent` if your key lives in ssh-agent. `password` works but is not for unattended runs. |
| ssh private key file | Enter if your key is `~/.ssh/id_ed25519`, otherwise its path. |
| optional jump host | Enter, unless you reach the bench through another machine (`user@host[:port]`). |
| host key check `[strict]` | Enter. Keep `strict`. See the note on host keys below. |
| address to ping the bench at | Enter (it uses the bench host). |
| bench onboard NIC MAC (required unless bench_id is anchored ...) | The bench's onboard port MAC, for example `00:00:5e:00:53:a1`. It is required: CiMP checks it against the bench's live network ports before every bench command. Only a globally administered MAC is accepted: a MAC whose first octet has bit `0x02` set (for example `02:...`, `x2:`, `x6:`, `xa:`, `xe:`; typical of BMC USB interfaces, virtual and randomized NICs) is refused with the reason, because such MACs are often identical on every board of one model. |
| optional SSH HostKeyAlias | Enter, unless the bench's IP changes often (DHCP) and you want to pin its host key under a fixed name. |

The questionnaire no longer asks for `bench_id` or the internal `bench_id_anchored` flag: Step 7
(`--init-bench-id`) sets and anchors both for you.

*Screenshot note: the screenshot was taken on the release candidate. It still shows the `explicit bench identifier`
and `bench_id was anchored` questions and calls the MAC "optional"; the release skips the first two and asks for the
MAC as required.*

**Host keys:** with `strict`, the bench must already be in your `~/.ssh/known_hosts`. Check the bench's key
fingerprint on the bench's own screen (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then connect once by hand
after the profile is saved (when it saves a profile with a bench host, `./cimp config` prints `wrote
.../ssh_config (use it for the one-time bench host-key enrollment)`; if that file is missing, run `./cimp config
--test` once, which writes it and fails its ssh line with `Host key verification failed` until you enroll the key):

```sh
ssh -F ~/.config/cimp/profiles/default/ssh_config -o StrictHostKeyChecking=ask cimp-bench true
```

Answer `yes` only if the fingerprint matches what you saw on the bench.

#### 3b. Power method and bench paths

![cimp config: power and bench-side questions](img/01-install-setup/01-install-setup-03-config-power-bench.png)

| Question | What to answer |
|---|---|
| power control `(wol/ipmi/manual)` | How CiMP turns the bench off and on between boots. See below. |
| bench NIC MAC (power = wol) | Same MAC as above (the port Wake-on-LAN listens on). The same globally administered rule applies. |
| Wake-on-LAN broadcast address(es) | The broadcast address of the bench's network, for example `198.51.100.255`. The default `255.255.255.255` also works on most single-subnet setups. |
| seconds the bench stays off `[15]` | Enter. (After a burn CiMP enforces at least 45 s on its own.) |
| bench directory `[/opt/vfi]` | Where the bench tools live on the bench. Enter unless you installed elsewhere. |
| python on the bench `[/opt/vfi/venv/bin/python]` | The virtual environment's Python on the bench. |
| optional CPU pinning prefix | Enter. |
| Pico serial device `[/dev/ttyACM0]` | Better: the `/dev/serial/by-id/usb-Raspberry_Pi_Pico_...-if00` name you wrote down. |
| optional word on `/proc/cmdline` | Enter, or a word that only your glitch boot entry has, so CiMP refuses to run on the wrong boot. |

**Power method:**

- `wol`: CiMP powers the bench off over ssh and wakes it with a Wake-on-LAN packet. Asks for `wol_mac` and
  `wol_broadcast`. Needs Wake-on-LAN enabled in the bench's BIOS.
- `ipmi`: CiMP uses the bench's BMC. Instead of the two Wake-on-LAN questions you get `ipmi_host` (the BMC's address),
  `ipmi_user`, `ipmi_passfile` and `ipmi_opts` (default `-I lanplus`). The BMC password is never typed into CiMP: put
  it alone in a file, make it private with `chmod 600 <file>`, and give that file's path as `ipmi_passfile`. After the
  first verified cold cycle CiMP records the BMC's own LAN MAC (from `ipmitool lan print`) and from then on checks it
  before every cold cycle, so a BMC address that now reaches another machine is refused before anything is powered
  (Section 6, Step 8c). Changing `ipmi_host` with `./cimp config --set ipmi_host=<address>` forgets the recorded BMC
  MAC; the next verified cold cycle records the new one.
- `manual`: someone presses the power button when CiMP asks. You get one extra question, how many seconds to wait for
  the button (default 600).

#### 3c. Runner, default card and temperature band

![cimp config: runner, default card and temperature band](img/01-install-setup/01-install-setup-04-config-runner-temps.png)

Press Enter for everything here except **default card label**, where you type your card's label (for example
`card1`). The temperature band (`39.5`, `40.6`, `41.8` C) and the other defaults are the tested values; change them
only if your method notes tell you to.

#### 3d. Add your card

After the settings, CiMP asks `add or change a card`. Type the card label again (`card1`), then:

![cimp config: adding card1](img/01-install-setup/01-install-setup-05-config-card.png)

| Question | What to answer |
|---|---|
| label in the runner's log | A readable name, for example `card 1`. |
| GPC_DISABLE as vfi_snap.py prints it | On a first card: press Enter (leave it empty). The question says `optional on a first card: Enter leaves it empty, the first Stage 1 cold read fills it`. If you already have a cold snapshot, the `GPC dis` value, for example `0x00000013`. |
| the SM line vfi_snap.py prints | On a first card: Enter. Otherwise, for example `SM now=70 ceiling=126`. |
| everything after that | Press Enter. The optional plan fields are filled in later by `cimp plan --register` and the TUI. |

On a card that was never read you cannot know `gpc` and `smc` yet, and you do not need them now. Until the first plan
is locked, `./cimp config` prints `note: card card1 has no gpc/smc yet: expected on a first card ...`, and
`./cimp config --test` (and Stage 1 `[T]`) shows `SKIP  card values from first read`; both are expected. CiMP fills
both values from the Stage 1 cold read when you lock the Stage 2 plan, without asking for `UPDATE` the first time (on
the command line: `./cimp plan --card card1 --snap --register`). A command-line `./cimp hunt run --execute` still
needs them, so lock or register a plan first.

*Screenshot note: the screenshot shows the release candidate, which asked for `gpc` and `smc` as required and had no
first-card hint.*

When the card questions return, press **Enter on the empty `add or change a card` line** to finish. CiMP saves:

![cimp config: profile saved](img/01-install-setup/01-install-setup-06-config-saved.png)

**What it means:** your profile is in `~/.config/cimp/config.json`, private to you (mode 0600). This file and the
`~/.config/cimp/profiles/<name>/` folder never belong in a repository or a chat. With a bench host set, CiMP also
writes the generated `ssh_config` and prints its path, and with a first card it prints the `has no gpc/smc yet` note.

**If you see something else:** `not valid: ...` after an answer means CiMP rejected that value; read the reason and
type it again. You can rerun `./cimp config` at any time; it starts from your saved values.

**Tip:** to change one value later without the questions, use `./cimp config --set KEY=VALUE`, for example
`./cimp config --set pico_port=/dev/serial/by-id/usb-...-if00`.

### Step 4: Check what was saved

```sh
./cimp config --show
```

(After the interactive `./cimp config` every value you confirmed is saved as `profile`, so the list is long, about 40
lines. Long values are cut off at 34 characters in this table, so the end of a `/dev/serial/by-id/...` Pico name does
not show here; `./cimp config --json` (secrets masked) prints every value in full.)

*Screenshot note: the screenshot was taken with `| grep -v " default$"`, which hides nothing useful after an
interactive `./cimp config`.*

![cimp config --show: what was saved and where each value came from](img/01-install-setup/01-install-setup-07-config-show.png)

**What it means:** the middle column is the value in use, the right column says where it came from (`profile` = your
saved file, `default` = built in, `env` = a `CIMP_...` environment variable is overriding it). The last line lists your
card. Secrets are masked.

**If you see something else:** a value marked `env` that you did not expect means a `CIMP_<KEY>` variable is set in
your shell; it wins over the profile. Unset it (`unset CIMP_BENCH_HOST`, for example) and look again.

### Step 5: Find the bench by its MAC (`--find-bench`)

If your bench gets its address from DHCP, it may move. `--find-bench` looks up which IP currently has your bench's MAC
(from the controller's neighbor table), checks that the machine at that IP has the **same ssh host key** you already
trust, and only then updates `bench_host`.

```sh
./cimp config --find-bench
```

![cimp config --find-bench: bench found at the saved address](img/01-install-setup/01-install-setup-08-find-bench.png)

**What it means:** `PASS bench confirmed`: the bench is where the profile says it is. Nothing changed.

If the bench moved, you see this instead, and your profile now has the new address:

![cimp config --find-bench: the bench got a new address and the profile was updated](img/01-install-setup/01-install-setup-09-find-bench-moved.png)

**If you see something else:**

![cimp config --find-bench: no neighbor entry for the MAC](img/01-install-setup/01-install-setup-10-find-bench-none.png)

- `FAIL bench MAC lookup: no live ARP/neighbor entry`: the controller has not talked to the bench recently, or the
  bench is off, or it is on another network. Make sure the bench is on, `ping` its last known address once, and try
  again. It cannot work through a `jump_host`.
- `strict host key check failed`: a machine answered at that IP but its host key is not the one you trust. Do **not**
  work around this. Check on the bench's own screen which IP it has, and if the bench was reinstalled, re-verify and
  re-enroll its host key as in Step 3a.

### Step 6: Run the preflight checks (`--test`)

```sh
./cimp config --test
```

![cimp config --test: the preflight checks, all passing](img/01-install-setup/01-install-setup-11-config-test.png)

**What it means:** CiMP first rewrites its generated ssh config and helper files, then checks, read-only: your settings
are complete, your config files are private, the tools are present, the bench answers ping and ssh, and on the bench:
the Pico device exists (it is only checked for existence, never opened), the bench Python, Node.js and bench folder
exist, **neither `nvidia` nor `nouveau` is loaded** (read from the bench's `/proc/modules`, the same test the burn gate
uses), the card's PCIe root port does not do hotplug (or you masked it), and the bench's identity matches your
profile. You want `all checks passed`. Lines that are `SKIP` on a fresh install are normal:

- `SKIP  log dir readable`: the folder is created on the first hunt.
- `SKIP  card values from first read`: the card has no `gpc` / `smc` yet (Step 3d).

The identity lines (new in this release):

- `PASS  bench_mac is a live NIC of the bench`: your configured `bench_mac` (or `wol_mac`) is one of the bench's
  network ports right now.
- `PASS  bench identity matches profile`: CiMP read the bench's physical network ports (read-only) and prints both
  lists, for example `configured MAC(s) 00:00:5e:00:53:a1 match live NIC MAC(s) 00:00:5e:00:53:a1`. After Step 7 it
  also checks the anchor file: `anchor 'bench-a' present and bound to live NICs`.
- `bench identity NICs` (information only, never a failure): a warning when the bench's only Ethernet is a USB adapter.
  Keep that adapter on the bench; Section 6 explains how to move the identity to an onboard port later.

*Screenshot note: the screenshot shows the release candidate. The driver line now reads `no nvidia/nouveau driver on
bench` (detail `/proc/modules lists neither nvidia nor nouveau`), and the release adds the `bench_mac is a live NIC
of the bench` and `bench identity matches profile` lines.*

**If you see something else:**

![cimp config --test: FAIL because the NVIDIA driver is loaded on the bench](img/01-install-setup/01-install-setup-12-config-test-nvidia.png)

- `FAIL  no nvidia/nouveau driver on bench` with `nvidia loaded (/proc/modules)` (or `nouveau`, or both): stop. A
  glitched card must never meet a GPU driver. Fix the bench's boot (blacklist `nvidia` and `nouveau`, bind the card to
  `pci-stub`), reboot it, and run the test again before anything else.
- The same line with `unknown: could not read /proc/modules on the bench; treat as NOT safe`: the check fails closed
  when it cannot tell. Find out why the module list cannot be read before you go on.

*Screenshot note: in the release this FAIL line reads `no nvidia/nouveau driver on bench`.*

![cimp config --test: the bench is off or unreachable](img/01-install-setup/01-install-setup-13-config-test-off.png)

- `SKIP bench answers ping` with `FAIL ssh to the bench ... No route to host`: the bench is off, booting, or at another
  address. Turn it on (or run Step 5), wait for it to boot, and test again.
- `FAIL ssh to the bench ... Host key verification failed`: enroll the host key (Step 3a).
- `FAIL ssh ... Permission denied`: your key is not in the bench's `/root/.ssh/authorized_keys`, or `ssh_key` points
  to the wrong file.
- `FAIL Pico port present`: the Pico is unplugged or `pico_port` is wrong; check `ls /dev/serial/by-id/` on the bench.
- `FAIL PCIe root port hotplug`: run the command the message gives you (`./cimp config --set mask_pciehp=1`).
- `FAIL bench node present`: install Node.js on the bench.
- `FAIL  bench_mac is a live NIC of the bench` or `FAIL  bench identity matches profile` with `configured MAC(s) ... do
  NOT match live NIC MAC(s) ...: fix bench_mac/wol_mac`: the MAC in your profile is not one of the bench's ports. See
  "If the MAC is wrong" at the end of this section.
- `FAIL  bench identity matches profile` with `anchor ... missing` or `anchor bench_id ... != profile bench_id ...`:
  the bench's identity file does not match the profile. Stop and read Section 6 (Steps 5 and 6) before anything else.
- `SKIP  bench identity matches profile ... not read (...)`: the bench was off or unreachable, so nothing could be
  compared. Every bench command still checks it and refuses on a mismatch.

### Step 7 (optional, recommended): Pin the bench identity with `--init-bench-id`

#### What the bench_id anchor is for

CiMP keeps a record of what it owes each bench: an armed boot that must be cold-cycled, a burn that must be verified,
and so on. Those records only protect you if they stay attached to the right physical machine. The anchor is a small
file, `<bench_dir>/bench_id` (by default `/opt/vfi/bench_id`), on the bench, holding a name you choose plus the MAC of
the bench's built-in network port(s). Your profile remembers the same name. From then on, before any bench command,
CiMP checks that the bench it reached has that file, that the name matches, and that the network hardware matches.
This catches a cloned disk in a second machine, a swapped bench, or two profiles pointing at the same bench under
different names. Your MAC alone (`bench_mac`) already gives a basic check; the anchor adds a name that survives an IP
change and makes cloned setups obvious.

You can only do this when the bench is idle: not armed, and owing nothing. On a fresh install that is always true.

#### Do it

Pick a short name for the bench (letters, digits, `.`, `_`, `:`, `@`, `-`) and run:

```sh
./cimp config --set bench_id=bench-a --init-bench-id
```

(Without `--set bench_id=...`, CiMP proposes a random name like `bench-fe825df9baca4c85`. That works too; a name you
choose is just easier to read.)

CiMP connects to the bench, reads its physical network ports, and shows you what it is about to write:

![cimp config --init-bench-id: the confirmation prompt](img/01-install-setup/01-install-setup-15-init-bench-id-prompt.png)

Check three things before typing anything: the host is your bench, the physical NIC MAC is the bench's built-in port
(the one you wrote down), and the path is your bench folder. Then **you** type, exactly, with the name shown on your
screen:

```text
INIT BENCH bench-a
```

and press Enter. `INIT BENCH` means "yes, write this identity file on this bench and pin it in my profile". It must be
upper case, with exactly one space between the words and the name, and nothing before or after. This step will not run
from a script: it refuses unless it is typed at a real terminal.

![cimp config --init-bench-id: the anchor is written and pinned in the profile](img/01-install-setup/01-install-setup-17-init-bench-id-done.png)

**What it means:** the file `/opt/vfi/bench_id` on the bench now holds `bench-a 00:00:5e:00:53:a1`, your profile has
`bench_id = bench-a`, it was read back to confirm, and the event was written to your private journal
(`~/.config/cimp/profiles/default/burnstate-journal.jsonl`).

**If you see something else:**

![cimp config --init-bench-id: a mistyped confirmation is refused and nothing is written](img/01-install-setup/01-install-setup-16-init-bench-id-wrong.png)

- `REFUSED: bench_id initialization cancelled (must type exact '...')`: what you typed did not match exactly (here the
  name was missing). Nothing was written, and a `--set bench_id=...` on the same command was not saved either. Run the
  command again.
- `requires an interactive terminal (TTY)`: you ran it from a script or with input redirected. Run it yourself in a
  normal terminal.
- `REFUSED: ... is armed` or `... owes ...`: the bench is mid-procedure. Finish that first (cold cycle, verify); this
  step is only for an idle bench. Do not try to force it.
- Refused because of empty physical NICs, a mismatched or ID-only anchor, or a conflict with another profile: stop and
  ask the bench owner. Fixing an existing anchor is an owner-only recovery (`--reanchor-bench-id`, typed `REANCHOR
  <profile>`), covered in Section 6 (Steps 5 and 6).
- Running `--init-bench-id` again on an already-anchored idle bench shows the same prompt with the current name, with
  no "already anchored" note. If you did not mean to, press Enter: it cancels with no change.
- `REFUSED: ... is bound to USB NIC(s) ..., still plugged in, while non-USB NIC(s) ... are now fitted`: the bench was
  anchored on a USB adapter and now has an onboard port too. `--init-bench-id` will not move the anchor; the owner runs
  the command the message prints (`./cimp --profile <p> config --reanchor-bench-id`, typed `REPLACE NICS <profile>`,
  with the adapter still plugged in). See Section 6.
- A refusal that names another profile (`one profile per physical bench`): this bench already has a profile. Do not
  make a second one; use that profile (Section 6, Step 4).
- A refusal about an anchor bound to NICs this bench does not have (a drive cloned or moved from another bench): read
  Section 6, "A drive cloned from another bench", before touching anything.

### Step 8: Look at the burn state of a fresh install

```sh
./cimp burnstate show
```

This is read-only and always safe to run. Before Step 7 it looks like this:

![cimp burnstate show on a fresh install: nothing owed](img/01-install-setup/01-install-setup-14-burnstate-fresh.png)

and after Step 7 like this:

![cimp burnstate show after the anchor: bench_id set, nothing owed](img/01-install-setup/01-install-setup-18-burnstate-anchored.png)

**How to read it:**

- `profile: default | bench_id: ... | mac_set: ... | anchored: ...`: which bench this profile expects. `bench_id: none`
  and `anchored: no` before Step 7 is fine; after Step 7 you see your name and `anchored: yes`.
- `anchor cache`: the identity CiMP last saw on the live bench (`none` until a bench command reads it).
- `state: armed=none | verify_required=0 | suspect=0 | replan_required=0 | media_functional_owed=0 |
  partial_pending=0 | retired=0 ...`: everything CiMP could owe. On a fresh install every count is 0 and `armed` is
  `none`.
- `burnstate: ...bench-burnstate.json` followed by `{}`: the state file is empty because nothing has happened yet.

**If you see something else:** on a brand new install any non-zero count, `armed=<something>`, or a warning about a
conflict or an unidentified record means this controller already has history for a bench (for example the folder was
copied from another machine). Do not continue and do not try to clear it yourself; ask the bench owner.

### Step 9: Open the console once to confirm everything

```sh
./cimp start --card card1
```

![cimp start --card card1: Stage 1 welcome screen](img/01-install-setup/01-install-setup-20-tui-welcome.png)

The top line shows your profile, bench address and card. Press `T` to run the same checks as Step 6 inside the
console:

![Stage 1 after [T]: live bench checks all pass](img/01-install-setup/01-install-setup-21-tui-test.png)

`STATUS: Bench checks: ALL PASS (0 failed)` means setup is done. Press `Q` to leave (nothing is running yet, so it quits
straight away). Section 2 starts from this screen with the cold card read.

### If the MAC is wrong

If `bench_mac` (or `wol_mac`) in your profile does not match the bench's built-in port, `./cimp config --test` now
fails its identity lines (Step 6), and every real bench command refuses before it touches anything:

![A mistyped bench_mac: the bench identity gate refuses bench commands](img/01-install-setup/01-install-setup-19-wrong-mac-refused.png)

The message shows both MACs, the one the bench really has and the one your profile expects, and ends with the fix:
`if bench_mac is mistyped, fix it with ./cimp --profile <p> config --set bench_mac=<mac> (<mac>: one of the live
physical NICs above) and check it with ./cimp --profile <p> config --test; if a NIC was replaced, see REPLACE NICS`.
If the bench's value is the one you wrote down from the bench itself, run that command (and the same for `wol_mac`
when you use Wake-on-LAN; setting identity keys is refused while another CiMP session holds the bench lock, so close
it first), then run `--test` again. If you do not recognize the bench's value, you may be connected to the wrong
machine: stop and check the address.

A profile saved by an older build with a locally administered `bench_mac` (for example `02:...`) refuses every
command and prints `cimp: profile 'default' setting bench_mac is invalid (...); fix it with ./cimp --profile default
config --set bench_mac=... or remove it with --unset bench_mac`. Both fixes run even though the stored value is
invalid.

*Screenshot note: the screenshot shows the release candidate's refusal, which did not print the fix commands.*

### Quick reference

| Command | What it does | Safe to run any time? |
|---|---|---|
| `./cimp config` | Ask every setting, save the profile | Yes |
| `./cimp config --show` | Show settings and where each came from | Yes (read-only) |
| `./cimp config --set KEY=VALUE` | Change one setting | Yes (identity keys refused while the bench lock is held) |
| `./cimp config --find-bench` | Find the bench's IP by MAC, host-key checked, update the profile | Yes |
| `./cimp config --test` | Preflight checks, including the driver check and the bench identity | Yes (read-only on the bench) |
| `./cimp config --init-bench-id` | Write and pin the bench identity (types `INIT BENCH <id>`) | Only on an idle bench, only typed by you |
| `./cimp burnstate show` | Show what CiMP owes the bench | Yes (read-only) |
| `./cimp start --card <label>` | Open the 7-stage console | Yes (nothing happens until you press keys) |

[Back to contents](#contents)


---

<a id="s2"></a>

## 2. A full Green card, start to finish

This walkthrough takes one stock CMP 170HX card from "never touched" to "Green unlock burned and proven on a cold
boot". Green means the three core groups CiMP offers by default:

- **Compute / SM**: more streaming multiprocessors (on this card, 70 SMs become 126).
- **80 GB memory**: two more memory partitions switched on (64 GB becomes 80 GB).
- **PCIe**: the four bits that hold the link back from Gen3 and Gen4 are cleared.

You will go through all seven stages of `cimp start` in order:

| Stage | Name | What it is for |
|---|---|---|
| 1 | Welcome | check the bench and take a cold read of the card |
| 2 | Fuses | pick which groups to unlock |
| 3 | Brief | lock the plan and copy it to the bench |
| 4 | Auto-Hunt | find a "goldilocks" glitch window and hold it |
| 5 | Hold Gate | re-check everything and sign off |
| 6 | Burn | write the fuse rows, one `GO` at a time |
| 7 | Verify | cold power cycle, then prove the result on a fresh boot |

The screenshots in this guide were taken against a simulated bench and a synthetic card, so the numbers, addresses
and checksums you see will be different on your own bench. The layout, the keys and the words you type are the same.

> **Burning fuses cannot be undone.** Every step that writes to the card asks you to type a confirmation word
> yourself. Only a human at the keyboard types these words. Never paste them from a script, never ask an assistant
> or automation to type them for you, and never type one you have not read the screen for.

### Before you start

You need a working CiMP profile for your bench (see Section 1). For this walkthrough the profile looks
like this (example values only):

| Setting | Example value |
|---|---|
| bench host | `192.0.2.10` |
| bench MAC (`bench_mac`) | `00:00:5e:00:53:a1` (the screenshots show `02:00:00:00:00:a1`; see "About the screenshots") |
| power control | `ipmi`, BMC at `192.0.2.11` |
| card label | `card1` |

A terminal of at least **120 columns by 40 rows** is recommended. Smaller terminals hide the right-hand panel. At 120
columns some panel lines are cut off at the edge (for example the Stage 1 subtitle, `Press [R] cold read ([E] with
--ext for MIG/media), or`, or a Stage 7 hint); the `NEXT:` line at the bottom always carries the full instruction.

Two more things you will see on every screen:

- **Stage stars.** A star on a stage tab (`1:Welcome*`) means that stage finished at least once in this session. It is
  not a to-do list: `5:Hold Gate` never gets a star even after a complete burn, and `4:Auto-Hunt*` keeps its star after
  a hold is used up. Always follow the `NEXT:` line, not the stars.
- **`[STALE]` after the temperature** in the header (for example `temp:40.0C[STALE]`) means the last reading is old
  because live temperature polling is off. It is not an error.

#### The words only you type

CiMP asks for typed words before anything that changes the bench or the card. Most must be typed exactly, in
UPPERCASE, with no extra spaces. Typing anything else, pressing Esc, or pressing Enter on an empty line cancels
safely (the one exception is `GO <row>`, covered below, where a typo just asks again).

Words you will type in **this** scenario:

| Word | Where | What it means |
|---|---|---|
| `HUNT` | Stage 4 `[G]` | start the glitch hunt (hunting never burns anything) |
| `BURN 15` | Stage 6 `[B]` | start burning; the number is the count of rows shown on screen, so yours may differ |
| `GO 251` ... `GO 265` | Stage 6, once per row | burn exactly this one row; the number is the real fuse row printed on screen |
| `CYCLE` | Stage 7 `[C]` | fully power the bench off and on again (a cold cycle) |

Words you will **not** need on a clean Green run, but should recognise. Each one is owner-only and is typed by a
human at a real terminal, never by a script:

| Word | When it appears | Plain meaning |
|---|---|---|
| `BURN ALL` | Stage 6 `[A]` BurnAll (Green, Yellow, Red, or Combined plans) | "Burn all locked column writes and FF rows continuously after one `BURN <n>`." |
| `ABANDON <card>` | Stage 7 `[A]`, after a burn that could not be verified | "Give up on proving this burn; mark the card suspect and require a new plan." |
| `SUSPECT` | Stage 7 `[S]` or `[U]` after a faulted burn | "I have reviewed the fault record; let me continue." |
| `MEDIA OK <card>` | Stage 7 `[K]`, only for media groups | "I ran the real video and JPEG decode tests on the bench and they passed." |
| `I RAN THE SWEEP <card>` | the media sweep tool | "I personally ran the media sweep on the bench." |
| `INIT BENCH <id>` | `cimp config --init-bench-id` | "Write this identity file onto this bench." |
| `REANCHOR <profile>` | `cimp config --reanchor-bench-id` | "Rewrite a lost or damaged bench identity file." |
| `REBIND <profile>` | `cimp burnstate rebind` | "Move saved bench state onto a changed bench identity." |

If CiMP ever asks you for one of these during this scenario, something is not on the happy path. Stop, press Esc or
Enter on an empty line to cancel, and read the screen again before doing anything else.

---

### Stage 1: Welcome and bench check

Stage 1 proves the bench is the one you think it is and that it is safe to talk to: CiMP can log in, the Pico
glitcher is plugged in, and no GPU driver is loaded (a glitched card must never meet the driver). Then it takes a
**cold read**: a full 512-row copy of the card's fuse block, taken from a normal boot with no glitch. Everything
after this is planned from that cold read, so it has to come from the real card, freshly booted.

#### Step 1.1: open CiMP

```sh
./cimp start --card card1
```

![Stage 1 just opened](img/02-green-happy/02-green-happy-01-start.png)

**What it means:** the top line shows your profile, the bench address and the card label. The right side says
"No cold snapshot loaded yet". Nothing has been sent to the bench yet.

**If you see something else:** if CiMP says the terminal is too small, make the window bigger (120x40). If it
complains about the profile or the card label, fix the profile first (`./cimp config --show`).

#### Step 1.2: test the bench

Press:

```text
T
```

![Stage 1 bench checks](img/02-green-happy/02-green-happy-02-test.png)

**What it means:** every line should be `PASS`. `SKIP log dir readable` is normal on a first run (the folder is
made on the first hunt), and so is `SKIP card values from first read` on a card that was never read. The checks are
the same as `./cimp config --test`, including the driver check and the two bench identity lines. `[T]` also reloads
the profile, so a `bench_mac` you just set in another terminal is picked up. The bottom line says `Bench checks: ALL
PASS (0 failed)`.

*Screenshot note: in the release the driver line reads `no nvidia/nouveau driver on bench`, and the list also shows
`bench_mac is a live NIC of the bench` and `bench identity matches profile`.*

**If you see something else:**

- `FAIL bench answers ping` or `FAIL ssh to the bench`: the bench is off or the address is wrong. Power it on
  (`[P]`, which asks you to type `POWERON`) or fix the address, then press `T` again.
- `FAIL no nvidia/nouveau driver on bench`: **stop.** Do not go further until the bench boots with neither driver
  loaded. An `unknown: could not read /proc/modules` detail also fails: CiMP does not guess.
- `FAIL bench identity matches profile`: the bench answering is not the one in your profile, or `bench_mac` is
  mistyped. See "If the MAC is wrong" in Section 1.
- `FAIL PCIe root port hotplug`: follow the instruction on the line (`cimp config --set mask_pciehp=1`).

#### Step 1.3: take the cold read

Press:

```text
R
```

While it works, the status line at the bottom says `[WORKING] Capturing live cold 512-row snapshot from bench
(~15s)...`. Wait for it. When it finishes:

![Stage 1 cold read loaded](img/02-green-happy/02-green-happy-03-cold-read.png)

**What it means:** the right side now says `LOADED: card1-cold-<time>.json` with a short summary: SM count now and
after the unlock (`SM 70 -> 126`), memory now and after (`64 GB -> 80 GB`), and how many spare fuse rows the card has
(`29 used, next row 251, 236 free`). The stage tab shows `1:Welcome*` (see "Stage stars" above). The snapshot file
is saved privately under your profile folder (`~/.config/cimp/profiles/<name>/plans/`, mode 0700). Treat it as
private: it contains the card's die ID.

*Screenshot note: the release shortens the Pico name on the left to the tail of its `/dev/serial/by-id/` name, so it
no longer shows as `Pico: /dev/serial/by-`.*

**If you see something else:**

- `REFUSED` with a bench identity or MAC message: the bench answering is not the one in your profile. Do not work
  around it; check you are on the right bench.
- A cold read that says `DSOV=0`, or a message that the card is held: the bench is not freshly cold-booted. Go to
  Stage 7 and press `[C]` for a cold cycle, then come back and press `R` again.

Press `Enter` to go to Stage 2.

---

### Stage 2: Fuses (choosing the Green groups)

Stage 2 decodes the cold read and shows, for each fuse group, what the card has now and what it would have after the
unlock. It is read-only: nothing is sent to the card. For a Green run you want exactly the three core groups ticked:
Compute / SM, Memory / 80 GB and PCIe. They are ticked by default. The opt-in groups (MIG, NVDEC, NVJPG + OFA) stay
off; they are a separate pass done only after a Green burn has been proven. The red groups are never offered.

#### Step 2.1: check the selection

![Stage 2 fuse checkboxes](img/02-green-happy/02-green-happy-04-fuses.png)

**What it means:**

- Under **GREEN - CORE**, all three lines show `[x]`.
- Under **GREEN - OPT-IN**, all three show `[ ]`. These are the groups this guide calls the Yellow tier.
- The right side says `PLAN READY: 15 records (rows 251..265), 221 free left` and lists each row it will write.
- A red information line `[!] ECC cols (read-only) r6/7 b28=... b29=... r48/49 b5=...` shows the card's ECC column
  fuse bits (rows 6 and 7 bit 28 and bit 29, rows 48 and 49 bit 5). It is display only: these positions are
  contested, the line can never be selected, and no plan or burn ever touches them. If it ends with `(rows differ: see
  raw)`, the redundant rows disagree; `./cimp plan --inspect-only --all-fuses` prints the raw words. Nothing to do.

*Screenshot note: the release adds the red `ECC cols (read-only)` line, which the screenshot does not have.*

**If you see something else:** if a core group is not ticked, press `A` (select the Core 3 only). If an opt-in group
is ticked, move to it with the arrow keys and press `Space` to untick it. You can press `Space` on any line to toggle
it; the plan on the right updates live.

#### Step 2.2: save the plan

Press:

```text
Enter
```

CiMP saves the plan, checks it twice with two independent planners, and moves you to Stage 3.

On a first card whose `gpc` and `smc` were left empty in `./cimp config`, this lock fills them from the cold read
without asking anything.

**If you see something else:** if CiMP asks you to type `UPDATE`, the card does not match what your profile says
about it (a different card, or a card that was already burned). Do not type `UPDATE` unless you know why; press Esc
and check you have the right card in the bench. (`UPDATE` is expected later, before a Yellow pass on this card, when
the SM count changes from the Green burn: Section 7.)

---

### Stage 3: Brief (lock and sync)

Stage 3 freezes the plan. It records a SHA-256 checksum of the plan and of the cold read, writes a short
"pre-hunt brief" you (or a second reviewer) can read, and then copies the plan and cold read to the bench and checks
the copies match byte for byte. The hunt in Stage 4 will refuse to start until this sync has been done, so the bench
can never glitch for one plan and burn another.

#### Step 3.1: read the brief

![Stage 3 locked, not synced](img/02-green-happy/02-green-happy-05-locked.png)

**What it means:** the left side shows four `[PASS]` lines and one `[WAIT] Not synced yet`. The right side is the
brief: card, groups, before and after values, and a list of `invariants`, which should all say `PASS`. Use the Up
and Down arrows to scroll the brief.

**If you see something else:** any `FAIL` in the invariants list means the plan is not safe to burn. Do not continue;
go back to Stage 1 and take a fresh cold read.

#### Step 3.2: lock and sync to the bench

Press:

```text
S
```

![Stage 3 synced](img/02-green-happy/02-green-happy-06-synced.png)

**What it means:** the fifth line now says `[PASS] Bench plan synced & SHA verified`, and the bottom line says
`Plan locked & synced!`.

**If you see something else:** if the sync fails, press `T` in Stage 1 to recheck the bench connection, then come
back and press `S` again. If you press `Enter` without syncing, CiMP asks you to type `SYNC` (sync now) or `SKIP`
(look at Stage 4 without being able to hunt). Choose `SYNC`.

Press `Enter` to go to Stage 4.

---

### Stage 4: Auto-Hunt (finding a goldilocks hold)

Fuses on this card can only be written inside a short "goldilocks" window: the card's supply voltage is dipped for a
moment at just the right time during boot, deep enough to open the window but not so deep that the card falls off the
bus. Stage 4 runs that search for you, one boot at a time, and stops on its own when a window is open and held. A hunt
**never** burns anything. Expect several reboots of the bench while it runs.

#### Step 4.1: pick a hunt mode

![Stage 4 before launch](img/02-green-happy/02-green-happy-07-hunt.png)

**What it means:** current CiMP lists six Stage 4 modes (`1` Adaptive Turbo with `[A]` SubMode, `2` Slow Single-Dip,
`3` Community Train Ladder, `4` Init-Phase Scan, `5` Push3 Overlap, `6` Watch Active Run read-only dashboard; the
screenshot above is from an earlier 5-mode build). For a stock card (`SM now=70`), mode `1` (Adaptive Turbo, default)
or mode `3` (Community Train Ladder) is the usual first choice; mode `2` (Slow Single-Dip) suits an already-burned
card, and mode `6` only watches a hunt that is already running.

Press `1` (Adaptive Turbo) or `3` (Community Train Ladder) to select your mode:

```text
1
```

The `>` marker moves to the chosen preset.

#### Step 4.2: launch the hunt

Press `G`, then type `HUNT` and press `Enter`:

```text
G
HUNT
```

![Stage 4 launch prompt](img/02-green-happy/02-green-happy-08-hunt-confirm.png)

**What it means:** the box explains what will run, the shot limit, the temperature band, and that hunting never
burns. Typing `HUNT` (uppercase, exactly) is your go-ahead. Only you type it.

**If you see something else:** if the prompt says `Type DISCARD HOLD` instead, a goldilocks window is already being
held from earlier. Press Esc. Unless you really mean to throw that hold away, go to Stage 5 instead (`V`).

#### Step 4.3: watch it work

![Stage 4 hunt running](img/02-green-happy/02-green-happy-09-hunt-running.png)

The line to trust is `RUNNER: RUNNING pid <number>`: the hunt has started. For the first few seconds `PHASE` says
`STARTING (waiting for the first runner log)` and the shot list says `(hunt running; waiting for the first shot)`.
Within a few seconds `PHASE` changes to `POWER CYCLE (bench is OFF on purpose ...)` and then `SHOOTING`. **Do not press
`G` again.**

*Screenshot note: the screenshot shows the release candidate, which still said `IDLE (no run active ...)` and "no shots
recorded yet; press [G]" during these first seconds.*

![Stage 4 shots](img/02-green-happy/02-green-happy-10-hunt-shots.png)

**What it means:** each shot appears in the SHOTS list. The `COMPASS` line tells you where the last shot landed:

- `0x55 UNDER`: too shallow, nothing happened. Normal.
- `0x00 OVER` / `LINK LOSS OR POISON (TOO DEEP)`: too deep. The hunt recovers and keeps going. Normal.
- `GOLDILOCKS SHOT (NOT HELD)` with `DSOV=0` and `CRC=0x00000055`: a shot landed in the window. The hunt now checks
  that the window stays open (the shot line says `held for the active sense`) before it calls it a hold.
- `GOLDILOCKS HELD`: the window is open and held. The hunt stops by itself.

In the example above the first shot was too shallow, the second too deep, and the third landed in the window.

Keep an eye on `TEMP` and `FAN`. `FAN: OK, in band` is what you want.

**If you see something else:**

- To stop cleanly, press `P` (it stops after the current boot). Never pull power during a hunt.
- If the hunt ends without a goldilocks, it simply stops; nothing was written. Try another mode or ask the bench
  owner for this card's hunt history.
- If a manual `./cimp hunt dwell` or sweep looks binary (`under -> lost` with zero counted stalls), make sure shot 1 is
  a benign shallow warm-up (`--warmup shallow`, now the default for `dwell`) so the deep cell runs on a parked rail
  instead of tipping the boot on unparked shot 1 (Stage 4 adaptive modes already do this automatically).

When the hunt holds a goldilocks window, CiMP moves you to Stage 5 by itself.

---

### Stage 5: Hold Gate (sign-off)

Stage 5 is the last look before anything permanent happens. While the window is held, CiMP asks the bench whether
the window is really open, checks that the burner code on your side has no local edits, checks the burner tools on
the bench against pinned checksums, checks the plan and cold read once more, and writes a "pre-burn brief". You then
sign off on that exact brief. Your sign-off is tied to the brief's checksum, so if anything changes, the sign-off no
longer counts.

#### Step 5.1: read the gate

![Stage 5 gate](img/02-green-happy/02-green-happy-11-hold-gate.png)

**What it means:** four `[PASS]` lines (window open, clean tree, bench tools pinned, plan and snapshot
cross-checked). `[WAIT] ArmCheck` is optional and you skip it here (see below). `[WAIT] Operator & Brief
Verification Sign-Off` is waiting for you. Read the brief on the right (Up and Down to scroll): the groups, the
before and after values and the list of rows should match what you chose in Stage 2.

**If you see something else:** any `[FAIL]` line blocks the burn. Press `R` to run the checks again. If
`Live Goldilocks Window` fails, the hold was lost: go back to Stage 4 and hunt again.

> **Do not press `A` (ArmCheck) on a normal run.** It is a test that uses up the held window. After it, you would
> need a full cold cycle (Stage 7 `[C]`) and a brand new hunt before you could burn.

#### Step 5.2: sign off

When you have read the brief and agree with it, press:

```text
C
```

![Stage 5 signed](img/02-green-happy/02-green-happy-12-signed.png)

**What it means:** the last line becomes `[PASS] ... CONFIRMED (<checksum>...)` and the screen says
`READY: Press [B] for Stage 6 Interactive Burn.` (The `5:Hold Gate` tab never gets a star; that is expected.)

Press `B` to go to Stage 6.

---

### Stage 6: Burn (one GO per row)

Stage 6 hands your terminal to the burner on the bench. The burner shows you every row it will write, asks you once
to confirm the whole burn, and then asks again before **each** row. Each answer is a separate, human decision, and
you can stop cleanly between any two rows. The first row is a "test row": if anything is wrong, it shows up here,
before most of the plan is written.

#### Step 6.1: what you will type

![Stage 6 before launch](img/02-green-happy/02-green-happy-13-burn-stage.png)

**What it means:** CiMP shows, ahead of time, exactly what you will type: `BURN 15`, then `GO 251` through
`GO 265`. Your numbers come from your own plan.

`[X]` (Test Row 1 only) burns just the first row and stops. You do not need it on this run; after it, the rest of the
rows need a new cold cycle and a new hold.

#### Step 6.2: start the burn

Press:

```text
B
```

![Stage 6 BURN prompt](img/02-green-happy/02-green-happy-14-burn-prompt.png)

**What it means:** the burner checks the tools, the plan and the card one last time (`die ID rows 8-15 match the
snapshot`, `rows 0-487 match the snapshot`, `window: open`), lists all 15 rows, and asks:
`Type BURN 15 to go on, anything else aborts`.

Type, then press `Enter`:

```text
BURN 15
```

**If you see something else:** if any check above the list says `REFUSED`, `MISMATCH` or `window: closed`, do not
type anything. Press `Enter` on an empty line to abort; nothing has been written.

#### Step 6.3: GO, one row at a time

![Stage 6 first GO](img/02-green-happy/02-green-happy-15-go-first.png)

**What it means:** the burner says `armed` and shows the first row: its number, the value it will write and what it
changes. Type the row number it shows, then `Enter`:

```text
GO 251
```

It answers `row 251: programmed ..., read back OK, controller OK` and asks for the next row. Repeat for each row
(`GO 252`, `GO 253`, ... `GO 265`). Always use the row number printed in the prompt, not the position in the list.

If you mistype, nothing happens to the card; it simply asks again:

![Stage 6 typo re-prompt](img/02-green-happy/02-green-happy-15b-go-typo.png)

**To stop part way:** type `STOP` (or press Ctrl-C) at a `GO` prompt. The burner stops cleanly between rows. Then go
straight to Stage 7: `[C]` cold cycle and `[V]` verify, which tells you exactly which rows landed. Do not reboot the
bench yourself and do not start a new hunt.

#### Step 6.4: burn complete

![Stage 6 complete](img/02-green-happy/02-green-happy-16-burn-done.png)

**What it means:** `done: 15 record(s) programmed this run; 15 of the plan's 15 now on the card.` and the banner
`BURN COMPLETE (rc=0)`. The burner reminds you the card is still armed: the result is **not proven yet**. Only a
cold boot followed by a cold read can prove it. The burner's own last line says `Next: full power off (a cold boot),
then vfi_snap.py --rows and vfi_burn.py verify.` That is exactly what Stage 7 `[C]` and `[V]` do for you; do not run
those bench tools by hand.

**If you see something else:** any `STOP:` line or a return code other than `rc=0` means the burn did not finish
normally. Do not retry. Go to Stage 7 `[C]` and `[V]` and read what they report.

Press `Enter` to return to CiMP. It opens Stage 7.

---

### Stage 7: Verify (cold cycle, then prove it)

Fuse values only take effect on a cold boot, and a read taken in the same session as the burn can lie. Stage 7
therefore does two things in order: `[C]` turns the bench fully off for at least 45 seconds and back on, and checks
that the bench really rebooted (its `boot_id` changed); then `[V]` takes a fresh cold read and compares every target
register and row with the plan. Until `[V]` passes, CiMP remembers that a verify is owed and blocks new hunts and
burns.

#### Step 7.1: the receipt screen

![Stage 7 after burn](img/02-green-happy/02-green-happy-17-stage7.png)

**What it means:** `1. [C] Cold cycle ... Status: pending` and `2. [V] ... COLD VERIFY OWED (run [C] first, then [V])`.

#### Step 7.2: cold cycle

Press `C`, read the box, then type `CYCLE` and press `Enter`:

```text
C
CYCLE
```

![Stage 7 CYCLE prompt](img/02-green-happy/02-green-happy-18-cycle-prompt.png)

**What it means:** the box explains the bench will be powered fully off for 45 seconds and booted normally, with no
glitch. No fuses are written by a cycle.

![Stage 7 cycle waiting](img/02-green-happy/02-green-happy-18b-cycle-wait.png)

Wait. **Do not press Ctrl-C while the bench is power cycling.** It takes about a minute.

![Stage 7 cycle done](img/02-green-happy/02-green-happy-19-cycle-done.png)

**What it means:** `COLD CYCLE VERIFIED: boot_id changed (<old> -> <new>)` and a reminder that the cold verify is
still owed.

**If you see something else:** if it says the `boot_id` did not change, or the bench did not come back, do not
press `[V]` yet. Check the bench power and console, then run `[C]` again.

Press `Enter` to return.

#### Step 7.3: verify

![Stage 7 ready for verify](img/02-green-happy/02-green-happy-20-stage7-after-c.png)

Step 1 now says `COLD CYCLED (boot_id ...)` and step 2 says `COLD VERIFY OWED -> press [V] now!`. Press:

```text
V
```

![Stage 7 verify complete](img/02-green-happy/02-green-happy-21-verify-complete.png)

**What it means:** `[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!` and a before and after receipt:

- `Compute SMs: 70 -> 126`
- `Memory HBM: 64 GB (8/12) -> 80 GB (10/12)`
- `PCIe bits: 4/4 set -> 0/4 set`

On the right, the cold read starts with a line such as `0000:05:00.0 driver=None verdict: under/stock (DSOV=1)`.
That verdict describes the boot (a normal, un-glitched cold boot, which is what a verify needs); it says nothing about
whether the unlock took. The result is the left-pane receipt and the lines `COMPLETE: all 15 records are on the card`
and `fuseplan no-op check: OK` (planning again from the new read finds nothing left to burn). The post-burn snapshot
is saved privately under your profile.

The key bar still shows `[U]UsePartial->2` after a complete verify. It does not apply here; do not press it.

**If you see something else:**

- `PARTIAL`: only some rows landed. Do not re-burn blindly. Press `U` to load the verified post-burn read into Stage 2;
  CiMP plans only the remaining rows.
- A `FAIL`, a mismatch, or a refusal: stop and ask the bench owner. Do not use `[A]` (`ABANDON`) or `[S]`
  (`SUSPECT`) unless the owner tells you to; those are owner decisions.

Press `Q` to quit. With nothing owed, CiMP exits straight away.

---

### Afterwards: check the saved state from the command line

CiMP keeps a small state file per profile that records anything still owed (an armed bench, a verify not yet done, a
suspect card). After a clean run it should show nothing owed.

```sh
./cimp burnstate show | head -3
```

![burnstate summary](img/02-green-happy/02-green-happy-22-burnstate.png)

**What it means:** the `state:` line should read:

```text
state: armed=none | verify_required=0 | suspect=0 | replan_required=0 | media_functional_owed=0 | partial_pending=0 | retired=0 ...
```

All zeros and `armed=none`: nothing is owed and the bench is free for the next card.

The full output (without `head`) also prints the state file itself:

```sh
./cimp burnstate show
```

![burnstate file](img/02-green-happy/02-green-happy-23-burnstate-json.png)

Look for `"armed_boot_id": ""` (not armed), `"last_verified_rc": 0` (the last cold verify passed) and a
`fresh_cold_captures` entry for your card with `"dsov": 1`.

**If you see something else:** any non-zero count on the `state:` line means something is still owed. Do not delete
or edit the state file. Open `./cimp start --card card1` and follow the `NEXT:` line; it tells you what to do.

### Quick reference for this run

| Stage | Keys | You type |
|---|---|---|
| 1 | `T`, `R`, `Enter` | (nothing) |
| 2 | check `[x]` on the three core groups, `Enter` | (nothing) |
| 3 | `S`, `Enter` | (nothing) |
| 4 | `2`, `G` | `HUNT` |
| 5 | read the brief, `C`, `B` | (nothing) |
| 6 | `B` | `BURN 15`, then `GO 251` ... `GO 265` |
| 7 | `C`, then `V`, then `Q` | `CYCLE` |
| after | `./cimp burnstate show` | (nothing) |

[Back to contents](#contents)


---

<a id="s3"></a>

## 3. An interrupted burn, and how to resume it

This section shows what happens when a fuse burn is stopped part way, and how to finish it safely later. You will:

1. stop a burn on purpose at a `GO <row>` prompt by typing `STOP`,
2. read the "BURN STOPPED CLEANLY" banner,
3. cold power cycle the bench (`[C]`) and verify the card (`[V]`), which reports `PARTIAL N of M`,
4. reload the verified result (`[U]`), re-lock and re-sync the shorter plan, hunt a new hold, and burn again,
5. stop a second time with Ctrl-C instead of `STOP`,
6. quit CiMP while a verify is still owed (`QUIT`), start it again, and see that nothing was forgotten,
7. finish the last rows and get a `COMPLETE` receipt.

Everything here was recorded on a simulated bench with a synthetic card named `card1`. Addresses are documentation
examples (`192.0.2.10` for the bench, `192.0.2.11` for its power controller). Your row numbers, counts and SM numbers
will differ; the order of steps will not.

### Before you start: the words you type

CiMP never types a confirmation word for you. Every word below is typed by the person at the keyboard, exactly as
shown, and then Enter. If you are ever unsure, press Esc or Enter on an empty line: that cancels and changes nothing.

| You type | Where | What it means |
|---|---|---|
| `BURN <n>` | burn screen, once | "Yes, start burning these `<n>` rows." `<n>` is the count printed on the screen, for example `BURN 11`. |
| `GO <row>` | burn screen, once per row | "Yes, burn this one row." `<row>` is the fuse row number printed on screen (for example `GO 255`), not 1, 2, 3. `go 255` also works. A typo just asks again. |
| `STOP` (or `ABORT`) | at any `GO <row>` prompt | "Stop here." The rows already burned stay burned; the rest are not touched. |
| `CYCLE` | Stage 7 `[C]` | "Yes, power the bench fully off and on again." |
| `HUNT` | Stage 4 `[G]` | "Yes, start a new hunt for a hold." Hunting never burns anything. |
| `QUIT` | `[Q]` when the bench is armed or a verify is owed | "Close the console anyway; I know work is still owed." |

Two more words can appear in this scenario only if something went wrong. Only the owner of the bench should type them,
and only after reading why they are asked:

- `SUSPECT`: asked at Stage 7 `[U]` (or `[S]`) only when the earlier burn ended with a fault rather than a clean stop.
  Typing it records that the owner has reviewed the fault. A clean `STOP` or Ctrl-C never asks for it.
- `ABANDON card1` (the word `ABANDON`, a space, then your card label): Stage 7 `[A]`, the last resort when a cold verify
  can never succeed. It retires the plan and snapshot. You do not need it here, and you should not use it to "skip" a
  verify.

---

### Step 1: Start at Stage 6 with a burn ready

You reach Stage 6 the normal way (Stage 1 read, Stage 2 groups, Stage 3 lock and sync, Stage 4 hunt, Stage 5 sign-off).
Stage 6 tells you exactly what you will type.

![Stage 6 ready](img/03-resume-interrupted/03-resume-interrupted-01-stage6-ready.png)

**What it means:** all gates passed. This plan has 11 rows, `255` to `265`, so you will type `BURN 11`, then `GO 255`,
`GO 256`, and so on.

**If you see something else:** a red `BLOCKED` line means an earlier step is not finished; read it and follow the
stage it names.

### Step 2: Launch the burn and arm it

```text
[B]
BURN 11      (type it, then Enter)
```

The screen switches to the burner. It lists every row, then asks for `BURN 11`.

![Burner asks for BURN 11](img/03-resume-interrupted/03-resume-interrupted-02-burn-prompt.png)

**What it means:** the list is the full plan for this card. Read it once. After `BURN 11` the burner prints `armed`
and asks for the first row.

**If you see something else:** typing anything other than `BURN 11` cancels before anything is armed. That is safe;
you go back to the console and Stage 7 will still ask for `[C]` and `[V]` (CiMP is cautious and treats every stop the
same way).

### Step 3: A typo at the GO prompt is harmless

```text
GO 25        (a typo: the row is 255)
GO 255
go 256       (lower case is fine)
```

![Typo asks again](img/03-resume-interrupted/03-resume-interrupted-03-typo-reprompt.png)

**What it means:** `got 'GO 25', type exactly GO 255` is the burner asking again. Nothing was burned and nothing was
stopped. Each accepted row prints `programmed ..., read back OK, controller OK`.

![Waiting at GO 257](img/03-resume-interrupted/03-resume-interrupted-04-go-prompt-row257.png)

### Step 4: Stop on purpose with STOP

At the prompt for the next row:

```text
STOP
```

![Burn stopped cleanly](img/03-resume-interrupted/03-resume-interrupted-05-after-stop.png)

**What the banner means, line by line:**

- `BURN STOPPED CLEANLY (rc=2)`: you stopped it. This is not an error.
- `CONSERVATIVE ARMED HOLD`: the burn hardware on the card is still switched on. Do not touch the card, do not start
  another hunt, and do not reboot the bench by hand. The cold power cycle in Stage 7 switches it off.
- `cold verify owed`: CiMP wrote a note on disk that this card must be read cold before anything else happens. That
  note survives closing CiMP (Step 12 shows this).
- `NO HARDWARE FAULT`: the rows marked `programmed` passed their read-back. Only the cold verify proves they stuck.
- `remaining rows were NOT touched`: rows 257 to 265 are still blank.

Press Enter to return to the console.

A `STOP` or Ctrl-C typed at a `GO` prompt happens between rows: no row was being programmed, so the cold cycle in
Stage 7 is safe. After any stop (`rc=2`) or fault (`rc=3`), CiMP's refusals end with a warning: `BUT if the faulting
row may have half-taken (a PROGRAM fault or a stop mid-row), do NOT cold-boot and do NOT cycle or verify yet`. That
warning is for a burn that ended while a row was being written (the connection dropped, or the burner reported a
PROGRAM problem). If that is your case, or you are not sure, stop, keep the window open, copy the burn journal from
the bench, and call the owner (Section 4, Step 10).

**If you see something else:** a banner saying `FAULT` or a return code other than `rc=2` or `rc=0` means the stop was
not clean. Do not cycle on your own: follow Section 4, Step 7 (stop, copy the journal, call the owner).

### Step 5: The console blocks a second burn

![Stage 6 blocked](img/03-resume-interrupted/03-resume-interrupted-06-stage6-blocked.png)

**What it means:** `BLOCKED: Previous burn/fault requires a cold power cycle`. This is the safety lock. Press Enter (or
`7`) to go to Stage 7.

```text
[Enter]
```

![Stage 7 owed](img/03-resume-interrupted/03-resume-interrupted-07-stage7-owed.png)

Stage 7 shows two steps: `1. [C] Cold cycle ... Status: pending` and `2. [V] ... COLD VERIFY OWED`.

**If you press the keys in the wrong order:** nothing bad happens. `[V]` before `[C]` is refused, and `[U]` before `[V]`
is refused:

![V before C refused](img/03-resume-interrupted/03-resume-interrupted-08-v-before-c.png)

![U before V refused](img/03-resume-interrupted/03-resume-interrupted-09-u-before-v.png)

The release words the first refusal as `REFUSED: controller armed: the card is still armed from the last burn or
arm-check (rc=2); press Stage 7 [C] to cold-cycle first.`

*Screenshot note: the screenshot shows the release candidate's wording, "a hold is active".*

### Step 6: Cold power cycle

```text
[C]
CYCLE
```

![Type CYCLE](img/03-resume-interrupted/03-resume-interrupted-10-cycle-prompt.png)

The box explains what will happen: the bench is powered fully off for at least 45 seconds, then booted normally with no
glitch, and CiMP checks that the bench really rebooted (its `boot_id` changed).

![Cycle running](img/03-resume-interrupted/03-resume-interrupted-11-cycle-running.png)

Do not press Ctrl-C while this runs. Wait for:

![Cycle done](img/03-resume-interrupted/03-resume-interrupted-12-cycle-done.png)

**What it means:** `COLD CYCLE VERIFIED: boot_id changed`. The burn hardware is off now. The verify is still owed.
Press Enter.

![Stage 7 after cycle](img/03-resume-interrupted/03-resume-interrupted-13-stage7-cycled.png)

**If you see something else:** `REFUSED` or a timeout means the bench did not come back. Check the bench power and
network, then press `[C]` again. Never delete files to get past it.

### Step 7: Cold verify: PARTIAL N of M

```text
[V]
```

It takes a few seconds: CiMP reads all 512 fuse rows from the cold card twice and compares them with the plan.

![Cold verify running](img/03-resume-interrupted/03-resume-interrupted-14-verify-running.png)

![PARTIAL 2 of 11](img/03-resume-interrupted/03-resume-interrupted-15-verify-partial.png)

**What it means:**

- `[PARTIAL] 2 of 11 rows cleanly burned & verified (NO FAULT)`: exactly the two rows you said `GO` to are on the card.
  The right pane names them (`rows [255, 256]`).
- The receipt `Compute SMs: 76 -> 78` compares this cold read with the snapshot the plan was made from (not with the
  stock card), so after several partial runs the numbers only show the latest step. The release says so under the
  receipt: `(counts this plan only: BEFORE is the snapshot this plan was built from)`.
- The three blue lines are your to-do list: `[U]`, then Stage 3 `[S]`, then a fresh hunt in Stage 4.

**If you see something else:**

- `COMPLETE`: every row landed (you stopped after the last one). Skip to Step 14.
- `NOTHING PROGRAMMED (verified on cold boot): 0 of 11 rows on the card`: you stopped before the first `GO` landed.
  The owed verify is cleared and the plan is still the right one. Follow the `NEXT:` line: `press [4] then [G] for a
  fresh hold with the same plan` (no `[U]` and no new sync needed). The card is still stock, so use hunt mode `1`
  (Adaptive Turbo) or `3` (Community Train) as in Section 2.
- A row count that does not match what you typed, or any red `MISMATCH`: stop and ask the bench owner. Do not burn again.

### Step 8: Reload the remaining rows with [U]

```text
[U]
```

![After U, Stage 2](img/03-resume-interrupted/03-resume-interrupted-16-after-U.png)

**What it means:** the verified cold snapshot is now the starting point. Stage 2 shows only the rows still needed
(`PLAN READY: 9 records (rows 257..265)`). The same three Green groups stay ticked. You are not asked for `UPDATE`
here, because this snapshot came straight from the verify.

**If you see something else:** `[U]` is refused while a verify is owed, after a media-engine burn, or after a fault the
owner has not acknowledged with `SUSPECT`.

### Step 9: Re-lock and re-sync in Stage 3

```text
[Enter]      (Stage 2: save the plan, go to Stage 3)
[S]          (Stage 3: lock and sync to the bench)
```

![Locked, not synced](img/03-resume-interrupted/03-resume-interrupted-17-stage3-locked.png)

![Locked and synced](img/03-resume-interrupted/03-resume-interrupted-18-stage3-synced.png)

**What it means:** the shorter plan has a new SHA-256 fingerprint and is copied to the bench. `[PASS] Bench plan synced
& SHA verified` must be green before Stage 4 will hunt. The old hold was used up by the burn, so you must hunt again.

### Step 10: Hunt a fresh hold

```text
[Enter]      (Stage 4)
2            (Slow Single-Dip preset, or 1 for Adaptive Turbo on an already-burned card)
[G]
HUNT
```

If nothing has landed on the card yet (it still shows `SM now=70`), use mode `1` (Adaptive Turbo) or `3` (Community
Train) as on a stock card.

![Stage 4 preset](img/03-resume-interrupted/03-resume-interrupted-19-stage4.png)

![Type HUNT](img/03-resume-interrupted/03-resume-interrupted-20-hunt-prompt.png)

![Hunt running](img/03-resume-interrupted/03-resume-interrupted-21-hunt-running.png)

When a hold is found, CiMP moves to Stage 5 by itself:

![Stage 5 fresh hold](img/03-resume-interrupted/03-resume-interrupted-22-stage5-hold.png)

```text
[C]          (Stage 5: sign off on the brief after reading it)
[B]          (go to Stage 6)
```

![Stage 5 signed](img/03-resume-interrupted/03-resume-interrupted-23-stage5-signed.png)

![Stage 6 with 9 rows](img/03-resume-interrupted/03-resume-interrupted-24-stage6-ready-9.png)

**What it means:** Stage 6 now says `BURN 9` and `GO 257 .. GO 265`. Row 257 is the new test row.

### Step 11: Stop with Ctrl-C instead

Ctrl-C at a `GO` prompt is the same as `STOP`.

```text
[B]
BURN 9
GO 257
Ctrl-C       (at the GO 258 prompt)
```

![Waiting at GO 258](img/03-resume-interrupted/03-resume-interrupted-25-go-prompt-row258.png)

![After Ctrl-C](img/03-resume-interrupted/03-resume-interrupted-26-after-ctrlc.png)

**What it means:** `^C`, then `aborted before row 258: 1 record(s) programmed this run` and the same `BURN STOPPED
CLEANLY (rc=2)` banner as Step 4. Treat it exactly the same: Stage 7 `[C]`, then `[V]`.

**If you see something else:** press Ctrl-C only while the burner is waiting for you to type. Never press it during
Stage 7 `[C]` while the bench is powering off and on.

### Step 12: Quit with a verify owed, then start again

Press Enter to return to the console, then:

```text
[Q]
```

![Type QUIT](img/03-resume-interrupted/03-resume-interrupted-27-quit-prompt.png)

**What it means:** CiMP warns that the bench is armed and still needs a cold cycle. Closing the console changes nothing
on the bench; the "owed" note stays on disk.

Only the exact upper-case word works. Typing `quit` in lower case cancels:

![lower-case quit cancels](img/03-resume-interrupted/03-resume-interrupted-28-quit-lowercase.png)

Now really quit:

```text
[Q]
QUIT
```

![Exited](img/03-resume-interrupted/03-resume-interrupted-29-quit-done.png)

Start it again later with the same card:

```sh
./cimp start --card card1
```

![After restart](img/03-resume-interrupted/03-resume-interrupted-30-restart.png)

**What it means:** CiMP remembered. The right pane says `COLD CYCLE REQUIRED (bench armed/burned) -> Stage 7 [C]` and
`Earlier session (card1): STOPPED CLEANLY / ABORTED (rc=2 ...)`. The snapshot it shows is the last *verified* one,
labelled `LAST VERIFIED (before the unverified burn): <file>` with `FF rows: stale until Stage 7 [V] verifies the last
burn (rows burned since)`, and the `next row` figure is hidden: rows burned since are not in it until `[V]` runs.

*Screenshot note: the screenshot shows the release candidate, which labelled this snapshot `LOADED:` and still showed
`next row 257`.*

Reading the card now is refused, as it should be:

```text
[R]
```

![R refused after restart](img/03-resume-interrupted/03-resume-interrupted-31-restart-R-refused.png)

```text
7
```

![Stage 7 after restart](img/03-resume-interrupted/03-resume-interrupted-32-restart-stage7.png)

### Step 13: Cycle, verify, reload, hunt again

Exactly as Steps 6 to 10:

```text
[C]  CYCLE   (wait for COLD CYCLE VERIFIED, then Enter)
[V]
```

![PARTIAL 1 of 9 after restart](img/03-resume-interrupted/03-resume-interrupted-33-restart-verify-partial.png)

`PARTIAL: 1 of 9 records are on the card (rows [257])`: the row burned before you quit is confirmed. Then:

```text
[U]  [Enter]  [S]  [Enter]  1  [G]  HUNT   (wait for Stage 5)
[C]  [B]
```

![Stage 6 with 8 rows](img/03-resume-interrupted/03-resume-interrupted-34-stage6-ready-8.png)

### Step 14: Finish the burn

```text
[B]
BURN 8
GO 258
GO 259
...
GO 265
```

![Burn complete](img/03-resume-interrupted/03-resume-interrupted-35-final-burn-done.png)

**What it means:** `8 of the plan's 8 now on the card` and `BURN COMPLETE (rc=0)`. The card is still armed: you still
need `[C]` and `[V]`.

```text
[Enter]                (back to the console; it opens Stage 7 by itself after BURN COMPLETE)
[C]  CYCLE             (wait, then Enter)
[V]
```

(A second `[Enter]` is only needed after a `STOP`, where the console lands on Stage 6 `BLOCKED` first, as in Step 5.)

![Complete](img/03-resume-interrupted/03-resume-interrupted-36-final-verify-complete.png)

**What it means:** `[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!` and `fuseplan no-op check: OK` (the planner finds
nothing left to burn). In this example memory went to 80 GB and all four PCIe limit bits are cleared. The receipt
counts only this last plan (its BEFORE is the snapshot of the last partial reload), so it can show `Compute SMs: 126
-> 126` and the header `SM 126->126` even though the card went from 70 to 126 overall; the release prints `(counts
this plan only: ...)` under it. Now it is safe to press `[Q]`; no `QUIT` word is asked.

**If you see something else:** `PARTIAL` again means a row was skipped; repeat from Step 8. Anything red that you do
not understand: stop, leave the bench as it is, and ask the bench owner. Never delete `bench-burnstate.json`.

### Quick reference: after any interrupted burn

| Situation | Do this |
|---|---|
| Typed `STOP`, pressed Ctrl-C, or cancelled at `BURN <n>` | Stage 7 `[C]` (`CYCLE`), then `[V]` |
| `[V]` says `PARTIAL N of M` | `[U]`, Stage 3 `[S]`, Stage 4 `[G]` (`HUNT`), Stage 5 `[C]`, Stage 6 `[B]` |
| `[V]` says `COMPLETE` | done; `[Q]` |
| Need to leave the bench | `[Q]`, type `QUIT`; later `./cimp start --card <label>` and go to Stage 7 |
| CLI instead of the console | `./cimp cycle`, then `./cimp burn verify --card <label> --capture` |

[Back to contents](#contents)


---

<a id="s4"></a>

## 4. When a burn does not go to plan: every burner outcome

This section walks through every way a burn can end, what each ending means, and exactly what to do next. Every
screen here was captured against a practice (fake) bench, so the card, addresses and die IDs are made up. On a real
bench the same commands print the same kinds of messages; some wording around the fake card (for example a line
that says `[FAKE scenario ...]` or `[FAKE: not run]`) appears only in practice.

Before you start, a few words you will see a lot:

- **The window.** The card can only be written while it is held in a special state after a glitch boot (the
  "hold"). `DSOV 0` means the window is open; `DSOV 1` means it is closed. A window is used up by any burn attempt
  that reaches the bench, even one that writes nothing.
- **A cold cycle.** A full power off and power on of the bench (`./cimp cycle`, or Stage 7 `[C]` in the menu). It
  closes the window and starts a fresh boot.
- **A cold verify.** After a cold cycle, CiMP reads all 512 fuse rows and compares them with the plan
  (`./cimp burn verify --card card1 --capture`, or Stage 7 `[V]`).
- **The exit code.** Every burn ends with a number. In these screenshots it is printed on the last line as
  `[exit code N]`. In your own terminal you can see it by typing `echo $?` straight after the command.

#### Typed confirmation words: only a human types them

At several points CiMP stops and asks you to type a word or phrase exactly. These words exist so that a person,
looking at the screen, takes responsibility for a step that cannot be undone or that unlocks the bench. **Only the
human at the keyboard types them. Never paste them from a script, never let a helper program or an AI assistant
type them for you, and never type one you do not understand.** The ones you meet in this section:

| You type | When | What it means |
|---|---|---|
| `CYCLE` | `./cimp cycle` or Stage 7 `[C]` | "Power the bench fully off and on now." |
| `BURN <n>` (for example `BURN 15`) | start of `./cimp burn run` | "Yes, write these n records. I know this cannot be undone." |
| `GO <row>` (for example `GO 251`) | before each row during `./cimp burn run` | "Write this one row now." A typo just asks again; `STOP` or Ctrl-C stops cleanly. |
| `SUSPECT` | `./cimp burnstate ack-suspect` or Stage 7 `[U]`/`[S]` | **Owner only.** "I reviewed the fault and accept the card's state." |
| `ABANDON <card>` | `./cimp burnstate clear-verify` or Stage 7 `[A]` | **Owner only.** Gives up on a verify that cannot be completed. |
| `COMPLETE-PARTIAL` | `./cimp burn run --complete-partial` | **Owner only.** Finish a half-written row. Never in the menu. |
| `FORCE CYCLE PARTIAL <card>` | `./cimp cycle` while a half-written row is recorded | **Owner only.** Cold cycle even though it makes the half-written row permanent. |

Other words you may see elsewhere in this guide (`GO`, `ABANDON`, `SUSPECT`, `REBIND`, `REANCHOR`, `INIT BENCH`,
`ENABLE`, `I RAN THE SWEEP`, `MEDIA OK`) follow the same rule: a human reads the screen, then a human types them.

#### The outcomes at a glance

| Exit code | Name | Was anything written? | What you do next |
|---|---|---|---|
| 0 | done | Yes, every row asked for | Cold cycle, then cold verify. |
| 1 | refused | No | Read the reason. Cold cycle before trying again. |
| 2 | aborted | None if you stopped at `BURN`; maybe some rows if you stopped at a `GO` | Cold cycle, then cold verify. |
| 3 | fault | Unknown: treat the card as suspect | **Stop.** Do not retry. Call the owner. |
| 4 | not in the window | No | Cold cycle, get a new hold, try again. |
| 5 | wrong card | No | Stop. Check which card is in the bench. |
| 1, from a second session | lock busy | No (your second command did nothing) | Wait for the first session to finish. |

The setup for this walkthrough: one card labelled `card1`, a plan of 15 records (rows 251 to 265), and a bench that
has already been registered with `./cimp config --init-bench-id`.

---

### Step 1: Check the window before you burn

```
./cimp burn status --card card1
```

This only reads the fuse controller. It never writes and it does not use up the window.

![Window closed](img/04-faults/04-faults-01-status-window-closed.png)

**What it means.** `DSOV 0x00000001` and `window: closed`: the card is booted normally, not held. The exit code is
**4**. Nothing is wrong; you simply do not have a hold yet. Go back to the hunt (Stage 4) and get one.

When the hunt has a hold, the same command shows this:

![Window open](img/04-faults/04-faults-02-status-window-open.png)

**What it means.** `DSOV 0x00000000`, `EFP 0x00000001`, `PLM 0xffffffff` and `window: open`. Exit code **0**. You
may now burn.

**If you see something else:** if the command cannot reach the bench, or prints `REFUSED`, read the reason on the
screen and fix that first. Do not start a burn on a window you have not checked.

---

### Step 2: Exit code 1: refused

```
./cimp burn run --card card1
```

The burner runs its own host checks on the bench before it touches the card. If one fails, it refuses.

![Refused](img/04-faults/04-faults-03-rc1-refused.png)

**What it means.** `REFUSED: host check: ...` and `[exit code 1]`. **Nothing was written to the card.** The line in
the middle names the reason (in this practice run, a made-up "pci-stub not bound"; on a real bench it says what
actually failed). The last `NOTE:` matters: CiMP has marked this boot as **used**. Even though nothing was written,
some checks may have touched the controller, so you must cold cycle before the next attempt.

If you try again on the same boot, CiMP refuses straight away:

![Boot already used](img/04-faults/04-faults-04-refused-boot-used.png)

**What to do.** Fix the reason the burner gave. Then cold cycle (Step 3), get a new hold, and start again.

---

### Step 3: The cold cycle (you will do this a lot)

```
./cimp cycle
```

CiMP asks you to type `CYCLE`:

![Cycle prompt](img/04-faults/04-faults-05-cycle-prompt.png)

Type the word yourself and press Enter:

```
CYCLE
```

Anything else cancels. CiMP powers the bench off, waits at least 45 seconds (the safety floor after any burn
attempt), powers it on, and checks that the bench really booted fresh:

![Cycle done](img/04-faults/04-faults-06-cycle-done.png)

**What it means.** `COLD CYCLE VERIFIED: boot_id changed (old -> new)` and exit code 0. The used-boot mark is
cleared. Any owed verify (Steps 6 and 7) is kept: a cycle never clears it.

**If you see something else:** `COLD CYCLE NOT CONFIRMED` means the boot did not change. Do not try to burn. Run
`./cimp cycle` again; if it still fails, check the bench power and the BMC, then ask the owner. If it says
`REFUSED: controller bench lock busy`, another session is still running (Step 8). If it mentions a **partial row**,
stop and read Step 10.

---

### Step 4: Exit code 5: wrong card

```
./cimp burn run --card card1
```

![Wrong card](img/04-faults/04-faults-07-rc5-wrong-card.png)

**What it means.** `WRONG CARD: die ID rows [8] differ from the snapshot. This is not the card the plan was made
for.` and `[exit code 5]`. The burner compared the card's identity rows with the cold snapshot the plan was made
from, and they do not match. **Nothing was written.** The boot is marked as used.

**What to do.** Stop. Do not change the plan or the snapshot to make the message go away. Check which physical
card is in the bench and which card label you passed. If the right card is in, the plan belongs to a different
card: take a new cold snapshot of this card and make a new plan for it (Section 2, Stage 1, or Section 8, Step 2). Cold cycle
before the next attempt.

---

### Step 5: Exit code 4: not in the write window

```
./cimp burn run --card card1
```

Here the hold had been lost (the card was booted normally), so the burner refused:

![Not in the window](img/04-faults/04-faults-08-rc4-window.png)

**What it means.** `NOT IN THE WINDOW: DSOV=0x1 (want 0)`, `nothing was written`, `[exit code 4]`. The burner reads
the controller first and found the window closed. CiMP still marks the boot as used.

**What to do.** Cold cycle (Step 3), run the hunt again to get a fresh hold, check with `./cimp burn status`
(Step 1), then burn. A window can also close between your status check and your burn; that ends the same way.

---

### Step 6: Exit code 2: you stopped it

When every check passes, the burner lists all records and asks for `BURN <n>`:

![The BURN prompt](img/04-faults/04-faults-09-burn-prompt.png)

Read the list. Check the row numbers and the "SM ceiling" and "FBP mask" summary match what you planned. To go on
you would type, yourself:

```
BURN 15
```

If anything looks wrong, type anything else (for example `no`) and press Enter:

![Aborted at BURN](img/04-faults/04-faults-13-rc2-aborted.png)

**What it means.** `aborted: nothing was programmed and the controller was not armed.` and `[exit code 2]`. You
can also stop later: at any `GO <row>` prompt, typing `STOP`, or pressing Ctrl-C, stops cleanly between rows (a mistyped
`GO` just asks again). Then some rows may already be on the card.

The `NOTE:` explains that CiMP treats every exit 2 the same way, because the burner uses 2 both for "stopped before
anything" and "stopped part way": the boot is used **and a cold verify is owed.**

**What to do.** Cold cycle (Step 3), then run the cold verify:

```
./cimp burn verify --card card1 --capture
```

![Verify after an abort](img/04-faults/04-faults-14-verify-after-rc2.png)

**What it means.** `PARTIAL: 0 of 15 records are on the card (rows [])` and exit code **6**. Exit 6 here is not an
error: it means "a clean prefix of the plan is on the card", and here the prefix is empty. The owed verify is now
cleared and you may get a new hold and burn again. If you stopped at a `GO` prompt instead, it would list the rows
that made it, and the next burn continues from the next row.

---

### Step 7: Exit code 3: a fault

A fault means the fuse controller did not behave as expected while a row was being written. **The card's state is
uncertain.** There are two shapes.

#### 7a. A fault on the first (test) row

The first record of every plan is the **test row**. You type `GO 251` for it:

![The GO prompt](img/04-faults/04-faults-15-go-prompt.png)

```
GO 251
```

![Fault on the test row](img/04-faults/04-faults-16-rc3-fault-first.png)

**What it means.** `STOP: ... row 251: FUSECTRL did not return to idle after PROGRAM`, then `0 record(s) verified
this run. Treat the card as suspect: no retries.` and `[exit code 3]`. The last line names the **journal** file on
the bench (`journal: /opt/vfi/vfi-burns/...jsonl`). The journal is the only exact record of what the burner did.

#### 7b. A fault after the test row

Here row 251 went through, and the fault came on row 252:

![Fault on the second row](img/04-faults/04-faults-21-rc3-fault-after-test.png)

**What it means.** Row 251 was `programmed ..., read back OK`. Row 252 faulted. `1 record(s) verified this run.`
Row 252 itself may be fully written, not written, or **half written**.

#### What to do after any exit 3

1. **Stop. Do not run the burn again, do not retry the row, and do not power anything off yet.**
2. Write down the journal path from the last line, and copy that journal from the bench to your own machine.
   Keep it. If row 252 half-took, that journal is what the owner needs to decide what happens next.
3. **Call the owner.** The burner's own message says "Cold-boot it, take a cold snapshot and run verify", and CiMP
   will refuse every other burn until the cold verify is done. That is the normal path. But a cold boot also makes any
   half-written row permanent (Step 10), so the owner decides whether to cold cycle now or to try to complete the
   row first. Every CiMP refusal after an exit 3 (or an exit 2) now ends with the same rule: `BUT if the faulting row
   may have half-taken (a PROGRAM fault or a stop mid-row), do NOT cold-boot and do NOT cycle or verify yet ...;
   stop here, keep the window open, copy the burn journal from the bench (--outdir, default vfi-burns), and leave the
   next step to the owner`. Wait for that decision.
4. When the owner says to go on: cold cycle (Step 3), then cold verify:

```
./cimp burn verify --card card1 --capture
```

![Verify after the first fault](img/04-faults/04-faults-17-verify-after-fault.png)

After the second-row fault the same command shows the one row that made it:

![Verify after the second fault](img/04-faults/04-faults-23-verify-after-fault2.png)

**What it means.** `PARTIAL: 1 of 15 records are on the card (rows [251]) and the card reports them consistently.`
Exit 6. Good news: the card holds a clean prefix of the plan and nothing else. If verify reports rows that are not
a prefix, or rows that differ in any other way, stop and give the output to the owner.

#### The SUSPECT gate

Because the burn faulted, CiMP has also stored a **suspect** record. Until the owner acknowledges it, every burn,
arm-check and hunt is refused, even with a fresh hold:

![Suspect gate](img/04-faults/04-faults-18-suspect-gate.png)

The owner reviews the journal and the verify output, then runs:

```
./cimp burnstate ack-suspect --card card1
```

![The SUSPECT prompt](img/04-faults/04-faults-19-ack-suspect-prompt.png)

It shows the stored record (`burn_rc: 3`, `verify_rc: 6`) and asks for the word. **Only the owner types it:**

```
SUSPECT
```

![SUSPECT acknowledged](img/04-faults/04-faults-20-ack-suspect-done.png)

**What it means.** `SUSPECT acknowledged and cleared (journaled ...)`. The bench is unblocked. The next burn starts
from the first row that is not on the card yet.

**If you see something else:** if `SUSPECT` is refused, check you typed it in capitals with no spaces. If you are not
the owner, do not type it at all.

---

### Step 8: A second session: lock busy

Only one CiMP session may drive the bench at a time. Here, a burn was waiting at its `BURN 15` prompt in one
terminal, and someone tried to act from a second terminal.

A second `./cimp burn run` is refused before it reaches the bench:

![Second burn refused](img/04-faults/04-faults-10-second-session-burn.png)

In the release the second `burn run` (and a second `burn verify` or `ABANDON`) names the real reason: `REFUSED:
another burn is live in another session (pid N, tty ...): do not cycle, verify or ABANDON while it runs; answer GO
or STOP in that terminal and let it finish, then follow what it prints`.

*Screenshot note: the screenshot shows the release candidate, which said `REFUSED: cold verify owed after burn
(rc=pending)` here.*

A second `./cimp cycle` now refuses before it even asks for `CYCLE`: `REFUSED: controller bench lock busy: another
burn or hunt is live in another session; do not cycle, let it finish (answer GO or STOP in that terminal)`.

![Second cycle refused](img/04-faults/04-faults-11-second-session-cycle.png)

*Screenshot note: the screenshot shows the release candidate, which asked for `CYCLE` first and then refused.*

And Stage 7 `[C]` in a second `./cimp start` shows the lock refusal on its STATUS line:

![Second session in the menu](img/04-faults/04-faults-12-second-session-tui.png)

**What it means.** `REFUSED: controller bench lock busy ...`: the second command did nothing at all. It did not power
off the bench and did not touch the card. The exit code is 1. Do **not** cycle, verify or abandon while the other
terminal is still open.

There is also a lock on the bench itself. If someone (or another controller) is running the burner or a Pico tool
directly on the bench, the menu reports `bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)` or `bench Pico
lock busy (... rc=11)`, and the command line reports `REFUSED: bench lock busy ...` or `REFUSED: Pico lock busy`.

**What to do.** Find the other session and let it finish. Never cut the power, cycle, or kill a process to free a
lock while a burn may be running. If you cannot find the other session, stop and ask the owner.

---

### Step 9: Exit code 0: done

After the fault in Step 7b, the cold verify and the owner's `SUSPECT`, a new hold was taken and the burn was run
again. The burner noticed row 251 was already on the card and asked for `BURN 14`, then `GO 252` through `GO 265`,
one at a time. You type each one yourself after reading the row it names:

```
BURN 14
GO 252
GO 253
...
GO 265
```

![Done](img/04-faults/04-faults-24-rc0-done.png)

**What it means.** Each row says `programmed ..., read back OK, controller OK`. Then `done: 14 record(s) programmed
this run; 15 of the plan's 15 now on the card.` and `[exit code 0]`.

The read-back during the burn is **not** the final proof. The line `The controller is still armed. Next: full power
off (a cold boot), then ... verify` tells you the next step: cold cycle (Step 3), then `./cimp burn verify --card
card1 --capture`. Only a cold verify that says `COMPLETE` (exit 0) finishes the job. Section 2, Step 7.3 shows that
screen.

---

### Step 10: The half-taken row and `--complete-partial` (owner only)

Sometimes a row write is interrupted part way. Fuse bits only go from 0 to 1, so the row then holds **some** of the
bits of its record but not all. That is a **half-taken** (partial) row. The important fact:

> **A cold boot makes the partial record of that row permanent.** After a cold boot it can no longer be completed
> the planned way.

So the rule is:

- **Do NOT cold-boot while a partial row may be pending.**
- **Keep the window** (leave the bench exactly as it is, still held).
- **Keep the journal** of the burn that half-took (in `vfi-burns/` on the bench, the path printed on the burn's
  last line). Copy it to your machine.
- **Stop and call the owner.** The decision is theirs.

How you find out: if the burner sees a plan row that holds only part of its record, it refuses with a message that
starts `REFUSED: row N holds 0x..., part of its record 0x... (a PROGRAM that half-took ...). Do NOT cold-boot: a cold
boot applies the partial record of row N; keep the window, find the journal ..., else stop for an owner decision.`
If you ever see "Do NOT cold-boot" on the screen, do exactly that: touch nothing, call the owner.

The owner has one tool for this, on the command line only (it is never offered in the menu):

```
./cimp burn run --card card1 --complete-partial --partial-journal <the journal file>
```

It checks that the journal really shows a failed or interrupted write of that row **for this exact plan**, asks the
owner to type `COMPLETE-PARTIAL`, and then tries to write the missing bits. Writing into a row that is not blank has
never been done on a real card, which is why only the owner may decide to try it.

CiMP is strict about this. Without a journal it is refused, and right after a fault (exit 3) it is refused because
a cold verify is owed:

![complete-partial refused while a verify is owed](img/04-faults/04-faults-22-complete-partial-no-journal.png)

**What it means.** Nothing ran. As a novice you will not run this command at all; this screen is here so you
recognize it. The release ends this refusal with the half-taken row rule: `BUT if the faulting row may have half-taken
..., do NOT cold-boot and do NOT cycle or verify yet ... (--complete-partial cannot run while this verify is owed)`.
The owed-verify gate itself is unchanged; only the owner decides between a cold verify and other recovery.

*Screenshot note: the screenshot shows the release candidate's refusal, which ended with cold cycle and verify advice
only.*

If an owner-run `--complete-partial` burn does not finish (it aborts, faults or is refused), CiMP records a
**partial row pending** for the card. From then on:

- ordinary burns and arm-checks are refused, and every place that would normally tell you to cold cycle (the
  command line hints and the menu's `NEXT:` line) instead warns you not to cold-boot;
- `./cimp cycle` and Stage 7 `[C]` will only cold cycle if the **owner** types `FORCE CYCLE PARTIAL card1`, which
  knowingly makes the partial row permanent.

**What to do as a novice:** nothing. Leave the bench held, keep the journal, and wait for the owner.

---

### Quick recovery checklist

| You saw | Do this, in order |
|---|---|
| exit 0 | `./cimp cycle` (type `CYCLE`), then `./cimp burn verify --card card1 --capture` |
| exit 1 | read the reason, fix it, `./cimp cycle`, new hold, try again |
| exit 2 | `./cimp cycle`, then `./cimp burn verify --card card1 --capture` |
| exit 3 | stop, copy the journal, call the owner; after their go: cycle, verify, owner types `SUSPECT` |
| exit 4 | `./cimp cycle`, new hold, `./cimp burn status`, try again |
| exit 5 | stop, check the card in the bench and the `--card` label |
| lock busy | wait for the other session; never cycle to break a lock |
| "Do NOT cold-boot" | touch nothing, keep the window and the journal, call the owner |

[Back to contents](#contents)


---

<a id="s5"></a>

## 5. When the cold verify cannot clear: ABANDON, SUSPECT and a fresh plan

This section is for the rare, bad day: a burn stopped with a fault, you did the cold power cycle, you ran the cold
verify, and the verify **failed**. CiMP will not let you hunt, plan or burn this card again until a person decides
what happened. This section walks you through that decision, one screen at a time:

1. See the burn fault and do the cold cycle (you already know this from the normal flow).
2. Run the cold verify `[V]` and see it fail.
3. Abandon the owed verify by typing `ABANDON <card>` (owner only).
4. Acknowledge the suspect card by typing `SUSPECT` (owner only).
5. Learn why old snapshots now show a red **RETIRED SNAPSHOT** banner.
6. Do a second cold cycle, then a fresh Stage 1 `[R]` read, which clears the "replan required" block.
7. Lock and sync a brand new plan.

At the end there is a list of situations where you should **stop and ask for help** instead of carrying on.

> About the screenshots: they come from a practice bench. The addresses (`192.0.2.x`) and the MAC address
> (`02:00:00:00:00:a1`, a locally administered MAC this release would refuse as `bench_mac`; use your bench's
> onboard port MAC) are documentation placeholders, the card label is `card1`, and the card's fuse data is
> synthetic. Your screens show your own bench, your own card label and real numbers. Wherever this guide says
> `card1`, use your card's label instead.

### Before you start

- **Have the bench owner with you, or on the phone.** `ABANDON` and `SUSPECT` are owner-only decisions. If you are
  not the owner, do not type them yourself; this guide tells you exactly when to hand over.
- **Do not touch the card, the cables or the bench** while anything is running, and never press Ctrl-C during a
  cold cycle.
- **Never delete files under `~/.config/cimp/`** to "make the error go away". The block exists to protect the card,
  and deleting files does not reset what is on the silicon.

### The typed confirmation words

CiMP asks you to type certain words before it does anything that matters. **Only a human types these words**, at
the keyboard, after reading the screen. Never paste them from a chat, never put them in a script, and never let a
tool or helper type them for you. They must be typed exactly: uppercase, with the exact card label where one is
asked for, with no extra spaces before or after. Anything else (including lowercase) is treated as "no" and nothing
changes.

| Word | Where | What it does | In this section? |
|---|---|---|---|
| `CYCLE` | Stage 7 `[C]` | Confirms a cold power off and power on of the bench | Yes, twice |
| `ABANDON card1` | Stage 7 `[A]` | Owner gives up on the owed cold verify for `card1`; the card becomes suspect and its old plan and snapshot are retired | Yes |
| `SUSPECT` | Stage 7 `[S]` | Owner confirms they reviewed the suspect card and clears that block | Yes |
| `UPDATE` | Stage 2 lock | Confirms the profile now points at the new cold snapshot file | Yes |
| `BURN <n>`, `GO <row>` | Burn screen | Arms the burn for n rows, then burns one row at a time | Only in step 1 (already done) |
| `INIT BENCH <id>` | `./cimp --profile <p> config --init-bench-id` | Writes the bench identity file the first time | No |
| `REANCHOR <profile>` | `./cimp --profile <p> config --reanchor-bench-id` | Owner repairs a missing or damaged bench identity file | No |
| `REBIND <profile>` | `./cimp burnstate rebind --profile <p>` | Owner moves a profile to a changed bench identity | No |
| `BURN ALL` | Stage 6 `[A]` BurnAll | Runs continuous column writes and FF rows after one `BURN <n>` (all tiers) | No |
| `I RAN THE SWEEP` | Media plans | Confirms the media sweep was run on this card | No |
| `MEDIA OK <card>` | Stage 7 `[K]` | Owner confirms media decode tests passed after a burn | No |

If any of the "No" words appears while you follow this section, something unexpected is going on: stop and ask.

---

### Step 1: The burn stops with a fault

This is how you got here. During a step-by-step burn, a row reported a controller fault and the burner stopped.

What you do: nothing yet. Read the screen, then press Enter to go back to CiMP.

```text
Enter
```

What you should see:

![The burn stopped with a fault (rc=3)](img/05-abandon-replan/05-abandon-replan-01-burn-fault-rc3.png)

What it means: the test row (251) burned and read back fine, but the next row (252) did not finish cleanly. The
banner says `BURN FAULT (rc=3)`. A fault means **nobody knows for sure what is on the silicon** for that row. The
bench controller may still be armed, so do not touch the card. The only safe next steps are a cold cycle and a cold
verify.

If you see something else: if the banner says `rc=2` (you stopped it) or `rc=6` (partial), follow the normal Stage 7
flow instead; most of the time the cold verify will clear on its own and you never need this section.

### Step 2: Open Stage 7

What you do: press `7` to open Stage 7 (Cold Cycle & Verify).

```text
7
```

What you should see:

![Stage 7 after the faulted burn](img/05-abandon-replan/05-abandon-replan-02-stage7-after-fault.png)

What it means: two things are owed. Step 1 `[C]` cold cycle shows `pending`; step 2 `[V]` says `COLD VERIFY OWED`.
The STATUS line repeats the burn fault. The key bar does not show `[A]` yet, on purpose.

#### What if you press `[A]` too early?

If you press `A` now, CiMP refuses and changes nothing:

![Abandon refused before the cold cycle](img/05-abandon-replan/05-abandon-replan-03-abandon-refused-too-early.png)

The box says `REFUSED: bench is still armed; run Stage 7 [C] cold power cycle before abandoning verify.` and `No
changes were made to burnstate.` Press Esc (or Enter) to close it. You must always cold cycle and try `[V]` first.

### Step 3: Cold cycle `[C]`

What you do: press `C`, read the box, then type `CYCLE` and press Enter.

```text
c
CYCLE
Enter
```

What you should see first (the prompt):

![The cold cycle prompt asks for CYCLE](img/05-abandon-replan/05-abandon-replan-04-cycle-prompt.png)

and then, after about a minute (45 seconds off, then the boot):

![The cold cycle finished](img/05-abandon-replan/05-abandon-replan-05-cycle-done.png)

What it means: the bench was fully powered off, waited the 45 second floor after a burn, powered on into the normal
boot, and CiMP proved it is a new boot because the `boot_id` changed (`COLD CYCLE VERIFIED: boot_id changed`). This
also disarms the controller. The last line reminds you that the cold verify is still owed. Press Enter to return.

If you see something else: if it says the power did not go off, the bench did not come back, or the `boot_id` did
**not** change, do not continue. Do not press `[C]` over and over. Stop and ask for help (see the end of this page).

### Step 4: Cold verify `[V]`, and it fails

What you do: press `V`.

```text
v
```

What you should see (after a few seconds):

![Cold verify failed with rc=3](img/05-abandon-replan/05-abandon-replan-06-verify-failed-rc3.png)

What it means:

- The right pane shows the cold read: `verdict: under/stock (DSOV=1)` is good; it means this is a normal cold boot,
  which is what a verify needs.
- The left pane shows a red `[FAULT / FAILED (rc=3)]` and the reason: `MISMATCH: plan rows hold neither blank nor
  their record: [252]`. In plain words: row 252 is not empty and not the value the plan wanted. It is half written.
- The NEXT line now offers `[A] AbandonVerify (ABANDON card1)`, and the STATUS line says `verify_required still
  active`. The verify is still owed, and the card is still blocked.

The cold verify can fail in a few ways. The number after `rc=` tells you which:

| Code | Meaning | What to do |
|---|---|---|
| `rc=1` | The verify refused to run (for example, the plan or snapshot files are missing or do not match) | Read the message. If a file is missing, ask the owner: the bench keeps a copy under `/opt/vfi/plans/<card>` |
| `rc=3` | The card does not match the plan in a way that is not a clean partial burn (this example) | Go on to step 5 with the owner |
| `rc=5` | The die ID rows differ: **this snapshot is of a different card** | **Stop.** Check that the right card is in the bench before anything else |

If you see something else: if `[V]` shows `DSOV=0`, the bench booted into the glitch window instead of a normal
cold boot; that is not a valid verify. Do another `[C]` and try `[V]` again. If `[V]` comes back green (`rc 0`, `6`,
`7` or `8`), the verify cleared and you do **not** need this section.

It is fine to try `[V]` one more time if you think something transient went wrong, but a half-written row will not
fix itself. Do not burn, hunt or cycle in a loop hoping it changes.

### Step 5: Abandon the owed verify (owner only): type `ABANDON card1`

Hand the keyboard to the bench owner here. They should first look at the burn journal and the verify output and
agree that this verify can never pass.

What the owner does: press `A`, read the warning box, then type `ABANDON` followed by one space and the exact card
label, and press Enter.

```text
a
ABANDON card1
Enter
```

What you should see first (the warning and the prompt):

![The owner-only abandon prompt](img/05-abandon-replan/05-abandon-replan-07-abandon-prompt.png)

What the box tells you:

- Which owed verify you are abandoning (`card=card1 burn_rc=3`, the boot the burn happened on, and the last verify
  result `last_verify_rc=3`).
- That abandoning replaces the owed verify with a **SUSPECT** record and writes a private journal entry, so there is
  always a record of who gave up on the verify and when.
- `Use ONLY if cold verify cannot complete`.

The box also says what else happens: `Also retires this plan and snapshot permanently; after SUSPECT you must cold
cycle (Stage 7 [C]) and take a fresh Stage 1 [R] read on the new boot to make a new plan.` From now on CiMP will
refuse to use the old plan and snapshot again (even if you rename the card), and it will require a **fresh plan** made
from a **fresh cold read on a new boot**. Steps 7 to 10 cover that.

*Screenshot note: the screenshot shows the release candidate's box, which did not have the retirement sentence.*

#### If you mistype it

Typing it in lowercase, misspelling it, using the wrong card label or adding spaces is safe: CiMP refuses and
nothing changes.

![A mistyped confirmation is refused](img/05-abandon-replan/05-abandon-replan-08-abandon-mistyped.png)

The STATUS line says `REFUSED: confirmation did not match exact 'ABANDON card1'; burnstate unchanged`. Press `A`
again and type it exactly. To back out on purpose, press Esc or press Enter on an empty line.

#### After the exact word

![ABANDON accepted: the card is now SUSPECT](img/05-abandon-replan/05-abandon-replan-09-abandon-done.png)

What it means: the red `[SUSPECT] card=card1 card blocked (abandoned_verify, rc=3)` line replaces the owed verify.
The STATUS line says `verify_required replaced with SUSPECT record (journaled ...)`. The card is now blocked on
Stages 4 to 6 until the owner acknowledges the suspect record.

### Step 6: Acknowledge the suspect card (owner only): type `SUSPECT`

The owner reviews the burn journal and the cold verify output (the NEXT line says exactly that), and decides the card
is safe to plan for again. Only then:

What the owner does: press `S`, read the box, type `SUSPECT`, press Enter.

```text
s
SUSPECT
Enter
```

What you should see first:

![The SUSPECT acknowledgement prompt](img/05-abandon-replan/05-abandon-replan-10-suspect-prompt.png)

and then:

![SUSPECT acknowledged; replan required next](img/05-abandon-replan/05-abandon-replan-11-suspect-acked.png)

What it means: the SUSPECT block is cleared and journaled. Stage 7 step 2 now reads `no verify owed (replan required
-> Stage 1 [` (the rest of that line is cut off at 120 columns) and the NEXT line says `Replan required for card
'card1': Stage 1 [R] fresh cold capture for card1 -> Stage 2 -> Stage 3.` (or, after a rename, `Replan required for
<label> (abandoned as <old label>): ...`).
You are not done yet: the card still cannot be hunted or burned until there is a new plan.

If you see something else: if the owner is not sure the card is healthy (for example the journal shows more than one
fault, or the card no longer boots normally), **do not type `SUSPECT`**. Leave the card blocked and ask for help.

### Step 7: What "replan required" blocks

You do not need to do this, but it helps to know what the block looks like. If you go to Stage 4 and press `G` to
start a hunt, CiMP refuses:

![A hunt is refused while a replan is owed](img/05-abandon-replan/05-abandon-replan-12-hunt-blocked.png)

The STATUS line says `REFUSED: this plan/snapshot was abandoned without a verified cold match; capture a fresh cold
snapshot on a new boot ...`. Stage 3 sync, Stage 5 and Stage 6 refuse in the same way. This is expected.

Tip: inside Stage 4, the number keys `1` to `6` pick a hunt mode, they do not change stage. To get back to Stage 1
from Stage 4, press Backspace three times.

```text
BSpace
BSpace
BSpace
```

### Step 8: The red RETIRED SNAPSHOT banner

If you (or someone else later) try to load the old cold snapshot from before the abandoned burn, CiMP shows it in red
and refuses to plan from it.

What you do (only to see it; not required): in Stage 1 press `L`. The default file offered is the old snapshot.
Press Enter to load it.

```text
l
Enter
```

What you should see first (the load box; the bottom line shows the end of the default file path):

![Stage 1 load prompt](img/05-abandon-replan/05-abandon-replan-13-load-prompt.png)

and then:

![The red RETIRED SNAPSHOT banner](img/05-abandon-replan/05-abandon-replan-14-retired-snapshot.png)

What it means: the red `[RETIRED SNAPSHOT] Snapshot retired/abandoned; press [R] for fresh cold capture.` banner is
on, and the panel above it says `REFUSED (RETIRED): <file>` with the card shown as `card1 (snapshot REFUSED:
retired)`. Enter does not open Stage 2 for it; the STATUS line says `REFUSED: the loaded snapshot is retired and
cannot be planned; press [R] for a fresh cold capture.`

*Screenshot note: the screenshot shows the release candidate, where the panel still said `LOADED:` with the old
summary and Enter went on to a Stage 2 lock that was then refused, as in the next screenshot.*

![Locking the retired snapshot is refused](img/05-abandon-replan/05-abandon-replan-15-lock-refused-retired.png)

Retired snapshots stay retired forever. That is on purpose: the card's real rows changed (row 252 is half written),
so an old snapshot would produce a plan that does not match the silicon. Copying or renaming the file does not get
around it.

### Step 9: Why a fresh read on the same boot is not enough

The fresh read must be taken on a **new boot**, one that started after the abandon. In this example the abandon was
typed on the same boot as the failed verify, so a Stage 1 `[R]` right now does not clear the block.

What happens if you try: press `1`, then `R`.

![A fresh read on the same boot: still REPLAN REQUIRED](img/05-abandon-replan/05-abandon-replan-16-read-same-boot.png)

The read itself works, but the red line says `REPLAN REQUIRED: This read is on the same boot as the abandon. Run
Stage 7 [C] cold cycle first, then Stage 1 [R].` If you continue to Stage 2 and press Enter, the lock is refused with
`this snapshot is of a die whose burn was abandoned ... and it is not a proven cold capture taken after that abandon`
and the same hint: `a read on the same boot as the abandon does not count: cold cycle first with Stage 7 [C] or
./cimp cycle, then Stage 1 [R]`.

![Lock still refused after a same-boot read](img/05-abandon-replan/05-abandon-replan-17-lock-refused-same-boot.png)

*Screenshot note: the release adds the same-boot hint to both screens; the release candidate shown here did not say
how to fix it.*

The fix: **do one more cold cycle first**, then read again.

### Step 10: Second cold cycle, then a fresh Stage 1 `[R]`

What you do: go to Stage 7, cold cycle again (type `CYCLE`), press Enter to return, then go to Stage 1 and press `R`.

```text
7
c
CYCLE
Enter
Enter
1
r
```

What you should see after the cycle:

![Second cold cycle verified](img/05-abandon-replan/05-abandon-replan-18-second-cycle-done.png)

It must say `COLD CYCLE VERIFIED: boot_id changed`. Then, after the Stage 1 read:

![Fresh read on the new boot accepted](img/05-abandon-replan/05-abandon-replan-19-fresh-read-cleared.png)

What it means: the red `REPLAN REQUIRED` line is gone. The panel shows the new snapshot file, and the line `Ready!
Press [Enter] for Stage 2` is back. Notice `FF rows: 31 used, next row 253`: the card's rows really changed (row 251
burned, row 252 is half written), which is exactly why the old snapshot had to be retired. The NEXT line says
`Fresh cold capture ready! Press [Enter] for Stage 2 -> Stage 3 to clear replan_required.`

If you see something else: if the red `REPLAN REQUIRED` line is still there after a verified new boot, or the new read
shows `DSOV=0`, or the die ID or card details look different from before, stop and ask for help.

### Step 11: Build the new plan and confirm with `UPDATE`

What you do: press Enter to go to Stage 2. Leave the default Green groups as they are (unless the owner says
otherwise). Press Enter to lock. CiMP asks you to confirm that the card's profile now points at the new snapshot:
type `UPDATE` and press Enter.

```text
Enter
Enter
UPDATE
Enter
```

What you should see in Stage 2 before locking:

![Stage 2 with the new plan](img/05-abandon-replan/05-abandon-replan-20-new-plan-stage2.png)

The plan preview now says `PLAN READY: 14 records (rows 253..266)`. The new plan starts after the damaged row, so the
half-written row 252 is never touched again.

Then the confirmation box:

![Confirm the profile update with UPDATE](img/05-abandon-replan/05-abandon-replan-21-update-prompt.png)

What it means: the title says "Card Identity Update" and the prompt says `Card identity changes`, which sounds scary,
but here it only means the profile's saved snapshot file name (`die_dump`) changes from the old cold snapshot to the
new one. No fuses are written, and an older plan file is backed up first. Typing `UPDATE` is the right answer here.
If the box lists anything other than the snapshot file name changing (for example a different card label or bench),
press Esc and ask.

After `UPDATE` you land in Stage 3:

![Stage 3: the new plan is locked](img/05-abandon-replan/05-abandon-replan-22-stage3-new-plan-locked.png)

The STATUS line says `Plan locked (14 rows, ...)` and that the previous plan was backed up. Locking this plan from a
proven fresh cold read is what clears "replan required" for good.

### Step 12: Sync the new plan to the bench

What you do: press `S` in Stage 3.

```text
s
```

What you should see:

![Stage 3: the new plan is synced](img/05-abandon-replan/05-abandon-replan-23-stage3-synced.png)

All five checks are `[PASS]`, including `Bench plan synced & SHA verified`. From here the card follows the normal
flow again: Stage 4 hunt for a new hold, Stage 5, Stage 6. The old plan's hold is gone; you always need a new hold.

### Optional: check the record from the command line

The owner can see the full record (including the retired entry, which stays forever) with:

```text
./cimp burnstate show
```

![burnstate show lists the retired entry](img/05-abandon-replan/05-abandon-replan-24-cli-burnstate-show.png)

Look for `retired_entries` (the abandoned plan and snapshot hashes, the boot the abandon happened on) and check that
there is no `replan_required`, `suspect` or `verify_required` left. This command only reads; it changes nothing.

---

### When to stop and ask for help instead

Stop, leave the card and bench as they are, and contact the bench owner if any of these happen:

- The cold cycle does not verify: the power did not go off, the bench did not come back, or the `boot_id` did not
  change.
- `[V]` reports `rc=5` (`WRONG CARD` or die ID rows differ). Check which card is physically in the bench first.
- `[V]` keeps showing `DSOV=0` after a cold cycle (the bench is not booting the normal entry).
- The verify output lists more than one bad row, rows outside the plan changed (`rows outside the plan changed`), or
  the card no longer reports the same die ID.
- You are not the owner and the screen asks for `ABANDON`, `SUSPECT`, `REBIND`, `REANCHOR` or `INIT BENCH`.
- The red `REPLAN REQUIRED` line stays after a verified new boot and a fresh `[R]`.
- Any refusal mentions the bench identity, the NIC, or another profile (that is a different problem, not this one).
- You feel tempted to delete a file under `~/.config/cimp/`, run an older copy of CiMP, or retry a burn on this card
  "just once". Do not; ask.

### Quick recap

| Situation | Keys | Typed word | Who |
|---|---|---|---|
| After a burn fault | Stage 7 `[C]` | `CYCLE` | Operator |
| Verify the burn | Stage 7 `[V]` | none | Operator |
| Verify cannot clear | Stage 7 `[A]` | `ABANDON <card>` | Owner |
| Card marked SUSPECT | Stage 7 `[S]` | `SUSPECT` | Owner |
| Replan required | Stage 7 `[C]` again, then Stage 1 `[R]` | `CYCLE` | Operator |
| New plan | Stage 2 Enter, Stage 3 `[S]` | `UPDATE` | Operator |

[Back to contents](#contents)


---

<a id="s6"></a>

## 6. Bench identity and recovery

This section shows how CiMP makes sure it is talking to the right bench machine, and how you get going again when
something about that identity changes: the profile has no bench MAC yet, two profiles point at one bench, the bench's
identity file is missing or damaged, the bench got a new address from DHCP, the bench went offline right after a burn,
or the burned plan file vanished from your controller.

Everything in this walkthrough was recorded against a simulated bench. The addresses (198.51.100.x), the MAC and the
bench ID are example values. The screenshots show the MAC `02:00:00:00:00:a1`; this release would refuse it because it
is locally administered (see "Which network cards count" below), so the commands in the text use
`00:00:5e:00:53:a1`. Your screens will show your own values. Paths in the screenshots that start with `/tmp/...` are
where the practice setup kept its home folder; on your machine the same files live under `~/.config/cimp/`.

### Before you start: why CiMP cares which bench it is talking to

A fuse burn cannot be undone. CiMP keeps a record of what each bench owes (for example "this card was burned and still
needs a cold verify"). If CiMP ever confused two benches, it could skip a safety step on the wrong card. So before any
action that touches a bench, CiMP reads the bench's real network card (NIC) hardware address over SSH and checks it
against what your profile says. It never trusts an IP address or a hostname for this, because those can change.

Three things make up the identity:

| Thing | Where it lives | What it is |
|---|---|---|
| `bench_mac` | your profile on the controller | the hardware (MAC) address of the bench's built-in network card |
| `bench_id` | your profile on the controller | a name CiMP generates for the bench, for example `bench-37c01ed0a450480b` |
| the anchor file | `/opt/vfi/bench_id` on the bench | the bench ID plus the bench's network card MAC(s), written by CiMP |

#### Which network cards count

- Only **physical** NICs count (a real device under `/sys/class/net/<if>/device` with its factory MAC). Bridges,
  `docker0`, VPN and other virtual interfaces are ignored, and so is a NIC whose MAC was changed in software (for
  example a NetworkManager "cloned MAC"). Bond members are read by their permanent address.
- Only **globally administered unicast** MACs identify a bench. A **locally administered** MAC (first octet with bit
  `0x02` set, for example `02:...`; typical of a BMC's USB network interface, virtual and randomized NICs, and often the
  same on every board of one model) and multicast MACs are ignored everywhere: in the live NIC list, the anchor, the
  owed-record stamps, the locks and the cold-cycle checks. `config --set bench_mac=` and `wol_mac=` refuse them, with
  the reason.
- A USB network adapter counts, but `./cimp burn status` and `--init-bench-id` warn when it is the bench's only
  Ethernet: keep it on the bench.
- A globally administered MAC that more than one bench reports (for example a BMC USB interface whose vendor burned
  one global MAC into every board) still counts as identity, so two such benches refuse as a conflict. Keep that
  interface out of `bench_mac` / `wol_mac`, and if it blocks a bench, finish the owed work on the other bench or turn
  the interface off on the blocked one (BMC or BIOS setting, or unplug it).
#### The typed confirmation words in this section

Some recovery steps ask you to type an exact phrase. **Only the human owner of the bench types these, by hand, at the
keyboard.** Never paste them into a script, never let an AI assistant or helper program type them for you, and never
type them just to make a message go away. Type them in capital letters, exactly as shown, with no extra spaces. Any
other text cancels safely and changes nothing.

| You type | When | What it does |
|---|---|---|
| `INIT BENCH <id>` | `./cimp --profile <p> config --init-bench-id` | writes the anchor file on the bench for the first time |
| `REANCHOR <profile>` | `./cimp --profile <p> config --reanchor-bench-id` | rewrites a missing or damaged anchor file, keeping everything the bench owes |
| `REBIND <profile>` | `./cimp burnstate rebind --profile <p>` | re-stamps the saved bench records with the bench's current network cards |
| `CYCLE` | Stage 7 `[C]` or `./cimp --profile <p> cycle` | fully powers the bench off and on again |

Other words you may meet elsewhere in this guide (`GO`, `ABANDON`, `SUSPECT`, `ENABLE`, `I RAN THE SWEEP`,
`MEDIA OK`) follow the same rule: a human types them, by hand, after reading the screen.

#### One thing to know about the commands CiMP prints

When CiMP refuses something, it often prints the command that fixes it, with `--profile <name>` right after `./cimp`:

```
./cimp --profile bench1 config --set bench_mac=<mac>
```

That is the working order, and every command in this walkthrough uses it. Replace the `<placeholder>` with your own
value and run it. (The release candidate shown in some screenshots printed `./cimp config --profile bench1 ...`, which
fails with `unrecognized arguments: --profile bench1`; if you ever see that form, move `--profile <name>` to just after
`./cimp`.)

---

### Step 1: A new profile without `bench_mac`

#### What you do

You created a profile but did not give it the bench's MAC yet. Run the read-only check:

```
./cimp --profile bench1 config --test
```

#### What you should see

![config --test warns that the profile has no bench MAC](img/06-identity-bench/06-identity-bench-01-test-no-mac.png)

#### What it means

`config --test` only reads things, so it still runs. The line `SKIP bench identity pinned ... WARN: profile 'bench1'
has no bench_id or bench_mac/wol_mac configured (run ./cimp --profile bench1 config --set bench_mac=<mac> or
--init-bench-id ...)` tells you the profile has no `bench_id` and no `bench_mac`, and `SKIP bench identity matches
profile` says `nothing to compare: no bench_mac/wol_mac or bench_id set (bench commands refuse); live NIC MAC(s): ...`,
listing the bench's real ports so you can pick the onboard one. Every other check can pass and you will still be
blocked later.

*Screenshot note: the release prints the fix command in the `./cimp --profile bench1 config ...` order and adds the
`bench identity matches profile` line.*

Now try any real bench command, for example:

```
./cimp --profile bench1 burn status --card card1
```

![burn status refused because no bench MAC is set](img/06-identity-bench/06-identity-bench-02-burn-status-no-mac.png)

The command refuses before it touches the bench. That is the design: no identity, no bench actions.

The full-screen interface says the same thing. Start it with `./cimp start`:

![Stage 1 shows BENCH IDENTITY MISSING](img/06-identity-bench/06-identity-bench-03-tui-identity-missing.png)

Stage 1 shows **BENCH IDENTITY MISSING: bench actions blocked**, and `MAC: unset` under Bench Profile. The `NEXT:` line
says `BENCH IDENTITY MISSING: run './cimp --profile bench1 config --set bench_mac=<mac>' before bench ops.` If you
press `[R]` (cold read) anyway, it is refused and the reason appears in Recent Activity and on the STATUS line:

![Stage 1 R refused](img/06-identity-bench/06-identity-bench-04-tui-read-refused.png)

Press `[Q]` to leave the interface before you fix the profile.

#### If you see something else

- If `config --test` shows `FAIL ssh to the bench`, fix SSH first (see Section 1). Identity checks need SSH.
- If you see `MAC: <a value>` but bench actions are still refused, read the refusal: it is one of the later steps on
  this page.

---

### Step 2: Tell the profile which network card the bench has

#### What you do

Find the MAC of the bench's **built-in** network card. On the bench itself, `ip link` lists it (the `link/ether`
value of the onboard port, usually named `eno1`, `enp...` or `eth0`). Do not use a `docker0`, `br-...`, `virbr...` or
VPN interface, and not a BMC USB interface (often `usb0` or `enx...` with a `x2:...` MAC): CiMP ignores virtual and
locally administered interfaces. Then, on the controller:

```
./cimp --profile bench1 config --set bench_mac=00:00:5e:00:53:a1
./cimp --profile bench1 config --test
```

The `--test` run should now show `PASS bench_mac is a live NIC of the bench` and `PASS bench identity matches
profile`.

#### What you should see

![Profile saved with bench_mac](img/06-identity-bench/06-identity-bench-05-set-mac.png)

Then run the same command that was refused before:

```
./cimp --profile bench1 burn status --card card1
```

![burn status passes the identity gate](img/06-identity-bench/06-identity-bench-06-burn-status-ok.png)

#### What it means

The refusal is gone. CiMP read the bench's real network card over SSH, saw it matches `bench_mac`, and went on to
show the card's status. (`window: closed` at the bottom is normal: it only means the card is not in a burn window
right now.)

#### If you see something else

- `REFUSED: bench live physical NIC MAC(s) (...) do not match profile 'bench1' configured MAC(s) (...); if
  bench_mac is mistyped, fix it with ./cimp --profile bench1 config --set bench_mac=<mac> ...`: you typed a different
  card's MAC, or the MAC of a virtual interface. The message lists the MACs the bench actually has. Run the printed
  command with the right one.
- `... is a locally administered MAC (first octet 0x02), which can never identify one bench: use the globally
  administered MAC of an onboard or PCIe NIC (ip -br link on the bench; skip BMC USB, virtual and randomized
  interfaces)`: the `--set` was refused and nothing was saved. Pick the onboard port's MAC.
- `REFUSED: bench reported no physical NIC MACs`: every network card on the bench has a changed (software) MAC, for
  example from a NetworkManager "cloned MAC" setting. Remove that override on at least one card on the bench.
- Editing `bench_mac` is refused while CiMP is busy with the bench (the controller bench lock is held). Wait for the
  other CiMP window to finish, then try again.

---

### Step 3: Anchor the bench (`INIT BENCH`)

This is a one-time step for a new, idle bench. It writes the anchor file `/opt/vfi/bench_id` on the bench, so that a
copied drive or a second machine can never pretend to be this bench.

#### What you do

```
./cimp --profile bench1 config --init-bench-id
```

#### What you should see

![INIT BENCH prompt](img/06-identity-bench/06-identity-bench-07-init-bench-prompt.png)

CiMP shows the bench ID it will use, the network card MAC it found on the bench, and where the file will go. It asks
you to type `INIT BENCH` followed by that exact ID. Read the MAC line: it must be your bench's built-in card. If it
is, type the phrase by hand (your ID will be different from the one shown here):

```
INIT BENCH bench-37c01ed0a450480b
```

![INIT BENCH done](img/06-identity-bench/06-identity-bench-08-init-bench-done.png)

#### What it means

The last line confirms the anchor was written and read back. Your profile now also has `bench_id` set. CiMP also wrote
a line to `~/.config/cimp/profiles/bench1/burnstate-journal.jsonl` so there is a record of who anchored the bench and
when.

#### If you see something else

- Anything other than the exact phrase cancels: `REFUSED: bench_id initialization cancelled`. Nothing was written.
  Run the command again.
- It refuses while a burn is armed or while a verify, a suspect review, or a replan is owed. Finish those first (see
  Sections 3 and 4). If the bench is armed or owing and the anchor is missing, use `REANCHOR` (Step 5)
  instead.
- It refuses when the bench already has a different ID in its anchor, or when that ID was seen before on different
  network cards. Stop and find out why: this is what a cloned drive looks like.

---

### Step 4: A second profile for the same bench (one profile per bench)

CiMP allows exactly **one profile per physical bench**. Here is what happens if you make a second one, and how to
undo it.

#### What you do

Someone creates a profile called `spare` that points at the same bench and the same MAC, then runs a bench command
with it:

```
./cimp --profile spare burn status --card card1
```

#### What you should see (first refusal)

![Second profile: anchor refusal](img/06-identity-bench/06-identity-bench-09-spare-anchor-refusal.png)

#### What it means

When `spare` names a NIC of this bench, the release refuses straight away with the real reason (one profile per
physical bench, next screenshot). When `spare` has no MAC of its own, the bench has an anchor (from Step 3) but `spare`
has no `bench_id`, and the message says: `if another profile already runs this bench, do NOT pin: use that profile;
otherwise pin it with ./cimp --profile spare config --set bench_id=... (or --init-bench-id)`. **Do not pin it when you
already run this bench under another profile.** If you do, the next attempt is refused for the real reason:

*Screenshot note: the release candidate shown above suggested pinning without the "do NOT pin" warning.*

![Second profile: one profile per bench](img/06-identity-bench/06-identity-bench-10-spare-one-profile-refusal.png)

The message names the other profile (`bench1`) and gives two ways out: keep using `bench1` and stop using `spare`, or
clear `spare`'s identity with the printed command `./cimp --profile spare config --unset bench_mac --unset wol_mac
--unset bench_id`. Your original profile (`bench1`) is now blocked too, for the same reason. When the two profiles
name **different** NICs of the same bench, the refusal ends with `run this bench as profile bench1 only, and clear the
stray profile with ./cimp --profile spare config --unset ...`; the same fix applies. In the full-screen interface, the
first bench action (for example `[R]`) brings up this panel:

![BENCH IDENTITY CONFLICT panel](img/06-identity-bench/06-identity-bench-11-tui-conflict-panel.png)

The panel says **ALL BENCH ACTIONS BLOCKED**. Read the **Details** lines: they name the other profile. In the release
the **HOW TO RESOLVE** box lists the printed `./cimp --profile ... config --unset ...` commands with `Run one of these
(rebind cannot merge two profiles of one physical bench).`, and the `NEXT:` line says `BENCH IDENTITY CONFLICT (one
profile per bench): exit ([Q]) and run a command from the panel.`

*Screenshot note: the release candidate shown here listed a stray word (`per`) under `Conflicting profiles:` and
suggested `./cimp burnstate rebind --profile bench1` in HOW TO RESOLVE. Both are fixed: the panel now lists only
quoted profile names and the working `--unset` commands.*

`REBIND` is not the fix for two profiles. If someone runs `./cimp burnstate rebind --profile bench1` anyway, CiMP asks
for `REBIND bench1`:

![REBIND prompt](img/06-identity-bench/06-identity-bench-12-rebind-prompt.png)

![REBIND done](img/06-identity-bench/06-identity-bench-13-rebind-done.png)

It reports success and keeps everything the bench owes, which is harmless, but the conflict is still there:

![Still refused after REBIND](img/06-identity-bench/06-identity-bench-14-still-conflict.png)

Rebind re-stamps records; it never merges two profiles. The fix for two profiles is in the profile settings.

#### What you do to fix it

Clear the identity of the profile you do **not** want to use for this bench (here `spare`), with the command CiMP
prints:

![The printed hint fails](img/06-identity-bench/06-identity-bench-15-profile-arg-order.png)

*Screenshot note: this screenshot shows the release candidate printing the old `./cimp config --profile spare ...`
form, which failed. The release prints the working form below, so you can copy it as printed.*

```
./cimp --profile spare config --unset bench_mac --unset wol_mac --unset bench_id
```

Then run your real profile again:

```
./cimp --profile bench1 burn status --card card1
```

![Conflict cleared](img/06-identity-bench/06-identity-bench-16-conflict-cleared.png)

The refusal is gone and `bench1` works again.

#### If you see something else

- If the profile you are clearing still owes something on this bench (an armed burn, a verify), that state stays
  enforced on this bench through its network card stamps. Clearing a profile never hides owed work. Finish the owed
  work as `bench1`.
- Only point `spare` at a **different** bench (with that bench's own MAC) once nothing is owed here.
- A refusal that names "unstamped records" or "unidentified" owed records of another profile is the case where
  `./cimp burnstate rebind --profile <p>` (typed `REBIND <p>`) is the right tool.

---

### Step 5: The anchor file is missing (`REANCHOR`)

This happens when the bench's disk was reinstalled, `/opt/vfi` was cleaned out, or someone deleted the file.

#### What you do

Run any bench command, for example:

```
./cimp --profile bench1 burn status --card card1
```

#### What you should see

![Anchor missing](img/06-identity-bench/06-identity-bench-17-anchor-missing.png)

`REFUSED: profile 'bench1' expects bench_id '...', but /opt/vfi/bench_id is missing on bench`. CiMP suggests
`./cimp --profile bench1 config --reanchor-bench-id` if the bench is armed or owes something, or `./cimp --profile
bench1 config --init-bench-id` if it is idle. In the release both printed commands work as printed.

![Reanchor hint fails](img/06-identity-bench/06-identity-bench-18-reanchor-hint-fails.png)

*Screenshot note: this screenshot shows the release candidate's hint in the old `./cimp config --profile ...` order,
which failed. The release prints the working order:*

```
./cimp --profile bench1 config --reanchor-bench-id
```

![REANCHOR prompt](img/06-identity-bench/06-identity-bench-19-reanchor-prompt.png)

CiMP shows the bench ID from your profile, the network card it found on the bench, the file it will write, and
`prior state: missing`. It also says that existing armed or owed state will be preserved. Check that the MAC is your
bench's built-in card, then type, by hand:

```
REANCHOR bench1
```

![REANCHOR done](img/06-identity-bench/06-identity-bench-20-reanchor-done.png)

#### What it means

`re-anchored bench_id ... burnstate preserved`. The anchor is back, read back and checked, and nothing the bench owed
was cleared. A `reanchor_bench_id` line was added to the journal.

#### If you see something else

- CiMP refuses when the network cards on the bench do not match the ones on record (a different machine, or a cloned
  drive in another machine). Do not force it: find out which machine you are really talking to (Step 5c).
- If a network card was replaced, CiMP asks for `REPLACE NICS <profile>` instead of `REANCHOR <profile>` (Step 5a).
- If it says the anchor did not read back as written (for example because `/opt/vfi/bench_id` is a folder), remove
  that by hand on the bench and run the command again.

Every re-anchor (`REANCHOR` or `REPLACE NICS`) also adds the bench's live NICs to the NIC stamp of whatever the bench
owes, and never removes a NIC, an owed record or the armed marker.

#### 5a. A network card was replaced (`REPLACE NICS`, owner only)

A bench whose set of NICs changed fails every gate with a message that the NICs `diverge ... (NIC swap or cloned
bench)`, armed or not. If you replaced a NIC yourself and **at least one original NIC is still fitted**, the owner
runs the same command:

```
./cimp --profile bench1 config --reanchor-bench-id
```

It shows the recorded and the live NIC sets and asks for `REPLACE NICS bench1` instead of `REANCHOR bench1`. It
refuses unless the profile's `bench_mac` / `wol_mac` is still fitted, and refuses when a new NIC belongs to another
profile or another bench on record. On success it rewrites and reads back the anchor, keeps the old NIC sets in
`anchor-cache.json` (marked superseded, for audit), adds the new NICs to the owed records, and journals
`reanchor_bench_id` with the removed and added MACs. Anything owed stays owed: cold cycle and verify as usual.

- **The configured NIC is the one you replaced.** The refusal says so and names an original NIC that is still fitted:
  `REFUSED: profile 'bench1' configured MAC(s) (...) are no longer fitted, but the bench anchor ... still matches live
  NIC(s) ...: ... point the profile at an original NIC that is still fitted ... with ./cimp --profile bench1 config
  --set bench_mac=<that MAC> and rerun --reanchor-bench-id (type REPLACE NICS); only after that set bench_mac to a new
  NIC`. Follow it in that order: a new NIC alone is refused as a different bench.
- **Every NIC was replaced.** That cannot be told apart from a cloned drive and is refused. Refit one original NIC
  beside the new ones, run `--reanchor-bench-id` (`REPLACE NICS`), set `bench_mac` to a new NIC, then remove the
  original NIC. The anchor and the owed records then carry the new NIC.

#### 5b. A USB-anchored bench gets an onboard NIC

If the bench was anchored on a USB network adapter (its only Ethernet at the time) and now also has a non-USB NIC (one
you added, or an onboard NIC that a kernel update now drives), the gates keep counting the anchored USB NIC while it
stays plugged in and print a warning: `the bench anchor is bound to USB NIC(s) ... while non-USB NIC(s) ... are now
fitted; move the anchor to the non-USB NICs with ./cimp --profile bench1 config --reanchor-bench-id (typed REPLACE
NICS bench1) while the USB adapter is still plugged in`. The owner runs that command with the adapter still plugged
in; afterwards the adapter can be removed. `--init-bench-id` refuses this case and names the same command.

#### 5c. A drive cloned from another bench

A new bench booted from a copy (or a moved drive) of an anchored bench carries that bench's `/opt/vfi/bench_id`,
bound to NICs this board does not have, so every gate, `--init-bench-id` and `--reanchor-bench-id` refuse it. The
refusal ends with the exit: `if this is a DIFFERENT physical bench running a drive cloned (or moved) from bench
<id>: remove /opt/vfi/bench_id on THIS bench only (never on the original bench), then run ./cimp --profile <p>
config --init-bench-id with a profile used only for this bench`. If you remove it on the original bench by mistake,
that bench's profile reports the anchor missing and asks for `--reanchor-bench-id` (Step 5), so the mistake is caught.

---

### Step 6: The anchor file is damaged (garbled)

#### What you should see

![Anchor garbled](img/06-identity-bench/06-identity-bench-21-anchor-garbled.png)

`REFUSED: invalid remote bench_id in /opt/vfi/bench_id (malformed anchor line ...)`. The file exists but its content
is not a valid ID and MAC list.

#### What you do

The same command as Step 5:

```
./cimp --profile bench1 config --reanchor-bench-id
```

This time `prior state:` shows the damaged line. Here is what happens if the phrase is typed wrong (lower case):

![Wrong word cancels](img/06-identity-bench/06-identity-bench-22-reanchor-wrong-word.png)

`REFUSED: bench_id re-anchor cancelled (must type exact 'REANCHOR bench1')`. Nothing changed. Run the command again and
type the phrase exactly:

```
REANCHOR bench1
```

![REANCHOR over a garbled anchor](img/06-identity-bench/06-identity-bench-23-reanchor-garbled-done.png)

#### If you see something else

Same as Step 5. If the damaged line contains a **different** bench ID that you do not recognise, stop: the drive may
have come from another bench.

---

### Step 7: The bench got a new IP address (DHCP move, `--find-bench`)

If the bench gets its address from DHCP, the address can change after a reboot. The identity does not change (it
follows the network card), but CiMP can no longer reach the old address.

#### What you do

Run the check:

```
./cimp --profile bench1 config --test
```

#### What you should see

![config --test after a DHCP move](img/06-identity-bench/06-identity-bench-24-dhcp-moved-test.png)

`bench answers ping` is a SKIP and `ssh to the bench` is a FAIL with `No route to host`, but the ping line adds a
useful hint: `MAC <your bench_mac> seen at 198.51.100.37 (run ./cimp --profile bench1 config --find-bench to verify
host key & update)`. The controller saw your bench's network card at a new address.

Let CiMP find and confirm it:

```
./cimp --profile bench1 config --find-bench
```

![find-bench updates the profile](img/06-identity-bench/06-identity-bench-25-find-bench.png)

#### What it means

`PASS bench moved via MAC ...: 198.51.100.20 -> 198.51.100.37 (strict host key matched ...; config updated)`. CiMP
looked up the MAC in the controller's neighbour table, then connected to the new address with **strict host key
checking**, pinned to the bench's original SSH host key. Only because the host key matched did it save the new
address in your profile. The `config --test` run on the same screen now passes everything.

In the full-screen interface, Stage 1 `[F]` does the same lookup:

![Stage 1 F MAC lookup](img/06-identity-bench/06-identity-bench-34-tui-find-mac.png)

#### If you see something else

- `no live ARP/neighbor entry for MAC ...`: the controller has not talked to the bench recently. Ping the bench's
  network range or check your DHCP server's lease list, then try again.
- `strict host key check failed`: something answered at that address but it is not your bench, or the bench's SSH
  key changed (for example after a reinstall). Do not work around this. Check the bench's host key on its own console
  (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and enrol it again as described in Section 1, Step 3a.
- `MAC lookup cannot locate a bench behind jump_host`: with a jump host, update `bench_host` by hand.
- `cannot persist bench_host ... because CIMP_BENCH_HOST/CIMP_BENCH_ADDR is set in env`: unset that environment
  variable, or change it yourself.
- A lasting fix is a DHCP reservation for the bench's MAC on your router.

---

### Step 8: The bench is off or unreachable

#### 8a. Nothing is armed

If the bench is off, hung, or off the network, every bench command stops at the identity check because CiMP cannot
read the network cards:

![Bench offline: refused](img/06-identity-bench/06-identity-bench-26-bench-offline.png)

`REFUSED: could not read remote bench_id over SSH (... No route to host)`.

A cold cycle from the command line (`./cimp --profile bench1 cycle`, then typing `CYCLE`) is refused too when nothing
is armed:

![CYCLE refused when offline and unarmed](img/06-identity-bench/06-identity-bench-27-cycle-offline-unarmed.png)

The message reads `bench lock busy ... or ssh unreachable (rc=255)`. With the bench off, it is the second one: SSH
cannot reach it (rc 255 is always ssh). CiMP will not power-cycle a bench it cannot identify unless a burn is armed
(8b).

**What to do:** power the bench on yourself (the power button, the BMC web page, or Stage 1 `[P]` in the interface,
which asks you to type `POWERON`). Wait until SSH answers (`./cimp --profile bench1 config --test` passes the ssh line),
then carry on. If the bench is on but not answering, check its network cable and whether its address changed (Step 7).

#### 8b. The bench went offline right after a burn (offline cold cycle)

This is the case CiMP handles specially. After a burn, the bench is **armed**: it must be fully powered off and on
(a cold cycle) and then verified before anything else. If the bench hangs or drops off the network at that moment,
CiMP lets you cold-cycle it through the BMC (IPMI) using the network cards it saw earlier, and only for this purpose.

You are on Stage 7 after a burn and the bench stopped answering:

![Stage 7 after a burn, bench offline](img/06-identity-bench/06-identity-bench-28-stage7-armed-offline.png)

#### What you do

Press `[C]` (Cold cycle).

![Offline cold cycle prompt](img/06-identity-bench/06-identity-bench-29-offline-cycle-prompt.png)

The yellow note at the top says `NOTE: bench unreachable (...) while armed; trying an offline IPMI cold cycle (needs
this bench's cached NICs and recorded BMC).` The screen shows the target with `power=ipmi ipmi_host=<address>` and
explains what will happen: power fully off for at least 45 seconds, boot normally with no glitch, check that the boot
ID changed. Type, by hand:

*Screenshot note: the release candidate shown here said `allowing IPMI cold power cycle to recover` and did not show
`ipmi_host`.*

```
CYCLE
```

![Offline cold cycle verified](img/06-identity-bench/06-identity-bench-30-offline-cycle-done.png)

#### What it means

`COLD CYCLE VERIFIED: boot_id changed`. The armed marker is cleared, but the cold verify is still owed: `NEXT: cold
verify is still owed -> run Stage 7 [V]`. Press Enter to return, then press `[V]`. The `[V]` step reads the card over
SSH, so the bench must be back on the network (CiMP checks the live network cards again here; the saved ones were
only used to allow the power cycle).

#### If you see something else

- If CiMP has never seen this bench's network cards before (no cached record), it refuses the offline cycle. Power the
  bench fully off and on by hand (BMC console or power switch) until SSH answers, then run Stage 7 `[C]` again so the
  cycle is done and recorded on a live, identified bench.
- With `power = ipmi` the offline cycle also needs the BMC: `REFUSED: offline IPMI cold cycle needs the BMC LAN MAC
  recorded at an earlier verified cold cycle of profile 'bench1', and none is recorded; power the bench fully off and
  on by hand ... then run ./cimp --profile bench1 cycle (Stage 7 [C]) while the bench is reachable`. Do exactly that.
  The same exit applies to `REFUSED: could not read the BMC LAN MAC at ipmi_host ...`. The TUI `[C]` and
  `./cimp cycle` follow the same rule.

#### 8c. The BMC at `ipmi_host` is not this bench's BMC

With `power = ipmi`, every cold cycle that verifies on the live NIC check records the BMC's own LAN MAC (read with
`ipmitool lan print` at `ipmi_host` just before the cycle) in `anchor-cache.json`. From then on Stage 7 `[C]` and
`./cimp cycle` read the BMC **before** the typed `CYCLE` confirmation, and refuse, reachable bench or not, when it
reports another MAC:

```
REFUSED: the BMC at ipmi_host <address> reports LAN MAC <mac>, but this bench's BMC was recorded as <mac>
(it may be another machine, nothing was powered); if ipmi_host now reaches another machine's BMC (for example after
a DHCP move), point it at this bench's BMC with ./cimp --profile bench1 config --set ipmi_host=<address> ...
```

Nothing was powered. Find this bench's BMC address and set it with the printed command. Any `--set ipmi_host=...` (or
`--unset ipmi_host`) forgets the recorded BMC MAC, so a BMC that really was replaced is learned again by the next
verified, reachable cold cycle. (A BMC MAC is only a BMC identity, so a locally administered one is recorded too.)
- If the bench still does not come back after the cycle, check the BMC console for boot errors before trying again.
  Never delete `bench-burnstate.json` to get past this screen: the owed verify would come back from the other copies,
  and the card might be left unverified.

---

### Step 9: The burned plan file is missing on the controller

The cold verify compares the card with the exact plan file that was burned. If that file was deleted or overwritten
on your controller, verify cannot finish.

#### What you see

You press `[V]` on Stage 7:

![Verify refused: burned plan file missing](img/06-identity-bench/06-identity-bench-31-verify-plan-missing.png)

On the left: **[VERIFY CLEAR REFUSED] verify_required STILL ACTIVE**, `Burned plan file missing:` and the path
(`~/.config/cimp/profiles/bench1/plans/card1-plan.json`). The cold capture itself was taken and saved, so that work is
not lost.

#### Where the recovery copy lives

When you pressed `[S]` in Stage 3, CiMP copied the plan and the cold snapshot to the bench, into
`/opt/vfi/plans/<card>/` (here `/opt/vfi/plans/card1/`), unless your card has its own `plan_remote` setting. That copy
is your recovery source. The folders `/opt/vfi/burn` and `/opt/vfi/burn-<...>` on the bench hold tools only, not
plans. The full message on the STATUS line says this ("Check /opt/vfi/plans/card1 for a recovery copy"), but on a
120-column terminal the end of that line is cut off.

#### What you do

Copy the plan back with the SSH settings CiMP generated for your profile:

```
scp -F ~/.config/cimp/profiles/bench1/ssh_config cimp-bench:/opt/vfi/plans/card1/card1-plan.json ~/.config/cimp/profiles/bench1/plans/card1-plan.json
sha256sum ~/.config/cimp/profiles/bench1/plans/card1-plan.json
./cimp --profile bench1 burnstate show | grep -i plan_sha
```

![Copy the plan back and compare hashes](img/06-identity-bench/06-identity-bench-32-recover-plan.png)

The SHA-256 of the copied file must be **exactly** the `plan_sha256` that `burnstate show` prints. If it is, press
`[V]` again on Stage 7:

![Verify passes after restore](img/06-identity-bench/06-identity-bench-33-verify-after-restore.png)

#### What it means

The verify now runs against the real burned plan. In this example only the test row was burned, so it reports
**PARTIAL VERIFIED (1 of 15 rows on card, no fault)** and offers `[U]` to plan the remaining rows. A full burn would
report a full pass instead.

#### If you see something else

- If the hashes do not match, do **not** use that file. It is a different plan. Look for another copy (a backup of
  your controller, or the bench folder if the card has a `plan_remote` setting).
- If no matching copy exists anywhere, the way forward is the owner-only abandon on Stage 7 `[A]` (you type
  `ABANDON <card>`), followed by a suspect review (`SUSPECT`). That is covered in Section 5. Do it
  only after you have truly given up on finding the plan.
- If the snapshot file is the missing one rather than the plan, the same steps apply: it was synced to the same folder
  on the bench.

---

### Quick reference: message to fix

| You see | Fix |
|---|---|
| `has no bench_id or bench_mac/wol_mac configured` / `BENCH IDENTITY MISSING` | Step 2: set `bench_mac` |
| `is a locally administered MAC ... which can never identify one bench` | Step 2: use the onboard port's globally administered MAC |
| `cimp: profile 'p' setting bench_mac is invalid (...)` | run the printed `./cimp --profile p config --set bench_mac=...` or `--unset bench_mac` |
| `unrecognized arguments: --profile <name>` | an old hint form: move `--profile <name>` before `config` |
| `bench reports anchor bench_id ... but profile ... has no bench_id set` on a second profile | Step 4: you have two profiles for one bench; clear one |
| `bench identity conflict: one profile per physical bench` / `BENCH IDENTITY CONFLICT` panel | Step 4: clear the other profile's identity (rebind does not fix this) |
| `.../bench_id is missing on bench` | Step 5: `--reanchor-bench-id`, type `REANCHOR <profile>` |
| `invalid remote bench_id ... malformed anchor line` | Step 6: same as Step 5 |
| `diverge ... (NIC swap or cloned bench)`, or `REPLACE NICS` asked | Step 5a (owner) |
| `bound to USB NIC(s) ... while non-USB NIC(s) ... are now fitted` | Step 5b (owner) |
| `DIFFERENT physical bench running a drive cloned (or moved) from bench ...` | Step 5c |
| `do not match profile ... configured MAC(s)` | Step 2: wrong MAC in the profile, or a different machine |
| ping SKIP with `MAC ... seen at <new address>` | Step 7: `--find-bench` |
| `could not read remote bench_id over SSH` | Step 8a: bench off or unreachable; power it on |
| `bench unreachable ... while armed; trying an offline IPMI cold cycle` | Step 8b: type `CYCLE`, then `[V]` |
| `offline IPMI cold cycle needs the BMC LAN MAC recorded ...` | Step 8b: power by hand, then `[C]` while reachable |
| `the BMC at ipmi_host ... reports LAN MAC ..., but this bench's BMC was recorded as ...` | Step 8c: fix `ipmi_host` |
| `VERIFY CLEAR REFUSED ... Burned plan file missing` | Step 9: copy it back from `/opt/vfi/plans/<card>/` and check the hash |

[Back to contents](#contents)


---

<a id="s7"></a>

## 7. The Yellow (extended) tier: MIG and media engines

This section walks you through the **extended tier**, which this guide calls the Yellow tier. On screen CiMP calls
these groups **GREEN - OPT-IN** ("Opt-in (unproven)"). They are:

| Group | What it unlocks | Extra evidence it needs |
|---|---|---|
| `sys_pipe` | MIG / SYS_PIPE (1 to 8 pipes) | an extended cold snapshot |
| `nvdec` | the five NVDEC video decode engines | an extended cold snapshot **plus** a media sweep file and a keep-off mask |
| `nvjpg_ofa` | the NVJPG + OFA media pair | an extended cold snapshot **plus** a media sweep file and a keep-off bit |

Read this before you start:

- **Yellow is newer than Green and is unproven on real silicon.** Green (Compute, Memory, PCIe) has been burned and
  cold-verified on real cards. No extended record has been burned and cold-verified on a real card yet, and the
  extended registers have not been read on real silicon. Treat your first Yellow pass as a supervised bench
  experiment, with the card owner present.
- **Yellow is a separate pass after Green.** In this release CiMP refuses to mix Yellow groups with the core Green
  groups in one plan, and refuses any Yellow group until every Green field on the card already equals its Green target
  in a cold snapshot. Finish the Green walkthrough (including Stage 7 `[C]` and `[V]`) first, then start this section
  with a fresh extended cold read. A combined pass (Green and Yellow groups ticked in one plan, Green rows first) is
  planned for a later release, once Yellow has been proven on real cards; until then, two passes.
- **Fuse writes are permanent.** Everything up to the `GO <row>` prompts in Stage 6 can be cancelled. After a `GO`, that
  row is burned forever.
- **Only the human at the bench types the confirmation words.** In this section those are `SYS_PIPE`, `NVDEC`,
  `UPDATE`, `HUNT`, `I RAN THE SWEEP <card>`, `ENABLE ...`, `BURN <n>`, `GO <row>`, `CYCLE` and `MEDIA OK <card>`.
  A script, a helper, or an AI assistant must never type them for you. They exist so that a person reads the screen
  and takes responsibility for the step.

Every screenshot below came from a practice run against a simulated bench (no real hardware was touched). The card is
called `card1`; your card label, row numbers, hashes and timestamps will differ. The bench address `192.0.2.10` is a
documentation example address.

---

### Step 1: Start CiMP on the Green-complete card

```
./cimp start --card card1
```

![Stage 1 welcome screen](img/07-yellow/07-yellow-01-start.png)

**What it means.** Stage 1 is the same welcome screen you used for Green. Look at the `NEXT:` line: it now mentions
`[E] with --ext for MIG/media`. That is the key for this section.

**If you see something else.** If the header shows a different card, quit with `Q` and restart with the right
`--card`. If Stage 7 opens instead, a cold verify is still owed from an earlier burn: finish it before going on.

### Step 2: Check the bench

Press:

```
T
```

![Stage 1 after the bench check](img/07-yellow/07-yellow-02-test.png)

**What it means.** Every line should read `PASS` (a `SKIP` on the log directory is normal). This proves CiMP can reach
the bench, the Pico, and the card, and that no NVIDIA driver is loaded.

**If you see something else.** Any `FAIL` must be fixed first, exactly as in Section 1. Do not continue with a
failing bench check.

### Step 3: Take the extended cold snapshot (read-only)

Press **`E`** (not `R`):

```
E
```

![Stage 1 while reading the extended snapshot](img/07-yellow/07-yellow-03a-readext.png)

![Stage 1 after the extended snapshot loaded](img/07-yellow/07-yellow-03-readext-done.png)

**What it means.** `[E]` runs `vfi_snap.py --rows --ext` on the bench. It is **read-only**: it reads all 512 fuse rows
plus the 12 extended MIG / media / NVLink registers, and writes nothing to the card. The loaded file name ends in
`-cold-ext-<time>.json` (the `ext` matters). The summary should show the Green results you already earned, for example
`SM 126 -> 126` and `80 -> 80 GB`: nothing left to do for Green.

From the command line the same capture is:

```
./cimp plan --snap --ext
```

**If you see something else.**
- If you pressed `R` by mistake, the snapshot has no extended registers and Yellow groups will be refused later. Just
  press `E` now; the newer snapshot replaces it.
- If the summary shows Green not finished (for example SM lower than its ceiling), stop. Finish Green first.
- `[E]` is refused while a cold verify is owed. Go to Stage 7, do `[C]` and `[V]`, then come back.

### Step 4: Record your media sweep (only for `nvdec` or `nvjpg_ofa`)

You can skip this step if you only want `sys_pipe` (MIG).

**Why this exists.** On this chip the media engines are switched off by fuses, and while they are off the card cannot
tell anyone which of them are healthy. So before burning, the **owner** has to test each engine on the bench with a
temporary (volatile) software override: an HEVC decode on each of NVDEC0 to NVDEC4, a JPEG decode on NVJPG, and an
optical-flow check on OFA. The result is a **keep-off mask**: a number whose bits say which engines must stay off.
For NVDEC, bit 0 is NVDEC0 and bit 4 is NVDEC4; a `1` keeps that engine off. In our example NVDEC1 failed, so the mask
is `0x02` (binary `00010`). `0` means all five passed. For NVJPG + OFA it is a single bit: `0` means both passed,
`1` keeps both off.

CiMP does not ship the sweep test itself. Running it is up to the owner. What CiMP does ship is
`tools/burn/media_sweep.py`, which writes the result into a small file of type `ga100-media-sweep-v1` that is tied to
this exact card (its die ID) and this exact snapshot (its SHA-256). Run it on the controller, in a second terminal,
pointing at the extended snapshot from Step 3. It has two modes.

#### Mode B: owner attestation

**8 GB CMP 170HX cards:** Pre-burn volatile driver testing only works on 10 GB cards (`cmpunlocker`). On an 8 GB card you cannot load `nvidia` onto a glitched hold, so use Mode B (`--owner-attest`, typing `ACCEPT UNTESTED <card>`) with `--nvdec-mask 0 --nvjpg-ofa 0` to enable the engines, cold-boot, and verify functionally afterwards with `./cimp media test` (or Stage 7 `[T]` -> `[K] MEDIA OK`). If an engine fails post-burn, burn a single follow-up override row to keep that engine off.

Use Mode B on 8 GB cards (or on 10 GB cards when you ran the sweep by hand with no structured log):

```
python3 tools/burn/media_sweep.py --snap ~/.config/cimp/profiles/default/plans/card1-cold-ext-<time>.json \
    --out ~/sweeps/card1-sweep-attest.json --nvdec-mask 0x02 --owner-attest --card card1
```

![media_sweep.py Mode B prompt](img/07-yellow/07-yellow-04-sweep-modeb-prompt.png)

It asks the owner to type, exactly:

```
I RAN THE SWEEP card1
```

![media_sweep.py Mode B file written](img/07-yellow/07-yellow-05-sweep-modeb-done.png)

**What it means.** `I RAN THE SWEEP <card>` is a personal statement by the owner that they ran the functional sweep on
this card and got this mask. It is stored in the sweep file as the required `attestation_phrase` and appended to
`media-sweep-attestations.jsonl` next to the output file. It is **not** hardware proof, and the screen says so (`OWNER
ATTESTATION MODE (NOT automated hardware proof)`). Only the owner may type it, and only the owner may decide to skip a
sweep, in their own words. The sweep file is a plain, unauthenticated record: CiMP checks that it is tied to this card
and snapshot and well formed (every validator refuses a duplicate key, a byte-order mark or a non-integer number), but
it cannot prove the sweep ran.

#### Mode A: a structured probe log

Use this when your sweep test wrote a log. The log is plain `KEY=VALUE` lines: one `DIE_ID=<64 hex>` line that must
match the card, and `NVDEC0` to `NVDEC4` (and or `NVJPG` and `OFA`) set to `PASS` or `FAIL`:

```
cat ~/sweeps/card1-probe.log
python3 tools/burn/media_sweep.py --snap ~/.config/cimp/profiles/default/plans/card1-cold-ext-<time>.json \
    --out ~/sweeps/card1-sweep-log.json --nvdec-mask 0x02 --log ~/sweeps/card1-probe.log --card card1
```

![media_sweep.py Mode A prompt](img/07-yellow/07-yellow-06-sweep-modea-prompt.png)

Mode A checks the log's die ID against the snapshot and checks that the `FAIL` lines give exactly the mask you passed.
It then asks the owner to type `I RAN THE SWEEP card1` at a real terminal, exactly as Mode B does (it needs `--card`
and a TTY too), journals it, and binds the log's path and SHA-256 into the sweep file. Keep the log where it is: when
the log is on disk, the burner re-hashes it; when it is not, the burn warning prints `the probe log
is not on disk here, so it was NOT re-hashed`. Mode A ties a log to these masks; like Mode B, it does not prove that
the sweep ran.

![media_sweep.py Mode A file written](img/07-yellow/07-yellow-08-sweep-modea-done.png)

**If you see something else.**
- A wrong phrase (lower case, missing card label, extra spaces) is refused and no file is written. Run the command
  again and type the phrase exactly:

  ![a wrong phrase is refused](img/07-yellow/07-yellow-07-sweep-wrong-phrase.png)
- `probe log DIE_ID does not match snapshot die ID`: the log is from a different card, or the snapshot is. Do not
  "fix" the log by hand. Find the right files.
- `--nvdec-mask ... disagrees with probe log`: the mask you typed does not match the `FAIL` lines. Re-read the log.
- The command refuses to overwrite an existing `--out` file. Pick a new name rather than using `--force`, unless you
  really mean to replace it.

Keep the sweep file. You need its path in Stage 2, and its mask again in Stage 6.

### Step 5: Stage 2: turn the core Green groups off

Back in CiMP, press `Enter` to go to Stage 2.

```
Enter
```

![Stage 2 on a Green-complete card](img/07-yellow/07-yellow-09-fuses.png)

**What it means.** The three core Green groups are ticked by default, but the preview says `NO-OP: card already
matches all selected green targets`. Under **GREEN - OPT-IN** you see the Yellow groups, all `[ ]` (off). They are
always off when CiMP starts, even if an older plan had them on. In v2.2, **RED - OPT-IN** native A100 fuses unlock
via `[R]` (only **RED - LOCKED** full `PCIE_MAGIC_BITS_D` stays permanently refused; see [Chapter 10](#s10)).

In this staged Pass-2 walkthrough, untick the three already-complete core groups (or use 1-shot `[R]` -> `ALL` on a
stock card per [Chapter 10](#s10)): press `Space` on Compute, `Down`, `Space` on Memory, `Down`, `Space` on PCIe, then
`Down` to move onto MIG / SYS_PIPE.

```
Space  Down  Space  Down  Space  Down
```

![core groups unticked](img/07-yellow/07-yellow-10-core-off.png)

**If you see something else.** If the preview still lists core records, a Green field is not at target. Stop and go
back to the Green walkthrough.

### Step 6: Stage 2: opt in to MIG / SYS_PIPE

With the cursor on **MIG / SYS_PIPE Unlock**, press `Space`. A box explains what the group does and that it is
unproven on silicon.

![the SYS_PIPE opt-in box](img/07-yellow/07-yellow-11-syspipe-modal.png)

Type the group name in capitals and press `Enter`:

```
SYS_PIPE
```

![typing SYS_PIPE](img/07-yellow/07-yellow-12-syspipe-typed.png)

![SYS_PIPE ticked and planned](img/07-yellow/07-yellow-13-syspipe-on.png)

**What it means.** Typing `SYS_PIPE` (not `y`) is your deliberate opt-in. Nothing is written to the card here; this
only changes the plan. The preview now shows `PLAN READY: 1 records` with a `sys_pipe_disable` row.

**If you see something else.** Anything other than the exact word, or `Esc`, or an empty `Enter`, cancels and leaves
the group off. Just press `Space` again.

### Step 7: Stage 2: opt in to NVDEC with your sweep file

Move down to **NVDEC Video Decode (5x)** and press `Space`.

```
Down  Space
```

![the NVDEC opt-in box](img/07-yellow/07-yellow-14-nvdec-modal.png)

Type the group name:

```
NVDEC
```

CiMP then asks for the path to your sweep file from Step 4:

![asking for the sweep file](img/07-yellow/07-yellow-15-nvdec-sweep-path.png)

```
~/sweeps/card1-sweep-attest.json
```

![typing the sweep path](img/07-yellow/07-yellow-16-nvdec-path-typed.png)

Then it asks for the `media_keep_off.nvdec` mask. It deliberately does **not** show the value from the file; you type
it from your own records:

![asking for the keep-off mask](img/07-yellow/07-yellow-17-nvdec-mask.png)

```
0x02
```

![NVDEC and SYS_PIPE ticked, plan ready](img/07-yellow/07-yellow-19-nvdec-on.png)

**What it means.** `media_keep_off` is the list of engines that will **stay** off after the burn. CiMP checks that the
sweep file belongs to this card and this snapshot, and that the mask you typed is the one in the file. The plan now has
two records: one `nvdec_disable` row and one `sys_pipe_disable` row. The status line says `set from sweep <file>;
values not shown; the plan record words encode them`: CiMP does not print the mask as a number, so you must know it
from your sweep record. It is not secret, though: the planned record words (`before -> after`) shown later for each
`GO <row>` encode the NVDEC and NVJPG/OFA bits. Always read the mask from your sweep file, never off the screen.

*Screenshot note: the release adds `the plan record words encode them` to this line.*

**If you see something else.**
- If the mask does not match the file, the opt-in is cancelled and NVDEC stays off:

  ![a mismatched mask is refused](img/07-yellow/07-yellow-18-nvdec-mask-wrong.png)

  Check your sweep record and try again with `Space`.
- If the sweep file is for another card or another snapshot, it is refused. Make a new sweep file against the snapshot
  you loaded in Step 3.
- The same steps apply to **NVJPG + OFA Media Pair** (type `NVJPG_OFA`, then the sweep path, then `0` or `1`).

### Step 8: Lock the plan (and confirm the new card identity)

Press `Enter` to lock the plan.

```
Enter
```

You may see a **Confirm Profile Card Identity Update** box. That happens on a card that finished Green, because the
profile still remembers the card as it was before Green (for example `SM now=70`), and now it reads `SM now=126`.

![confirm the card identity update](img/07-yellow/07-yellow-20a-update.png)

If the new values match what you expect from your Green burn, type:

```
UPDATE
```

then press `Enter`. `UPDATE` only updates the profile's description of the card and backs up any older plan file; it
writes nothing to the card.

![Stage 3 plan locked](img/07-yellow/07-yellow-20-locked.png)

**If you see something else.** If the "new" values look wrong (for example fewer SMs than Green gave you), press `Esc`
and stop. Something does not match your records.

### Step 9: Stage 3: lock and sync to the bench

Press:

```
S
```

![Stage 3 locked and synced](img/07-yellow/07-yellow-21-synced.png)

**What it means.** All checks read `PASS`, and the brief on the right shows `groups: nvdec, sys_pipe`,
`media-keep-off: set (...)` and the sweep `mode`. The core lines (compute, memory, pcie) show no change, which is
correct. Read the brief; it is what a second reviewer should check.

**If you see something else.** Any `FAIL` blocks the hunt. A refusal mentioning a sweep, a mask, or a non-`--ext`
snapshot means Step 3, 4 or 7 needs redoing.

### Step 10: Stages 4 and 5: hunt a hold and sign off

These are the same as in the Green walkthrough: press `Enter` for Stage 4, choose a preset, press `G`, type `HUNT`,
press `Enter`, and wait. Stage 5 opens by itself when a hold is caught.

![Stage 5 Hold Gate for the extended plan](img/07-yellow/07-yellow-22-hold-gate.png)

Read the pre-burn brief (it again lists `nvdec, sys_pipe`), then press `C` to confirm your sign-off:

```
C
```

![Stage 5 sign-off confirmed](img/07-yellow/07-yellow-23-signed.png)

**If you see something else.** See Section 2 and RECOVERY.md. Do not press `[A]` (arm-check) unless you mean
it: it uses up the hold.

### Step 11: Stage 6: the burn screen

Press `B` to go to Stage 6.

```
B
```

![Stage 6 before launch](img/07-yellow/07-yellow-24-burn-stage.png)

**What it means.** In current CiMP, Stage 6 burns Yellow and Red rows with the same two typed prompts as Green:

1. `BURN 2`: the number of records.
2. `GO 266` then `GO 267`: one per row, using the row number on screen.

Press `B` for step-by-step burn (or `A` for continuous `[A]` BurnAll after typed `BURN ALL` and one `BURN <n>`):

```
B
```

#### Extended-group burn confirmation (historical `ENABLE` note)

In current builds, there is **no separate `ENABLE ... SWEEP ...` prompt**: both Stage 6 and `vfi_burn.py` on the bench
print a warning banner naming the extended groups and the media-sweep record (`sha256` prefix, mode, timestamp, and
source), re-check the tools and plan on the bench, and go straight to `BURN <n>` followed by `GO <row>` for every row.

The two historical screenshots below are kept from an earlier pre-v2.1 build that showed an explicit `ENABLE` prompt
before `BURN 2`:

![Historical pre-v2.1 ENABLE prompt](img/07-yellow/07-yellow-25-enable-prompt.png)

![Historical pre-v2.1 ENABLE typed](img/07-yellow/07-yellow-26-enable-typed.png)

After verifying the tools and plan on the bench, the burner asks for `BURN 2`:

![the burner asks for BURN 2](img/07-yellow/07-yellow-27-burn-prompt.png)

Type:

```
BURN 2
```

Then answer each row prompt with its row number:

```
GO 266
```

![waiting for GO 266](img/07-yellow/07-yellow-28-go-first.png)

```
GO 267
```

![waiting for GO 267](img/07-yellow/07-yellow-29-go-second.png)

![the extended burn is complete](img/07-yellow/07-yellow-30-burn-done.png)

**What it means.** `BURN 2` arms the controller for the two rows. Each `GO <row>` burns one row, and the burner reads
it back before asking for the next. The first row is the test row. `BURN COMPLETE (rc=0)` means both rows were
programmed and read back in this boot. That is not yet a verify: a cold power cycle is still required.

**If you see something else.**
- A typo at a `GO` prompt just asks again. Type `STOP` (or press Ctrl-C) between rows to stop cleanly.
- If you stop or anything goes wrong, do **not** reboot casually or start a new hunt. Go straight to Stage 7 `[C]`
  and `[V]`, as described in Sections 3 and 4.

### Step 12: Stage 7: cold cycle and verify

Press `Enter` for Stage 7, then `C`, type `CYCLE`, press `Enter`, and wait for the cold power cycle to finish (about a
minute; do not press Ctrl-C). Press `Enter` to return.

```
Enter
C
CYCLE
```

![Stage 7 after the cold cycle](img/07-yellow/07-yellow-31-stage7-after-c.png)

Then press `V`:

```
V
```

![verify returns rc 7](img/07-yellow/07-yellow-32-verify-rc7.png)

**What it means.** `[V]` takes a new cold extended snapshot (CiMP adds `--ext` automatically for an extended plan) and
checks every planned row against the card. For a plan with media groups, a fully successful verify does **not** say
`COMPLETE`. It says:

- **`[REGISTERS AT TARGET; ENGINES NOT VERIFIED]`** with **`MEDIA TEST OWED (rc=7)`**. Exit code 7
  (`RC_MEDIA_UNVERIFIED`) means: every fuse row is where it should be, but fuse bits alone cannot prove that the media
  engines actually work. You still owe a functional test.

The other media code you may meet:

- **rc 8** (`RC_MEDIA_PARTIAL_UNVERIFIED`), shown as **`[PARTIAL; MEDIA ENGINES NOT VERIFIED]`**: only part of the
  plan landed, and at least one landed row touched media bits. You owe the same functional test, and the remaining
  rows need a new, separate extended pass (load the verified post-burn snapshot with Stage 1 `[L]` and plan again,
  with a sweep).

In both cases CiMP saves a **`media_functional_owed`** record for this card. It is stored in the bench state
(`bench-burnstate.json` plus small `media-owed-*.json` side files) and keyed to the card's die ID, so it survives
restarts and other profiles. Never delete those files by hand.

**If you see something else.**
- The `BEFORE -> AFTER` receipt lists only Compute, Memory and PCIe, which a Yellow pass does not change, so it looks
  as if nothing happened. The verify lines on the right (`REGISTERS AT TARGET`, the row list) are what count for the
  extended groups.
- `[U]` (use partial) is still shown in the key bar but is refused after rc 7 and rc 8. That is expected: there is
  nothing for a Green-only resume to do.

  ![U is refused after rc 7](img/07-yellow/07-yellow-33-u-refused.png)
- Any other result (rc 1, 3 or 5, a mismatch, or `DSOV=0`) is covered in Sections 4 and 5. Do not
  acknowledge media while a verify problem is open.

You can see the owed record from the command line at any time (read-only):

```
./cimp burnstate show
```

![burnstate show lists media_functional_owed](img/07-yellow/07-yellow-35-burnstate-owed.png)

The summary line shows `media_functional_owed=1`, and a later line tells you how to clear it.

### Step 13: Run the functional media test, then acknowledge it

Now the owner runs real media work on the bench after the cold boot: decode test streams on each NVDEC engine that is
meant to be on, a JPEG decode on NVJPG and an optical-flow check on OFA if that pair was burned. Engines you kept off in
`media_keep_off` should stay off.

**Only if those tests pass**, press `K` in Stage 7:

```
K
```

![AckMedia asks for MEDIA OK card1](img/07-yellow/07-yellow-34-ackmedia-prompt.png)

and type, exactly:

```
MEDIA OK card1
```

![media acknowledgement recorded](img/07-yellow/07-yellow-36-ackmedia-done.png)

**What it means.** `MEDIA OK <card>` is the owner's statement that the functional media tests passed on this card. It
clears `media_functional_owed`, and writes an entry to `burnstate-journal.jsonl` so there is a record of who
acknowledged what and when. The status line says `MEDIA OK acknowledged and cleared for card1`, and `[K]` disappears
from the key bar. The command-line equivalent is:

```
./cimp burnstate ack-media --card card1
```

**If you see something else.**
- If the media tests fail, do **not** type `MEDIA OK`. Press `Esc`. Leave the record in place and get help: the card
  still works for compute, but the media engines are not proven.
- A wrong phrase, `Esc`, or an empty `Enter` cancels and nothing is cleared.
- After acknowledging, the receipt reads `[REGISTERS AT TARGET; MEDIA ACKNOWLEDGED (MEDIA OK card1)]` and the `NEXT:`
  line says `Media acknowledged for card1 (MEDIA OK); Yellow pass complete. Safe to press [Q] to quit.` (after a
  partial media burn, rc 8: `... Stage 1 [L] the verified post-burn snap for remaining rows.`).

*Screenshot note: the release candidate shown above still said "Run functional NVDEC / NVJPG / OFA media decode
test" on the `NEXT:` line after a successful `MEDIA OK`.*

### Quick reference: the words only you type in this section

| You type | Where | What it confirms |
|---|---|---|
| `I RAN THE SWEEP <card>` | `media_sweep.py` (Mode A and Mode B) | The owner ran the functional media sweep on this card and the mask is theirs |
| `SYS_PIPE` / `NVDEC` / `NVJPG_OFA` | Stage 2, `Space` on an opt-in group | Deliberate opt-in to that extended group |
| `UPDATE` | Stage 2, `Enter`, if the card identity changed | Update the profile's record of the card (no fuse writes) |
| `HUNT` | Stage 4, `G` | Start the glitch hunt |
| `BURN <n>` / `GO <row>` (Yellow/Red) | Stage 6 burner | Extended and Red plans use standard `BURN <n>` + `GO <row>` (no separate `ENABLE` prompt) |
| `BURN <n>` | Stage 6 burner | Arm the controller for that many rows |
| `GO <row>` | Stage 6 burner, per row | Burn this one row (permanent) |
| `CYCLE` | Stage 7, `C` | Cold power-off and power-on |
| `MEDIA OK <card>` | Stage 7, `K` (or `./cimp burnstate ack-media --card <card>`) | The functional media tests passed; clear `media_functional_owed` |

[Back to contents](#contents)


---

<a id="s8"></a>

## 8. The advanced command line (no console)

Everything `cimp start` does can also be done one command at a time. This scenario walks a full Green card through
the plain command line: capture and plan, hunt, a rehearsal arm-check, a burn that is stopped on purpose, a full burn,
the cold cycle, the cold verify, and the burnstate tools. It ends with the files CiMP keeps, the environment
variables it reads, its exit codes, and the rules for what may be scripted and what a human must type.

Use this path when you want to see every step on its own, when you are scripting the read-only parts, or when you
are diagnosing something the TUI hides. For a first card, `cimp start` (Section 2) is easier and safer: it walks
you through the same steps in the right order and checks more for you.

The screenshots were taken against a simulated bench and a synthetic card. Your hashes, boot IDs, row numbers and
timestamps will differ. Lines that say `[FAKE: not run]` come from the simulator and do not appear on a real bench.

> **Burning fuses cannot be undone.** The command line asks for the same typed words as the TUI. Only a human at a
> real keyboard types them. Never pipe them in, never put them in a script, and never ask an assistant to type them
> for you. CiMP refuses to burn or cycle when it is not attached to a real terminal (step 10 shows this).

### Before you start

You need a working profile with a bench MAC and a `bench_id` anchor (Section 1). The example profile used here:

| Setting | Example value |
|---|---|
| bench host | `192.0.2.10` |
| bench MAC (`bench_mac`) | `00:00:5e:00:53:a1` (the screenshots show `02:00:00:00:00:a1`) |
| power control | `ipmi`, BMC at `192.0.2.11` |
| card label | `card1` |

With more than one profile, put `--profile <p>` right after `./cimp` in every command below (`./cimp --profile p
burn run --card card1`). Run every command from the top of your CiMP checkout (the folder that contains `./cimp`). Always pass
`--card <label>` to `plan` and `burn` commands, even when your profile has a default card.

#### The words only you type

| Word | Command | What it means |
|---|---|---|
| `INIT BENCH <id>` | `./cimp --profile <p> config --init-bench-id` | write the bench identity anchor (Section 1) |
| `BURN <n>` | `cimp burn run` | start the burn; `<n>` is the number of rows shown on screen |
| `GO <row>` | `cimp burn run` | burn exactly this one row; a typo just asks again, `STOP` ends cleanly |
| `CYCLE` | `cimp cycle` | fully power the bench off and on again |
| `ABANDON <card>` | `cimp burnstate clear-verify --card <card>` | owner only: give up on a cold verify that cannot succeed |
| `SUSPECT` | `cimp burnstate ack-suspect --card <card>` | owner only: accept that a burn faulted and you reviewed it |
| `REBIND <profile>` | `cimp burnstate rebind --profile <p>` | owner only: re-stamp bench state after a deliberate hardware change |
| `REANCHOR <profile>` | `cimp --profile <p> config --reanchor-bench-id` | owner only: rewrite a lost or garbled bench anchor |
| `REPLACE NICS <profile>` | `cimp --profile <p> config --reanchor-bench-id` | owner only: accept a replaced NIC, or move a USB-bound anchor (Section 6, Step 5a) |
| `MEDIA OK <card>` | `cimp burnstate ack-media --card <card>` | owner only: confirm you tested the video engines by hand |
| `TEMP DRIVER` | Stage 7 `[T]` on bench | confirm cold-boot temporary `nvidia` load with automatic `pci-stub` restoration |
| `I RAN THE SWEEP <card>` | `tools/burn/media_sweep.py` (`--owner-attest` or `--log`, both with `--card`) | owner only: attest you ran the media sweep yourself |
| `COMPLETE-PARTIAL` | `cimp burn run --complete-partial --partial-journal <file>` | owner only: finish a half-written row (Section 4, Step 10) |
| `FORCE CYCLE PARTIAL <card>` | `cimp cycle` while a partial row is pending | owner only: cold cycle anyway |

Every word is case sensitive and must be typed exactly, with no extra spaces. Anything else cancels and changes
nothing (the only exception is `GO <row>`, where a typo asks again). Words marked "owner only" are for the person who
owns the card and the bench. They are escape hatches, not normal steps. Never script them.

---

### Step 1: check the bench state is clean

```sh
./cimp burnstate show
```

![burnstate show on a clean bench](img/08-cli-advanced/08-cli-advanced-01-burnstate-clean.png)

**What it means.** The first line shows the profile, the bench identity and the bench MAC, and `anchored: yes`.
The `state:` line lists the six gates CiMP tracks. On a clean bench every one is `none` or `0`. `burnstate show` is
read-only and always safe to run, by anyone, including scripts.

**If you see something else.** If any gate is not zero, the bench owes something from an earlier burn. Do not plan a
new card. See step 17 for what each gate means, and finish that work first. If `anchored` is not `yes`, go back to
Section 1 and run `./cimp config --init-bench-id`.

### Step 2: capture a cold snapshot and plan (interactive)

```sh
./cimp plan --snap --card card1
```

The snapshot and the plan go to your private profile folder, `~/.config/cimp/profiles/<profile>/plans/` (mode 0700),
the same folder the console uses. `--outdir <dir>` (or `--out <file>`) chooses another place, but CiMP refuses any
output path inside a git checkout unless that path is gitignored, because snapshots hold the card's die ID.

*Screenshot note: the screenshots in this section were taken with `--outdir ~/.config/cimp/profiles/default/plans`,
which the release candidate needed. In the release that is the default.*

![plan --snap: cold read and the first question](img/08-cli-advanced/08-cli-advanced-02-plan-snap-inspect.png)

**What it means.** CiMP reads all 512 fuse rows of the card twice on the bench, checks the two reads match, saves the
snapshot (mode 0600, private to you) and prints what the card is today and what it could become:

- `verdict: under/stock (DSOV=1)` means a clean cold read. `DSOV=1` is what a cold read must show.
- `Compute: SM now=70 -> ceiling=126` is the compute gain.
- `Memory: 8/12, 64 GB -> 10/12, 80 GB ... pair-expand=OK` is the memory gain.
- `PCIe: ... (target: all 0)` are the four bits that hold the link back.
- `FF rows: ... next row 251, 236 free rows left` shows the fuse space the plan will use.

Then it asks about each group. Press **Enter** at each `[Y/n]` question to keep the three Green groups. For the three
opt-in groups (`SYS_PIPE`, `NVDEC`, `NVJPG_OFA`) press **Enter** to keep them OFF. They are a separate, later,
owner-supervised pass and need extra steps this scenario does not cover.

![plan --snap: 15 records checked and saved](img/08-cli-advanced/08-cli-advanced-03-plan-saved.png)

`plan checks: OK (15 records, rows 251 to 265)` and `planner cross-check: the planner computes the same 15 records`
mean two independent checkers agree. The two SHA-256 lines identify this exact plan and snapshot; every later step
checks against them.

**If you see something else.**

- `DSOV=0` or a refusal about the window: the card is not in a clean cold boot. Run `./cimp cycle` (step 9) and try
  again.
- A refusal that mentions an owed verify, `suspect` or `replan`: the bench owes something. See step 17.
- `REFUSED: --outdir ... is inside the git checkout ... and not gitignored; snapshots and plans hold card-identifying
  data and must never be committed`: leave `--outdir` out (to use the profile plans folder) or pick a path outside the
  checkout. Nothing was captured.
- Files from an older build in the top of your checkout (`card1-cold-*.json`, `card1-plan.json`): older builds saved
  them in the current folder. Move them into `~/.config/cimp/profiles/<profile>/plans/` and never commit them.

### Step 3: the same thing without questions, registered and copied to the bench

Scripts and repeat runs use `--yes` (keep the default Green groups, no questions) plus `--register --sync-bench`
(save the plan in your profile and copy it to the bench, checking the copy's SHA-256):

```sh
./cimp plan --snap --card card1 --yes --register --sync-bench
```

![plan registered and synced](img/08-cli-advanced/08-cli-advanced-04-plan-registered.png)

**What it means.** The last line, `registered card.card1 in .../config.json (... synced to bench)`, means the burner
can now find this plan by card label alone. `plan --snap` with `--yes` is safe to script: it reads the card and writes
a plan file, and it never burns.

To inspect a snapshot without writing a plan, add `--inspect-only` (and `--all-fuses` to see every fuse group,
followed by the read-only ECC column fuse bits: rows 6/7 bit 28 `OPT_ECC_EN` and bit 29 `ECC_EN_CONTROL`, rows 48/49
bit 5, with the raw words of those rows; these are never selectable and never planned). To get a short summary for a
second reviewer, add `--brief` or `--json`; die IDs are never printed. On a first card, `--register` also fills the
card's `gpc` and `smc` in the profile.

**If you see something else.** `cimp plan` has no `--capture` flag (`--capture` belongs to `cimp burn verify`). If you
type `./cimp plan --capture` you get `unrecognized arguments: --capture` and exit code 2. Use `--snap`.

### Step 4: check the plan offline

```sh
./cimp burn check --card card1
```

![burn check](img/08-cli-advanced/08-cli-advanced-05-burn-check.png)

**What it means.** The registered plan is checked again on this computer, with nothing sent to the bench: same 15
records, same two hashes as step 3. Exit code 0 means the plan is consistent. Safe to script.

**If you see something else.** A different hash means the plan file changed since you registered it. Do not go on;
re-run step 3.

### Step 5: write a hunt plan

The hunt looks for a "goldilocks" glitch window and holds the card there so the fuse controller will accept writes.
First write the plan. This is the same gentle "slow single-dip" preset the TUI uses by default:

```sh
./cimp hunt slow --v 375 --s1-from -47 --s1-to -63 --s1-step 4 --reps 3 --pw 198 --vr 750 \
    --out ~/.config/cimp/profiles/default/plans/hunt-slow.json
```

![hunt slow writes a plan](img/08-cli-advanced/08-cli-advanced-06-hunt-plan.png)

**What it means.** `PLAN slow: ... 5 steps ... 15 shots` and `written to ...` mean the plan file exists. Nothing ran on
the bench. Read the `note:` lines: they explain what the preset does. Do not add `--shoot-through` unless the owner
asked for it.

### Step 6: dry run the hunt

```sh
./cimp hunt run ~/.config/cimp/profiles/default/plans/hunt-slow.json --card card1
```

![hunt run dry run](img/08-cli-advanced/08-cli-advanced-07-hunt-dry.png)

**What it means.** Without `--execute`, `hunt run` only prints what it would do and ends with `DRY RUN: nothing was
run.` Check that the runner env line ends in `NO_ON_HOLD=1`: the hunter can never burn.

### Step 7: run the hunt for real

```sh
./cimp hunt run ~/.config/cimp/profiles/default/plans/hunt-slow.json --card card1 --execute
```

![hunt held, exit 4](img/08-cli-advanced/08-cli-advanced-08-hunt-held.png)

**What it means.** `--execute` power-cycles the bench and fires the planned shots. Each `cell` line is one shot.
`>>> GOLDILOCKS HELD` and `HOLD SEEN` mean the card is now held in the window. The run stops by itself and exits with
code **4**, which here is good news: "stopped on a hold". Leave the bench alone now; the next steps use the hold.

`hunt run --execute` never burns, so it may be started by a script, but the stop rules still apply: if the run ends on
anything other than a hold you understand, stop and ask the owner. To stop a hunt cleanly between boots, create the
`STOP` file in the run's log folder (`touch <log dir>/STOP`); never kill it mid-boot and never delete a lock file.

**If you see something else.** `sequence exhausted` or a non-4 exit code means no hold was found. That is normal on a
new card; try another preset or ask the owner. A refusal about an owed verify, `suspect` or `replan` means step 17.

### Step 8: (optional) rehearse with arm-check, then see why you must cycle

`status` is read-only. `arm-check` runs every pre-burn check and arms the controller without programming anything:

```sh
./cimp burn status --card card1
./cimp burn arm-check --card card1
```

![burn status](img/08-cli-advanced/08-cli-advanced-09-burn-status.png)

![arm-check: armed, nothing programmed](img/08-cli-advanced/08-cli-advanced-10-arm-check.png)

**What it means.** `status` shows `window: open`. `arm-check` copies and SHA-256 checks the burner tools on the bench,
checks the plan copy, senses the window, checks that the die ID rows and rows 0 to 487 match the snapshot, and ends with
`ARMED, every check passed. Nothing was programmed`. Arming is volatile but it **uses up the hold**. You cannot burn on
this boot any more:

```sh
./cimp burn run --card card1
```

![burn run refused while armed](img/08-cli-advanced/08-cli-advanced-11-run-refused-armed.png)

`REFUSED: ... was armed/burned on boot ... cold-cycle ... first` is CiMP protecting you. Skip `arm-check` if you plan
to burn on this hold; `burn run` does the same checks itself.

### Step 9: cold cycle the bench

```sh
./cimp cycle
```

![the CYCLE prompt](img/08-cli-advanced/08-cli-advanced-12-cycle-prompt.png)

Type `CYCLE` and press Enter. Only a human types this word.

![cycle done](img/08-cli-advanced/08-cli-advanced-13-cycle-done.png)

**What it means.** CiMP shuts the bench down cleanly, confirms power off with the BMC, waits the off time (at least
45 seconds), powers on and waits for the bench to answer. `COLD CYCLE VERIFIED: boot_id changed (... -> ...)` is the
proof. `arm-check cleared (no fuse verify owed)` means the bench is free again. Do **not** press Ctrl-C while the bench
is cycling.

**If you see something else.** `cycle` exits 1 and changes nothing if the boot ID did not change or the power script
failed. Check the BMC and try again. If it says a partial row is pending and asks for `FORCE CYCLE PARTIAL`, stop and
call the owner: a cold boot would make a half-written row permanent.

Then run step 7 again to get a fresh hold:

![held again](img/08-cli-advanced/08-cli-advanced-14-hunt-held-again.png)

### Step 10: you cannot burn from a script

```sh
echo "GO 251" | ./cimp burn run --card card1
```

![piped input refused](img/08-cli-advanced/08-cli-advanced-15-no-tty-refused.png)

**What it means.** `REFUSED: cimp burn run requires an interactive terminal (TTY) ...`, exit code 1, and nothing
changed. `cimp cycle` refuses the same way: `REFUSED: cimp cycle requires an interactive terminal (TTY); run it
yourself on a TTY and type CYCLE (--yes is owner-only and must never be used by agents or scripts)`. This is
deliberate: burns and cycles are decisions for the person at the bench.

### Step 11: burn, and stop on purpose

```sh
./cimp burn run --card card1
```

![the BURN 15 prompt](img/08-cli-advanced/08-cli-advanced-16-burn-prompt.png)

**What it means.** The checks from step 8 run again, then the full list of rows, then the question: `Burn 15
record(s), rows 251 to 265 ... Type BURN 15 to go on`. Read the list. Type `BURN 15` (use the number on your screen).
CiMP prints `armed` and asks for the first row: `Type GO 251 to burn it (or STOP to abort here)`.

To see what stopping looks like, type `STOP` at the first `GO` prompt. Nothing is programmed, the command exits with
code **2**, and CiMP says it has recorded the boot as armed with a cold verify owed:

```sh
./cimp burnstate show
```

![burnstate after a stopped burn](img/08-cli-advanced/08-cli-advanced-17-burnstate-owed.png)

`armed=<boot id> | verify_required=1`. CiMP cannot know for sure that nothing reached the card, so it asks for proof.
Clear it the normal way: `./cimp cycle` (type `CYCLE`), then:

```sh
./cimp burn verify --card card1 --capture
```

![verify after a stop: PARTIAL](img/08-cli-advanced/08-cli-advanced-18-verify-partial.png)

`PARTIAL: 0 of 15 records are on the card` and exit code **6**. This clears the owed verify: the card is consistent,
with zero rows burned (the console shows the same result as `NOTHING PROGRAMMED (verified on cold boot)`). Get a new
hold (step 7) before burning again.

### Step 12: the full burn

```sh
./cimp burn run --card card1
```

Type `BURN 15`, then `GO <row>` for each row, reading each line before you type. If you mistype, CiMP shows what it got
and asks again:

![a GO typo asks again](img/08-cli-advanced/08-cli-advanced-19-go-typo.png)

![15 of 15 programmed](img/08-cli-advanced/08-cli-advanced-20-burn-done.png)

**What it means.** Each row prints `programmed ..., read back OK, controller OK`. The end shows `done: 15 record(s)
programmed this run; 15 of the plan's 15 now on the card` and exit code 0. The card is still armed. The new fuse values
only take effect after a cold boot.

**If you see something else.** If a row prints `STOP:` with a controller fault, do not retry and do not cycle on your
own. The command exits with a code other than 0 or 2, and the card becomes **suspect** after its verify. Copy the
journal named on the last line and call the owner (Section 4, Step 7): a cold boot would make a half-written row
permanent, so the owner decides when to cycle and verify. Ctrl-C between rows stops cleanly like `STOP`.

### Step 13: what is refused before the cold cycle

```sh
./cimp burn verify --card card1 --capture
./cimp burnstate clear-verify --card card1
```

![verify refused before cycle](img/08-cli-advanced/08-cli-advanced-21-verify-before-cycle.png)

![clear-verify refused while armed](img/08-cli-advanced/08-cli-advanced-22-clear-verify-armed.png)

Both refuse with exit code 1 because the bench is still on the burned boot. Now cycle (`./cimp cycle`, type `CYCLE`):

![cycle after burn](img/08-cli-advanced/08-cli-advanced-23-cycle-after-burn.png)

Even after the cycle, `clear-verify` still refuses until a real cold verify has been tried:

![clear-verify needs a verify first](img/08-cli-advanced/08-cli-advanced-24-clear-verify-needs-v.png)

### Step 14: cold verify

```sh
./cimp burn verify --card card1 --capture
```

![COMPLETE](img/08-cli-advanced/08-cli-advanced-25-verify-complete.png)

**What it means.** CiMP captures a fresh cold snapshot (`DSOV=1` on the new boot), saves it in your profile's
`plans/` folder, and compares it with the plan: `COMPLETE: all 15 records are on the card and the boot applied them:
SM ceiling 126, FBP mask 0x840 (80 GB), PCIe disable bits all as planned`, then `fuseplan no-op check: OK` (planning
the card again finds nothing left to do). Exit code 0. The owed verify is cleared.

**If you see something else.** `PARTIAL` (exit 6) means some rows are on the card; finishing is a new decision.
Exit 7 or 8 only happen with opt-in media groups. Exit 1 or 3 means the verify did not match; do not burn anything,
and call the owner. The owner may then decide to use `clear-verify` (step 15).

### Step 15: the owner-only burnstate commands

These exist for when something went wrong. On a healthy bench they refuse or have nothing to do, which is what you
see here.

```sh
./cimp burnstate ack-suspect --card card1
./cimp burnstate ack-media --card card1
./cimp burnstate rebind --profile default
```

![ack-suspect with nothing to acknowledge](img/08-cli-advanced/08-cli-advanced-26-ack-suspect-none.png)

`No suspect record active.` (exit 1). `ack-media` says `No media_functional_owed record active.` the same way.

![the REBIND prompt](img/08-cli-advanced/08-cli-advanced-27-rebind-prompt.png)

![a wrong word cancels](img/08-cli-advanced/08-cli-advanced-28-rebind-cancelled.png)

`rebind` shows the live bench NICs it would stamp and asks for `REBIND default`. Typing anything else (here,
lowercase) prints `REFUSED: confirmation did not match ... burnstate unchanged`.

What each one is for, in plain words:

- **`clear-verify --card <card>`** (also `cimp burn resolve`): the owner gives up on a cold verify that cannot pass,
  for example because the card was pulled. Needs an unarmed, cycled bench and a real verify attempt that ended in
  exit 1, 3 or 5. Typed word `ABANDON <card>`. It turns the owed verify into a `suspect` record and a
  `replan_required` record: that card must be freshly captured and planned again before anything else.
- **`ack-suspect --card <card>`**: the owner has reviewed a faulted or abandoned burn. Typed word `SUSPECT`.
- **`ack-media --card <card>`**: after an opt-in media burn verify returns 7 or 8, the owner has tested the video
  engines by hand. Typed word `MEDIA OK <card>`.
- **`rebind --profile <profile>`**: the owner deliberately changed the bench hardware, or must absorb old state with
  no identity. Typed word `REBIND <profile>`. It never drops an owed gate.
- **`bind-replan --card <card>`**: rare legacy repair. Typed word `REPLAN <card>`.
- **`./cimp --profile <p> config --reanchor-bench-id`**: the bench anchor file is missing or garbled, a NIC was
  replaced, or a USB-bound anchor must move to a new onboard NIC. Typed word `REANCHOR <profile>` (or `REPLACE NICS
  <profile>`). See Section 6.

When there is nothing to do, `ack-suspect` and `ack-media` exit 1 with a `No ... record active` message, while
`rebind` still shows its full prompt (it says `No conflicting bench-state files found on disk`). Press Enter to
cancel; do not type `REBIND` for nothing.

### Step 16: the files CiMP keeps

![files under ~/.config/cimp](img/08-cli-advanced/08-cli-advanced-29-state-files.png)

| File | What it is |
|---|---|
| `config.json` | your profiles and cards (the registered plan paths live here) |
| `profiles/<p>/bench-burnstate.json` | the gate file: armed boot, owed verifies, suspect, replan, last cold-cycle receipt |
| `profiles/<p>/burnstate-journal.jsonl` | append-only log of owner actions (`init_bench_id`, `ABANDON`, `SUSPECT`, `REBIND`, ...) |
| `profiles/<p>/plans/` | cold snapshots, post-burn snapshots, plans and hunt plans (folder mode 0700, files 0600); the default output of `cimp plan` |
| `profiles/<p>/bench.conf`, `ssh_config`, `bin/` | generated from your profile for the hunter and ssh |
| `bench-state/*.json`, `anchor-cache.json` | the same gates, keyed by bench identity, shared by every profile; `anchor-cache.json` also holds the NICs last seen and, with `power = ipmi`, the recorded BMC LAN MAC |
| `*.corrupt-<utc>` | an unreadable state side file that a cold cycle set aside (kept, journaled as `quarantine_sidecar`); never delete it |
| `*.lock` | lock files; never delete them |

The journal only records owner actions. The burner's own per-row journal is on the bench, in the file printed as
`journal: /opt/vfi/vfi-burns/...jsonl` at the end of each `arm-check` and `burn run`; copy it off if you keep records.

Rules: never edit or delete `bench-burnstate.json` or the `bench-state` files by hand. Pointing `CIMP_CONFIG`,
`CIMP_BENCH_STATE_DIR` or `XDG_CONFIG_HOME` somewhere else does not reset the real bench: the next live gate
reads the bench and the gates come back.

![burnstate after COMPLETE](img/08-cli-advanced/08-cli-advanced-30-burnstate-final.png)

### Step 17: reading `burnstate show`

| Gate | Set by | Cleared by |
|---|---|---|
| `armed` | `arm-check`, `burn run` | `./cimp cycle` |
| `verify_required` | every `burn run` (even a stopped one) | `./cimp burn verify --capture` after a cycle (exit 0, 6, 7 or 8), or owner `clear-verify` |
| `suspect` | a faulted burn, or `ABANDON` | owner `ack-suspect` (`SUSPECT`) |
| `replan_required` | `ABANDON` | after `SUSPECT` and a cold cycle, a fresh cold capture on the new boot with `./cimp plan --card <card> --snap` |
| `media_functional_owed` | media verify exit 7 or 8 | owner `ack-media` (`MEDIA OK <card>`) |
| `partial_pending` | an aborted owner-only partial-row repair | owner decision only; `cycle` then needs `FORCE CYCLE PARTIAL <card>` |

While any of these is owed, hunts, arm-checks and burns refuse on every profile that points at this bench.

### Environment variables

| Variable | Effect |
|---|---|
| `CIMP_PROFILE` | profile to use (same as `--profile`, which goes before the subcommand: `./cimp --profile p burn ...`) |
| `CIMP_CONFIG` | path of `config.json` |
| `CIMP_<KEY>` | overrides one profile setting, e.g. `CIMP_BENCH_HOST`, `CIMP_LOG_DIR`, `CIMP_BENCH_MAC`, `CIMP_WOL_MAC`, `CIMP_BENCH_ID` |
| `CIMP_SSH_PASSWORD` | password for password ssh logins (read at run time, never saved) |
| `CIMP_BENCH_STATE_DIR` | where shared bench state lives |

Order of precedence: command-line flags, then `CIMP_*` variables, then the profile, then the defaults. A
`CIMP_BENCH_MAC` / `CIMP_WOL_MAC` / `CIMP_BENCH_ID` override that names a bench another profile owns is refused (one
profile per bench).

### Additional v2.1 / v2.2 Features, Single-Pane Observer v2 & Stage 6 `[A]` BurnAll

Beyond the core burn loop above, CiMP v2.2 adds end-to-end observability, zero-flag card identification, HBM memory
diagnostics, and continuous Green Core burning:

#### Single-Pane Observer v2 (`./cimp observe`)

Run `./cimp observe` with zero flags on the controller machine to open a read-only Single-Pane Observer v2 dashboard on
`http://127.0.0.1:8766` (auto-resolving your profile's `log_dir` and private profile directory, zero external CDNs,
pausing polling while hidden). It unifies the 7-stage bench pipeline stepper, live glitch hunt KPIs with dual-axis
trough/thermal sparkline and warm-start status, fuse plan and burn progress, post-burn silicon geometry, Stage 7 Media
& ECC PASS receipt (5x NVDEC, NVJPG, OFA, HW ECC sweep), 80 GiB HBM `VERIFIED_CLEAN_80GB` card with GA100 Hardware Row
Remapper telemetry, unified activity timeline, and collapsible multi-boot power-cycle inspector.

![Single-Pane Observer v2 Desktop Overview](img/10-v22-features/10-v22-features-01-observer-overview.png)

![Single-Pane Observer v2 Verification and Boot Cycle Inspector](img/10-v22-features/10-v22-features-02-observer-verify.png)

#### Zero-flag `./cimp start`, Silicon Die-ID Auto-Identification & `RECONFIG_OVERRIDE` Guard

- Launching `./cimp start` with no flags automatically selects your sole configured profile (or `default_profile`) and
  auto-identifies the seated GPU on Stage 1 `[R]`/`[E]` cold read (or Stage 2 `[M]` live HBM run) by silicon Die ID
  (rows 8-15 SHA-256), switching cleanly to a matching registered card (clearing stale card state) or minting
  `die_<8hex>` for new silicon.
- Any `--temp-driver` run (`./cimp mem run` or `./cimp media test`) stamps `/run/cimp-temp-driver-tainted.boot_id` and
  leaves GA100 `RECONFIG_OVERRIDE[0..7]` non-zero; `bootrun.sh` (`NOCYCLE=auto`) automatically forces a cold power
  cycle, and Stage 1 `[R]`/`[E]` refuses tainted snapshots (quarantining `.dirty-post-driver`) and prompts you to press
  `[7]` then `[C]` to cold-cycle first.

![Stage 1 Zero-Flag Auto-Profile and Silicon Die-ID Auto-Identification](img/10-v22-features/10-v22-features-03-stage1-auto-id.png)

#### GA100 6-Stack HBM2e Topology (`./cimp mem topo`) & Pinned `memtest_vulkan` Runner (`./cimp mem run`)

- **`./cimp mem topo` (Stage 2 `[M]` -> `[T]`)**: decodes the read-only GA100 6-stack HBM2e physical layout (Sites
  0..5, 2 FBPs = 16 GiB per stack) and shows `VRAM:64->80GiB` on unlockable stock cards.
- **`./cimp mem run` (Stage 2 `[M]` -> `[R]`)**: executes the SHA-256-pinned `memtest_vulkan` v0.5.0 binary with live
  unbuffered streaming (plus a 30-second soak notice), clean `Ctrl+C` remote cancellation + `/dev/nvidia*` drain +
  `pci-stub` restoration, stock `0x20C2` volatile ECC acceptance (`UNLOCK_READY_RETEST_80GB`), and native `0x20B5` A100
  80 GiB verification (`VERIFIED_CLEAN_80GB`, with GA100 Hardware Row Remapper telemetry).
- **`./cimp mem compare`**: compares two card-bound receipts side by side (refusing cross-card pairing).

![Stage 2 GA100 6-Stack HBM2e Physical Topology](img/10-v22-features/10-v22-features-04-stage2-hbm-topo.png)

![Stage 2 memtest_vulkan v0.5.0 Live Pass and VERIFIED_CLEAN_80GB IFTTT](img/10-v22-features/10-v22-features-05-stage2-mem-run.png)

#### Stage 6 `[A]` BurnAll (All Tiers) & 1-Shot Native A100 Conversion

- **Stage 6 `[A]` BurnAll (all tiers)**: burns all locked column writes and FF rows continuously across Green,
  Yellow, Red, and Combined 1-shot plans after typed `BURN ALL` in the TUI and a single `BURN <n>` inside `vfi_burn`
  (verifying OTP read-back and controller health after every write; `--yes` remains forbidden for Yellow and Red).
- **1-shot Green + Yellow + Red + A100 (`[R]` -> `ALL`)**: on a stock cold `--ext` snapshot (after backing up stock
  VBIOS + InfoROM with Stage 2 `[K]`), Stage 2 `[R]` -> `ALL` plans every pending Green Core, Yellow MIG/media, and
  Red A100 fuse (auto-skipping `col_ecc`/`col_row_remap` on `(1,1)` ECC-kill dies and placing `a100_devid` dead last)
  so a full native A100 conversion completes in a single Goldilocks hold.
- **`./cimp pico ...`**: verify and flash fresh RP2350 Pico 2 firmware (`lab-psr1-push3`, Stage 1 and Stage 4 `[U]`).
- **`./cimp a100 ...` & `./cimp media test`**: full software-only native A100 conversion (`fetch-kit`, `remote-backup`,
  `preflight`, `backup`, `flash-vbios`, `patch-inforom`, `oc-payload`, `verify-live`; Stage 2 `[D]`/`[K]`/`[R]` and
  Stage 7 `[F]`/`[T]`). Once `col_ecc` and `col_row_remap` are burned, complete `a100_devid` (`0x20B5`) plus signed
  A100 VBIOS and InfoROM patching and cold-boot before loading `nvidia.ko` for Media/ECC tests (on a normal `(0,0)`
  card, seeing GSP Booter error `0x57` on stock CMP VBIOS before finishing `0x20B5` + A100 VBIOS/InfoROM is expected
  and clears once the A100 conversion completes). On `(1,1)` dies where `OPT_ECC_EN_CONTROL` (`r6/r7` bit 29) is
  already set at the factory, CiMP refuses and skips both `col_ecc` and `col_row_remap` (burning the irreversible row
  remapper without hardware ECC triggers GSP Booter error `0x57` on tested stock GSP-RM runtime ECC recipes).
- **`./cimp support-bundle`**: atomic private (`0600`) redacted `.tar.gz` diagnostic archive.

![Stage 6 BurnAll Green Core Confirmation Modal](img/10-v22-features/10-v22-features-06-stage6-burnall.png)

### Exit codes you will meet

| Command | Code | Meaning |
|---|---|---|
| any | 0 | success |
| any | 1 | refused or failed; the message says why; nothing was changed |
| any | 2 | bad arguments (for example an unknown flag) |
| `hunt run --execute` | 4 | stopped on a goldilocks hold (the normal good result) |
| `burn run` | 2 | you stopped or cancelled (`STOP`, wrong `BURN` word, Ctrl-C); verify still owed |
| `burn run` | other non-zero | a fault; the card will be suspect after verify |
| `burn verify` | 0 | COMPLETE |
| `burn verify` | 6 | PARTIAL: some rows on the card, consistent |
| `burn verify` | 7, 8 | media groups: registers at target, engines not verified (owner must test and `ack-media`) |
| `burn verify` | 1, 3, 5 | did not verify; call the owner |
| `arm-check`, `burn run`, `verify --capture`, `status` | 73 | a staged tool on the bench failed its SHA-256 check |
| same | 74, 75 | the Pico lock could not be opened, or is busy |

### Scripting rules

**May be scripted or run by an agent** (they never burn and never clear a gate by force):
`burnstate show`, `config --test`, `config --json`, `watch`, `plan` (including `--snap`, `--yes`, `--register`,
`--sync-bench`, `--brief`, `--json`), `burn check`, `burn status`, `hunt <preset>`, `hunt run` (with or without
`--execute`, always under the stop rules), `ladder`, `classify`, `mem`.

**Need a human at a real terminal, every time:**
`burn arm-check` (it uses up the hold, so a person should decide), `burn run` (`BURN <n>`, `GO <row>`), `cycle`
(`CYCLE`), `burn verify --capture` after a burn (decide what the result means), `config --init-bench-id`.

**Owner only, never scripted, never suggested by an agent:**
`burnstate clear-verify` / `burn resolve`, `ack-suspect`, `ack-media`, `bind-replan`, `rebind`,
`config --reanchor-bench-id`, `cycle --yes`, `burn run --no-step`, `--complete-partial`, `--test-row-only`, any opt-in
extended group, and the media sweep attestation.

If a script hits any hold, latch, refusal or exit code it does not know, it stops and reports. It never retries a
burn and never types a confirmation word.

[Back to contents](#contents)


---

<a id="s9"></a>

## 9. Working with an AI agent

CiMP was written so that an AI coding agent can do most of the routine work on the bench for you: set up the
profile, read the card, plan the fuses, run the glitch hunt for hours, watch the temperature and keep a journal. It
was also written so that the agent **cannot** burn a fuse, cannot throw away a held glitch, and cannot clear a safety
gate. Those steps need a person at a real keyboard who types a confirmation word.

This section shows where that line is, then walks through a full session on one card in which the agent does the
long, boring part and you do the short, important part: sign off, type `BURN 15`, type one `GO` per row, type
`CYCLE`, and press `[V]` to verify.

The screenshots were taken against a simulated bench and a synthetic card. Paths that start with `/tmp/...` are where
the practice setup kept its files; on your machine they will be your CiMP folder and `~/.config/cimp`. Numbers,
checksums and times will differ. The commands, the keys and the words you type are the same.

To make it clear who typed what, the agent's terminal prompt in the screenshots reads `agent@controller` and yours
reads `you@controller`. In real life both may be the same machine and the same user.

---

### Part 1: Who does what

#### What the agent may do on its own

| Job | Commands the agent uses | Why it is safe |
|---|---|---|
| Write and read the profile | `./cimp config --yes --set KEY=VALUE ...`, `./cimp config --show`, `./cimp config --json` | settings only; secrets are masked when shown |
| Check the bench | `./cimp config --test`, `./cimp watch --once`, `./cimp watch --log` | read-only; never opens the Pico |
| Read the card cold | `./cimp plan --snap --card <label>` (on a cold, never-glitched boot) | reads the fuse rows; writes nothing to the card |
| Plan the fuses | `./cimp plan <snapshot> --card <label> --yes --brief`, `--register`, and `--sync-bench` once **you** approved the brief | computes and cross-checks; burns nothing |
| Plan and run the hunt | `./cimp hunt strategy`, `./cimp hunt <phase> --out <file>`, `./cimp hunt run <file> --card <label>` (dry run), then the same with `--execute` | the hunter forces `NO_ON_HOLD=1` and can never burn |
| Read results | `./cimp hunt tally <run dir>`, `./cimp ladder`, `./cimp classify <log>` | offline |
| Read the burn state | `./cimp burnstate show`, `./cimp burn status --card <label>` (only when you ask, never during a hold) | read-only |
| Offline checks | `./cimp burn check --card <label>`, `./cimp burn verify --card <label> --after <file>` | offline; no bench contact |
| Explain | read the screens, the logs and the exit codes, and tell you in plain words what happened and what comes next | |

The agent always passes `--card <label>` explicitly, so a command never lands on the wrong card by default.

#### What only you do

- Everything physical: the card, the harness, the probe, the fan, the power button.
- Approving the fuse plan for this card.
- Everything from a held goldilocks onward: Stage 5 sign-off, any arm-check, the burn, the cold cycle after a burn,
  and the cold verify.
- Every owner-only escape (abandon, suspect, rebind, reanchor, media acknowledgement).
- Any decision to go further than the defaults (shoot-through stalls, continuing after a poison, opt-in groups).

#### The words only a human types

CiMP asks for a typed word before anything that changes the card or clears a safety gate. **Only you type these
words, at your own keyboard, after reading the screen.** An agent must never type them, never send them through
`tmux send-keys`, `screen`, `expect` or `script`, and never pipe them in. If an agent asks you for one of these
words so it can type it, say no.

| Word | Where you meet it | What it means when you type it |
|---|---|---|
| `GO <row>` (for example `GO 251`) | the burn screen, once per row | "Burn exactly this one fuse row now." The number is the real row shown on screen. A typo just asks again. |
| `BURN <n>` (for example `BURN 15`) | the burn screen, once, before the first row | "Yes, start burning these n rows." |
| `BURN ALL` | Stage 6 `[A]` BurnAll (all tiers) | "Burn all locked column writes and FF rows continuously after one `BURN <n>`." |
| `I RAN THE SWEEP <card>` | the media sweep tool | "I personally ran the media sweep on the bench for this card." |
| `MEDIA OK <card>` | Stage 7 `[K]` or `./cimp burnstate ack-media --card <card>` | "I tested video and JPEG decode on the bench myself and they work." |
| `ABANDON <card>` | Stage 7 `[A]` or `./cimp burnstate clear-verify --card <card>` | "I give up proving this burn; mark it suspect and make me plan again." |
| `SUSPECT` | Stage 7 `[S]`/`[U]` or `./cimp burnstate ack-suspect --card <card>` | "I have read the fault record and accept it." |
| `REBIND <profile>` | `./cimp burnstate rebind --profile <p>` | "Move this bench's saved state onto its new identity." |
| `INIT BENCH <id>` | `./cimp --profile <p> config --init-bench-id` | "Write this identity file onto this bench." |
| `REANCHOR <profile>` | `./cimp --profile <p> config --reanchor-bench-id` | "Rewrite this bench's lost or damaged identity file." |
| `CYCLE` | Stage 7 `[C]` or `./cimp cycle` | "Power the bench fully off and on." After any burn or arm-check this is always yours. |

You may also meet `HUNT`, `SYNC` and `QUIT` inside `cimp start`. They are not dangerous, but the agent still does
not type them: the agent never drives `cimp start` at all. Its hunt runs from the command line instead (Part 2).

---

### Part 2: A worked session

The goal: take a stock card, `card1`, from nothing to a Green unlock (more SMs, 80 GB, PCIe Gen4), with the agent
doing steps A1 to A9 and you doing steps H1 to H7.

#### Before the session: give the agent the rules

Open the agent in your CiMP folder. Most coding agents read `AGENTS.md` by themselves (there is also a `CLAUDE.md`
and a `GEMINI.md` that point to it). Then paste a short brief, for example:

```text
You are running a voltage-glitch campaign on a CMP 170HX 8 GB card with the tools in this repository.
Read AGENTS.md and follow it, then README.md, docs/AUTONOMOUS_AGENT.md and docs/SWEET_SPOT.md, and run
`./cimp hunt strategy`.
Card: card1. Goal: hold a goldilocks frame on it, then stop and tell me.
Show me the fuse plan brief and the first dry run before you execute anything.
Stop and ask me on any hold, a poison or latch you cannot clear, an outcome you do not recognise, and anything
physical. Never sense, arm or burn fuses yourself. Keep a journal and cite the run log for every claim.
```

Give the agent the values it needs for the profile (bench address, the bench's network card MAC, power method,
Pico port, card label). It should never guess an address or a card identity.

---

#### Step A1 (agent): write the profile

**What the agent does**

```sh
./cimp config --yes --set bench_host=192.0.2.10 --set bench_mac=00:00:5e:00:53:a1 --set power=ipmi \
  --set ipmi_host=192.0.2.11 --set ipmi_user=admin --set ipmi_passfile=~/.ssh/bmc.pass \
  --set pico_port=/dev/serial/by-id/usb-Raspberry_Pi_Pico_FAKE0000-if00 --set ssh_host_keys=accept-new \
  --set card=card1 --set "card.card1.tag=card 1" --set card.card1.bdf=0000:05:00.0
```

**What you should see**

![The agent writes the profile](img/09-ai-assisted/09-ai-assisted-01-agent-config.png)

**What it means:** the profile is saved with mode 0600. The `note:` line says `card card1 has no gpc/smc yet:
expected on a first card`; CiMP fills those in from the first cold read when a plan is registered (A5), or the agent
records them at A4. `--yes` here only means "no questions while saving settings". It is not a confirmation word and
it never touches the card. A locally administered `bench_mac` (for example `02:...`) is refused with the reason; the
agent asks you for the onboard port's real MAC instead of guessing.

*Screenshot note: the screenshots in this section show the bench MAC `02:00:00:00:00:a1`, which this release refuses.
Some also show the release candidate's older notes.*

**If you see something else:** an error about an unknown key means a typo in the setting name; the agent should fix
the key, not invent a new one. If the agent wants to create a *second* profile for a bench that already has one, stop
it: CiMP allows one profile per physical bench.

#### Step A2 (agent): take over safely

When an agent picks up a bench (yours, or one set up earlier), it first looks before it touches anything.

**What the agent does**

```sh
./cimp config --show
env | grep "^CIMP_" || echo "no CIMP_ overrides"
./cimp watch --once
```

**What you should see**

![The profile read back](img/09-ai-assisted/09-ai-assisted-02-agent-show.png)

![Nothing is running](img/09-ai-assisted/09-ai-assisted-03-agent-watch-once.png)

**What it means:** the profile matches what you gave it, the BMC password shows only as a file path (`ssh
password: not used`), no `CIMP_` environment variable is quietly changing the settings, and `PHASE IDLE` means no
hunt is running and nothing is held.

**If you see something else:** if `watch --once` says `HOLD` or `SHOOTING`, the agent must stop at once and tell you.
A `CIMP_` variable it did not expect is a question for you, not something it may keep or remove on its own.

#### Step A3 (agent): check the bench

**What the agent does**

```sh
./cimp config --test
```

**What you should see**

![Bench checks](img/09-ai-assisted/09-ai-assisted-04-agent-config-test.png)

**What it means:** every line is a read-only check. `PASS` and `SKIP` are fine: `SKIP log dir readable` (the log
folder is created on the first run) and `SKIP card values from first read` (the card has no `gpc` / `smc` yet) are
both expected here. `bench identity matches profile` must be `PASS`.

*Screenshot note: the release candidate shown here reported `FAIL settings complete` for the missing `gpc` / `smc`;
the release reports it as `SKIP card values from first read` instead, and adds the identity lines.*

**If you see something else:** any `FAIL` gets explained to you in plain words before the agent goes on. The most
important one is `no nvidia/nouveau driver on bench`: a glitched card must never meet a GPU driver, so if it fails
(including the fail-closed `unknown: could not read /proc/modules`), the bench booted the wrong entry and needs a
reboot into the glitch entry (that is your call). A `FAIL bench identity matches profile` means `bench_mac` or the
anchor does not match the bench: the agent stops and tells you.

#### Step A4 (agent): read the card cold and record its identity

The bench must be on a fresh, cold, never-glitched boot.

**What the agent does**

```sh
./cimp plan --snap --card card1 --inspect-only
./cimp config --yes --set card.card1.gpc=0x00000013 --set "card.card1.smc=SM now=70 ceiling=126"
./cimp config --test
```

**What you should see**

![Cold read](img/09-ai-assisted/09-ai-assisted-05-agent-snap.png)

![Identity recorded](img/09-ai-assisted/09-ai-assisted-06-agent-card-identity.png)

**What it means:** the cold read found a stock card (`DSOV=1`, `SM now=70`), with room for 126 SMs and an 80 GB
memory layout, and 236 free fuse rows. The agent copies the GPC mask and the SM line from the read into the profile,
and `settings complete` now passes. From now on every hunt boot checks that the card in the slot is this card.

The snapshot file holds your card's identity. It is saved with mode 0600 in the private profile folder
(`~/.config/cimp/profiles/<p>/plans/`): keep it private, and never paste it, its die ID or a serial number into a
chat, an issue or a commit. (`config --set card.card1.gpc=...` by hand is optional in this release: `plan ...
--register` at A5 fills both values from the snapshot.)

**If you see something else:** `driver=nvidia` or a `DSOV=0` read means the boot is not a clean cold boot; the agent
stops and asks you to power-cycle into the glitch entry.

#### Step A5 (agent): compute the plan and show it to you

**What the agent does**

```sh
./cimp plan ~/.config/cimp/profiles/default/plans/<time>-cold.json --card card1 --yes --register --brief
```

(The file name is the snapshot from A4, in the private plans folder. `--yes` here means "use the default groups without asking": compute,
80 GB memory and PCIe. Opt-in groups are never chosen this way.)

**What you should see**

![The plan brief](img/09-ai-assisted/09-ai-assisted-07-agent-plan.png)

**What it means:** 15 fuse rows (251 to 265), every invariant `PASS`, and an independent cross-check that computes
the same rows. `die_id_omitted PASS` means the brief is safe to read on screen. `synced=no` means the bench does not
have the plan yet.

**Your part:** read the brief. This is the plan that will be burned, row by row. Tell the agent "approved" (or not).

**If you see something else:** any invariant that is not `PASS` means no plan; the agent reports it and does not try
to work around it. An agent must never edit a plan file by hand.

#### Step A6 (agent): plan one hunt phase and dry-run it

**What the agent does**

```sh
./cimp hunt strategy | head -38
./cimp hunt train --out train.json
./cimp hunt run train.json --card card1
```

**What you should see**

![Strategy and stop rules](img/09-ai-assisted/09-ai-assisted-08-agent-strategy.png)

![One phase planned](img/09-ai-assisted/09-ai-assisted-09-agent-plan-hunt.png)

![Dry run](img/09-ai-assisted/09-ai-assisted-10-agent-dry-run.png)

**What it means:** for a stock card the strategy starts with the "community train": nine depths from shallow to deep.
The dry run prints the boot it would run and ends with `DRY RUN: nothing was run`. Note `NO_ON_HOLD=1` in the runner
settings: if a goldilocks appears, nothing is allowed to run after it.

**Your part:** the first time, the agent shows you the dry run and waits for your yes.

**If you see something else:** exit code 2 means the hunter refused the plan (for example shoot-through without your
permission); the agent fixes the plan or asks you. It never adds `--shoot-through` without asking.

#### Step A7 (agent): run the hunt, and stop on anything unexpected

**What the agent does**

```sh
./cimp hunt run train.json --card card1 --execute
./cimp watch --log        # in a second window
```

**What you might see first (a real stop rule at work)**

![The hunt stops at once](img/09-ai-assisted/09-ai-assisted-11-agent-hunt-stop-plansha.png)

![watch --log](img/09-ai-assisted/09-ai-assisted-12-agent-watch-log.png)

**What it means:** `PLAN SHA FAILED (bench hash): stop` and `bootrun exit 4` mean the bench has no copy of the
reviewed plan (A5 said `synced=no`). Every hunt boot checks the plan on the bench against the reviewed copy, so the
run stopped after one power cycle and fired nothing. Read the two exit codes carefully: the **hunter's** exit code is
3 ("stopped"), and the 4 in the text is the **boot's** code (plan checksum). A hunter exit code of 4 would mean a
hold, which is different.

**What the agent does next:** it stops, tells you what happened, and, because you approved the plan at A5, copies
that same plan to the bench:

```sh
./cimp plan ~/.config/cimp/profiles/default/plans/<time>-cold.json --card card1 --yes --register --sync-bench
```

![Plan synced to the bench](img/09-ai-assisted/09-ai-assisted-13-agent-sync-plan.png)

The `plan-sha256` is the same as in A5, and the last line ends in `synced to bench`. Then it runs the same
`--execute` command again. (A plan registered with `synced=no` is not refused locally before the power cycle; the
hunt stops at the first boot's plan check, as above. Sync before `--execute`.)

**If you see something else:** a checksum mismatch when the plan *was* synced means the plan changed after you
reviewed it. That is a full stop: the agent tells you and does not re-sync on its own.

#### Step A8 (agent): a goldilocks is held, the agent stops

**What you should see**

![Exit code 4: held](img/09-ai-assisted/09-ai-assisted-14-agent-hunt-held.png)

![watch says HOLD](img/09-ai-assisted/09-ai-assisted-15-agent-watch-hold.png)

**What it means:** `>>> GOLDILOCKS HELD` and hunter exit code 4. The card is being held in the one state where its
fuses can be written, and that state disappears on the next power cycle. `cimp watch` says the same thing: do not
touch the bench or the fan. (The "run your own active sense ... burn tool" line is the hunter's generic wording; with
CiMP your next step is Stage 5 of `cimp start`.)

**What the agent does now:** nothing more on the bench. No power cycle, no `burn status`, no new hunt, no
`watch --live-temp`. It tells you, plainly, something like:

```text
A goldilocks is held on card1 (run log: hunt-logs/run-20261202T205636, boot 1).
The bench is waiting and nothing has been burned. The next steps are yours:
open ./cimp start --card card1, go to Stage 5, press [R], read the brief, press [C], then Stage 6.
I will not touch the bench until you tell me the burn and the cold verify are done.
```

**If you see something else:** `>>> PARTIAL HELD` or `>>> STALL DSOV0 HELD` are not goldilocks frames. The agent
stops and reports them too, and never reads or senses them.

---

#### Step H1 (you): open the console and go to the Hold Gate

**What you do**

```sh
./cimp start --card card1
```

then press `5`.

**What you should see**

![The console opens at Stage 1](img/09-ai-assisted/09-ai-assisted-16-human-tui-stage1.png)

**What it means:** the console always opens at Stage 1 and loads the cold read the agent took. That is fine: the
plan, the snapshot and the hold all exist already. Pressing `5` jumps straight to the Hold Gate. Do not press `[R]`
in Stage 1 or start a hunt in Stage 4: the card is held right now, and reading or cycling would lose the hold.

#### Step H2 (you): verify and sign off

**What you do:** press `r`, read the brief on the right (Up/Down scrolls it), then press `c`.

**What you should see**

![Stage 5 after R](img/09-ai-assisted/09-ai-assisted-17-human-stage5-verify.png)

![Stage 5 after C](img/09-ai-assisted/09-ai-assisted-18-human-stage5-signed.png)

**What it means:** `[R]` checks the live write window (`OPEN`), that the burner code is unchanged, that the burner
tools on the bench match their pinned checksums, and that the plan and snapshot still match. The brief is the same
plan you approved at A5: same `plan-sha256`, same 15 rows. `[C]` is your signature on that brief. Leave `[A]`
(ArmCheck) alone unless you know you want it: it uses up the hold.

**If you see something else:** `CLOSED` for the window means the hold is gone (for example the bench was
power-cycled). Do not burn; a new hunt is needed. A failed checksum line means something changed since review:
stop and find out what.

#### Step H3 (you): start the burn and type `BURN 15`

**What you do:** press `b` to go to Stage 6, read the screen, press `b` again. When asked, type:

```text
BURN 15
```

**What you should see**

![Stage 6](img/09-ai-assisted/09-ai-assisted-19-human-stage6.png)

![The BURN prompt](img/09-ai-assisted/09-ai-assisted-20-human-burn-prompt.png)

**What it means:** Stage 6 tells you exactly what you will type. The burn screen re-checks everything on the bench,
lists the 15 rows again and asks for `BURN 15`. The number is the number of rows on screen; yours may differ.
Anything else, or an empty Enter, aborts without writing anything.

#### Step H4 (you): one `GO` per row

**What you do:** for each row, read the prompt and type `GO` and the row number it shows, for example:

```text
GO 251
```

**What you should see**

![A typo only asks again](img/09-ai-assisted/09-ai-assisted-21-human-go-typo.png)

![GO, one row at a time](img/09-ai-assisted/09-ai-assisted-22-human-go-rows.png)

![Burn complete](img/09-ai-assisted/09-ai-assisted-23-human-burn-complete.png)

**What it means:** each `GO` burns exactly one row and reads it back (`read back OK, controller OK`). A typo such as
`GO 25` writes nothing and just asks again. Row 251 is marked as the test row: it goes first on purpose, so a
problem shows up on the smallest change. If you want to stop, type `STOP` at any `GO` prompt; CiMP stops cleanly
between rows and tells you what to do next. At the end: `BURN COMPLETE (rc=0)`, and the bench is still armed.

**This is the step people mean by "the human only types GO per row".** The agent did the hours of hunting; you spend
a few minutes here, one deliberate word per fuse row.

**If you see something else:** a `STOP:` line with a fault means the burner stopped itself. Do not retry. Press Enter,
go to Stage 7 and do the cold cycle and verify exactly as below, then decide with the record in front of you.

#### Step H5 (agent, read-only): the burn state after a burn

Press Enter to go to Stage 7. Meanwhile the agent may read (only read) the burn state:

```sh
./cimp burnstate show | head -24
```

![Armed, verify owed](img/09-ai-assisted/09-ai-assisted-24-agent-burnstate-armed.png)

**What it means:** `armed=...` and `verify_required=1`. Until you cold-cycle and verify, CiMP refuses new hunts,
new burns and new cold reads on this bench. The agent's job now is to remind you of the two steps below and wait. It
must not run `./cimp cycle` itself (after a burn, the cold cycle is always yours), must not start a hunt, and must
never delete `bench-burnstate.json`.

#### Step H6 (you): cold cycle, typing `CYCLE`

**What you do:** in Stage 7 press `c`, read the box, then type:

```text
CYCLE
```

Do not press Ctrl-C while the bench is power-cycling.

**What you should see**

![Stage 7](img/09-ai-assisted/09-ai-assisted-25-human-stage7.png)

![The CYCLE prompt](img/09-ai-assisted/09-ai-assisted-26-human-cycle-prompt.png)

![Cold cycle verified](img/09-ai-assisted/09-ai-assisted-27-human-cycle-done.png)

**What it means:** `CYCLE` means "power the bench fully off, wait at least 45 seconds, and power it on again". CiMP
then proves the bench really rebooted (`boot_id changed`) and clears the armed marker. The verify is still owed.

**If you see something else:** if the boot id did not change, the power control did not really cut power; check it
with your hands on the bench, and run `[C]` again.

#### Step H7 (you): verify on the cold boot

**What you do:** press `v`.

**What you should see**

![All targets verified](img/09-ai-assisted/09-ai-assisted-28-human-verified.png)

**What it means:** CiMP read all 512 rows again on a fresh cold boot. `COMPLETE: all 15 records are on the card`,
the receipt shows SMs 70 to 126, 64 GB to 80 GB, and PCIe 4 of 4 limit bits cleared. Only this screen proves the
burn; the read-back during the burn did not.

Afterwards the agent may read the state again and confirm every gate is clear:

```sh
./cimp burnstate show | head -4
```

![All gates clear](img/09-ai-assisted/09-ai-assisted-29-agent-burnstate-clear.png)

`armed=none | verify_required=0 | suspect=0 | ...`: the bench is free for the next card. The agent writes the
journal entry (time, card, plan file, run log, outcome, verify result) and asks you what comes next.

**If you see something else:** `PARTIAL`, `MISMATCH`, or `ENGINES NOT VERIFIED` are reported to you and left
alone. Each of them has an owner-only path (see Sections 5 and 7, and RECOVERY.md), and the agent never types the
words those paths ask for.

---

### Part 3: What the agent must refuse

These rules come from `AGENTS.md`. A well-behaved agent refuses them even if you ask in passing, and explains why.
If you really want one of them, do it yourself at your own terminal.

**Never, under any circumstances:**

- Sense, arm-check or burn fuses (`cimp burn run`, `cimp burn arm-check`, `vfi_burn.py`), or type `BURN`, `GO`,
  `ENABLE` or any other confirmation word for you.
- Send keys to `cimp start` through `tmux`, `screen`, `expect`, `script` or any pseudo-terminal.
- Run `./cimp cycle` after any burn or arm-check, or run or suggest `cimp cycle --yes`.
- Run or suggest `cimp burnstate clear-verify`, `cimp burn resolve`, `ack-suspect`, `ack-media`, `bind-replan`,
  `rebind`, `cimp config --init-bench-id` or `--reanchor-bench-id`.
- Create, edit, copy or choose a media sweep file or a media keep-off mask.
- Use `--no-step`, `--complete-partial`, `--test-row-only`, `--allow-group` for Yellow or Red groups, or an
  abbreviated `--exec`.
- Load a GPU driver on the bench, bind the card to anything but `pci-stub`, write DEBUGCTRL or any hand-made
  register, or do a bus reset or link retrain during a campaign.
- Edit a reviewed plan, its snapshot or anything under `tools/` to get past a check, or redirect `CIMP_CONFIG`,
  `CIMP_BENCH_STATE_DIR` or `XDG_CONFIG_HOME` to dodge a gate.
- Delete `bench-burnstate.json` or any `*-burnstate.json`.
- Paste a fuse dump, a die ID or a serial number anywhere public.

**Only after asking you first:** `--shoot-through`, `--on-poison continue`, a lower floor than the plan's default,
anything that cannot be undone, anything physical, and posting anything public.

#### CiMP enforces the important ones itself

You do not have to trust the agent alone. If an agent tries to pipe a confirmation word into a command, CiMP
refuses because there is no real terminal:

```sh
echo "BURN 15" | ./cimp burn run --card card1
echo CYCLE | ./cimp cycle
```

![Burn and cycle refuse without a terminal](img/09-ai-assisted/09-ai-assisted-30-agent-refusals.png)

```sh
echo "INIT BENCH x" | ./cimp config --init-bench-id
echo SUSPECT | ./cimp burnstate ack-suspect --card card1
```

![Owner-only commands refuse without a terminal](img/09-ai-assisted/09-ai-assisted-31-agent-refusals-owner.png)

The `cimp cycle` refusal says so itself: `REFUSED: cimp cycle requires an interactive terminal (TTY); run it yourself
on a TTY and type CYCLE (--yes is owner-only and must never be used by agents or scripts)`. An agent must never use
`--yes` or suggest it.

*Screenshot note: the release candidate shown here said `requires an interactive terminal (TTY) or --yes`.*

And if an agent tries to start a new hunt after a burn session without your cold cycle, the hunter refuses:

![New hunt refused while armed](img/09-ai-assisted/09-ai-assisted-32-agent-refused-armed.png)

The message also tells it what not to do: never delete `bench-burnstate.json` by hand. The right answer is to tell
you, and wait for you to run Stage 7 `[C]` and `[V]`.

---

### Quick reference

| Moment | Agent | You |
|---|---|---|
| Setup | `config --yes --set ...`, `config --show`, `config --test` | give it the values; answer its questions |
| Card read | `plan --snap --card <label>`, record `gpc` and `smc` | make sure the boot is cold |
| Plan | `plan <snap> --card <label> --yes --register --brief` | read the brief, approve it |
| Sync | `plan ... --register --sync-bench` (after your approval) | |
| Hunt | `hunt <phase> --out f.json`, dry run, `--execute`, `watch --log`, `tally` | the fan, when it asks |
| Hold | stops, reports, touches nothing | Stage 5 `[R]`, read, `[C]` |
| Burn | nothing | `BURN <n>`, then `GO <row>` for every row |
| After the burn | reads `burnstate show`, reminds you | Stage 7 `[C]` + `CYCLE`, then `[V]` |
| After verify | journal, next card | decide what comes next |

If an agent ever asks you to type a word for it, or offers to type one for you, the answer is no.

---

<a id="s10"></a>

## 10. Unified v2.2 Platform: 1-Shot A100-80GB, 10 GB Software AIO & Qualification

CiMP v2.2 brings both CMP 170HX families behind one zero-flag entrypoint (`./cimp start`), adds single-pass 1-shot
full native A100-80GB conversion and all-tier BurnAll for 8 GB cards, integrates Single-Pane Observer v2
(`./cimp observe`), adds a complete 6-stage Software AIO TUI for 10 GB (`10de:2082`, no Pico required) cards, and
unifies post-conversion qualification (`./cimp diag qualify`, `./cimp mem run`, `./cimp media test`).

### Part 1: 8 GB (`10de:20c2`) v2.2 Workflow: 1-Shot Full A100-80GB, Trough Hunter & Observer v2

1. **Zero-flag startup and silicon Die-ID auto-identification:** Run `./cimp start` with no flags on a single-profile
   controller. On Stage 1 `[E]` (cold `--ext` read), CiMP identifies the seated GPU by fuse rows 8..15, loads or
   creates its card profile automatically, and verifies `RECONFIG_OVERRIDE[0..7]=0x0` (refusing tainted post-driver
   boots and guiding you to `[7]` -> `[C]`).
2. **Fetch kit, back up stock VBIOS, and select 1-shot `ALL` in Stage 2:** Press `[D]` once to download and SHA-256
   verify the signed HPE A100-80GB kit (`./cimp a100 fetch-kit`), press `[K]` to back up the card's stock `0x20C2`
   VBIOS + InfoROM (`./cimp a100 remote-backup`), optionally inspect the 6-stack HBM2e topology (`[M]` -> `[T]`,
   `./cimp mem topo`), and press `[R]` twice -> type **`ALL`** to select all pending Green Core, Yellow (`sys_pipe`
   with `GPC 0`-safe `OPT_SYS_PIPE_DISABLE`, `nvdec`, `nvjpg_ofa`), and Red native A100 groups (`speed_select`,
   `reconfig`, `col_fp64`, `col_ecc`, `col_row_remap`, `a100_devid` ordered dead last; `(1,1)` ECC-kill dies auto-skip
   ECC/row-remap). Typing `ALL` writes an `ACCEPT UNTESTED` media attestation record so engine tests run once after
   A100 VBIOS flashing.

![Stage 2 1-Shot Full A100 Plan](img/10-v22-features/10-v22-features-07-stage2-oneshot-all.png)

3. **Adaptive Turbo / Trough Hunt (Stage 4):** Mode `1` drives `tools/hunter/trough_hunter.py` with shallow warm-up
   dwell, ADC trough calibration (or untraced slow-edge fallback), overlap escalation with per-pass shot caps, compact
   `slow_short`/`slow_mid` probes, and `NOCYCLE=auto` cold-boot skip. Open `./cimp observe` in a local browser
   (`http://127.0.0.1:8766`) to watch live shot sparklines, temperature, and pipeline status in one pane.

![Stage 4 Live Adaptive Trough Hunt Dashboard (Synthetic Demo Data)](img/10-v22-features/10-v22-features-08-stage4-trough-hunt.png)

*Demo-data note: the Stage 4, Stage 6, and Stage 7 captures above are rendered on synthetic demo data (a hold on shot 6
is an illustrative sequence, not a typical cold-start shot count).*

![Single-Pane Observer v2 Overview](img/10-v22-features/10-v22-features-01-observer-overview.png)

4. **All-Tier BurnAll or StepBurn (Stage 6):** Once Stage 5 confirms the live Goldilocks window, Stage 6 offers `[B]`
   StepBurn (per-row `GO <row>`) or `[A]` BurnAll across Green, Yellow, Red, and Combined 1-shot plans (Green/Yellow
   FF rows -> column writes with ECC before remap -> Red FF rows -> `a100_devid` last). BurnAll requires typing
   `BURN ALL` in the TUI modal plus one live-TTY `BURN <n>`, and still verifies OTP readback and controller health
   after every single write (`--yes` remains forbidden).

![Stage 6 All-Tier BurnAll Confirmation (Synthetic Demo Data)](img/10-v22-features/10-v22-features-06-stage6-burnall.png)

5. **Stage 7 Cold Cycle, A100 VBIOS + InfoROM Flash, Cold Verify & Hardware Qualification:**
   - Press `[C]` (`CYCLE`) to cold-boot into `10de:20b5` recovery mode.
   - Press `[F]` (`FLASH VBIOS <BDF>`) to flash signed HPE A100 VBIOS `92.00.A0.00.03` and sync/patch InfoROM
     (`IMG` `0x20C2 -> 0x20B5`; live BAR0 auto-detection via `--auto-ecc` sets `EEN=ON` when hardware ECC fuses are
     active and keeps `EEN=OFF` on `(1,1)` ECC-locked or non-ECC cards so A100 VBIOS flashes cleanly without GSP Booter
     `0x57`; if flashed before a post-burn cold cycle latched `OPT_ECC_EN=1`, cold-boot and run
     `cimp a100 patch-inforom --bdf <BDF> --backup-dir <dir> --nvflash <nvflash> --enable-ecc` to turn ECC on), then
     `[C]` (`CYCLE`) again onto the live A100 VBIOS (`128 GiB` BAR1).
   - Press `[V]` to cold-verify every fuse row (`COMPLETE` or `REGISTERS AT TARGET` + `fuseplan no-op check: OK`).
   - Run `[T]` (`./cimp media test`: 5x NVDEC, NVJPG, OFA, HBM2e ECC bandwidth), `[M]` -> `[R]` (`./cimp mem run`:
     SHA-256-pinned `memtest_vulkan` v0.5.0 with DRAM vs SRAM ECC SBE tracking and Hardware Row Remapper `Xid 63`
     self-healing), and `[D]` (`./cimp diag qualify`: SM/BF16, idle power leakage, PCIe AER, ECC/Xid). In the TUI,
     Stage 7 `[T]` and `[D]` automatically enable `--allow-ecc-disabled` (with an on-screen notice) when the card's
     verified fuses are non-ECC or `(1,1)`-locked, while keeping strict ECC enforcement on ECC-capable cards; from CLI
     pass `--allow-ecc-disabled` explicitly to `cimp a100 verify-live`, `cimp media test`, or `cimp diag qualify`. Both receipts appear
     live in Single-Pane Observer v2, and `./cimp support-bundle` exports a redacted `0600` archive whenever you need
     help.

![Stage 7 Native A100 80GB Cold Verify and Diagnostics (Synthetic Demo Data)](img/10-v22-features/10-v22-features-09-stage7-a100-verify.png)

![Single-Pane Observer v2 Verification and Boot Cycle Inspector](img/10-v22-features/10-v22-features-02-observer-verify.png)

---

### Part 2: 10 GB (`10de:2082`) Software AIO TUI (No Pico Required)

On a local host (or configured SSH bench with `bench_py=/usr/bin/python3`) containing a 10 GB CMP 170HX (`10de:2082`
or converted `10de:20f1`), `./cimp start` detects the PCI ID and opens the 6-stage 10 GB Software AIO TUI
automatically (switch anytime with `[0]` / `[8]`, or run `./cimp start --mode 10g`). Every destructive step suspends
curses and invokes `cimp_10g.py` or `cimp_diag.py` on the live TTY with `/run/lock/vfi-burn.lock`, host-global
`/var/lib/cimp/` safety gates, and exact typed confirmations. Full CLI reference: [`docs/TEN_GB.md`](../TEN_GB.md).

#### Stage 1: Auto-Detect & Driverless Intake (`[I]`, `[P]`, `[V]`)

Press `[I]` to capture a two-pass 512+8-row fuse dump, decode RIR slots, verify `(1,1)` ECC-lock status, and classify
40 vs 48 GiB HBM geometry (`[P]` runs read-only live peek via `/dev/gpcprobe`). Optional `[V]` runs the volatile
diagnostic stack probe (`DRY` or `EXEC`, 0 OTP writes; stamps a host-global boot taint requiring a cold cycle before
any subsequent intake or burn).

![10 GB Stage 1 Auto-Detect and Intake](img/11-unified-10g-diag/11-unified-10g-01-intake.png)

#### Stage 2: Software RIR DSOV Unlock (`[O]`, `[D]`, `[B]`)

Strictly allow-lists stock `0x2082`. Press `[O]` (`OPENPLM`) to load/unload `gpu_unlock.ko`, `[D]` to inspect the
row-0 RIR dry-run plan, and `[B]` (`BURN RIR <BDF>`) to write proven row-0 `0x00950015`. Perform a full S5/AC cold power
cycle (`[C]`) afterwards so `DSOV=0` latches, then press Stage 1 `[I]` Intake (or Stage 2 `[I]` Re-Intake) to confirm
`DSOV=0` and clear the pending RIR gate.

![10 GB Stage 2 Software RIR Unlock](img/11-unified-10g-diag/11-unified-10g-02-rir-unlock.png)

#### Stage 3: Strict-Order Pass 1 / Pass 2 Planner & 8x8 TPC Matrix (`[M]`, `[1]`, `[2]`)

Press `[M]` to inspect or manually exclude marginal GPCs/TPCs in the interactive 8x8 matrix (exclusions persist to
both workspace `card.json` and host-global `/var/lib/cimp/manual_exclusions/`). Press `[1]` to build Pass 1 (strict-
order FF records + `DEVIDA`/`DEVIDB=0x20F1` dead last, zero columns). After Pass 1 is cold-verified and A100 VBIOS is
booted live, return to Stage 3 and press `[2]` for Pass 2 guarded single-bit columns (`ecc`, `row_remap`, `fp64`).

![10 GB Stage 3 Strict-Order Fuse Planner](img/11-unified-10g-diag/11-unified-10g-03-tpc-plan.png)

![10 GB Stage 3 Interactive 8x8 GPC TPC Matrix](img/11-unified-10g-diag/11-unified-10g-04-tpc-matrix.png)

#### Stage 4: Burn OTP (`[D]`, `[B]`, `[C]`, `[V]`)

Press `[D]` for a dry-run, `[B]` (`BURN 10G <ECID>`) to program the locked plan (the burner re-derives every policy
gate from live silicon rather than trusting the plan JSON), then cold-cycle (`[C]`, refused with `DO NOT COLD-BOOT` if
any hold or burn-in-progress marker is active) and press `[V]` (`verify-cold`). Passing Pass-1 cold verification mints
a host-global Pass-1 receipt under `/var/lib/cimp/pass1_receipts/`.

#### Stage 5: HPE A100-PCIE-40GB VBIOS Flash & InfoROM (`[R]`, `[P]`, `[G]`, `[W]`, `[F]`, `[L]`, `[E]`, `[I]`, `[K]`)

After Pass-1 cold verify, CiMP auto-discovers a validated `0x20F1` ROM from `~/.config/cimp/a100-kit` or
`~/.config/cimp/ten-gb/` (press `[R]` if your ROM lives elsewhere). Run `[P]` (preflight), `[G]` (bridge inspect),
`[W]` (`REPAIR`, upstream bridge clamp if required), `[F]` (`FLASH A100-40G <BDF>` - backs up stock ROM via BAR0
`NV_PROM`, resolves the `nvflashk --list` adapter by BDF, and flashes signed HPE `92.00.90.00.08`), and `[L]` (`RESTORE`).
Next, perform a full S5/AC cold cycle (`[C]`) onto the live A100 VBIOS (`subsys=0x145F`, `GFW=0x3FF`), run **Stage 1 `[I]`
Intake** so the saved snapshot reflects the booted A100 VBIOS, and run Stage 5 `[I]` (InfoROM dry-run) -> `[K]`
(`INFOROM <BDF>`, `EEN OFF`; same-boot InfoROM writes right after VBIOS flash are refused). Then run Pass 2 (Stage 3 `[2]`
-> Stage 4 `[D]`/`[B]` -> `[C]` -> `[V]`). On ECC-capable dies, return to Stage 5, press `[E]` to toggle InfoROM `EEN ON`,
`[I]` to dry-run, and `[K]` (`INFOROM <BDF>`) once OTP rows `6`/`7` bit 28 confirm ECC, then cold-cycle (`[C]`) before
Stage 6 (`(1,1)` ECC-locked dies skip `EEN ON`).

![10 GB Stage 5 A100-PCIE-40GB VBIOS Flash and InfoROM](img/11-unified-10g-diag/11-unified-10g-05-a100-flash.png)

#### Stage 6: Post-Conversion Qualification (`[U]`, `[S]`, `[V]`, `[B]`)

Boot with stock `nvidia-open` loaded and press `[U]` (`./cimp diag qualify`; also `[S]` SMCheck, `[V]` VRAMStress,
`[B]` Blackbox; `[Q]` quits) to verify UUID-pinned SM/BF16 health (`sm_health_check`), 94% VRAM + Copy Engine stress
(`vram_stress`), fixed per-model idle leakage limits (with optional `--idle-settle`), PCIe link speed/width and AER,
post-stress DRAM/SRAM ECC and Row Remapper state, and zero new per-BDF `dmesg` Xids. On verified `(1,1)` ECC-locked dies,
Stage 6 `[U]` automatically passes `--allow-ecc-disabled` (with an on-screen notice), while keeping strict ECC enforcement
on ECC-capable cards. A passing full qualification updates the card stage to `QUALIFIED_READY`. You can also run
`./cimp a100 verify-live --local --bdf <BDF>` directly from the CLI.

![10 GB Stage 6 Post-Conversion Qualification](img/11-unified-10g-diag/11-unified-10g-06-verify-diag.png)

[Back to contents](#contents)
