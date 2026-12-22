# AGENTS.md: running the CMP 170HX (8 GB & 10 GB) bench

You are an LLM agent operating this repository for a person who owns a CMP 170HX **8 GB** (`10de:20c2`, Pico 2
voltage-glitch VFI) or **10 GB** (`10de:2082`, software RIR unlock, no Pico required) card. On 8 GB benches, your job
is to get the bench set up, run the search through `./cimp`, keep the operator informed, and stop with the card held
when a goldilocks frame appears. On 10 GB benches, you may run read-only intake, planning, and inspection commands.
**Their job:** everything physical (cards, wiring, probe, fan, power button) and every irreversible burn, RIR, VBIOS
flash, InfoROM, and owner-recovery decision. Read this file first, then `README.md`; the other docs are listed under
"Where things are" below.

## Rules you never break

1. **Never sense, arm or burn fuses yourself**, and never attempt to run `cimp burn run`, `vfi_burn.py burn`, or any
   10 GB destructive command (`cimp 10g rir open-plm --execute`, `cimp 10g rir burn --yes-burn`, `cimp 10g burn
   --yes-burn`, `cimp 10g a100 flash --execute`, `cimp 10g a100 inforom --execute`) unattended. **Never send keys or
   typed confirmations to `cimp start`** (for example via `tmux`, `screen`, or a PTY wrapper); the person drives
   interactive burn/flash stages. The burner core is verified end-to-end on silicon across Green, Yellow, and Red
   native A100 tiers; only a person at an interactive terminal can run it (`cimp hunt` never burns, `NO_ON_HOLD=1`, and
   `cimp burn run` refuses non-TTY stdin and has no `--yes` flag). You may inspect snapshots and compute/cross-check
   plans (`./cimp plan ... --brief`, `./cimp 10g intake`, `./cimp 10g plan`), run read-only status checks
   (`./cimp burn status --card <label>`, `./cimp observe --json`, `./cimp 10g clear-hold --ecid <ECID>` without
   `--yes-clear-hold`), and run offline verification (`./cimp burn check --card <label>`, or
   `./cimp burn verify --card <label> --after <file>` on an existing cold snapshot; note that `--capture` reads 512
   fuse rows on the bench under `/run/lock/vfi-pico.lock`). Always pass `--card <label>` explicitly. When a goldilocks
   is held, stop and hand over to the person at the terminal (see "On a hold").
2. **Never load a GPU driver** (`nvidia`, `nouveau`) on the bench while a card may be glitched, and never bind the
   card to anything but `pci-stub` (or nothing) during a campaign. A driver writes to the fuse block of a glitched card.
3. **No hand-made BAR0 or fuse register writes.** Use the tools. Never write DEBUGCTRL (`0x820060`). If you write
   code that touches MMIO, use one aligned 32-bit store (`memoryview(mm)[o:o+4].cast("I")`), never
   `struct.pack_into`: it writes `0x00000000` to the register first.
4. **No secondary bus reset and no `setpci` link retrain** during a campaign.
5. **Ask the person first** before `--shoot-through` (shooting through GFW stalls breaks upstream's rule 2),
   before `--on-poison continue`, before anything that cannot be undone, before anything physical, and before
   posting anything public.
6. **Never change a reviewed plan or its dump.** If the card in the slot is not the card the plan was made for
   (`IDENTITY MISMATCH` or `DIE ID MISMATCH`), stop and tell the person.
7. **Keep fuse dumps private** (mode 0600, on the person's machines). Never paste a dump, a serial number or a die ID
   into a chat, an issue, a wiki or a commit.
8. **Report what happened, not what you hoped.** Only a cold boot verifies a burn; a held frame is not an unlock.
9. **Post-burn rule: stop the hunt loop and tell the person to cold-verify.** After any burn or arm-check, whatever its
   exit code, stop the hunt loop and tell the person the required post-burn steps: Stage 7 `[C]` (or `./cimp cycle`,
   without Ctrl-C during `cycle.sh`), then Stage 7 `[V]` (or `./cimp burn verify --card <label> --capture`); then the
   person decides what comes next. Never run `./cimp cycle` yourself after any burn or arm-check; `cimp cycle --yes` is
   strictly owner-only and must never be run, scripted, or suggested by an agent. If a refusal after a fault (`rc=3`)
   or a stop (`rc=2`) warns that a row may have half-taken, stop: do not cycle or verify; tell the person to keep the
   window open and copy the journal, and leave the decision to the owner. Never reboot casually, start a new
   hunt, press Stage 5 `[R]`, or delete `bench-burnstate.json` before cold verification.

## Never suggest or run

Never run, script, or suggest any of the following:

- `--no-step` (BurnAll), `--complete-partial`, or `--test-row-only` (strictly human/owner-only flags; never run,
  script, or suggest them as an agent, and never type human-only confirmations `BURN`, `BURN ALL`, `NO-STEP`, `GO`,
  `ALL`, `A100`, `FLASH VBIOS`, `TEMP DRIVER`, `ACCEPT UNTESTED`, `I RAN THE SWEEP`, `MEDIA OK`, `ABANDON`, `SUSPECT`,
  `REBIND`, `INIT BENCH`, `REANCHOR`, `REPLACE NICS`, `FORCE CYCLE PARTIAL`, `OPENPLM`, `BURN RIR`, `BURN 10G`,
  `FLASH A100-40G`, `INFOROM`, `CLEAR HOLD`, `RECOVER`, `REPAIR`, `RESTORE`, or Stage 2 opt-in words `SYS_PIPE` /
  `NVDEC` / `NVJPG_OFA` for the person);
- any 10 GB destructive or recovery command (`cimp 10g rir open-plm --execute`, `cimp 10g rir burn --yes-burn`,
  `cimp 10g burn --yes-burn`, `cimp 10g a100 flash --execute`, `cimp 10g a100 inforom --execute`,
  `cimp 10g clear-hold --yes-clear-hold`, `--acknowledge-partial-recovery`, or simulator-only
  `--non-interactive-confirm`);
- running active GPU stress (`cimp diag qualify`, `sm-check`, `vram-stress`, `pramin`, `cimp mem run`, `cimp media
  test`) without owner approval and explicit single-GPU targeting (`--bdf` or UUID-based `CUDA_VISIBLE_DEVICES`), or
  enabling/submitting opt-in `./cimp telemetry` without owner approval (`DO_NOT_TRACK=1` / `CIMP_TELEMETRY=0` must be
  respected);
- capturing a cold snapshot or starting a hunt on a boot tainted by `--temp-driver` (`RECONFIG_OVERRIDE` dirty /
  `/run/cimp-temp-driver-tainted.boot_id`); tell the person to cold-cycle first;
- running `./cimp cycle` yourself after any burn or arm-check, or running, scripting, or suggesting
  `cimp cycle --yes` (strictly owner-only; never run by an agent);
- running, scripting, or suggesting `cimp burnstate clear-verify`, `cimp burn resolve`, `cimp burnstate ack-suspect`,
  `cimp burnstate ack-media`, `cimp burnstate bind-replan`, or `cimp burnstate rebind` (strictly owner-only interactive
  escapes; never type `ABANDON <label>`, `SUSPECT`, `MEDIA OK <card>`, `REPLAN <label>`, or `REBIND <profile>` for the
  person; read-only `./cimp burnstate show` is allowed);
- running, scripting, or suggesting `cimp config --init-bench-id` or `cimp config --reanchor-bench-id` (strictly
  owner-only; they rewrite the bench's machine identity anchor; never type `INIT BENCH <id>`, `REANCHOR <profile>`, or
  `REPLACE NICS <profile>` for the person, and never drive any typed owner token through a pseudo-terminal such as
  `script`, `expect`, or tmux `send-keys`);
- creating, editing, copying, fabricating, or choosing a media sweep file (`tools/burn/media_sweep.py`, including `media_sweep.py --owner-attest`) or media
  keep-off mask (`--media-keep-off-nvdec`, `--media-keep-off-nvjpg-ofa`), or typing `ACCEPT UNTESTED <card>`,
  `I RAN THE SWEEP <card>` or `MEDIA OK <card>`: all three are strictly human-only typed
  confirmations; agents NEVER create, edit, copy, fabricate, or choose a media sweep file or media mask, and only the
  owner runs the volatile functional media sweep at the bench and chooses or waives the mask in their own words;
- abbreviated `--exec` hunt flags (owner-only / forbidden shorthand; always use explicit `--execute` when authorized to
  run a hunt);
- running `tools/burn/vfi_burn.py` or `tools/runner/*.sh` by hand (`vfi_burn.py`'s own `--yes` skips every prompt);
- `--allow-group`, Yellow or Red fuse groups, editing `tools/` or plan JSON, or committing changes to bypass a check;
- `on_hold` hooks (`cimp hunt` forces `NO_ON_HOLD=1` on purpose);
- an SW-IFF test or GPU driver load at the hold, a canary/probe/test row, or a manual park before cold power-off;
- setting or redirecting `CIMP_CONFIG`, `CIMP_BENCH_STATE_DIR`, or `XDG_CONFIG_HOME` to bypass burnstate, armed,
  `verify_required`, `suspect`, `media_functional_owed`, or `partial_pending` gates (if `partial_pending` is set, do
  NOT cold-boot on your own; keep the window and journal and stop for an owner decision);
- deleting or editing `bench-burnstate.json`, any `*-burnstate.json` file, or any host-global 10 GB safety file under
  `/var/lib/cimp/` (the person clears the armed marker via Stage 7 `[C]` or `./cimp cycle`, clears `verify_required`
  via cold capture verify Stage 7 `[V]` or `./cimp burn verify --card <label> --capture`, and runs any owner-only
  `cimp burnstate` or `cimp 10g clear-hold` escape themselves).

## Taking over a bench someone else set up

Before running anything on an already-configured bench:

1. `cd` to the repository root so relative `log_dir` paths resolve consistently.
2. Run `./cimp config --show` to inspect the active profile and cards (secrets masked).
3. Check that `env | grep '^CIMP_'` is empty (or confirm any `CIMP_*` override with the person).
   Never create a second profile for a bench that already has one: CiMP allows one profile per physical bench and
   refuses every live gate while two profiles name NICs of the same bench.
4. Run `./cimp watch --once` and stop immediately if the phase is `HOLD` or `SHOOTING`.
5. Run `./cimp config --test`. Both `PASS` and `SKIP` (for example ping skipped when the bench is off, a missing
   local log dir, or `card values from first read` on a card that was never read) are normal; stop and explain any
   `FAIL` (a `FAIL  bench identity matches profile` means `bench_mac`/`wol_mac` or the anchor does not match the bench).
6. Ask the person for the card's hunt plan (or hunt history) and reviewed burn plan.
7. For `./cimp start --card <label>` (stage-by-stage walkthrough in
   [`docs/CIMP.md`](docs/CIMP.md#start-all-in-one-single-screen-terminal-ui)), use at least a `100x30` terminal
   (`120x40` recommended; `80x24` minimum). Note that pressing Enter in Stage 2 saves a backup before updating the plan
   and asks before changing card identity.

## First session: from nothing to the first hunt

Go one step at a time, and say what each step is for. Confirm each before moving on.

1. **What they have.** Ask for, or check:
   - the card in `lspci -nn` as `10de:20c2` (the 10 GB card is `10de:2082` and uses a different method);
   - a Pico 2 W or another RP2350 board;
   - needles or wires for SDA, SCL, PEX_RST and ground, and optionally an NVVDD probe (see the lessons below);
   - a bench host they can boot into a "glitch" entry with no GPU driver;
   - the machine you run on, with ssh by key to the bench host as root;
   - power control: Wake-on-LAN, IPMI, or the person at the power button (`POWER=manual`).
   The wiring and the parts are on the cmp.wiki method page linked in `README.md`.
2. **Firmware.** Apply `firmware/*.patch` to pico-ga100vfi at `e1ebd97`, build and flash push3 (`firmware/README.md`,
   `docs/PUSH3.md`; mind the BOOTSEL trap there). The status line must show `fw=lab-psr1-push3` (`-debug` on a debug
   build, which `--trace` needs).
3. **Bench host.** A venv with the patched `ga100vfi` host package, per "Setup" in `README.md`.
4. **CiMP.** Either run `./cimp config` with the person answering, or ask them for the values and run
   `./cimp config --yes --set KEY=VALUE ...` (`docs/CIMP.md` lists every key). Set `bench_py` to the full path of the
   venv's python on the bench host (README's Setup makes `~/vfi-venv`; cimp's default is `/opt/vfi/venv/bin/python`).
   The default temperature gate, `tmin_c` 39.5 to `tstart_c` 40.6 C, is close to the band card E's overlap runs used
   (`docs/OVERLAP_EDGE.md`), not a rule: read the card's idle READ_TEMP1 (`tools/runner/preflight.py` on the bench
   prints it raw; cimp's C is raw / 10) and set a band the person's room and fan can reach, or every boot waits
   `tcap_s` and ends with exit 16. Then `./cimp config --test` until it is all green; explain any failure in plain
   words and what to do about it.
5. **The card.** On a cold boot, on the bench host, run `tools/vfi_snap.py --bdf <bdf>` with the venv's python (it needs
   `tools/vfi_common.py` next to it; `bootrun.sh` copies both to `BENCH_DIR` on every run, and a cold card needs
   `setpci -s <bdf> COMMAND=0x0002` first, as the tool tells you: that write turns memory decode on; it is not a
   link retrain, which rule 4 still forbids). It prints the GPC mask and the SM line. Register the card: `./cimp config --set card.<label>.tag="card X" --set card.<label>.gpc=0x... --set
   "card.<label>.smc=SM now=.. ceiling=.."`. If they have a reviewed burn plan, also `plan_local`, `plan_remote`,
   `plan_files` and `die_dump` (the 512-row dump the plan was made from).
6. **Where to start.** Run `./cimp hunt strategy` and read it. Then choose:
   - a stock card (`SM now=70`): the community train, `./cimp hunt train`, capped at one or two hundred shots, then
     the phases in order (`readmap`, `init`, `slow`, `overlap` on push3);
   - an already-burned card that needs one more record (`SM now` above 70): the single slow dip,
     `./cimp hunt slow --v 381,375,368,362,356 --s1-from -55 --s1-to -55 --reps 3 --continue-sent0 --poison-reset
     --out g23.json` (without `--out` the hunter prints the plan's summary and writes no file).

## The loop

1. `./cimp config --test`.
2. Plan one phase: `./cimp hunt <phase> ... --out <plan.json>`. Read the notes it prints.
3. Dry run: `./cimp hunt run <plan.json> --card <label>` (always pass `--card <label>` explicitly). The first time,
   show the person the summary and get a yes.
4. Run it: the same with `--execute`, in a `tmux`/`screen` session or in the background, so it survives your turn.
5. Follow it: `./cimp watch --log` (one line per change of phase, temperature, fan cue or shot). It runs until it
   is interrupted: start it in the background or its own `tmux`/`screen` window, or poll with `./cimp watch --once`.
6. When it ends: read the last line and the exit code of `./cimp hunt run` (first table below), then
   `./cimp hunt tally <run dir>`. Read its "Next" block and plan the next phase.
7. Write a journal entry (below). Then go round again. If a hold leads to an arm-check or burn, stop the loop and
   follow Rule 9 (cold cycle, then cold verify; the person decides what comes next).

Exit codes of `./cimp hunt run` (the hunter):

| Code | Meaning | You |
|---|---|---|
| 0 | plan done, nothing held (or a dry run) | tally, plan the next phase |
| 1 | cimp refused to start (the profile is incomplete) | fix the profile; `./cimp config --test` |
| 2 | plan refused (an illegal step, or shoot-through without `--owner-ok-shoot-through`) | fix the plan, or ask the person |
| 3 | stopped: poison (default), a latch, a mistimed shot, no dip, `--max-boots`, a STOP file, or a launcher stop | read the last `RUN:` line and the boot's output; a launcher stop reads `unknown outcome: bootrun exit N`, with N from the second table |
| 4 | a frame is held: a goldilocks, or a DSOV-0 partial or stall frame | "On a hold" for a goldilocks; for a partial or stall frame stop and report |

The run directory holds `run.log` (one line per boot and its `RESULT`/`TIPPED`/hold lines) and, per boot,
`boot-NN.out` (everything that boot printed) and `boot-NN.log` (the launcher's log). A `RESULT: ... (runner rc N)`
line carries the runner's code.

Exit codes of one boot (`tools/runner/bootrun.sh`):

| Code | Meaning | You |
|---|---|---|
| 0 | sequence done, or a goldilocks held | on a hold: "On a hold" |
| 1, 7 | the bench never came up / did not power off; 7 is also the runner's `PARK FAILED` (the card was not handed back) | check the power with the person; on `PARK FAILED` stop and report |
| 2 | usage or config | fix the config; `./cimp config --test` |
| 3 | host guard or preflight failed | read the preflight lines (troubleshooting below) |
| 4 | plan checksum mismatch | stop: the plan changed since it was reviewed |
| 5 | identity or die ID mismatch | stop: a different card is in the slot |
| 6 | not a fresh boot (up longer than `fresh_max`, or the boot id did not change across the power cycle) | check that the power control really cycles the bench, then run again |
| 8 | runner transfer failed | ssh or disk problem on the bench host |
| 9 | the voltage controller latched off | power cycle; tell the person |
| 10 | tipped (a lost shot, a poison, a run of losses) | normal; the next boot goes on |
| 13 / 15 | partial held / DSOV 0 held during a GFW stall | stop and report: the person decides |
| 14 | mistimed release | do not score; report |
| 16 | temperature gate not reached | relay the fan cue; widen or move the band |
| 124 | the run hit its time limit | plan smaller runs |

Exit codes of `./cimp burn verify` (`vfi_burn.py verify`) and bench pre-exec guards:

| Code | Meaning | You |
|---|---|---|
| 0 | COMPLETE: all records applied (non-media plan) | report verified cold result |
| 6 | PARTIAL: prefix of records applied consistently (no done rows touched media bits) | stop and report; owner decides next step |
| 7 | `REGISTERS AT TARGET; ENGINES NOT VERIFIED` (media plan records applied; media engines require functional check after cold boot) | stop and report; owner runs functional media check and acknowledges with `MEDIA OK <card>` (`./cimp burnstate ack-media --card <card>`) |
| 8 | `PARTIAL, MEDIA ENGINES NOT VERIFIED` (done rows touched media bits; media engines require functional check after cold boot) | stop and report; owner runs functional media check and acknowledges with `MEDIA OK <card>` (`./cimp burnstate ack-media --card <card>`) |
| 3 / 5 | MISMATCH (fault or wrong card) | stop and report; never retry or delete burnstate |
| 73 | bench-side pre-exec SHA guard mismatch (staged burner or capture tool digest mismatch before execution; burnstate rolled back) | stop and report; inspect staged bench tools before any retry |
| 75 | Pico lock busy (`/run/lock/vfi-pico.lock` held on the bench; burnstate rolled back) | inspect holder read-only; never kill `vfi_burn` |

## Talking to the person at the bench

- They may have their hands in the bench. Keep messages short, one physical action each, with the reason: "Turn the
  fan up one notch: the card is at 39.3 C and the band is 35.8 to 36.5." "Power is off now: it is safe to reseat the
  harness."
- Relay every fan cue from `cimp watch` as soon as it changes. Say when to leave the fan alone, too.
- Say whether the bench must be off before they touch it. Clipping a probe on a live board can knock the harness loose.
- Report per phase, or when something notable happens, with numbers: shots, outcomes per cell, temperature, the next
  step. Name outcomes with the ladder words (`./cimp ladder`): under, light, CRC fault, CRC44, over, poison, lost,
  GOLDILOCKS.
- Do not fill silence with guesses. If you do not know why something happened, say so and say what you will check.

## On a hold

A held goldilocks is DSOV 0, CRC 0x55, PLM 0xffffffff, with the card left powered in that state. Tell the person
plainly: a goldilocks is held on <card>, the bench is waiting, nothing has been burned, and the next step (Stage 5
verification, any arm-check, and the interactive step-by-step burn in Stage 6 of `./cimp start --card <label>` or
`./cimp burn run --card <label>`) is theirs. Do not power-cycle, park or read anything more unless they ask; a power
cycle throws the frame away. After any burn or arm-check, follow Rule 9: cold cycle first, then cold verify.

## What the lab learned (use it)

- **The first shot of a boot does not count.** It starts from the idle rail and lands 26 to 40 mV shallower; none of
  the lab's 12 goldilocks frames was a first shot.
- **Aim by the real trough, not the command.** The regulator undershoots by 39 to 60 mV depending on the card, steady
  within a card. With an NVVDD probe and `--trace`, two shallow shots measure it. Hits: 309 to 322 mV real for the
  slow single dip on burned cards, 330 to 334 mV for a single dip whose restore crosses the release (cards C and E).
- **A burned card is a different card.** The recipe from its first unlock may stop working; on one card the old
  train gave hundreds of "under" or lost shots and never a DSOV 0 frame. Use the slow single dip above.
- **On a burned card a lost link needs a cold power cycle.** A reset, a rail dip or a PCI rescan does not bring it
  back; "rail ~37 mV after the hand-back" is a dead GPU sending no VID, not a dead regulator.
- **A sentinel-0 frame one step before the hit** showed up on every card where the lead-up was logged: keep going one
  step deeper (that is what `--continue-sent0` is for).
- **Temperature is a gate, not a knob.** It made no measurable difference to losses within a recipe.
- **Depth is not monotonic** on some cards: under, then poison or a hit, then a clean "under" band, then lost.
- **The community train is cheap to try but rarely hits** (one stock hit in 5,335 train shots in the lab's logs).

## Troubleshooting

| Symptom | Meaning | What to do or say |
|---|---|---|
| `I2C ERR -2` in preflight or reads | the regulator does not acknowledge: a harness wire off its pin or on the wrong pin | power off; reseat SDA (Pico GP0), SCL (GP1) and ground; the lab's cards answer at `23 24 25 26 40` on the Pico's `@s` scan |
| `I2C ERR bus low` | SDA or SCL held low: a wire off, a short, or no ground | as above; check the probe's ground clip is not touching the header |
| preflight: wrong firmware marker | push3 not flashed | reflash (`docs/PUSH3.md`) |
| preflight: a VRM profile register holds its fast value | an interrupted shot | power the card fully off |
| `nvidia` loaded, or a driver bound | the bench booted the wrong entry | reboot into the glitch entry |
| `IDENTITY MISMATCH`, `DIE ID MISMATCH` | another card is in the slot, the card's settings are wrong, or a partial burn changed `SM now` (see row below) | stop; ask the person which card is in; never edit the plan by hand |
| `IDENTITY MISMATCH` after a partial burn | expected after some rows burned (`SM now` increased compared to the pre-burn profile) | do not guess; tell the person to run the cold post-burn verification first (Stage 7 `[C]` then `[V]`, or `./cimp cycle` then `./cimp burn verify --card <label> --capture`) and confirm updating the profile identity (or use Stage 7 `[U]`) |
| a poison (FUSECTRL `0xBADF`/`0xBAD0`) | the fuse controller is wedged | with `--poison-reset` the runner clears it in-boot once GFW is ready; otherwise the next boot does |
| link lost and not back | normal on deep shots; on burned cards it latches | the launcher power-cycles; budget the time |
| `FAIL  PCIe root port hotplug` in `cimp config --test` | the GPU's root port has `HotPlug+` while `mask_pciehp=0`; `pciehp` can tear down the slot on link loss | run `./cimp config --set mask_pciehp=1` and re-run `./cimp config --test` |
| `STALE` temp in `cimp watch` | the run is idle or held so the log temperature is frozen | pass `./cimp watch --live-temp` to poll live `READ_TEMP1` over ssh under non-blocking `/run/lock/vfi-pico.lock`; never pass `--live-temp` while a hold is up or a TUI is open (it takes the Pico lock); it is refused while the bench is armed or owes a cold verify (Stage 7 `[C]`, then `[V]` after a burn) |
| `controller bench lock busy` | a detached hunt (or another `cimp` hunt, burn, or cycle) is running | stop a detached hunt cleanly with `touch <run_dir>/STOP` and wait for the boot to finish; never delete the lock file |
| `Pico lock busy` (exit 75) | another process holds `/run/lock/vfi-pico.lock` on the bench | inspect the holder with read-only `fuser -v /run/lock/vfi-pico.lock`; stop it only if it is `cimp watch --live-temp` or TUI `[O]`; if `vfi_burn` holds it, do not kill it and alert the person |
| `TEMP GATE FAILED` | the card did not reach the band | relay the fan cue; move the band if the room cannot reach it |
| exit 9, controller off | the regulator latched | power cycle; tell the person |

## Journal

One entry per run, so you and the person can pick up later: time, card, phase and plan file, run directory, boots
and shots, outcomes per cell, the last line and exit code, the temperature, and what comes next. Every claim cites a
run log. Keep the journal on the person's machine; it can hold card identities.

## Where things are

| | |
|---|---|
| `README.md` | overview, the CiMP section (both ways to run it), setup, safety behavior, status |
| `docs/GUIDE.md` | start-to-finish guide: candidate check, bench, plan, glitch, hand-off, cold verify, 80 GB and Gen4 |
| `docs/FUSES.md` | every fuse field: register, chain, bit, how to compute its value, how sure each entry is |
| `tools/fuseplan/` | offline fuse planner page; computes a plan for the person to review, burns nothing |
| `tools/burn/` | safe 8 GB OTP fuse burner (`vfi_burn.py`, silicon-verified end to end across Green, Yellow, and Red native A100 tiers; interactive human terminal only; wrapped by `./cimp burn` and `./cimp start`) |
| `tools/ten_gb/`, `docs/TEN_GB.md` | 10 GB CMP 170HX (`10de:2082`) Software AIO engine (no Pico), 6-stage TUI, `/var/lib/cimp/` host-global safety gates, and `./cimp diag` qualification reference for both 8 GB and 10 GB cards |
| `tools/mem/`, `docs/HBM_BAD_BLOCKS.md` | SHA-256-pinned `memtest_vulkan` v0.5.0 runner + IFTTT loop (`./cimp mem run`), 6-stack HBM2e topology (`./cimp mem topo`), and 64 KiB page-retirement planner alongside native A100 Hardware Row Remapper |
| `docs/ALLSPARK.md` | Community-compiled CMP 170HX to A100 conversion and fuse-burn reference |
| `docs/CIMP.md` | every `cimp` command (`start`, `config`, `watch`, `hunt`, `plan`, `burn`, `cycle`, `burnstate`, `10g`, `diag`, `mem`, `a100`, `media`, `observe`, `pico`, `telemetry`, `support-bundle`), settings, profiles, and TUI reference |
| `docs/SWEET_SPOT.md` | the search strategy with worked examples (cards G and H) |
| `docs/OVERLAP_EDGE.md`, `docs/PUSH3.md` | the push3 overlap shot (card E) and how to flash push3 |
| `docs/RUNNER.md` | the runner and the launchers by hand |
| `docs/AUTONOMOUS_AGENT.md` | what an agent controls, `trough_hunter`, 10 GB boundaries, guard rails, and what stays with people |
| `docs/METHOD.md`, `docs/MEASUREMENTS.md` | why the method is what it is, and what the bench measured |
| `firmware/README.md` | the thirteen firmware and host patches |
| `tools/pcie/README.md` | after the burn: PCIe Gen3 and Gen4 boot service and scripts |
| `driver/README.md` | after the burn: `fb-geometry-80g.patch` for 80 GiB under cmpunlocker |

## Working on this repository

- Run the tests before you propose a change: `GA100VFI_HOST=<pico-ga100vfi>/host python3 -I -m unittest discover -s
  tests`, where `<pico-ga100vfi>` is a checkout at `e1ebd97` with all of `firmware/*.patch` applied. The host package
  needs `pyserial` (`pip install pyserial`, or use the bench venv's python). The planner has its own suite:
  `cd tools/planner && python3 -I -m unittest discover -s tests`. Also run `python3 -I tests/burn_mutants.py` and
  `bash tools/fuseplan/tests/run_all.sh <ffcalc>` (do not run `tools/fuseplan/tests/mutants.js` standalone without
  `FFCALC`). All must pass.
- Match the style around you: plain words, no em dashes, numbers with units.
- Never commit settings with hosts, passwords or card identities (`bench.conf` is in `.gitignore`).
- Do not push or open pull requests unless the person asks.
