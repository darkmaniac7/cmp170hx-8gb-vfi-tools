# CiMP known issues

These are the known issues and caveats for CiMP v2.2 (including items carried forward from the initial 8 GB console
baseline). Each open item has a workaround you can use today. None of them makes a burn happen on its own; most are
screen text that wraps tightly at 120 columns or small CLI surprises. Severity: **MED** misleads or blocks but fails
safe, **LOW** is cosmetic or a small surprise. No HIGH issue is open.

Where a section of [WALKTHROUGH.md](WALKTHROUGH.md) is named (S1 = Section 1, and so on), it shows the issue on
screen. For what to do when a message appears, see [RECOVERY.md](RECOVERY.md).

## Summary

| ID | Severity | Area | Issue |
|---|---|---|---|
| KI-01 | RESOLVED | Release scope | Combined 1-shot Green + Yellow + Red + A100 pass is supported via Stage 2 `[R]` -> `ALL` (two-pass remains optional) |
| KI-02 | RESOLVED | Release scope | Yellow and Red native A100 tiers are now silicon-verified end to end in v2.2; `col_ecc` + `col_row_remap` require `a100_devid` (`0x20B5`) + A100 VBIOS/InfoROM before loading `nvidia.ko` for Media/ECC tests |
| KI-03 | MED | Faults | A fault can be reported as a stop (`rc=2`) when the console fails during the abort |
| KI-04 | MED | Upgrades | Running an older build on state this release wrote is unsupported |
| KI-05 | LOW | Media | Sweep files are unauthenticated, and the plan's record words reveal the keep-off mask |
| KI-06 | LOW | Setup | `config --show` columns drift and long values are cut at 34 characters |
| KI-07 | LOW | Console | Panel text is cut off at 120 x 40 |
| KI-08 | LOW | Console | The Stage 1 `[P]` label says `IPMI ON` whatever the power method; `(-)` is unexplained |
| KI-09 | LOW | Setup | Re-running `--init-bench-id` gives no "already anchored" note |
| KI-10 | LOW | Console | Stage stars are not a progress list (`5:Hold Gate` never gets one) |
| KI-11 | LOW | Stage 7 | `[U]UsePartial->2` stays in the key bar where it does not apply |
| KI-12 | LOW | CLI | `burnstate show` prints an empty top-level `"card": ""` |
| KI-13 | LOW | Resume | Receipts count only the current plan (for example `SM 126 -> 126` after a resume) |
| KI-14 | LOW | Console | Prompt lines can keep one stray character from the previous status text |
| KI-15 | LOW | Faults | A verify after a fault does not say it just stored a suspect record |
| KI-16 | LOW | Faults | Exits 1, 4 and 5 use up the boot, with no local window check before `burn run` |
| KI-17 | LOW | CLI | Gate refusals end with a long `[source: ...]` list of local paths |
| KI-18 | LOW | Console | The `UPDATE` box says "Card identity changes" when only the snapshot file changes |
| KI-19 | LOW | Console | The Stage 1 `[L]` prompt shows only the tail of the default path |
| KI-20 | LOW | Console | In Stage 4 the number keys pick a hunt mode, not a stage |
| KI-21 | LOW | Identity | With the bench off, `cycle` says "bench lock busy ... or ssh unreachable" |
| KI-22 | LOW | Yellow | The Yellow receipt lists only Compute, Memory and PCIe |
| KI-23 | LOW | Yellow | The NVDEC mask prompt is wider than 120 columns |
| KI-24 | LOW | Yellow | The first Yellow lock asks for `UPDATE` with no warning earlier in the Green flow |
| KI-25 | LOW | Privacy | Some screens and the sweep file show full home paths |
| KI-26 | LOW | CLI | A command-line verify of a burn that wrote nothing says `PARTIAL: 0 of N` |
| KI-27 | LOW | CLI | `rebind` asks for `REBIND` when there is nothing to rebind |
| KI-28 | LOW | Hunt | Hunt logs go to `<checkout>/hunt-logs/`, not the private profile folder |
| KI-29 | LOW | Hunt | `hunt run --execute` with an unsynced plan spends a power cycle, then shows two different exit codes |
| KI-30 | LOW | Hunt | `watch --log` prints a new `HOLD` line every second during a hold |
| KI-31 | LOW | Hunt | The hunter's `next:` hints and hold message name its own tool, not `./cimp` |
| KI-32 | LOW | Yellow | On screen the Yellow groups are called "GREEN - OPT-IN" |
| KI-33 | LOW | Locks | Lock refusals exit 1, not the 10 or 11 the menu shows |

## Details and workarounds

### KI-01 (RESOLVED): Combined 1-shot Green + Yellow + Red + A100 pass supported

**Current status.** CiMP now allows combining all pending Green Core (`compute`, `memory`, `pcie`), Yellow
(`sys_pipe`, `nvdec`, `nvjpg_ofa`), and Red native A100 groups (`speed_select`, `reconfig`, `col_fp64`, `col_ecc`,
`col_row_remap`, `a100_devid`) in a single Goldilocks hold via Stage 2 `[R]` -> `ALL` (or individual ticks), while
still refusing Yellow/Red if any pending Green Core group is neither complete on silicon nor included in the same plan.
Two-pass operation (Green first, then Yellow + Red) remains supported.

### KI-02 (RESOLVED in v2.2): Yellow & Red native A100 tiers verified on silicon

**Current status.** Yellow (`sys_pipe`, `nvdec`, `nvjpg_ofa`, including the `GPC 0`-safe `OPT_SYS_PIPE_DISABLE =
OPT_SYS_PIPE_DEFECTIVE & 0xFF` fix) and Red native A100 tiers (`speed_select`, `reconfig`, `col_fp64`, `col_ecc`,
`col_row_remap`, `a100_devid`) have been verified end to end on real silicon under unmodified stock `nvidia-open`.

**Ordering note.** Once `col_ecc` and `col_row_remap` are burned, complete `a100_devid` (`0x20B5`) plus signed A100
VBIOS flashing and InfoROM patching (`IMG`/`EEN`/`ECC`/`RRL` via Stage 7 `[F]`) and cold-boot **before** loading
`nvidia.ko` for Stage 7 `[T]` Media/ECC tests. Never type `MEDIA OK` unless the functional media tests really passed.
(S7)

### KI-03 (MED): a fault can be reported as a stop when the console fails during the abort

**What happens.** In a rare edge case, when the burner aborts after a fault and writing to the console fails at that
moment (for example the terminal or the ssh session went away), the run can end as `rc=2` (stopped) instead of
`rc=3` (fault). The owed verify is recorded either way, and every later refusal after `rc=2` carries the half-taken
row warning.

**Workaround.** If a burn ended while the terminal disconnected or printed an error, treat it as a possible fault:
do not cycle on your own, copy the burn journal named on the burn's last line (or the newest file in
`/opt/vfi/vfi-burns/` on the bench), check it for a fault event, and let the owner decide. (S4 Steps 7 and 10)

### KI-04 (MED): older builds on this state are unsupported

**What happens.** An older build (for example an earlier release tag) reading state this release wrote can record a
corrupt `verify_required` entry on its cold cycle and write legacy `ep-*` mirror files again. Older builds also have
no live-temperature gate.

**Workaround.** Finish a card on one build, and switch builds only when `./cimp burnstate show` shows nothing owed.
If an older build was used anyway, this release's `burnstate show` prints a `WARNING` about the mirror files; a corrupt
entry then needs `[V]` or a typed `ABANDON`. With an older build, never use `watch --live-temp` or Stage 1 `[O]` after
an arm-check or burn until `[C]` and `[V]` are recorded. (RECOVERY, Backout)

### KI-05 (LOW): sweep evidence is a plain record, and the mask can be read from record words

**What happens.** A `ga100-media-sweep-v1` file is an unauthenticated, card-bound record. Neither Mode A (`--log`) nor
Mode B (`--owner-attest`) proves that the sweep ran; the typed `I RAN THE SWEEP <card>` is the owner's statement. The
screens never print the keep-off mask as a number, but the planned record words (`before -> after`) shown for each
`GO <row>` encode it, and the bench `vfi_burn.py` prompt echoes the `ENABLE` line you type.

**Workaround.** Only the owner makes sweep files, from a sweep they ran. Always read the mask from your own sweep
record, never off the screen. (S7 Steps 4, 7 and 11)

### KI-06 (LOW): `config --show` layout

**What happens.** The key column is 15 characters wide, so `bench_host_key_alias` and `bench_id_anchored` push their
rows out of line, and values are cut at 34 characters, which hides the end of a `/dev/serial/by-id/...` Pico name.

**Workaround.** Use `./cimp config --json` (secrets masked) to see every value in full. (S1 Step 4)

### KI-07 (LOW): text cut off at 120 x 40

**What happens.** At the recommended 120 x 40 some lines are cut at the pane edge: the Stage 1 subtitle (`... ; oper`),
`Press [R] cold read ([E] with --ext for MIG/media), or`, check details, the Stage 3 synced hint, Stage 7 hints such
as `1. Press [U] to load verified post-burn snap -> Stage`, `Status: no verify owed (replan required -> Stage 1 [`,
the row number at the end of a `STATUS: Cold verify rc=3 (MISMATCH: ...` line, and the bench recovery path of a
missing plan.

**Workaround.** Use a wider terminal when you can. The `NEXT:` line always carries the full instruction, and this
guide gives the full text of each cut line. The plan recovery copy is in `/opt/vfi/plans/<card>/` on the bench.
(S2, S3 Step 7, S5 Step 6, S6 Step 9)

### KI-08 (LOW): the `[P]` label and `(-)`

**What happens.** The Live Bench Checks header always says `[P] IPMI ON`, even with `power = wol` or `manual`, and the
profile line can show `Power: wol (-)` without saying what `(-)` means.

**Workaround.** Check the real power method with `./cimp config --show | grep power`. `[P]` always asks you to type
`POWERON` first. (S1 Step 9)

### KI-09 (LOW): no "already anchored" note

**What happens.** Running `--init-bench-id` on an already anchored idle bench shows the same `INIT BENCH` prompt with
the current name and no note that it is already done.

**Workaround.** Check `anchored: yes` in `./cimp burnstate show` (or `anchor ... present and bound to live NICs` in
`config --test`) first. If you did not mean to re-run it, press Enter to cancel. (S1 Step 7)

### KI-10 (LOW): stage stars

**What happens.** A star means a stage finished once in this session. `5:Hold Gate` never gets one, and
`4:Auto-Hunt*` keeps its star after a hold is used up.

**Workaround.** Ignore the stars and follow the `NEXT:` line. (S2 "Before you start")

### KI-11 (LOW): `[U]UsePartial->2` where it does not apply

**What happens.** The Stage 7 key bar shows `[U]UsePartial->2` after a `COMPLETE` verify and after rc 7 or rc 8, where
`[U]` does nothing useful (after rc 7 and 8 it is refused).

**Workaround.** Press `[U]` only after `[PARTIAL] N of M ... (NO FAULT)`. (S2 Step 7.3, S7 Step 12)

### KI-12 (LOW): empty `"card"` in `burnstate show`

**What happens.** After a complete burn the state file's top-level `"card": ""` is empty; the label appears only
under `fresh_cold_captures`.

**Workaround.** Read the card label from `fresh_cold_captures` or the journal. (S2 "Afterwards")

### KI-13 (LOW): receipts count only the current plan

**What happens.** The `BEFORE -> AFTER` receipt compares with the snapshot the plan was built from, which after a
resume is the last partial reload, not the stock card. A final `COMPLETE` after a resume can show `Compute SMs: 126 ->
126` and the header `SM 126->126`. The release labels this (`counts this plan only: ...`), and after a restart with a
verify owed it labels the snapshot `LAST VERIFIED (before the unverified burn)`.

**Workaround.** Read the verify lines (`COMPLETE`, the row list, `fuseplan no-op check`) rather than the receipt
numbers. Only `[V]` updates the figures. (S3 Steps 7, 12 and 14)

### KI-14 (LOW): stray character on prompt lines

**What happens.** The bottom prompt line (for example `Type QUIT to exit UI`, the Stage 7 `[A]` and `[S]` prompts) is
not cleared to the end, so one character of the previous status text can remain in the last column.

**Workaround.** Ignore the last column; read the prompt text. (S3 Step 12, S5)

### KI-15 (LOW): no notice of a newly stored suspect record

**What happens.** After a faulted burn (rc 3), `cimp burn verify --capture` prints only the `PARTIAL ...` result
(exit 6) and does not say that it has just stored a suspect record. You find out when the next burn or hunt is
refused with the `SUSPECT` gate.

**Workaround.** After any fault, expect a suspect record: check `./cimp burnstate show` (`suspect=1`) and let the
owner review and type `SUSPECT` (`./cimp burnstate ack-suspect --card <label>`). (S4 "The SUSPECT gate")

### KI-16 (LOW): exits 1, 4 and 5 use up the boot

**What happens.** The burner's own table says "Nothing was programmed" for exits 1, 4 and 5, but CiMP still marks the
boot as used (`NOTE: reason=burn-refused`) and refuses a retry until a cold cycle. There is no local check of a closed
window before `burn run`, so running it with the window closed (exit 4) also costs a cycle.

**Workaround.** Run `./cimp burn status --card <label>` first and burn only when it says `window: open`. After an exit
1, 4 or 5: cold cycle and a new hold. (S4 Steps 2 and 5)

### KI-17 (LOW): `[source: ...]` path lists in refusals

**What happens.** Gate refusals (verify owed, suspect, used boot) end with a `[source: profile/... shared/bench-id:...
shared/mac:...]` list that wraps to several lines, pushes the useful sentence up, and shows local config paths.

**Workaround.** Read the sentence before `[source:`. Crop the list before you share a screenshot. (S4)

### KI-18 (LOW): "Card identity changes" wording

**What happens.** After a replan, or before a Yellow pass, the Stage 2 lock opens `Confirm Profile Card Identity
Update` / `Card identity changes. Type UPDATE`, when only the profile's snapshot file name (`die_dump`) or the
expected `gpc` / SM line changes.

**Workaround.** Type `UPDATE` only if the box lists nothing but the snapshot file (or, before Yellow, the card values
you expect from Green). Anything else: Esc and ask. (S5 Step 11, S7 Step 8)

### KI-19 (LOW): the `[L]` prompt hides its start

**What happens.** The Stage 1 `[L]` default path is long, so the prompt scrolls and only `...plans/card1-cold-<stamp>.json]
(Enter=default, Esc cancels):` is visible.

**Workaround.** The default is the newest snapshot in your profile's `plans/` folder; `ls -t
~/.config/cimp/profiles/<p>/plans/` shows it in full. (S5 Step 8)

### KI-20 (LOW): number keys in Stage 4

**What happens.** Inside Stage 4 the keys `1` to `6` pick a hunt mode, so a `NEXT:` line that says `Stage 1 [R]` cannot
be followed with `1` there.

**Workaround.** Press Backspace three times to get from Stage 4 to Stage 1. (S5 Step 7)

### KI-21 (LOW): ambiguous `cycle` refusal with the bench off

**What happens.** With nothing armed and the bench off, `./cimp cycle` says `bench lock busy (...) or ssh unreachable
(rc=255)`, and does not say what to do.

**Workaround.** rc 255 is always ssh: power the bench on yourself (power button, BMC, or Stage 1 `[P]` typing
`POWERON`), wait for ssh, carry on. (S6 Step 8a)

### KI-22 (LOW): the Yellow receipt

**What happens.** After a Yellow burn the Stage 7 receipt lists only Compute, Memory and PCIe (unchanged), not the
extended groups that were burned (SYS_PIPE pipes, the NVDEC mask), so it looks as if nothing happened.

**Workaround.** Read `REGISTERS AT TARGET` and the row list on the right; they cover the extended rows. (S7 Step 12)

### KI-23 (LOW): the NVDEC mask prompt is too wide

**What happens.** The Stage 2 prompt `Enter media_keep_off.nvdec (0..31 or 0x00..0x1f; set from sweep <file>, values
not shown)` is wider than 120 columns, so its start is cut off.

**Workaround.** Widen the terminal, or type the mask from your sweep record (`0..31` or `0x00..0x1f`); Esc cancels.
(S7 Step 7)

### KI-24 (LOW): the first Yellow lock asks for `UPDATE` without warning

**What happens.** On a Green-complete card the first Yellow plan lock opens the `UPDATE` box (for example `SM now=70 ->
SM now=126`). That is correct, but nothing in the Green flow warns about it.

**Workaround.** Expect it. Check that the new values are what Green gave you, then type `UPDATE`. (S7 Step 8)

### KI-25 (LOW): full home paths on screen

**What happens.** Some lines print full home paths (`Brief: /home/<user>/.config/cimp/...`, `journaled to /home/...`,
`wrote: ...`), and a Mode A sweep file records `journal_path` as an absolute path.

**Workaround.** Crop or redact paths before sharing a screenshot or a sweep file. Never share a snapshot. (S7)

### KI-26 (LOW): `PARTIAL: 0 of N` on the command line

**What happens.** After a burn that wrote nothing (`no` at `BURN <n>`, or `STOP` at the first `GO`), the command-line
`./cimp burn verify --capture` reports `PARTIAL: 0 of N records are on the card` and exit 6. The console says
`NOTHING PROGRAMMED (verified on cold boot)` for the same result.

**Workaround.** Exit 6 with `0 of N` is the clean "nothing landed" result: the owed verify is cleared; get a new hold
and burn again. (S4 Step 6, S8 Step 11)

### KI-27 (LOW): `rebind` with nothing to rebind

**What happens.** With nothing owed, `ack-suspect` and `ack-media` exit 1 with `No ... record active`, while `rebind`
prints `No conflicting bench-state files found on disk` and still shows its full `REBIND` prompt.

**Workaround.** Press Enter to cancel. Type `REBIND` only for a refusal about unstamped or unidentified records.
(S8 Step 15)

### KI-28 (LOW): hunt log location

**What happens.** `log_dir` defaults to `hunt-logs`, relative to the checkout, so hunt logs land in
`<checkout>/hunt-logs/run-<stamp>/`, not under `~/.config/cimp`. The folder is gitignored.

**Workaround.** Set a private folder if you prefer: `./cimp --profile <p> config --set log_dir=<path>`. (S8 Step 7)

### KI-29 (LOW): an unsynced plan costs a power cycle

**What happens.** `cimp hunt run --execute` with a plan registered as `synced=no` power-cycles the bench and only then
stops with `PLAN SHA FAILED (bench hash): stop` and `RUN: stopped: unknown outcome: bootrun exit 4`; the hunter itself
exits 3. A hunter exit 4 would mean a hold, so the two 4s are easy to mix up.

**Workaround.** Sync the approved plan before `--execute` (Stage 3 `[S]`, or `cimp plan ... --register --sync-bench`).
Read `PLAN SHA FAILED`, not the number. (S9 A7)

### KI-30 (LOW): `watch --log` during a hold

**What happens.** `--log` should print one line per change, but during a hold the `STALE(Ns)` age changes every
second, so it prints a new `HOLD` line every second.

**Workaround.** For a loop, use `./cimp watch --once` every few seconds instead, or filter on the phase word.
(S9 A7, A8)

### KI-31 (LOW): hunter hints name the raw tool

**What happens.** The hunter's `next:` lines print `tools/hunter/goldilocks_hunt.py run|tally|train ...`, which skips
the profile's bench settings, and at a hold it says `Run your own active sense and write-window check, then your own
reviewed burn tool`.

**Workaround.** Use `./cimp hunt ...` for every hunter step. At a hold the next step is a human one: `./cimp start
--card <label>`, Stage 5. Agents never sense or burn. (S9 A8)

### KI-32 (LOW): Yellow is called "GREEN - OPT-IN" on screen

**What happens.** This guide calls MIG and the media groups the Yellow tier; the console lists them under **GREEN -
OPT-IN** ("Opt-in (unproven)").

**Workaround.** They are the same groups. See KI-01 and KI-02. (S7)

### KI-33 (LOW): lock refusal exit codes

**What happens.** Controller lock refusals (`cycle`, a second `burn run`, Stage 7 `[C]`) exit 1. The `rc=10` and
`rc=11` codes appear only in the menu's check of the locks on the bench.

**Workaround.** Read the message, not the code. (S4 Step 8)

### KI-34 (LOW): older nvidia-smi "Single Bit ... Total" ECC format is not parsed for SBE counts

**What happens.** `cimp mem run` parses current `nvidia-smi -q` Volatile and Aggregate `DRAM Correctable` / `SRAM Correctable` lines (as emitted by modern 550+/610+ drivers on GA100). Older drivers that print the legacy `Single Bit` / `Double Bit` ... `Total` layout do not populate the SBE counters.

**Workaround.** This fails safe: `zero_sbe_clean` stays `None` and the receipt omits any `0 volatile DRAM ECC SBEs` claim rather than falsely reporting zero errors. Inspect `nvidia-smi -q -d ECC` directly on legacy drivers or run a current driver.

## Fixed in v2.2

The following workflow, hardware-guard, and HBM/Observer issues are fixed in CiMP v2.2:

| Was | Fix |
|---|---|
| `./cimp start` required passing `--profile` and `--card` every launch | Zero-flag `./cimp start` auto-selects the sole configured profile (or `default_profile`) and auto-identifies the seated GPU by silicon Die ID (clearing stale card state on card switch or minting `die_<8hex>` for new silicon) |
| Loading `nvidia.ko` via `--temp-driver` left GA100 `RECONFIG_OVERRIDE` dirty (`0xff`), shifting cold snapshot SM counts or polluting a subsequent hunt | `cimp mem run` and `cimp media test` stamp `/run/cimp-temp-driver-tainted.boot_id`; `bootrun.sh` (`NOCYCLE=auto`) automatically forces a cold cycle on dirty `RECONFIG_OVERRIDE[0..7]` or taint marker, and Stage 1 `[R]`/`[E]` refuses tainted snapshots (quarantining `.dirty-post-driver`) and directs you to press `[7]` then `[C]` |
| `cimp mem run` buffered stderr silently, hung on `Ctrl+C` with open `/dev/nvidia*` handles, or withheld clearance on stock `0x20C2` cards where Remapped Rows reports `N/A` | Live unbuffered stderr streaming with 30-second soak notice, clean `Ctrl+C` remote cancel + `/dev/nvidia*` drain + PCI PM wake + `pci-stub` restore, `memtest_vulkan` v0.5.0 pass banner / exit `72` handling, and stock `0x20C2` volatile ECC acceptance (`UNLOCK_READY_RETEST_80GB`) alongside native `0x20B5` `VERIFIED_CLEAN_80GB` |
| Stage 2 `[M]` HBM header kept a stale pre-burn 64 GiB bound after an 80 GiB unlock or did not flag unlockable stock capacity | Live 80 GiB `nvidia-smi` and post-burn topology automatically update the HBM header to `80GiB`, while unlockable stock 64 GiB snapshots display `VRAM:64->80GiB` |
| Stage 6 `[A]` BurnAll prompt and floor modal passed an invalid `col=` keyword argument | Removed invalid `col=` kwarg so Stage 6 `[A]` Green Core BurnAll (`BURN ALL` confirmation) and Stage 4 floor modal run cleanly |
| `cimp observe` showed only boot-cycle logs | Upgraded to Single-Pane Observer v2 (zero-flag `./cimp observe`, 7-stage pipeline stepper, glitch hunt sparklines, fuse plan/burn progress, silicon geometry, Stage 7 Media/ECC PASS, 80 GiB HBM IFTTT + Hardware Row Remapper telemetry, die/UUID corroboration, unified activity timeline, hidden-tab poll pause, and collapsible Boot & Power Cycle Inspector) |
| Stage 6 `[A]` BurnAll only allowed Green Core plans | Extended `[A]` BurnAll (`--no-step`) across Green, Yellow, Red, and Combined 1-shot plans (Green/Yellow FF -> columns with ECC before remap -> Red FF -> `a100_devid` last) after typed `BURN ALL` and one live-TTY `BURN <n>` (`--yes` remains forbidden) |
| 10 GB (`0x2082`) cards had no unified TUI or qualification gate | Added unified auto-detecting `./cimp start` (6-stage 10 GB Software AIO TUI, no Pico required, `[0]`/`[8]` switch), interactive 8x8 GPC/TPC matrix, `/var/lib/cimp/` host-global safety gates, and `./cimp diag` qualification for both 8 GB and 10 GB cards |
| Supermicro H12SSL `ipmitool 1.8.19` `lan print` rc=1 blocked BMC MAC caching, `setup-host` hit missing `setuptools` on Ubuntu 24.04, and single-attempt `power.sh` IPMI power-on failed on dropped UDP packets | `read_bmc_lan_mac` parses valid MAC lines before exit code, `setup-host` installs `setuptools`/`wheel` before `--no-build-isolation`, and `power.sh` retries confirmed-off IPMI power-on with a bounded delay cap |

## Fixed in this release

These issues were listed against the release candidate `f9aaf0c` and are fixed in `8d7f502`. Some screenshots still
show the old behaviour; an italic note under each one says what you see now.

| Was | Fix |
|---|---|
| `plan --snap` and `--inspect-only` saved card files in the current folder | They go to the private `~/.config/cimp/profiles/<p>/plans/` (mode 0700); an output path inside a git checkout is refused unless gitignored |
| After a fault every message said to cold cycle | Refusals after `rc=3` or `rc=2` end with the half-taken row rule (do NOT cold-boot, keep the window, copy the journal, owner decides) |
| Fix commands put `--profile` after the subcommand | Every printed command uses `./cimp --profile <p> config ...` |
| The two-profiles panel recommended `REBIND`; a stray word appeared as a profile | The panel and refusal print the `--unset` commands that clear the conflict; only quoted profile names are listed |
| The first refusal for a second profile suggested pinning the bench ID | It now says `if another profile already runs this bench, do NOT pin` |
| `config --test` did not check identity; its driver check passed when unsure and ignored `nouveau` | It checks `bench_mac` against the live NICs and the anchor, and reads `/proc/modules` for both drivers, failing closed |
| `./cimp config` asked about `bench_id_anchored` and called `bench_mac` optional; `gpc` / `smc` were required | Neither internal key is asked, `bench_mac` is required, and `gpc` / `smc` may stay empty until the first read |
| Stage 4 said `IDLE` and "press [G]" after launch | It says `STARTING (waiting for the first runner log)` and `(hunt running; waiting for the first shot)` |
| A second `burn run` said "cold verify owed" | It says `another burn is live in another session (pid N)`; a second `cycle` refuses before the `CYCLE` prompt |
| No hint that a same-boot read after `ABANDON` needs a cold cycle | Stage 1, `NEXT:` and the lock refusal say to cold cycle first |
| The `ABANDON` box did not mention retirement | It says the plan and snapshot are retired and a fresh read on a new boot is needed |
| A retired snapshot showed as `LOADED:` | It shows `REFUSED (RETIRED): <file>` and Enter does not open Stage 2 |
| `NEXT:` asked for the media test after `MEDIA OK` | The receipt says `MEDIA ACKNOWLEDGED (MEDIA OK <card>)` and `NEXT:` says the Yellow pass is complete |
| The no-terminal `cycle` refusal offered `--yes` | It says `--yes` is owner-only and never for agents or scripts |
| `[V]` before `[C]` after a burn said "a hold is active" | It says the controller is armed from the last burn or arm-check |
| `0 of N` after a stop showed `[PARTIAL] 0 of N` and suggested `[U]` | The console shows `NOTHING PROGRAMMED (verified on cold boot)` and sends you to a fresh hold with the same plan |
| Locally administered MACs (BMC USB, virtual, randomized) counted as identity | They are ignored everywhere and refused as `bench_mac` / `wol_mac` |
| An offline IPMI cycle powered whatever answered at `ipmi_host` | The BMC LAN MAC is recorded and checked before the typed `CYCLE` |
| Mode A sweep files needed no typed attestation | Mode A requires the same typed `I RAN THE SWEEP <card>` as Mode B |

## Practice bench (simulator) differences

The screenshots come from a simulator. These differences matter only if you practise on it:

- Older copies of the practice burner stopped the whole burn on a mistyped `GO` and said `anything else stops here`.
  The real burner re-prompts with `got 'X', type exactly GO N (or STOP to abort here)`; the screenshots in this guide
  were taken with a corrected practice burner.
- The practice burner prints `[FAKE scenario ...]` and `[FAKE: not run]` lines, and its closed-window scenario on a
  held bench can print the self-contradictory `NOT IN THE WINDOW: DSOV=0x0 (want 0)`. The real burner does not.
- The practice burner does not repeat the `ENABLE` prompt on the bench, as the real one does, and needed extra
  emulation for `vfi_snap --ext` and `ipmitool lan print`. (S7 Step 11)
- The practice bench cannot produce a half-taken row, so the `--complete-partial` refusal text in S4 Step 10 comes from
  the real burner's source, not a screenshot.
- The practice bench needed extra emulation (the bench's module list, network card files, a neighbor-table lookup) to
  match a real bench for the identity and preflight screens.
- Paths in screenshots show the practice sandbox folders (`/tmp/...`, `/home/operator/...`); on your machine the same
  files live under `~/.config/cimp/`.
