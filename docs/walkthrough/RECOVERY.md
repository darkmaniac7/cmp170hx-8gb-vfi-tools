# CiMP recovery guide

Find what is on your screen in the tables below. Each row says what it means and what to do. The "See" column points
to the full walkthrough in [WALKTHROUGH.md](WALKTHROUGH.md) (S1 = Section 1, and so on). The last part,
[Backout](#backout), says what can be undone and what cannot.

> **Three rules that apply to every row.** Fuses are permanent. Only the human at the keyboard types confirmation
> words, and owner-only words are typed only by the owner. If what you see is not in this guide, stop, leave the
> bench as it is, and ask the bench owner. Never delete or edit `bench-burnstate.json`, the `bench-state` files, a
> `*.lock` file or a journal to make a message go away: the gates come back from the other copies, and the card's
> fuses do not change.
>
> Commands for a named profile put `--profile <name>` right after `./cimp`: `./cimp --profile bench1 config --test`.
> The fix commands CiMP prints already use that order; replace any `<placeholder>` and run them as printed.

Contents: [Setup and preflight](#setup-and-preflight) | [Bench identity](#bench-identity) |
[Console stages 1 to 5](#console-stages-1-to-5) | [The burner](#the-burner-stage-6-or-cimp-burn-run) |
[Cold cycle](#cold-cycle) | [Cold verify](#cold-verify) | [Owed gates and stuck states](#owed-gates-and-stuck-states) |
[Locks and second sessions](#locks-and-second-sessions) | [Command line and agents](#command-line-and-agents) |
[Media sweep and the Yellow tier](#media-sweep-and-the-yellow-tier) |
[10 GB Software AIO and Diagnostics](#10-gb-software-aio-and-diagnostics) |
[v2.2 Guards and Troubleshooting](#v22-guards-and-troubleshooting) | [Exit codes](#exit-codes) |
[Backout](#backout)

## Setup and preflight

| You see | What it means | What to do | See |
|---|---|---|---|
| `python3: command not found` | No Python 3 on the controller | Install Python 3 | S1 Step 2 |
| `Permission denied` on `./cimp` | The launcher lost its execute bit | `chmod +x cimp`, or run `python3 tools/cimp/cimp.py` | S1 Step 2 |
| `not valid: ...` after a `./cimp config` answer | CiMP rejected that value | Read the reason and type it again | S1 Step 3 |
| A value marked `env` in `config --show` that you did not set | A `CIMP_<KEY>` environment variable overrides the profile | `unset CIMP_<KEY>` and look again. If an agent finds one, it asks you; it never removes it | S1 Step 4, S9 A2 |
| `FAIL no nvidia/nouveau driver on bench` with `nvidia` or `nouveau loaded (/proc/modules)` | A GPU driver is loaded on the bench | **Stop.** Fix the bench boot (blacklist `nvidia` and `nouveau`, bind the card to `pci-stub`), reboot it, test again before anything else | S1 Step 6 |
| `FAIL no nvidia/nouveau driver on bench` with `unknown: could not read /proc/modules` | The check could not tell, so it fails closed | Find out why the bench cannot read its module list; do not go on until it reads | S1 Step 6 |
| `SKIP bench answers ping` and `FAIL ssh to the bench ... No route to host` | The bench is off, booting, or at another address | Turn it on, or run `./cimp config --find-bench`, then test again | S1 Step 6, S6 Step 7 |
| Ping line says `MAC <mac> seen at <address>` | The bench got a new DHCP address | `./cimp config --find-bench` (or Stage 1 `[F]`) | S6 Step 7 |
| `FAIL ssh ... Host key verification failed` | The bench's host key is not enrolled | Check the fingerprint on the bench's own screen, then enroll it | S1 Step 3a |
| `FAIL ssh ... Permission denied` | Your key is not authorized on the bench, or `ssh_key` points at the wrong file | Fix the key or the setting | S1 Step 6 |
| `FAIL Pico port present` | Pico unplugged, or `pico_port` wrong | Check `ls /dev/serial/by-id/` on the bench; set `pico_port` | S1 Step 6 |
| `FAIL PCIe root port hotplug` | The card's root port does hotplug | `./cimp config --set mask_pciehp=1` | S1 Step 6 |
| `FAIL bench node present` | No Node.js on the bench | Install Node.js on the bench | S1 Step 6 |
| `SKIP log dir readable` | The log folder is made on the first hunt | Nothing; normal on a fresh install | S1 Step 6 |
| `SKIP card values from first read`, or `note: card <label> has no gpc/smc yet` | A first card that was never read | Nothing. The Stage 2 lock (or `./cimp plan --card <label> --snap --register`) fills both | S1 Step 3d |
| `FAIL settings complete` | A required setting is missing | Set what the line names | S1 Step 3 |
| `SKIP bench identity pinned ... WARN` | The profile has no `bench_mac` and no `bench_id` | Run the printed `./cimp --profile <p> config --set bench_mac=<mac>` | S6 Step 1 |
| `FAIL bench_mac is a live NIC of the bench` or `FAIL bench identity matches profile ... do NOT match live NIC MAC(s)` | `bench_mac` / `wol_mac` is not one of the bench's ports | Run the printed fix with the onboard port's MAC; if you do not recognize the bench's MACs, stop: wrong machine? | S1 "If the MAC is wrong" |
| `FAIL bench identity matches profile` with `anchor ... missing` or `anchor bench_id ... != profile bench_id` | The bench's anchor file does not match the profile | Stop; see [Bench identity](#bench-identity) | S6 Steps 5, 6 |
| `SKIP bench identity matches profile ... not read (...)` | The bench was off or unreachable | Turn it on and test again; every bench command checks it anyway | S1 Step 6 |
| `bench identity NICs` warning about a USB-only identity | The bench's only Ethernet is a USB adapter | Keep that adapter on the bench | S6 Step 5b |
| `... is a locally administered MAC (first octet 0x02) ...` or `multicast MAC` when setting `bench_mac` / `wol_mac` | That MAC can never identify one bench | Use the globally administered MAC of an onboard or PCIe NIC | S1 Step 3a, S6 Step 2 |
| `cimp: profile 'p' setting bench_mac is invalid (...); fix it with ...` on every command | A profile saved by an older build holds a MAC this release refuses | Run the printed `--set bench_mac=<mac>` or `--unset bench_mac` (same for `wol_mac`) | S1 "If the MAC is wrong" |
| `FAIL bench MAC lookup: no live ARP/neighbor entry` | The controller has not talked to the bench recently, or it is off or on another network | Turn it on, ping its last address once, try again | S1 Step 5 |
| `strict host key check failed` | Something answered at that address, but not with the host key you trust | **Do not work around it.** Check on the bench's own screen; if it was reinstalled, verify and re-enroll the key | S1 Step 5, S6 Step 7 |
| `MAC lookup cannot locate a bench behind jump_host` | `--find-bench` cannot see through a jump host | Set `bench_host` by hand | S6 Step 7 |
| `cannot persist bench_host ... CIMP_BENCH_HOST/CIMP_BENCH_ADDR is set in env` | An environment variable overrides the address | Unset it, or change it yourself | S6 Step 7 |
| `burnstate show` on a brand new install shows a non-zero count, `armed=<something>`, or a conflict warning | This controller already has history for a bench (for example a copied folder) | Do not continue and do not clear it. Ask the owner | S1 Step 8 |
| The console says the terminal is too small, or the right panel is missing | Terminal under 120 x 40 | Make the window bigger | S2 Step 1.1 |

## Bench identity

| You see | What it means | What to do | See |
|---|---|---|---|
| `has no bench_id or bench_mac/wol_mac configured`, or Stage 1 `BENCH IDENTITY MISSING: bench actions blocked` | The profile has no bench identity | Set `bench_mac` to the bench's built-in port MAC | S6 Steps 1, 2 |
| `REFUSED: bench live physical NIC MAC(s) (...) do not match profile ... configured MAC(s) (...)` | Wrong MAC in the profile, a virtual interface's MAC, or a different machine | If the bench's value is the one you wrote down from the bench, run the printed `./cimp --profile <p> config --set bench_mac=<mac>` (and `wol_mac`). If you do not recognize it, **stop**: you may be on the wrong machine | S1 end, S6 Step 2 |
| `REFUSED: bench reported no physical NIC MACs` | Every NIC on the bench has a software (cloned) MAC, or only locally administered MACs | Remove that override on at least one card on the bench | S6 Step 2 |
| A bench identity conflict over a MAC that a second bench also reports | A globally administered MAC shared by several boards (for example a BMC USB interface) | Keep it out of `bench_mac`; finish the other bench's owed work, or turn that interface off on the blocked bench | S6 "Which network cards count" |
| Setting `bench_mac` or `wol_mac` is refused | Another CiMP session holds the controller bench lock | Close the other session, then set it | S1 end, S6 Step 2 |
| `unrecognized arguments: --profile <name>` | `--profile` typed after the subcommand (an older build printed hints that way) | Move `--profile <name>` to just after `./cimp` | S6 intro |
| `bench reports anchor bench_id ... but profile ... has no bench_id set; if another profile already runs this bench, do NOT pin` | A second profile points at an anchored bench | Do **not** pin the ID onto the second profile. Clear the unwanted profile's identity | S6 Step 4 |
| `bench identity conflict: one profile per physical bench`, `target different NICs of the same physical bench`, or the `BENCH IDENTITY CONFLICT` / `ALL BENCH ACTIONS BLOCKED` panel | Two profiles claim the same bench | Run the printed `./cimp --profile <unwanted> config --unset bench_mac --unset wol_mac --unset bench_id`. `REBIND` does not fix this | S6 Step 4 |
| A refusal about "unstamped records" or "unidentified" owed records of another profile | Old state with no bench identity | Owner: `./cimp burnstate rebind --profile <p>`, typed `REBIND <p>` | S6 Step 4 |
| `REFUSED: profile '<p>' expects bench_id '...', but /opt/vfi/bench_id is missing on bench` | The anchor file is gone (reinstall, cleanup) | Owner: `./cimp --profile <p> config --reanchor-bench-id`, typed `REANCHOR <p>`. Everything owed is kept | S6 Step 5 |
| `REFUSED: invalid remote bench_id in /opt/vfi/bench_id (malformed anchor line ...)` | The anchor file is damaged | Same as above. If the damaged line holds a bench ID you do not recognize, **stop**: the drive may be from another bench | S6 Step 6 |
| Re-anchor refused because the bench NICs do not match the records | A different machine, or a cloned drive in another machine | Do not force it. Find out which machine you are talking to | S6 Steps 5, 5c |
| `diverge ... (NIC swap or cloned bench)`, or re-anchor asks for `REPLACE NICS <profile>` | A network card was replaced | Owner: `./cimp --profile <p> config --reanchor-bench-id`, typed `REPLACE NICS <p>`; at least one original NIC must still be fitted and `bench_mac` must name a fitted NIC | S6 Step 5a |
| `configured MAC(s) ... are no longer fitted, but the bench anchor ... still matches live NIC(s)` | The NIC `bench_mac` names was the one replaced | Set `bench_mac` to the original NIC the message names, rerun with `REPLACE NICS`, only then set `bench_mac` to a new NIC | S6 Step 5a |
| `bound to USB NIC(s) ..., still plugged in, while non-USB NIC(s) ... are now fitted` | A USB-anchored bench gained an onboard NIC | Owner: `--reanchor-bench-id` with `REPLACE NICS`, adapter still plugged in; then the adapter may go | S6 Step 5b |
| `if this is a DIFFERENT physical bench running a drive cloned (or moved) from bench ...` | The anchor on this drive belongs to another bench | If this really is a different bench: remove `<bench_dir>/bench_id` on THIS bench only, then `--init-bench-id` with a profile used only for it | S6 Step 5c |
| Anchor did not read back as written | Something odd at the path (for example a folder named `bench_id`) | Remove it by hand on the bench, run the command again | S6 Step 5 |
| `REFUSED: bench_id initialization cancelled (must type exact '...')` or `bench_id re-anchor cancelled` | The phrase did not match | Nothing was written. Run the command again and type it exactly | S1 Step 7, S6 Step 6 |
| `--init-bench-id` refused: armed, or owes a verify, suspect review or replan | The bench is mid-procedure | Finish that work first. If the anchor is also missing, the owner uses `REANCHOR` | S1 Step 7, S6 Step 3 |
| `--init-bench-id` refused: a different ID in the anchor, or that ID was seen on different NICs | This is what a cloned drive looks like | **Stop** and find out why | S6 Step 3 |
| `REFUSED: could not read remote bench_id over SSH (... No route to host)` | The bench is off, hung, or off the network | Power it on (power button, BMC, or Stage 1 `[P]` typing `POWERON`); wait for ssh | S6 Step 8a |

## Console stages 1 to 5

| You see | What it means | What to do | See |
|---|---|---|---|
| Stage 1 cold read shows `DSOV=0`, or says the card is held | Not a fresh cold boot | Stage 7 `[C]`, then Stage 1 `R` again | S2 Step 1.3 |
| Stage 1 `REFUSED` with a bench identity or MAC message | The bench answering is not the one in the profile | Do not work around it. See [Bench identity](#bench-identity) | S2 Step 1.3 |
| Stage 1 `[R]` refused; right pane says `COLD CYCLE REQUIRED (bench armed/burned) -> Stage 7 [C]` | An earlier burn still owes a cycle and verify (even across restarts) | Press `7`, then `[C]` and `[V]` | S3 Step 12 |
| Stage 1 `[E]` refused | A cold verify is owed | Stage 7 `[C]` and `[V]` first | S7 Step 3 |
| Stage 2: a core group is not ticked, or an opt-in group is | Selection differs from a Green run | `A` selects the Core 3 only; `Space` toggles a line | S2 Step 2.1 |
| Stage 2 asks you to type `UPDATE` on a first card | The card does not match what the profile says (different or already burned card) | Press Esc and check the card in the bench. `UPDATE` is expected only after Green (before Yellow) or after a replan, and only when the box lists nothing but the snapshot or card values you expect | S2 Step 2.2, S5 Step 11, S7 Step 8 |
| Stage 2 `NO-OP: card already matches all selected green targets` | Green is already done on this card | Nothing to burn for Green. Yellow is a separate pass | S7 Step 5 |
| Stage 2 red `[!] ECC cols (read-only) ...` line | The card's ECC column fuse bits, shown for information | Nothing. It is never selectable and never planned | S2 Step 2.1 |
| Stage 3 shows any invariant `FAIL` | The plan is not safe to burn | Do not continue. Go back to Stage 1 and take a fresh cold read | S2 Step 3.1 |
| Stage 3 sync fails | The bench connection failed | Stage 1 `T`, then Stage 3 `S` again | S2 Step 3.2 |
| Stage 3 asks you to type `SYNC` or `SKIP` | You pressed Enter without syncing | Type `SYNC` | S2 Step 3.2 |
| A red `BLOCKED` line on a stage | An earlier step is not finished | Follow the stage it names | S3 Step 1 |
| Stage 4 asks for `DISCARD HOLD` instead of `HUNT` | A hold from earlier is still held | Press Esc and go to Stage 5 (`V`), unless you really mean to throw the hold away | S2 Step 4.2 |
| Stage 4 just after launch: `RUNNER: RUNNING`, `STARTING (waiting for the first runner log)` | The hunt has started; the first log line has not arrived yet | Wait. Do **not** press `G` again | S2 Step 4.3 |
| `COMPASS: 0x55 UNDER` | Shot too shallow | Normal; the hunt continues | S2 Step 4.3 |
| `0x00 OVER` / `LINK LOSS OR POISON (TOO DEEP)` | Shot too deep | Normal; the hunt recovers | S2 Step 4.3 |
| `GOLDILOCKS SHOT (NOT HELD)` | A shot landed in the window; the hunt is checking it stays open | Wait | S2 Step 4.3 |
| `GOLDILOCKS HELD` | The window is open and held | The console moves to Stage 5. Touch nothing on the bench | S2 Step 4.3 |
| `PARTIAL HELD` or `STALL DSOV0 HELD` | Not a goldilocks frame | Stop and report to the owner; do not sense or burn | S9 A8 |
| The hunt ends without a goldilocks, or `sequence exhausted` | No hold found; nothing was written | Try another mode or preset, or ask the owner for the card's hunt history | S2 Step 4.3, S8 Step 7 |
| Stage 4 `[G]` refused: `REFUSED: controller was armed/burned; run Stage 7 [C] ...` | A burn or arm-check still owes a cycle | Stage 7 `[C]`, then `[V]` | S9 Part 3 |
| Stage 4 `[G]` (or Stage 3, 5, 6) refused: `this plan/snapshot was abandoned without a verified cold match; capture a fresh cold snapshot on a new boot ...` | Replan required after `ABANDON` | Cold cycle, Stage 1 `[R]`, new plan, `UPDATE`, sync | S5 Steps 7 to 12 |
| Stage 4 `[G]` refused: `plan already verified COMPLETE on silicon; capture a fresh cold snapshot in Stage 1 [R] before starting a new hunt.` | This plan is done | Nothing to hunt for. Stage 1 `[R]` only if you plan more (for example Yellow) | S2 Step 7.3 |
| Stage 4: number keys do not change stage | In Stage 4, `1` to `6` pick a hunt mode (`1` Adaptive, `2` Slow, `3` Train, `4` Init, `5` Overlap, `6` Watch) | Press Backspace three times to get back to Stage 1 | S5 Step 7 |
| Stage 5: any `[FAIL]` line | The burn is blocked | Press `R` to recheck. If `Live Goldilocks Window` fails, the hold is lost: hunt again | S2 Step 5.1 |
| Stage 5: window `CLOSED` | The hold is gone (for example the bench was power cycled) | Do not burn; hunt again | S9 H2 |
| Stage 5: a checksum line fails | The burner code or bench tools changed since review | **Stop** and find out what changed | S9 H2 |
| You pressed Stage 5 `[A]` (ArmCheck) | ArmCheck uses up the held window | Stage 7 `[C]`, then a new hunt before you can burn | S2 Step 5.1 |

## The burner (Stage 6 or `cimp burn run`)

| You see | What it means | What to do | See |
|---|---|---|---|
| `REFUSED`, `MISMATCH` or `window: closed` above the row list | A last check failed | Do not type `BURN`. Enter on an empty line aborts; nothing was written | S2 Step 6.2 |
| `got 'GO 25', type exactly GO 255` | A typo at a `GO` prompt | Nothing happened. Type the row shown | S3 Step 3 |
| `aborted: nothing was programmed and the controller was not armed.` (exit 2) | You did not type the exact `BURN <n>` | Still do a cold cycle and cold verify (CiMP treats every exit 2 the same) | S4 Step 6 |
| `BURN STOPPED CLEANLY (rc=2)` with `CONSERVATIVE ARMED HOLD`, `cold verify owed`, `NO HARDWARE FAULT`, `remaining rows were NOT touched` | You typed `STOP` or pressed Ctrl-C between rows | Not an error. Stage 7 `[C]`, then `[V]`. Do not reboot by hand, do not hunt | S3 Step 4, S3 Step 11 |
| `BURN COMPLETE (rc=0)`, "The controller is still armed" | Every row programmed and read back on this boot | Not proven yet. Stage 7 `[C]`, then `[V]` | S2 Step 6.4, S4 Step 9 |
| `BURN FAULT (rc=3)`, or `STOP: ... row N: FUSECTRL did not return to idle after PROGRAM`, `Treat the card as suspect: no retries.` | The controller faulted during a row. That row may be written, unwritten or half written | **Stop.** Do not retry, do not power anything off yet. Copy the journal named on the last line off the bench. Call the owner, who decides whether to cold cycle | S4 Step 7 |
| A refusal ending `BUT if the faulting row may have half-taken (a PROGRAM fault or a stop mid-row), do NOT cold-boot and do NOT cycle or verify yet ...` | Shown on every verify-owed refusal after `rc=3` or `rc=2` | If the burn ended during a row (fault, dropped connection) or you are unsure: touch nothing, keep the window, copy the journal, call the owner. A `STOP` typed at a `GO` prompt was between rows | S3 Step 4, S4 Step 7 |
| `REFUSED: host check: ...` (exit 1) | A bench host check failed. Nothing was written, but the boot is marked used (`NOTE: reason=burn-refused`); the same is true for exits 4 and 5 | Fix the reason, cold cycle, get a new hold, try again | S4 Step 2 |
| `REFUSED: ... was armed/burned on boot ... cold-cycle ... first` | This boot was already used by a burn attempt or an arm-check | Cold cycle, new hold | S4 Step 2, S8 Step 8 |
| `NOT IN THE WINDOW: DSOV=0x1 (want 0)`, `nothing was written` (exit 4) | The hold was lost | Cold cycle, hunt again, check `./cimp burn status`, then burn | S4 Step 5 |
| `WRONG CARD: die ID rows [...] differ from the snapshot` (exit 5) | The card in the bench is not the card the plan was made for | **Stop.** Do not edit the plan or snapshot. Check the physical card and the `--card` label. Cold cycle before the next attempt | S4 Step 4 |
| `REFUSED: row N holds 0x..., part of its record 0x... (a PROGRAM that half-took ...). Do NOT cold-boot ...` | A half-written row; a cold boot would make it permanent | **Touch nothing.** Keep the window and the journal. Call the owner | S4 Step 10 |
| Stage 6 `BLOCKED: Previous burn/fault requires a cold power cycle` | A burn already happened on this boot | Press Enter (or `7`) for Stage 7 | S3 Step 5 |
| Stage 6 or Stage 5 `CONSUMED / PARTIAL ROW PENDING: owner decision; do NOT cold-boot`, `Stop here for an owner decision` | A half-written row is pending | Touch nothing. Owner decision only | S4 Step 10 |
| `REFUSED: cimp burn run requires an interactive terminal (TTY)` | Input was piped or scripted | Run it yourself at a real terminal | S8 Step 10 |
| `ENABLE` line not accepted | The extended-group line did not match exactly | The burn aborts with nothing written. Rebuild the line from your own sweep record | S7 Step 11 |

## Cold cycle

| You see | What it means | What to do | See |
|---|---|---|---|
| `COLD CYCLE VERIFIED: boot_id changed (old -> new)` | The bench really rebooted; armed marker cleared | Press `[V]` next. A cycle never clears an owed verify | S2 Step 7.2 |
| `COLD CYCLE NOT CONFIRMED`, the `boot_id` did not change, or the bench did not come back | The power control did not really cut power, or the bench failed to boot | Do not press `[V]`. Check the bench power, BMC and console, then `[C]` again. If it keeps failing, ask the owner; do not press `[C]` over and over | S2 Step 7.2, S4 Step 3, S5 Step 3 |
| `[V]` refused before `[C]`: `REFUSED: controller armed: the card is still armed from the last burn or arm-check ...; press Stage 7 [C] to cold-cycle first.` | The card is still armed from the burn | Press `[C]` first | S3 Step 5 |
| `[U]` refused before `[V]` | The verify has not run | Press `[V]` first | S3 Step 5 |
| `cycle` refused: `bench lock busy ... or ssh unreachable (rc=255)` with nothing armed | rc 255 is ssh: the bench is off or unreachable. CiMP will not power cycle a bench it cannot identify | Power it on yourself, wait for ssh, carry on | S6 Step 8a |
| `NOTE: bench unreachable (...) while armed; trying an offline IPMI cold cycle (needs this bench's cached NICs and recorded BMC)` | The bench dropped off right after a burn | Type `CYCLE`, then `[V]` once the bench is back on the network | S6 Step 8b |
| Offline cycle refused because CiMP has never seen the bench's NICs | No cached record to identify it by | Power the bench off and on by hand until ssh answers, then Stage 7 `[C]` again | S6 Step 8b |
| `REFUSED: offline IPMI cold cycle needs the BMC LAN MAC recorded at an earlier verified cold cycle ...` or `could not read the BMC LAN MAC at ipmi_host ...` | With `power = ipmi`, CiMP cannot confirm the BMC belongs to this bench | Power the bench by hand until ssh answers, then `./cimp --profile <p> cycle` (Stage 7 `[C]`) while it is reachable | S6 Step 8b |
| `REFUSED: the BMC at ipmi_host ... reports LAN MAC ..., but this bench's BMC was recorded as ... (it may be another machine, nothing was powered)` | `ipmi_host` now reaches another machine's BMC (for example after a DHCP move) | Point it at this bench's BMC: `./cimp --profile <p> config --set ipmi_host=<address>` (this also forgets the recorded BMC MAC) | S6 Step 8c |
| `REFUSED: controller bench lock busy: another burn or hunt is live in another session; do not cycle ...` (before the `CYCLE` prompt) | Another session is running | See [Locks and second sessions](#locks-and-second-sessions) | S4 Step 8 |
| `cycle` or `[C]` refused because a media-owed or retired side file is unreadable, or `REFUSED: unreadable or unsupported sidecar(s) ... are not keyed to this bench` | A damaged state side file | A cold cycle of this bench sets its own bad side file aside as `<name>.corrupt-<utc>` and records conservative owed state; a file not keyed to this bench is left alone: run the cycle from that bench's profile, or ask the owner. Never delete state files | S8 Step 16 |
| `cycle` asks for `FORCE CYCLE PARTIAL <card>` | A half-written row is pending; a cold boot makes it permanent | **Stop.** Owner decision only | S4 Step 10, S8 Step 9 |
| `REFUSED: cimp cycle requires an interactive terminal (TTY); run it yourself on a TTY and type CYCLE (--yes is owner-only ...)` | Input was piped | Run it yourself. `--yes` is owner-only; agents never use it | S8 Step 10, S9 Part 3 |
| You pressed Ctrl-C during a cold cycle | The bench may be left off | Do not do it again. If the bench is off, power it on by hand, then Stage 7 `[C]` again | S2 Step 7.2 |

## Cold verify

| You see | What it means | What to do | See |
|---|---|---|---|
| `[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!`, `fuseplan no-op check: OK` (exit 0) | Every row is on the card and the boot applied them | Done. `[Q]` exits with nothing owed | S2 Step 7.3 |
| `[PARTIAL] N of M rows cleanly burned & verified (NO FAULT)` (exit 6) | A clean prefix of the plan is on the card | `[U]`, Stage 3 `[S]`, a new hunt, Stage 5 `[C]`, Stage 6 for the rest | S3 Steps 7 to 10 |
| Console: `NOTHING PROGRAMMED (verified on cold boot): 0 of M rows on the card`; command line: `PARTIAL: 0 of M records are on the card` (exit 6) | You stopped before the first row landed | The owed verify is cleared and the plan still fits. Console: press `4`, then `[G]` for a fresh hold with the same plan (hunt mode `2` on a stock card). Command line: a new hold, then `burn run` | S3 Step 7, S4 Step 6 |
| A row count that does not match what you typed, or any red `MISMATCH` on a partial | Something other than a clean prefix | **Stop.** Do not burn again. Ask the owner | S3 Step 7 |
| `[FAULT / FAILED (rc=3)]`, `MISMATCH: plan rows hold neither blank nor their record: [N]` | Row N is half written; the verify cannot pass | Owner decision: Section 5 (`ABANDON`, then `SUSPECT`, then a fresh plan) | S5 Step 4 |
| Verify rc=1 | Verify refused to run (plan or snapshot missing or mismatched) | Read the message. Missing plan: see the next row | S5 Step 4 |
| `[VERIFY CLEAR REFUSED] verify_required STILL ACTIVE`, `Burned plan file missing: ...` | The burned plan file is gone from the controller | Copy it back from `/opt/vfi/plans/<card>/` on the bench, check its SHA-256 equals `plan_sha256` in `burnstate show`, then `[V]` again. If no matching copy exists, owner `ABANDON` | S6 Step 9 |
| Verify rc=5, die ID rows differ | This snapshot is of a different card | **Stop.** Check which card is in the bench | S5 Step 4 |
| `[V]` shows `DSOV=0` | The bench booted into the glitch window, not a normal cold boot | Not a valid verify. `[C]` again, then `[V]`. If it keeps happening, ask the owner | S5 Step 4 |
| `[V]` right pane starts with `... driver=None verdict: under/stock (DSOV=1)` after a burn | That verdict describes the boot (a normal cold boot), not the unlock | Read the left-pane receipt and `fuseplan no-op check: OK` | S2 Step 7.3 |
| Stage 7 `WRONG CARD (rc=5, nothing programmed): check the physical card or load its snapshot in Stage 1 [R].` | The burn refused because the card is not the planned one | Check the physical card and the label before anything else | S4 Step 4 |
| Stage 7 lists `N cold verify entries owed (each needs [V] or a typed ABANDON)` | More than one owed verify (possibly an unlabeled legacy one) | Clear each one in turn; ask the owner about any `<unlabeled legacy>` entry | S8 Step 17 |
| `rows outside the plan changed`, more than one bad row, or a different die ID | Serious mismatch | **Stop.** Leave the card blocked. Ask the owner | S5 "When to stop" |
| `[REGISTERS AT TARGET; ENGINES NOT VERIFIED]`, `MEDIA TEST OWED (rc=7)` | Media groups: rows are at target, but engines are not proven | Owner runs the functional media tests, then `[K]` and types `MEDIA OK <card>` only if they pass | S7 Steps 12, 13 |
| `[PARTIAL; MEDIA ENGINES NOT VERIFIED]` (rc=8) | Part of a media plan landed | Same functional test; the remaining rows need a new extended pass (Stage 1 `[L]` the verified post-burn snapshot, then plan with a sweep) | S7 Step 12 |
| `[U]` refused after rc 7 or rc 8 | Expected; there is nothing for a Green resume to do | Nothing | S7 Step 12 |
| `burn verify --capture` or `clear-verify` refused before the cycle (exit 1) | The bench is still on the burned boot | Cold cycle first | S8 Step 13 |
| `clear-verify` still refused after the cycle | A real cold verify has not been tried yet | Run `./cimp burn verify --card <label> --capture` first. `clear-verify` is owner-only | S8 Step 13 |

## Owed gates and stuck states

`./cimp burnstate show` lists them on its `state:` line. While any is owed, hunts, arm-checks and burns refuse on every
profile that points at this bench.

| You see | What it means | What to do | See |
|---|---|---|---|
| `armed=<boot id>` | A burn or arm-check happened on this boot | `./cimp cycle` or Stage 7 `[C]` | S8 Step 17 |
| `verify_required=1`, or Stage 7 `COLD VERIFY OWED` | A burn ran (even a stopped one) | Cycle, then `burn verify --capture` or Stage 7 `[V]` (exit 0, 6, 7 or 8 clears it) | S8 Step 17 |
| `[SUSPECT] card=<card> card blocked (...)`, or `suspect=1`; hunts and burns refused | A burn faulted, or a verify was abandoned | Owner reviews the journal and the verify output, then Stage 7 `[S]` or `./cimp burnstate ack-suspect --card <card>` and types `SUSPECT`. If unsure the card is healthy, leave it blocked | S4 SUSPECT gate, S5 Step 6 |
| `replan_required=1`, red `REPLAN REQUIRED` | After `ABANDON`, the old plan and snapshot are retired | After `SUSPECT`: Stage 7 `[C]` (a new boot), then Stage 1 `[R]`, Stage 2 lock (`UPDATE`), Stage 3 `[S]` | S5 Steps 9 to 12 |
| `REPLAN REQUIRED: This read is on the same boot as the abandon. Run Stage 7 [C] cold cycle first, then Stage 1 [R].` | The read was on the same boot as the abandon | One more cold cycle first, then `[R]` | S5 Step 9 |
| Stage 7 step 2 shows `no verify owed (replan required -> Stage 1 [` (cut off) | Same as `replan_required` | Read the `NEXT:` line: `Replan required for card '<card>': Stage 1 [R] fresh cold capture ...` | S5 Step 6 |
| Red `[RETIRED SNAPSHOT] Snapshot retired/abandoned; press [R] for fresh cold capture.` with `REFUSED (RETIRED): <file>` | An abandoned snapshot. It stays retired forever, even if copied or renamed | Do not plan from it. Take a fresh `[R]` on a new boot | S5 Step 8 |
| `REFUSED: legacy replan_required with no recorded card label and no die_id ...` | An old abandon record from an earlier build | Owner: seat that card, fresh cold read on a new boot, then `./cimp burnstate bind-replan --card <label>` (typed `REPLAN <label>`); labeled entries first, unlabeled ones one at a time, oldest first | S8 Step 15 |
| `media_functional_owed=1` | A media verify returned 7 or 8 | Owner tests the engines, then `MEDIA OK <card>` via `[K]` or `./cimp burnstate ack-media --card <card>` | S7 Step 13 |
| After `MEDIA OK`: `[REGISTERS AT TARGET; MEDIA ACKNOWLEDGED (MEDIA OK <card>)]`, `NEXT: Media acknowledged ...` | The acknowledgement was recorded | Yellow pass complete: `[Q]`. After rc 8: Stage 1 `[L]` the verified post-burn snapshot for the remaining rows | S7 Step 13 |
| `partial_pending`; normal burns and arm-checks refused; `NEXT:` warns not to cold-boot | An owner-only partial-row repair did not finish | Owner decision only. Leave the bench held, keep the journal | S4 Step 10 |
| `[A]` refused: `REFUSED: bench is still armed; run Stage 7 [C] cold power cycle before abandoning verify.` | Abandon needs a cycled bench and a real verify attempt | `[C]`, then `[V]` first | S5 Step 2 |
| `REFUSED: confirmation did not match exact 'ABANDON <card>'; burnstate unchanged` | Typo in the abandon phrase | Nothing changed. Press `[A]` again and type it exactly, or Esc to back out | S5 Step 5 |
| `No suspect record active.` / `No media_functional_owed record active.` (exit 1) | Nothing owed | Nothing | S8 Step 15 |
| `[Q]` warns that the bench is armed or a verify is owed | Work is still owed | Type `QUIT` to leave anyway (lower case cancels). The owed work stays on disk; start again with `./cimp start --card <label>` and go to Stage 7 | S3 Step 12 |
| After a restart: `Earlier session (<card>): STOPPED CLEANLY / ABORTED (rc=2 ...)` | CiMP remembered the stopped burn | Stage 7 `[C]`, then `[V]`. The SM and next-row figures update only after `[V]` | S3 Step 12 |

## Locks and second sessions

| You see | What it means | What to do | See |
|---|---|---|---|
| `REFUSED: controller bench lock busy ...` (exit 1) | Another CiMP session on this controller is driving the bench. Your command did nothing | Find that session and let it finish | S4 Step 8 |
| `REFUSED: another burn is live in another session (pid N, tty ...): do not cycle, verify or ABANDON while it runs` | A burn is in progress in another terminal | Do **not** cycle, verify or abandon. Answer `GO` or `STOP` in that terminal and let it finish | S4 Step 8 |
| `bench burn lock busy (/run/lock/vfi-burn.lock held; rc=10)` or `bench Pico lock busy (... rc=11)`; CLI `REFUSED: bench lock busy` or `REFUSED: Pico lock busy` | Someone is running the burner or a Pico tool directly on the bench | Wait. Never cut power, cycle, kill a process or delete a lock file to free it. If you cannot find the other session, ask the owner | S4 Step 8 |
| Exit 74 or 75 | The Pico lock could not be opened, or is busy | Same as above | S8 exit codes |
| Exit 73 | A staged tool on the bench failed its SHA-256 check | **Stop.** The bench tools are not the reviewed ones. Ask the owner | S8 exit codes |

## Command line and agents

| You see | What it means | What to do | See |
|---|---|---|---|
| `unrecognized arguments: --capture` (exit 2) from `cimp plan` | `--capture` belongs to `burn verify` | Use `./cimp plan --snap` | S8 Step 3 |
| `REFUSED: --outdir ... is inside the git checkout ... and not gitignored` (or `--out`, or the snapshot path) | Snapshots and plans hold card-identifying data | Leave `--outdir` out (default: the private `~/.config/cimp/profiles/<p>/plans/`) or use a path outside the checkout | S8 Step 2 |
| Old snapshot or plan files in the top of the checkout | An older build saved them in the current folder | Move them into `~/.config/cimp/profiles/<p>/plans/`; never commit them | S8 Step 2 |
| `CORE_PIN_TAG import from .../cimp_burn.py failed, so the per-pin staging dir is unknown ...` (bootrun exit 4) | The runner could not work out where its reviewed tools are staged | Fix python3 or the checkout (or set `BENCH_STAGE_DIR`); never let it fall back to the shared folder | S9 A7 |
| `DRY RUN: nothing was run.` | `hunt run` without `--execute` | Add `--execute` when you mean it | S8 Step 6 |
| Hunter exit 4, `>>> GOLDILOCKS HELD` | Stopped on a hold (good) | Leave the bench alone; the next steps are human (Stage 5) | S8 Step 7, S9 A8 |
| `PLAN SHA FAILED (bench hash): stop`, `RUN: stopped: unknown outcome: bootrun exit 4`, hunter exit 3 | The bench has no copy of the reviewed plan (not synced) | Sync the approved plan (`--register --sync-bench`), then run again. If it *was* synced, the plan changed after review: full stop | S9 A7 |
| Hunter exit 2 | The hunter refused the plan (for example shoot-through without permission) | Fix the plan or ask the owner; never add `--shoot-through` unasked | S9 A6 |
| `watch --once` shows `HOLD` or `SHOOTING` when an agent takes over | A hunt is running or a hold is held | The agent stops and tells you | S9 A2 |
| A different hash in `burn check` | The plan changed since it was registered | Do not go on; plan again | S8 Step 4 |
| An agent asks you for a confirmation word so it can type it, or offers to type one | Against the rules | Say no. Type it yourself at your own terminal, or not at all | S9 Part 3 |

## Media sweep and the Yellow tier

| You see | What it means | What to do | See |
|---|---|---|---|
| A Yellow group refused: snapshot is not `--ext`, or Green is not at target | Yellow needs an extended snapshot of a Green-complete card | Stage 1 `[E]`; finish Green first | S7 Steps 3, 5 |
| `I RAN THE SWEEP` phrase refused (Mode A or Mode B) | Wrong phrase, or no real terminal; no file written | Run again at a real terminal and type it exactly | S7 Step 4 |
| Sweep file refused for a duplicate key, a byte-order mark, a non-integer number, or a missing `attestation_phrase` | The file is not a clean `ga100-media-sweep-v1` record | Write a new one with `media_sweep.py`; never edit it by hand | S7 Step 4 |
| `ENABLE ... SWEEP` prompt warns `the probe log is not on disk here, so it was NOT re-hashed` | A Mode A sweep whose log is not at its recorded path | Owner decision: put the log back, or go on knowing it was not re-checked | S7 Step 4 |
| `ENABLE` typed but nothing shows on screen | The local `ENABLE` read does not echo, on purpose | Type the exact line from your sweep record; a stray space aborts | S7 Step 11 |
| `probe log DIE_ID does not match snapshot die ID` | Log or snapshot is from a different card | Do not edit the log. Find the right files | S7 Step 4 |
| `--nvdec-mask ... disagrees with probe log` | Your mask does not match the `FAIL` lines | Re-read the log | S7 Step 4 |
| `media_sweep.py` refuses to overwrite `--out` | The file exists | Pick a new name rather than `--force` | S7 Step 4 |
| Stage 2 NVDEC opt-in cancelled after the mask prompt | The mask you typed does not match the sweep file | Check your sweep record; `Space` again | S7 Step 7 |
| Sweep file refused for another card or snapshot | It is tied to a different die or snapshot | Make a new sweep file against the snapshot you loaded | S7 Step 7 |
| Media tests fail after the burn | Engines not proven | Do **not** type `MEDIA OK`. Leave the record in place and get help | S7 Step 13 |

## 10 GB Software AIO and Diagnostics

10 GB safety state lives host-wide under operator-owned `0700` `/var/lib/cimp/` (`holds/`, `in_progress/`,
`pending_verify/`, `journals/`, `recovery/`, `taint/`, `pass1_receipts/`, `vbios_flash/`, `manual_exclusions/`), independent of `HOME`
and `--state-dir`. Never delete or hand-edit files under `/var/lib/cimp/`. Full details: [`docs/TEN_GB.md`](../TEN_GB.md).

| You see | What it means | What to do | See |
|---|---|---|---|
| `DO NOT COLD-BOOT` on `[C]` or `./cimp cycle`, or `ECID hold` / `burn-in-progress` marker active | A 10 GB RIR or OTP burn hit a readback mismatch, stray write, or interrupted mid-write | **Stop.** Do not cycle on your own. Inspect `/var/lib/cimp/journals/` and `./cimp 10g clear-hold --ecid <ECID>`. Only after the owner reviews the journal, run `./cimp 10g clear-hold --ecid <ECID> --reason "<why>" --yes-clear-hold` (typing `CLEAR HOLD <ECID>`). | S10 Part 2, TEN_GB |
| `unexpected` / `garbled` row refusal during `cimp 10g plan` or `burn` | An interrupted burn left a non-prefix row state compared against `/var/lib/cimp/recovery/` | Inspect the journal and dump. Clean ordered prefixes re-plan automatically; garbled rows stay refused unless the owner explicitly runs `./cimp 10g plan --ecid <ECID> --acknowledge-partial-recovery --recovery-reason "<why>"` (typing `RECOVER <ECID>`). | S10 Part 2, TEN_GB |
| Conflicting host-global vs workspace `pending_verify` gate on `verify-cold` | Two different `--state-dir` workspaces hold pending verification gates | Verify the host-global gate in its owning workspace **first** using the exact flag order printed (`--state-dir` BEFORE `verify-cold`): `./cimp 10g --state-dir <STATE_DIR> verify-cold --bdf <BDF> --plan <PLAN_JSON>`, then verify the workspace gate in its own workspace. | TEN_GB |
| `Pass-2 column burns refused` (no host-global Pass-1 receipt, or stale/wrong `subsys` / `GFW`) | Either Pass 1 was not cold-verified on this host (`machine_id`-bound), the card is not yet booted on signed HPE A100 VBIOS (`subsys=0x145F`, `GFW=0x000003FF`), or the saved intake predates the VBIOS flash | Cold-verify Pass 1 on this host, flash signed `92.00.90.00.08`, cold-cycle onto A100 VBIOS, run a fresh `cimp 10g intake --bdf <BDF>` (and `a100 inforom --match-img-ids --no-ecc --execute` after the cold cycle), then run `--pass 2`. If you moved the card to a new host or reinstalled the OS, copy `--state-dir` (or re-enter exclusions via `tpc-matrix`) and run a fresh `cimp 10g intake`; note that Pass-2 column burns are refused by design on a new host unless a matching host-global Pass-1 receipt exists on the current host. | TEN_GB |
| `mixed-direction` fuse plan refused | The requested plan tries to both enable and disable GPCs or FBPs in a single burn | Split into two boots: run `--disable-only`, burn, cold-cycle and `verify-cold`, then run `--pass 1` on the next boot so every interrupted prefix stays bootable. | TEN_GB |
| `cimp 10g intake` or `burn` refused due to volatile probe taint or live `EN_SW_OVERRIDE` / `IFF_SW_FUSING` | A `probe48g` run touched volatile registers on this boot | Perform a full cold power cycle so volatile overrides clear, then re-run `intake`. | TEN_GB |
| `a100 flash` refused on a multi-GPU host | Multiple GA100s are seated and `a100 flash` requires explicit opt-in and adapter index | Check `nvflashk --list`, confirm the adapter index matching your target BDF, and pass `--allow-multi-card --index <N>` for `a100 flash`. (`a100 inforom` resolves the adapter index automatically from `--bdf` and verifies any optional `--index <N>` against `--bdf`.) | TEN_GB |
| `nvflashk` fails with PCIe BAR / bridge error on a 10 GB card | Upstream PCIe bridge needs `MEM32`/`PREF64` check or Gen1 `LnkCtl2` clamp | Run `./cimp 10g a100 bridge --bdf <BDF> --repair --yes` (Stage 5 `[W]`, type `REPAIR`), flash, then `./cimp 10g a100 bridge --bdf <BDF> --restore-lnkctl2 --yes` (Stage 5 `[L]`, type `RESTORE`). | TEN_GB |
| Remote 10 GB SSH bench fails looking for `/opt/vfi/venv/bin/python` or non-root `sudo` | 10 GB benches do not require an 8 GB `/opt/vfi/venv`; CiMP never guesses another Python | Set `./cimp config --set bench_py=/usr/bin/python3` (and grant passwordless `sudo -n` if `bench_user` is not `root`). | TEN_GB |
| `cimp diag qualify` fails idle power on a freshly stressed warm GPU | Fixed per-model power limits do not apply thermal inflation | Pass `--idle-settle 600` on CLI (or set `diag_idle_settle_s` in your profile for the `./cimp start` TUIs) so CiMP waits for the card to cool below 50 C before measuring idle power. | TEN_GB |
| `cimp diag qualify` fails PCIe link generation on a Gen1/Gen2 riser bench | Default minimum link target is Gen3 x4 | Pass `--min-pcie-gen 1` / `--min-pcie-width 1` on CLI (or set `diag_min_pcie_gen` / `diag_min_pcie_width` in your profile for the `./cimp start` TUIs). | TEN_GB |
| `cimp diag sm-check --all` or `qualify` refuses numeric `CUDA_VISIBLE_DEVICES` | Numeric CUDA indices can disagree with `nvidia-smi` bus order | Set `CUDA_DEVICE_ORDER=PCI_BUS_ID` or pass explicit GPU UUIDs in `CUDA_VISIBLE_DEVICES`, or target one card directly with `--bdf <BDF>`. | TEN_GB |

## v2.2 Guards and Troubleshooting

| You see | What it means | What to do | See |
|---|---|---|---|
| Stage 1 `[R]`/`[E]` or `bootrun.sh` refuses snapshot/hunt with `RECONFIG_OVERRIDE` dirty or `/run/cimp-temp-driver-tainted.boot_id` | A `--temp-driver` memory (`cimp mem run`) or media (`cimp media test`) check loaded `nvidia.ko` on this boot, leaving GA100 `RECONFIG_OVERRIDE` dirty | Press `[7]` then `[C]` (`CYCLE`) to cold-boot the bench cleanly before taking another cold snapshot or starting a hunt. Any tainted capture is quarantined as `.dirty-post-driver`. | S10 Part 1, KI |
| `bench_mac` / `wol_mac` refused as cloned or locally administered, or `permaddr` mismatch | The bench NIC has a software-cloned MAC or uses a locally administered BMC USB / virtual MAC | Remove the software MAC override on at least one physical NIC, or configure the permanent hardware MAC (`ethtool -P <if>` / onboard port) in `bench_mac`. | S6 Step 2 |
| `cimp start` fails with unknown `TERM` or non-interactive SSH terminal | The terminal type is unsupported by curses or stdin is not a TTY | Run with `TERM=xterm-256color ./cimp start`, or pass `--summary` (`./cimp start --mode 10g --summary`) for a non-interactive read-only status summary. | TEN_GB |
| `HOST GUARD` trips briefly at boot on a bench with NVIDIA Container Toolkit | `nvidia-cdi-refresh.service` transiently loads `nvidia.ko` during boot | Add a glitch boot marker (e.g. `cmp_glitch_bench`) to GRUB and create `/etc/systemd/system/nvidia-cdi-refresh.service.d/glitch.conf` with `ConditionKernelCommandLine=!cmp_glitch_bench`, then `systemctl daemon-reload`. | GUIDE 1.5 |
| `--temp-driver` media/memtest refused (`kernel command line module_blacklist= blocks ...`), or manual `modprobe`/`insmod` fails with `Operation not permitted` | The bench booted with `module_blacklist=nvidia,...` on `/proc/cmdline`; the kernel hard-blocks `nvidia`/`nvidia_uvm` until reboot (even with `--ignore-install` or `insmod`). | Boot a GRUB entry that uses `modprobe.blacklist=nvidia,nvidia_uvm,nvidia_modeset,nvidia_drm,nouveau` instead (with `ConditionKernelCommandLine` gating off `nvidia-cdi-refresh`/`nvidia-persistenced`), or boot the normal NVIDIA driver entry. Note: `install nvidia /bin/false` or `/bin/true` in `/etc/modprobe.d/` is handled automatically by `--temp-driver` via `modprobe --ignore-install`. Cold-cycle after any driver test before a cold read or hunt. | GUIDE 1.5 |
| `cimp pico setup-host` fails on Ubuntu 24.04 with `No module named setuptools` | Older build ran `--no-build-isolation` before installing build prerequisites | Update CiMP (`./cimp update`): v2.2 installs `setuptools` and `wheel` into `/opt/vfi/venv` automatically. | PICO_FLASH |
| `OTP ECC fuse not active` or `die is ECC-locked` when flashing A100 VBIOS on a non-ECC 8 GB card | Explicit `--enable-ecc` (or an older Stage 7 `[F]` build) refuses enabling InfoROM `EEN` without hardware ECC fuses | Update CiMP (`./cimp update`): Stage 7 `[F]` runs `--auto-ecc` (keeps `EEN=OFF` on `(1,1)`-locked or non-ECC cards while flashing A100 VBIOS + syncing `IMG`), and Stage 7 `[T]`/`[D]` automatically apply `--allow-ecc-disabled` on non-ECC cards. If `--auto-ecc` ran before a post-burn cold cycle latched `OPT_ECC_EN=1`, cold-boot and run `cimp a100 patch-inforom --bdf <BDF> --backup-dir <dir> --nvflash <nvflash> --enable-ecc`. From CLI on non-ECC cards, omit `--enable-ecc` (or pass `--auto-ecc`), and pass `--allow-ecc-disabled` to `cimp a100 verify-live` / `cimp media test` / `cimp diag qualify`. | S10 Part 1 |

## Exit codes

| Command | Code | Meaning | Next |
|---|---|---|---|
| any | 0 | success | |
| any | 1 | refused or failed; nothing changed | read the reason |
| any | 2 | bad arguments | fix the command |
| `burn run` | 0 | all rows programmed (not yet proven) | cycle, verify |
| `burn run` | 1 | refused (boot used) | fix, cycle, new hold |
| `burn run` | 2 | stopped or cancelled | cycle, verify |
| `burn run` | 3 | fault | stop, copy journal, owner |
| `burn run` | 4 | not in the window | cycle, new hold |
| `burn run` | 5 | wrong card | stop, check the card |
| `burn verify` | 0 | COMPLETE | done |
| `burn verify` | 6 | PARTIAL, consistent | resume (S3) |
| `burn verify` | 7, 8 | media: registers at target, engines not verified | owner test, `MEDIA OK` |
| `burn verify` | 1, 3, 5 | did not verify | owner (S5) |
| `hunt run --execute` | 4 | stopped on a goldilocks hold | Stage 5 (human) |
| `hunt run --execute` | 3 | stopped (read the log line; a `bootrun exit 4` inside it is the boot's code) | report |
| `burn status` | 0 / 4 | window open / closed | |
| `arm-check`, `burn run`, `verify --capture`, `status` | 73 | staged tool failed its SHA-256 check | stop, owner |
| same | 74, 75 | Pico lock could not be opened, or busy | wait |
| menu bench-lock check | 10, 11 | bench burn lock or Pico lock held | wait |

## Backout

### What can be undone

| Thing | How to undo it |
|---|---|
| A profile setting | `./cimp --profile <p> config --set KEY=VALUE`, `--unset KEY`, or rerun `./cimp config`. Identity keys are refused while the bench lock is held. |
| A plan before any `GO` | Plan again from Stage 1 or Stage 2. Locking a new plan backs up the older plan file. |
| A hunt | Press `P` in Stage 4, or `touch <log dir>/STOP` for a command-line hunt. Hunting never burns. Never kill a hunt mid-boot. |
| A held window | It disappears on the next cold cycle. `DISCARD HOLD` throws it away on purpose. |
| A burn before the first `GO` | Anything other than `BURN <n>` at the burn prompt aborts. A cold cycle and verify are still owed (exit 6, 0 rows). |
| An armed bench | A cold cycle (`CYCLE`) clears it. |
| An owed verify | A cold verify clears it. If it can never pass, the owner can `ABANDON` it (which leaves a suspect record and a replan). |
| A missing or damaged bench anchor | Owner `REANCHOR <profile>`; everything owed is kept. A replaced NIC: owner `REPLACE NICS <profile>`. |
| A second profile on one bench | Clear its identity with `./cimp --profile <unwanted> config --unset bench_mac --unset wol_mac --unset bench_id`. |
| A wrong `ipmi_host` | `./cimp --profile <p> config --set ipmi_host=<address>`; this forgets the recorded BMC MAC, which the next verified cold cycle records again. |
| A changed bench address | `./cimp config --find-bench`, or set `bench_host`. |

### What cannot be undone

- **Burned fuse rows (8 GB and 10 GB).** Every confirmed RIR, FF, or column OTP write is permanent, whatever CiMP, the profile, or the state files say.
- **A half-written row after a cold boot.** The cold boot makes the partial record permanent.
- **A retired snapshot or plan.** After `ABANDON` it stays retired forever; that is on purpose, because the card's rows
  changed.
- **Journal entries and `/var/lib/cimp/` safety records.** Never edit, truncate, or delete burnstate files, `/var/lib/cimp/*`, or append-only journals to bypass a gate.

### Going back to a previous CiMP release safely

Only do this with the owner's agreement, and only on an idle bench.

1. **Finish or record owed work first, with the release you are on.** `./cimp burnstate show` must show
   `armed=none` and every count `0`, and no hold may be held. An older release may not understand a gate a newer one
   recorded, and switching versions to get past a gate is exactly what the gates exist to stop. If anything is owed,
   finish it (cycle, verify, owner acknowledgements) before you switch. Finish a card on one build. Running an older
   build on state this release wrote is **unsupported**: its cold cycle can record a corrupt `verify_required` entry
   and bring back legacy `ep-*` mirror files (this release's `burnstate show` then prints a `WARNING`), and older
   builds have no live-temperature gate, so never use `watch --live-temp` or Stage 1 `[O]` with them after an
   arm-check or burn until `[C]` and `[V]` are recorded.
2. **Back up, never delete.** Copy the whole `~/.config/cimp` folder to a dated backup (`cp -a ~/.config/cimp
   ~/cimp-backup-<date>`), and copy the bench's burn journals (`/opt/vfi/vfi-burns/`) and plan copies
   (`/opt/vfi/plans/`) to the controller. Do not delete, move or edit `bench-burnstate.json`, the `bench-state`
   files, `anchor-cache.json`, the journals or any `*.lock` file.
3. **Install the old release beside the new one,** in its own folder (a separate checkout of the release tag or a
   separate archive), not on top of it. Run `./cimp` from that folder. Keep using the same `~/.config/cimp`; do not
   point `CIMP_CONFIG`, `CIMP_BENCH_STATE_DIR` or `XDG_CONFIG_HOME` somewhere else, because that does not reset the
   bench and only hides history from you.
4. **Check it reads the state the same way.** Run `./cimp config --test` and `./cimp burnstate show` with the old
   release. If it errors, or shows different gates than the new release did, stop and go back to the new release.
5. **Re-plan with the release you are now using.** Take a fresh Stage 1 `[R]`, lock and sync in Stages 2 and 3, so the
   plan, its checksums and the bench copy come from one release. Stage 5 checks the bench tools against that
   release's pinned checksums. Do not burn a plan made by a different release unless the owner says so.
6. **To return to the newer release,** follow the same steps the other way.
