# CiMP quick start: your first Green card

The shortest safe path from a fresh install to a Green card (more SMs, 80 GB, PCIe Gen4) proven on a cold boot. Each
step links to the full explanation in [WALKTHROUGH.md](WALKTHROUGH.md). If anything on screen differs from what is
described here, stop and look it up in [RECOVERY.md](RECOVERY.md).

> **Before you start.** Fuses are permanent: every `GO <row>` burns one row forever. Only you, the human at the
> keyboard, type confirmation words; never a script, never an agent. One profile per bench. When unsure, press Esc
> (or Enter on an empty line), leave the bench as it is, and ask the bench owner. Full rules:
> [Read this first](WALKTHROUGH.md#read-this-first).

## 1. Set up (once per bench)

Full detail: [Section 1](WALKTHROUGH.md#s1).

1. Check the bench: Secure Boot off, `pci=noaer`, card bound to `pci-stub`, `nvidia` and `nouveau` blacklisted, Pico
   plugged in, bench tools in `/opt/vfi`. Write down the bench IP, the MAC of its **built-in** network port, and the
   Pico's `/dev/serial/by-id/...` name. The MAC must be globally administered (first octet without bit `0x02`, so
   not `02:...`, `x2:`, `x6:`, `xa:`, `xe:`): CiMP refuses BMC USB, virtual and randomized interfaces.
2. From the release folder, make your profile and answer every question:
   ```sh
   ./cimp config
   ```
   `bench_mac` is required (for example `00:00:5e:00:53:a1`; use your bench's own). On a first card, press Enter at
   the `gpc` and `smc` questions: the first Stage 1 cold read fills them in when you lock the Stage 2 plan, and
   until then `./cimp config` prints `note: card card1 has no gpc/smc yet` (expected). With more than one profile,
   every command takes `--profile <name>` right after `./cimp` (`./cimp --profile bench1 config --test`).
3. Enroll the bench's ssh host key after checking its fingerprint on the bench's own screen
   ([Section 1, Step 3a](WALKTHROUGH.md#s1)).
4. Run the preflight checks. You want `all checks passed`, including `PASS bench identity matches profile`.
   `SKIP log dir readable` and `SKIP card values from first read` are normal on a first run. A `FAIL no
   nvidia/nouveau driver on bench` means **stop** and fix the bench boot first; a `FAIL` on either bench identity
   line means `bench_mac` is wrong ([Section 1, "If the MAC is wrong"](WALKTHROUGH.md#s1)).
   ```sh
   ./cimp config --test
   ```
5. Pin the bench identity. Check the host, MAC and path on screen, then type `INIT BENCH bench-a` yourself:
   ```sh
   ./cimp config --set bench_id=bench-a --init-bench-id
   ```
6. Confirm a real bench command passes the identity gate (read-only; `window: closed` is normal here), and that
   nothing is owed. There is no separate PASS line: if `burn status` reaches `window: closed` with no `REFUSED`
   line about the bench identity or a MAC, the identity check passed.
   ```sh
   ./cimp burn status --card card1
   ./cimp burnstate show
   ```
   The `state:` line must show `armed=none` and every count `0`.

## 2. Burn the card (the seven console stages)

Full detail: [Section 2](WALKTHROUGH.md#s2). Use a terminal of at least 120 x 40.

```sh
./cimp start --card card1
```

| Stage | Press | You type | You should see |
|---|---|---|---|
| 1 Welcome | `T` | | `Bench checks: ALL PASS` |
| | `R`, then `Enter` | | `LOADED: card1-cold-...json`, `SM 70 -> 126`, `64 GB -> 80 GB` |
| 2 Fuses | check, then `Enter` | | Three core groups `[x]`, all opt-in groups `[ ]`, `PLAN READY`, and Red opt-in fuses locked until `[R]` is pressed after Green completes |
| 3 Brief | read, `S`, then `Enter` | | Every invariant `PASS`, then `Bench plan synced & SHA verified` |
| 4 Auto-Hunt | `1` (or `3`), `G` | `HUNT` | `RUNNER: RUNNING`, `STARTING (waiting for the first runner log)`; wait for `GOLDILOCKS HELD` (it moves to Stage 5 by itself) |
| 5 Hold Gate | read the brief, `C`, then `B` | | Four `[PASS]` lines, then `CONFIRMED` and `READY` |
| 6 Burn | `B` | `BURN <n>`, then `GO <row>` for each row | `programmed ..., read back OK` per row, then `BURN COMPLETE (rc=0)`; `Enter` opens Stage 7 |
| 7 Verify | `C` | `CYCLE` | `COLD CYCLE VERIFIED: boot_id changed` |
| | `V` | | `[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!` and `fuseplan no-op check: OK` |
| | `Q` | | CiMP exits |

Rules for the stages:

- **Stage 2:** if CiMP asks you to type `UPDATE` on a first card, press Esc and check which card is in the bench.
- **Stage 2:** on a first card whose `gpc` / `smc` were left empty, the lock fills them without asking.
- **Stage 4:** keys `1`..`6` pick a hunt mode (`1` Adaptive Turbo with `[A]` SubMode, `2` Slow Single-Dip, `3`
  Community Train, `4` Init-Phase Scan, `5` Push3 Overlap, `6` Watch Active Run). Trust the `RUNNER:` line. For a
  few seconds the screen says `STARTING` and `(hunt running; waiting for the first shot)`; do **not** press `G` again.
  To stop a hunt, press `P`. Hunting never burns.
- **Stage 5:** do **not** press `A` (ArmCheck). It uses up the held window.
- **Stage 6:** `[B]` burns row by row (`BURN <n>`, then `GO <row>` using the row number printed on screen, not 1, 2,
  3; a typo just asks again; type `STOP` or Ctrl-C between rows to stop cleanly, then go straight to Stage 7). For
  Green Core plans only, `[A]` BurnAll runs all rows continuously after typed `BURN ALL` and one `BURN <n>` (never
  available for Yellow/Red/column writes). The burner's last line names `vfi_snap.py` and `vfi_burn.py verify`: Stage
  7 runs those for you.
- **Stage 7:** never press Ctrl-C while the bench is power cycling. Always `[C]` before `[V]`. After `COMPLETE`,
  ignore the `[U]UsePartial->2` key.
- **Stars** on the stage tabs only mean "visited and finished once"; `5:Hold Gate` never gets one. Follow the `NEXT:`
  line.

## 3. Confirm nothing is owed

```sh
./cimp burnstate show | head -3
```

`armed=none` and every count `0`: the bench is free for the next card.

## Stop and ask the owner if

- any preflight check fails, especially the `nvidia/nouveau` driver check or a bench identity line (`SKIP log dir
  readable` and `SKIP card values from first read` are normal);
- a refusal mentions the bench identity, a MAC, or another profile ([Section 6](WALKTHROUGH.md#s6));
- the burn ends with anything other than `rc=0` or a clean `STOP` (`rc=2`) ([Section 4](WALKTHROUGH.md#s4)): after
  a fault, do not cycle on your own; copy the journal named on the burn's last line and call the owner;
- `[V]` says anything other than `COMPLETE` or `PARTIAL` ([Section 5](WALKTHROUGH.md#s5));
- you see "Do NOT cold-boot", or a refusal that says a row "may have half-taken", anywhere: touch nothing, keep the
  window open ([Section 4, Step 10](WALKTHROUGH.md#s4));
- a refusal names another profile (`one profile per physical bench`): do not make or pin a second profile; run the
  `--unset` command it prints only if the owner agrees ([Section 6, Step 4](WALKTHROUGH.md#s6));
- the screen asks you for `ABANDON`, `SUSPECT`, `REBIND`, `REANCHOR`, `REPLACE NICS`, `MEDIA OK` or any word you
  did not expect.

`[V]` said `PARTIAL N of M`? That is normal after a stop: follow [Section 3](WALKTHROUGH.md#s3) (`[U]`, Stage 3 `[S]`,
a new hunt, then burn the rest). `[V]` said `NOTHING PROGRAMMED (verified on cold boot)`? Nothing landed: press `4`,
then `G` for a fresh hold with the same plan.

Next steps: after Green Core is cold-verified, Yellow opt-in (`sys_pipe`, `nvdec`, `nvjpg_ofa`) and Red native A100
conversion groups run as a separate post-Green pass ([Section 7](WALKTHROUGH.md#s7), [`docs/CIMP.md`](../CIMP.md)).
To run the same flow from the command line, see [Section 8](WALKTHROUGH.md#s8); to let an agent do the hunting, see
[Section 9](WALKTHROUGH.md#s9).

Other useful CiMP commands (`./cimp --help` and [`docs/CIMP.md`](../CIMP.md)):
- `./cimp pico status` / `./cimp pico flash`: verify and flash fresh RP2350 Pico 2 firmware (also Stage 1/4 `[U]`).
- `./cimp mem run` / `./cimp mem topo`: SHA-256-pinned `memtest_vulkan` v0.5.0 runner + IFTTT loop and 6-stack HBM2e topology decoder (also Stage 2/7 `[M]`).
- `./cimp media test`: in-app NVDEC, NVJPG, OFA, and HBM2e ECC hardware verification (also Stage 7 `[T]`).
- `./cimp a100`, `./cimp observe`, `./cimp support-bundle`: A100 conversion tools, reboot observer, and redacted support bundle.
