# Allspark: the complete CMP 170HX to A100 unlock guide

> **Community compilation (2026-11-18 to 2026-12-14):** Assembled from the community's published, read-back-verified
> research, with thanks to everyone involved who helped make this happen. Unmodified community Markdown copy.
> Companion bench notes, screenshots, and multi-card logs live on the
> [Allspark page on cmp.wiki](https://cmp.wiki/wiki/Allspark:_CMP_170HX_to_A100_unlock_guide).

Allspark is the single, self-contained reference for converting an NVIDIA CMP 170HX mining card into a
full A100: how the lock works, how to open the fuse-write gate (by RIR on the 10GB SKU or by voltage
glitch on the 8GB SKU), the exact BAR0 fuse-write mechanics, the ordered burn of every feature, the
A100 VBIOS flash, and the driver-side enablement of ECC, MIG, vGPU, SR-IOV, power states, and
overclock. It brings together work the community learned in pieces, across months of chat, and
reconciles it into one process. Where a point is still contested, this guide says so and gives both
readings.

Built 2026-11-18, extended 2026-11-19 with the in-window glitch result, the fuseless-fuse region map,
the RIR two-layout write discipline, and the brick-recovery method, extended 2026-11-20 with the
Goldilocks confirm registers and pre-burn re-sense, the card-dependence of re-glitching, the memory
clock after the A100 rebrand, and the NVLink refclk and solder-bridge options, and extended 2026-12-14
with the 43-card campaign model (FF-population voltage window, timing by overlap), the silicon-lottery
distribution now backed by a 6,000-card population scan, the separated SR-IOV (D19) and MSI-X
(full MAGIC_D) burns, and a Part 8 expansion of glitch-and-burn problems and fixes mined from the glitch
channel: host-race driver failures, the InfoROM no-programmer graft, platform-and-temperature glitch
yield, the signed-VBIOS memclk route, and the QUADRO, card-wake and ReBAR-during-burn findings. The same
pass added the MP2888B VRM write-protect unlock and the FF-routed campaign as the recommended glitch
default (Part 2a), the force-Gen1-for-the-flash step and the stay-on-CMP-VBIOS versus A100-flash choice
(Part 5), pre-driver HBM voltage and CL=46 timing tuning (Part 6), and board-level recovery (the
campaign-exit VRM restore and the power-on-sequencing repair, Part 8). Add later findings with their own
date so the record stays current.

This document modifies hardware permanently, voids any warranty, and may be unlawful to apply to
hardware you do not own or to misrepresent a modified card as a genuine product. It is provided for
research and education, as-is, with no warranty. You are responsible for your own hardware and for how
you use a modified card. A rebranded card is for driver compatibility on your own systems, not for
resale or passing off as a genuine A100. Secret and key material from the firmware leak (signing keys,
debug keys, license-server spoofing) is deliberately left out; this is the process, not a key dump. The
MP2888B VRM write-protect password is included (Part 2a), because it is a power-controller unlock for a
board you own, already published in the open glitch tools linked here, and the dip cannot be tuned
without it.

## What you get

A fully unlocked card gains, in one pass: the full SM count (up to 128, from a floor-swept 70 to 74),
full 64 or 80 GB HBM, PCIe Gen3 and Gen4, NVLink, full-rate FP64 and int8 tensor, DRAM and SRAM ECC,
MIG, vGPU, hardware SR-IOV (with the A100 rebrand), NVDEC/NVJPG/OFA, OpenGL, P2P, the A100 device
identity and VBIOS, and unlocked power states, VF curve, TDP and overclocking.

## The workflow for high success

Most bricks are a step done out of order or skipped, not bad luck. This is the order that works; the
rest of the guide is the detail behind each step.

1. Set up the host and detach the driver (next section). Nothing below is safe with the stock driver
   attached.
2. Dump the full fuse array and BAR0 before you touch anything. This is your recovery reference and
   your floorsweep source. Almost every unrecoverable brick is a card that had no clean pre-dump.
3. Derive this card's plan from its own fuses: the floorsweep (Part 4a) and the complete record set you
   intend to burn (Part 4). Never carry another card's values over.
4. Open the gate once: RIR on a 10GB card, one clean voltage glitch on an 8GB card (Part 2 and 2a).
5. Arm the gate, then SW-IFF test the entire plan (Part 3). SW-IFF is volatile and free; prove every
   value behaves before any permanent write.
6. Burn the whole plan in this one session (Part 4). This is the safe default because a permanent burn
   locks some cards out of re-glitching, but it is card-dependent, not universal (Part 2a): other
   operators re-enter Goldilocks freely after burns, and a `GFW_BOOT = 0x1` reading alone does not block
   a re-glitch. Plan for the worst case and do not count on a second glitch.
7. Dump and read back the post-burn state, then full cold power cycle (PSU off and unplugged, not an OS
   reboot).
8. If you want the A100 identity, flash the matching A100 VBIOS immediately (Part 5), forcing the slot to
   PCIe Gen1 in the BIOS first. A burned A100 DEVID will not POST on the old CMP VBIOS, and the CMP VBIOS
   trains only Gen1, so a card left at Gen3/4 may not enumerate to be flashed; that is expected and
   recoverable, not a brick. Flashing is optional: for peak HBM bandwidth you may keep the stock 170HX
   VBIOS instead (Part 5 weighs the choice).
9. Enable and verify the driver-side features (Part 6 and 7).

A note on LLM assistants. Much of this community derives per-card values and writes the burn scripts
with an LLM assistant. A weak or low-effort model produces a wrong floorsweep and a dead card. If you
use one, run a top model at maximum effort, feed it only a fresh dump of the card in front of you,
never let it carry another card's values across, and SW-IFF-test everything it gives you before you
burn. The model is a calculator, not an authority.

## Where most cards die

Ranked by how often it bites, from the community's brick record. Each has its fix later in the guide.

| Failure | Signature | Fix |
|---|---|---|
| Glitch grind | days of attempts, never arms | FF-routed adaptive campaign (Part 2a) |
| GFW wedge | `GFW_BOOT=0x1`, no driver | revert the bad burn vs the pre-dump (Part 8); 0x1 alone is not always a wedge |
| Re-glitch lockout | stuck after one burn (card-dependent) | burn the whole plan in one session (Part 2a) |
| Two-layout write | instant brick on first write | decode under both layouts first (Part 3) |
| Row out of window | FF write rejected | start after the factory records (Part 4) |
| Warm state | works on one host, not this one | full cold unplug, driver detached (Setup) |
| No ECC counters | `nvidia-smi` blank | InfoROM graft (Part 6) |

## Setup and hygiene

Do this before any gate work. Half the "it will not work" reports are a setup miss.

- **Detach the driver, do not just unbind it.** Blacklist `nvidia` and `nouveau` in `/etc/modprobe.d`
  and cold reboot, or stop everything using the GPU and `rmmod nvidia_uvm nvidia_drm nvidia_modeset
  nvidia` until `lsmod | grep nvidia` is empty. The driver takes control of the VRM and the fuse path;
  with it loaded your glitch and your flash fight it.
- **Kernel command line.** `iomem=relaxed` so BAR0 can be mapped raw. Add `intel_iommu=on iommu=pt` (or
  the AMD equivalent) if you will do SR-IOV.
- **Host BIOS: Above-4G Decoding and Resizable BAR are mandatory** for the A100 identity. Without large
  or 64-bit BAR support the machine hangs in BIOS at POST and will not boot. A cheap board without it
  will trap the card; most server boards are fine. On some boards ReBAR interferes with the fuse burn
  itself, so you may need it off for the burn and back on (with Above-4G) for the A100 POST (Part 8).
- **Flash one card at a time.** `nvflashk` device selection by BDF is fiddly; a single card in the
  machine removes the ambiguity.
- **Dump first.** Save a full fuse-array and BAR0 dump before the gate is open, and again after the
  burn. The pre-dump is the only thing that makes a bad burn recoverable, and it is your floorsweep
  source. Read is safe; only writes are irreversible.
- **Wake the card from PCIe power-save before you touch it.** These cards drop into a runtime suspend
  that makes BAR0 reads return garbage or the card vanish from `lspci`. Force it on first:
  `echo on | sudo tee /sys/bus/pci/devices/0000:01:00.0/power/control` (use your card's BDF). If the card
  still will not enumerate after a boot, forcing the link to PCIe Gen1 can bring it up.

## Part 1: how the lock works

The 170HX is the same GA100 die as the A100 with features fused and firmware-locked for the mining SKU.
Four fuse mechanisms matter:

- **OTP rows.** 512 rows of 32 fuse bits, burn 0 to 1 only. Row meaning is per-die, mapped by a
  chain and offset scheme.
- **RIR (Repair Information Record).** 16 shadow records, each rewrites one fuse bit by absolute
  address. Usable on the 10GB SKU; factory-poisoned (all 16 burned) on the 8GB SKU, which is why the
  8GB SKU needs the glitch.
- **FF (fuseless fuse).** Instructions in spare rows, last write wins per `(chain, offset)`, format
  `data16 << 16 | offset10 << 6 | chain5`. This is the permanent unlock path for anything fuseless.
- **Column fuses.** The first 90 or so fuse slots, mapped directly to the OPT shadow bits. An FF record
  cannot touch these; they are enable/disable pairs with a value bit and an undo bit, and setting the
  undo bit (0 to 1, legal) forces the option back to 0. ECC, the row remapper, FP64, and TTU are column
  fuses.

Volatile alternatives exist for testing: an IFF record edits a fuse value for the current boot only,
and a plain host override write to the feature-override block (how cmpunlocker gives compute and memory
today) is lost on reset.

The gate that governs all fuse writing, bottom to top:

```
DISABLE_SW_OVERRIDE = 0   ->   EN_SW_OVERRIDE = 1   ->   SECURED_BURN_FEATURE_ENABLE = 0   ->   FF/column burns land
```

`DISABLE_SW_OVERRIDE` (DSOV) is a datapath gate, not a privilege gate, and it is uniquely not restored
by a fuse resense, which is why both the RIR clear and the glitch persist until a power cycle.

Register quick-reference for this guide:

```
0x00820000  FUSECTRL        controller; CMD in low bits (CMD_READ = 1, CMD_WRITE = 2, CMD_SENSE_CTRL = 3), state [20:16], IDLE = 4
0x00820004  FUSEADDR        target row / slot; under RWL=1 taken mod 8
0x00820008  FUSERDATA       read data (read-only)
0x0082000C  FUSEWDATA       write data (write-only); value written is wanted & ~current (a delta)
0x00820040  EN_SW_OVERRIDE  arms software override
0x00820050  IFF_RECORD      IFF window: start = v & 0x1FF, last = (v>>16) & 0x1FF; factory 0x01FB01E8
0x00820060  DEBUGCTRL       bit 1 = RWL (RIR macro select); read 0 before any FF burn
0x00820070  CRC_STATUS      0x55 when fuses parsed cleanly
0x00820078  OPT_EN_PROGRAM  must read 1 to program
0x0082007C  OPT_DIS_PROGRAM must read 0 to program
0x00820084  DSOV status     the gate; 0 = open
0x00820088  IFF_SW_FUSING   set to 1 to apply an IFF record
0x00118234  GFW_BOOT        GSP boot progress: 0x3FF = POSTed clean; 0x1 = a failed secure-boot step, not proof of an un-POSTed or unglitchable card (contested, Part 8)
0x008200F4  FUSEWDATA_PLM   write-data privilege; 0xFFFFFFFF when the data path is open (0xFFFFFF8F when still gated)
0x008200FC  PRIV_MASK       general privilege mask; 0xFFFFFFFF when open (the SBFE PLM lives here too)
0x00821108  SECURED_BURN_FEATURE_ENABLE   bit 30, PLM 0x008200FC; clear to let FF rows take bits; a re-sense re-latches it (Part 2)
0x0082048C  OPT_SECURE_FUSE_WDATA_WR_SECURE  clear so FUSEWDATA writes land
0x008204D8  OPT_PCIE_DEVIDA   SKU id fuse (0x2082 10GB, 0x20c2 8GB); A100 DEVID to burn is set by the VBIOS (Part 4)
0x00820394  OPT_PCIE_LANE_DISABLE     disabled PCIe lanes (0 = none)
0x008205E4  OPT_PCIE_LANE_DEFECTIVE   silicon-defective lanes (0 = none); caps cannot fix these
0x00823824  FEAT_OVR_ROW_REMAP  value 3 is the row-remapper enable but kills the card unless it rides the final Booter geometry op (Part 8)
0x00823808  FEAT_OVR_QUADRO     do not force the full 0xffffffff mask (booter 0x29, see Part 8)
```

## Part 2: open the fuse-write gate

The goal of this part is `DSOV = 0` with the override armed and the burn gate down. Pick the path for
your SKU.

**10GB SKU: clear DSOV with two RIR records.** The RIR macro has free slots (10GB cards have all 16
free). Select it with `DEBUGCTRL` bit 1 (RWL) set, then write the two records that force the PRI and
RED copies of `DISABLE_SW_OVERRIDE` (row 0 bit 5 and row 1 bit 5) to 0. Read the RIR two-layout hazard
in Part 3 before writing anything with RWL set.

```
slot 464  FUSEWDATA 0x00150000   DISABLE_SW_OVERRIDE (PRI)  row 0 bit 5 -> 0
slot 465  FUSEWDATA 0x00950000   DISABLE_SW_OVERRIDE (RED)  row 1 bit 5 -> 0
```

**8GB SKU: clear DSOV with a voltage glitch.** The RIR macro is factory-poisoned, so RIR is closed.
Voltage-glitch the NVVDD rail (driven by the on-board MP2888B VRM) during the reset window to corrupt
the devinit fuse-sense so DSOV latches 0. See Part 2a.

**Then, for both paths, arm the gate:**

1. `reg w 0x820040 1` to set `EN_SW_OVERRIDE = 1` (host-writable once DSOV is 0).
2. Clear `OPT_SECURED_BURN_FEATURE_ENABLE` (`0x821108`, bit 30) to 0 under the override. While it reads
   1, FF rows will not take bits.
3. Clear the write-secure fuses that gate the data path, for example
   `OPT_SECURE_FUSE_WDATA_WR_SECURE 0x0082048C`, so `FUSEWDATA` writes land.
4. Confirm `OPT_EN_PROGRAM 0x820078 = 1` and `OPT_DIS_PROGRAM 0x82007C = 0`. The glitch can clear
   `EN_PROGRAM`; restore it if needed.
5. Verify the armed state over BAR0. The community calls this state Goldilocks; it is the same thing
   this guide means by armed:

```
reg r 0x820000   # FUSECTRL        = 0xE0040000  (idle, no BADF canary)
reg r 0x820084   # DSOV            = 0x00000000  (gate open)
reg r 0x820070   # CRC_STATUS      = 0x00000055  (fuses parsed cleanly)
reg r 0x8200FC   # PRIV_MASK       = 0xFFFFFFFF  (general privilege open)
reg r 0x820040   # EN_SW_OVERRIDE  = 0x00000001  (override armed)
reg r 0x8200F4   # FUSEWDATA_PLM   = 0xFFFFFFFF  (data path open; 0xFFFFFF8F means step 3 did not land)
```

**Re-sense before burning (what the community burn planners do).** After reaching the armed state, a
re-sense reloads the fuse defaults into the shadow so the burn starts from a clean, known base:
`reg w 0x820000 3` (`CMD_SENSE_CTRL`), then re-read `FUSECTRL` for `0xE0040000` idle with no canary. A
re-sense asserts `EN_PROGRAM` (GPIO 19) and re-latches `OPT_SECURED_BURN_FEATURE_ENABLE` to its fused
value, so clear SBFE (step 2) after the re-sense, not before, or the gate closes again under you.
Re-confirm `EN_PROGRAM 0x820078 = 1` and `DIS_PROGRAM 0x82007C = 0` once more before the first write.

**Emerging finding (2026-11-19), unconfirmed: SBFE may be the real target, not DSOV.** One operator
reports flipping `SECURED_BURN_FEATURE_ENABLE` directly with the glitch, without clearing DSOV, and
still burning FF records. Both bits live on row 0. It is a single report; treat the DSOV path above as
the known-good one and SBFE-direct as a lead to watch.

## Part 2a: the voltage glitch (8GB SKU)

The glitch forces the fuse gate open without RIR. It is the only entry on the 8GB SKU. Software-only
glitching has been tried and is considered hopeless by the people who tried it; plan on a hardware rig.

**What it does.** During the card's reset or devinit window, disrupt NVVDD into a short dip, timed
against PERST (PEX_RST), over the MP2888B PMBus interface. The fault corrupts the fuse-sense so the
gate resolves open. The state holds until the next full power cycle.

**Wire three taps.** I2C SDA and SCL at the test points next to the MP2888B, the PERST (PEX reset)
line, and an NVVDD sense point. Keep the I2C leads short. The reference rigs are a Raspberry Pi Pico 2
or an RP2040 running the open glitch firmware (Software and references at the end). On an A30X-based
card the BlueField-2 I2C can drive the glitch instead of an external rig.

**First measured single-pulse result (2026-11-19).** The recommended default is the FF-routed adaptive
campaign (the 43-card model further down); this earlier single-card campaign is the first measurement of
why it works, and a valid starting point for a single-pulse card. It pinned two rules, both
counter-intuitive and both specific to a single pulse:

- **With one pulse, the arming dip fires in-window, after PERST release**, not before it. A single dip at
  roughly +50 us after PEX_RST release arms the gate; a single dip at -60 to -80 us before release flips
  fuses but never lands the armed, usable state, and at or past about +100 us nothing faults. This is a
  single-pulse rule: a 3-pulse train commanded at `t_dip -60` still arms, because one of its pulses aliases
  onto the same instant (the 43-card model below).
- **One clean low pulse arms it; overlap matters more than pulse count.** On this card a lone pulse in
  the window armed, while the multi-pulse and triple-dip shapes it tried only near-missed. The larger
  43-card study resolves this: what arms the gate is one low pulse that overlaps the critical fuse-sense
  instant at reset release, so a 3-pulse adaptive train arms too, as long as its nearest pulse blankets
  that instant. Deliver one clean overlap, by whichever shape, and do not stack aggressive dips.

A representative armed profile (the `ga100vfi` host client, Pico 2):

```
v_dip (commanded)   365    PMBus VOUT code, a slew target, NOT the actual rail depth
t_dip               +50    us AFTER PEX_RST release (in-window)
pw                  196     single pulse width in us (196 to 204 all armed)
pulses              1       single pulse here; a 3-pulse adaptive train also arms (43-card model below)
v_restore           750     restore command level
t_restore           -20     restore issued 20 us before window close
target              MP2888B at I2C 0x25, VOUT_COMMAND on NVVDD
```

**Commanded voltage is not rail voltage.** The `v_dip` code is a nominal slew target; the rail sags
slower and shallower than commanded, because the VRM is slew-rate limited. Scope captures on one rig
read a commanded 306 code as roughly 598 mV mean, 65 mV minimum, over an 811 us sag. So do not chase an
exact millivolt number from someone else's rig; command a code, watch the result.

**Rail authority.** If the VRM holds near its previous voltage and the dip never lands, the MP2888B must
be unlocked and its loop control set for a clean 1:1 `VOUT_COMMAND` slope, and both the requested-voltage
and minimum-voltage VID registers overwritten to drop below about 700 mV. The unlock and the fast slew
profile below are cross-checked against two independent glitch tools (`ga100vfi` and the glitch-loop
gist). All writes are to the MP2888B at I2C address `0x25` over PMBus; restore the stock values when done.

```
write16  0xF2 = 0x7C25     MFR password: unlocks write access
read8    0x7E -> bit 0x08   CML reads 1 (MATCH) once unlocked
write8   0x13 = 0x00        clear WRITE_PROTECT
write16  0x30 = 0xCE04      MFR_DC_LOOP_CTRL: clean 1:1 VOUT_COMMAND slope   (stock 0xCE64)
write16  0xBA = 0x0001      fast slew / loop profile for a deep, clean dip   (stock 0x0019)
write16  0xB9 = 0x0001                                                        (stock 0x0032)
write16  0x31 = 0x0002                                                        (stock 0x0072)
write16  0x32 = 0x0F81                                                        (stock 0x7F81)
write16  0x45 = 0x7218                                                        (stock 0x7018)
write16  0x46 = 0x1229      config id: stops devinit re-locking the VRM
```

The `0x7C25` password is the MP2888B vendor write-protect key; it unlocks voltage control on a card you
own and is the same value the open glitch tools write. It is not a firmware signing or license key.

**The armed signature is all three at once:** `DSOV = 0` and `CRC_STATUS = 0x55` and the privilege mask
fully open (`0xffffffff`). A two-field match (DSOV cleared but privilege closed, mask `0xfffffefe`, CRC
`0x00`) is the near-miss class, not a usable glitch; it is a single atomic fault that the aggressive
deep-dip zone produces every time. Judge by all three, never by DSOV alone. Power-cycle out of any
corrupted state before retrying; a warm card drifts, so let it cool or vary the dip each attempt.

**Earlier data point, kept for context.** An earlier run on a different card and rig landed clean around
a commanded 335 code with a single pulse at -80 us (before release) on the 5th try. The 2026-11-19
in-window result supersedes the before-release timing as the reliable target; the earlier run most
likely landed near-misses when it reported before-release hits. Sweep your own card and judge by the
three-field armed signature.

**The 43-card campaign model (2026-12-12), the recommended default.** A controlled study across one
operator's 43-card fleet (37 of 42 attempted burned, an 88.1% conversion rate, only one die genuinely
stubborn) turned the glitch from a blind sweep into a predicted window. Route every card through this;
the single-card result above is one confirmed instance of it. Two results drive it.

- **Set the voltage from the card's own FF fuse population.** Winning `v_dip` spans 350 to 375 mV, and
  the best predictor of where in that band a card arms is `ff_pop`, the count of set bits from row
  `0x100` to the first free FF row (`first0`); the pre-burn `first0` row itself is nearly as good. More
  FF population means a shallower dip (higher `v_dip`), about `+0.068 mV` per blown bit. It explains only
  about a quarter of the spread, the rest being analog board variance, so use it to center an adaptive
  window, never to pick one static voltage. The SM, GPC and FBPA defect maps have no measurable effect,
  so a heavily floor-swept card is no harder to arm than a clean one.
- **Judge timing by overlap, not one magic offset.** The wins all glitch the same instant near
  `PEX_RST = 0`; pulse aliasing (one pulse period is about 338 us) hides it behind very different `delay`
  values. Because each pulse holds low for 170 to 200 us, any pulse overlapping that instant arms, so the
  practical target for a normal card is a pulse train that blankets about `-50` to `+30` us around reset
  release. A longer FF chain shifts the instant slightly later.

Route the campaign by the card's first-free FF row, read from its pre-burn dump:

```
first0 <= 0x133           STANDARD    3-pulse adaptive: t_dip -60, gap 150, delay 120..360, pw 130..205,
                                      v window = center +/- 14 mV, 1000 shots; fallback deep dip 325..365 mV, 500 shots
0x134 <= first0 <= 0x145  MID_HIGH_FF same window, delay 90..360 (pulses slightly later), 1000 shots; same fallback
first0 > 0x145 (e.g. 0x191) OUTLIER   clamp 345..380 mV, single pulse --t-dip 48, delay 60..200, pw 140..200, 600 shots;
                                      fallback 3-pulse 346..378 mV. Do not extrapolate the voltage up here; hold voltage, move timing later
```

A concrete adaptive starting point reported to arm stubborn cards in a few attempts (`ga100vfi`):

```
sudo python3 -m ga100vfi campaign --bdf 0000:01:00.0 \
  --v-dip 350 --t-dip 50 --pulses 1 --pw 136 --gap 150 --delay 124 --v-restore 750 --t-restore -38 --budget 100
```

**Reading a stuck campaign.** When shots are not arming, the two status reads tell you which knob to
move. If every shot sits at `DSOV = 1` with `CRC = 0x55`, the pulse is not faulting at all, so move the
timing: step `--t-dip` through `49, 50, 51`, and `--t-restore -66` has landed cards that `-20` would not.
A `CRC = 0x77` instead means a partial fault, so move the voltage: sweep `--v-dip` across `350, 365, 375`.
Change one axis at a time and keep the single clean pulse. End every campaign with a verified VRM
restoration and one normal PEX reset: a run that only hands the VRM back to PWM-VID with no final GPU
reset can exit with the link lost, leaving the card off the bus (Part 8).

**Burn everything in one glitch session.** You cannot test or burn before the glitch, because the gate
is shut until it lands. So plan the complete record set in advance (Part 4, with your card-specific
floorsweep from Part 4a), land one clean glitch, and in that same session without a power cycle complete
the arming steps in Part 2, SW-IFF-test the whole plan (Part 3), and burn it all.

How hard a card is to re-glitch after a burn is card-dependent, not a rule. On some cards even one
permanent burn changes the glitch, CRC and privilege behavior enough that re-glitching becomes much
harder or impossible (one operator was stuck three days after burning a single fuse). On others it is a
non-issue: operators report re-entering Goldilocks within ten tries after burns, many times over. A
`GFW_BOOT = 0x1` reading does not by itself mean the card cannot be re-glitched. One operator with GFW at
0x1 re-ran the glitch, re-entered Goldilocks, and had the card accept new FF writes. So treat the first
clean glitch like a diamond and plan to need only one, but a burned card is not automatically a dead end
for further writes. Judge by the armed signature on the card in front of you, not by GFW alone.

## Part 3: the fuse-write mechanics

With the gate open, this is how each write lands. Test volatile first, then burn.

**The RIR two-layout hazard, read before any write.** The same `FUSEWDATA` word means different things
depending on whether the RIR macro is selected (`DEBUGCTRL` bit 1, RWL). With RWL = 0 it is an FF
record; with RWL = 1 it is one or two RIR records that rewrite arbitrary fuse bits by absolute address.
A word that is a harmless FF invalidation under one layout can be a catastrophic RIR write to row 0
(`DIS_PROGRAM`) under the other, which is an instant, unrecoverable brick. The four historical bricks
were all this class. Before every `CMD_WRITE`:

1. Read `DEBUGCTRL` back immediately before the write and confirm RWL is what you intend. Under RWL = 1,
   the RIR row is `FUSEADDR mod 8`, so a missing `FUSEADDR` does not fail safe on its own.
2. Decode the payload under both layouts and abort if the unintended layout yields any live
   (enable = 1) record targeting rows 0 to 7 (the `DIS_PROGRAM` and DSOV control region).
3. Place the write at a `FUSEADDR` whose main row reads `0xFFFFFFFF`, so a wrong-domain write burns no
   cells. `FUSEWDATA` is a delta (`wanted & ~current`), so a payload that is a subset of the live row
   burns nothing, which is the fail-safe you want.
4. Read back in the macro you actually wrote, then re-read `DEBUGCTRL`.

This discipline is the line between people who unlock cards and people who brick them on the first write.

**Volatile test (SW-IFF).** Writes an FF record into the IFF window for this boot only; clears on a cold
boot. For each value you intend to burn, land it as SW-IFF and confirm the card behaves (enumerates,
trains the link, allocates the memory):

```
reg w 0x820040 0x00000001        # EN_SW_OVERRIDE = 1
reg w 0x820050 0x012F012F        # IFF_RECORD: use a blank row (here 0x12F) as start and last
reg w 0x820004 0x0000012F        # FUSEADDR = that row
reg w 0x82000C 0x058209C2        # FUSEWDATA = the FF record (example: clear OPT_DISABLE_GEN3_SPEED)
reg w 0x820088 0x00000001        # IFF_SW_FUSING = 1 to apply
```

A fully unlocked card can be run entirely on SW-IFF (full SM, Gen3 x16, full memory, DRAM ECC) with
nothing burned, re-landed each boot by a service. If you only want a reversible unlock, stop here and
script the SW-IFF overlay at boot.

**Permanent burn (FF record).** Per record, confirm the slot is blank, load the record, commit, poll to
IDLE, and read back:

```
reg w 0x820004 0x0000012D        # FUSEADDR = target FF slot (example 0x12D)
reg w 0x820000 0x00000001        # CMD_READ
reg r 0x820008                   # FUSERDATA must be 0x00000000 (blank); STOP if not
reg w 0x82000C 0x00001382        # FUSEWDATA = the FF record (does not read back)
reg w 0x820000 0x00000002        # CMD_WRITE, then poll FUSECTRL [20:16] until = 4 (IDLE)
reg r 0x820008                   # read back to confirm
```

Notes: `CMD_WRITE` runs the full program state machine; program time is about `9.1 us + 5.1 us` per set
bit. Some paths require the fuse programming voltage (VPP) asserted through `FUSE_EN` on GPIO 19 before
`CMD_WRITE`; on a glitched 8GB die in the armed state, FF records have been written and read back without
external VPP. Verify on your own card before relying on either.

**Column fuses** are written the same way but target a column row and set the undo bit; they cannot be
done by an FF record.

## Part 4: the ordered burn

Burn the records below plus your card-specific floorsweep records from Part 4a. Several features share a
single 16-bit fuse word (noted below), and last write wins per `(chain, offset)`, so the later write to a
shared word is the one that stands. Read back after every write.

**Where to start, and how many rows you have.** The free FF rows are card-specific. On the cards
reported, rows 0 to roughly 221 are hard OTP pairs, the factory fuseless records end somewhere around
row 290 to 303, the free region runs from there to about 487, and the IFF window is about 488 to 507.
That is roughly 150 free rows. Dump your card's fuse array, find the first blank row after its factory
records, and start there. "Row out of FF window" means you started past the free region. Sources
disagree on the exact start (300, 304, and 332 have all been reported on different cards), so trust your
own dump, not a number.

The read-back-verified reference stream below is from one 8GB card converted to A100 80GB. It is the
shape to adapt, not to copy: the floorsweep rows (310 to 317) are that die's defect map, and yours
differs. Order matters where a word is shared.

```
row  FF word       chain/off   effect
304  0x058209c2    C2/O39      clear PCIe Gen3-disable
305  0x00510bc2    C2/O47      clear PCIe Gen4-disable (PCIE_MAGIC_BITS_D[25])
306  0x00240c42    C2/O49      clear boot Gen2/3 + boot Gen3 disable
307  0x0fe805c1    C1/O23      clear NVLINK_DISABLE[2:0]
308  0x00001382    C2/O78      clear FP/SM speed throttle (FFMA/FMLA16/FMLA32/IMLA0/1)
309  0x416a0942    C2/O37      DEVIDA 0x20c2 -> 0x20b5 (A100 80GB)
310  0xf9060201    C1/O8       GPC_DISABLE 0xe0 -> 0x20 (CARD-SPECIFIC)
311  0x000002c1    C1/O11      TPC_GPC0 (CARD-SPECIFIC)
312  0x00000301    C1/O12      TPC_GPC0/1/2 (CARD-SPECIFIC)
313  0x07f80381    C1/O14      TPC_GPC6, keep defective TPC5 (CARD-SPECIFIC)
314  0x004103c1    C1/O15      TPC_GPC6/7 + PES (CARD-SPECIFIC)
315  0x1c000401    C1/O16      PES GPC6/7 (CARD-SPECIFIC)
316  0x00000441    C1/O17      PES GPC6/7 (CARD-SPECIFIC)
317  0x00000681    C1/O26      GPC3+GPC4 RECONFIG -> 0 (SM 104 -> 108)
318  0x01060201    C1/O8       NVDEC enable
319  0x00000241    C1/O9       NVJPG enable
323  0x000005c1    C1/O23      OFA + SYS_PIPE (MIG) enable
324  0x2e0013c2    C2/O79      IMLA2/3/4 speed selects (int8)
```

Two offsets appear twice on purpose. `C1/O8` carries GPC_DISABLE then NVDEC, and `C1/O23` carries
NVLINK_DISABLE then OFA and SYS_PIPE/MIG; they are shared 16-bit words, and since last write wins the
later row holds the final value (the earlier one is the intermediate that got more features added). In a
single session you may instead compute each shared word's final combined value and burn it once. Rows
320 to 322 are left out of this stream: a recovered mis-burn, and the optional DEVIDB (see DEVID A and B).
The SR-IOV and MSI-X records are separate too and not in this stream; add them from the MAGIC_BITS_D note
below only if you want those caps.

Column-backed fuses, each sets its own undo bit (rows accumulate, OTP only adds bits):

```
ECC enable      OPT_ECC_EN            rows 6/7   bit 28   0x86500003 -> 0x96500003
Row remapper    OPT_ROW_REMAPPER_EN   rows 48/49 bit 5
vGPU license    OPT_VGX_EN            rows 22/23 bit 19
OpenGL          OPT_OPENGL_EN         rows 6/7   bit 18
FP64 full rate  OPT_SM_SPEED_SELECT_DP_CONTROL undo  rows 6/7 bit 27
TTU / poison    FEATURE_READOUT bit 9 clear          rows 2/3 bit 21
```

`NV_P2P` has no undo bit, so P2P is reached by an IFF retarget in the IFF window: a command row redirects
a trap-13 write and a data row opens the `NV_P2P` privilege mask at every reset.

**DEVID A and B.** `DEVIDA` (C2/O37) is the rebrand the driver reads; set it to match the VBIOS you will
flash (A100 80GB is `0x20b5`, A100 40GB targets `0x20f1`). `DEVIDB` (C2/O38) is the SR-IOV and
virtual-function id and turns on vGPU geometry expectations; burn it only if you actually have GRID
drivers and need vGPU, and burn it after the VBIOS flash, not before. DEVIDB must match the chosen VBIOS.
MIG works without DEVIDB.

**MAGIC_BITS_D: SR-IOV and MSI-X are two separate records, isolated card by card.** The
`OPT_PCIE_MAGIC_BITS_D` word (`0x820520`) holds several unnamed capability gates, and a converted card
that is otherwise clean can still hide SR-IOV and MSI-X because two of its bits are not the A100 value.
They were isolated one bit at a time, so the fix is exact, not a blind copy of the whole word:

```
SR-IOV + ARI   FF C2/O46   D19    0xA000 -> 0x8000       clears D19 (MAGIC_D e.g. 0x14600000); unhides the SR-IOV cap (20 VFs) and ARI
MSI-X          FF C2/O47   full  0x00510BC2 -> 0x0000   MAGIC_D -> 0x00200000 (the A100 value, clears D22/D26/D28)
```

Clearing D19 alone lifts the SR-IOV/ARI hide (`0x8871C[0]`); D22, D26 and D28 each tested inert for it.
MSI-X is a different gate (`0x8841C[29]`, `HIDE_MSIX_CAP`) and needs the full `C2/O47 = 0x0000` so the
word reaches the exact A100 `0x00200000`. Note `C2/O47 = 0x0000` supersedes the Gen4 record at the same
offset (row 305) and still clears Gen4's `D25`, so burn it instead of the `0x0051` word when you want
MSI-X too. Both are latch-at-fundamental-reset: an SW-IFF overlay does not show them, because the bits
only settle on a real burn plus a `PERST#`/cold boot, after which they survive FLR and SBR. So if the
SR-IOV VFs or MSI-X are missing while everything else looks right, it is these two words, and only a
permanent burn and a cold cycle expose the result.

After burning, read back the whole fuse state, confirm only the words you intended changed, cold-boot,
and re-read to confirm permanence.

## Part 4a: deriving your card's floorsweep records

The SM and memory records are the ones that brick cards, because they must match your die's defects.

1. Read the per-domain status and defect masks: `OPT_GPC_DISABLE 0x820350` and `OPT_GPC_DEFECTIVE
   0x8205c4`, the per-GPC `OPT_TPC_GPCi_DISABLE 0x820760 + i*4` array, and the
   `OPT_FBP/FBPA/FBIO/ROP_L2_DISABLE` and matching `_DEFECTIVE` registers.
2. The effective sweep is `STATUS = DISABLE | DEFECTIVE | CTRL_OPT | (RECONFIG & ~RECONFIG_OVR)`; every
   term adds a disable and only RECONFIG_OVR subtracts.
3. Your recoverable set is `DISABLE & ~DEFECTIVE`: a unit disabled but not defective is good silicon you
   may re-enable; a defective one must stay off.
4. Build the FF data word for each floorsweep offset to clear only the recoverable bits (for example
   `GPC_DISABLE 0xe0 -> 0x20` to enable two good GPCs). Keep every defective TPC masked.
5. Enabling a TPC on an already-active GPC never creates the illegal "GPC with zero live TPCs" state, so
   it is the safest move. Test the whole set with SW-IFF, confirm the SM count and a memory allocation,
   then burn.

## Part 4b: what to expect from the silicon lottery

Capability is set by each die's defect map, not its serial. The serial is only a weak hint; the fuse
masks you read in Part 4a are what decide. From the community's reported scans, a small self-selected
sample, rough ballparks only:

- **SM count.** From a scan of about 6,000 cards (mean ceiling 121.8 SMs), roughly 70% reach 124 or more,
  past the A100's 108: about 15% are pristine 128, about 54% land 124 to 126 on one or two dead TPCs, and
  about 7% sit at 120 to 122. The next 22% drop to 106 to 112 from one dead GPC, and well under 1% fall
  below the A100 with two or three dead GPCs. Which GPC dies is near-uniform, so there is no weak corner
  to expect. Stock, before unlock, every card runs 70 to 74.
- **Memory.** Every 8GB-SKU card is 64 GB live today (16 of 24 FBPA at 4 GiB each); the scan's split is in
  the unlock ceiling, not the shipped capacity. Of about 6,071 cards, roughly 6,050 reach 80 GB, 15 are
  capped at 64 GB by a genuinely defective stack (they cannot pass their shipped capacity), and 6 reach
  96 GB (the sixth stack exposed). So 80 GB is the near-universal ceiling, 64 GB the rare card that stays
  put, and 96 GB a curiosity. The 10GB SKU unlocks to 40 GB.
- **Conversion rate.** In one fleet measured end to end, 37 of 42 attempted cards burned (88.1%), with a
  single genuinely stubborn die. The glitch-voltage model behind that result is in Part 2a.
- **Leakage is the tell for a bad re-enable.** A card that idles at 75 to 89 W instead of 37 to 40 W has
  a leaky re-enabled block; back it out. Check per-GPC diode temperatures after enabling GPCs, since a
  marginal one runs hot.
- **PCIe lane defects are rare** but real (`OPT_PCIE_LANE_DEFECTIVE`); most cards read 0.

The distribution behind those ballparks, from the roughly 6,000-card scan (mean ceiling 121.8 SMs):

| SM ceiling | What it is | Cards | Share |
|---|---|---|---|
| 128 | clean die, every SM recoverable | 936 | 15.4% |
| 124 to 126 | 1 to 2 dead TPCs | 3,304 | 54.4% |
| 120 to 122 | 3 to 4 dead TPCs | 452 | 7.4% |
| 106 to 112 | one dead GPC | 1,358 | 22.4% |
| 78 to 96 | two or three dead GPCs | 21 | 0.3% |

Memory ceiling from the same scan (every card is 64 GiB live today; this is what it unlocks to):

| Memory ceiling | Cards | Share |
|---|---|---|
| 96 GiB | 6 | 0.1% |
| 80 GiB | 6,050 | 99.7% |
| 64 GiB | 15 | 0.2% |

Dead GPCs against dead TPCs (counted in the surviving GPCs); each cell is the card count and the SM
ceiling it gives. A dead GPC is the 16-SM cliff that separates the top cluster from the hump near 110:

```
dead GPCs |  0 TPC        1 TPC        2 TPC        3 TPC       4 TPC
    0     |  936 (128)   1871 (126)   1433 (124)   447 (122)   5 (120)
    1     |  377 (112)    580 (110)    394 (108)    7 (106)      .
    2     |    5  (96)     10  (94)      4  (92)      .           .
    3     |     .           2  (78)       .           .           .
```

The memory split above is a product setting, not a lottery: 6,016 of the 80 GB cards carry one identical
four-mark FBPA pattern, which reads like a factory configuration rather than random faults. The serial is
only a weak hint; per-batch clean rates ran from about 0% on the worst small lot to 24% on the best,
against roughly 16% on the dominant lot.

The only reliable statement for your card is the one you read from its own fuses.

## Part 5: flash the A100 VBIOS

The fuses set the physical resources; the VBIOS holds the VF table, the memory-per-stack config, and the
capabilities (ARI, LTR, SR-IOV) the card advertises.

**Decide whether to flash at all.** Flashing buys the A100 identity, stock-driver compatibility,
vGPU/SR-IOV and MIG-by-name, but it costs HBM clock. The A100 80GB PCIe VBIOS trains its HBM at only
`1,512 MHz` (`NDIV 56`), where the stock 170HX VBIOS trains at `1,728 MHz` (`NDIV 64`). GA100's one-time
per-bit DQ deskew and `VREFDQ` eye training (`FBFALCON`'s 2D sweep) runs at the VBIOS `P0` clock inside
the RSA-signed firmware and is PLM-locked afterward, so the card that boots at the higher clock carries a
better-centred eye for high-clock operation (a smaller extrapolation to the 2.2 to 2.4 GHz operating
point). A detailed community writeup (Software and references, `cmp170hx-hbm-vhbm-timings-remapper`)
reports that a card kept on the stock 170HX VBIOS, with HBM voltage raised pre-driver and timings
tightened to `CL=46` (Part 6), reaches `2,214` to `2,376 MHz` HBM (about 3 TB/s single-card) and beats the
A100 rebrand on memory-bound inference by roughly 20%, with no DEVID burn and no flash. So for raw HBM
bandwidth, staying on the 170HX VBIOS can be the better call; flash the A100 VBIOS when you need the A100
identity, vGPU/SR-IOV, or driver compatibility more than peak bandwidth. The rest of this part is the
flash path for when you do want it.

1. Burn the A100 DEVID first (Part 4). A burned A100 DEVID will not POST on the old CMP VBIOS, so the
   card appears unbootable until you flash; this is expected, not a brick, and `nvflashk` still reaches
   it over the EEPROM path even when the driver cannot attach.
2. **Force the slot to PCIe Gen1 in the host BIOS before the reboot into the flash.** The CMP VBIOS only
   trains Gen1 at boot (the A100 VBIOS is what brings the card up at Gen4), so after the DEVID burn a card
   left at Gen3/4 often fails to train and does not enumerate, with BAR0 reading all `0xFFFFFFFF` and
   `nvflashk` unable to find it. Pin that slot to Gen1 (per-slot in the BIOS), reboot, flash the A100 VBIOS
   and, if ECC is burned, the InfoROM, then reboot and set the slot back to Gen3/Gen4/auto. This is the
   reliable sequence multiple operators converged on, and it needs no external SPI flasher. Two caveats:
   forcing Gen1 does not rescue a card that is already broken for another reason, and some server BIOSes
   have no per-slot Gen1 control or do not force it cleanly, so a desktop or workstation board is easier
   for the flash step. After the A100 flash the card should train Gen3/Gen4 again; if it is still stuck at
   Gen1, the flash or the PCIe FF burns did not take.
3. Cross-flash with `nvflashk`; the stock vendor `nvflash` cannot cross-flash a different board id. One
   card in the machine is simplest:

```
sudo ./nvflashk --protectoff
sudo ./nvflashk -i<index> -6 ./a100.rom      # -6 is the fixed override flag; confirm the prompts
```

4. Use the A100 PCIe VBIOS that matches your capacity (the HPE A100 40GB or 80GB updater images extract
   cleanly). Keep your stock VBIOS dump; it is the recovery path.
5. Changing DEVIDA and DEVIDB alone is not enough: the SS0/SS1 compute override must already be set from
   the burn, or the A100 VBIOS will not run compute. The A100 40GB VBIOS is the strict case; operators
   report it refusing to boot on a DEVID swap alone (even swapping IDA and IDB), because the VBIOS
   selects which id it reads, so land the SS0/SS1 IFF or burn before you expect the flash to POST. After
   a successful rebrand the memory clock behaves differently from the CMP VBIOS; see the overclock note
   in Part 6.
6. **Watch the flash flags around ECC.** One operator traced missing ECC on a batch of flashed cards to
   `nvflash --reallocateglob`: glob reallocation appears to drop the ECC records, and the same cards
   flashed without it reported ECC. This is a field observation (and partly LLM-advised, so verify it on
   your own card), not a proven rule, but the safe move is to leave `--reallocateglob` off when you want
   ECC and to check `nvidia-smi` ECC after every flash. The reported working invocation is
   `nvflashk --index=0 -6 --mergeinforom <A100_80GB_PCIe>.rom`.

## Part 6: driver and runtime features

Each feature gives a volatile runtime path (host BAR0 writes, lost on a power cycle, for testing or a
driverless overlay) and points to its permanent fuse burn in Part 4. Offsets are BAR0.

- **Driver choice.** cmpunlocker patched modules (the SEC2-ROP and host path), the stock A100 driver once
  rebranded, or Zagitta's clean-room unlocker (unmodified drivers, caps idle near 23 W). Build with
  `iomem=relaxed`. On Windows the vGPU host driver package gives a working WDDM driver; Linux graphics
  performance is near zero (the throttle blacklists are not located yet).
- **Compute (full SM and tensor rate).** Volatile override, survives FLR, cleared by SBR:

```
0x00823804  FEAT_OVR_PLM         0xffffff8f -> 0xffffffff   (FUSE_QUADRO_WR_SEC 0x0082038c = 1 permits this)
0x0082381C  FEAT_OVR_SM_SPD SS0   write 0x88888888          (170HX 0x51261070 / A100 0x10413004)
0x00823820  FEAT_OVR_SM_SPD_1 SS1 write 0x00000008          (170HX 0x02 / A100 0x04)
0x00823818  FEAT_READOUT_1        reads 0x00000000 unlocked (0x016db6ed throttled)
```

  Permanent path is the speed-throttle FF clears (Part 4 rows 308 and 324). The OTP speed-select fuses
  stay throttled but `FEAT_OVR` supersedes them: `SS_DP 0x00820224` (FP64), `SS_FFMA 0x0082059C`,
  `SS_FMLA16 0x008207D4`, `SS_FMLA32 0x008207D8`, `SS_IMLA0..4 0x008207DC/E0/E4/E8/EC` (0x5 is 1/32 rate,
  A100 0x0). Never force `FEAT_OVR_QUADRO 0x00823808 = 0xffffffff` (booter 0x29).
- **Memory geometry (to 40, 64 or 80 GB).** Volatile (does not survive FLR; GSP rewrites it from fuses
  each boot):

```
0x009a0148  FBPA PLM             -> 0xffffffff
0x009a0204  FBPA_CFG1 broadcast  0x02449000 stock -> 0x02779000 (64/80GB) / 0x02669000 (40GB)
0x00100ce0  MMU_LMR              0x208/0x288 stock -> 0x0000020B (64GB) / 0x0000028A (40GB)
0x009a020c  CSTATUS_RAMAMOUNT    verify per-FBPA 0x200 -> 0x800 (40GB) / 0x1000; floorswept reads 0xbadf20xx
0x00100800  FBHUB_NUM_ACTIVE_LTCS  16 (8GB) / 20 (A100)
```

  A driverless overlay must write all 24 per-FBPA CFG1 at `0x00900204 + n*0x4000`. Permanent path is the
  FBP/FBPA/FBIO/ROP_L2 floorsweep FF records (Part 4) plus a matching-capacity VBIOS.
- **PCIe width (x16).** AC-coupling caps sit two per TX lane, so x4 needs 8 and x16 needs 32. The card
  ships about 8 populated (x4); solder the other 24 (220 nF 0402, in the C1100 to C1350 range) for x16,
  where one bad cap drops the link. `OPT_PCIE_LANE_DISABLE 0x00820394 = 0` confirms width is a board
  issue, not a fuse; a nonzero `OPT_PCIE_LANE_DEFECTIVE 0x008205E4` (rare) caps width in silicon.
- **PCIe speed.** Set by the three PCIe FF burns (Part 4), then read:

```
0x000880a4  LnkCap2 (RO)      0x1/0x3/0x7/0xF = Gen1/2/3/4 (cumulative)
0x00088088  LnkSta            link speed = (value >> 16) & 0xF
0x0008c1c0  PL_LINK_RATE      current gen in [23:20]
0x00088610  RESIZE_BAR1_CTRL  0x00001001 stock; clear bit 12, set bit 0 for ReBAR
```

  The `LnkCap2` latch is set once per cold power-on by the FSP ROM from `OPT_PCIE_BOOT_GEN3_DISABLE
  0x00820580`, before any firmware, so only the fuse burn plus a cold boot lifts it (Part 8, Gen3
  contested); runtime link-rate overrides do not stick.
- **DRAM ECC (HBM sideband, keeps full capacity).** Applied per boot by the SEC2-requester set (the two
  globals are host-write-masked, so they must come from a SEC2 requester):

```
per live FBPA (+ n*0x4000):  ECC_CTRL 0x009a0470 |= 0x41   (MASTER_EN bit 0 | SIDEBAND_EN bit 6)
                             +0x1004 |= 0x200    +0x33c |= 0x3    +0x084 |= 0x1
globals:                     0x0017e318 |= 1     0x0017e21c |= 1
```

  Sideband keeps full capacity and leaves `LMR 0x00100ce0` bit 30 clear; `SIDEBAND_EN` at boot sets
  sideband (full) versus inline (a ~1/16 carve). Permanent path is the `OPT_ECC_EN 0x00820228` column
  burn (rows 6/7 bit 28) plus the row remapper (rows 48/49 bit 5). Keep ECC on under memory overclock: it
  catches the silent marginal-cell DED that appears above about 93C with no Xid.
- **SRAM ECC (on-die: L2, SM, L1, register file, microcontrollers, PCIe).** Through the feature-override
  ECC units:

```
0x00823800  FEAT_OVR_ECC_PLM  0xffffff8f -> 0xffffffff
0x0082380c  FEAT_OVR_ECC      = 0x00999999
0x00823810  FEAT_OVR_ECC_1    = 0x003ffebf
0x0082382c  FEAT_OVR_ECC_2    = 0xf
```

  When on, `nvidia-smi` reports the SRAM SEC/DED counters by source. It costs almost nothing.
- **InfoROM (the ECC-counter and row-remap store).** `nvidia-smi` shows no ECC counters, and the row
  remapper has no backing store, without an A100 InfoROM and BIT-registry graft (CPU-RM only). `nvflash`
  refuses to write the A100 InfoROM over the 170HX one (`ID mismatch ... Device ID 0x20B5 vs 0x20C2`), so
  the first graft needs a pre-graft (BRD) image. You do not need an external SPI programmer: `nvflashk`
  flashes the pre-BRD graft directly, `nvflashk --protectoff` then
  `nvflashk -i 0 -6 --flashinforom <inforom_a100_preBRD-graft>.ifr`; after that it flashes normally.
  Confirm it with `nvidia-smi -i 0 -q`, where the InfoROM `ECC Object` goes from `N/A` to a version.
  Protection runs with or without it; the graft only restores visibility.
- **MIG.** Full profiles with a balanced TPC topology, no GRID driver:

```
1g.5gb x7 | 2g.10gb x3 | 3g.20gb x2 | 4g.20gb x1 | 7g.40gb x1
nvidia-smi mig -cgi <profile> -cci
```

  The "fails the TPC-per-GPC check" reports were unbalanced floorsweeps, not a hard wall.
- **vGPU.** A patched vGPU host driver package drives it and gives WDDM graphics on Windows (about 3060
  to 3070 class), which a retail A100 cannot do. GRID drivers come from the vGPU archive (end of guide).
- **SR-IOV.** The capability is hidden on a fresh rebrand even with the vGPU fuse and both DEVIDs burned:
  the gate is `MAGIC_BITS_D` bit D19, so burn `C2/O46` `0xA000 -> 0x8000` and cold-boot (Part 4). Once
  D19 is clear the card advertises the SR-IOV cap (20 VFs, offset 4, VF DEVID `0x20B5`) and ARI, confirmed
  on the stock driver; a pre-burn overlay with `pci-pf-stub` and `sriov_numvfs = 4` brought up working VFs
  all reporting as A100 80GB. Then set `iommu=pt` and drive them with the vGPU host driver or the open
  GeForce-SRIOV project (`sriov-manage -e <bdf>` / `sriov_numvfs`). vGPU and WDDM are reported working too.
- **Power states and idle.** Not fuses: ELPG, clock gating, P-states and the GC6 island ship
  unconfigured, so the card idles near 40 W instead of 15 to 25 W. Inject A100 or A30 P-states (into the
  VBIOS or through the driver) for 23 to 30 W. A fresh A100 flash can pin P0 and read a phantom ~20% load
  at about 72 W while idle; `nvtop` shows the real power, so trust it and inject P-states. GC6 deep idle
  wipes VRAM, so for a resident-model server use P-state injection plus ELPG and clock gating, not GC6;
  skipping `PMC_ELPG_ENABLE` or `HOLD_LTSSM` is a brick risk.
- **Overclock.** VF curve, TDP and clocks unlock via a VBIOS GSP override at ROM offset `0x46F77`
  (`00 00 00 00` to `18 FC E8 03`, plus or minus 1000 MHz), or by loading the modified VBIOS through the
  driver without flashing. On Linux that route is the `vix-loader` (Software and references), which has
  the driver load a VBIOS image while skipping signature verification, so it accepts the clock, VF-curve,
  TDP and power-limit edits the signed SEC2 flash path rejects; on Windows it is the driver registry
  override. Power limit and current limit are different knobs: the current limit is a hard cap
  (`Imax * NVVDD`, so an artificial load can spike near 400 W) while the power limit is only an average
  target, and a VBIOS edit can raise one without the other, so raise both and watch temperatures.
  Memory-clock OC (working): multicast `0x0098bc98`,
  `mclk = 27 MHz * N`, coeff `M[7:0] N[15:8] P[23:16]`, stock `0x00014001` (1728 MHz) to `0x00014601`
  (1890 MHz, about 1782 GB/s); PLL write-gate `0x009a3c7c` bit 4, must land post-GSP. More SMs cut
  core-OC headroom (`XID 175` above about a 150 MHz offset); hard HBM OC leans on DRAM ECC, and `CCDL=3`
  HBM timing hard-hangs the card.
- **Memory clock after the A100 rebrand.** The register path above is the one that works. The
  CMP-era mem-clock tooling (cmpunlocker `170tune`, the `--mclk-ndiv` option) does not drive the A100
  VBIOS once you have rebranded; operators hit a "memory clock source" error and the option is not in the
  repo. On the A100 VBIOS the driver mod reaches the memory clock and the power limits only, through this
  NDIV register, not through the old tool. The HBM runs an effectively fixed clock besides: it does not
  train at a low enough voltage to save idle power, so do not expect a memory downclock for efficiency.
  Keep the HBM cool: below about 90 C the stray bit noise is ECC-corrected, and real errors start above
  93 C regardless of the clock you set. At 120-plus SMs and a 300 to 350 W limit, operators delid the
  package under a water block for the HBM junction temperature (the TW-marked silicone comes off easier
  than the KR); it lets several cards run quiet. The HBM tuning that follows is the stock-170HX-VBIOS path
  (Part 5's stay-on-CMP choice), not the rebranded A100 VBIOS, whose HBM clock is fixed as described
  above. HBM voltage (`HBMVDD`) is set by a second MP2888B, the
  one on Port-2 I2C at `0x26` (the core-rail VRM at `0x25` is the glitch target in Part 2a; this is a
  different controller, with its own password `0x7B34`). Stock 170HX leaves `HBMVDD` at `1,200 mV`
  (`VOUT_COMMAND 0x21 = 0x00C0`, `6.25 mV` per LSB); raising it to `1,275` to `1,300 mV` (`0x00CC` to
  `0x00D0`) before the driver loads lets the one-time eye training run at the target rail, which is the
  bandwidth unlock. Two traps: ramp in small steps from the live `READ_VOUT` (`0x8B`), not the cached
  command; and do not leave the password matched, because the VBIOS writes the non-matching `0x69AD` to
  `0xF2` and latches a wrong-password lockout that only an ATX cold power cycle clears. Above about `1.3`
  to `1.35 V` the memory stops training on some cards, so that is the practical ceiling. The clock then
  follows the timings: HBM CAS latency is a three-way contract across the HBM2e `MRS`, the FBPA scheduler
  (`FBPA_CONFIG0..4` at `0x009a0290`) and the FBIO read-capture PHY (`0x009a0248/0250/0254`), so tightening
  all three together to `CL=46 / WL=11` with `5/5` bus turnaround and `tFAW=24` reaches `2.2` to `2.4 GHz`;
  the hard ceilings are the `HBMPLL` VCO lock at `NDIV 91` (`2,457 MHz`), `CL=48` overflowing the
  read-return credit window (`Xid 119`), and a `4/4` turnaround causing DQ collisions. The full Strap-7
  register map and the pre-driver sequence are in `cmp170hx-hbm-vhbm-timings-remapper` (references). Do not
  try to reflash the clock tables into the VBIOS: they sit in
  the signed VDPA-hashed range, and the SEC2 flow rejects an edited image (`CERT20_VDPA_SIG_INVALID`). The
  no-Pico, no-driver route instead is an IFF record: `write-dw addr=0x0001434 data=0x00014001` sets
  `NV_PBUS_SW_SCRATCH(13)`, and devinit, if that scratch is nonzero, trains the HBMPLL to it (the stock
  300 W 170HX 1728 MHz, on any VBIOS including the stock A100). HBM read bandwidth falls off above about
  `NDIV 75` to `76`, so that is the practical ceiling; one card threw `Xid` errors at 1728 after all FBPAs
  were enabled, cleared by invalidating the record (overwrite with `0xFFFFFFFF`), so this is not a
  one-size-fits-all setting, test per card.

## Part 7: verify

| Check | Command or register | Expected |
|---|---|---|
| Identity, memory, gen | `nvidia-smi` | A100 name if rebranded, full memory, negotiated gen |
| Compute unlocked | `FEAT_READOUT_1 0x00823818` | `0x00000000` (throttled reads `0x016db6ed`) |
| SM count | CUDA `deviceQuery` or OpenCL | matches the GPCs and TPCs you enabled |
| Memory size | `CSTATUS_RAMAMOUNT 0x009a020c` per-FBPA | `0x800` (40GB) or `0x1000`; `0xbadf20xx` is floorswept |
| PCIe gen, width | `LnkSta 0x00088088`, `LnkCap2 0x000880a4` | target gen; full width when trained |
| DRAM ECC | `ECC_CTRL 0x009a0470` bit 6, then memory stress | `SIDEBAND_EN` set; counters move on the error path |
| SRAM ECC | `nvidia-smi` SRAM counters | SEC/DED present by source |
| Thermals, leakage | per-GPC diode temps, idle power | idle about 37 to 40 W; a leaky re-enabled block runs hot |
| Stability | a real GEMM and bandwidth test at target clocks | clean under load |

## Part 8: common problems and fixes

**Never write these (permanent, confirmed dead cards):**

- `FEAT_OVR_ROW_REMAP 0x00823824 = 3` as a bare write, or any write not sequenced as the final Booter
  geometry op (reproduced dead twice). This value is also the hardware row-remapper enable, but only when
  it rides the final Booter payload alongside the FB-layout change and a reserved spare-row slice: it drops
  every live FBPA's `CSTATUS_RAMAMOUNT` from `0x1000` to `0xFFF` (1 MiB per FBPA for spare rows), and any
  Booter launch after a layout change fails WPR validation (`0xdead5ec1`). Written any other way it bricks;
  the documented safe enable sequence is in `cmp170hx-hbm-vhbm-timings-remapper` (references).
- The full `FEAT_OVR_QUADRO 0x00823808 = 0xffffffff` mask (booter 0x29; cleared only by a driver
  code-revert and rebuild, not by FLR or SBR). The deadly part is the all-ones mask, not the QUADRO idea:
  one operator set `NV_FUSE_FEATURE_OVERRIDE_QUADRO = 0x3900888` (forces features to QUADRO rather than
  consumer) at runtime without harm, though with no benefit they could measure. Set only a specific
  tested value at runtime, never the full mask, and never force it during the booter load phase.
- All-ones into fuse rows 0 or 1.
- Any RIR write (`DEBUGCTRL` bit 1, RWL set) without verifying the exact row and bit for your die
  (Part 3). The four historical bricks were all RIR errors: wrong macro forcing `DIS_PROGRAM=1`, a RIR
  re-read loop, a stuck `RWL=1` on an 8GB card, and an incomplete FBPA write that hung GFW.

**GFW wedged at 0x1 (the common post-burn brick).** lspci shows the A100 but the driver cannot attach;
`GFW_BOOT 0x00118234` reads `0x1` instead of `0x3FF` (clean POST), often with `0 BAR` or `devinit`
errors and FB not trained (`LMR 0x00100ce0 = 0`). Usually a bad geometry FF (a defective unit enabled),
a DEVID/VBIOS/InfoROM mismatch, or no true cold cycle.

Read `0x1` carefully before you treat it as a brick. `GFW_BOOT = 0x1` is FWSEC's marker for a failed
secure-boot step, which it writes on any failing run, including on a fully POSTed card with live FB. It
is not proof that the card is un-POSTed or cannot be re-glitched: the diagnostic value is whether FB
trained and whether BAR0 and the fuse path still respond, not the `0x1` by itself. Confirm the wedge
with the FB and BAR symptoms above before spending rows on a revert. Recover if you kept a pre-glitch
dump and have free rows:

1. Re-glitch, then undo the wrong burns one at a time with higher-address FF records (last write wins),
   the PCIe writes first, then the FBP writes.
2. Watch the GFW canary or init error move forward each step; one recovery took about 70 rows over three
   days.
3. If it is a DEVID/VBIOS mismatch, flash the matching VBIOS, or flash the CMP VBIOS back and revert
   DEVID with a later FF record.

**Driver init fails but the card is fine (the host-race class).** After an FF append, one operator hit
`kbusVerifyBar2` failures, then `Xid 175` (GPU memory subsystem timeout) and an FBHUB poison interrupt,
with GFW a clean `0x3ff` and only the intended rows changed, which reads exactly like a brick. It was the
host: on some boards (a Dell here) the driver loaded during boot and raced a ReBAR/root-port fixup that
had not finished. Loading the driver once after boot completed came up clean, 76 GiB filled with no bad
pages. So before you spend recovery rows on a post-burn `kbusVerifyBar2` or `Xid 175`, load the driver
after boot on a quiet bus, with a real cold cycle, and confirm the symptom is not your platform.

**Glitch yield is a platform and temperature story.** A cold card arms in tens of shots; the same card
after running a while, or on a board that handles PCIe errors poorly, takes hundreds, and deep dips
(around 300 mV) can hang or freeze the whole host. Operators report roughly 30 shots cold on AMD AM4
against 370 to 400 on a Skylake-X box, with the hot card freezing the system outright. Keep cooling on
and glitch cold, prefer an AMD board, raise `pw` before chasing voltage, and do not over-dip past the
PCIe brownout edge (Part 2a).

**When the card will not enumerate at all (board-level repair).** If the root port is never exposed and
no software step brings it back, with a glitch rig the damage is usually a power-on-sequencing fault, and
these are repairable at the bench, not dead dice. The power tree (from the A100 schematics): 12V filtered
asserts `5V_PS_EN` through the R391/R392 divider, which starts the 5 V buck (an MP1475); its Power Good
(`PS_5V_PGOOD`) then gates everything downstream, and `NVVDD`, `HBMVDD` and `PEXVDD` each come from an
MP2988 controller driving DrMOS. A documented dead card traced to a `PS_5V_PGOOD` short to ground (5 ohm,
a downstream input shorted), which put the 5 V buck into hiccup so nothing downstream started and there
was no core voltage. If instead core and HBM read up but PCIe is still dead, look one stage further at
`PEXVDD` (the PCIe I/O-domain rail) and its enable. Probe each rail and its Power Good against a
known-good card in the same slot, and measure resistance-to-ground with the card off to find the short.
The full power tree, rail voltages, the repair walk-through and the schematic pages are in the teardown
and repair reference (Software and references).

**Symptom table:**

| Symptom | Cause | Fix |
|---|---|---|
| DSOV 0 but no privilege (`0xfffffefe`, CRC `0x00`) | near-miss glitch | power-cycle out, re-run the FF-routed adaptive campaign (Part 2a) |
| Glitch perturbs the privilege mask but never arms, or the link drops one VID step higher | on the per-die brownout edge | narrow the adaptive window and move timing, not voltage (Part 2a) |
| BAR0 reads all `0xFFFFFFFF` and DSOV never clears | card on a riser, or in a failed GFW state, so BAR0 is not really responding | run the card direct, not through a riser; confirm BAR0 responds before the loop |
| SR-IOV and ARI caps missing after the rebrand (vGPU fuse burned) | `MAGIC_BITS_D` D19 still set | burn `C2/O46` `0xA000 -> 0x8000`, then cold boot (Part 4); D22/D26/D28 do not gate it |
| MSI-X missing (`lspci` shows MSI only) | `MAGIC_BITS_D` not the full A100 value | burn `C2/O47 = 0x0000`, real burn plus cold boot; SW-IFF cannot show it (Part 4) |
| `kbusVerifyBar2` fail, `Xid 175`, or FBHUB poison right after an FF append | host race: board needs a ReBAR/root-port fixup before the driver | load the driver once after boot, not during boot; the card is fine |
| ECC burned but `nvidia-smi` ECC Object `N/A` | no A100 InfoROM ECC object | graft the pre-BRD A100 InfoROM with `nvflashk --protectoff` then `-6 --flashinforom <pre-BRD-graft>.ifr` (Part 6) |
| VBIOS clock-table edit rejected `CERT20_VDPA_SIG_INVALID` | the clock tables are in the signed VDPA range | do not reflash; set the memclk with the IFF `SCRATCH(13)` record or a driver override (Part 6) |
| Re-glitch fails after a burn | expected | plan and burn the whole set in one session |
| A bad FF value | last write wins | supersede with a later FF record while rows remain (a bad RIR or column write can cost the row or brick) |
| `0 BAR` or `devinit` error after a burn | bad geometry or a mismatch | revert the burn (GFW recovery above) |
| Card drops off the bus mid-glitch | glitch too hard, no final reset | restore the VRM, one PEX reset, recheck BAR0 and CRC |
| Stock card absent from `lspci` after a hunt (root port not exposed), VRM still answers on PMBus, rails healthy | the campaign exited without a clean final GPU reset and left the VRM non-stock; a cold boot reloads the stored VRM config, so it never self-clears | restore the VRM fully to stock (profile, password, config id) without bumping the config revision, re-enable EEPROM write-protect, then issue one normal PEX reset and recheck BAR0/CRC (recovered several cards) |
| Goldilocks reached but SBFE relatches to 1, `fusectrl` times out mid-burn | Resizable BAR interferes on some boards | disable ReBAR for the burn, then re-enable it with Above-4G for the A100 POST after flashing |
| Card asleep: BAR0 reads garbage or card missing from `lspci` | PCIe runtime suspend | write `on` to `/sys/bus/pci/devices/<bdf>/power/control` (Setup) |
| Card will not enumerate (BAR0 all `0xFFFFFFFF`) after the A100 DEVID burn, before the flash | CMP VBIOS trains only Gen1 | force the slot to Gen1 in the BIOS, flash the A100 VBIOS and InfoROM, then restore Gen3/Gen4 (Part 5) |
| Booter error `0x15` | degraded HS write engine | clears on SBR, not FLR; one fire per SBR |
| GSP will not boot, returns `0x15`, and it persists across FLR | `FUSETIME_RD2.TWIDTH_RD = 0` hangs the fuse read at `READ_STROBE`, and the register is held across FLR | reset `TWIDTH_RD` to its default `75` |
| Persistent uncorrectable ECC (`Xid 48`, `94`, `171`) on one FBPA under load | that memory stack is defective silicon | mask the stack and leave it disabled; the row remapper cannot keep up with a bad stack, and re-enabling it was the error |
| Booter error `0x29` | HS ECC write or a forced FEAT_OVR mask | driver code-revert and rebuild (FLR and SBR both fail) |
| Stuck `RWL=1` or wedged fuse macro | poking the RIR macro on an 8GB card | a power cycle usually clears a non-burned stuck RWL |
| Hangs in BIOS after the rebrand | no Above-4G or ReBAR | enable them, or move to a board that has them |
| Works elsewhere, not on this host | PLX warm-reset on the ports | watch for it on Intel PLX backplanes |
| No POST after a VBIOS flash | bad or mismatched ROM | reflash stock with `nvflashk` over the same interface; if the card will not communicate on PCIe at all, an external SPI programmer reflash still recovers it |
| `NV_ERR_RESET_REQUIRED` hard hang | HBM timing `CCDL=3` | reboot |

**What each reset clears:**

| Reset | Clears | Does not clear |
|---|---|---|
| FLR | little | LnkCap2 latch, booter errors, FEAT_OVR island |
| SBR | HS write engine, booter `0x15` | the FSP power-on fuse latch |
| Cold power (PSU off, unplugged, rails drained) | glitched state, FSP latch, XVE errors | this is the full reset |

An OS reboot is none of these, and `nvidia-smi -r` is unsupported on this card; `XVE` errors specifically
need a full unplug, not a power-off.

**Two more cautions:**

- **Do not trust fuse names.** Some named like "SKU recovery" only make things worse; burn on a verified
  effect, not the name.
- **`OPT_TITAN_EN` is not a step.** One unreplicated report on a broken VRM; treat it as unsafe.
- **Prepend IFF records only in the IFF window.** You can add IFF records (memclk, P2P, 10-bit tags)
  by prepending, not only by mutating existing ones, but the fuse controller treats the first row with
  bit 5 set as the first IFF record. Operators soft-bricked cards by setting bit 5 and burning nonsense
  at a low row (around 300). Keep prepends in the proper window (484 to 487 were used for P2P and tags)
  and verify where bit 5 sits before you commit.

## What stays blocked

- **10-bit PCIe tags.** `OPT_XVE_10B_TAG_REQUESTER_DISABLE` has no undo bit. Unfixable for now; Gen4
  trains anyway, so this is non-blocking.
- **96 GB.** HBM site E is unpopulated on essentially all of these cards and FBP 6 and 11 are fused
  defective, so 64 or 80 GB is the ceiling. A population scan found the sixth stack exposed on only about
  one card in a thousand (Part 4b), so treat 96 GB as a rarity, not a target.
- **NVENC, display, RT cores.** Absent from the GA100 die. NVDEC, NVJPG and OFA are the media capability
  that exists.
- **Half-stack bandwidth.** The four half stacks do not deliver full bandwidth; a hardware limit, not a
  fuse.
- **NVIDIA Remote Attestation (NRAS).** A glitched card can never pass it; Confidential Compute
  (secure boot, signed attestation, the BAR0 PCIe firewall) is out of reach. This matters for any buyer
  who needs attested hardware.
- **Gen3 and Gen4, contested.** This guide's map reaches Gen4 by burning the three PCIe FF records, and
  server cards report Gen4 x16 around 24 GB/s. A dissenting analysis holds that `OPT_DISABLE_GEN3_SPEED`
  sets the PCIe LnkCap2 latch once per cold boot in the FSP mask ROM, before any firmware runs, so no
  post-boot override can lift it and only the permanent fuse burn (which the FSP reads at the next cold
  boot) can. Both agree on the practical rule: burn the fuses, then full cold boot; a runtime register
  override of the link speed is a dead end.
- **NVLink needs the bridge and a refclk.** The silicon unlock is one FF record; a working link needs
  the physical bridge path and a reference clock, which is hardware the stock card does not carry. The
  refclk is the crux. The reliable ways to supply it, one per card pair, are to bridge the `U11` pins on
  the card with a solder bridge so the bridge clock-gen drives it, or to feed an external 156.25 MHz
  reference (low jitter, around 150 fs, length-matched to the source). Driving NVLink off the PCIe clock
  (`refclk = pcie`) is often cited as a third path, but treat it as unproven: operators who tried it got
  nowhere (`RMNvLinkSelectRefclk` did nothing, days of attempts with an unpowered bridge on the refclk
  all failed), and PCIe clock jitter is the likely reason. Plan on `U11` or an external reference, not
  PCIe-as-refclk. The clock-gen chip on a consumer NVLink bridge is not required on these GA100
  dies: the serdes sampler runs off clock-data recovery, and NVIDIA fits the clock-gen only to cover
  consumer boards on unsynced PCIe clocks. Partial bridging is fine: a link with no bridge parks in
  RXDET and needs no link mask, so you can bridge only the pairs you use. A bridge can be bought (NVIDIA
  2-slot and 3-slot, a rare 4-slot for the 3090 line, or a Chinese clone) or fabbed: the pin traces are
  straightforward to replicate on a board from JLCPCB or similar, and the connectors, not the PCB, are
  the cost (roughly a thousand for connectors against a few hundred for ten boards). P2P across two
  cards on separate CPU root complexes can kernel-panic the host, so keep a P2P pair on one root complex.

## Software and references

Third-party community code, offered as pointers. Read before you run, and run only against a card you
mean to modify.

```
Glitch rig and firmware (8GB SKU)
  kate.land ga100vfi       github.com/kate-land/ga100vfi            the original research toolchain
  dalzyyy pico-ga100vfi    github.com/dalzyu/pico-ga100vfi          Pico 2 tool with feedback + state verify (recommended start)
  rp2040-glitch-tool       github.com/JosiahWhite/rp2040-glitch-tool  RP2040 USB-CDC I2C glitch firmware
  mello glitch-loop        gist.github.com/JosiahWhite/ab0b13461af4e1716e79ac629755642c  drive-to-FF-writable loop
  gpu-unlock               github.com/Zagitta/gpu-unlock            pico glitch firmware; 3.0.0-beta clean-room unlocker (~23 W idle)
  wake-and-break           github.com/blasty/wake-and-break         glitch tooling

Fuse / FF / floorsweep
  cmp170hx-ffcalc          github.com/sayhellotojungle/cmp170hx-ffcalc  FF-record calculator (feature to FF word)
  ff_calc / ff_burn        community Discord archive (ff_burn.zip)   recipe-driven FF calculator + burner, 8GB glitched cards
  gpcprobe                 github.com/matstatman/gpcprobe           GPC / floorsweep reader
  nvidia-asic-quality      github.com/Panchovix/nvidia-asic-quality defect / ASIC-quality reader
  cmpunlocker              github.com/asm64-hooligan/cmpunlocker     the software (SEC2-ROP/host) unlocker and driver path

Flash
  nvflashk                 github.com/y0usaf/nvflashk-linux          cross-flash / board-id bypass (Windows docs: TechPowerUp thread 312608)
  nv-uefi-unlocker         github.com/physicsdolphin/nv-uefi-unlocker  UEFI-side Above-4G / ReBAR unlocker

Drivers / features
  open-gpu-kernel-modules  github.com/aikitoria/open-gpu-kernel-modules (610.57.04-p2p-v3)  BAR1 P2P for GA100
  vGPU driver archive      nvidiavgpuarchive.github.io               GRID / vGPU host drivers (enables WDDM on Windows)
  GeForce-SRIOV            reddit r/VFIO "geforcesriov"              SR-IOV / vGPU enablement writeup

Memory / HBM tuning (stock 170HX VBIOS)
  hbm-vhbm-timings-remapper github.com/repeaterdroid/cmp170hx-hbm-vhbm-timings-remapper  pre-driver HBMVDD (MP2888B 0x26), 3-way CL=46 Strap-7 timings, 1728 vs 1512 MHz eye physics, RRL row-remapper enable (~3 TB/s, no flash)
  mig-nvdec-nvjpg-ofa       github.com/repeaterdroid/cmp170hx-mig-nvdec-nvjpg-ofa-unlock  companion hardware-feature unlock write-up

VBIOS
  A100 PCIe VBIOS          HPE A100 40GB / 80GB updater images extract cleanly; TechPowerUp VGA BIOS collection
  vix-loader               github.com/Panchovix/nvidia-linux-vbios-vix-loader  Linux: load a modified VBIOS via the driver, skips signature verification (TDP / VF / clocks / power)

Board repair and schematics
  teardown and repair      niconiconi.neocities.org/posts/nvidia-cmp-170hx-review/  power tree, rail map, board repair (the 5V/PS_5V_PGOOD short, PEXVDD, ENABLE sequencing) with A100 schematic pages

Theory and reference
  the glitch write-up      blog.kate.land/posts/using-voltage-glitching-to-unlock-the-a100/
  silicon lottery          deced.github.io/CMP-170HX-GAMBLE/
```

**On the FF planner.** The community `ff_calc` / `ff_burn` pair is a useful way to inventory a card and
compute its per-card FF map: `ff_calc.py --recipe all` reads the card and writes an `ff_calc_<serial>.txt`
with the calculations and FF records for the features it knows; `ff_burn.py <that file>` dry-runs, and
`--yes-burn` writes, taking a card already in Goldilocks and running the re-sense itself, or a card
re-sensed beforehand. It is good for finding where your own plan has the wrong bits. Treat its output as
a calculator result, never an authority: its author warns that mistakes may exist, that parts of a
sample recipe carry card-specific trimcodes that must not be copied, and that you must verify each record
by hand under both layouts (Part 3) before you burn. SW-IFF-test the whole plan first.

## Provenance and limits

Built 2026-11-18, extended 2026-11-19, 2026-11-20 and 2026-12-14, compiled from the published,
read-back-verified work of independent researchers and cross-checked against a reconciled GA100 register
map and a verified ordered burn sequence (over 26,000 messages across the server's technical channels).
The 2026-11-20 pass worked the existing corpus plus a first-hand operator field report (it was not a
fresh harvest): the Goldilocks confirm registers and the pre-burn re-sense, the card-dependence of
re-glitching and the true meaning of `GFW_BOOT = 0x1`, the memory-clock behavior after the A100 rebrand,
the NVLink refclk and solder-bridge options, and a note on the community FF planner. The 2026-12-14 pass
re-harvested the server, folded the `summary-so-far` digest since 2026-11-19, and mined the glitch
channel for Part 8: the 43-card campaign model and its FF-population voltage window (Part 2a), the
6,000-card silicon-lottery scan (Part 4b), the separated SR-IOV (D19, `C2/O46`)
and MSI-X (full `MAGIC_D`, `C2/O47`) burns (Parts 4 and 6), and the new problem-and-fix entries in Part 8
(host-race driver failures, platform-and-temperature glitch yield, the BAR0-all-ones riser case, the
InfoROM no-programmer graft, the signed-VBIOS memclk route, and the QUADRO, card-wake and
ReBAR-during-burn findings). It also added the MP2888B VRM write-protect unlock and the FF-routed campaign
default (Part 2a), the force-Gen1-for-the-flash step and the stay-on-CMP-VBIOS-versus-flash decision
(Part 5), pre-driver HBM voltage and `CL=46` timing tuning (Part 6), and board-level recovery in Part 8
(the campaign-exit VRM restore and the power-on-sequencing repair with its power tree), drawing on two
community write-ups cited in the references. Addresses, offsets and record values
are included only where sources agree; where they differ, the read-back-verified value is used and the
alternative noted. The floorsweep and identity records are card-specific and must be derived per die,
not copied. The authors have not reproduced the full process end to end, so verify every value on your
own hardware before burning. Leak-derived signing and license key material is deliberately excluded; the
MP2888B VRM write-protect password is included (Part 2a) as a power-controller unlock already public in
the open glitch tools. Provided for
research and education, as-is, with no warranty.
