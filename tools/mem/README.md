# HBM bad-block triage, physical mapper, and retirement kit helper

`tools/mem/` (reachable via `./cimp mem` and `./cimp start` Stage 2/7 `[M]`) provides three integrated HBM tools:

- **`mem_runner.py` (`./cimp mem run`):** SHA-256-pinned `memtest_vulkan` v0.5.0 runner (`--temp-driver`, `--local`,
  `--host`, or offline `--mock-log` / `--mock-nsmi` / `--mock-dmesg` replay), runtime ECC/Xid/Row-Remapper telemetry
  capture, card-bound `0600` receipts, and 12-code IFTTT next-step verdicts.
- **`hbm_topo.py` (`./cimp mem topo`):** read-only GA100 6-stack HBM2e physical layout decoder (Sites 0..5) from a
  `vfi_snap.py` snapshot or explicit `--fbp-disable` / `--fbp-defective` hex masks.
- **`badblk_plan.py` (`./cimp mem plan`, `./cimp mem compare`, `./cimp mem diag-snippet`):** read-only HBM bad-block
  triage, `HBM_DIAG` physical-address mapper, side-by-side card-bound receipt comparator, and fail-closed per-card
  open-kernel-module retirement kit generator.

Standard library only. `badblk_plan.py` and `hbm_topo.py` are strictly read-only on GPU, driver, and kernel state.

See [`docs/HBM_BAD_BLOCKS.md`](../../docs/HBM_BAD_BLOCKS.md) for the full guide covering fault classes,
64 KiB vs 2 MiB capacity trade-offs, ECC behavior, 80 GB FBP burn ordering, and rollback verification.

## Automated Test, Topology & Receipt Comparison

```sh
# Run SHA-256-pinned memtest_vulkan v0.5.0 with IFTTT next-step verdict (or replay offline with --mock-log)
./cimp mem run --temp-driver --card <label> --snapshot cold.json --save-receipt before.json
./cimp mem run --mock-log memtest.log --mock-nsmi nsmi.txt --mock-dmesg dmesg.log --json

# Decode 6-stack GA100 HBM2e physical topology (read-only)
./cimp mem topo cold.json

# Compare two card-bound receipts before/after unlock or page retirement (refuses cross-card pairing)
./cimp mem compare before.json after.json
```

## Quick Start (Offline Triage & Retirement Kit Workflow)

1. **Triage the failure log** to confirm whether the card has isolated weak cells (`FIXED_SINGLE_BIT` or
   `FIXED_CLUSTERED`) rather than thermal, voltage, or scattered errors:
   ```sh
   ./cimp mem plan memtest.log
   ```
2. **Print the temporary read-only `HBM_DIAG` trace snippet** and follow its rollback-first steps to capture
   the allocation's physical page map during a `memtest_vulkan` run:
   ```sh
   ./cimp mem diag-snippet
   ```
3. **Map Vulkan buffer offsets to exact 64 KiB physical HBM pages** using the `dmesg` lines captured in the
   same run:
   ```sh
   ./cimp mem plan memtest.log --diag-log hbm_diag.log
   ```
4. **Generate a private per-card retirement kit** (C snippet for `mem_mgr_ga100.c`, private JSON manifest, and
   `INSTALL_AND_ROLLBACK.md` checklist) keyed to the target GPU's hardware UUID (recommended so the mask follows
   the card if moved between PCIe slots or hosts; get it via `nvidia-smi --query-gpu=uuid --format=csv,noheader`):
   ```sh
   ./cimp mem plan memtest.log --diag-log hbm_diag.log \
       --export-dir ./card-retirement-kit \
       --gpu-uuid GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
       --card-label card3-64g
   ```
   (`--bdf 0000:41:00.0` is also supported for slot-bound matching if `--gpu-uuid` is omitted, or alongside
   `--gpu-uuid` as informational metadata.)
5. **Apply, verify, or roll back** using `INSTALL_AND_ROLLBACK.md` inside the exported directory.

## Advanced Options

```sh
# 80 GiB geometry after an 80 GB FBP fuse burn (always re-test and re-map after burning)
./cimp mem plan memtest_80g.log --diag-log hbm_diag_80g.log --vram-gib 80 --json

# Combine multiple HBM_DIAG capture files and pin a specific memory descriptor pointer
./cimp mem plan memtest.log --diag-log d1.log --diag-log d2.log --md 0xffff888123456000

# Inputs already verified as physical HBM addresses (for example from a physical test harness)
./cimp mem plan --addr 0xACCF5677C --physical --export-dir ./kit --bdf 0000:41:00.0

# Override the 256-page (16 MiB) soft cap up to the 512-page GA100 driver hard limit
./cimp mem plan mapped.log --physical --export-dir ./kit --gpu-uuid GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx --allow-large-blacklist
```

`--addr` and `--range` always parse hexadecimal, with or without a `0x` prefix (for example `40010000` and
`0x40010000` both parse as `0x40010000`). `--vram-gib` must be finite and within `0 < vram_gib <= 1024`.

## Safety Gates on `--export-dir`

Export is strictly fail-closed and writes nothing if any gate fails:

- Refuses raw Vulkan/CUDA buffer offsets (requires `--diag-log` physical mapping or explicit `--physical`).
- Refuses non-fenceable verdicts (`WIDESPREAD_OR_SCATTERED`, `CLEAN`, `INSUFFICIENT_EVIDENCE`, `NO_ADDRESSES_PARSED`, and `OUT_OF_VRAM_BOUNDS`,
  which is produced whenever any physical address exceeds `--vram-gib` VRAM capacity) and any out-of-range or
  truncated `HBM_DIAG` trace.
- Requires a valid GPU UUID (`--gpu-uuid GPU-...`, recommended so the mask follows the card across slots/hosts) or PCI BDF (`--bdf DDDD:BB:DD.F` / `BB:DD.F`).
- Refuses more than 256 retired 64 KiB pages (16 MiB) unless `--allow-large-blacklist` is explicitly set, and unconditionally hard-refuses more than 512 pages (`NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES` GA100 driver limit, above which `NV_ERR_BUFFER_TOO_SMALL` causes the driver to silently drop the entire blacklist).
- Requires `--export-dir` to be a new path that does not already exist inside an existing parent directory: existing
  directories are refused without modifying permissions or overwriting earlier kits.
- Creates the new export directory with mode `0700`, writes all kit files with mode `0600` (`O_EXCL | O_NOFOLLOW`),
  refuses symlinks, and cleans up partial files and the new directory if a write error occurs.
