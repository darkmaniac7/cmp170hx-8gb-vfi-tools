# HBM bad-block triage, physical mapper, and retirement kit helper

`badblk_plan.py` (also reachable as `./cimp mem`) is a read-only HBM diagnostic, physical-address mapper, and
per-card open-kernel-module retirement kit generator for CMP 170HX cards that report memory errors in
`memtest_vulkan` or `cuda_memtest`.

Read-only on GPU, driver, and kernel state. Standard library only.

See [`docs/HBM_BAD_BLOCKS.md`](../../docs/HBM_BAD_BLOCKS.md) for the full guide covering fault classes,
64 KiB vs 2 MiB capacity trade-offs, ECC behavior, 80 GB FBP burn ordering, and rollback verification.

## Quick Start (Rookie Workflow)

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
   `INSTALL_AND_ROLLBACK.md` checklist) keyed to the target GPU's exact PCI BDF:
   ```sh
   ./cimp mem plan memtest.log --diag-log hbm_diag.log \
       --export-dir ./card-retirement-kit --bdf 0000:41:00.0 --card-label slot3-64g
   ```
5. **Apply, verify, or roll back** using `INSTALL_AND_ROLLBACK.md` inside the exported directory.

## Advanced Options

```sh
# 80 GiB geometry after an 80 GB FBP fuse burn (always re-test and re-map after burning)
./cimp mem plan memtest_80g.log --diag-log hbm_diag_80g.log --vram-gib 80 --json

# Combine multiple HBM_DIAG capture files and pin a specific memory descriptor pointer
./cimp mem plan memtest.log --diag-log d1.log --diag-log d2.log --md 0xffff888123456000

# Inputs already verified as physical HBM addresses (for example from a physical test harness)
./cimp mem plan --addr 0xACCF5677C --physical --export-dir ./kit --bdf 0000:41:00.0

# Override the 1024-page (64 MiB) export cap only for confirmed, stable localized defects
./cimp mem plan mapped.log --physical --export-dir ./kit --bdf 0000:41:00.0 --allow-large-blacklist
```

`--addr` and `--range` always parse hexadecimal, with or without a `0x` prefix (for example `40010000` and
`0x40010000` both parse as `0x40010000`). `--vram-gib` must be finite and within `0 < vram_gib <= 1024`.

## Safety Gates on `--export-dir`

Export is strictly fail-closed and writes nothing if any gate fails:

- Refuses raw Vulkan/CUDA buffer offsets (requires `--diag-log` physical mapping or explicit `--physical`).
- Refuses non-fenceable verdicts (`WIDESPREAD_OR_SCATTERED`, `CLEAN`, `NO_ADDRESSES_PARSED`, and `OUT_OF_VRAM_BOUNDS`,
  which is produced whenever any physical address exceeds `--vram-gib` VRAM capacity) and any out-of-range or
  truncated `HBM_DIAG` trace.
- Requires a valid PCI BDF (`DDDD:BB:DD.F` or `BB:DD.F`) so the generated C snippet matches only that GPU.
- Refuses more than 1024 retired 64 KiB pages (64 MiB) unless `--allow-large-blacklist` is explicitly set.
- Requires `--export-dir` to be a new path that does not already exist inside an existing parent directory: existing
  directories are refused without modifying permissions or overwriting earlier kits.
- Creates the new export directory with mode `0700`, writes all kit files with mode `0600` (`O_EXCL | O_NOFOLLOW`),
  refuses symlinks, and cleans up partial files and the new directory if a write error occurs.
