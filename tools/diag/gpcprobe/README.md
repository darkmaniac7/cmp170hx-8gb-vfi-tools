# gpcprobe

Read-only NVIDIA GA100 BAR0 register probe kernel module (`/dev/gpcprobe`) for
live inspection when `nvidia.ko` is loaded. Performs zero BAR0 writes.

## License and Attribution

`gpcprobe.c` is licensed under **GPL-2.0** (`SPDX-License-Identifier: GPL-2.0`),
adapted from `matstatman/gpcprobe` (and used in `mattbelli/cmpctl` v2 live
diagnostics). It is separate from the MIT-licensed repository components.

## Build and Load

Requires kernel headers for the running kernel (`linux-headers-$(uname -r)`):

```bash
make -C tools/diag/gpcprobe
sudo insmod tools/diag/gpcprobe/gpcprobe.ko
```

Unload when finished:

```bash
sudo rmmod gpcprobe
```
