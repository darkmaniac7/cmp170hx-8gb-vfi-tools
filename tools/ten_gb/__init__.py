"""CiMP 10 GB CMP 170HX (0x2082) AIO unlock, 48 GiB probe, and post-unlock diagnostics.

Adapted from mattbelli/cmpctl (MIT License; see LICENSE-cmpctl) with CiMP strict
burn ordering (Green/Yellow FF -> Column fuses -> Red FF -> DEVIDA/DEVIDB last),
fail-closed volatile PRAMIN stack probing, and integrated SM/BF16 qualification.
"""
from __future__ import annotations

__all__ = [
    "constants",
    "state",
    "bar0",
    "intake",
    "probe48g",
    "column_plan",
    "ff_plan",
    "tpc_matrix",
    "rir",
    "burn",
    "inforom",
    "a100_vbios",
    "qualify",
    "sim",
]
