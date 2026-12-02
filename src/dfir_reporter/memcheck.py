"""Will this evidence fit in memory? A cheap estimate taken before analysis.

The pipeline keeps the whole timeline in RAM. Measured peaks (PERFORMANCE.md)
track the input size closely: 633 MB of CSV → 1.58 GB peak, 3.17 GB → 7.77 GB,
so roughly 2.5× the evidence bytes. This module sums the evidence that would be
parsed, applies that factor and compares it with the memory the machine has
free — local only, nothing is read beyond file sizes.
"""

from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import dataclass
from pathlib import Path

#: Peak working set per byte of evidence (measured, see module docstring).
PEAK_FACTOR = 2.5
#: Warn when the estimate exceeds this share of the currently free memory.
WARN_SHARE = 0.8

#: Files that sit in collections but are never parsed into the timeline
#: (memory images, swap, disk images, archives); counting them would only
#: produce false alarms.
_NOT_PARSED_SUFFIXES = frozenset((
    ".raw", ".mem", ".vmem", ".dmp", ".lime", ".aff4", ".e01", ".ex01", ".vmdk",
    ".vhd", ".vhdx", ".dd", ".img", ".iso", ".zip", ".7z", ".rar", ".gz", ".tar",
    ".exe", ".dll", ".sys", ".msi", ".pdf", ".docx", ".jpg", ".png", ".mp4",
))
_NOT_PARSED_NAMES = frozenset(("pagefile.sys", "hiberfil.sys", "swapfile.sys"))


@dataclass(frozen=True)
class MemoryEstimate:
    evidence_bytes: int
    estimated_peak: int
    available: int | None      # free physical memory now (None: unknown platform)

    @property
    def risky(self) -> bool:
        return self.available is not None and self.estimated_peak > self.available * WARN_SHARE


def evidence_bytes(folder: str | Path) -> int:
    """Total size of the files under ``folder`` that analysis would parse."""
    total = 0
    for root, _dirs, files in os.walk(folder):
        for name in files:
            lower = name.lower()
            if lower in _NOT_PARSED_NAMES or Path(lower).suffix in _NOT_PARSED_SUFFIXES:
                continue
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def available_memory() -> int | None:
    """Free physical memory in bytes, or None when it cannot be read."""
    if sys.platform == "win32":
        class _Status(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

        status = _Status()
        status.dwLength = ctypes.sizeof(_Status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullAvailPhys)
        return None
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def estimate(folder: str | Path) -> MemoryEstimate:
    size = evidence_bytes(folder)
    return MemoryEstimate(size, int(size * PEAK_FACTOR), available_memory())
