"""Artifact parsers that turn tool CSV output into :class:`TimelineEvent` objects.

EvtxECmd, MFTECmd, PECmd (prefetch), and AmcacheParser are implemented, with
header-based auto-detection (:func:`parse_artifact`). RECmd and KAPE-module
parsers are added later.
"""

from __future__ import annotations

from .amcache_parser import parse_amcache_csv
from .dispatch import detect_parser, parse_artifact
from .evtx_parser import parse_evtxecmd_csv, parse_evtxecmd_json
from .mft_parser import parse_mftecmd_csv
from .pecmd_parser import parse_pecmd_csv

__all__ = [
    "parse_evtxecmd_csv",
    "parse_evtxecmd_json",
    "parse_mftecmd_csv",
    "parse_pecmd_csv",
    "parse_amcache_csv",
    "detect_parser",
    "parse_artifact",
]
