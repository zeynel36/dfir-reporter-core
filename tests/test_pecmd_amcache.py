"""Tests for the PECmd (prefetch) and AmcacheParser parsers + their dispatch."""

from __future__ import annotations

from pathlib import Path

from dfir_reporter.parsers.amcache_parser import parse_amcache_csv
from dfir_reporter.parsers.dispatch import detect_parser
from dfir_reporter.parsers.pecmd_parser import parse_pecmd_csv

DATA = Path(__file__).parent / "data"
PECMD = DATA / "sample_pecmd.csv"
AMCACHE = DATA / "sample_amcache.csv"


# --- PECmd ------------------------------------------------------------------ #
def test_pecmd_one_event_per_run_timestamp() -> None:
    events = parse_pecmd_csv(PECMD)
    # svchost_update: 3 runs, chrome: 2 runs, cmd: 1 run; BROKEN row skipped.
    by_exe = {}
    for e in events:
        by_exe.setdefault(e.filename, []).append(e)
    assert len(by_exe["SVCHOST_UPDATE.EXE"]) == 3
    assert len(by_exe["CHROME.EXE"]) == 2
    assert len(by_exe["CMD.EXE"]) == 1
    assert "BROKEN.EXE" not in by_exe  # ParsingError row skipped
    assert all(e.source_artifact == "Prefetch" for e in events)
    assert all(e.timestamp_type == "run" for e in events)
    assert all(e.event_type == "Program Execution" for e in events)


def test_pecmd_path_recovered_and_volume_stripped() -> None:
    events = parse_pecmd_csv(PECMD)
    evil = next(e for e in events if e.filename == "SVCHOST_UPDATE.EXE")
    # Full path recovered from FilesLoaded, \VOLUME{...} prefix stripped.
    assert evil.path == r"\USERS\PUBLIC\SVCHOST_UPDATE.EXE"
    assert "run count 3" in evil.description
    assert evil.source_id == "SVCHOST_UPDATE.EXE-1A2B3C4D.pf"
    assert evil.host is None  # prefetch has no hostname


# --- Amcache ---------------------------------------------------------------- #
def test_amcache_events_with_sha1() -> None:
    events = parse_amcache_csv(AMCACHE)
    # 4 rows; the no-timestamp row is skipped.
    assert len(events) == 3
    evil = next(e for e in events if e.filename == "svchost_update.exe")
    assert evil.source_artifact == "Amcache"
    assert evil.timestamp_type == "lastwrite"
    assert evil.path == r"C:\Users\Public\svchost_update.exe"
    assert "sha1 d2c1a9f0" in evil.description.lower()
    # SHA-1 preserved in the raw row for IOC matching.
    assert evil.raw["SHA1"].lower().startswith("d2c1a9f0")


# --- dispatch --------------------------------------------------------------- #
def test_dispatch_detects_pecmd_and_amcache() -> None:
    assert detect_parser(PECMD) is parse_pecmd_csv
    assert detect_parser(AMCACHE) is parse_amcache_csv
