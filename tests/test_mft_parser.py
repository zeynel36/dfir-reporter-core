"""Tests for the MFTECmd parser and the parser dispatcher."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from dfir_reporter.models import Severity, TimelineEvent
from dfir_reporter.parsers import (
    detect_parser,
    parse_artifact,
    parse_evtxecmd_csv,
    parse_mftecmd_csv,
)

DATA = Path(__file__).parent / "data"
MFT = DATA / "sample_mft.csv"
EVTX = DATA / "sample_evtxecmd.csv"


def test_mft_total_events() -> None:
    # 4 records: all-equal(1) + timestomp(2) + deleted(1) + dir(1) = 5 events.
    events = parse_mftecmd_csv(MFT)
    assert len(events) == 5
    assert all(isinstance(e, TimelineEvent) for e in events)
    assert all(e.source_artifact == "MFT" for e in events)
    assert all(e.timestamp.utcoffset() == timedelta(0) for e in events)
    assert all(e.severity is Severity.INFO for e in events)


def test_mft_macb_collapse_to_single_event() -> None:
    events = parse_mftecmd_csv(MFT)
    evil = [e for e in events if e.filename == "evil.exe"]
    assert len(evil) == 1  # coincident MACB times collapse into one event
    ttype = evil[0].timestamp_type
    for label in ("created", "modified", "accessed", "changed"):
        assert label in ttype
    assert evil[0].path == r"C:\Windows\Temp\evil.exe"
    assert evil[0].source_id == "5001-1"
    assert evil[0].event_type == "File"


def test_mft_timestomp_produces_two_events() -> None:
    events = parse_mftecmd_csv(MFT)
    report = sorted(e for e in events if e.filename == "report.docx")
    assert len(report) == 2
    created = next(e for e in report if e.timestamp_type == "created")
    assert created.timestamp.year == 2020
    other = next(e for e in report if e.timestamp_type != "created")
    assert other.timestamp.year == 2026
    assert "modified" in other.timestamp_type


def test_mft_deleted_file_marked() -> None:
    events = parse_mftecmd_csv(MFT)
    deleted = next(e for e in events if e.filename == "deleted_tool.exe")
    assert "(deleted)" in deleted.description


def test_mft_directory_event_type() -> None:
    events = parse_mftecmd_csv(MFT)
    directory = next(e for e in events if e.filename == "System32")
    assert directory.event_type == "Directory"


def test_detect_parser_routes_by_header() -> None:
    assert detect_parser(EVTX) is parse_evtxecmd_csv
    assert detect_parser(MFT) is parse_mftecmd_csv


def test_detect_parser_unknown(tmp_path: Path) -> None:
    unknown = tmp_path / "unknown.csv"
    unknown.write_text("ColA,ColB\n1,2\n", encoding="utf-8")
    assert detect_parser(unknown) is None


def test_parse_artifact_routes_and_handles_unknown(tmp_path: Path) -> None:
    mft_events = parse_artifact(MFT)
    assert mft_events and all(e.source_artifact == "MFT" for e in mft_events)

    evtx_events = parse_artifact(EVTX)
    assert evtx_events and all(e.source_artifact == "EventLog" for e in evtx_events)

    unknown = tmp_path / "unknown.csv"
    unknown.write_text("ColA,ColB\n1,2\n", encoding="utf-8")
    assert parse_artifact(unknown) == []
