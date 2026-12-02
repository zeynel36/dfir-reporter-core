"""Raw .evtx files read without EvtxECmd (parsers/evtx_native.py): the events,
the rules on them, damaged files, folder import and the KAPE double-count guard."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import import_folder
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.evtx_native import parse_evtx

DATA = Path(__file__).parent / "data" / "evtx"
CREATED = DATA / "local_user_created.evtx"
ADMIN = DATA / "local_admin_add.evtx"


def test_records_become_timeline_events() -> None:
    stats: dict = {}
    events = parse_evtx(CREATED, "en", stats=stats)
    assert [e.event_id for e in events] == [4720, 4732]
    first = events[0]
    assert first.host == "jump01" and first.user == "hacking-local-acct"
    assert first.event_type == "Account Created" and first.raw["Channel"] == "Security"
    assert first.timestamp.tzinfo is not None
    assert stats["events"] == 2 and stats["malformed_lines"] == 0


def test_rules_fire_on_native_events() -> None:
    events = parse_evtx(CREATED, "en") + parse_evtx(ADMIN, "en")
    titles = [f.title for f in run_all_detections(events, DetectionConfig(lang="en"))
              if not f.benign_reason]
    assert any("privileged group" in t for t in titles), titles


@pytest.mark.parametrize("damage", ["cut_mid_chunk", "cut_header", "garbage", "empty",
                                    "flipped_chunk"])
def test_damaged_logs_are_counted_not_silent(tmp_path, damage) -> None:
    data = ADMIN.read_bytes()
    damaged = {
        "cut_mid_chunk": data[:4096 + 2000],
        "cut_header": data[:100],
        "garbage": b"\x00" * 5000,
        "empty": b"",
        "flipped_chunk": data[:4096 + 600] + b"\xff" * 50 + data[4096 + 650:],
    }[damage]
    path = tmp_path / f"{damage}.evtx"
    path.write_bytes(damaged)
    stats: dict = {}
    events = parse_evtx(path, stats=stats)           # never raises
    assert events == []
    assert stats["malformed_lines"] >= 1


def test_dispatch_routes_evtx_and_keeps_language() -> None:
    assert detect_parser(CREATED) is parse_evtx
    assert parse_artifact(CREATED, lang="tr")[0].description.startswith("Hesap oluşturuldu")


def test_folder_import_reads_raw_logs(tmp_path) -> None:
    for src in (CREATED, ADMIN):
        shutil.copy(src, tmp_path / src.name)
    result = import_folder(tmp_path, case_id="c")
    assert len(result.events) == 5
    assert {s.status for s in result.sources} == {"imported"}
    assert all(s.fmt == "evtx" for s in result.sources)


def test_raw_logs_next_to_their_evtxecmd_output_are_not_read_twice(tmp_path) -> None:
    shutil.copy(CREATED, tmp_path / CREATED.name)
    (tmp_path / "EvtxECmd_Output.csv").write_text(
        "TimeCreated,EventId,Channel,Computer,Payload\n"
        "2020-07-12 05:12:58,4720,Security,jump01,\n", encoding="utf-8")
    result = import_folder(tmp_path, case_id="c")
    raw = next(s for s in result.sources if s.filename == CREATED.name)
    assert raw.status == "duplicate" and raw.duplicate_of == "EvtxECmd_Output.csv"
    assert len(result.events) == 1


def test_raw_log_missing_from_a_partial_conversion_is_still_read(tmp_path) -> None:
    """The conversion names the logs it holds (SourceFile); a raw log it does
    not cover is imported instead of being skipped as a duplicate."""
    for src in (CREATED, ADMIN):
        shutil.copy(src, tmp_path / src.name)
    (tmp_path / "EvtxECmd_Output.csv").write_text(
        "TimeCreated,EventId,Channel,Computer,Payload,SourceFile\n"
        f"2020-07-12 05:12:58,4720,Security,jump01,,C:\\col\\{CREATED.name}\n",
        encoding="utf-8")
    result = import_folder(tmp_path, case_id="c")
    by_name = {s.filename: s for s in result.sources}
    assert by_name[CREATED.name].status == "duplicate"
    assert by_name[ADMIN.name].status == "imported"
    assert len(result.events) == 1 + by_name[ADMIN.name].normalized_records > 1
