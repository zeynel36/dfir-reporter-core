"""$UsnJrnl:$J (MFTECmd CSV): parsing, routing, and the rules that use it."""

from __future__ import annotations

from datetime import datetime, timedelta

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections  # noqa: I001
from dfir_reporter.coverage import evidence_coverage
from dfir_reporter.ingest import classify
from dfir_reporter.parsers.dispatch import detect_parser
from dfir_reporter.parsers.usn_parser import parse_usnjrnl_csv

HEADER = ("Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,"
          "ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes,"
          "OffsetToData,SourceFile\n")
T0 = datetime(2026, 3, 2, 9, 0, 0)


def _row(name, entry, reasons, seconds=0, parent=r".\Users\u\Documents", usn=1):
    stamp = (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S.%f")
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    return (f'{name},{ext},{entry},2,500,1,"{parent}",{usn},{stamp},{reasons},Archive,0,'
            f"C:\\$Extend\\$J\n")


def _write(tmp_path, rows) -> object:
    path = tmp_path / "20260302_MFTECmd_$J_Output.csv"
    path.write_text(HEADER + "".join(rows), encoding="utf-8")
    return path


def test_one_event_per_operation_and_filtered_rows_are_not_loss(tmp_path) -> None:
    path = _write(tmp_path, [
        _row("a.txt", 10, "FileCreate", 0), _row("a.txt", 10, "FileCreate|DataExtend", 0),
        _row("a.txt", 10, "FileCreate|DataExtend|Close", 1),
        _row("a.txt", 10, "DataOverwrite|Close", 5),
        _row("b.doc", 11, "FileDelete|Close", 9),
        _row("c.lockbit", 12, "RenameNewName", 12)])
    stats: dict = {}
    events = parse_usnjrnl_csv(path, stats=stats)
    assert [(e.timestamp_type, e.filename) for e in events] == [
        ("created", "a.txt"), ("deleted", "b.doc"), ("renamed", "c.lockbit")]
    assert events[0].path == r".\Users\u\Documents\a.txt"
    assert stats["rows_filtered"] == 3 and stats["rows_skipped"] == 0
    assert stats["rows_ok"] == 6


def test_routed_as_journal_not_as_mft(tmp_path) -> None:
    path = _write(tmp_path, [_row("a.txt", 10, "FileCreate|Close")])
    assert detect_parser(path) is parse_usnjrnl_csv
    assert classify(path).spec.key == "usnjrnl"
    events = parse_usnjrnl_csv(path)
    assert "mft" not in evidence_coverage(events).missing


def test_mass_rename_to_one_extension_is_ransomware(tmp_path) -> None:
    rows = [_row(f"f{i}.docx.lockbit", 100 + i, "RenameNewName", i,
                 parent=rf".\Users\u\Dir{i % 4}") for i in range(120)]
    events = parse_usnjrnl_csv(_write(tmp_path, rows))
    titles = [f.title for f in run_all_detections(events, DetectionConfig(lang="en"))]
    assert any("encrypt" in t.lower() for t in titles), titles


def test_prefetch_wipe_and_deleted_event_log(tmp_path) -> None:
    def deleted(name, i, parent=r".\Windows\Prefetch"):
        return _row(name, 300 + i, "FileDelete|Close", i, parent=parent)

    def fires(rows) -> bool:
        events = parse_usnjrnl_csv(_write(tmp_path, rows))
        return any(f.title.startswith("Evidence files deleted")
                   for f in run_all_detections(events, DetectionConfig(lang="en")))

    assert fires([deleted(f"APP{i}.EXE-1234ABCD.pf", i) for i in range(25)])
    assert not fires([deleted(f"APP{i}.EXE-1234ABCD.pf", i) for i in range(5)])
    assert fires([deleted("Security.evtx", 1, parent=r".\Windows\System32\winevt\Logs")])


def test_real_journal_windows_updates_are_not_ransomware() -> None:
    """A real $J (DFIR Artifact Museum, see tests/data/usnjrnl/SOURCES.md): hundreds
    of .NET *.ni.dll.aux and PowerShell *.cdxml files written by Windows itself
    must not read as mass encryption; the real MFTECmd header (no ParentPath) is
    routed and parsed."""
    from pathlib import Path

    path = Path(__file__).parent / "data" / "usnjrnl" / "szechuan_windows_components_J.csv"
    assert detect_parser(path) is parse_usnjrnl_csv
    events = parse_usnjrnl_csv(path)
    assert len(events) > 400 and all(e.path.startswith("[") for e in events)
    titles = [f.title for f in run_all_detections(events, DetectionConfig(lang="en"))]
    assert not any("encrypt" in t.lower() for t in titles), titles
