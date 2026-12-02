"""ShimCache (AppCompatCacheParser CSV), $LogFile routing, and the warning for
a recognised file that produced no events."""

from __future__ import annotations

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections  # noqa: I001
from dfir_reporter.ingest import classify, import_folder, produced_nothing
from dfir_reporter.parsers.dispatch import detect_parser
from dfir_reporter.parsers.shimcache_parser import parse_shimcache_csv

HEADER = ("ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,"
          "SourceFile,FromSlack\n")


def _shim(tmp_path, rows) -> object:
    path = tmp_path / "20260302_Windows10_SYSTEM_AppCompatCache.csv"
    path.write_text(HEADER + "".join(rows), encoding="utf-8")
    return path


def _row(pos, path, stamp="2026-03-01 08:00:00", executed="NA", duplicate="False"):
    return f'1,{pos},"{path}",{stamp},{executed},{duplicate},C:\\evidence\\SYSTEM,False\n'


def test_entries_carry_the_two_caveats(tmp_path) -> None:
    path = _shim(tmp_path, [
        _row(0, r"C:\Users\u\AppData\Local\Temp\x.exe"),
        _row(1, r"C:\Windows\System32\cmd.exe", executed="Yes"),
        _row(2, r"C:\Windows\notepad.exe", stamp=""),                 # no time: skipped
        _row(3, r"C:\Users\u\AppData\Local\Temp\x.exe", duplicate="True")])
    stats: dict = {}
    events = parse_shimcache_csv(path, stats=stats)
    assert [e.filename for e in events] == ["x.exe", "cmd.exe"]
    assert "not when it ran" in events[0].description
    assert "presence only" in events[0].description
    assert "executed per the cache flag" in events[1].description
    assert stats["rows_skipped"] == 2
    assert detect_parser(path) is parse_shimcache_csv and classify(path).spec.key == "shimcache"


def test_attack_tool_in_shimcache_is_presence_not_execution(tmp_path) -> None:
    events = parse_shimcache_csv(_shim(tmp_path, [
        _row(0, r"C:\Users\Public\rclone.exe")]))
    tool = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
            if "rclone" in f.title.lower()]
    assert tool, "rclone in the ShimCache should be listed"
    assert str(tool[0].severity) in ("LOW", "MEDIUM")      # present, not executed


def test_logfile_is_unrecognised_not_parsed_as_mft(tmp_path) -> None:
    path = tmp_path / "20260302_MFTECmd_$LogFile_Output.csv"
    path.write_text("Lsn,TransactionId,RedoOperation,UndoOperation,EntryNumber,SequenceNumber,"
                    "FileName,ParentPath,SourceFile\n1,2,InitializeFileRecordSegment,Noop,40,"
                    "1,a.txt,.\\Users,C:\\$LogFile\n", encoding="utf-8")
    assert detect_parser(path) is None and classify(path) is None


def test_recognised_file_with_no_events_is_flagged(tmp_path) -> None:
    # An $MFT-shaped header whose rows carry no usable timestamp at all.
    (tmp_path / "mft.csv").write_text(
        "EntryNumber,SequenceNumber,InUse,ParentPath,FileName\n"
        "40,1,True,.\\Users,a.txt\n41,1,True,.\\Users,b.txt\n", encoding="utf-8")
    result = import_folder(tmp_path, case_id="c")
    source = result.imported[0]
    assert produced_nothing(source)


def test_shimcache_only_presence_uses_its_own_wording(tmp_path) -> None:
    events = parse_shimcache_csv(_shim(tmp_path, [
        _row(0, r"C:\Users\Public\Downloads\invoice.exe")]))
    found = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
             if "invoice.exe" in f.title]
    assert found, [f.title for f in run_all_detections(events, DetectionConfig(lang="en"))]
    assert "ShimCache" in found[0].description and "Amcache" not in found[0].description
