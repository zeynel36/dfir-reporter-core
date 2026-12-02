"""Tests for the LECmd (LNK) and JLECmd (Jump List) parsers."""

from __future__ import annotations

from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import classify, import_folder
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.lnk_parser import parse_jlecmd_csv, parse_lecmd_csv
from dfir_reporter.parsers.mft_parser import parse_mftecmd_csv

LECMD_CSV = (
    "SourceFile,SourceCreated,SourceModified,SourceAccessed,TargetCreated,TargetModified,"
    "TargetAccessed,FileSize,RelativePath,WorkingDirectory,DriveType,VolumeSerialNumber,"
    "VolumeLabel,LocalPath,NetworkPath,CommonPath,Arguments,MachineID\n"
    "C:\\Users\\ali\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\maas_listesi.xlsx.lnk,"
    "2026-03-02 09:00:00,2026-03-02 11:30:00,2026-03-02 11:30:00,2026-02-01 10:00:00,"
    "2026-02-28 10:00:00,2026-03-02 11:30:00,52000,..\\..\\maas_listesi.xlsx,E:\\,"
    "Removable storage media (Floppy; USB),1234-ABCD,KINGSTON,E:\\maas_listesi.xlsx,,,,ws01\n"
    "C:\\Users\\ali\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\rapor.docx.lnk,"
    "2026-03-01 08:00:00,2026-03-01 08:00:00,2026-03-01 08:00:00,2026-02-01 10:00:00,"
    "2026-02-28 10:00:00,2026-03-01 08:00:00,1000,,,Fixed storage media (Hard drive),"
    "5678-EF00,,,\\\\fs01\\paylasim\\rapor.docx,,,ws01\n"
)
# JLECmd automatic-destinations output — it has an EntryNumber column that must
# NOT route it to the MFT parser.
JLECMD_CSV = (
    "SourceFile,SourceCreated,SourceModified,SourceAccessed,AppId,AppIdDescription,"
    "DestListVersion,LastUsedEntryNumber,MRU,EntryNumber,CreationTime,LastModified,Hostname,"
    "MacAddress,Path,InteractionCount,PinStatus,TargetCreated,TargetModified,TargetAccessed,"
    "FileSize,LocalPath\n"
    "C:\\Users\\ali\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\"
    "5f7b5f1e01b83767.automaticDestinations-ms,2026-01-01 00:00:00,2026-03-02 11:31:00,"
    "2026-03-02 11:31:00,5f7b5f1e01b83767,Quick Access,4,3,0,3,2026-03-02 11:00:00,"
    "2026-03-02 11:31:00,ws01,00:11:22:33:44:55,E:\\gizli\\musteri_db.zip,2,Unpinned,"
    "2026-02-01 10:00:00,2026-02-01 10:00:00,2026-03-02 11:31:00,9000000,"
    "E:\\gizli\\musteri_db.zip\n"
)


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_lecmd_routing_and_events(tmp_path: Path) -> None:
    path = _write(tmp_path, "lecmd.csv", LECMD_CSV)
    assert detect_parser(path) is parse_lecmd_csv
    assert classify(path).spec.key == "lnk"
    events = parse_artifact(path)
    # Row 1: first + last opened (two distinct times); row 2: identical -> one event.
    assert len(events) == 3
    usb = [e for e in events if e.path == "E:\\maas_listesi.xlsx"]
    assert {e.timestamp_type for e in usb} == {"first_opened", "last_opened"}
    assert "[removable]" in usb[0].description
    share = next(e for e in events if "fs01" in e.path)
    assert "[network]" in share.description
    assert all(e.host is None and e.source_artifact == "LNK" for e in events)
    assert usb[0].source_id == "maas_listesi.xlsx.lnk"


def test_jlecmd_is_not_mistaken_for_mft(tmp_path: Path) -> None:
    path = _write(tmp_path, "jl.csv", JLECMD_CSV)
    assert detect_parser(path) is parse_jlecmd_csv
    assert detect_parser(path) is not parse_mftecmd_csv
    assert classify(path).spec.key == "jumplist"
    events = parse_artifact(path)
    assert len(events) == 2
    assert all(e.filename == "musteri_db.zip" for e in events)
    assert "Quick Access" in events[0].description


def test_file_open_events_feed_ioc_matching(tmp_path: Path) -> None:
    path = _write(tmp_path, "jl.csv", JLECMD_CSV)
    ioc = _write(tmp_path, "ioc.txt", "musteri_db.zip\n")
    findings = run_all_detections(parse_artifact(path), DetectionConfig(lang="en"),
                                  ioc_file=ioc)
    assert any(f.source_engine == "ioc" for f in findings)


def test_folder_import_attributes_lnk_to_machine_folder(tmp_path: Path) -> None:
    from dfir_reporter.workflow import host_resolver

    _write(tmp_path, "placeholder", "")
    (tmp_path / "WS01").mkdir()
    _write(tmp_path / "WS01", "lecmd.csv", LECMD_CSV)
    result = import_folder(tmp_path, case_id="C", host_for=host_resolver(from_folder=True))
    assert {e.host for e in result.events} == {"WS01"}
