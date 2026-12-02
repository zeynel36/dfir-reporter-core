"""Tests for RECmd batch CSV parsing and the registry rules."""

from __future__ import annotations

import csv
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import import_folder
from dfir_reporter.parsers.dispatch import detect_parser
from dfir_reporter.parsers.registry_parser import hive_user, parse_recmd_csv

COLUMNS = ["HivePath", "HiveType", "Description", "Category", "KeyPath", "ValueName",
           "ValueType", "ValueData", "ValueData2", "ValueData3", "Comment", "Recursive",
           "Deleted", "LastWriteTimestamp", "PluginDetailFile"]
SOFTWARE = r"C:\Windows\System32\config\SOFTWARE"
SYSTEM = r"C:\Windows\System32\config\SYSTEM"
NTUSER = r"C:\Users\bob\NTUSER.DAT"


def _row(hive, key, name, data, ts="2026-01-10 06:00:00", category="Persistence"):
    return {"HivePath": hive, "HiveType": hive.rsplit("\\", 1)[-1].upper(), "Description": "x",
            "Category": category, "KeyPath": key, "ValueName": name, "ValueType": "RegSz",
            "ValueData": data, "LastWriteTimestamp": ts}


ROWS = [
    # benign Run entry (Program Files) -> not reported
    _row(SOFTWARE, r"ROOT\Microsoft\Windows\CurrentVersion\Run", "SecurityHealth",
         r"%windir%\system32\SecurityHealthSystray.exe"),
    # malicious Run entry in the user hive
    _row(NTUSER, r"ROOT\Software\Microsoft\Windows\CurrentVersion\Run", "Updater",
         r"powershell -w hidden -enc SQBFAFgA"),
    _row(SOFTWARE, r"ROOT\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
         "Debugger", r"C:\Windows\System32\cmd.exe"),
    _row(SOFTWARE, r"ROOT\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit",
         r"C:\Windows\system32\userinit.exe,"),          # default -> not reported
    _row(SOFTWARE, r"ROOT\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell",
         r"explorer.exe, C:\Users\Public\svc.exe"),
    _row(SYSTEM, r"ROOT\ControlSet001\Services\evilsvc", "ImagePath",
         r"C:\Windows\Temp\evil.exe"),
    _row(SYSTEM, r"ROOT\ControlSet001\Services\Spooler", "ImagePath",
         r"%SystemRoot%\System32\spoolsv.exe"),          # benign -> not reported
    _row(SOFTWARE, r"ROOT\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "1"),
    _row(SOFTWARE, r"ROOT\Microsoft\Windows Defender\Exclusions\Paths", r"C:\Users\Public", "0"),
    _row(SYSTEM, r"ROOT\ControlSet001\Control\SecurityProviders\WDigest", "UseLogonCredential",
         "0x00000001 (1)"),
    _row(SYSTEM, r"ROOT\ControlSet001\Control\Terminal Server", "fDenyTSConnections", "1"),
    {"HivePath": SOFTWARE, "KeyPath": r"ROOT\x", "ValueName": "y", "LastWriteTimestamp": ""},
]


def _csv(path: Path, rows=ROWS) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in COLUMNS})
    return path


def test_parse_and_detect(tmp_path: Path) -> None:
    path = _csv(tmp_path / "20260110_RECmd_Batch_Kroll_Batch_Output.csv")
    assert detect_parser(path) is parse_recmd_csv
    stats: dict = {}
    events = parse_recmd_csv(path, stats=stats)
    assert len(events) == len(ROWS) - 1 and stats["rows_skipped"] == 1   # no timestamp
    assert events[1].user == "bob" and events[0].user is None
    assert events[0].timestamp_type == "lastwrite"

    findings = run_all_detections(events, DetectionConfig(lang="en"))
    reg = {t for f in findings if f.title.startswith(("Registry", "Security setting"))
           for t in f.mitre_techniques}
    assert reg == {"T1547.001", "T1546.008", "T1547.004", "T1543.003", "T1562.001",
                   "T1112", "T1003.001"}
    run = next(f for f in findings if "T1547.001" in f.mitre_techniques)
    assert len(run.supporting_events) == 1 and "Updater" in run.description
    defender = next(f for f in findings if "T1562.001" in f.mitre_techniques)
    assert str(defender.severity) == "HIGH" and len(defender.supporting_events) == 2
    assert not any("T1021.001" in f.mitre_techniques for f in findings)  # RDP denied


def test_rdp_enabled_is_low(tmp_path: Path) -> None:
    rows = [_row(SYSTEM, r"ROOT\ControlSet001\Control\Terminal Server", "fDenyTSConnections", "0")]
    events = parse_recmd_csv(_csv(tmp_path / "r.csv", rows))
    rdp = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
           if "T1021.001" in f.mitre_techniques]
    assert len(rdp) == 1 and str(rdp[0].severity) == "LOW"


def test_hive_user() -> None:
    assert hive_user(r"E:\C\Users\alice\AppData\Local\Microsoft\Windows\UsrClass.dat") == "alice"
    assert hive_user(SOFTWARE) is None


def test_import_folder_recognises_recmd(tmp_path: Path) -> None:
    src = tmp_path / "kape"
    src.mkdir()
    _csv(src / "recmd.csv")
    result = import_folder(src, case_id="C1", evidence_root=str(src), lang="en")
    assert [s.source_type for s in result.imported] == ["registry"]
    assert len(result.events) == len(ROWS) - 1
