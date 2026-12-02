"""Tests for SRUM, ShellBags and browser-history parsing and their rules."""

from __future__ import annotations

import csv
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import import_folder
from dfir_reporter.parsers.activity_parser import (
    parse_browser_history_csv,
    parse_sbecmd_csv,
    parse_srum_app_csv,
    parse_srum_network_csv,
)
from dfir_reporter.parsers.dispatch import detect_parser

MB = 1024 * 1024


def _csv(path: Path, columns: list[str], rows: list[dict]) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in columns})
    return path


SRUM_NET = ["Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "SidType", "Sid", "UserName",
            "AppId", "BytesReceived", "BytesSent", "InterfaceLuid", "InterfaceType", "ProfileName"]
SRUM_APP = ["Id", "Timestamp", "ExeInfo", "UserName", "BackgroundBytesRead",
            "BackgroundBytesWritten", "ForegroundBytesRead", "ForegroundBytesWritten"]
SBECMD = ["BagPath", "Slot", "NodeSlot", "MruPosition", "AbsolutePath", "ShellType", "Value",
          "CreatedOn", "ModifiedOn", "AccessedOn", "LastWriteTime", "FirstInteracted",
          "LastInteracted", "HasExplored"]
BHV = ["URL", "Title", "Visit Time", "Visit Count", "Visited From", "Visit Type",
       "Web Browser", "User Profile"]


def _srum_rows() -> list[dict]:
    rows = []
    for hour in range(4):
        rows.append({"Id": str(hour), "Timestamp": f"2026-01-10 0{hour}:00:00",
                     "ExeInfo": r"\device\harddiskvolume3\users\bob\appdata\local\temp\rclone.exe",
                     "UserName": "CORP\\bob", "BytesSent": str(30 * MB), "BytesReceived": "100",
                     "InterfaceType": "IF_TYPE_ETHERNET_CSMACD"})
        rows.append({"Id": f"c{hour}", "Timestamp": f"2026-01-10 0{hour}:00:00",
                     "ExeInfo": r"\device\harddiskvolume3\program files\google\chrome\application\chrome.exe",
                     "UserName": "CORP\\bob", "BytesSent": str(50 * MB), "BytesReceived": "1"})
    return rows


def test_srum_network_usage(tmp_path: Path) -> None:
    path = _csv(tmp_path / "20260110_SrumECmd_NetworkUsages_Output.csv", SRUM_NET, _srum_rows())
    assert detect_parser(path) is parse_srum_network_csv
    events = parse_srum_network_csv(path)
    assert len(events) == 8 and events[0].user == "CORP\\bob"
    found = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
             if f.title.startswith("High upload volume")]
    # rclone: 120 MB >= 50 MB (tool threshold) -> HIGH; chrome: 200 MB < 500 MB -> nothing
    assert len(found) == 1 and str(found[0].severity) == "HIGH"
    assert found[0].mitre_techniques == ["T1567.002"] and "rclone.exe" in found[0].title
    # chrome is installed software / a browser: never reported, whatever the threshold
    cfg = DetectionConfig(lang="en")
    cfg.srum_exfil_min_mb = 150
    found = [f for f in run_all_detections(events, cfg) if f.title.startswith("High upload")]
    assert [f.mitre_techniques for f in found] == [["T1567.002"]]


def test_srum_app_usage_parsed(tmp_path: Path) -> None:
    path = _csv(tmp_path / "x_AppResourceUseInfo_Output.csv", SRUM_APP, [
        {"Id": "1", "Timestamp": "2026-01-10 05:00:00", "ExeInfo": r"c:\tools\mimikatz.exe",
         "UserName": "bob", "ForegroundBytesWritten": "4096", "BackgroundBytesWritten": "0"}])
    assert detect_parser(path) is parse_srum_app_csv
    events = parse_srum_app_csv(path)
    assert [e.filename for e in events] == ["mimikatz.exe"]


def test_shellbags_admin_share(tmp_path: Path) -> None:
    path = _csv(tmp_path / "sbecmd.csv", SBECMD, [
        {"BagPath": "BagMRU\\0", "AbsolutePath": r"\\FS01\C$\Finance", "ShellType": "Network",
         "FirstInteracted": "2026-01-10 06:00:00", "LastInteracted": "2026-01-10 07:00:00"},
        {"BagPath": "BagMRU\\1", "AbsolutePath": r"\\FS01\Shared\Docs", "ShellType": "Network",
         "LastWriteTime": "2026-01-10 06:30:00"},
        {"BagPath": "BagMRU\\2", "AbsolutePath": r"C:\Users\bob\Desktop", "ShellType": "Directory",
         "LastWriteTime": "2026-01-10 06:30:00"},
    ])
    assert detect_parser(path) is parse_sbecmd_csv
    events = parse_sbecmd_csv(path)
    assert len(events) == 4  # two interaction times for the first bag
    share = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
             if "T1021.002" in f.mitre_techniques]
    assert len(share) == 1 and "FS01" in share[0].description
    assert len(share[0].supporting_events) == 2


def test_browser_history_egress_and_ip_download(tmp_path: Path) -> None:
    path = _csv(tmp_path / "history.csv", BHV, [
        {"URL": "https://mega.nz/file/abc", "Title": "MEGA", "Visit Time": "2026-01-10 08:00:00",
         "Web Browser": "Chrome", "User Profile": r"C:\Users\bob"},
        {"URL": "http://198.51.100.9:8080/a/update.exe", "Title": "",
         "Visit Time": "2026-01-10 08:05:00", "Web Browser": "Edge", "User Profile": r"C:\Users\bob"},
        {"URL": "https://www.example.com/", "Title": "Example", "Visit Time": "2026-01-10 08:06:00",
         "Web Browser": "Edge", "User Profile": r"C:\Users\bob"},
        {"URL": "chrome://settings", "Title": "", "Visit Time": "2026-01-10 08:07:00"},
    ])
    assert detect_parser(path) is parse_browser_history_csv
    events = parse_browser_history_csv(path)
    assert len(events) == 3 and events[0].user == "bob" and events[1].raw["Domain"] == "198.51.100.9"
    findings = run_all_detections(events, DetectionConfig(lang="en"))
    assert any("T1567.002" in f.mitre_techniques for f in findings)        # mega.nz
    ipdl = [f for f in findings if "T1105" in f.mitre_techniques]
    assert len(ipdl) == 1 and "update.exe" in ipdl[0].description


def test_import_folder_recognises_activity_sources(tmp_path: Path) -> None:
    src = tmp_path / "kape"
    src.mkdir()
    _csv(src / "net.csv", SRUM_NET, _srum_rows())
    _csv(src / "bags.csv", SBECMD, [{"BagPath": "b", "AbsolutePath": r"\\H\ADMIN$",
                                     "ShellType": "Network", "LastWriteTime": "2026-01-10 06:00:00"}])
    _csv(src / "hist.csv", BHV, [{"URL": "https://a.example/", "Title": "t",
                                  "Visit Time": "2026-01-10 06:00:00"}])
    result = import_folder(src, case_id="C1", evidence_root=str(src), lang="en")
    assert sorted(s.source_type for s in result.imported) == ["browser", "shellbags", "srum"]
