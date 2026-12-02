"""SRUM (SrumECmd) parsing, routing and the exfiltration rule.

Column names follow SrumECmd's ``NetworkUsage`` / ``AppResourceUseInfo`` record
classes (EricZimmerman/Srum, ``SrumData/Srum.cs``): CsvHelper maps them as-is,
and SrumECmd writes ``<yyyyMMddHHmmss>_SrumECmd_<Table>_Output.csv``.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import import_folder
from dfir_reporter.parsers.activity_parser import (
    SRUM,
    SRUM_APP,
    SRUM_NET,
    parse_srum_app_csv,
    parse_srum_network_csv,
)
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact

MB = 1024 * 1024
SID = "S-1-5-21-1004336348-1177238915-682003330-1104"

NET_COLUMNS = ["Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "ExeTimestamp", "SidType",
               "Sid", "UserName", "UserId", "AppId", "BytesReceived", "BytesSent",
               "InterfaceLuid", "InterfaceType", "L2ProfileFlags", "L2ProfileId", "ProfileName"]
APP_COLUMNS = ["Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "ExeTimestamp", "SidType",
               "Sid", "UserName", "UserId", "AppId", "BackgroundBytesRead",
               "BackgroundBytesWritten", "BackgroundContextSwitches", "BackgroundCycleTime",
               "BackgroundNumberOfFlushes", "BackgroundNumReadOperations",
               "BackgroundNumWriteOperations", "FaceTime", "ForegroundBytesRead",
               "ForegroundBytesWritten", "ForegroundContextSwitches", "ForegroundCycleTime",
               "ForegroundNumberOfFlushes", "ForegroundNumReadOperations",
               "ForegroundNumWriteOperations"]

TEMP_EXE = r"\device\harddiskvolume3\users\bob\appdata\local\temp\svc_upd.exe"
T0 = datetime(2026, 1, 10, 1, 0, 0)


def _csv(path: Path, columns: list[str], rows: list[dict]) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in columns})
    return path


def _net(exe: str, sent_mb: float, hour: int = 0, user: str = "CORP\\bob",
         sid: str = SID) -> dict:
    stamp = T0 + timedelta(hours=hour)
    return {"Id": str(hour), "Timestamp": stamp.strftime("%Y-%m-%d %H:%M:%S"), "ExeInfo": exe,
            "SidType": "LocalSystem" if not user else "UserSid", "Sid": sid, "UserName": user,
            "UserId": "7", "AppId": "42", "BytesReceived": "2048",
            "BytesSent": str(int(sent_mb * MB)), "InterfaceLuid": "1689399632855040",
            "InterfaceType": "IF_TYPE_IEEE80211", "ProfileName": "CORP-WIFI"}


def _net_file(tmp_path: Path, rows: list[dict]) -> Path:
    return _csv(tmp_path / "20260111093000_SrumECmd_NetworkUsages_Output.csv", NET_COLUMNS, rows)


def _srum_findings(tmp_path: Path, rows: list[dict], cfg: DetectionConfig | None = None):
    events = parse_srum_network_csv(_net_file(tmp_path, rows))
    return [f for f in run_all_detections(events, cfg or DetectionConfig(lang="en"))
            if f.title.startswith("High upload volume (SRUM)")]


# --------------------------------------------------------------------- parser


def test_network_usage_event_carries_exe_user_sid_and_bytes(tmp_path: Path) -> None:
    path = _net_file(tmp_path, [_net(TEMP_EXE, 1.5), _net(TEMP_EXE, 0, hour=1, user="")])
    stats: dict = {}
    events = parse_srum_network_csv(path, stats=stats)
    assert len(events) == 2 and stats["rows_ok"] == 2
    first = events[0]
    assert first.source_artifact == SRUM and first.event_type == SRUM_NET
    assert first.timestamp_type == "interval_end" and first.host is None
    assert first.path == TEMP_EXE and first.filename == "svc_upd.exe"
    assert first.user == "CORP\\bob"
    assert "sent 1.5 MB" in first.description and "received 2.0 KB" in first.description
    assert SID in first.description and "IF_TYPE_IEEE80211" in first.description
    # no resolved name: the SID is the user
    assert events[1].user == SID and "sent 0 B" in events[1].description


def test_app_resource_use_event(tmp_path: Path) -> None:
    path = _csv(tmp_path / "20260111093000_SrumECmd_AppResourceUseInfo_Output.csv",
                APP_COLUMNS, [{"Id": "9", "Timestamp": "2026-01-10 05:00:00",
                               "ExeInfo": r"\device\harddiskvolume3\tools\7z.exe",
                               "Sid": SID, "UserName": "CORP\\bob",
                               "ForegroundBytesRead": str(3 * MB),
                               "ForegroundBytesWritten": str(2 * MB),
                               "BackgroundBytesWritten": str(MB), "BackgroundBytesRead": "0"}])
    events = parse_srum_app_csv(path)
    assert len(events) == 1 and events[0].event_type == SRUM_APP
    assert "disk read 3.0 MB, written 3.0 MB" in events[0].description
    assert events[0].filename == "7z.exe" and SID in events[0].description


def test_header_only_file_yields_nothing(tmp_path: Path) -> None:
    path = _net_file(tmp_path, [])
    stats: dict = {}
    assert parse_srum_network_csv(path, stats=stats) == []
    assert stats["total_rows"] == 0
    assert detect_parser(path) is parse_srum_network_csv


def test_truncated_file_keeps_intact_rows(tmp_path: Path) -> None:
    path = _net_file(tmp_path, [_net(TEMP_EXE, 1, hour=h) for h in range(5)])
    text = path.read_text(encoding="utf-8").rstrip("\n")
    path.write_text(text[: len(text) - 40], encoding="utf-8")   # cut inside the last row
    stats: dict = {}
    events = parse_srum_network_csv(path, stats=stats)
    assert len(events) >= 4
    assert stats["total_rows"] == 5


def test_rows_without_timestamp_or_exe_are_skipped(tmp_path: Path) -> None:
    rows = [_net(TEMP_EXE, 1), {**_net(TEMP_EXE, 1, hour=1), "Timestamp": ""},
            {**_net("", 1, hour=2)}]
    stats: dict = {}
    events = parse_srum_network_csv(_net_file(tmp_path, rows), stats=stats)
    assert len(events) == 1 and stats["rows_skipped"] == 2


# -------------------------------------------------------------------- routing


def test_dispatch_routes_both_srum_tables(tmp_path: Path) -> None:
    net = _net_file(tmp_path, [_net(TEMP_EXE, 1)])
    app = _csv(tmp_path / "x_SrumECmd_AppResourceUseInfo_Output.csv", APP_COLUMNS,
               [{"Timestamp": "2026-01-10 05:00:00", "ExeInfo": TEMP_EXE}])
    assert detect_parser(net) is parse_srum_network_csv
    assert detect_parser(app) is parse_srum_app_csv
    assert [e.event_type for e in parse_artifact(net)] == [SRUM_NET]


def test_import_folder_picks_up_srum_outputs(tmp_path: Path) -> None:
    root = tmp_path / "kape" / "SRUMDatabase"
    root.mkdir(parents=True)
    _csv(root / "20260111093000_SrumECmd_NetworkUsages_Output.csv", NET_COLUMNS,
         [_net(TEMP_EXE, 1, hour=h) for h in range(3)])
    _csv(root / "20260111093000_SrumECmd_AppResourceUseInfo_Output.csv", APP_COLUMNS,
         [{"Timestamp": "2026-01-10 05:00:00", "ExeInfo": TEMP_EXE, "UserName": "bob"}])
    result = import_folder(tmp_path / "kape", case_id="C1", evidence_root=str(tmp_path),
                           lang="en")
    srum = [s for s in result.imported if s.source_type == "srum"]
    assert len(srum) == 2 and {s.tool for s in srum} == {"SrumECmd"}
    assert {s.importer for s in srum} == {"parse_srum_network_csv", "parse_srum_app_csv"}
    assert sum(s.normalized_records for s in srum) == 4
    # imported here: dfir_reporter.coverage first in a fresh process hits an import cycle
    from dfir_reporter.coverage import evidence_coverage
    assert "srum" not in evidence_coverage(result.events).missing


# ------------------------------------------------------------------ detection


def test_large_upload_from_temp_in_24h_is_high(tmp_path: Path) -> None:
    rows = [_net(TEMP_EXE, 150, hour=h) for h in (0, 3, 6, 20)]      # 600 MB in 21 h
    found = _srum_findings(tmp_path, rows)
    assert len(found) == 1
    finding = found[0]
    assert str(finding.severity) == "HIGH"                # Temp is a suspicious folder
    assert finding.mitre_techniques == ["T1048"]
    assert "svc_upd.exe" in finding.title and "600.0 MB" in finding.title
    assert len(finding.supporting_events) == 4 and "150.0 MB" in finding.description


def test_single_srum_hour_above_threshold_from_appdata_is_medium(tmp_path: Path) -> None:
    exe = r"\device\harddiskvolume3\users\bob\appdata\roaming\syncer\syncer.exe"
    found = _srum_findings(tmp_path, [_net(exe, 520)])
    assert len(found) == 1 and str(found[0].severity) == "MEDIUM"


def test_same_volume_spread_over_days_does_not_fire(tmp_path: Path) -> None:
    # 4 x 150 MB, each 24 h apart: no 24-hour window reaches 500 MB.
    rows = [_net(TEMP_EXE, 150, hour=24 * d) for d in range(4)]
    assert _srum_findings(tmp_path, rows) == []


def test_installed_software_and_benign_uploaders_do_not_fire(tmp_path: Path) -> None:
    rows = [
        # installed software
        _net(r"\device\harddiskvolume3\program files\backupagent\agent.exe", 2000, hour=1),
        _net(r"\device\harddiskvolume3\windows\system32\svchost.exe", 900, hour=2),
        _net(r"c:\program files (x86)\vendor\upload.exe", 900, hour=3),
        # per-user installs of browsers / sync / meeting clients live in AppData
        _net(r"\device\harddiskvolume3\users\bob\appdata\local\google\chrome\application"
             r"\chrome.exe", 3000, hour=4),
        _net(r"\device\harddiskvolume3\users\bob\appdata\local\microsoft\onedrive\onedrive.exe",
             5000, hour=5),
        _net(r"\device\harddiskvolume3\users\bob\appdata\local\microsoft\teams\current\teams.exe",
             800, hour=6),
        # service names / Store app IDs carry no path
        _net("DiagTrack", 900, hour=7),
        _net("Microsoft.Windows.Photos_8wekyb3d8bbwe", 900, hour=8),
    ]
    assert _srum_findings(tmp_path, rows) == []


def test_below_threshold_does_not_fire_but_threshold_is_configurable(tmp_path: Path) -> None:
    rows = [_net(TEMP_EXE, 100, hour=h) for h in range(3)]            # 300 MB
    assert _srum_findings(tmp_path, rows) == []
    cfg = DetectionConfig.from_mapping({"srum": {"exfil_min_mb": 250}})
    cfg.lang = "en"
    assert len(_srum_findings(tmp_path, rows, cfg)) == 1


def test_known_transfer_tool_fires_from_a_tenth_wherever_installed(tmp_path: Path) -> None:
    rows = [
        _net(r"\device\harddiskvolume3\program files\rclone\rclone.exe", 60, hour=1),
        _net(r"\device\harddiskvolume3\program files (x86)\winscp\winscp.exe", 55, hour=2),
    ]
    found = {f.title.split(": ", 1)[1].split(" ")[0]: f for f in _srum_findings(tmp_path, rows)}
    assert set(found) == {"rclone.exe", "winscp.exe"}
    assert found["rclone.exe"].mitre_techniques == ["T1567.002"]
    assert found["winscp.exe"].mitre_techniques == ["T1048"]
    assert all(str(f.severity) == "HIGH" for f in found.values())


def test_transfer_tool_look_alike_below_a_tenth_does_not_fire(tmp_path: Path) -> None:
    rows = [_net(r"\device\harddiskvolume3\program files\rclone\rclone.exe", 40, hour=1)]
    assert _srum_findings(tmp_path, rows) == []


def test_turkish_finding_text(tmp_path: Path) -> None:
    events = parse_srum_network_csv(_net_file(tmp_path, [_net(TEMP_EXE, 600)]))
    found = [f for f in run_all_detections(events, DetectionConfig(lang="tr"))
             if f.title.startswith("Yüksek veri gönderimi (SRUM)")]
    assert len(found) == 1
    assert "Windows / Program Files dışından" in found[0].description
    assert "24 saat" in found[0].title
