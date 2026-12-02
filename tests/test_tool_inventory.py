"""Tests for the cross-artifact tool inventory, Recycle Bin and browser downloads."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.models import Severity, TimelineEvent
from dfir_reporter.parsers.activity_parser import parse_browser_downloads_csv, parse_rbcmd_csv
from dfir_reporter.parsers.dispatch import detect_parser

T0 = datetime(2026, 1, 10, 6, 0, tzinfo=timezone.utc)


def _ev(artifact: str, name: str, path: str | None = None, minutes: int = 0, **kw) -> TimelineEvent:
    base = dict(timestamp=T0 + timedelta(minutes=minutes), source_artifact=artifact, host="WS01",
                event_type="x", filename=name, path=path or f"C:\\Tools\\{name}", description="d")
    base.update(kw)
    return TimelineEvent(**base)


def _process(image: str) -> TimelineEvent:
    payload = {"EventData": {"Data": [{"@Name": "NewProcessName", "#text": image},
                                      {"@Name": "CommandLine", "#text": image}]}}
    return TimelineEvent(timestamp=T0, source_artifact="EvtxECmd", host="WS01", event_id=4688,
                         event_type="Process Creation", description="d",
                         raw={"Channel": "Security", "Payload": json.dumps(payload)})


def _tools(findings) -> dict[str, str]:
    return {f.title.split(": ", 1)[1].split(" — ")[0]: str(f.severity) for f in findings
            if f.title.startswith(("Attack tool", "Tool favoured", "Remote-access software"))}


def _run(events, **kw):
    cfg = DetectionConfig(lang="en")
    for key, value in kw.items():
        setattr(cfg, key, value)
    return run_all_detections(events, cfg)


def test_executed_vs_present_severity() -> None:
    events = [
        _ev("Prefetch", "MIMIKATZ.EXE"),                       # offensive, executed -> HIGH
        _ev("MFT", "Rubeus.exe"),                              # offensive, present -> MEDIUM
        _ev("Amcache", "AnyDesk.exe"),                         # rmm, present -> LOW
        _process(r"C:\Users\bob\Downloads\Advanced_IP_Scanner_2.5.exe"),  # dual, executed
        _ev("Prefetch", "PSEXEC.EXE"),                         # Sysinternals = dual, not Impacket
        _ev("Prefetch", "NOTEPAD.EXE"),                        # nothing
    ]
    assert _tools(_run(events)) == {
        "Mimikatz": "HIGH", "Rubeus": "MEDIUM", "AnyDesk": "LOW",
        "Advanced IP Scanner": "MEDIUM", "PsExec": "MEDIUM"}


def test_approved_remote_tool_is_not_reported() -> None:
    events = [_ev("Prefetch", "TEAMVIEWER.EXE"), _ev("Prefetch", "ANYDESK.EXE")]
    assert set(_tools(_run(events, approved_remote_tools=["teamviewer"]))) == {"AnyDesk"}


def test_recycle_bin_mass_delete_and_archives(tmp_path: Path) -> None:
    path = tmp_path / "rbcmd.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["SourceName", "FileType", "FileName", "FileSize", "DeletedOn"])
        for i in range(55):
            writer.writerow([rf"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$I{i:04d}.docx", "File",
                             rf"C:\Users\bob\Documents\f{i}.docx", "100",
                             f"2026-01-10 06:{i // 10:02d}:{i % 60:02d}"])
        writer.writerow([r"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$IZZZ.7z", "File",
                         r"C:\Users\bob\Desktop\finance.7z", "734003200", "2026-01-11 09:00:00"])
    assert detect_parser(path) is parse_rbcmd_csv
    events = parse_rbcmd_csv(path)
    assert len(events) == 56 and events[0].user == "S-1-5-21-1-2-3-1001"
    findings = _run(events)
    mass = [f for f in findings if f.title.startswith("Mass file deletion")]
    arch = [f for f in findings if f.title.startswith("Deleted archives")]
    assert len(mass) == 1 and len(mass[0].supporting_events) == 55
    assert len(arch) == 1 and "finance.7z" in arch[0].description
    assert arch[0].severity is Severity.MEDIUM          # a 700 MB archive
    assert not [f for f in _run(events[:30]) if f.title.startswith("Mass file deletion")]


def test_browser_downloads(tmp_path: Path) -> None:
    path = tmp_path / "downloads.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Filename", "Download URL", "Web Page URL", "Start Time", "End Time",
                         "Download Size", "Full Path Filename", "Web Browser"])
        writer.writerow(["rclone.exe", "http://203.0.113.5/rclone.exe", "", "2026-01-10 06:00:00",
                         "", "1000", r"C:\Users\bob\Downloads\rclone.exe", "Chrome"])
    assert detect_parser(path) is parse_browser_downloads_csv
    events = parse_browser_downloads_csv(path)
    assert events[0].filename == "rclone.exe" and events[0].raw["Domain"] == "203.0.113.5"
    findings = _run(events)
    assert _tools(findings) == {"rclone": "LOW"}
    assert any("T1105" in f.mitre_techniques for f in findings)   # bare-IP executable download


def test_one_small_deleted_archive_is_low_context(tmp_path: Path) -> None:
    """A single small zip in a user's Recycle Bin is housekeeping, not staging."""
    path = tmp_path / "rbcmd.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["SourceName", "FileType", "FileName", "FileSize", "DeletedOn"])
        writer.writerow([r"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$IA1.zip", "File",
                         r"C:\Users\bob\Downloads\photos.zip", "2097152",
                         "2026-01-11 09:00:00"])
    arch = [f for f in _run(parse_rbcmd_csv(path)) if f.title.startswith("Deleted archives")]
    assert len(arch) == 1 and arch[0].severity is Severity.LOW
