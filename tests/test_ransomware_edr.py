"""Tests for the ransomware impact rules and EDR alert import."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dfir_reporter.detections.edr import detect_edr_alerts
from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.ransomware import detect_mass_encryption, detect_recovery_inhibition
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity, TimelineEvent
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact

UTC = timezone.utc
BASE = datetime(2026, 1, 10, 2, 0, tzinfo=UTC)
EN = DetectionConfig(lang="en")


def _proc(cmd: str, minute: int = 0, host: str = "FS01", event_id: int = 4688) -> TimelineEvent:
    payload = {"EventData": {"Data": [{"@Name": "CommandLine", "#text": cmd}]}}
    return TimelineEvent(timestamp=BASE + timedelta(minutes=minute), timestamp_type="generated",
                         source_artifact="EventLog", host=host, event_type="Process Creation",
                         event_id=event_id, description="process",
                         raw={"Channel": "Security", "Payload": json.dumps(payload)})


def _mft(name: str, folder: str, second: int, host: str = "FS01",
         kind: str = "created") -> TimelineEvent:
    path = f"{folder}\\{name}"
    return TimelineEvent(timestamp=BASE + timedelta(seconds=second), timestamp_type=kind,
                         source_artifact="MFT", host=host, event_type="File", path=path,
                         filename=name, description=path, raw={})


# --- recovery inhibition --------------------------------------------------------- #
def test_shadow_copy_deletion_is_high() -> None:
    events = [_proc("vssadmin.exe Delete Shadows /All /Quiet"),
              _proc("bcdedit /set {default} recoveryenabled No", minute=1),
              _proc("notepad.exe report.txt", minute=2)]
    findings = detect_recovery_inhibition(events, EN)
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert findings[0].mitre_techniques == ["T1490"]
    assert len(findings[0].supporting_events) == 2


def test_inhibition_found_in_hayabusa_details_and_edr_cmdline() -> None:
    hayabusa = TimelineEvent(timestamp=BASE, source_artifact="Hayabusa", host="WS02",
                             event_type="Hayabusa Alert", description="x",
                             raw={"Details": "Cmdline: wmic shadowcopy delete /nointeractive"})
    edr = TimelineEvent(timestamp=BASE, source_artifact="Defender", host="WS03",
                        event_type="EDR Alert", description="x",
                        raw={"CommandLine": "wbadmin delete catalog -quiet"})
    assert {f.affected_hosts[0] for f in detect_recovery_inhibition([hayabusa, edr], EN)} == {
        "WS02", "WS03"}


# --- mass encryption / ransom notes ------------------------------------------------- #
def test_mass_same_extension_writes_across_directories() -> None:
    config = DetectionConfig.from_mapping({"ransomware": {"min_files": 30}})
    config.lang = "en"
    events = [_mft(f"doc{i}.docx.lockbit", f"D:\\Share\\Dept{i % 5}", i * 5) for i in range(40)]
    events += [_mft(f"img{i}.png", "C:\\Temp", i) for i in range(60)]  # common ext: ignored
    findings = detect_mass_encryption(events, config)
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert "'.lockbit'" in findings[0].description and "5 directories" in findings[0].description


def test_slow_writes_outside_window_do_not_fire() -> None:
    config = DetectionConfig.from_mapping({"ransomware": {"min_files": 30, "window_minutes": 5}})
    events = [_mft(f"f{i}.enc1", f"D:\\S{i % 4}", i * 120) for i in range(40)]  # 2 min apart
    assert detect_mass_encryption(events, config) == []


def test_ransom_notes_in_several_directories() -> None:
    events = [_mft("HOW_TO_DECRYPT.txt", f"D:\\Share\\Dept{i}", i) for i in range(4)]
    findings = detect_mass_encryption(events, EN)
    assert len(findings) == 1 and "HOW_TO_DECRYPT.txt" in findings[0].description


# --- EDR alert exports ----------------------------------------------------------------- #
def _csv(path: Path, header: list[str], rows: list[list[str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def test_defender_alert_export(tmp_path: Path) -> None:
    path = _csv(tmp_path / "alerts.csv",
                ["Alert ID", "Title", "Severity", "Category", "Device", "User",
                 "First activity", "Detection source", "MITRE techniques"],
                [["da1", "Suspicious LSASS access", "High", "CredentialAccess", "ws07.ornek.local",
                  "ornek\\ali", "2026-01-10T06:00:00Z", "EDR", "T1003.001"],
                 ["da2", "Suspicious LSASS access", "High", "CredentialAccess", "WS07",
                  "ornek\\ali", "2026-01-10T06:05:00Z", "EDR", "T1003.001"],
                 ["da3", "Informational: new app", "Informational", "Other", "WS07",
                  "", "2026-01-10T06:06:00Z", "EDR", ""]])
    assert classify(path).spec.key == "edr_defender"
    events = parse_artifact(path)
    assert {e.source_artifact for e in events} == {"Defender"} and events[0].host == "WS07"
    findings = detect_edr_alerts(events, EN)
    assert len(findings) == 1  # informational stays on the timeline only
    assert findings[0].title == "Suspicious LSASS access [Defender]"
    assert findings[0].mitre_techniques == ["T1003.001"] and findings[0].source_engine == "edr"


def test_crowdstrike_detection_export(tmp_path: Path) -> None:
    path = _csv(tmp_path / "detections.csv",
                ["Detect ID", "Timestamp", "Hostname", "Severity", "Tactic", "Technique",
                 "Detect Name", "CommandLine", "UserName"],
                [["ldt:1", "2026-01-10 06:00:00", "FS01", "Critical", "Impact",
                  "Inhibit System Recovery (T1490)", "ShadowCopyDelete",
                  "vssadmin delete shadows /all /quiet", "SYSTEM"]])
    assert detect_parser(path) is not None and classify(path).spec.key == "edr_crowdstrike"
    findings = run_all_detections(parse_artifact(path), EN)
    edr = [f for f in findings if f.source_engine == "edr"]
    assert edr and edr[0].severity is Severity.CRITICAL and edr[0].mitre_techniques == ["T1490"]
    # The command line also feeds the recovery-inhibition rule.
    assert any(f.mitre_techniques == ["T1490"] and f.source_engine == "builtin" for f in findings)
