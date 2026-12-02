"""Tests for Hayabusa json-timeline and Chainsaw hunt imports."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import import_folder
from dfir_reporter.parsers.dispatch import detect_parser
from dfir_reporter.parsers.hayabusa_parser import (
    parse_chainsaw_csv,
    parse_chainsaw_json,
    parse_hayabusa_json,
)

HAYABUSA = {
    "Timestamp": "2026-01-10 09:00:00.000 +00:00", "RuleTitle": "Mimikatz Use",
    "Level": "high", "Computer": "WS07.corp.local", "Channel": "Sec", "EventID": 4688,
    "RecordID": 1234, "Details": {"Cmdline": "mimikatz.exe sekurlsa::logonpasswords",
                                  "TgtUser": "bob"},
    "MitreTactics": ["CredAccess"], "MitreTags": ["T1003.001"], "RuleFile": "mimikatz.yml",
}

CHAINSAW = {
    "group": "Sigma", "kind": "individual", "name": "Suspicious LSASS Access",
    "level": "critical", "timestamp": "2026-01-10T09:05:00.000000Z", "source": "sigma",
    "id": "abc-123", "tags": ["attack.credential_access", "attack.t1003.001"],
    "document": {"kind": "evtx", "path": "C:\\\\evtx\\\\Sysmon.evtx", "data": {"Event": {
        "System": {"EventID": 10, "EventRecordID": 77, "Computer": "WS07",
                   "Channel": "Microsoft-Windows-Sysmon/Operational"},
        "EventData": {"SourceImage": "C:\\\\x\\\\m.exe", "GrantedAccess": "0x1010"}}}},
}


def test_hayabusa_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "hayabusa.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in (HAYABUSA, {**HAYABUSA, "Level": "info"}))
                    + "\n", encoding="utf-8")
    assert detect_parser(path) is parse_hayabusa_json
    events = parse_hayabusa_json(path)
    assert len(events) == 2 and events[0].host == "WS07" and events[0].user == "bob"
    assert "sekurlsa" in events[0].raw["Details"] and events[0].raw["MitreTags"] == "T1003.001"
    findings = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
                if f.source_engine == "hayabusa"]
    assert len(findings) == 1 and findings[0].mitre_techniques == ["T1003.001"]


def test_hayabusa_pretty_concatenated_json(tmp_path: Path) -> None:
    path = tmp_path / "hayabusa.json"
    path.write_text(json.dumps(HAYABUSA, indent=2) + "\n" + json.dumps(HAYABUSA, indent=2) + "\n",
                    encoding="utf-8")
    assert detect_parser(path) is parse_hayabusa_json
    assert len(parse_hayabusa_json(path)) == 2


def test_chainsaw_json(tmp_path: Path) -> None:
    path = tmp_path / "chainsaw.json"
    path.write_text(json.dumps([CHAINSAW]), encoding="utf-8")
    assert detect_parser(path) is parse_chainsaw_json
    [event] = parse_chainsaw_json(path)
    assert event.source_artifact == "Chainsaw" and event.host == "WS07"
    assert event.raw["RecordID"] == "77" and event.raw["EventID"] == "10"
    [finding] = [f for f in run_all_detections([event], DetectionConfig(lang="en"))
                 if f.source_engine == "chainsaw"]
    assert finding.title.endswith("[Chainsaw]") and str(finding.severity) == "CRITICAL"
    assert finding.mitre_techniques == ["T1003.001"]


def test_chainsaw_csv_and_import_folder(tmp_path: Path) -> None:
    src = tmp_path / "case"
    src.mkdir()
    with open(src / "sigma.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["timestamp", "detections", "path", "count", "Event.System.Provider",
                         "Event ID", "Record ID", "Computer", "Event Data"])
        writer.writerow(["2026-01-10 09:05:00", "Suspicious LSASS Access", "Sysmon.evtx", "1",
                         "Sysmon", "10", "77", "WS07", "GrantedAccess: 0x1010"])
    assert detect_parser(src / "sigma.csv") is parse_chainsaw_csv
    (src / "hayabusa.jsonl").write_text(json.dumps(HAYABUSA) + "\n", encoding="utf-8")
    result = import_folder(src, case_id="C", evidence_root=str(src), lang="en")
    assert sorted(s.source_type for s in result.imported) == ["chainsaw", "hayabusa"]
