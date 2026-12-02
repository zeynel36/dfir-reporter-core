"""Tests for Hayabusa csv-timeline import and the alert -> finding grouping."""

from __future__ import annotations

from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.hayabusa_parser import parse_details, parse_hayabusa_csv
from dfir_reporter.provenance import finding_provenance

DATA = Path(__file__).parent / "data"
HAYABUSA = DATA / "sample_hayabusa.csv"
EVTX = DATA / "sample_evtxecmd.csv"


def test_header_routes_to_hayabusa_parser() -> None:
    assert detect_parser(HAYABUSA) is parse_hayabusa_csv
    assert classify(HAYABUSA).spec.key == "hayabusa"


def test_rows_become_alert_events() -> None:
    events = parse_hayabusa_csv(HAYABUSA)
    assert len(events) == 4  # the unparseable timestamp row is skipped
    cleared = events[0]
    assert cleared.source_artifact == "Hayabusa"
    assert cleared.host == "WS01"  # FQDN normalized like every other parser
    assert cleared.timestamp.hour == 9  # +03:00 offset normalized to UTC
    assert cleared.event_id is None  # alerts are not re-run by EventID rules
    assert cleared.source_id == "Sec/1102"
    assert cleared.severity is Severity.HIGH
    mimikatz = events[1]
    assert mimikatz.severity is Severity.CRITICAL
    assert mimikatz.user == "ACME\\admin"
    assert mimikatz.path == "C:\\Users\\Public\\m.exe"
    assert events[3].source_host == "10.0.0.5"


def test_parse_details_handles_both_separators() -> None:
    assert parse_details("User: a ¦ SrcIP: 1.2.3.4") == {"User": "a", "SrcIP": "1.2.3.4"}
    assert parse_details("User: a | Path: -") == {"User": "a"}
    assert parse_details(None) == {}


def test_alerts_grouped_per_rule_and_host() -> None:
    findings = run_all_detections(parse_artifact(HAYABUSA), DetectionConfig(lang="en"))
    titles = {f.title: f for f in findings}
    mimikatz = titles["Mimikatz Use [Hayabusa]"]
    assert mimikatz.severity is Severity.CRITICAL
    assert len(mimikatz.supporting_events) == 2
    assert mimikatz.mitre_techniques == ["T1003", "T1003.001"]
    assert mimikatz.affected_hosts == ["WS02"]
    assert mimikatz.source_engine == "hayabusa" and mimikatz.status == "unverified"
    # Informational alerts stay on the timeline but never become findings.
    assert not any("Logon (Network)" in t for t in titles)


def test_hayabusa_provenance_is_traceable() -> None:
    findings = run_all_detections(parse_artifact(HAYABUSA), DetectionConfig(lang="en"))
    prov = finding_provenance(next(f for f in findings if "Mimikatz" in f.title))
    assert prov["record_ids"] == ["5001", "5002"]
    assert prov["files"] == ["Security.evtx"]


def test_alert_on_same_record_folds_into_builtin_finding() -> None:
    events = parse_artifact(EVTX, lang="en") + parse_artifact(HAYABUSA)
    findings = run_all_detections(events, DetectionConfig(lang="en"))
    assert not any(f.title == "Security Log Cleared [Hayabusa]" for f in findings)
    builtin = next(f for f in findings if "T1070.001" in f.mitre_techniques)
    assert "Security Log Cleared [Hayabusa]" in builtin.description
    # A Hayabusa alert with no built-in counterpart stays its own finding.
    assert any(f.title == "Mimikatz Use [Hayabusa]" for f in findings)


def test_builtin_rules_ignore_alert_rows() -> None:
    # Without the EvtxECmd source, the 1102 alert must not fabricate a built-in
    # log-clearing finding (an alert is not raw evidence).
    findings = run_all_detections(parse_artifact(HAYABUSA), DetectionConfig(lang="en"))
    assert all(f.source_engine == "hayabusa" for f in findings)
