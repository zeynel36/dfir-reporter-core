"""Tests for the Entra ID sign-in log parser and identity rules.

The sample (`tests/data/sample_entra_signins.csv`) is one morning of a tenant:
ayse signs in from Istanbul, an Amsterdam IP sprays five accounts and gets into
ayse over IMAP, mehmet is push-bombed from Lagos and finally approves, and elif
does a perfectly normal MFA sign-in (three 50074 "MFA required" interrupts, then
success) that must NOT look like MFA fatigue.
"""

from __future__ import annotations

from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.entra import (
    detect_entra_country_hop,
    detect_entra_legacy_auth,
    detect_entra_mfa_fatigue,
    detect_entra_password_spray,
)
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.entra_parser import ENTRA_HOST, country, parse_entra_signin_csv

SAMPLE = Path(__file__).parent / "data" / "sample_entra_signins.csv"
EN = DetectionConfig(lang="en")


def _events():
    return parse_artifact(SAMPLE)


def test_export_is_detected_and_parsed() -> None:
    assert detect_parser(SAMPLE) is parse_entra_signin_csv
    assert classify(SAMPLE).spec.key == "entra"
    events = _events()
    assert len(events) == 15
    first = events[0]
    assert first.host == ENTRA_HOST
    assert first.user == "ali@example.com"
    assert first.source_host == "203.0.113.77"
    assert country(first) == "NL"
    assert first.raw["RecordId"] == "req-001"


def test_password_spray_escalates_on_success_from_same_ip() -> None:
    findings = detect_entra_password_spray(_events(), EN)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].mitre_techniques == ["T1110.003"]
    assert "ayse@example.com" in findings[0].description


def test_legacy_auth_success_is_reported() -> None:
    findings = detect_entra_legacy_auth(_events(), EN)
    assert [f.title for f in findings] == ["Legacy-authentication sign-in to ayse@example.com"]
    assert "IMAP4" in findings[0].description


def test_country_hop_istanbul_to_amsterdam() -> None:
    findings = detect_entra_country_hop(_events(), EN)
    users = {f.supporting_events[0].user for f in findings}
    assert "ayse@example.com" in users  # TR 05:30 -> NL 06:10
    assert "TR" in findings[0].description and "NL" in findings[0].description


def test_country_hop_outside_window_is_quiet() -> None:
    config = DetectionConfig.from_mapping({"entra": {"travel_window_hours": 0}})
    assert detect_entra_country_hop(_events(), config) == []


def test_mfa_fatigue_with_approval_is_high_and_normal_mfa_is_quiet() -> None:
    findings = detect_entra_mfa_fatigue(_events(), EN)
    assert len(findings) == 1  # elif's 50074 interrupts are normal MFA, not fatigue
    assert findings[0].supporting_events[0].user == "mehmet@example.com"
    assert findings[0].severity is Severity.HIGH  # success followed the denials
    assert findings[0].mitre_techniques == ["T1621"]


def test_mfa_fatigue_threshold_is_configurable() -> None:
    config = DetectionConfig.from_mapping({"entra": {"mfa_fatigue_min_denials": 4}})
    assert detect_entra_mfa_fatigue(_events(), config) == []


def test_engine_runs_entra_rules_in_turkish() -> None:
    findings = run_all_detections(_events(), DetectionConfig())
    titles = " ".join(f.title for f in findings)
    assert "MFA yorgunluğu" in titles and "eski kimlik doğrulama" in titles
    assert all(f.affected_hosts == [ENTRA_HOST] for f in findings)
