"""Tests for the Microsoft 365 Unified Audit Log parser and the BEC rules."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.m365 import (
    detect_m365_inbox_rules,
    detect_m365_mailbox_forwarding,
    detect_m365_oauth_consent,
)
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.m365_parser import M365_HOST, parse_m365_ual_csv
from dfir_reporter.provenance import finding_provenance
from dfir_reporter.workflow import attribute_hostless_events

SAMPLE = Path(__file__).parent / "data" / "sample_m365_ual.csv"


def _write(tmp_path: Path, records: list[dict], *, classic: bool = False) -> Path:
    """Write UAL rows in the new (RecordId/Operation/UserId) or classic
    (CreationDate/UserIds/Operations) Purview export shape."""
    path = tmp_path / "ual.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        if classic:
            fields = ["CreationDate", "UserIds", "Operations", "AuditData"]
            rows = [{"CreationDate": r["CreationTime"], "UserIds": r["UserId"],
                     "Operations": r["Operation"], "AuditData": json.dumps(r)} for r in records]
        else:
            fields = ["RecordId", "CreationDate", "RecordType", "Operation", "UserId", "AuditData"]
            rows = [{"RecordId": r.get("Id", ""), "CreationDate": r["CreationTime"],
                     "RecordType": "1", "Operation": r["Operation"], "UserId": r["UserId"],
                     "AuditData": json.dumps(r)} for r in records]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _rec(op: str, user: str = "ayse@example.com", minute: int = 0, **extra) -> dict:
    return {"Id": f"id-{op}-{minute}", "CreationTime": f"2026-03-02T08:{minute:02d}:00",
            "Operation": op, "UserId": user, "Workload": "Exchange",
            "ClientIP": "203.0.113.77:443", **extra}


def _params(**values) -> list[dict]:
    return [{"Name": k, "Value": v} for k, v in values.items()]


# --- parser ------------------------------------------------------------------- #
def test_both_export_shapes_are_detected(tmp_path: Path) -> None:
    new = _write(tmp_path, [_rec("MailItemsAccessed")])
    assert detect_parser(new) is parse_m365_ual_csv
    assert classify(new).spec.key == "m365"
    classic = _write(tmp_path, [_rec("MailItemsAccessed")], classic=True)
    assert detect_parser(classic) is parse_m365_ual_csv


def test_row_fields_and_fixed_host(tmp_path: Path) -> None:
    event = parse_artifact(_write(tmp_path, [_rec("MailItemsAccessed")]))[0]
    assert event.host == M365_HOST
    assert event.user == "ayse@example.com"
    assert event.source_host == "203.0.113.77"  # port stripped
    assert event.event_type == "MailItemsAccessed"
    assert event.timestamp.hour == 8 and event.timestamp.tzinfo is not None
    assert event.raw["RecordId"] == "id-MailItemsAccessed-0"


def test_ipv6_client_ip_port_stripped(tmp_path: Path) -> None:
    event = parse_artifact(_write(tmp_path, [_rec("X", ClientIP="[2001:db8::5]:51000")]))[0]
    assert event.source_host == "2001:db8::5"


def test_bare_ipv6_client_ip_is_kept_whole(tmp_path: Path) -> None:
    """Only a bracketed IPv6 or an IPv4 carries a port; a bare IPv6 must not lose
    its last group (it used to come out as "2001:db8:")."""
    for ip in ("2001:db8::5", "::1", "fe80::1%3", "203.0.113.9"):
        event = parse_artifact(_write(tmp_path, [_rec("X", ClientIP=ip)]))[0]
        assert event.source_host == ip, ip


def test_host_attribution_never_overrides_cloud_events(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec("MailItemsAccessed")]))
    assert attribute_hostless_events(events, "WS01") == 0
    assert events[0].host == M365_HOST


# --- inbox rules ----------------------------------------------------------------- #
def test_external_forward_rule_is_high(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "New-InboxRule", Parameters=_params(Name="x", ForwardTo="a@evil.example"))]))
    finding = detect_m365_inbox_rules(events, DetectionConfig(lang="en"))[0]
    assert finding.severity is Severity.HIGH
    assert finding.mitre_techniques == ["T1114.003"]
    assert "a@evil.example" in finding.description


def test_internal_forward_rule_is_medium(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "New-InboxRule", Parameters=_params(Name="x", ForwardTo="mudur@example.com"))]))
    assert detect_m365_inbox_rules(events, DetectionConfig())[0].severity is Severity.MEDIUM


def test_hiding_rule_without_forward_is_high(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "Set-InboxRule", Parameters=_params(Name="x", MoveToFolder="RSS Feeds"))]))
    finding = detect_m365_inbox_rules(events, DetectionConfig())[0]
    assert finding.severity is Severity.HIGH
    assert finding.mitre_techniques == ["T1564.008"]


def test_ordinary_sorting_rule_is_quiet(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "New-InboxRule", Parameters=_params(Name="Bülten", MoveToFolder="Bültenler"))]))
    assert detect_m365_inbox_rules(events, DetectionConfig()) == []


def test_outlook_client_rule_actions_are_read(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "UpdateInboxRules",
        OperationProperties=[{"Name": "RuleActions",
                              "Value": '[{"ActionType":"Forward","Recipients":["x@evil.example"]}]'}])]))
    assert detect_m365_inbox_rules(events, DetectionConfig())[0].severity is Severity.HIGH


# --- mailbox forwarding / consent ---------------------------------------------------- #
def test_mailbox_forwarding_external_is_high(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "Set-Mailbox", Parameters=_params(Identity="ayse@example.com",
                                          ForwardingSmtpAddress="smtp:copy@evil.example"))]))
    finding = detect_m365_mailbox_forwarding(events, DetectionConfig())[0]
    assert finding.severity is Severity.HIGH
    assert "copy@evil.example" in finding.description


def test_set_mailbox_without_forwarding_is_quiet(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, [_rec(
        "Set-Mailbox", Parameters=_params(Identity="ayse@example.com", Language="tr-TR"))]))
    assert detect_m365_mailbox_forwarding(events, DetectionConfig()) == []


def test_admin_consent_is_high_user_consent_medium(tmp_path: Path) -> None:
    def consent(admin: str, minute: int) -> dict:
        return _rec("Consent to application.", minute=minute,
                    Target=[{"Type": 1, "ID": "App"}],
                    ModifiedProperties=[{"Name": "ConsentContext.IsAdminConsent",
                                         "NewValue": admin}])

    events = parse_artifact(_write(tmp_path, [consent("True", 0), consent("False", 1)]))
    severities = [f.severity for f in detect_m365_oauth_consent(events, DetectionConfig())]
    assert severities == [Severity.HIGH, Severity.MEDIUM]


# --- end-to-end on the BEC sample ------------------------------------------------------ #
def test_bec_scenario_end_to_end() -> None:
    findings = run_all_detections(parse_artifact(SAMPLE), DetectionConfig(lang="en"))
    techniques = {t for f in findings for t in f.mitre_techniques}
    assert {"T1110.003", "T1114.003", "T1564.008", "T1528", "T1556.006"} <= techniques
    spray = next(f for f in findings if "T1110.003" in f.mitre_techniques
                 and f.source_engine != "correlation")
    assert spray.severity is Severity.HIGH  # followed by UserLoggedIn for ayse
    assert "UserLoggedIn" in spray.description
    # The benign newsletter rule of mehmet is not reported.
    assert not any("mehmet" in f.title for f in findings)
    assert all(f.affected_hosts == [M365_HOST] for f in findings)
    assert finding_provenance(spray)["record_ids"]  # traceable to UAL record ids


def test_bec_scenario_turkish_titles() -> None:
    findings = run_all_detections(parse_artifact(SAMPLE), DetectionConfig())
    titles = " ".join(f.title for f in findings)
    assert "gelen kutusu kuralı" in titles and "yönlendirme" in titles
