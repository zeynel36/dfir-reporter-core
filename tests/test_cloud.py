"""Tests for AWS CloudTrail, Azure Activity Log and Google Workspace parsing + rules."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from dfir_reporter.detections.cloud import (
    detect_aws_console_attacks,
    detect_aws_control_plane,
    detect_azure_control_plane,
    detect_gws_account_events,
    detect_gws_login_attacks,
)
from dfir_reporter.detections.engine import DetectionConfig
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.cloud_parser import (
    parse_azure_activity_csv,
    parse_azure_activity_json,
    parse_cloudtrail,
    parse_google_workspace,
)
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact

EN = DetectionConfig(lang="en")


def _ct(minute: int, name: str, *, user: str = "alice", identity_type: str = "IAMUser",
        params: dict | None = None, response: dict | None = None, error: str | None = None,
        ip: str = "203.0.113.9") -> dict:
    rec = {"eventVersion": "1.08", "eventTime": f"2026-01-10T06:{minute:02d}:00Z",
           "eventSource": "iam.amazonaws.com", "eventName": name, "awsRegion": "eu-central-1",
           "sourceIPAddress": ip, "userIdentity": {"type": identity_type, "userName": user,
                                                   "arn": f"arn:aws:iam::111122223333:user/{user}"},
           "requestParameters": params or {}, "responseElements": response,
           "eventID": f"ev-{minute}-{name}", "eventType": "AwsApiCall",
           "recipientAccountId": "111122223333"}
    if error:
        rec["errorCode"] = error
    return rec


def _write_json(tmp_path: Path, name: str, data) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# --- AWS ----------------------------------------------------------------------- #
def test_cloudtrail_routing_and_fields(tmp_path: Path) -> None:
    path = _write_json(tmp_path, "ct.json", {"Records": [_ct(0, "ListUsers")]})
    assert detect_parser(path) is parse_cloudtrail
    assert classify(path).spec.key == "cloudtrail"
    event = parse_artifact(path)[0]
    assert (event.host, event.user, event.event_type) == ("AWS 111122223333", "alice", "ListUsers")
    assert event.raw["SourceFile"] == "ct.json" and event.raw["RecordId"] == "ev-0-ListUsers"


def test_cloudtrail_jsonl_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "ct.jsonl"
    path.write_text("\n".join(json.dumps(_ct(i, "ListUsers")) for i in range(3)), encoding="utf-8")
    assert len(parse_artifact(path)) == 3


def test_aws_control_plane_categories(tmp_path: Path) -> None:
    events = parse_artifact(_write_json(tmp_path, "ct.json", {"Records": [
        _ct(0, "StopLogging", params={"name": "main-trail"}),
        _ct(1, "AttachUserPolicy", params={"userName": "bob",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        _ct(2, "PutUserPolicy", params={"userName": "bob", "policyDocument":
            json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}),
        _ct(3, "CreateAccessKey", params={"userName": "bob"}),
        _ct(4, "AuthorizeSecurityGroupIngress", params={"ipPermissions": {"items": [
            {"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}),
        _ct(5, "GetCallerIdentity", user="root", identity_type="Root"),
        _ct(6, "DeleteTrail", error="AccessDenied"),  # failed -> ignored
    ]}))
    findings = detect_aws_control_plane(events, EN)
    by_tech = {t: f for f in findings for t in f.mitre_techniques}
    assert by_tech["T1562.008"].severity is Severity.HIGH
    assert len(by_tech["T1562.008"].supporting_events) == 1          # DeleteTrail failed
    assert by_tech["T1098.001"].severity is Severity.HIGH            # admin policy / key for bob
    assert len(by_tech["T1098.001"].supporting_events) == 3
    assert "T1562.007" in by_tech and "T1078.004" in by_tech


def test_aws_console_spray_then_success(tmp_path: Path) -> None:
    records = [_ct(i, "ConsoleLogin", user=f"user{i}", response={"ConsoleLogin": "Failure"})
               for i in range(5)]
    records.append(_ct(8, "ConsoleLogin", user="user2", response={"ConsoleLogin": "Success"}))
    findings = detect_aws_console_attacks(
        parse_artifact(_write_json(tmp_path, "ct.json", {"Records": records})), EN)
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert "AWS console" in findings[0].title


# --- Azure ----------------------------------------------------------------------- #
def _az(minute: int, op: str, status: str = "Succeeded") -> dict:
    return {"eventTimestamp": f"2026-01-10T06:{minute:02d}:00Z", "caller": "eve@example.org",
            "operationName": {"value": op, "localizedValue": op},
            "status": {"value": status},
            "resourceId": "/subscriptions/0000-1111/resourceGroups/rg/providers/x/y",
            "httpRequest": {"clientIpAddress": "203.0.113.9"}, "eventDataId": f"d{minute}"}


def test_azure_activity_json(tmp_path: Path) -> None:
    path = _write_json(tmp_path, "az.json", {"value": [
        _az(0, "Microsoft.Insights/diagnosticSettings/delete"),
        _az(1, "Microsoft.Authorization/roleAssignments/write"),
        _az(2, "Microsoft.Compute/virtualMachines/runCommand/action"),
        _az(3, "Microsoft.Authorization/roleAssignments/write", status="Failed"),
    ]})
    assert detect_parser(path) is parse_azure_activity_json
    events = parse_artifact(path)
    assert events[0].host == "Azure 0000-1111" and events[0].source_host == "203.0.113.9"
    techniques = sorted(t for f in detect_azure_control_plane(events, EN)
                        for t in f.mitre_techniques)
    assert techniques == ["T1098.003", "T1562.008", "T1651"]


def test_azure_activity_csv(tmp_path: Path) -> None:
    path = tmp_path / "AzureActivity.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["TimeGenerated [UTC]", "OperationNameValue", "Caller",
                         "CallerIpAddress", "ActivityStatusValue", "ResourceId", "CorrelationId"])
        writer.writerow(["2026-01-10T06:00:00Z", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
                         "eve@example.org", "203.0.113.9", "Success",
                         "/subscriptions/0000-1111/rg", "c1"])
    assert detect_parser(path) is parse_azure_activity_csv
    findings = detect_azure_control_plane(parse_artifact(path), EN)
    assert findings and findings[0].mitre_techniques == ["T1562.008"]


# --- Google Workspace --------------------------------------------------------------- #
def _gws(minute: int, app: str, name: str, actor: str = "ali@example.org",
         params: list | None = None, ip: str = "203.0.113.9") -> dict:
    return {"kind": "admin#reports#activity",
            "id": {"time": f"2026-01-10T06:{minute:02d}:00.000Z", "uniqueQualifier": str(minute),
                   "applicationName": app, "customerId": "C0"},
            "actor": {"email": actor}, "ipAddress": ip,
            "events": [{"type": "x", "name": name, "parameters": params or []}]}


def test_google_workspace_events_and_rules(tmp_path: Path) -> None:
    items = [_gws(i, "login", "login_failure", actor=f"u{i}@example.org") for i in range(5)]
    items += [_gws(9, "login", "suspicious_login"),
              _gws(10, "token", "authorize", params=[{"name": "app_name", "value": "MailSync"}]),
              _gws(11, "admin", "ASSIGN_ROLE", actor="it@example.org"),
              _gws(12, "login", "login_success", actor="u1@example.org")]
    path = _write_json(tmp_path, "gws.json", {"kind": "admin#reports#activities", "items": items})
    assert detect_parser(path) is parse_google_workspace
    assert classify(path).spec.key == "google_workspace"
    events = parse_artifact(path)
    assert events[0].host == "Google Workspace" and events[0].event_type == "login:login_failure"
    spray = detect_gws_login_attacks(events, EN)
    assert len(spray) == 1 and spray[0].severity is Severity.HIGH
    techniques = sorted(t for f in detect_gws_account_events(events, EN)
                        for t in f.mitre_techniques)
    assert techniques == ["T1078.004", "T1098.003", "T1528"]


def test_aws_user_tolerates_a_null_session_issuer() -> None:
    from dfir_reporter.parsers.cloud_parser import _aws_user

    identity = {"type": "AssumedRole", "principalId": "AROA:sess",
                "sessionContext": {"sessionIssuer": None}}
    assert _aws_user(identity) == "AROA:sess"
    identity["sessionContext"] = {"sessionIssuer": {"userName": "Deployer"}}
    assert _aws_user(identity) == "Deployer"
