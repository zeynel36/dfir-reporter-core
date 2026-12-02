"""Clean-system filters of the bundled Sigma rules (found with
benchmarks/benign_baseline_rate.py): each filter skips the routine event and
still fires on the attacker-shaped one next to it."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from dfir_reporter.detections.sigma import apply_sigma_rules, load_sigma_ruleset
from dfir_reporter.models import TimelineEvent
from dfir_reporter.workflow import resolve_sigma_dir

SYSMON = "Microsoft-Windows-Sysmon/Operational"


@pytest.fixture(scope="module")
def rules():
    return load_sigma_ruleset(resolve_sigma_dir(None)).rules


def _ev(event_id: int, channel: str, **fields) -> TimelineEvent:
    data = [{"@Name": k, "#text": v} for k, v in fields.items()]
    return TimelineEvent(timestamp=datetime(2026, 3, 1, 9, tzinfo=timezone.utc),
                         source_artifact="EventLog", host="H", event_type="x", description="d",
                         event_id=event_id,
                         raw={"Channel": channel, "Payload": json.dumps({"EventData": {"Data": data}})})


def _fires(rules, title: str, event: TimelineEvent) -> bool:
    return any(title in f.title for f in apply_sigma_rules([event], rules, "en"))


def test_run_key_cleanup_entry_is_skipped(rules) -> None:
    key = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\RunOnce\Uninstall 21"
    cleanup = _ev(13, SYSMON, TargetObject=key, Image="x.exe", Details=(
        r'C:\Windows\system32\cmd.exe /q /c rmdir /s /q "C:\Users\u\AppData\Local'
        r'\Microsoft\OneDrive\21.220"'))
    payload = _ev(13, SYSMON, TargetObject=key, Image="x.exe",
                  Details=r"C:\Users\u\AppData\Roaming\upd.exe")
    assert not _fires(rules, "Run Key Set", cleanup)
    assert _fires(rules, "Run Key Set", payload)


def test_audit_policy_change_by_the_computer_account_is_skipped(rules) -> None:
    gpo = _ev(4719, "Security", SubjectUserName="DC01$", SubjectUserSid="S-1-5-18",
              AuditPolicyChanges="%%8448")
    person = _ev(4719, "Security", SubjectUserName="admin", SubjectUserSid="S-1-5-21-1-2-3-500",
                 AuditPolicyChanges="%%8448")
    assert not _fires(rules, "Audit Policy Changed", gpo)
    assert _fires(rules, "Audit Policy Changed", person)
