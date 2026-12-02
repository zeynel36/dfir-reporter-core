"""Tests for the shared account-classification predicate and the anonymizer."""

from __future__ import annotations

from datetime import datetime, timezone

from dfir_reporter.anonymize import anonymize_events, build_account_map
from dfir_reporter.detections.accounts import (
    is_machine_account,
    is_real_user,
    is_system_account,
)
from dfir_reporter.models import Severity, TimelineEvent

UTC = timezone.utc


def _evt(user=None, raw=None, description="", **kw):
    base = dict(
        timestamp=datetime(2026, 2, 3, 9, 0, tzinfo=UTC),
        timestamp_type="generated", source_artifact="EventLog", host="WS01",
        event_type="Logon", event_id=4624, user=user, source_host=None, path=None,
        description=description, severity=Severity.LOW, raw=raw or {},
    )
    base.update(kw)
    return TimelineEvent(**base)


def test_machine_account() -> None:
    assert is_machine_account("HR-WS01$")
    assert not is_machine_account("administrator")
    assert not is_machine_account(None)


def test_system_accounts_recognized() -> None:
    for name in ("SYSTEM", "Local Service", "NETWORK SERVICE", "DWM-1", "UMFD-0",
                 "WDAGUtilityAccount", "defaultuser0", "Guest", "WORKSTATION-01$",
                 "VarsayılanHesap", "-", ""):
        assert is_system_account(name), name


def test_real_users_not_system() -> None:
    # administrator is a real, human-usable account — NOT a system pseudo-account.
    for name in ("a.demir", "app.admin", "administrator", "Administrator", "j.smith"):
        assert not is_system_account(name), name
        assert is_real_user(name)


def test_extra_names_treated_as_system() -> None:
    assert is_system_account("svc_app", extra_names=["svc_app"])
    assert not is_system_account("svc_app")


def test_build_account_map_stable_and_user_only() -> None:
    events = [
        _evt(user="a.demir"), _evt(user="SYSTEM"), _evt(user="app.admin"),
        _evt(user="a.demir"), _evt(user="WORKSTATION-01$"),
    ]
    mapping = build_account_map(events)
    assert mapping == {"a.demir": "user01", "app.admin": "user02"}  # order + system excluded


def test_anonymize_events_rewrites_user_raw_and_description() -> None:
    raw = {"Payload": '{"EventData":{"Data":[{"@Name":"TargetUserName","#text":"a.demir"}]}}'}
    events = [_evt(user="a.demir", raw=raw, description="Logon by a.demir from host"),
              _evt(user="SYSTEM", description="system logon")]
    mapping = anonymize_events(events)
    assert mapping == {"a.demir": "user01"}
    assert events[0].user == "user01"
    assert "a.demir" not in events[0].raw["Payload"]
    assert "user01" in events[0].raw["Payload"]
    assert "a.demir" not in events[0].description and "user01" in events[0].description
    assert events[1].user == "SYSTEM"  # system account untouched


def test_anonymize_noop_when_no_human_accounts() -> None:
    events = [_evt(user="SYSTEM"), _evt(user="WORKSTATION-01$")]
    assert anonymize_events(events) == {}


def test_localised_and_domain_prefixed_system_accounts() -> None:
    """Localised Windows (tr, fr, es, ru …) and Sysmon's DOMAIN-prefixed form of
    SYSTEM / service accounts are never treated as human users."""
    from dfir_reporter.detections.accounts import is_system_account

    for name in (r"NT AUTHORITY\SYSTEM", r"AUTORITE NT\Système", r"NT YETKİLİSİ\SİSTEM",
                 "YEREL HİZMET", "AĞ HİZMETİ", "Servicio de red", "СИСТЕМА"):
        assert is_system_account(name), name
    for name in (r"CORP\jdoe", "Administrator", r"WS01\ahmet"):
        assert not is_system_account(name), name
