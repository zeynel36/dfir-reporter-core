"""Unit tests for :mod:`dfir_reporter.models`."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from dfir_reporter.models import Case, Finding, Severity, TimelineEvent


def _event(ts: datetime, **overrides: object) -> TimelineEvent:
    """Build a minimal :class:`TimelineEvent` for tests."""
    params: dict[str, object] = {
        "timestamp": ts,
        "source_artifact": "EvtxECmd",
        "event_type": "test",
        "description": "test event",
    }
    params.update(overrides)
    return TimelineEvent(**params)  # type: ignore[arg-type]


def test_severity_is_ordered() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert max([Severity.LOW, Severity.HIGH, Severity.MEDIUM]) is Severity.HIGH


def test_severity_str_is_member_name() -> None:
    assert str(Severity.HIGH) == "HIGH"


def test_timestamp_must_be_timezone_aware() -> None:
    with pytest.raises(ValueError):
        _event(datetime(2026, 1, 1, 12, 0, 0))


def test_timestamp_normalized_to_utc() -> None:
    plus_three = timezone(timedelta(hours=3))
    event = _event(datetime(2026, 1, 1, 12, 0, 0, tzinfo=plus_three))
    assert event.timestamp.utcoffset() == timedelta(0)
    assert event.timestamp.hour == 9


def test_forensic_fields_default_to_none() -> None:
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    event = _event(base)
    assert event.timestamp_type is None
    assert event.source_id is None
    assert event.path is None
    assert event.filename is None


def test_macb_explosion_keeps_timestamp_meaning() -> None:
    """One MFT row maps to several events that differ by timestamp_type."""
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    created = _event(base, timestamp_type="created", path=r"C:\evil.exe", source_id="42-1")
    modified = _event(base + timedelta(minutes=5), timestamp_type="modified", path=r"C:\evil.exe", source_id="42-1")
    assert created.timestamp_type == "created"
    assert modified.timestamp_type == "modified"
    assert sorted([modified, created]) == [created, modified]


def test_events_sort_by_timestamp() -> None:
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    later = _event(base + timedelta(hours=2))
    middle = _event(base + timedelta(hours=1))
    earliest = _event(base)
    assert sorted([later, middle, earliest]) == [earliest, middle, later]


def test_case_compute_date_range() -> None:
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    case = Case(case_name="c", analyst="a", organization="o")
    case.add_event(_event(base + timedelta(hours=1)))
    case.add_event(_event(base))
    date_range = case.compute_date_range()
    assert date_range == (base, base + timedelta(hours=1))


def test_case_compute_date_range_empty() -> None:
    case = Case(case_name="c", analyst="a", organization="o")
    assert case.compute_date_range() is None


def test_case_max_severity() -> None:
    case = Case(case_name="c", analyst="a", organization="o")
    assert case.max_severity() is Severity.INFO
    case.add_finding(
        Finding(title="t", severity=Severity.LOW, description="d", recommendation="r")
    )
    case.add_finding(
        Finding(title="t2", severity=Severity.CRITICAL, description="d", recommendation="r")
    )
    assert case.max_severity() is Severity.CRITICAL
