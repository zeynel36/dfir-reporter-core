"""Parser for Microsoft Entra ID (Azure AD) sign-in log CSV exports.

Reads the CSV the Entra admin center produces (Sign-in logs → Download → CSV).
Only a handful of its ~50 columns are required; matching is case-insensitive so
minor export-version differences do not break the import.

Each row becomes a :class:`~dfir_reporter.models.TimelineEvent` with
``source_artifact="EntraSignIn"``. Like M365 audit events these are cloud
events, so ``host`` is the fixed label :data:`ENTRA_HOST` and folder / ``--host``
attribution never moves them onto a workstation.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "EntraSignIn"
#: The "system" every sign-in belongs to (shown as the affected system).
ENTRA_HOST = "Microsoft Entra ID"
_REQUIRED = {"date (utc)", "request id", "ip address", "status"}


def is_entra_header(headers: set[str]) -> bool:
    """True for an Entra sign-in export header (case-insensitive)."""
    low = {h.lower() for h in headers}
    return _REQUIRED <= low and bool({"username", "user"} & low)


def field(event: TimelineEvent, name: str) -> str | None:
    """A column of the original export row, case-insensitively."""
    target = name.lower()
    for key, value in event.raw.items():
        if key.lower() == target:
            return clean(value)
    return None


def country(event: TimelineEvent) -> str | None:
    """Country code of a sign-in (last part of ``Location``, e.g. ``"TR"``)."""
    location = field(event, "Location")
    if not location:
        return None
    return location.rsplit(",", 1)[-1].strip().upper() or None


def is_success(event: TimelineEvent) -> bool:
    return (field(event, "Status") or "").lower() == "success"


def error_code(event: TimelineEvent) -> str | None:
    code = field(event, "Sign-in error code")
    return None if code in (None, "0") else code


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    lowered = {k.lower(): v for k, v in row.items()}
    timestamp = parse_timestamp(lowered.get("date (utc)"))
    status = clean(lowered.get("status"))
    if timestamp is None or not status:
        return []
    user = clean(lowered.get("username")) or clean(lowered.get("user"))
    app = clean(lowered.get("application")) or "?"
    location = clean(lowered.get("location")) or "?"
    client = clean(lowered.get("client app")) or "?"
    raw = dict(row)
    raw["RecordId"] = clean(lowered.get("request id"))
    return [
        TimelineEvent(
            timestamp=timestamp,
            timestamp_type="generated",
            source_artifact=SOURCE_ARTIFACT,
            host=ENTRA_HOST,
            event_type=f"Sign-in {status}",
            event_id=None,
            source_id=raw["RecordId"],
            user=user,
            source_host=clean(lowered.get("ip address")),
            path=app,
            description=f"{status}: {app} — {location} ({client})"[:150],
            severity=Severity.INFO,
            raw=raw,
        )
    ]


def parse_entra_signin_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse an Entra ID sign-in log CSV export into timeline events."""
    events = parse_csv(path, _row_to_events, artifact="Entra sign-in",
                        stats=stats, delimiter=delimiter, encoding=encoding)
    # The export file name is this record's provenance (cloud logs have no EVTX
    # SourceFile column) — recorded so findings stay traceable to their file.
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events
