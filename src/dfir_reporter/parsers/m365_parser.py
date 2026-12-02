"""Parser for Microsoft 365 Unified Audit Log (UAL) CSV exports.

Accepts the two common export shapes:

* Purview "Audit" search export / ``Search-UnifiedAuditLog | Export-Csv``:
  ``CreationDate, UserIds, Operations, AuditData`` (+ ``RecordType``, ...).
* The newer Purview export: ``RecordId, CreationDate, RecordType, Operation,
  UserId, AuditData`` (+ admin-unit columns).

``AuditData`` is the authoritative JSON record; the flat columns are only a
fallback. Every row becomes one :class:`~dfir_reporter.models.TimelineEvent` with
``source_artifact="M365UAL"``; the row is kept verbatim in ``raw`` (``AuditData``
stays the original JSON string) and :func:`audit_data` returns it parsed.

Cloud events have no machine: ``host`` is the fixed label :data:`M365_HOST`, so
a global ``--host`` / folder attribution (meant for host-less disk artifacts)
never pins tenant activity on a workstation.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "M365UAL"
#: The "system" every M365 event belongs to (shown as the affected system).
M365_HOST = "Microsoft 365"
_MAX_DESCRIPTION = 150


def is_ual_header(headers: set[str]) -> bool:
    """True for a UAL export header (either shape, case-insensitive)."""
    low = {h.lower() for h in headers}
    return {"creationdate", "auditdata"} <= low and bool({"operations", "operation"} & low)


def audit_data(event: TimelineEvent) -> dict:
    """The parsed ``AuditData`` JSON of a UAL event (empty dict if absent)."""
    return _audit_data(event.raw)


def _audit_data(row: dict[str, object]) -> dict:
    for key, value in row.items():
        if key.lower() == "auditdata" and isinstance(value, str) and value.strip():
            try:
                data = json.loads(value)
            except json.JSONDecodeError:
                logger.debug("Unparseable AuditData JSON skipped")
                return {}
            return data if isinstance(data, dict) else {}
    return {}


def _col(row: dict[str, object], *names: str) -> str | None:
    lowered = {k.lower(): v for k, v in row.items()}
    for name in names:
        if value := clean(lowered.get(name.lower())):
            return value
    return None


def client_ip(data: dict) -> str | None:
    """The client address of a UAL record, port stripped: ``1.2.3.4:5678`` and
    ``[2001:db8::5]:443`` carry a port; a bare IPv6 (``2001:db8::5``) does not."""
    for key in ("ClientIP", "ClientIPAddress", "ActorIpAddress"):
        value = clean(data.get(key))
        if value:
            return _strip_port(value)
    return None


def _strip_port(value: str) -> str:
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end > 0 else value
    if value.count(":") == 1:                 # IPv4 with a port
        host, _, port = value.partition(":")
        return host if port.isdigit() else value
    return value                              # bare IPv4 or bare IPv6


def parameters(data: dict) -> dict[str, str]:
    """``Parameters`` / ``OperationProperties`` / ``ExtendedProperties`` as a dict."""
    out: dict[str, str] = {}
    for key in ("Parameters", "OperationProperties", "ExtendedProperties"):
        for item in data.get(key) or []:
            if isinstance(item, dict) and item.get("Name"):
                out.setdefault(str(item["Name"]), str(item.get("Value") or ""))
    return out


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    data = _audit_data(row)
    operation = clean(data.get("Operation")) or _col(row, "Operation", "Operations")
    timestamp = parse_timestamp(data.get("CreationTime")) or parse_timestamp(
        _col(row, "CreationDate"))
    if timestamp is None or not operation:
        return []
    user = clean(data.get("UserId")) or _col(row, "UserId", "UserIds")
    workload = clean(data.get("Workload")) or "M365"
    description = f"{operation} ({workload})"
    if obj := clean(data.get("ObjectId")):
        description += f" — {obj}"
    if len(description) > _MAX_DESCRIPTION:
        description = description[: _MAX_DESCRIPTION - 1] + "…"
    raw = dict(row)
    raw["RecordId"] = clean(data.get("Id")) or _col(row, "RecordId")
    return [
        TimelineEvent(
            timestamp=timestamp,
            timestamp_type="generated",
            source_artifact=SOURCE_ARTIFACT,
            host=M365_HOST,
            event_type=operation,
            event_id=None,
            source_id=raw["RecordId"],
            user=user,
            source_host=client_ip(data),
            path=clean(data.get("ObjectId")),
            description=description,
            severity=Severity.INFO,
            raw=raw,
        )
    ]


def parse_m365_ual_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse a Microsoft 365 Unified Audit Log CSV export into timeline events."""
    events = parse_csv(path, _row_to_events, artifact="M365 UAL",
                        stats=stats, delimiter=delimiter, encoding=encoding)
    # The export file name is this record's provenance (cloud logs have no EVTX
    # SourceFile column) — recorded so findings stay traceable to their file.
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events
