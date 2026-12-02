"""Parser for Hayabusa ``csv-timeline`` output.

`Hayabusa <https://github.com/Yamato-Security/hayabusa>`_ runs thousands of
Sigma/Hayabusa rules directly over EVTX files and writes one row per ALERT. Each
row becomes a :class:`~dfir_reporter.models.TimelineEvent` with
``source_artifact="Hayabusa"`` so the alerts land on the unified timeline and are
turned into findings by :mod:`dfir_reporter.detections.hayabusa`.

Every Hayabusa profile is accepted (minimal → super-verbose); only
``Timestamp``/``RuleTitle``/``Level``/``Computer`` are required. The optional
``MitreTags``/``MitreTactics`` (verbose profiles) carry ATT&CK techniques,
``RecordID``/``EvtxFile`` carry provenance.

Also read: Hayabusa ``json-timeline`` (JSON / ``-L`` JSONL; ``Details`` is an
object there) and Chainsaw ``hunt`` output (``--json`` / ``--jsonl`` detections
with the matched EVTX document, or ``--csv``). Chainsaw alerts become the same
alert events with ``source_artifact="Chainsaw"``.

``event_id`` is deliberately left ``None`` (the Windows EventID stays in ``raw``):
a Hayabusa row is an alert ABOUT an event, not the event itself, so the built-in
EventID-keyed rules must not re-evaluate it as if it were raw evidence.
"""

from __future__ import annotations

import logging
import re

from ..models import Severity, TimelineEvent
from ._common import clean, normalize_host, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "Hayabusa"
#: Normalized event category for a Hayabusa alert row.
EVENT_TYPE = "Hayabusa Alert"
#: Header columns that identify a Hayabusa csv-timeline (any profile).
REQUIRED_HEADERS = frozenset({"Timestamp", "RuleTitle", "Level", "Computer"})

#: Hayabusa level (abbreviated or full) -> severity.
LEVELS: dict[str, Severity] = {
    "crit": Severity.CRITICAL, "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "med": Severity.MEDIUM, "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO, "informational": Severity.INFO,
}

#: ``Details`` is "Key: value ¦ Key: value"; older builds used "|" as separator.
_DETAIL_SPLIT_RE = re.compile(r"\s*[¦|]\s*")
_MAX_DESCRIPTION = 150


def parse_details(text: str | None) -> dict[str, str]:
    """Split Hayabusa's ``Details`` column into a ``{key: value}`` mapping."""
    out: dict[str, str] = {}
    for part in _DETAIL_SPLIT_RE.split(text or ""):
        key, sep, value = part.partition(":")
        if sep and key.strip() and value.strip() and value.strip() != "-":
            out.setdefault(key.strip(), value.strip())
    return out


def _first(details: dict[str, str], *keys: str) -> str | None:
    for key in keys:
        if value := clean(details.get(key)):
            return value
    return None


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    timestamp = parse_timestamp(row.get("Timestamp"))
    title = clean(row.get("RuleTitle"))
    if timestamp is None or not title:
        return []
    level = (clean(row.get("Level")) or "").lower()
    details = parse_details(clean(row.get("Details")))
    description = f"[{level or '?'}] {title}"
    if detail_text := clean(row.get("Details")):
        description += f" — {detail_text}"
    if len(description) > _MAX_DESCRIPTION:
        description = description[: _MAX_DESCRIPTION - 1] + "…"
    channel = clean(row.get("Channel"))
    event_id = clean(row.get("EventID"))
    return [
        TimelineEvent(
            timestamp=timestamp,
            timestamp_type="generated",
            source_artifact=SOURCE_ARTIFACT,
            host=normalize_host(row.get("Computer")),
            event_type=EVENT_TYPE,
            event_id=None,  # an alert, not raw evidence — see module docstring
            source_id="/".join(v for v in (channel, event_id) if v) or None,
            user=_first(details, "TgtUser", "User", "SrcUser"),
            source_host=_first(details, "SrcIP", "SrcComp"),
            path=_first(details, "Path", "Proc", "Image"),
            description=description,
            severity=LEVELS.get(level, Severity.MEDIUM),
            raw=dict(row),
        )
    ]


def parse_hayabusa_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse a Hayabusa ``csv-timeline`` file into :class:`TimelineEvent` objects.

    One event per alert row; rows without a parseable timestamp or rule title are
    skipped. ``stats``/``delimiter``/``encoding`` are forwarded to
    :func:`parse_csv`.
    """
    return parse_csv(path, _row_to_events, artifact="Hayabusa",
                     stats=stats, delimiter=delimiter, encoding=encoding)


# --------------------------------------------------------------------------- #
# Hayabusa json-timeline (JSON / JSONL) and Chainsaw hunt output
# --------------------------------------------------------------------------- #
CHAINSAW_ARTIFACT = "Chainsaw"
CHAINSAW_CSV_HEADERS = frozenset({"timestamp", "detections", "Computer", "Event ID"})


def _flat_value(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return " ¦ ".join(f"{k}: {v}" for k, v in value.items())
    return "" if value is None else str(value)


def is_hayabusa_json(record: dict | None) -> bool:
    """A Hayabusa ``json-timeline`` record (``-L`` JSONL or a JSON array)."""
    return isinstance(record, dict) and {"Timestamp", "RuleTitle", "Level"} <= set(record)


def _hayabusa_json_record(record: dict) -> list[TimelineEvent]:
    row = {key: _flat_value(value) for key, value in record.items()}
    return _row_to_events(row)


def parse_hayabusa_json(path, *, stats=None) -> list[TimelineEvent]:
    """Parse Hayabusa ``json-timeline`` output (JSON array or JSON Lines)."""
    from .textlog import parse_records

    return parse_records(path, _hayabusa_json_record, artifact="Hayabusa JSON", stats=stats)


def _as_chainsaw(event: TimelineEvent) -> TimelineEvent:
    event.source_artifact = CHAINSAW_ARTIFACT
    return event


def is_chainsaw_json(record: dict | None) -> bool:
    """One detection of ``chainsaw hunt --json`` / ``--jsonl``."""
    return (isinstance(record, dict) and "document" in record and "name" in record
            and ("level" in record or "timestamp" in record))


def _get(data: dict, *path: str) -> object:
    for key in path:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _chainsaw_record(record: dict) -> list[TimelineEvent]:
    event = _get(record, "document", "data", "Event") or {}
    system = event.get("System", {}) if isinstance(event, dict) else {}
    event_id = system.get("EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text") or event_id.get("value")
    data = event.get("EventData") if isinstance(event, dict) else None
    details = ({k: v for k, v in data.items() if v not in (None, "", "-")}
               if isinstance(data, dict) else {})
    row = {
        "Timestamp": record.get("timestamp") or _get(system, "TimeCreated_attributes",
                                                     "SystemTime"),
        "RuleTitle": record.get("name"),
        "Level": record.get("level") or "medium",
        "Computer": system.get("Computer"),
        "Channel": system.get("Channel"),
        "EventID": _flat_value(event_id),
        "RecordID": _flat_value(system.get("EventRecordID")),
        "Details": _flat_value(details),
        "MitreTags": _flat_value(record.get("tags")),
        "RuleFile": record.get("id") or "",
        "EvtxFile": _get(record, "document", "path") or "",
        "Source": record.get("source") or record.get("group") or "",
    }
    return [_as_chainsaw(e) for e in _row_to_events(row)]


def parse_chainsaw_json(path, *, stats=None) -> list[TimelineEvent]:
    """Parse ``chainsaw hunt --json`` / ``--jsonl`` detections."""
    from .textlog import parse_records

    return parse_records(path, _chainsaw_record, artifact="Chainsaw", stats=stats)


def _chainsaw_csv_row(row: dict[str, object]) -> list[TimelineEvent]:
    mapped = {
        "Timestamp": row.get("timestamp"),
        "RuleTitle": row.get("detections"),
        "Level": row.get("level") or "medium",
        "Computer": row.get("Computer"),
        "Channel": row.get("Event.System.Channel") or row.get("Channel"),
        "EventID": row.get("Event ID"),
        "RecordID": row.get("Record ID"),
        "Details": row.get("Event Data") or row.get("Event.EventData") or "",
        "EvtxFile": row.get("path") or "",
    }
    return [_as_chainsaw(e) for e in _row_to_events(mapped)]


def parse_chainsaw_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse ``chainsaw hunt --csv`` output (one CSV per rule group)."""
    return parse_csv(path, _chainsaw_csv_row, artifact="Chainsaw", stats=stats,
                     delimiter=delimiter, encoding=encoding)
