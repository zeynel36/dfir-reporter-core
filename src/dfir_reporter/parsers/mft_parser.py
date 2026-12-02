"""Parser for MFTECmd ($MFT) CSV output.

Reads the CSV produced by Eric Zimmerman's MFTECmd and converts each file record
into :class:`~dfir_reporter.models.TimelineEvent` objects. MFT records carry
multiple timestamps (the $STANDARD_INFORMATION MACB set), so one record can
produce several events: the parser emits one event per *distinct* timestamp value
and records its meaning in :attr:`TimelineEvent.timestamp_type` (e.g.
``"created"`` or ``"modified, accessed, changed"`` when several coincide).
"""

from __future__ import annotations

import logging

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "MFT"

#: $STANDARD_INFORMATION (0x10) timestamp columns -> human-readable meaning.
_SI_TIMESTAMP_COLUMNS = {
    "Created0x10": "created",
    "LastModified0x10": "modified",
    "LastAccess0x10": "accessed",
    "LastRecordChange0x10": "changed",
}


def _is_true(value: object) -> bool:
    text = clean(value)
    return text is not None and text.lower() in {"true", "1", "yes"}


def _is_false(value: object) -> bool:
    text = clean(value)
    return text is not None and text.lower() in {"false", "0", "no"}


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    """Convert one MFTECmd row into one event per distinct SI timestamp."""
    parent = clean(row.get("ParentPath")) or ""
    name = clean(row.get("FileName")) or ""
    full_path = "\\".join(part for part in (parent, name) if part) or None
    is_directory = _is_true(row.get("IsDirectory"))
    event_type = "Directory" if is_directory else "File"
    deleted = _is_false(row.get("InUse"))

    entry = clean(row.get("EntryNumber"))
    sequence = clean(row.get("SequenceNumber"))
    source_id = "-".join(part for part in (entry, sequence) if part) or None

    # Group SI timestamps by identical value so coincident MACB times collapse
    # into a single event (the standard forensic "MACB" representation).
    labels_by_value: dict = {}
    for column, label in _SI_TIMESTAMP_COLUMNS.items():
        timestamp = parse_timestamp(row.get(column))
        if timestamp is None:
            continue
        labels_by_value.setdefault(timestamp, []).append(label)

    events: list[TimelineEvent] = []
    for timestamp, labels in labels_by_value.items():
        timestamp_type = ", ".join(sorted(labels))
        description = f"{event_type}: {full_path or name or '(unknown)'}"
        if deleted:
            description += " (deleted)"
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                timestamp_type=timestamp_type,
                source_artifact=SOURCE_ARTIFACT,
                host=None,
                event_type=event_type,
                event_id=None,
                source_id=source_id,
                user=None,
                source_host=None,
                path=full_path,
                filename=name or None,
                description=description,
                severity=Severity.INFO,
                raw=dict(row),
            )
        )
    return events


def parse_mftecmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse an MFTECmd CSV file into a list of :class:`TimelineEvent` objects.

    Each file record yields one event per distinct $STANDARD_INFORMATION
    timestamp. Records with no parseable timestamps are skipped; an empty file
    yields an empty list. ``stats``/``delimiter``/``encoding`` are forwarded to
    :func:`parse_csv`.

    Raises:
        OSError: If the file cannot be opened.
        UnicodeDecodeError: If the file is not decodable as UTF-8.
        pandas.errors.ParserError: If the file is not parseable as CSV at all.
    """
    return parse_csv(path, _row_to_events, artifact="MFTECmd",
                     stats=stats, delimiter=delimiter, encoding=encoding)
