"""Parser for AmcacheParser (Amcache.hve file entries) CSV output.

Reads the ``*FileEntries.csv`` produced by Eric Zimmerman's AmcacheParser and
converts each program-inventory record into a
:class:`~dfir_reporter.models.TimelineEvent`. Amcache records programs that were
present (and typically executed or installed) on the machine, and crucially
carries each file's **SHA-1 hash** — which makes it the strongest local artifact
for matching against known-bad IOC lists.

One event is emitted per record at ``FileKeyLastWriteTimestamp`` (the registry
key write time, which approximates install/first-execution). The SHA-1 is kept in
the raw row (and surfaced in the description) for IOC matching and evidence cards.
Amcache carries no hostname, so :attr:`TimelineEvent.host` stays ``None``.
"""

from __future__ import annotations

import logging

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "Amcache"
#: Normalized event category for Amcache inventory events.
EVENT_TYPE = "Program Inventory"


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    """Convert one AmcacheParser file entry into a single timeline event."""
    timestamp = parse_timestamp(row.get("FileKeyLastWriteTimestamp"))
    if timestamp is None:
        logger.debug("Amcache row has no parseable FileKeyLastWriteTimestamp; skipping")
        return []
    full_path = clean(row.get("FullPath"))
    name = clean(row.get("Name"))
    if not (full_path or name):
        return []
    sha1 = (clean(row.get("SHA1")) or "").lower() or None

    description = f"Amcache entry: {full_path or name}"
    if sha1:
        description += f" — SHA1 {sha1}"

    return [
        TimelineEvent(
            timestamp=timestamp,
            timestamp_type="lastwrite",
            source_artifact=SOURCE_ARTIFACT,
            host=None,  # Amcache carries no hostname
            event_type=EVENT_TYPE,
            event_id=None,
            source_id=clean(row.get("ProgramId")),
            user=None,
            source_host=None,
            path=full_path,
            filename=name,
            description=description,
            severity=Severity.INFO,
            raw=dict(row),
        )
    ]


def parse_amcache_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse an AmcacheParser file-entries CSV into :class:`TimelineEvent` objects.

    Each record yields one event at its registry-key write time. Records without
    a parseable timestamp or without any path/name are skipped; an empty file
    yields an empty list. ``stats``/``delimiter``/``encoding`` are forwarded to
    :func:`parse_csv`.

    Raises:
        OSError: If the file cannot be opened.
        UnicodeDecodeError: If the file is not decodable as UTF-8.
        pandas.errors.ParserError: If the file is not parseable as CSV at all.
    """
    return parse_csv(path, _row_to_events, artifact="AmcacheParser",
                     stats=stats, delimiter=delimiter, encoding=encoding)
