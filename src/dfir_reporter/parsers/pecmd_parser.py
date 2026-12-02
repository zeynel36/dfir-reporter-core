"""Parser for PECmd (Windows Prefetch) CSV output.

Reads the main CSV produced by Eric Zimmerman's PECmd and converts each prefetch
file into :class:`~dfir_reporter.models.TimelineEvent` objects — one event per
recorded run timestamp (``LastRun`` + ``PreviousRun0..6``), so every execution the
prefetch file remembers lands on the unified timeline. Prefetch is *execution
evidence*: an event here means the program actually ran on the machine.

The executable's full path is recovered from the ``FilesLoaded`` column (the entry
whose name matches ``ExecutableName``), with the ``\\VOLUME{...}`` device prefix
stripped so path-based rules (suspicious locations, exclusions) match normally.
Prefetch files carry no hostname, so :attr:`TimelineEvent.host` stays ``None``.
"""

from __future__ import annotations

import logging
import re

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp, to_int

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "Prefetch"
#: Normalized event category for prefetch run events.
EVENT_TYPE = "Program Execution"

#: Run-timestamp columns in PECmd's main output, most recent first.
_RUN_COLUMNS = ["LastRun"] + [f"PreviousRun{i}" for i in range(7)]

#: Device-path prefix PECmd emits (``\VOLUME{guid-serial}``) — stripped so the
#: remaining path (\USERS\PUBLIC\...) matches directory-based rules.
_VOLUME_PREFIX_RE = re.compile(r"\\VOLUME\{[^}]*\}", re.IGNORECASE)


def _strip_volume(path: str) -> str:
    return _VOLUME_PREFIX_RE.sub("", path).strip()


def _executable_path(row: dict[str, object], executable: str | None) -> str | None:
    """Full path of the executable, recovered from ``FilesLoaded``.

    Falls back to the bare executable name when no loaded-file entry matches
    (e.g. a hostile or truncated prefetch file).
    """
    if not executable:
        return None
    loaded = clean(row.get("FilesLoaded")) or ""
    needle = "\\" + executable.lower()
    for entry in loaded.split(","):
        candidate = _strip_volume(entry.strip())
        if candidate.lower().endswith(needle):
            return candidate
    return executable


def _row_to_events(row: dict[str, object]) -> list[TimelineEvent]:
    """Convert one PECmd row into one event per recorded run timestamp."""
    if (clean(row.get("ParsingError")) or "").lower() == "true":
        return []
    executable = clean(row.get("ExecutableName"))
    if not executable:
        return []
    run_count = to_int(row.get("RunCount"))
    path = _executable_path(row, executable)
    source_id = None
    if source := clean(row.get("SourceFilename")):
        source_id = source.replace("/", "\\").rstrip("\\").split("\\")[-1] or None

    # De-duplicate identical run timestamps (PECmd can repeat the last run).
    seen: set = set()
    events: list[TimelineEvent] = []
    for column in _RUN_COLUMNS:
        timestamp = parse_timestamp(row.get(column))
        if timestamp is None or timestamp in seen:
            continue
        seen.add(timestamp)
        description = f"Executed: {executable}"
        if run_count:
            description += f" (run count {run_count})"
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                timestamp_type="run",
                source_artifact=SOURCE_ARTIFACT,
                host=None,  # prefetch files carry no hostname
                event_type=EVENT_TYPE,
                event_id=None,
                source_id=source_id,
                user=None,
                source_host=None,
                path=path,
                filename=executable,
                description=description,
                severity=Severity.INFO,
                raw=dict(row),
            )
        )
    return events


def parse_pecmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse a PECmd (prefetch) CSV file into :class:`TimelineEvent` objects.

    Each prefetch record yields one event per recorded run timestamp. Records
    flagged ``ParsingError`` or without any parseable run time are skipped; an
    empty file yields an empty list. ``stats``/``delimiter``/``encoding`` are
    forwarded to :func:`parse_csv` (see it for the import-manifest accounting).

    Raises:
        OSError: If the file cannot be opened.
        UnicodeDecodeError: If the file is not decodable as UTF-8.
        pandas.errors.ParserError: If the file is not parseable as CSV at all.
    """
    return parse_csv(path, _row_to_events, artifact="PECmd",
                     stats=stats, delimiter=delimiter, encoding=encoding)
