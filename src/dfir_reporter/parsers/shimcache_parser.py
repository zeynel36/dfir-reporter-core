"""ShimCache / AppCompatCache — AppCompatCacheParser ``--csv`` output.

Windows keeps, in the SYSTEM hive, a list of executables the application
compatibility layer looked at: programs that were on the system, often ones
that were run. Columns (AppCompatCacheParser's CSV map): ControlSet,
CacheEntryPosition, Path, LastModifiedTimeUTC, Executed, Duplicate, SourceFile,
FromSlack.

Two caveats every event carries in its description, because they are the usual
misreading of this artifact:

* ``LastModifiedTimeUTC`` is the FILE's last-modification time, not when it ran;
* on Windows 10 / 11 an entry proves the file was PRESENT, not that it was
  executed (``Executed`` is only filled on Windows 7 / 8, and then it is the
  tool's reading of an insert flag).

Entries with no time (the cache keeps the position order only) stay out of the
timeline; they are counted as skipped rows. Host: the SYSTEM hive names no
host; it is attributed like Prefetch / Amcache.
"""

from __future__ import annotations

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

SOURCE_ARTIFACT = "ShimCache"
EVENT_TYPE = "ShimCache Entry"
#: Header columns identifying AppCompatCacheParser output.
SHIMCACHE_HEADERS = frozenset({"ControlSet", "CacheEntryPosition", "Path", "LastModifiedTimeUTC"})


def executed_flag(row: dict) -> bool:
    """True when AppCompatCacheParser marked the entry as executed (Win 7 / 8)."""
    return (clean(row.get("Executed")) or "").lower() == "yes"


def _row(row: dict[str, object]) -> list[TimelineEvent]:
    path = clean(row.get("Path"))
    timestamp = parse_timestamp(row.get("LastModifiedTimeUTC"))
    if not path or timestamp is None:
        return []
    if (clean(row.get("Duplicate")) or "").lower() == "true":
        return []        # the same entry in another ControlSet
    name = path.replace("/", "\\").rsplit("\\", 1)[-1]
    position = clean(row.get("CacheEntryPosition"))
    executed = executed_flag(row)
    note = "executed per the cache flag" if executed else "presence only, not proof of execution"
    return [TimelineEvent(
        timestamp=timestamp, timestamp_type="file modified", source_artifact=SOURCE_ARTIFACT,
        event_type=EVENT_TYPE, source_id=position, path=path, filename=name or None,
        description=(f"ShimCache #{position}: {path} — file last modified at this time "
                     f"(not when it ran); {note}"),
        severity=Severity.INFO, raw=dict(row))]


def parse_shimcache_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse AppCompatCacheParser's CSV into ShimCache events (see module doc)."""
    return parse_csv(path, _row, artifact="AppCompatCacheParser", stats=stats,
                     delimiter=delimiter, encoding=encoding)
