"""NTFS change journal ($UsnJrnl:$J) — MFTECmd ``--csv`` output of a ``$J`` file.

The journal records every change NTFS made to a file, including files that no
longer exist and renames the $MFT no longer shows: the evidence of what an
intruder created, deleted or renamed (ransomware's new extension, a wiped tool,
cleared Prefetch). Each operation is written as several records (``FileCreate``,
``FileCreate|DataExtend``, ``FileCreate|DataExtend|Close`` …); one event is kept
per file and operation kind:

* ``created`` — a record with ``FileCreate``;
* ``deleted`` — a record with ``FileDelete``;
* ``renamed`` — a record with ``RenameNewName`` (the event carries the new name).

Data writes, attribute and security changes are counted but not kept: a
journal holds millions of them, and the timeline has the operations that tell
the story. Rows that were read but not kept are *not* data loss.

Host: the journal carries no host name (attributed like $MFT / Prefetch). Path:
``ParentPath`` when MFTECmd writes it (newer versions, ``-m $MFT`` given),
otherwise ``[parent entry number]\name`` so files still group by directory —
older MFTECmd versions have no ``ParentPath`` column at all (checked on a real
journal, see ``tests/data/usnjrnl``).
"""

from __future__ import annotations

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

SOURCE_ARTIFACT = "UsnJrnl"
#: Header columns identifying MFTECmd $J output.
USN_HEADERS = frozenset({"UpdateTimestamp", "UpdateReasons", "UpdateSequenceNumber"})

_KINDS = (("FileCreate", "created", "File Created"),
          ("FileDelete", "deleted", "File Deleted"),
          ("RenameNewName", "renamed", "File Renamed"))


def _rows(seen: set, filtered: list[int]):
    def convert(row: dict[str, object]) -> list[TimelineEvent]:
        reasons = clean(row.get("UpdateReasons")) or ""
        kind = next((k for k in _KINDS if k[0] in reasons), None)
        if kind is None:
            filtered[0] += 1
            return []
        name = clean(row.get("Name")) or ""
        entry = clean(row.get("EntryNumber")) or ""
        sequence = clean(row.get("SequenceNumber")) or ""
        key = (entry, sequence, kind[1], name.lower())
        if key in seen:
            filtered[0] += 1
            return []
        seen.add(key)
        timestamp = parse_timestamp(row.get("UpdateTimestamp"))
        if timestamp is None:
            return []
        parent = clean(row.get("ParentPath")) or (
            f"[{clean(row.get('ParentEntryNumber'))}]" if clean(row.get("ParentEntryNumber"))
            else "")
        path = "\\".join(part for part in (parent, name) if part) or None
        return [TimelineEvent(
            timestamp=timestamp, timestamp_type=kind[1], source_artifact=SOURCE_ARTIFACT,
            event_type=kind[2], source_id="-".join(p for p in (entry, sequence) if p) or None,
            path=path, filename=name or None,
            description=f"{kind[2]}: {path or name or '(unknown)'} [{reasons}]",
            severity=Severity.INFO, raw=dict(row))]
    return convert


def parse_usnjrnl_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse MFTECmd's $J CSV into create / delete / rename events (see module doc).

    ``stats`` gets the usual :func:`parse_csv` accounting; records read but not
    kept (writes, closes, attribute changes, repeats of one operation) are
    reported as ``rows_filtered``, not as skipped / lost rows.
    """
    seen: set = set()
    filtered = [0]
    local: dict = {}
    events = parse_csv(path, _rows(seen, filtered), artifact="MFTECmd $J", stats=local,
                       delimiter=delimiter, encoding=encoding)
    if stats is not None:
        stats.update(local)
        stats["rows_filtered"] = filtered[0]
        # What stays "skipped" is a real problem: an unreadable time, a bad row.
        stats["rows_skipped"] = max(0, int(local.get("rows_skipped", 0)) - filtered[0])
        stats["rows_ok"] = int(local.get("rows_ok", 0)) + filtered[0]
    return events
