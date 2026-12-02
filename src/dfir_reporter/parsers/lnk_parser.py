"""Parsers for LECmd (LNK shortcut) and JLECmd (Jump List) CSV output.

Both artifacts are *file / folder access evidence*: Windows writes a shortcut or
a Jump List entry when a user opens a document, so they show WHICH files were
opened and WHEN — including files on removable media and network shares that
may no longer exist.

Timestamps used (one event each, de-duplicated):

* LNK: the shortcut's own ``SourceCreated`` (first opened) and
  ``SourceModified`` (last opened).
* Jump List: the DestList entry's ``CreationTime`` and ``LastModified`` (when
  absent — custom destinations — the file's ``SourceModified``).

Like Prefetch these carry no reliable hostname (``MachineID`` is the NetBIOS name
of the machine where the TARGET lived), so ``host`` stays ``None`` and is
attributed with ``--host`` / folder mapping.
"""

from __future__ import annotations

import logging

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

logger = logging.getLogger(__name__)

LNK_ARTIFACT = "LNK"
JUMPLIST_ARTIFACT = "JumpList"
EVENT_TYPE = "File Opened"

#: Header columns identifying each tool's output.
LECMD_HEADERS = frozenset({"SourceFile", "SourceCreated", "SourceModified", "TargetCreated"})
JLECMD_HEADERS = frozenset({"SourceFile", "AppId", "AppIdDescription"})


def _target(row: dict[str, object]) -> str | None:
    return (clean(row.get("LocalPath")) or clean(row.get("NetworkPath"))
            or clean(row.get("TargetIDAbsolutePath")) or clean(row.get("Path")))


def _source_name(row: dict[str, object]) -> str | None:
    source = clean(row.get("SourceFile"))
    return source.replace("/", "\\").rsplit("\\", 1)[-1] if source else None


def _drive_note(row: dict[str, object]) -> str:
    drive = (clean(row.get("DriveType")) or "").lower()
    if "removable" in drive:
        return " [removable]"
    if clean(row.get("NetworkPath")) or "remote" in drive:
        return " [network]"
    return ""


def _events(row: dict[str, object], artifact: str,
            stamps: list[tuple[str, str]], label: str) -> list[TimelineEvent]:
    target = _target(row)
    if not target:
        return []
    filename = target.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1] or target
    seen: set = set()
    out: list[TimelineEvent] = []
    for column, kind in stamps:
        timestamp = parse_timestamp(row.get(column))
        if timestamp is None or timestamp in seen:
            continue
        seen.add(timestamp)
        out.append(TimelineEvent(
            timestamp=timestamp,
            timestamp_type=kind,
            source_artifact=artifact,
            host=None,
            event_type=EVENT_TYPE,
            event_id=None,
            source_id=_source_name(row),
            user=None,
            source_host=None,
            path=target,
            filename=filename,
            description=f"{label}: {target}{_drive_note(row)}"[:150],
            severity=Severity.INFO,
            raw=dict(row),
        ))
    return out


def _lnk_row(row: dict[str, object]) -> list[TimelineEvent]:
    return _events(row, LNK_ARTIFACT,
                   [("SourceCreated", "first_opened"), ("SourceModified", "last_opened")],
                   "Opened (LNK)")


def _jumplist_row(row: dict[str, object]) -> list[TimelineEvent]:
    app = clean(row.get("AppIdDescription")) or clean(row.get("AppId")) or "?"
    stamps = [("CreationTime", "first_opened"), ("LastModified", "last_opened")]
    if not (clean(row.get("CreationTime")) or clean(row.get("LastModified"))):
        stamps = [("SourceModified", "last_opened")]  # custom destinations
    return _events(row, JUMPLIST_ARTIFACT, stamps, f"Opened via {app} (Jump List)")


def parse_lecmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse LECmd CSV output (LNK shortcut files) into file-open events."""
    return parse_csv(path, _lnk_row, artifact="LECmd",
                     stats=stats, delimiter=delimiter, encoding=encoding)


def parse_jlecmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse JLECmd CSV output (automatic / custom Jump Lists) into file-open events."""
    return parse_csv(path, _jumplist_row, artifact="JLECmd",
                     stats=stats, delimiter=delimiter, encoding=encoding)
