"""Windows Timeline (``ActivitiesCache.db``) — WxTCmd ``*_Activity.csv`` output.

Windows 10 records which program a user worked in and when (``StartTime`` /
``EndTime``), the document or page it showed (``DisplayText``, ``ContentInfo``)
and the device; Windows 11 still writes the local database. Each row becomes a
``Program Activity`` event at ``StartTime`` with the executable as ``path``:
execution evidence for the tool inventory, and file-access context.

Column names follow WxTCmd's Activity output; checked on synthetic samples only
(no real WxTCmd output was available when this was written).
"""

from __future__ import annotations

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

SOURCE_ARTIFACT = "WindowsTimeline"
EVENT_TYPE = "Program Activity"
WXTCMD_HEADERS = frozenset({"Executable", "DisplayText", "StartTime", "ActivityType"})


def _program_name(executable: str) -> str:
    """``{6D809377-…}\\cmd.exe`` / ``Microsoft.Windows.Explorer`` -> last part."""
    text = executable.replace("/", "\\").rstrip("\\")
    return text.rsplit("\\", 1)[-1] or text


def _row(row: dict[str, object]) -> list[TimelineEvent]:
    stamp = parse_timestamp(row.get("StartTime"))
    executable = clean(row.get("Executable"))
    if stamp is None or not executable:
        return []
    kind = clean(row.get("ActivityType")) or "?"
    shown = clean(row.get("DisplayText")) or clean(row.get("ContentInfo")) or ""
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="activity_start", source_artifact=SOURCE_ARTIFACT,
        host=None, event_type=EVENT_TYPE, event_id=None, source_id=clean(row.get("Id")),
        user=None, source_host=None, path=executable, filename=_program_name(executable),
        description=f"Timeline {kind}: {_program_name(executable)}"
                    + (f" — {shown}" if shown else ""),
        severity=Severity.INFO, raw=dict(row))]


def parse_wxtcmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse WxTCmd's Activity CSV into program-activity events."""
    events = parse_csv(path, _row, artifact="WxTCmd", stats=stats, delimiter=delimiter,
                       encoding=encoding)
    for event in events:
        event.description = event.description[:150]
    return events
