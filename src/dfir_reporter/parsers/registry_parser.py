"""RECmd batch CSV (registry hives) — persistence, defence-evasion and
credential-exposure settings.

Input is Eric Zimmerman's RECmd run with a batch file (``RECmd_Batch_MC.reb``
or Kroll's batch), e.g. the KAPE ``RECmd_AllBatchFiles`` module. One event per
row: the key path, value name and data, with the hive it came from.

Timestamp caveat: the registry stores a last-write time per KEY, not per value
(``LastWriteTimestamp``). An event therefore says "this key was last changed
at T" — the value may have been set earlier, and a later change to another
value of the same key moves the stamp. ``timestamp_type`` is ``lastwrite``.

Host: hive paths carry no reliable host name; ``host`` stays empty and is
attributed with ``--host`` / folder mapping like Prefetch and LNK. The user is
taken from an ``NTUSER.DAT`` / ``UsrClass.dat`` path (``\\Users\\<name>\\``).
"""

from __future__ import annotations

import re

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

ARTIFACT = "Registry"
EVENT_TYPE = "Registry Value"
#: Header columns identifying RECmd batch output.
RECMD_HEADERS = frozenset({"HivePath", "KeyPath", "ValueName", "LastWriteTimestamp"})

_USER_RE = re.compile(r"[\\/]users[\\/]([^\\/]+)[\\/](?:.*[\\/])?(?:ntuser|usrclass)\.dat",
                      re.IGNORECASE)


def hive_user(hive_path: str | None) -> str | None:
    """The profile name of a per-user hive path, else ``None``."""
    match = _USER_RE.search(hive_path or "")
    return match.group(1) if match else None


def _row(row: dict[str, object]) -> list[TimelineEvent]:
    timestamp = parse_timestamp(row.get("LastWriteTimestamp"))
    key = clean(row.get("KeyPath"))
    if timestamp is None or key is None:
        return []
    value = clean(row.get("ValueName"))
    data = clean(row.get("ValueData"))
    category = clean(row.get("Category")) or clean(row.get("Description")) or "Registry"
    hive = clean(row.get("HivePath"))
    shown = f"{key}\\{value}" if value else key
    return [TimelineEvent(
        timestamp=timestamp, timestamp_type="lastwrite", source_artifact=ARTIFACT, host=None,
        event_type=EVENT_TYPE, event_id=None, source_id=clean(row.get("HiveType")),
        user=hive_user(hive), source_host=None, path=key, filename=value,
        description=f"{category}: {shown} = {data or ''}"[:150],
        severity=Severity.INFO, raw=dict(row))]


def parse_recmd_csv(path, *, stats=None, delimiter=None, encoding=None) -> list[TimelineEvent]:
    """Parse RECmd batch CSV output into registry-value events."""
    return parse_csv(path, _row, artifact="RECmd", stats=stats, delimiter=delimiter,
                     encoding=encoding)
