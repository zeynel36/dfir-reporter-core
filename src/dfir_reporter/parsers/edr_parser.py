"""Parser for EDR alert / detection CSV exports (Microsoft Defender for
Endpoint, CrowdStrike Falcon, and similar).

EDR consoles export their alert queues with vendor- and version-specific column
names, so columns are matched through alias lists (case-insensitive). A file is
accepted only when it has a time, an alert title, a severity and a device
column — that combination does not occur in the other supported sources.

Each row becomes an ``EDR Alert`` event (``source_artifact`` = ``Defender`` /
``CrowdStrike`` / ``EDR``); :mod:`dfir_reporter.detections.edr` groups them into
findings like imported Hayabusa alerts. ``event_id`` stays ``None``: an alert is
a vendor's conclusion ABOUT activity, not raw evidence for the built-in rules.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, normalize_host, parse_csv, parse_timestamp

ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("timestamp", "first activity", "firstactivity", "alert creation time",
             "creation time", "created", "created time", "detect time", "detection time",
             "date", "time", "first seen", "process start time"),
    "title": ("title", "alert title", "alert name", "detect name", "detection name",
              "name", "description", "threat name"),
    "severity": ("severity", "severity name", "alert severity", "severityname"),
    "host": ("device", "devices", "device name", "devicename", "hostname", "host name",
             "computer name", "computername", "machine name"),
    "user": ("user", "users", "username", "user name", "account name", "accountname",
             "logged on users"),
    "command": ("commandline", "command line", "process command line",
                "processcommandline", "cmdline"),
    "file": ("filename", "file name", "file path", "filepath", "process name"),
    "technique": ("technique", "techniques", "technique id", "mitre techniques",
                  "mitre att&ck techniques", "tactic & technique", "attack techniques"),
    "category": ("category", "categories", "tactic", "tactics"),
    "id": ("alert id", "alertid", "detect id", "detection id", "detectid", "incident id", "id"),
}
_VENDOR_KEYS = {
    "CrowdStrike": ("detect id", "falcon", "pattern disposition", "composite id"),
    "Defender": ("alert id", "detection source", "service source", "investigation state"),
}
SEVERITY = {"informational": Severity.INFO, "info": Severity.INFO, "low": Severity.LOW,
            "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL}


def _column(headers_lower: dict[str, str], role: str) -> str | None:
    for alias in ALIASES[role]:
        if alias in headers_lower:
            return headers_lower[alias]
    return None


def vendor_for(headers: set[str]) -> str | None:
    """``Defender`` / ``CrowdStrike`` / ``EDR`` for an EDR alert export, else None."""
    lower = {h.lower(): h for h in headers}
    if not all(_column(lower, role) for role in ("time", "title", "severity", "host")):
        return None
    for vendor, keys in _VENDOR_KEYS.items():
        if any(any(k in h for h in lower) for k in keys):
            return vendor
    return "EDR"


def _row_factory(vendor: str):
    columns: dict[str, str | None] = {}

    def get(row: dict[str, object], role: str) -> str | None:
        if role not in columns:
            lower = {str(k).lower(): str(k) for k in row}
            columns[role] = _column(lower, role)
        name = columns[role]
        return clean(row.get(name)) if name else None

    def convert(row: dict[str, object]) -> list[TimelineEvent]:
        timestamp = parse_timestamp(get(row, "time"))
        title = get(row, "title")
        if timestamp is None or not title:
            return []
        severity_text = (get(row, "severity") or "").lower()
        if severity_text.isdigit():  # some exports use 1..5 / 0..100
            value = int(severity_text)
            severity = (Severity.CRITICAL if value >= 90 or value == 5 else
                        Severity.HIGH if value >= 70 or value == 4 else
                        Severity.MEDIUM if value >= 40 or value == 3 else
                        Severity.LOW if value >= 1 else Severity.INFO)
        else:
            severity = SEVERITY.get(severity_text.split()[0] if severity_text else "",
                                    Severity.MEDIUM)
        raw = {str(k): "" if v is None else str(v) for k, v in row.items()}
        raw.update(AlertTitle=title, Vendor=vendor, Technique=get(row, "technique") or "",
                   Category=get(row, "category") or "", CommandLine=get(row, "command") or "",
                   RecordId=get(row, "id") or "")
        host = get(row, "host")
        return [TimelineEvent(
            timestamp=timestamp, timestamp_type="generated", source_artifact=vendor,
            # EDR consoles export lower-case FQDNs ("ws07.corp.local") where Windows
            # logs say "WS07": NetBIOS names are case-insensitive and upper-case
            # by convention, so one machine is never split into two hosts.
            host=(normalize_host(host.split(",")[0]) or "").upper() or None if host else None,
            event_type="EDR Alert", event_id=None, source_id=get(row, "id"),
            user=get(row, "user"), source_host=None, path=get(row, "file"),
            description=f"[{severity_text or '?'}] {title}"[:150], severity=severity, raw=raw)]

    return convert


def parse_edr_csv(path, *, vendor: str = "EDR", stats=None, delimiter=None, encoding=None):
    """Parse an EDR alert / detection CSV export."""
    events = parse_csv(path, _row_factory(vendor), artifact=f"{vendor} alerts",
                       stats=stats, delimiter=delimiter, encoding=encoding)
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events
