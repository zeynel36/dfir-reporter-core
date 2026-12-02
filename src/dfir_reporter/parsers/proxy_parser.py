"""Web proxy logs (Squid native ``access.log``) for egress / exfiltration review.

One ``Proxy Request`` event per line: client address as ``source_host``, the
authenticated proxy user as ``user``, the requested host as ``path`` and
method / status / bytes in ``raw``. Squid logs epoch seconds (UTC).

Squid's byte column counts bytes delivered to the CLIENT; for HTTPS
(``CONNECT``) neither the method of the inner request nor the upload size is
visible — the exfiltration rules therefore key on the DESTINATION (file-sharing,
paste and tunnelling services) and on volume, not on upload size.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from .textlog import parse_lines

_SQUID = re.compile(r"^(?P<ts>\d{9,10}\.\d{3})\s+(?P<elapsed>\d+)\s+(?P<client>\S+)\s+"
                    r"(?P<code>[A-Z_]+)/(?P<status>\d{3})\s+(?P<bytes>\d+)\s+(?P<method>[A-Z]+)\s+"
                    r"(?P<url>\S+)\s+(?P<user>\S+)\s+(?P<hier>\S+)")


def is_squid(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if _SQUID.match(line))
    return bool(lines) and hits >= max(1, (len(lines) * 2) // 3)


def domain_of(url: str) -> str:
    """The host name of a proxied URL or ``CONNECT host:port`` target."""
    target = url.split("://", 1)[-1]
    return target.split("/", 1)[0].rsplit(":", 1)[0].lower()


def _squid_line(line: str) -> list[TimelineEvent]:
    match = _SQUID.match(line)
    if not match:
        return []
    timestamp = datetime.fromtimestamp(float(match.group("ts")), tz=timezone.utc)
    url = match.group("url")
    user = match.group("user")
    raw = {"Method": match.group("method"), "Status": match.group("status"),
           "Bytes": match.group("bytes"), "ResultCode": match.group("code"),
           "Domain": domain_of(url), "Url": url}
    return [TimelineEvent(
        timestamp=timestamp, timestamp_type="generated", source_artifact="Proxy", host=None,
        event_type="Proxy Request", event_id=None, source_id=None,
        user=None if user == "-" else user, source_host=match.group("client"),
        path=raw["Domain"], description=f"{raw['Method']} {url} -> {raw['Status']}"[:150],
        severity=Severity.INFO, raw=raw)]


def parse_squid_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a Squid native-format access log."""
    events = parse_lines(path, _squid_line, artifact="Squid proxy", stats=stats)
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events
