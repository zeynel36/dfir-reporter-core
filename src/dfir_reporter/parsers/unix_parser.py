"""Parsers for Linux authentication logs and web server access logs.

**Linux auth log** (``/var/log/auth.log``, ``/var/log/secure``, or a
``journalctl -o short-iso`` export). Normalized ``event_type`` values:
``SSH Login Success`` / ``SSH Login Failure``, ``Sudo Command``,
``User Created``, ``Group Member Added``; other lines become ``Syslog``.

Timestamps: RFC 3339 / ISO lines (``2026-03-02T09:00:01+03:00 host sshd[1]: …``,
rsyslog's modern default) are exact. Classic BSD lines (``Mar  2 09:00:01 host
…``) carry neither a year nor a time zone: the year is taken from the file's
modification time (stepping back a year when that would put the line in the
future) and the time is read as UTC. Both assumptions are recorded on every such
event (``raw["TimestampAssumption"]``) and disclosed in KNOWN_LIMITATIONS —
prefer ISO exports for evidence.

**Web access log** — Apache / Nginx "combined" (or "common") format; one
``HTTP Request`` event per line with the client IP as ``source_host``, the
request target as ``path`` and status / method / user agent in ``raw``.
Access logs carry no server name: ``host`` stays ``None`` and is attributed
with ``--host`` / folder mapping like other host-less artifacts.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import parse_timestamp
from .textlog import parse_lines

SSH_OK, SSH_FAIL = "SSH Login Success", "SSH Login Failure"
SUDO, USER_CREATED, GROUP_ADD, SYSLOG = (
    "Sudo Command", "User Created", "Group Member Added", "Syslog")

_ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
_BSD_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
_SSH_FAIL = re.compile(
    r"(?:Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?"
    r"|Invalid user )(?P<user>\S+)? ?from (?P<ip>[0-9a-fA-F:.]+)")
_SSH_OK = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUPADD = re.compile(
    r"(?:add '?(?P<user>[^' ]+)'? to (?:shadow )?group '?(?P<group>[^' ]+)'?"
    r"|members of group (?P<group2>\S+) .*?added (?P<user2>\S+))")


def is_linux_auth(lines: list[str]) -> bool:
    if not lines:
        return False
    hits = sum(1 for line in lines if _ISO_LINE.match(line) or _BSD_LINE.match(line))
    return hits >= max(1, (len(lines) * 2) // 3)


def _bsd_time(stamp: str, reference: datetime) -> datetime | None:
    try:
        parsed = datetime.strptime(f"{reference.year} {' '.join(stamp.split())}",  # noqa: DTZ007 - made aware two lines below
                                   "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed > reference.replace(tzinfo=timezone.utc):
        parsed = parsed.replace(year=parsed.year - 1)
    return parsed


def _linux_line_factory(path: Path):
    try:
        reference = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        reference = datetime.now(timezone.utc)

    def convert(line: str) -> list[TimelineEvent]:
        assumption = ""
        match = _ISO_LINE.match(line)
        if match:
            timestamp = parse_timestamp(match.group("ts").replace(" ", "T", 1))
        else:
            match = _BSD_LINE.match(line)
            if not match:
                return []
            timestamp = _bsd_time(match.group("ts"), reference)
            assumption = f"year from file mtime ({reference.year}), time read as UTC"
        if timestamp is None:
            return []
        prog = match.group("prog").rsplit("/", 1)[-1].lower()
        msg = match.group("msg")
        event_type, user, source = SYSLOG, None, None
        raw = {"Program": prog, "Message": msg, "Line": line}
        if prog == "sshd" and (m := _SSH_OK.search(msg)):
            event_type, user, source = SSH_OK, m.group("user"), m.group("ip")
        elif prog == "sshd" and (m := _SSH_FAIL.search(msg)):
            event_type, user, source = SSH_FAIL, m.group("user"), m.group("ip")
        elif prog == "sudo" and (m := _SUDO.search(msg)):
            event_type, user = SUDO, m.group("user")
            raw.update(TargetUser=m.group("target"), Command=m.group("cmd"))
        elif prog in ("useradd", "adduser") and (m := _USERADD.search(msg)):
            event_type, user = USER_CREATED, m.group("user")
        elif prog in ("usermod", "gpasswd", "groupmod", "useradd") and (m := _GROUPADD.search(msg)):
            event_type = GROUP_ADD
            user = m.group("user") or m.group("user2")
            raw["Group"] = m.group("group") or m.group("group2")
        if assumption:
            raw["TimestampAssumption"] = assumption
        return [TimelineEvent(
            timestamp=timestamp, timestamp_type="generated", source_artifact="LinuxAuth",
            host=match.group("host"), event_type=event_type, event_id=None, source_id=None,
            user=user, source_host=source, path=None,
            description=f"{prog}: {msg}"[:150], severity=Severity.INFO, raw=raw)]

    return convert


def parse_linux_auth_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a Linux auth / secure log (syslog or ISO journal export)."""
    path = Path(path)
    events = parse_lines(path, _linux_line_factory(path), artifact="Linux auth", stats=stats)
    for event in events:
        event.raw.setdefault("SourceFile", path.name)
    return events


# --------------------------------------------------------------------------- #
# Web access logs
# --------------------------------------------------------------------------- #
_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)'
    r'(?: [^"]*)?" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def is_web_access(lines: list[str]) -> bool:
    if not lines:
        return False
    hits = sum(1 for line in lines if _ACCESS.match(line))
    return hits >= max(1, (len(lines) * 2) // 3)


def _access_line(line: str) -> list[TimelineEvent]:
    match = _ACCESS.match(line)
    if not match:
        return []
    try:
        timestamp = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return []
    target = match.group("target")
    raw = {"Method": match.group("method"), "Status": match.group("status"),
           "Size": match.group("size"), "Referer": match.group("ref") or "",
           "UserAgent": match.group("ua") or "", "Line": line}
    user = match.group("user")
    return [TimelineEvent(
        timestamp=timestamp, timestamp_type="generated", source_artifact="WebAccess",
        host=None, event_type="HTTP Request", event_id=None, source_id=None,
        user=None if user == "-" else user, source_host=match.group("ip"),
        path=target, filename=target.split("?", 1)[0].rsplit("/", 1)[-1] or None,
        description=f"{match.group('method')} {target} -> {match.group('status')}"[:150],
        severity=Severity.INFO, raw=raw)]


def parse_web_access_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse an Apache / Nginx combined (or common) access log."""
    path = Path(path)
    events = parse_lines(path, _access_line, artifact="Web access", stats=stats)
    for event in events:
        event.raw.setdefault("SourceFile", path.name)
    return events
