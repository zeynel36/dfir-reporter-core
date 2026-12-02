"""IIS web logs and database server logs (Microsoft SQL Server, PostgreSQL, MySQL).

**IIS (W3C extended)** — ``u_ex*.log`` files; columns come from the ``#Fields:``
directive (which can change mid-file). Events reuse the web access shape
(``source_artifact="WebAccess"``, ``HTTP Request``), so the web rules apply.
IIS writes UTC; the server name (``s-computername``) is used as host when logged.

**Database logs** — normalized ``event_type``: ``DB Login Failure`` / ``DB Login
Success`` / ``DB Config Change``; ``source_artifact`` is ``MSSQL``,
``PostgreSQL`` or ``MySQL``.

* SQL Server ``ERRORLOG`` (often UTF-16): ``Login failed for user 'sa' …
  [CLIENT: ip]``, ``Login succeeded …``, ``Configuration option 'xp_cmdshell'
  changed from 0 to 1``. Its timestamps are SERVER-LOCAL without a zone: read as
  UTC and flagged (``raw["TimestampAssumption"]``).
* PostgreSQL: ``password authentication failed for user "x"`` /
  ``connection authorized: user=x``; the client address comes from the line or
  from the same backend PID's ``connection received: host=`` line.
* MySQL error log (``log_error_verbosity=3``): ``Access denied for user
  'x'@'ip'``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, parse_timestamp
from .textlog import parse_lines

DB_FAIL, DB_OK, DB_CONFIG = "DB Login Failure", "DB Login Success", "DB Config Change"


def _with_source(events: list[TimelineEvent], path) -> list[TimelineEvent]:
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events


# --------------------------------------------------------------------------- #
# IIS W3C
# --------------------------------------------------------------------------- #
def is_iis(lines: list[str]) -> bool:
    return any(line.startswith("#Fields:") for line in lines) and any(
        line.startswith("#Software: Microsoft Internet Information Services")
        or "cs-uri-stem" in line for line in lines)


def _iis_factory():
    fields: list[str] = []

    def convert(line: str) -> list[TimelineEvent]:
        nonlocal fields
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = line.split(":", 1)[1].split()
            return []
        if not fields:
            return []
        values = line.split()
        if len(values) != len(fields):
            return []
        row = dict(zip(fields, values))
        timestamp = parse_timestamp(f"{row.get('date')}T{row.get('time')}Z")
        if timestamp is None:
            return []
        stem = row.get("cs-uri-stem", "/")
        query = row.get("cs-uri-query", "-")
        target = stem + (f"?{query}" if query and query != "-" else "")
        ua = row.get("cs(User-Agent)", "").replace("+", " ")
        raw = {"Method": row.get("cs-method", ""), "Status": row.get("sc-status", ""),
               "UserAgent": ua, "Referer": row.get("cs(Referer)", ""), "Line": line}
        user = row.get("cs-username")
        return [TimelineEvent(
            timestamp=timestamp, timestamp_type="generated", source_artifact="WebAccess",
            host=clean(row.get("s-computername")), event_type="HTTP Request", event_id=None,
            source_id=None, user=None if user in (None, "-") else user,
            source_host=row.get("c-ip"), path=target,
            filename=stem.rsplit("/", 1)[-1] or None,
            description=f"{raw['Method']} {target} -> {raw['Status']}"[:150],
            severity=Severity.INFO, raw=raw)]

    return convert


def parse_iis_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse an IIS W3C extended log file."""
    return _with_source(parse_lines(path, _iis_factory(), artifact="IIS", stats=stats,
                                    comment_prefix="#"), path)


# --------------------------------------------------------------------------- #
# Database logs
# --------------------------------------------------------------------------- #
_MSSQL = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<src>\S+)\s+(?P<msg>.*)$")
_MSSQL_FAIL = re.compile(r"Login failed for user '(?P<user>[^']*)'.*?\[CLIENT: (?P<ip>[^\]]+)\]")
_MSSQL_OK = re.compile(r"Login succeeded for user '(?P<user>[^']*)'.*?\[CLIENT: (?P<ip>[^\]]+)\]")
_MSSQL_CFG = re.compile(r"Configuration option '(?P<opt>[^']+)' changed from (?P<old>\d+) to (?P<new>\d+)")
_PG = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [A-Z]{2,5}|[+-]\d{2})?)"
                 r".*?\[(?P<pid>\d+)\].*?(?P<level>LOG|FATAL|ERROR|WARNING):\s+(?P<msg>.*)$")
_PG_FAIL = re.compile(r'password authentication failed for user "(?P<user>[^"]+)"')
_PG_OK = re.compile(r"connection authorized: user=(?P<user>\S+)")
_PG_RECV = re.compile(r"connection received: host=(?P<ip>[^\s]+)")
_PG_HOST = re.compile(r"(?:host=|@)(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)")
_MYSQL = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))"
                    r"\s+\d+\s+\[(?P<level>\w+)\].*?(?P<msg>Access denied for user .*)$")
_MYSQL_FAIL = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<ip>[^']*)'")


def is_db_log(lines: list[str]) -> bool:
    def looks_like_db(line: str) -> bool:
        if _MSSQL.match(line) and ("Logon" in line or "spid" in line or "Server" in line):
            return True
        if _PG.match(line):
            return True
        return line[:4].isdigit() and any(t in line for t in ("[Note]", "[Warning]", "[System]"))

    hits = sum(1 for line in lines if looks_like_db(line))
    return bool(lines) and hits >= max(1, len(lines) // 2)


def _db_factory():
    pg_clients: dict[str, str] = {}

    def event(artifact, timestamp, event_type, user, ip, msg, assumption="", **extra):
        raw = {"Message": msg, **extra}
        if assumption:
            raw["TimestampAssumption"] = assumption
        return [TimelineEvent(
            timestamp=timestamp, timestamp_type="generated", source_artifact=artifact, host=None,
            event_type=event_type, event_id=None, source_id=None, user=user,
            source_host=None if ip in (None, "", "local machine", "<local machine>") else ip,
            path=None, description=f"{artifact}: {msg}"[:150], severity=Severity.INFO, raw=raw)]

    def convert(line: str) -> list[TimelineEvent]:
        if m := _MYSQL.match(line):
            timestamp = parse_timestamp(m.group("ts"))
            f = _MYSQL_FAIL.search(m.group("msg"))
            if timestamp and f:
                return event("MySQL", timestamp, DB_FAIL, f.group("user"), f.group("ip"), m.group("msg"))
            return []
        if m := _PG.match(line):
            timestamp = parse_timestamp(m.group("ts"))
            if timestamp is None:
                return []
            msg, pid = m.group("msg"), m.group("pid")
            if r := _PG_RECV.search(msg):
                pg_clients[pid] = r.group("ip")
                return event("PostgreSQL", timestamp, "DB Connection", None, r.group("ip"), msg)
            ip = (h.group("ip") if (h := _PG_HOST.search(line)) else None) or pg_clients.get(pid)
            if f := _PG_FAIL.search(msg):
                return event("PostgreSQL", timestamp, DB_FAIL, f.group("user"), ip, msg)
            if o := _PG_OK.search(msg):
                return event("PostgreSQL", timestamp, DB_OK, o.group("user"), ip, msg)
            return []
        if m := _MSSQL.match(line):
            try:
                timestamp = datetime.strptime(m.group("ts")[:19], "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc)
            except ValueError:
                return []
            msg = m.group("msg").strip()
            assumption = "server-local time read as UTC"
            if f := _MSSQL_FAIL.search(msg):
                return event("MSSQL", timestamp, DB_FAIL, f.group("user"), f.group("ip").strip(),
                             msg, assumption)
            if o := _MSSQL_OK.search(msg):
                return event("MSSQL", timestamp, DB_OK, o.group("user"), o.group("ip").strip(),
                             msg, assumption)
            if c := _MSSQL_CFG.search(msg):
                return event("MSSQL", timestamp, DB_CONFIG, None, None, msg, assumption,
                             Option=c.group("opt"), NewValue=c.group("new"))
        return []

    return convert


def parse_db_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a SQL Server ERRORLOG, PostgreSQL or MySQL error log."""
    return _with_source(parse_lines(path, _db_factory(), artifact="Database log", stats=stats), path)
