"""Linux audit log (``/var/log/audit/audit.log``, auditd raw or enriched format).

One audit event is several records sharing ``msg=audit(<time>:<serial>)``
(SYSCALL + EXECVE + CWD + PATH …). Records are grouped by serial and only the
events an investigation needs are kept; the rest (every watched syscall,
CRED_*, SERVICE_* …) is counted as filtered, not lost:

* ``EXECVE`` (+ ``SYSCALL``) -> ``Process Execution``: the full command line
  (hex-encoded arguments decoded), the executable, working directory and the
  login user (``auid``; the name when the log is in enriched format).
* ``USER_AUTH`` failed by ``sshd`` -> ``SSH Login Failure``; ``USER_LOGIN``
  succeeded by ``sshd`` -> ``SSH Login Success`` (the auth.log event types, so
  the SSH rules read both; with auth.log present for a host those are preferred).
* ``USER_CMD`` -> ``Sudo Command``; ``ADD_USER`` -> ``User Created``;
  ``USER_MGMT op=add-user-to-group`` -> ``Group Member Added``.

Times are epoch seconds (UTC). The host is the ``node=`` prefix when auditd
writes one, else attributed like other host-less sources.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from .textlog import _encoding
from .unix_parser import GROUP_ADD, SSH_FAIL, SSH_OK, SUDO, USER_CREATED

logger = logging.getLogger(__name__)

SOURCE_ARTIFACT = "LinuxAudit"
EXEC = "Process Execution"
_LINE = re.compile(r"^(?:node=(?P<node>\S+)\s+)?type=(?P<type>\w+)\s+"
                   r"msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$")
_KV = re.compile(r"""(\w+)=("[^"]*"|'[^']*'|\S+)""")
_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
#: Fields auditd hex-encodes (unquoted) when they hold spaces or odd bytes.
_HEX_FIELDS = re.compile(r"^(a\d+|acct|cmd|exe|comm|cwd|name|proctitle|grp|id)$")
_UNSET = {"4294967295", "-1", "unset"}


def is_linux_audit(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if _LINE.match(line))
    return bool(lines) and hits >= max(1, (len(lines) * 2) // 3)


def _fields(body: str) -> dict[str, str]:
    """``key=value`` pairs of one record; the nested ``msg='…'`` of user-space
    records is opened too; hex-encoded values are decoded."""
    out: dict[str, str] = {}
    for key, value in _KV.findall(body.replace("\x1d", " ")):
        if value.startswith("'") and value.endswith("'"):
            for inner_key, inner_value in _fields(value[1:-1]).items():
                out.setdefault(inner_key, inner_value)
            continue
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        elif _HEX_FIELDS.match(key) and len(value) >= 2 and _HEX.match(value):
            try:
                value = bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ")
            except ValueError:
                pass
        out.setdefault(key, value)
    return out


def _who(record: dict[str, str]) -> str | None:
    """The login user: the enriched ``AUID`` name, else ``auid``, else the uid."""
    for key in ("AUID", "auid", "UID", "uid"):
        value = record.get(key, "").strip()
        if value and value not in _UNSET:
            return value
    return None


def _address(record: dict[str, str]) -> str | None:
    value = (record.get("addr") or record.get("hostname") or "").strip()
    return None if value in ("", "?", "-") else value


def _event(group: dict, node: str | None, stamp: datetime, serial: str):
    records = group["records"]
    types = group["types"]
    syscall = records.get("SYSCALL", {})
    base = dict(Serial=serial, Types=",".join(types), SourceFile=group["file"])

    def make(event_type, user, description, path=None, source=None, **extra):
        raw = dict(base, **extra)
        return TimelineEvent(
            timestamp=stamp, timestamp_type="generated", source_artifact=SOURCE_ARTIFACT,
            host=node, event_type=event_type, event_id=None, source_id=serial, user=user,
            source_host=source, path=path,
            filename=(path or "").rsplit("/", 1)[-1] or None if path else None,
            description=description[:150], severity=Severity.INFO, raw=raw)

    if "EXECVE" in records:
        execve = records["EXECVE"]
        argc = int(execve.get("argc", "0") or 0) if execve.get("argc", "").isdigit() else 0
        args = [execve.get(f"a{i}", "") for i in range(argc)] if argc else [
            v for k, v in sorted(execve.items()) if re.fullmatch(r"a\d+", k)]
        command = " ".join(a for a in args if a)
        exe = syscall.get("exe") or (args[0] if args else "")
        cwd = records.get("CWD", {}).get("cwd", "")
        return make(EXEC, _who(syscall), f"exec: {command or exe}", path=exe or None,
                    CommandLine=command, Exe=exe, Cwd=cwd, Key=syscall.get("key", ""),
                    Uid=syscall.get("UID") or syscall.get("uid", ""))
    for kind in ("USER_AUTH", "USER_LOGIN", "USER_CMD", "ADD_USER", "USER_MGMT"):
        record = records.get(kind)
        if record is None:
            continue
        res = record.get("res", "").lower()
        exe = record.get("exe", "")
        acct = record.get("acct", "").strip() or None
        if kind in ("USER_AUTH", "USER_LOGIN") and exe.endswith(("/sshd", "/sshd-session")):
            if kind == "USER_AUTH" and res.startswith("fail"):
                return make(SSH_FAIL, acct, f"sshd: authentication failed for {acct} from "
                                            f"{_address(record) or '?'}",
                            source=_address(record), Result=res)
            if kind == "USER_LOGIN" and res == "success":
                # A successful login names the account by uid (``id=0``); the
                # enriched format adds its name (``ID="root"``).
                acct = acct or record.get("ID") or record.get("id")
                return make(SSH_OK, acct, f"sshd: login of {acct} from "
                                          f"{_address(record) or '?'}",
                            source=_address(record), Result=res)
        elif kind == "USER_CMD":
            command = record.get("cmd", "")
            return make(SUDO, _who(record), f"sudo: {command}", Command=command,
                        TargetUser="", Result=res)
        elif kind == "ADD_USER" and res == "success":
            user = acct or record.get("id")
            return make(USER_CREATED, user, f"user created: {user}", Result=res)
        elif kind == "USER_MGMT" and "add-user-to-group" in record.get("op", "") and (
                res == "success"):
            group_name = record.get("grp", "")
            return make(GROUP_ADD, acct, f"{acct} added to group {group_name}",
                        Group=group_name, Result=res)
    return None


def parse_linux_audit(path, *, stats=None) -> list[TimelineEvent]:
    """Parse an auditd log into the events listed in the module doc."""
    path = Path(path)
    encoding = _encoding(path)
    events: list[TimelineEvent] = []
    total = filtered = skipped = 0
    current: tuple | None = None
    group: dict = {}

    def flush() -> None:
        nonlocal filtered
        if current is None:
            return
        node, stamp, serial = current
        event = _event(group, node, stamp, serial)
        if event is None:
            filtered += 1
        else:
            events.append(event)

    with open(path, encoding=encoding, errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            total += 1
            match = _LINE.match(line)
            if not match:
                skipped += 1
                continue
            try:
                stamp = datetime.fromtimestamp(float(match.group("ts")), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                skipped += 1
                continue
            key = (match.group("node"), stamp, match.group("serial"))
            if key != current:
                flush()
                current = key
                group = {"records": {}, "types": [], "file": path.name}
            kind = match.group("type")
            group["types"].append(kind)
            group["records"].setdefault(kind, _fields(match.group("body")))
        flush()
    if stats is not None:
        stats.update(total_rows=total, rows_processed=total, rows_ok=total - skipped,
                     rows_skipped=skipped, rows_filtered=filtered, malformed_lines=0,
                     events=len(events), encoding=encoding, delimiter=None)
    logger.info("Linux audit: %d event(s) from %d record(s) in %s", len(events), total,
                path.name)
    return events
