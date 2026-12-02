"""Structured system logs: Linux journald JSON export and the macOS unified log.

Both are read through the Linux auth-log line classifier
(:mod:`.unix_parser`), so SSH logins, sudo commands and account changes become
the same normalized events (``SSH Login Success/Failure``, ``Sudo Command``,
``User Created``, ``Group Member Added``) and the SSH / account rules read
them. Only authentication-relevant records are kept; the rest of a full system
journal (millions of records) is counted as filtered, not lost.

* **journald** — ``journalctl -o json`` (one object per line, or an array):
  ``__REALTIME_TIMESTAMP`` (µs since the epoch, UTC), ``_HOSTNAME``,
  ``SYSLOG_IDENTIFIER`` / ``_COMM``, ``_PID``, ``MESSAGE``. Kept: the auth /
  authpriv facilities and the sshd / sudo / su / login / user-management
  programs. ``source_artifact`` stays ``LinuxAuth``.
* **macOS unified log** — ``log show --style ndjson`` or ``--style json``
  (``timestamp``, ``processImagePath``, ``processID``, ``eventMessage``). Kept:
  ``sshd`` / ``sshd-session``, ``sudo``, and ``screensharingd`` authentication
  lines (``Screen Sharing Login Success/Failure``: macOS's built-in VNC).
  ``source_artifact`` is ``macOSLog``; the unified log names no host, so the
  host is attributed with ``--host`` / folder mapping.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import parse_timestamp
from .textlog import parse_records
from .unix_parser import _linux_line_factory

MACOS_ARTIFACT = "macOSLog"
SCREEN_OK, SCREEN_FAIL = "Screen Sharing Login Success", "Screen Sharing Login Failure"
_AUTH_FACILITIES = {"4", "10"}          # auth, authpriv
_AUTH_PROGRAMS = {"sshd", "sshd-session", "sudo", "su", "login", "useradd", "adduser",
                  "usermod", "groupadd", "gpasswd", "passwd", "chpasswd", "userdel",
                  "systemd-logind", "polkitd", "pkexec"}
_MACOS_PROGRAMS = {"sshd", "sshd-session", "sudo"}
_SCREEN = re.compile(r"Authentication:\s*(?P<res>SUCCEEDED|FAILED)\s*::\s*User Name:\s*"
                     r"(?P<user>[^:]*?)\s*::\s*Viewer Address:\s*(?P<ip>[0-9a-fA-F:.]+)", re.I)


# --------------------------------------------------------------------------- #
# journald
# --------------------------------------------------------------------------- #
def is_journald(record: dict | None) -> bool:
    return (isinstance(record, dict) and "__REALTIME_TIMESTAMP" in record
            and "MESSAGE" in record)


def _message(value) -> str:
    if isinstance(value, list):  # binary-safe form: a list of byte values
        try:
            return bytes(int(v) & 0xFF for v in value).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return "" if value is None else str(value)


def _filtering(parse, path, stats):
    """Run ``parse`` with a counter of records dropped on purpose, and report
    them as ``rows_filtered`` instead of skipped (lost) rows."""
    filtered = [0]
    local: dict = {}
    events = parse(filtered, local)
    if stats is not None:
        stats.update(local)
        stats["rows_filtered"] = filtered[0]
        stats["rows_skipped"] = max(0, int(local.get("rows_skipped", 0)) - filtered[0])
        stats["rows_ok"] = int(local.get("rows_ok", 0)) + filtered[0]
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events


def parse_journald(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a ``journalctl -o json`` export (authentication records only)."""
    path = Path(path)
    convert = _linux_line_factory(path)

    def parse(filtered, local):
        def record_events(record: dict) -> list[TimelineEvent]:
            ident = str(record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or "").strip()
            facility = str(record.get("SYSLOG_FACILITY") or "")
            if facility not in _AUTH_FACILITIES and ident.lower() not in _AUTH_PROGRAMS:
                filtered[0] += 1
                return []
            try:
                micros = int(str(record["__REALTIME_TIMESTAMP"]))
            except (TypeError, ValueError):
                return []
            stamp = datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc)
            host = str(record.get("_HOSTNAME") or "localhost").strip() or "localhost"
            pid = str(record.get("_PID") or record.get("SYSLOG_PID") or "0")
            message = _message(record.get("MESSAGE")).replace("\n", " ")
            line = (f"{stamp.isoformat(timespec='microseconds')} {host} "
                    f"{ident or 'unknown'}[{pid}]: {message}")
            produced = convert(line)
            for event in produced:
                event.raw["SourceFormat"] = "journald"
            return produced

        return parse_records(path, record_events, artifact="journald", stats=local)

    return _filtering(parse, path, stats)


# --------------------------------------------------------------------------- #
# macOS unified log
# --------------------------------------------------------------------------- #
def is_macos_unified(record: dict | None) -> bool:
    return (isinstance(record, dict)
            and {"eventMessage", "processImagePath", "timestamp"} <= set(record))


def parse_macos_unified(path, *, stats=None) -> list[TimelineEvent]:
    """Parse ``log show --style ndjson`` / ``--style json`` output (SSH, sudo and
    Screen Sharing authentication only)."""
    path = Path(path)
    convert = _linux_line_factory(path)

    def parse(filtered, local):
        def record_events(record: dict) -> list[TimelineEvent]:
            program = str(record.get("processImagePath") or "").rsplit("/", 1)[-1]
            message = str(record.get("eventMessage") or "").replace("\n", " ")
            stamp = parse_timestamp(record.get("timestamp"))
            if stamp is None:
                return []
            if program == "screensharingd":
                match = _SCREEN.search(message)
                if not match:
                    filtered[0] += 1
                    return []
                ok = match.group("res").upper() == "SUCCEEDED"
                kind = SCREEN_OK if ok else SCREEN_FAIL
                return [TimelineEvent(
                    timestamp=stamp, timestamp_type="generated", source_artifact=MACOS_ARTIFACT,
                    host=None, event_type=kind, event_id=None, source_id=None,
                    user=match.group("user").strip() or None, source_host=match.group("ip"),
                    path=None, description=f"screensharingd: {message}"[:150],
                    severity=Severity.INFO,
                    raw={"Program": program, "Message": message, "SourceFormat": "unified"})]
            if program not in _MACOS_PROGRAMS:
                filtered[0] += 1
                return []
            pid = str(record.get("processID") or "0")
            produced = convert(f"{stamp.isoformat()} macos {program}[{pid}]: {message}")
            for event in produced:
                event.source_artifact = MACOS_ARTIFACT
                event.host = None
                event.raw["SourceFormat"] = "unified"
            return produced

        return parse_records(path, record_events, artifact="macOS unified log", stats=local)

    return _filtering(parse, path, stats)
