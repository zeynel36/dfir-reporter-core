"""Parsers for firewall / VPN logs: FortiGate, Sophos Firewall, Palo Alto GlobalProtect.

Only the authentication-relevant records are normalized (VPN and admin logins);
everything else is kept as a generic ``Firewall Event`` so it still lands on the
timeline. Normalized ``event_type`` values, used by
:mod:`dfir_reporter.detections.network`:

* ``VPN Login Success`` / ``VPN Login Failure``
* ``Admin Login Success`` / ``Admin Login Failure``

Every event carries the device name as ``host``, the remote address as
``source_host``, the account as ``user`` and, when the device logged one, the
country under ``raw["Country"]``.

Formats:

* **FortiGate** — ``key=value`` syslog / disk log lines (``date= time= devname=
  logid= type= subtype= action= user= remip=``), as exported from the GUI or
  FortiAnalyzer. ``eventtime`` (epoch) wins over ``date``/``time``/``tz``.
* **Sophos Firewall (SFOS)** — ``key=value`` syslog (``device_name=``,
  ``log_component=``, ``log_subtype="Authentication"``, ``status=``,
  ``user_name=``, ``src_ip=``).
* **Palo Alto** — GlobalProtect log CSV export (``Receive Time``, ``Event ID``,
  ``Status``, ``Source User``, ``Public IP``, ``Source Region``).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp
from .textlog import parse_lines

#: ``(?<!\w)``: a key starts at a word boundary. Without it a long run of word
#: characters with no ``=`` (a corrupted or binary line) was re-scanned from
#: every offset — quadratic, so one 1 MB line stalled the analysis for an hour.
_KV_RE = re.compile(r'(?<!\w)(\w+)=("(?:[^"\\]|\\.)*"|\S+)')

VPN_OK, VPN_FAIL = "VPN Login Success", "VPN Login Failure"
ADMIN_OK, ADMIN_FAIL = "Admin Login Success", "Admin Login Failure"
GENERIC = "Firewall Event"


def parse_kv(line: str) -> dict[str, str]:
    """``key=value`` / ``key="quoted value"`` pairs of one syslog line."""
    out: dict[str, str] = {}
    for key, value in _KV_RE.findall(line):
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('\\"', '"')
        out.setdefault(key.lower(), value)
    return out


def _event(*, timestamp, artifact, host, event_type, user, source, kv, description,
           country=None) -> TimelineEvent:
    raw = dict(kv)
    raw["Country"] = country or ""
    return TimelineEvent(
        timestamp=timestamp, timestamp_type="generated", source_artifact=artifact,
        host=host, event_type=event_type, event_id=None,
        source_id=clean(kv.get("logid")) or clean(kv.get("log_id")),
        user=user, source_host=source, path=None,
        description=description[:150], severity=Severity.INFO, raw=raw,
    )


# --------------------------------------------------------------------------- #
# FortiGate
# --------------------------------------------------------------------------- #
def is_fortigate(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if "devname=" in line and ("logid=" in line or "type=" in line))
    return bool(lines) and hits >= max(1, len(lines) // 2)


def _fortigate_time(kv: dict[str, str]) -> datetime | None:
    eventtime = kv.get("eventtime")
    if eventtime and eventtime.isdigit():
        value = int(eventtime)
        # FortiOS logs eventtime in s, ms, us or ns depending on version.
        for divisor in (1, 10**3, 10**6, 10**9):
            seconds = value / divisor
            if 946684800 <= seconds <= 4102444800:  # 2000 .. 2100
                return datetime.fromtimestamp(seconds, tz=timezone.utc)
    date, time = kv.get("date"), kv.get("time")
    if not (date and time):
        return None
    stamp = f"{date} {time}"
    tz = kv.get("tz", "")
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", tz)
    if match:
        stamp += f"{match.group(1)}{match.group(2)}:{match.group(3)}"
    return parse_timestamp(stamp)


def _fortigate_line(line: str) -> list[TimelineEvent]:
    kv = parse_kv(line)
    timestamp = _fortigate_time(kv)
    if timestamp is None:
        return []
    subtype = (kv.get("subtype") or "").lower()
    action = (kv.get("action") or "").lower()
    status = (kv.get("status") or "").lower()
    desc = kv.get("logdesc") or kv.get("msg") or f"{kv.get('type', '')} {subtype}".strip()
    user = clean(kv.get("user")) if kv.get("user") not in ("N/A", "") else None
    source = clean(kv.get("remip")) or clean(kv.get("srcip"))
    event_type = GENERIC
    if subtype == "vpn" and action in ("ssl-login-fail", "negotiate-error") or (
            subtype == "vpn" and status == "failure"):
        event_type = VPN_FAIL
    elif subtype == "vpn" and action in ("tunnel-up", "ssl-login-success"):
        event_type = VPN_OK
    elif subtype == "system" and action == "login":
        event_type = ADMIN_FAIL if status in ("failed", "failure") else ADMIN_OK
    return [_event(timestamp=timestamp, artifact="FortiGate", host=clean(kv.get("devname")),
                   event_type=event_type, user=user, source=source, kv=kv,
                   description=f"{event_type}: {desc}", country=kv.get("srccountry"))]


def parse_fortigate_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a FortiGate ``key=value`` log file."""
    return parse_lines(path, _fortigate_line, artifact="FortiGate", stats=stats)


# --------------------------------------------------------------------------- #
# Sophos Firewall
# --------------------------------------------------------------------------- #
def is_sophos(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if "log_component=" in line and
               ("device_name=" in line or "device=" in line))
    return bool(lines) and hits >= max(1, len(lines) // 2)


def _sophos_line(line: str) -> list[TimelineEvent]:
    kv = parse_kv(line)
    date, time = kv.get("date"), kv.get("time")
    if not (date and time):
        return []
    stamp = f"{date} {time}"
    tz = kv.get("timezone", "")
    match = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", tz)
    if match:
        stamp += f"{match.group(1)}{int(match.group(2)):02d}:{match.group(3) or '00'}"
    timestamp = parse_timestamp(stamp)
    if timestamp is None:
        return []
    component = (kv.get("log_component") or "").lower()
    subtype = (kv.get("log_subtype") or "").lower()
    status = (kv.get("status") or "").lower()
    event_type = GENERIC
    if subtype == "authentication" or "authentication" in component or "vpn" in component:
        failed = status.startswith("fail")
        if "vpn" in component or "ssl vpn" in (kv.get("message") or "").lower():
            event_type = VPN_FAIL if failed else VPN_OK
        elif "admin" in component or "gui" in component or "webadmin" in (kv.get("auth_client") or "").lower():
            event_type = ADMIN_FAIL if failed else ADMIN_OK
        elif status:
            event_type = VPN_FAIL if failed else VPN_OK
    return [_event(timestamp=timestamp, artifact="Sophos",
                   host=clean(kv.get("device_name")) or clean(kv.get("device_id")),
                   event_type=event_type, user=clean(kv.get("user_name")),
                   source=clean(kv.get("src_ip")), kv=kv,
                   description=f"{event_type}: {kv.get('message') or component}",
                   country=kv.get("src_country_code") or kv.get("src_country"))]


def parse_sophos_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a Sophos Firewall ``key=value`` log file."""
    return parse_lines(path, _sophos_line, artifact="Sophos", stats=stats)


# --------------------------------------------------------------------------- #
# Palo Alto GlobalProtect (CSV export)
# --------------------------------------------------------------------------- #
PANOS_GP_HEADERS = frozenset({"Source User", "Public IP", "Status"})


def is_panos_globalprotect(headers: set[str]) -> bool:
    return PANOS_GP_HEADERS <= headers and bool({"Event ID", "Stage", "Receive Time"} & headers)


def _panos_row(row: dict[str, object]) -> list[TimelineEvent]:
    lowered = {str(k).lower(): v for k, v in row.items()}
    stamp = clean(lowered.get("receive time")) or clean(lowered.get("generate time"))
    timestamp = parse_timestamp(stamp.replace("/", "-")) if stamp else None
    if timestamp is None:
        return []
    event_id = (clean(lowered.get("event id")) or "").lower()
    status = (clean(lowered.get("status")) or "").lower()
    event_type = GENERIC
    # portal-prelogin / gateway-prelogin and the -config fetches succeed for
    # anyone who reaches the portal: they are not authentications.
    if ("prelogin" in event_id or "pre-logon" in event_id or event_id.endswith("-config")):
        pass
    elif any(k in event_id for k in ("auth", "login", "connected")):
        event_type = VPN_OK if status == "success" else VPN_FAIL if status == "failure" else GENERIC
    kv = {str(k): "" if v is None else str(v) for k, v in row.items()}
    return [_event(timestamp=timestamp, artifact="PaloAlto",
                   host=clean(lowered.get("device name")) or clean(lowered.get("serial #")),
                   event_type=event_type, user=clean(lowered.get("source user")),
                   source=clean(lowered.get("public ip")), kv=kv,
                   description=f"{event_type}: GlobalProtect {event_id} {status}",
                   country=clean(lowered.get("source region")))]


def parse_panos_globalprotect_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a Palo Alto GlobalProtect log CSV export."""
    return parse_csv(path, _panos_row, artifact="PaloAlto GlobalProtect",
                     stats=stats, delimiter=delimiter, encoding=encoding)
