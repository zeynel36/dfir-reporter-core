"""Enterprise perimeter devices: Check Point, Cisco ASA, Palo Alto threat/system logs.

Normalized like :mod:`.firewall_parser` (``VPN Login Success/Failure``,
``Admin Login Success/Failure``, generic ``Firewall Event``) plus one more type:

* ``IPS Alert`` — a device's intrusion-prevention / threat verdict (Check Point
  IPS / Threat Prevention, Palo Alto THREAT log). ``raw`` carries
  ``Signature``, ``Action`` (allow / alert / block ...) and ``VendorSeverity``;
  the event ``severity`` is the vendor severity, capped at LOW when the device
  BLOCKED the traffic (an attempt, not an intrusion).

Formats:

* **Check Point** — Log Exporter syslog (``[key:"value"; key:"value"]``),
  any syslog header in front.
* **Cisco ASA / FTD (LINA)** — ``%ASA-<level>-<id>:`` syslog messages:
  113004/113005/113015 AAA, 716039 / 722051 WebVPN-AnyConnect, 605004/605005
  device management logins.
* **Palo Alto** — THREAT and SYSTEM log CSV exports (GlobalProtect logs are in
  :mod:`.firewall_parser`).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp
from .firewall_parser import ADMIN_FAIL, ADMIN_OK, GENERIC, VPN_FAIL, VPN_OK
from .textlog import parse_lines

IPS_ALERT = "IPS Alert"
_SEVERITY = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
             "low": Severity.LOW, "informational": Severity.INFO, "info": Severity.INFO,
             "very-high": Severity.CRITICAL}
_BLOCKED = ("drop", "block", "deny", "reset", "prevent", "sinkhole", "reject")


def _ips_severity(vendor: str | None, action: str | None) -> Severity:
    severity = _SEVERITY.get((vendor or "").strip().lower(), Severity.MEDIUM)
    if any(word in (action or "").lower() for word in _BLOCKED):
        return min(severity, Severity.LOW)
    return severity


def _event(*, timestamp, artifact, host, event_type, user, source, raw, description,
           severity=Severity.INFO, record_id=None) -> TimelineEvent:
    raw = {str(k): "" if v is None else str(v) for k, v in raw.items()}
    raw.setdefault("Country", "")
    return TimelineEvent(
        timestamp=timestamp, timestamp_type="generated", source_artifact=artifact, host=host,
        event_type=event_type, event_id=None, source_id=record_id, user=user,
        source_host=source, path=None, description=description[:150], severity=severity,
        raw=raw)


# --------------------------------------------------------------------------- #
# Check Point (Log Exporter syslog)
# --------------------------------------------------------------------------- #
_CP_BLOCK = re.compile(r"\[([^\[\]]*?\w+:\"[^\]]*)\]\s*$")
_CP_KV = re.compile(r'(\w+):"((?:[^"\\]|\\.)*)"')
_SYSLOG_HEAD = re.compile(r"^(?:<\d+>\d?\s*)?(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)"
                          r"\s+(?P<host>\S+)")


def is_checkpoint(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if 'product:"' in line and _CP_BLOCK.search(line))
    return bool(lines) and hits >= max(1, len(lines) // 2)


def _checkpoint_line(line: str) -> list[TimelineEvent]:
    block = _CP_BLOCK.search(line)
    if not block:
        return []
    kv = {k.lower(): v for k, v in _CP_KV.findall(block.group(1))}
    head = _SYSLOG_HEAD.match(line)
    timestamp = None
    if (epoch := kv.get("time")) and epoch.isdigit():
        timestamp = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
    elif head:
        timestamp = parse_timestamp(head.group("ts"))
    if timestamp is None:
        return []
    product = kv.get("product", "")
    action = kv.get("action", "")
    status = (kv.get("auth_status") or "").lower()
    user = clean(kv.get("user")) or clean(kv.get("src_user_name"))
    host = clean(kv.get("origin_sic_name", "").split(",")[0].replace("CN=", "")) or (
        head.group("host") if head else None) or clean(kv.get("origin"))
    event_type, severity = GENERIC, Severity.INFO
    if status or "log in" in action.lower() or "login" in action.lower():
        failed = "fail" in status or "fail" in action.lower()
        is_admin = "smartconsole" in product.lower() or "management" in product.lower()
        event_type = ((ADMIN_FAIL if failed else ADMIN_OK) if is_admin
                      else (VPN_FAIL if failed else VPN_OK))
    elif kv.get("protection_name") or kv.get("attack") or "ips" in product.lower() or \
            "threat" in product.lower() or "anti-bot" in product.lower():
        event_type = IPS_ALERT
        severity = _ips_severity(kv.get("severity"), action)
    raw = dict(kv)
    raw.update(Signature=kv.get("protection_name") or kv.get("attack") or "",
               Action=action, VendorSeverity=kv.get("severity", ""),
               Country=kv.get("src_country", ""))
    return [_event(timestamp=timestamp, artifact="CheckPoint", host=host,
                   event_type=event_type, user=user, source=clean(kv.get("src")), raw=raw,
                   severity=severity, record_id=clean(kv.get("loguid")),
                   description=f"{event_type}: {product} {action} {raw['Signature']}".strip())]


def parse_checkpoint_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse Check Point Log Exporter syslog lines."""
    return _with_source(parse_lines(path, _checkpoint_line, artifact="Check Point",
                                    stats=stats), path)


# --------------------------------------------------------------------------- #
# Cisco ASA
# --------------------------------------------------------------------------- #
_ASA = re.compile(r"%(?:ASA|FTD)-(?P<level>\d)-(?P<id>\d{6}):\s*(?P<msg>.*)$")
_ASA_TS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"), None),
    (re.compile(r"([A-Z][a-z]{2} +\d{1,2} \d{4} \d{2}:\d{2}:\d{2})"), "%b %d %Y %H:%M:%S"),
    (re.compile(r"([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})"), "bsd"),
]
_ASA_HOST = re.compile(r"(?:\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s*:?\s*%(?:ASA|FTD)")
_AAA_USER = re.compile(r"user = (?P<user>[^:]+?)\s*(?::|$)")
_AAA_IP = re.compile(r"user IP = (?P<ip>[0-9a-fA-F:.]+)")
_GROUP_USER_IP = re.compile(r"User <(?P<user>[^>]+)> IP <(?P<ip>[^>]+)>")
_MGMT = re.compile(r"Login (?:denied|permitted) from (?P<ip>[0-9a-fA-F:.]+)/\d+ .*for user \"?(?P<user>[^\"\s]+)")


def is_cisco_asa(lines: list[str]) -> bool:
    hits = sum(1 for line in lines if _ASA.search(line))
    return bool(lines) and hits >= max(1, len(lines) // 2)


def _asa_factory(path: Path):
    try:
        reference = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        reference = datetime.now(timezone.utc)

    def convert(line: str) -> list[TimelineEvent]:
        match = _ASA.search(line)
        if not match:
            return []
        timestamp, assumption = None, ""
        prefix = line[:match.start()]
        for pattern, fmt in _ASA_TS:
            ts = pattern.search(prefix)
            if not ts:
                continue
            if fmt is None:
                timestamp = parse_timestamp(ts.group(1))
            elif fmt == "bsd":
                try:
                    timestamp = datetime.strptime(f"{reference.year} {' '.join(ts.group(1).split())}",
                                                  "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                    assumption = f"year from file mtime ({reference.year}), time read as UTC"
                except ValueError:
                    timestamp = None
            else:
                try:
                    timestamp = datetime.strptime(" ".join(ts.group(1).split()), fmt).replace(
                        tzinfo=timezone.utc)
                    assumption = "time read as UTC"
                except ValueError:
                    timestamp = None
            break
        if timestamp is None:
            return []
        msg_id, msg = match.group("id"), match.group("msg")
        event_type, user, source = GENERIC, None, None
        if msg_id in ("113005", "113015", "113004", "113012"):
            ok = msg_id in ("113004", "113012")
            event_type = VPN_OK if ok else VPN_FAIL
            if m := _AAA_USER.search(msg):
                user = m.group("user").strip()
            if m := _AAA_IP.search(msg):
                source = m.group("ip")
        elif msg_id in ("716039", "722051", "716001"):
            event_type = VPN_FAIL if msg_id == "716039" else VPN_OK
            if m := _GROUP_USER_IP.search(msg):
                user, source = m.group("user"), m.group("ip")
        elif msg_id in ("605004", "605005"):
            event_type = ADMIN_FAIL if msg_id == "605004" else ADMIN_OK
            if m := _MGMT.search(msg):
                user, source = m.group("user"), m.group("ip")
        host_match = _ASA_HOST.search(line)
        raw = {"MessageId": msg_id, "Level": match.group("level"), "Message": msg, "Line": line}
        if assumption:
            raw["TimestampAssumption"] = assumption
        return [_event(timestamp=timestamp, artifact="CiscoASA",
                       host=host_match.group(1) if host_match else None,
                       event_type=event_type, user=user, source=source, raw=raw,
                       description=f"%ASA-{msg_id}: {msg}")]

    return convert


def parse_cisco_asa_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse Cisco ASA / FTD syslog messages."""
    path = Path(path)
    return _with_source(parse_lines(path, _asa_factory(path), artifact="Cisco ASA",
                                    stats=stats), path)


# --------------------------------------------------------------------------- #
# Palo Alto THREAT / SYSTEM CSV exports
# --------------------------------------------------------------------------- #
def is_panos_threat(headers: set[str]) -> bool:
    return {"Threat/Content Name", "Source address", "Action"} <= headers or (
        {"Threat/Content Name", "Source Address", "Action"} <= headers)


def is_panos_system(headers: set[str]) -> bool:
    return {"Receive Time", "Event ID", "Description"} <= headers and "Severity" in headers \
        and "Public IP" not in headers


def _lower(row: dict[str, object]) -> dict[str, object]:
    return {str(k).lower(): v for k, v in row.items()}


def _pan_time(row: dict[str, object]) -> datetime | None:
    stamp = clean(row.get("receive time")) or clean(row.get("generate time"))
    return parse_timestamp(stamp.replace("/", "-")) if stamp else None


def _panos_threat_row(row: dict[str, object]) -> list[TimelineEvent]:
    low = _lower(row)
    timestamp = _pan_time(low)
    name = clean(low.get("threat/content name"))
    if timestamp is None or not name:
        return []
    action = clean(low.get("action")) or ""
    raw = dict(row)
    raw.update(Signature=name, Action=action, VendorSeverity=clean(low.get("severity")) or "",
               Country=clean(low.get("source country")) or "")
    return [_event(timestamp=timestamp, artifact="PaloAlto",
                   host=clean(low.get("device name")) or clean(low.get("serial #")),
                   event_type=IPS_ALERT, user=clean(low.get("source user")),
                   source=clean(low.get("source address")), raw=raw,
                   severity=_ips_severity(low.get("severity"), action),
                   description=f"{IPS_ALERT}: {name} ({action})")]


_PAN_AUTH = re.compile(r"(?:failed|successful) authentication for user '(?P<user>[^']+)'.*?"
                       r"(?:From: (?P<ip>[0-9a-fA-F:.]+))?", re.I)


def _panos_system_row(row: dict[str, object]) -> list[TimelineEvent]:
    low = _lower(row)
    timestamp = _pan_time(low)
    if timestamp is None:
        return []
    event_id = (clean(low.get("event id")) or "").lower()
    description = clean(low.get("description")) or ""
    event_type, user, source = GENERIC, None, None
    if event_id in ("auth-fail", "auth-success") or "authentication for user" in description.lower():
        event_type = ADMIN_FAIL if "fail" in event_id or "failed" in description.lower() else ADMIN_OK
        if m := _PAN_AUTH.search(description):
            user, source = m.group("user"), m.group("ip")
    return [_event(timestamp=timestamp, artifact="PaloAlto",
                   host=clean(low.get("device name")) or clean(low.get("serial #")),
                   event_type=event_type, user=user, source=source, raw=dict(row),
                   description=f"{event_type}: {event_id} {description}")]


def parse_panos_threat_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a Palo Alto THREAT log CSV export."""
    return _with_source(parse_csv(path, _panos_threat_row, artifact="PaloAlto threat",
                                  stats=stats, delimiter=delimiter, encoding=encoding), path)


def parse_panos_system_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a Palo Alto SYSTEM log CSV export."""
    return _with_source(parse_csv(path, _panos_system_row, artifact="PaloAlto system",
                                  stats=stats, delimiter=delimiter, encoding=encoding), path)


def _with_source(events: list[TimelineEvent], path) -> list[TimelineEvent]:
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events
