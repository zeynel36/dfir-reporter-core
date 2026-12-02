"""Parsers for cloud control-plane audit logs: AWS CloudTrail, Azure Activity
Log and Google Workspace (Reports API).

Each record becomes one :class:`~dfir_reporter.models.TimelineEvent` whose
``raw["Record"]`` keeps the original record as a JSON STRING (``raw`` stays
flat, so case files, IOC matching and exports treat it like any other row);
:func:`record` returns it parsed for the cloud rules. ``host`` is the cloud
scope (``AWS 123456789012``, ``Azure <subscription>``, ``Google Workspace``),
never a workstation, so ``--host`` / folder attribution leaves it alone.

Accepted shapes:

* **CloudTrail** — the S3 log objects (``{"Records": [...]}``), an exported
  array, or JSON Lines of events (``eventTime`` + ``eventSource`` + ``eventName``).
* **Azure Activity Log** — the portal / REST JSON export (``operationName`` +
  ``eventTimestamp`` + ``caller``; a top-level ``value`` array is unwrapped) or
  the Log Analytics ``AzureActivity`` table exported to CSV
  (``TimeGenerated`` + ``OperationNameValue`` + ``Caller``).
* **Google Workspace** — Reports API ``activities.list`` JSON (``items`` with
  ``id.time`` / ``id.applicationName`` / ``actor.email`` / ``events``), e.g. from
  the API or GAM's ``json`` output; one event per entry in ``events``.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp
from .textlog import parse_records

AWS_ARTIFACT, AZURE_ARTIFACT, GWS_ARTIFACT = "CloudTrail", "AzureActivity", "GoogleWorkspace"
GWS_HOST = "Google Workspace"


def record(event: TimelineEvent) -> dict:
    """The original cloud record of an event (``{}`` when absent/unreadable)."""
    try:
        data = json.loads(event.raw.get("Record") or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _event(*, timestamp, artifact, host, event_type, user, source, rec, record_id,
           description, path=None) -> TimelineEvent:
    raw = {"Record": json.dumps(rec, ensure_ascii=False, default=str), "RecordId": record_id or ""}
    return TimelineEvent(
        timestamp=timestamp, timestamp_type="generated", source_artifact=artifact,
        host=host, event_type=event_type, event_id=None, source_id=record_id,
        user=user, source_host=source, path=path,
        description=description[:150], severity=Severity.INFO, raw=raw)


def _with_source_file(events: list[TimelineEvent], path) -> list[TimelineEvent]:
    for event in events:
        event.raw.setdefault("SourceFile", Path(path).name)
    return events


# --------------------------------------------------------------------------- #
# AWS CloudTrail
# --------------------------------------------------------------------------- #
def is_cloudtrail(rec: dict | None) -> bool:
    return bool(rec) and {"eventTime", "eventSource", "eventName"} <= set(rec)


def _aws_user(identity: dict) -> str | None:
    if not isinstance(identity, dict):
        return None
    if identity.get("type") == "Root":
        return "root"
    session = identity.get("sessionContext")
    issuer = session.get("sessionIssuer") if isinstance(session, dict) else None
    issuer_name = issuer.get("userName") if isinstance(issuer, dict) else None
    return (clean(identity.get("userName")) or clean(identity.get("arn"))
            or clean(issuer_name) or clean(identity.get("principalId")))


def _cloudtrail_record(rec: dict) -> list[TimelineEvent]:
    if not is_cloudtrail(rec):
        return []
    timestamp = parse_timestamp(rec.get("eventTime"))
    if timestamp is None:
        return []
    account = clean(rec.get("recipientAccountId")) or "?"
    name = rec.get("eventName", "?")
    return [_event(timestamp=timestamp, artifact=AWS_ARTIFACT, host=f"AWS {account}",
                   event_type=name, user=_aws_user(rec.get("userIdentity") or {}),
                   source=clean(rec.get("sourceIPAddress")), rec=rec,
                   record_id=clean(rec.get("eventID")),
                   description=f"{name} ({rec.get('eventSource', '?')})"
                               + (f" — {rec['errorCode']}" if rec.get("errorCode") else ""))]


def parse_cloudtrail(path, *, stats=None) -> list[TimelineEvent]:
    """Parse AWS CloudTrail JSON / JSONL."""
    return _with_source_file(parse_records(path, _cloudtrail_record, artifact="CloudTrail",
                                           list_keys=("Records",), stats=stats), path)


# --------------------------------------------------------------------------- #
# Azure Activity Log
# --------------------------------------------------------------------------- #
def _value(field) -> str | None:
    if isinstance(field, dict):
        return clean(field.get("value")) or clean(field.get("localizedValue"))
    return clean(field)


def is_azure_activity(rec: dict | None) -> bool:
    return bool(rec) and "operationName" in rec and (
        "eventTimestamp" in rec or "time" in rec) and ("caller" in rec or "resourceId" in rec)


def _subscription(resource_id: str | None) -> str:
    parts = (resource_id or "").split("/")
    if "subscriptions" in [p.lower() for p in parts]:
        index = [p.lower() for p in parts].index("subscriptions")
        if index + 1 < len(parts):
            return parts[index + 1]
    return "?"


def _azure(timestamp, operation, caller, ip, status, resource_id, record_id, rec):
    return _event(timestamp=timestamp, artifact=AZURE_ARTIFACT,
                  host=f"Azure {_subscription(resource_id)}", event_type=operation or "?",
                  user=caller, source=ip, rec=rec, record_id=record_id, path=resource_id,
                  description=f"{operation} — {status or '?'}")


def _azure_record(rec: dict) -> list[TimelineEvent]:
    if not is_azure_activity(rec):
        return []
    timestamp = parse_timestamp(rec.get("eventTimestamp") or rec.get("time"))
    if timestamp is None:
        return []
    http = rec.get("httpRequest") or {}
    ip = clean(http.get("clientIpAddress")) if isinstance(http, dict) else None
    ip = ip or clean(rec.get("callerIpAddress"))
    norm = dict(rec)
    norm["_operation"] = _value(rec.get("operationName"))
    norm["_status"] = _value(rec.get("status"))
    return [_azure(timestamp, norm["_operation"], clean(rec.get("caller")), ip,
                   norm["_status"], clean(rec.get("resourceId")),
                   clean(rec.get("eventDataId")) or clean(rec.get("correlationId")), norm)]


def parse_azure_activity_json(path, *, stats=None) -> list[TimelineEvent]:
    """Parse an Azure Activity Log JSON export."""
    return _with_source_file(parse_records(path, _azure_record, artifact="Azure Activity",
                                           list_keys=("value", "records"), stats=stats), path)


AZURE_CSV_HEADERS = frozenset({"TimeGenerated", "OperationNameValue", "Caller"})


def _azure_csv_row(row: dict[str, object]) -> list[TimelineEvent]:
    lowered = {str(k).lower(): v for k, v in row.items()}
    timestamp = parse_timestamp(lowered.get("timegenerated [utc]") or lowered.get("timegenerated"))
    if timestamp is None:
        return []
    operation = clean(lowered.get("operationnamevalue"))
    status = clean(lowered.get("activitystatusvalue"))
    rec = {str(k): "" if v is None else str(v) for k, v in row.items()}
    rec.update(_operation=operation, _status=status)
    return [_azure(timestamp, operation, clean(lowered.get("caller")),
                   clean(lowered.get("calleripaddress")), status,
                   clean(lowered.get("resourceid")) or clean(lowered.get("_resourceid")),
                   clean(lowered.get("eventdataid")) or clean(lowered.get("correlationid")), rec)]


def parse_azure_activity_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse an ``AzureActivity`` table CSV export (Log Analytics)."""
    return _with_source_file(parse_csv(path, _azure_csv_row, artifact="Azure Activity CSV",
                                       stats=stats, delimiter=delimiter, encoding=encoding), path)


# --------------------------------------------------------------------------- #
# Google Workspace (Reports API)
# --------------------------------------------------------------------------- #
def is_google_workspace(rec: dict | None) -> bool:
    return bool(rec) and isinstance(rec.get("id"), dict) and "events" in rec and (
        "applicationName" in rec["id"])


def gws_parameters(entry: dict) -> dict[str, str]:
    """``parameters`` of one Reports API event entry as ``{name: value}``."""
    out: dict[str, str] = {}
    for param in entry.get("parameters") or []:
        if not isinstance(param, dict) or "name" not in param:
            continue
        for key in ("value", "boolValue", "intValue", "multiValue"):
            if key in param:
                value = param[key]
                out[param["name"]] = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
                break
    return out


def _gws_record(rec: dict) -> list[TimelineEvent]:
    if not is_google_workspace(rec):
        return []
    ident = rec["id"]
    timestamp = parse_timestamp(ident.get("time"))
    if timestamp is None:
        return []
    app = clean(ident.get("applicationName")) or "?"
    actor = clean((rec.get("actor") or {}).get("email"))
    events = []
    for index, entry in enumerate(rec.get("events") or []):
        if not isinstance(entry, dict):
            continue
        name = clean(entry.get("name")) or "?"
        params = gws_parameters(entry)
        single = {"app": app, "name": name, "type": entry.get("type"), "params": params,
                  "actor": actor, "ip": rec.get("ipAddress")}
        events.append(_event(
            timestamp=timestamp, artifact=GWS_ARTIFACT, host=GWS_HOST,
            event_type=f"{app}:{name}", user=actor,
            source=clean(rec.get("ipAddress")), rec=single,
            record_id=f"{ident.get('uniqueQualifier', '')}:{index}",
            description=f"{app}: {name}" + (f" ({actor})" if actor else "")))
    return events


def parse_google_workspace(path, *, stats=None) -> list[TimelineEvent]:
    """Parse Google Workspace Reports API activity JSON / JSONL."""
    return _with_source_file(parse_records(path, _gws_record, artifact="Google Workspace",
                                           list_keys=("items",), stats=stats), path)


# --------------------------------------------------------------------------- #
# Google Workspace admin console CSV downloads (Reporting > Audit and investigation)
# --------------------------------------------------------------------------- #
_GWS_CSV_ALIASES = {
    "time": ("date", "time", "event date", "tarih"),
    "event": ("event name", "event", "etkinlik", "event description"),
    "actor": ("actor", "user", "actor email", "email", "kullanıcı"),
    "ip": ("ip address", "ip", "ip adresi"),
}
#: Console event wording -> Reports API style "app:name" used by the rules.
_GWS_CSV_EVENTS = [
    ("suspicious", "login:suspicious_login"), ("government", "login:gov_attack_warning"),
    ("login fail", "login:login_failure"), ("failed login", "login:login_failure"),
    ("başarısız", "login:login_failure"), ("successful login", "login:login_success"),
    ("login success", "login:login_success"), ("başarılı", "login:login_success"),
    ("authorize", "token:authorize"), ("oauth", "token:authorize"),
    ("assign role", "admin:ASSIGN_ROLE"), ("admin privilege", "admin:GRANT_ADMIN_PRIVILEGE"),
    ("forward", "gmail:forwarding_change"),
]


def _gws_csv_column(headers: dict[str, str], role: str) -> str | None:
    return next((headers[a] for a in _GWS_CSV_ALIASES[role] if a in headers), None)


def is_gws_console_csv(headers: set[str]) -> bool:
    lower = {h.lower(): h for h in headers}
    return (all(_gws_csv_column(lower, r) for r in ("time", "event", "actor", "ip"))
            and "severity" not in lower)


def _gws_csv_row(row: dict[str, object]) -> list[TimelineEvent]:
    lower = {str(k).lower(): str(k) for k in row}
    get = lambda role: clean(row.get(_gws_csv_column(lower, role)))  # noqa: E731
    timestamp = parse_timestamp(get("time"))
    event_text = get("event")
    if timestamp is None or not event_text:
        return []
    text = event_text.lower()
    event_type = next((name for key, name in _GWS_CSV_EVENTS if key in text),
                      f"console:{event_text}")
    actor = get("actor")
    rec = {str(k): "" if v is None else str(v) for k, v in row.items()}
    return [_event(timestamp=timestamp, artifact=GWS_ARTIFACT, host=GWS_HOST,
                   event_type=event_type, user=actor, source=get("ip"), rec=rec,
                   record_id=None, description=f"Google Workspace: {event_text}"
                                               + (f" ({actor})" if actor else ""))]


def parse_gws_console_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a Google Workspace admin-console audit CSV download (best effort:
    columns matched by alias, event wording mapped to the Reports API names)."""
    return _with_source_file(parse_csv(path, _gws_csv_row, artifact="Google Workspace CSV",
                                       stats=stats, delimiter=delimiter, encoding=encoding), path)
