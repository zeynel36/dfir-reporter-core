"""Parser for EvtxECmd CSV output.

Reads the CSV produced by Eric Zimmerman's EvtxECmd and converts each row into a
normalized :class:`~dfir_reporter.models.TimelineEvent`. Shared CSV plumbing and
payload-field extraction live in :mod:`dfir_reporter.parsers._common`.

When a row has no ``MapDescription``, a short human-readable summary (Turkish or
English per ``lang``) is built from the payload via :func:`_summarize_payload` --
raw JSON is never used as the event description. The mapped EvtxECmd columns
(UserName/RemoteHost/...) are often empty, so ``user``/``source_host``/``path``
fall back to the payload (TargetUserName, IpAddress, ImagePath, ...) so detections
and IOC extraction work.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from ..detections.event_catalog import LOGON_TYPES, channel_matches, lookup
from ..models import TimelineEvent
from ._common import (
    CaseInsensitiveRow,
    clean,
    detect_encoding,
    normalize_host,
    parse_csv,
    parse_timestamp,
    payload_fields,
    pget,
    to_int,
)
from .textlog import json_records

logger = logging.getLogger(__name__)

#: Value used for :attr:`TimelineEvent.source_artifact`.
SOURCE_ARTIFACT = "EventLog"
#: Event-log rows record when the event was generated.
TIMESTAMP_TYPE = "generated"
#: Maximum length of a synthesized event description.
_MAX_DESCRIPTION = 150
#: Logon / authentication events whose meaningful account is TargetUserName
#: (the account being logged on, attacked or ticketed), not the subject that
#: requested it: 4624/4625 logon, 4634/4647 logoff, 4648 explicit credentials,
#: 4740 lockout, 4768/4769/4771 Kerberos, 4776 NTLM validation.
TARGET_ACCOUNT_EVENT_IDS = frozenset({4624, 4625, 4634, 4647, 4648, 4740,
                                      4768, 4769, 4771, 4776})

#: Per-language meanings for Windows logon types (used in payload summaries).
_LOGON_TYPE_NAMES: dict[str, dict[int, str]] = {
    "tr": {
        2: "interaktif",
        3: "ağ",
        4: "toplu iş",
        5: "servis",
        7: "kilit açma",
        8: "ağ (açık metin)",
        9: "yeni kimlik bilgisi",
        10: "RDP",
        11: "önbellekli interaktif",
        12: "önbellekli uzak interaktif",
        13: "önbellekli kilit açma",
    },
    "en": {
        2: "interactive",
        3: "network",
        4: "batch",
        5: "service",
        7: "unlock",
        8: "network cleartext",
        9: "new credentials",
        10: "RDP",
        11: "cached interactive",
        12: "cached remote interactive",
        13: "cached unlock",
    },
}

#: Field/verb labels for the synthesized summaries, keyed by language.
_SUMMARY_LABELS: dict[str, dict[str, str]] = {
    "tr": {
        "logon_type": "Oturum türü",
        "logon_success": "Başarılı oturum açma",
        "logon_fail": "Başarısız oturum açma",
        "process_creation": "Süreç oluşturma",
        "service_install": "Servis kurulumu",
        "account_created": "Hesap oluşturuldu",
        "account_deleted": "Hesap silindi",
        "user": "Kullanıcı",
        "ip": "IP",
        "process": "Süreç",
        "status": "Durum",
        "command": "Komut",
        "service": "Servis",
        "path": "Yol",
        "none": "yok",
        # A channel-bound EventID seen outside its channel: the row is kept, but
        # it is NOT interpreted as that event type (Windows reuses these IDs).
        "channel_mismatch": (
            "EventID {eid} — kanal uyumsuz ({channel}); olay türü olarak yorumlanmadı"
        ),
        "channel_missing": (
            "EventID {eid} — kanal bilgisi yok; olay türü olarak yorumlanmadı"
        ),
    },
    "en": {
        "logon_type": "Logon type",
        "logon_success": "Successful logon",
        "logon_fail": "Failed logon",
        "process_creation": "Process creation",
        "service_install": "Service installation",
        "account_created": "Account created",
        "account_deleted": "Account deleted",
        "user": "User",
        "ip": "IP",
        "process": "Process",
        "status": "Status",
        "command": "Command",
        "service": "Service",
        "path": "Path",
        "none": "none",
        # A channel-bound EventID seen outside its channel: the row is kept, but
        # it is NOT interpreted as that event type (Windows reuses these IDs).
        "channel_mismatch": (
            "EventID {eid} — channel mismatch ({channel}); not interpreted as an event type"
        ),
        "channel_missing": (
            "EventID {eid} — no channel information; not interpreted as an event type"
        ),
    },
}


def _summary_labels(lang: str) -> dict[str, str]:
    return _SUMMARY_LABELS.get(lang or "tr", _SUMMARY_LABELS["tr"])


def _oneline(text: str) -> str:
    """Collapse all whitespace runs to single spaces (one-line output)."""
    return " ".join(text.split())


def _exe_name(path: str | None) -> str | None:
    """Return just the executable file name from a path."""
    if not path:
        return None
    return path.replace("/", "\\").rstrip("\\").split("\\")[-1] or None


def _logon_type_label(fields: dict[str, str], lang: str) -> str | None:
    label = _summary_labels(lang)["logon_type"]
    raw = pget(fields, "LogonType")
    if not raw:
        return None
    number = to_int(raw)
    if number is None:
        return f"{label}: {raw}"
    meaning = _LOGON_TYPE_NAMES.get(lang or "tr", _LOGON_TYPE_NAMES["tr"]).get(number)
    return f"{label}: {number} ({meaning})" if meaning else f"{label}: {number}"


def _summarize_payload(event_id: int | None, fields: dict[str, str], lang: str = "tr",
                       channel: str | None = None) -> str:
    """Build a short, single-line description (``lang``) from payload fields.

    Never emits raw JSON; gracefully omits absent fields. Capped at
    :data:`_MAX_DESCRIPTION` characters.

    Channel-aware: Windows reuses low EventIDs across unrelated providers, so an
    ID-specific meaning is applied ONLY in the channel where it holds (see
    :data:`~dfir_reporter.detections.event_catalog.EVENT_CHANNELS`). For a
    channel-bound ID seen in the wrong channel — or with no channel at all — the
    event is preserved but labeled as un-interpreted ("EventID X — channel
    mismatch"), never given an authoritative name like "Security audit log
    cleared".
    """
    lab = _summary_labels(lang)
    verdict = channel_matches(event_id, channel) if channel is not None else True
    if verdict is not True:
        # Channel-bound ID outside its channel (False) or with no channel (None):
        # keep the raw event, refuse to interpret it as that event type.
        key = "channel_mismatch" if verdict is False else "channel_missing"
        return lab[key].format(eid=event_id, channel=(channel or "").strip() or lab["none"])
    if event_id in (4624, 4625):
        base = lab["logon_success"] if event_id == 4624 else lab["logon_fail"]
        details = []
        if user := pget(fields, "TargetUserName"):
            details.append(f"{lab['user']}: {user}")
        if logon := _logon_type_label(fields, lang):
            details.append(logon)
        if ip := pget(fields, "IpAddress"):
            details.append(f"{lab['ip']}: {ip}")
        if proc := _exe_name(pget(fields, "ProcessName")):
            details.append(f"{lab['process']}: {proc}")
        if event_id == 4625 and (status := pget(fields, "Status", "SubStatus")):
            details.append(f"{lab['status']}: {status}")
        summary = base + (" — " + ", ".join(details) if details else "")
    elif event_id == 4688:
        details = []
        if proc := _exe_name(pget(fields, "NewProcessName")):
            details.append(f"{lab['process']}: {proc}")
        if user := pget(fields, "SubjectUserName"):
            details.append(f"{lab['user']}: {user}")
        if cmd := pget(fields, "CommandLine"):
            details.append(f"{lab['command']}: {cmd[:100]}")
        summary = lab["process_creation"] + (" — " + ", ".join(details) if details else "")
    elif event_id == 7045:
        details = []
        if svc := pget(fields, "ServiceName"):
            details.append(f"{lab['service']}: {svc}")
        if image := pget(fields, "ImagePath"):
            details.append(f"{lab['path']}: {image}")
        summary = lab["service_install"] + (" — " + ", ".join(details) if details else "")
    elif event_id in (4720, 4726):
        verb = lab["account_created"] if event_id == 4720 else lab["account_deleted"]
        user = pget(fields, "TargetUserName")
        summary = verb + (f" — {lab['user']}: {user}" if user else "")
    else:
        # Reached only when the channel check passed (or no channel was given).
        info = lookup(event_id, channel)
        user = pget(fields, "TargetUserName", "SubjectUserName")
        summary = info.describe(lang) + (f" — {lab['user']}: {user}" if user else "")

    summary = _oneline(summary)
    if len(summary) > _MAX_DESCRIPTION:
        summary = summary[: _MAX_DESCRIPTION - 1].rstrip() + "…"
    return summary


_REMOTE_HOST_RE = re.compile(r"^(?P<ws>[^()]*)\((?P<ip>[^()]*)\)$")


def _source_host(row: dict[str, object], fields: dict[str, str]) -> str | None:
    """The event's source as ONE value: the structured ``IpAddress`` when it is a
    real address; else EvtxECmd's ``RemoteHost`` column, which the maps render as
    ``"WorkstationName (IpAddress)"`` — its address part when that is one, else
    the workstation name; any other RemoteHost text as is. Keeping the combined
    text made every logon source look like a host name: the RDP rule, the
    external-IP indicators and the local-origin check all read an address."""
    ip = pget(fields, "IpAddress")
    if ip:
        return ip
    remote = clean(row.get("RemoteHost"))
    if not remote:
        return None
    match = _REMOTE_HOST_RE.match(remote)
    if not match:
        return remote
    addr, ws = match.group("ip").strip(), match.group("ws").strip()
    if addr and addr != "-":
        return addr
    return ws if ws and ws != "-" else None


def _row_to_event(row: dict[str, object], lang: str = "tr") -> TimelineEvent | None:
    """Convert one EvtxECmd row to a :class:`TimelineEvent` (``None`` to skip)."""
    timestamp = parse_timestamp(row.get("TimeCreated"))
    if timestamp is None:
        logger.debug("Row has missing/invalid TimeCreated; skipping")
        return None

    event_id = to_int(row.get("EventId"))
    # An EVTX row always HAS a channel column, so a blank value means "missing
    # channel", not "channel unknown to the caller". Normalize to "" (never None)
    # so `lookup`/`channel_matches` treat it as missing rather than falling back
    # to the legacy ID-only interpretation.
    channel = clean(row.get("Channel")) or ""
    # Channel-aware enrichment: a channel-bound EventID only gets its catalog
    # event_type/severity in the channel where that meaning holds. Elsewhere the
    # row is kept but stays un-interpreted, so nothing downstream (report
    # appendix, timeline, narrative) can name it authoritatively.
    channel_ok = channel_matches(event_id, channel)
    info = lookup(event_id, channel)
    fields = payload_fields(row)

    map_description = clean(row.get("MapDescription"))
    if map_description and channel_ok is True:
        description = map_description
        # MapDescription rarely names the logon type, so append it for logons.
        if event_id in (4624, 4625):
            logon_type = to_int(pget(fields, "LogonType"))
            if logon_type is not None:
                name = LOGON_TYPES.get(logon_type, "unknown")
                description = f"{description} [Logon type {logon_type}: {name}]"
    else:
        # No MapDescription, or a channel-bound ID outside its channel (in which
        # case EvtxECmd's own map text would also mis-name it). Build a clean
        # localized summary (never dump raw JSON).
        description = _summarize_payload(event_id, fields, lang, channel)

    # EvtxECmd's mapped columns are often empty; fall back to the raw payload so
    # detections (usernames, source IPs) and IOC extraction have data to work with.
    if event_id in TARGET_ACCOUNT_EVENT_IDS:
        # The account a logon/auth event is ABOUT is the target. Newer EvtxECmd
        # maps fill UserName with the SUBJECT (caller), which would attribute a
        # brute force to the wrong account and merge distinct targets.
        user = (pget(fields, "TargetUserName") or clean(row.get("UserName"))
                or pget(fields, "SubjectUserName"))
    else:
        user = clean(row.get("UserName")) or pget(fields, "TargetUserName", "SubjectUserName")
    source_host = _source_host(row, fields)
    # 4697 (Security) names the service binary ServiceFileName, 7045 ImagePath.
    path = clean(row.get("ExecutableInfo")) or pget(fields, "ImagePath", "ServiceFileName",
                                                     "NewProcessName")

    return TimelineEvent(
        timestamp=timestamp,
        timestamp_type=TIMESTAMP_TYPE,
        source_artifact=SOURCE_ARTIFACT,
        host=normalize_host(row.get("Computer")),
        event_type=info.event_type,
        event_id=event_id,
        source_id=clean(row.get("EventRecordId")) or clean(row.get("RecordNumber")),
        user=user,
        source_host=source_host,
        path=path,
        description=description,
        severity=info.severity,
        raw=dict(row),
    )


def parse_evtxecmd_csv(path, lang: str = "tr", *, stats=None, delimiter=None,
                       encoding=None) -> list[TimelineEvent]:
    """Parse an EvtxECmd CSV file into a list of :class:`TimelineEvent` objects.

    Rows with an unparseable/incomplete timestamp or other errors are logged and
    skipped; an empty file yields an empty list. ``lang`` selects the language of
    synthesized event descriptions (``"tr"`` default, ``"en"``).
    ``stats``/``delimiter``/``encoding`` are forwarded to :func:`parse_csv`.

    Raises:
        OSError: If the file cannot be opened.
    """
    return parse_csv(
        path,
        lambda row: [event] if (event := _row_to_event(row, lang)) is not None else [],
        artifact="EvtxECmd",
        stats=stats,
        delimiter=delimiter,
        encoding=encoding,
    )


def parse_evtxecmd_json(path, lang: str = "tr", *, stats=None, encoding=None,
                        **_ignored) -> list[TimelineEvent]:
    """Parse EvtxECmd **JSON** output (line-delimited, one event object per line —
    the format EvtxECmd emits with ``--json``) into :class:`TimelineEvent` objects.

    Reuses the exact same row→event mapping as the CSV parser, so JSON and CSV
    ingests produce identical events. Read line-by-line (bounded memory); a
    malformed line is counted (``malformed_lines``) and skipped, never aborting
    the file. A JSON array export is also accepted, and one cut off mid-way still
    yields every complete record. ``stats`` is populated with the same per-file
    accounting keys as :func:`parse_csv`.
    """
    json_path = Path(path)
    enc = encoding or detect_encoding(json_path)
    events: list[TimelineEvent] = []
    total = 0
    skipped = 0
    broken: list[str] = []

    for row in json_records(json_path, errors=broken):
        total += 1
        event = _row_to_event(CaseInsensitiveRow(row), lang)
        if event is None:
            skipped += 1
        else:
            events.append(event)

    if broken:
        logger.warning("%d malformed JSON line(s)/record(s) dropped in %s (%s)",
                       len(broken), json_path.name, ", ".join(broken[:5]))
    if stats is not None:
        stats.update(
            total_rows=total + len(broken), rows_processed=total, rows_ok=total - skipped,
            rows_skipped=skipped, malformed_lines=len(broken), events=len(events),
            encoding=enc, delimiter=None,
        )
    logger.info("Parsed %d event(s) from %s (%d skipped)", len(events), json_path.name, skipped)
    return events
