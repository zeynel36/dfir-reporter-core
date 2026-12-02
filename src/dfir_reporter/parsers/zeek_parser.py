"""Zeek (Bro) network security monitor logs — TSV (``#fields`` header) or JSON.

Read logs: ``conn``, ``dns``, ``notice``, and the industrial-protocol logs
``modbus`` and ``dnp3`` (OT / SCADA networks). Other Zeek logs (``http``,
``ssl``, ``files`` …) are recognised and skipped, so a whole Zeek log folder
can be imported as is.

Zeek writes epoch seconds (UTC) or, with ``LogAscii::json_timestamps``, ISO 8601.
The sensor is not the host the traffic belongs to: ``host`` stays empty and the
originator address is ``source_host``; the responder is in ``raw["DstIp"]``.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from .textlog import _encoding

logger = logging.getLogger(__name__)

ARTIFACT = "Zeek"
CONN = "Network Connection"
DNS = "DNS Query"
NOTICE = "Zeek Notice"
MODBUS = "Modbus Request"
DNP3 = "DNP3 Request"
#: Logs that become timeline events; any other ``#path`` is skipped silently.
HANDLED = ("conn", "dns", "notice", "modbus", "dnp3")
_EMPTY = {"-", "(empty)", ""}


def is_zeek_tsv(lines: list[str]) -> bool:
    """A Zeek ASCII log: ``#separator`` / ``#path`` / ``#fields`` header lines."""
    head = [line for line in lines[:12] if line.startswith("#")]
    return (any(line.startswith("#separator") for line in head)
            and any(line.startswith("#fields") for line in head))


def _json_path(record: dict) -> str | None:
    """The Zeek log a JSON record belongs to (``_path`` or its field set)."""
    path = record.get("_path")
    if isinstance(path, str):
        return path
    if "id.orig_h" not in record and "id" not in record:
        return None
    if "fc_request" in record or "fc_reply" in record:
        return "dnp3"
    if "func" in record:
        return "modbus"
    if "note" in record:
        return "notice"
    if "query" in record and ("qtype_name" in record or "rcode_name" in record or "trans_id" in record):
        return "dns"
    if "conn_state" in record or "orig_bytes" in record:
        return "conn"
    return "other"


def is_zeek_json_record(record: dict | None) -> bool:
    return isinstance(record, dict) and "uid" in record and _json_path(record) is not None


def is_zeek_json(lines: list[str]) -> bool:
    """JSON Lines Zeek output in a ``.log`` file."""
    for line in lines[:3]:
        try:
            if is_zeek_json_record(json.loads(line)):
                return True
        except (ValueError, TypeError):
            return False
    return False


def _clean(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        value = ",".join(str(v) for v in value)
    text = str(value).strip()
    return None if text in _EMPTY else text


def _timestamp(value: object) -> datetime | None:
    text = _clean(value)
    if text is None:
        return None
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except ValueError:
        pass
    try:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


def _flat(record: dict) -> dict:
    """``{"id": {"orig_h": …}}`` (nested JSON) -> ``{"id.orig_h": …}``."""
    nested = record.get("id")
    if isinstance(nested, dict):
        record = dict(record)
        for key, value in nested.items():
            record[f"id.{key}"] = value
    return record


def record_to_event(log: str, record: dict, source_file: str) -> TimelineEvent | None:
    """One Zeek record -> one timeline event (``None`` for unhandled logs)."""
    if log not in HANDLED:
        return None
    rec = _flat(record)
    stamp = _timestamp(rec.get("ts"))
    if stamp is None:
        return None
    src, dst = _clean(rec.get("id.orig_h")), _clean(rec.get("id.resp_h"))
    dport = _clean(rec.get("id.resp_p"))
    raw = {"Log": log, "Uid": _clean(rec.get("uid")), "SrcIp": src,
           "SrcPort": _clean(rec.get("id.orig_p")), "DstIp": dst, "DstPort": dport,
           "SourceFile": source_file}
    severity = Severity.INFO
    target = f"{dst}:{dport}" if dst else None
    if log == "conn":
        raw.update(Proto=_clean(rec.get("proto")), Service=_clean(rec.get("service")),
                   OrigBytes=_clean(rec.get("orig_bytes")), RespBytes=_clean(rec.get("resp_bytes")),
                   Duration=_clean(rec.get("duration")), ConnState=_clean(rec.get("conn_state")))
        event_type = CONN
        desc = (f"{raw['Proto'] or '?'} {src} -> {target} {raw['Service'] or ''} "
                f"out={raw['OrigBytes'] or 0}B in={raw['RespBytes'] or 0}B")
    elif log == "dns":
        raw.update(Query=_clean(rec.get("query")), QType=_clean(rec.get("qtype_name")),
                   RCode=_clean(rec.get("rcode_name")), Answers=_clean(rec.get("answers")))
        event_type = DNS
        target = raw["Query"]
        desc = f"DNS {raw['QType'] or '?'} {raw['Query']} -> {raw['RCode'] or '?'}"
    elif log == "notice":
        src = src or _clean(rec.get("src"))
        dst = dst or _clean(rec.get("dst"))
        raw.update(SrcIp=src, DstIp=dst, Note=_clean(rec.get("note")),
                   Msg=_clean(rec.get("msg")), Sub=_clean(rec.get("sub")),
                   Actions=_clean(rec.get("actions")))
        event_type = NOTICE
        severity = Severity.LOW
        desc = f"{raw['Note']}: {raw['Msg'] or ''}"
    elif log == "modbus":
        raw.update(Func=_clean(rec.get("func")), Exception=_clean(rec.get("exception")),
                   Unit=_clean(rec.get("unit") or rec.get("unit_id")))
        event_type = MODBUS
        desc = f"Modbus {src} -> {target} {raw['Func']}" + (
            f" ({raw['Exception']})" if raw["Exception"] else "")
    else:  # dnp3
        raw.update(FcRequest=_clean(rec.get("fc_request")), FcReply=_clean(rec.get("fc_reply")),
                   Iin=_clean(rec.get("iin")))
        event_type = DNP3
        desc = f"DNP3 {src} -> {target} {raw['FcRequest'] or raw['FcReply']}"
    return TimelineEvent(
        timestamp=stamp, timestamp_type="generated", source_artifact=ARTIFACT, host=None,
        event_type=event_type, event_id=None, source_id=raw["Uid"], user=None,
        source_host=src, path=target, filename=None, description=desc[:150],
        severity=severity, raw=raw)


def _finish(path: Path, events, total, skipped, stats, enc, broken: int = 0
            ) -> list[TimelineEvent]:
    if broken:
        logger.warning("Zeek: %d malformed JSON line(s) dropped in %s", broken, path.name)
    if stats is not None:
        stats.update(total_rows=total + broken, rows_processed=total, rows_ok=total - skipped,
                     rows_skipped=skipped, malformed_lines=broken, events=len(events),
                     encoding=enc, delimiter=None)
    logger.info("Zeek: %d event(s) from %d record(s) in %s", len(events), total, path.name)
    return events


def parse_zeek_log(path, *, stats=None) -> list[TimelineEvent]:
    """Parse a Zeek TSV or JSON Lines log (any of :data:`HANDLED`)."""
    path = Path(path)
    enc = _encoding(path)
    events: list[TimelineEvent] = []
    total = skipped = 0
    separator, fields, log = "\t", None, None
    with open(path, encoding=enc, errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            if line.startswith("#"):
                key, _, value = line.partition(" " if line.startswith("#separator") else separator)
                if key == "#separator":
                    try:
                        separator = value.strip().encode().decode("unicode_escape") or "\t"
                    except UnicodeDecodeError:  # cut-off header ("#separator \x")
                        logger.warning("Zeek: unreadable #separator %r in %s; using TAB",
                                       value, path.name)
                        separator = "\t"
                elif key == "#fields":
                    fields = value.split(separator)
                elif key == "#path":
                    log = value.strip()
                continue
            total += 1
            try:
                if fields is not None:
                    record = dict(zip(fields, line.split(separator)))
                    current = log or path.name.split(".", 1)[0]
                else:
                    record = json.loads(line)
                    current = _json_path(record) or "other"
                event = record_to_event(current, record, path.name)
            except Exception as exc:  # noqa: BLE001 - one bad line must not abort the file
                logger.debug("Zeek: line skipped (%s)", type(exc).__name__)
                event = None
            if event is None:
                skipped += 1
            else:
                events.append(event)
    return _finish(path, events, total, skipped, stats, enc)


def parse_zeek_json(path, *, stats=None) -> list[TimelineEvent]:
    """Parse Zeek JSON from a ``.json`` / ``.jsonl`` file."""
    from .textlog import json_records

    path = Path(path)
    events: list[TimelineEvent] = []
    total = skipped = 0
    broken: list[str] = []
    for record in json_records(path, errors=broken):
        total += 1
        try:
            event = record_to_event(_json_path(record) or "other", record, path.name)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Zeek: record skipped (%s)", type(exc).__name__)
            event = None
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return _finish(path, events, total, skipped, stats, _encoding(path), broken=len(broken))
