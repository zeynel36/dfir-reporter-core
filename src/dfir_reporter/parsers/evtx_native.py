"""Raw Windows event logs (``.evtx``) read directly, without EvtxECmd.

The binary log is decoded in memory by the ``evtx`` library (Rust, MIT /
Apache-2.0, offline) and every record is turned into the same row an EvtxECmd
CSV would hold (TimeCreated, EventId, Channel, Computer, Provider,
EventRecordId, Payload), then through the EvtxECmd row mapping — so a raw log
and its EvtxECmd conversion give the same events to the rules. What EvtxECmd
adds on top (its maps' ``MapDescription`` / ``PayloadData`` text) is not
needed by any rule; descriptions are built from the event's own fields.

Damage is reported, never silent: the library skips a 64 KB chunk it cannot
read and, for a file cut off mid-chunk, returns nothing for that chunk without
an error. The file header and size are therefore checked here, and every
unreadable record or incomplete chunk is counted as ``malformed_lines``.
"""

from __future__ import annotations

import json
import logging
import struct
from pathlib import Path

from ..models import TimelineEvent
from .evtx_parser import _row_to_event

logger = logging.getLogger(__name__)

ARTIFACT = "EVTX"
_HEADER_SIZE = 4096
_CHUNK_SIZE = 65536
_MAGIC = b"ElfFile\x00"


def _attr(value, name: str = "#text"):
    return value.get(name) if isinstance(value, dict) else value


def _row(record: dict, source: str) -> dict:
    """The EvtxECmd-shaped row of one decoded record."""
    event = json.loads(record["data"]).get("Event", {})
    system = event.get("System", {})
    data = event.get("EventData") or event.get("UserData") or {}
    return {
        "TimeCreated": (system.get("TimeCreated") or {}).get("#attributes", {}).get("SystemTime"),
        "EventId": _attr(system.get("EventID")),
        "Channel": system.get("Channel"),
        "Computer": system.get("Computer"),
        "Provider": (system.get("Provider") or {}).get("#attributes", {}).get("Name"),
        "EventRecordId": system.get("EventRecordID") or record.get("event_record_id"),
        # Compact separators: the payload is the largest part of a kept event.
        "Payload": (json.dumps({"EventData": data}, ensure_ascii=False, separators=(",", ":"))
                    if data else ""),
        "SourceFile": source,
    }


def _incomplete_chunks(path: Path) -> tuple[bool, int]:
    """``(header ok, chunks the file should hold but does not wholly contain)``."""
    with open(path, "rb") as handle:
        header = handle.read(_HEADER_SIZE)
    size = path.stat().st_size
    if len(header) < 128 or not header.startswith(_MAGIC):
        return False, 0
    declared = struct.unpack_from("<H", header, 42)[0]
    whole = max(0, size - _HEADER_SIZE) // _CHUNK_SIZE
    partial = 1 if max(0, size - _HEADER_SIZE) % _CHUNK_SIZE else 0
    return True, max(declared - whole, partial)


def iter_evtx(path, lang: str = "tr", errors: list[str] | None = None):
    """Events of one ``.evtx`` file, one at a time (for logs too big to hold
    twice). Unreadable records are appended to ``errors`` and skipped."""
    from evtx import PyEvtxParser

    path = Path(path)
    records = PyEvtxParser(str(path)).records_json()
    while True:
        try:
            record = next(records)
        except StopIteration:
            return
        except Exception as exc:  # noqa: BLE001 - a bad chunk/record must not end the file
            if errors is not None:
                errors.append(str(exc)[:160])
            continue
        try:
            event = _row_to_event(_row(record, path.name), lang)
        except (ValueError, TypeError, KeyError) as exc:
            if errors is not None:
                errors.append(f"record {record.get('event_record_id')}: {exc}"[:160])
            continue
        if event is not None:
            # Parsed into event.timestamp already; the string copy is dead weight
            # in a multi-million-event case held in memory.
            event.raw.pop("TimeCreated", None)
            yield event


def parse_evtx(path, lang: str = "tr", *, stats=None, **_ignored) -> list[TimelineEvent]:
    """Parse a raw ``.evtx`` file into :class:`TimelineEvent` objects.

    A file that is not an event log (bad header) yields no events and an error
    in ``stats``; unreadable records and chunks missing from a truncated file
    are counted as ``malformed_lines`` and logged — the events that could be
    read are kept.
    """
    path = Path(path)
    errors: list[str] = []
    events: list[TimelineEvent] = []
    try:
        header_ok, missing_chunks = _incomplete_chunks(path)
    except OSError as exc:
        logger.error("Cannot read %s: %s", path.name, exc)
        header_ok, missing_chunks = False, 0
    if header_ok:
        try:
            events = list(iter_evtx(path, lang, errors))
        except Exception as exc:  # noqa: BLE001 - the library rejects the file as a whole
            errors.append(str(exc)[:160])
    else:
        errors.append("not a Windows event log (EVTX header missing or damaged)")
    if missing_chunks:
        errors.append(f"{missing_chunks} chunk(s) of up to 64 KB missing or cut off "
                      "(truncated copy?)")
    if errors:
        logger.warning("%s: %d problem(s) reading the event log, %d event(s) recovered: %s",
                       path.name, len(errors), len(events), "; ".join(errors[:3]))
    if stats is not None:
        malformed = len(errors)
        stats.update(total_rows=len(events) + malformed, rows_processed=len(events),
                     rows_ok=len(events), rows_skipped=0, malformed_lines=malformed,
                     events=len(events), encoding="binary", delimiter=None)
        if not header_ok:
            stats["error"] = errors[0]
    logger.info("Parsed %d event(s) from %s", len(events), path.name)
    return events
