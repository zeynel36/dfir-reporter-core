"""Shared plumbing for line-oriented text logs and JSON / JSONL exports.

CSV tool output goes through :func:`dfir_reporter.parsers._common.parse_csv`;
everything else — firewall syslog, Linux auth logs, web access logs, cloud JSON
— is read here with the same guarantees: bounded encoding detection, one bad
line never aborts the file, and the same per-file accounting (``stats``) the
import manifest records for CSV sources.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from ..models import TimelineEvent
from ._common import sniff_encoding

logger = logging.getLogger(__name__)

_SNIFF_BYTES = 65536


def _encoding(path: Path) -> str:
    with open(path, "rb") as handle:  # bounded: never read a multi-GB log whole
        # SQL Server ERRORLOG and many Windows-side exports are UTF-16.
        return sniff_encoding(handle.read(_SNIFF_BYTES))


def sniff_lines(path: str | Path, limit: int = 30) -> list[str]:
    """The first ``limit`` non-empty lines of a text file ([] if unreadable)."""
    path = Path(path)
    try:
        with open(path, encoding=_encoding(path), errors="replace") as handle:
            lines: list[str] = []
            for line in handle:
                if line.strip():
                    lines.append(line.rstrip("\r\n"))
                    if len(lines) >= limit:
                        break
            return lines
    except OSError:
        return []


def parse_lines(
    path: str | Path,
    line_to_events: Callable[[str], list[TimelineEvent]],
    *, artifact: str, stats: dict | None = None, comment_prefix: str | None = None,
) -> list[TimelineEvent]:
    """Map every non-empty line of a text log to events (bad lines skipped).

    Lines starting with ``comment_prefix`` (W3C ``#Fields:`` directives) are
    still handed to ``line_to_events`` — they configure it — but are not
    records, so they are not counted as skipped data."""
    path = Path(path)
    enc = _encoding(path)
    events: list[TimelineEvent] = []
    total = skipped = 0
    with open(path, encoding=enc, errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            if comment_prefix is not None and line.startswith(comment_prefix):
                line_to_events(line)
                continue
            total += 1
            try:
                produced = line_to_events(line)
            except Exception as exc:  # noqa: BLE001 - one bad line must not abort the file
                logger.debug("%s: line skipped (%s)", artifact, type(exc).__name__)
                produced = []
            if produced:
                events.extend(produced)
            else:
                skipped += 1
    if stats is not None:
        stats.update(total_rows=total, rows_processed=total, rows_ok=total - skipped,
                     rows_skipped=skipped, malformed_lines=0, events=len(events),
                     encoding=enc, delimiter=None)
    logger.info("%s: %d event(s) from %d line(s) in %s", artifact, len(events), total, path.name)
    return events


def json_records(path: str | Path, list_keys: tuple[str, ...] = (),
                 errors: list[str] | None = None) -> Iterator[dict]:
    """Yield the records of a JSON file: a top-level array, an object holding the
    array under one of ``list_keys`` (``Records``, ``items``, ``value``), a single
    object, or JSON Lines (one object per line).

    Damage never costs the intact records: a broken JSON Lines line is skipped,
    and a document cut off mid-way (an interrupted export or copy) still yields
    every complete record before the break. When ``errors`` is given, one entry
    is appended per line / record that could not be decoded, so the caller can
    report it as malformed instead of losing it silently."""
    path = Path(path)
    enc = _encoding(path)

    def bad(what: str) -> None:
        if errors is not None:
            errors.append(what)

    if _is_json_lines(path, enc):
        # JSON Lines (Zeek, Sysmon-for-Linux, SIEM exports): streamed line by
        # line, so a multi-GB file is never held in memory as one string.
        with open(path, encoding=enc, errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    bad(f"line {number}")
                    continue
                if isinstance(record, dict):
                    yield from _unwrap(record, list_keys)
        return
    text = path.read_text(encoding=enc, errors="replace").strip()
    if not text:
        return
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        yield from _damaged_document(text, list_keys, bad)
        return
    if isinstance(data, list):
        for record in data:
            if isinstance(record, dict):
                yield record
    elif isinstance(data, dict):
        yield from _unwrap(data, list_keys)


def _damaged_document(text: str, list_keys: tuple[str, ...],
                      bad: Callable[[str], None]) -> Iterator[dict]:
    """Records of a JSON document that does not parse as a whole."""
    decoder = json.JSONDecoder()
    # Concatenated pretty-printed objects ("{...}\n{...}", e.g. Hayabusa
    # json-timeline without -L): decode them one after another.
    position, found = 0, False
    while position < len(text):
        try:
            record, end = decoder.raw_decode(text, position)
        except json.JSONDecodeError:
            if not found:
                break
            # A damaged object in the stream: count it and resume at the next
            # object that starts a line, so the records after it survive.
            bad(f"offset {position}")
            resume = text.find("\n{", position + 1)
            if resume == -1:
                return
            position = resume + 1
            continue
        found = True
        if isinstance(record, dict):
            yield from _unwrap(record, list_keys)
        position = end
        while position < len(text) and text[position] in " \t\r\n,":
            position += 1
    if found:
        return
    # A truncated array — top level ("[{...},{...},{..."), or the record list of
    # a wrapper object ('{"Records": [{...},{...'): decode its elements one by
    # one and keep every complete record before the cut.
    array_start = _array_start(text, list_keys)
    if array_start is not None:
        position, recovered = array_start, 0
        while True:
            while position < len(text) and text[position] in " \t\r\n,":
                position += 1
            if position >= len(text) or text[position] == "]":
                break
            try:
                record, position = decoder.raw_decode(text, position)
            except json.JSONDecodeError:
                bad("truncated record")
                break
            recovered += 1
            if isinstance(record, dict):
                yield record
        if recovered:
            return
    # Damaged first line of line-delimited JSON: keep whatever later lines are
    # valid objects, counting the ones that are not.
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip().rstrip(",")
        if not line or line in "[]":
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            bad(f"line {number}")
            continue
        if isinstance(record, dict):
            yield from _unwrap(record, list_keys)


def _array_start(text: str, list_keys: tuple[str, ...]) -> int | None:
    """Offset just past the ``[`` of the record array in a (possibly truncated)
    JSON document, or ``None`` when there is none."""
    if text.startswith("["):
        return 1
    for key in list_keys:
        match = re.match(r'\{\s*(?:"[^"]*"\s*:\s*(?:"(?:[^"\\]|\\.)*"|[^{}\[\]",]+)\s*,\s*)*'
                         r'"' + re.escape(key) + r'"\s*:\s*\[', text)
        if match:
            return match.end()
    return None


def _is_json_lines(path: Path, enc: str) -> bool:
    """True when the first non-empty line is a complete JSON object AND another
    line follows (a one-line document is read whole, as before)."""
    with open(path, encoding=enc, errors="replace") as handle:
        first = None
        for line in handle:
            if not line.strip():
                continue
            if first is not None:
                return True
            try:
                first = json.loads(line)
            except json.JSONDecodeError:
                return False
            if not isinstance(first, dict):
                return False
    return False


def _unwrap(record: dict, list_keys: tuple[str, ...]) -> Iterator[dict]:
    for key in list_keys:
        inner = record.get(key)
        if isinstance(inner, list):
            yield from (r for r in inner if isinstance(r, dict))
            return
    yield record


def first_json_record(path: str | Path, list_keys: tuple[str, ...] = ()) -> dict | None:
    """The first record of a JSON / JSONL file, or ``None`` (bounded read for
    JSONL; a whole-file JSON document is parsed once)."""
    try:
        return next(iter(json_records(path, list_keys)), None)
    except (OSError, ValueError):
        return None


def parse_records(
    path: str | Path, record_to_events: Callable[[dict], list[TimelineEvent]],
    *, artifact: str, list_keys: tuple[str, ...] = (), stats: dict | None = None,
) -> list[TimelineEvent]:
    """Map every JSON record of ``path`` to events (bad records skipped)."""
    events: list[TimelineEvent] = []
    total = skipped = 0
    broken: list[str] = []
    for record in json_records(path, list_keys, errors=broken):
        total += 1
        try:
            produced = record_to_events(record)
        except Exception as exc:  # noqa: BLE001 - one bad record must not abort the file
            logger.debug("%s: record skipped (%s)", artifact, type(exc).__name__)
            produced = []
        if produced:
            events.extend(produced)
        else:
            skipped += 1
    if broken:
        logger.warning("%s: %d malformed JSON record(s)/line(s) dropped in %s (%s)",
                       artifact, len(broken), Path(path).name, ", ".join(broken[:5]))
    if stats is not None:
        stats.update(total_rows=total + len(broken), rows_processed=total,
                     rows_ok=total - skipped, rows_skipped=skipped,
                     malformed_lines=len(broken), events=len(events),
                     encoding=_encoding(Path(path)), delimiter=None)
    logger.info("%s: %d event(s) from %d record(s) in %s",
                artifact, len(events), total, Path(path).name)
    return events


def is_text_log_candidate(path: str | Path) -> bool:
    """Files worth sniffing as text logs: .log/.txt and rotated names such as
    ``auth.log.1`` / ``access.log.2`` / ``secure-20261029``."""
    name = Path(path).name.lower()
    suffix = Path(path).suffix.lower()
    return (suffix in (".log", ".txt") or ".log." in name
            or name.startswith(("auth.log", "secure", "messages", "syslog", "access",
                                "errorlog", "postgresql", "mysql", "u_ex")))
