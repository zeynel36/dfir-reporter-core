"""Shared helpers for artifact CSV parsers.

Centralizes the defensive CSV plumbing every parser needs: value cleaning, robust
timestamp parsing (rejecting partial/back-filled values), single-pass record
accounting with NUL detection, and a resilient row-by-row driver.
"""

from __future__ import annotations

import codecs
import csv as _csv
import json
import logging
import re
from collections import deque
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from dateutil import parser as dateutil_parser

from ..models import TimelineEvent

logger = logging.getLogger(__name__)

#: Trims sub-microsecond precision (EZ tools emit 7 fractional digits).
_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
#: A complete ISO 8601 date-time (date AND time to the second, optional fraction
#: and Z / +HH:MM offset) — the shape that needs no dateutil heuristics.
_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?$")
#: Two reference datetimes differing in every field; parsing a value against both
#: and comparing reveals whether dateutil had to invent a missing component.
_PARSE_DEFAULT_A = datetime(1970, 1, 1, 0, 0, 0)  # noqa: DTZ001 - reference value, never a timestamp
_PARSE_DEFAULT_B = datetime(2003, 7, 14, 9, 41, 38)  # noqa: DTZ001 - reference value, never a timestamp


class CaseInsensitiveRow(dict):
    """A parsed row whose ``.get()`` also matches column names case-insensitively.

    A tool export whose headers differ only in case (``timecreated`` vs
    ``TimeCreated``) still resolves the canonical column names the parsers ask
    for. An exact key hit takes the fast path, so a canonically-cased row behaves
    exactly like a plain ``dict`` (no behavior change, no per-row cost); the
    lowercase index is built lazily only when an exact lookup misses.
    """

    __slots__ = ("_ci",)

    def __init__(self, data: dict) -> None:
        super().__init__(data)
        self._ci: dict | None = None

    def get(self, key, default=None):  # type: ignore[override]
        if key in self:
            return self[key]
        if self._ci is None:
            self._ci = {str(k).lower(): v for k, v in self.items()}
        return self._ci.get(str(key).lower(), default)


def clean(value: object) -> str | None:
    """Return a stripped string, or ``None`` for empty/absent values."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def normalize_host(value: object) -> str | None:
    """Canonicalize a host name to its short (NetBIOS) form, preserving case.

    Strips a DNS domain suffix so the same machine reported as
    ``WORKSTATION-01`` and ``WORKSTATION-01.ornek.local`` collapses to a single
    identity for grouping, counting, and IOC extraction. This is the single
    ingest-time normalization point — every downstream consumer reads the
    canonical ``host`` from the parsed event.

    IP addresses are returned unchanged (a leading numeric label means it is an
    address, not a DNS name, so it must not be truncated at the first dot).
    """
    text = clean(value)
    if text is None:
        return None
    first = text.split(".", 1)[0]
    if not first or first.isdigit():  # empty, or an IPv4/numeric -> leave as-is
        return text
    return first


def to_int(value: object) -> int | None:
    """Best-effort conversion to ``int`` (handles ``"4624"`` and ``"4624.0"``)."""
    text = clean(value)
    if text is None:
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def parse_timestamp(value: object) -> datetime | None:
    """Parse a timestamp into a UTC, timezone-aware ``datetime``.

    A valid value is a complete date *and* time. Partial values (time-only,
    year-only) and bare numbers are rejected: ``dateutil`` would otherwise
    back-fill missing components from the current clock, fabricating event times.
    Values without explicit timezone info are assumed to be UTC.
    """
    text = clean(value)
    if text is None:
        return None
    if _ISO_RE.match(text):
        # Fast path for the complete ISO 8601 stamps EZ tools / most exports write
        # (dateutil is ~10x slower and dominated parse time on large cases).
        try:
            parsed = datetime.fromisoformat(_FRACTION_RE.sub(r"\1", text))
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    candidates = [text]
    trimmed = _FRACTION_RE.sub(r"\1", text)
    if trimmed != text:
        candidates.append(trimmed)
    for candidate in candidates:
        try:
            with_a = dateutil_parser.parse(candidate, default=_PARSE_DEFAULT_A)
            with_b = dateutil_parser.parse(candidate, default=_PARSE_DEFAULT_B)
        except (ValueError, OverflowError, TypeError):
            continue
        if with_a != with_b:
            logger.debug("Rejecting incomplete/garbled timestamp: %r", candidate)
            return None
        parsed = with_a if with_a.tzinfo is not None else with_a.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


#: Encodings tried in order when reading a tool CSV or text log. Turkish Windows
#: (cp1254) comes before Western (cp1252): both decode the same bytes, but cp1252
#: would silently turn "Ş/İ/ğ/ş/ı" into "Þ/Ý/ð/þ/ý". ``latin-1`` maps every
#: byte, so it is the guaranteed last-resort fallback.
_ENCODINGS: tuple[str, ...] = ("utf-8-sig", "cp1254", "cp1252", "latin-1")
#: Bytes sniffed to pick an encoding (bounded so a huge CSV is never fully read
#: just to detect its encoding).
_SNIFF_BYTES = 65536
#: Rows read into memory at once (bounded memory for large CSVs).
_CHUNK_SIZE = 50_000
#: Field separators recognised when the caller does not name one.
_DELIMITERS = (",", ";", "\t", "|")
#: Physical lines one quoted CSV field may span before an unbalanced quote is
#: treated as damage (bounds memory when a stray quote opens a huge file).
_MAX_RECORD_LINES = 50_000

# The csv module refuses fields over 128 KiB by default; a long PowerShell
# script block or an M365 AuditData blob would stop the record scan (and with
# it the data-loss accounting) at the first such field.
_csv.field_size_limit(2**31 - 1)


def sniff_encoding(head: bytes) -> str:
    """The text encoding of a file whose first bytes are ``head``.

    UTF-16 (with a BOM, or BOM-less but NUL-interleaved as PowerShell and Excel
    "Unicode text" write it) is recognised first; otherwise the first of
    :data:`_ENCODINGS` that decodes ``head`` wins. Decoding is incremental, so a
    multi-byte UTF-8 character cut by the sniff window does not demote a UTF-8
    file to a legacy code page."""
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    sample = head[:4096]
    if len(sample) >= 4:
        odd_nul = sample[1::2].count(0) / (len(sample) // 2)
        even_nul = sample[0::2].count(0) / ((len(sample) + 1) // 2)
        if odd_nul > 0.4 and even_nul < 0.05:
            return "utf-16-le"
        if even_nul > 0.4 and odd_nul < 0.05:
            return "utf-16-be"
    for enc in _ENCODINGS:
        try:
            codecs.getincrementaldecoder(enc)().decode(head, final=False)
            return enc
        except UnicodeDecodeError:
            continue
    return _ENCODINGS[-1]


def detect_encoding(path: Path) -> str:
    """Best-effort text encoding for ``path`` (see :func:`sniff_encoding`).

    Sniffs only the first :data:`_SNIFF_BYTES` bytes so a large file is never read
    in full just to choose an encoding. ``latin-1`` decodes any byte, so it is the
    final fallback and this never raises."""
    try:
        with open(path, "rb") as handle:
            return sniff_encoding(handle.read(_SNIFF_BYTES))
    except OSError:
        return _ENCODINGS[0]


def sniff_delimiter(path: Path, encoding: str | None = None) -> str:
    """The field separator of a CSV: whichever of ``, ; TAB |`` splits the header
    line into the most columns (``,`` on a tie or when unreadable)."""
    try:
        with open(path, "r", newline="", encoding=encoding or detect_encoding(path),
                  errors="replace") as handle:
            first = handle.readline(_SNIFF_BYTES)
    except OSError:
        return ","
    best, best_count = ",", 1
    for sep in _DELIMITERS:
        count = len(next(_csv.reader([first], delimiter=sep), []))
        if count > best_count:
            best, best_count = sep, count
    return best


def scan_csv_records(
    path: Path, *, encoding: str | None = None, delimiter: str = ","
) -> tuple[int | None, str | None]:
    """Pre-scan a CSV once for honest data-loss accounting.

    Returns ``(record_count, warning)`` where ``record_count`` is the number of
    non-blank logical data records (excluding the header), or ``None`` if the file
    could not be scanned. ``warning`` is a message to log (e.g. NUL corruption, or
    bytes that are invalid in the detected encoding beyond the sniffed window).
    """
    enc = encoding or detect_encoding(path)
    warnings: list[str] = []
    for errors in ("strict", "replace"):
        contains_nul = False
        try:
            with open(path, "r", newline="", encoding=enc, errors=errors) as handle:
                total = 0
                for fields in _csv.reader(handle, delimiter=delimiter):
                    if not fields:
                        continue  # blank line (pandas skips these too)
                    total += 1
                    if not contains_nul and any("\x00" in field for field in fields):
                        contains_nul = True
        except UnicodeDecodeError:
            warnings.append(f"{path.name} contains bytes that are not valid {enc}; "
                            "they are shown as U+FFFD.")
            continue
        except _csv.Error as exc:
            return None, f"{path.name} could not be fully scanned (possibly corrupt): {exc}"
        except OSError:
            return None, None
        break

    if contains_nul:
        warnings.append(f"{path.name} contains NUL bytes; some field values may be truncated.")
    return max(total - 1, 0), " ".join(warnings) or None


def _lenient_csv_records(handle, delimiter: str) -> Iterator[list[str] | None]:
    """Yield every logical CSV record of ``handle`` as a list of fields, or
    ``None`` for each physical line that cannot belong to a complete record.

    A record ends at the first newline where its quote count is even (doubled
    quotes inside a quoted field keep the parity), so quoted fields may span
    lines. When the file ends inside an open quote (a cut-off final record, or a
    stray quote that would otherwise swallow the rest of the file into one
    field), only that record's first line is dropped and the lines after it are
    read again on their own, so every intact record after the damage survives."""
    source = iter(handle)
    replay: deque[str] = deque()
    lines: list[str] = []
    quotes = 0
    while True:
        if replay:
            line = replay.popleft()
        else:
            line = next(source, None)
            if line is None:
                if not lines:
                    return
                yield None                 # the unterminated record's first line
                replay.extend(lines[1:])
                lines, quotes = [], 0
                continue
        lines.append(line)
        quotes += line.count('"')
        if quotes % 2 and len(lines) < _MAX_RECORD_LINES:
            continue                       # inside a quoted field: record continues
        if quotes % 2:                     # runaway quote: give up on its first line
            yield None
            replay.extendleft(reversed(lines[1:]))
            lines, quotes = [], 0
            continue
        text = "".join(lines)
        lines, quotes = [], 0
        if text.strip():
            yield next(_csv.reader([text], delimiter=delimiter), [])


def parse_csv(
    path: str | Path,
    row_to_events: Callable[[dict[str, object]], list[TimelineEvent]],
    *,
    artifact: str,
    stats: dict[str, object] | None = None,
    delimiter: str | None = None,
    encoding: str | None = None,
) -> list[TimelineEvent]:
    """Read a CSV and map each row to zero or more :class:`TimelineEvent` objects.

    Resilient by design: an unreadable file raises, but malformed lines dropped by
    the CSV reader (counted in ``malformed_lines``), a truncated or stray-quoted
    record, invalid bytes and per-row errors are logged and skipped rather than
    aborting, so every intact record is kept.
    The file is read in bounded-memory chunks so a very large CSV is never fully
    materialized at once.

    Args:
        path: CSV file path.
        row_to_events: Callback turning one row (dict) into a list of events
            (empty list = skip this row).
        artifact: Human-readable artifact name for log messages.
        stats: Optional out-dict; when given it is populated with per-file line
            accounting (``total_rows``/``rows_ok``/``rows_skipped``/
            ``malformed_lines``/``events``/``encoding``/``delimiter``) for a
            caller such as the import manifest.
        delimiter: Field separator; sniffed from the header line (``,`` ``;``
            TAB or ``|``) when omitted.
        encoding: Text encoding; auto-detected (UTF-16 / utf-8-sig / cp1254 /
            cp1252 / latin-1) when omitted.

    Returns:
        All events produced across the file, in row order.
    """
    csv_path = Path(path)
    logger.info("Parsing %s CSV: %s", artifact, csv_path)

    enc = encoding or detect_encoding(csv_path)
    sep = delimiter or sniff_delimiter(csv_path, enc)
    if delimiter is None and sep != ",":
        logger.info("%s: field separator detected as %r", csv_path.name, sep)
    record_count, scan_warning = scan_csv_records(csv_path, encoding=enc, delimiter=sep)
    if scan_warning:
        logger.warning("%s", scan_warning)

    def _record(rows_processed: int, rows_skipped: int, events_out: int) -> None:
        if stats is None:
            return
        malformed = (max(record_count - rows_processed, 0)
                     if record_count is not None else 0)
        stats.update(
            total_rows=(record_count if record_count is not None else rows_processed),
            rows_processed=rows_processed,
            rows_ok=rows_processed - rows_skipped,
            rows_skipped=rows_skipped,
            malformed_lines=malformed,
            events=events_out,
            encoding=enc,
            delimiter=sep,
        )

    events: list[TimelineEvent] = []
    rows_processed = 0
    skipped = 0

    def consume(row: dict) -> None:
        nonlocal rows_processed, skipped
        rows_processed += 1
        try:
            produced = row_to_events(CaseInsensitiveRow(row))
        except Exception as exc:  # noqa: BLE001 - per-row resilience is intentional
            skipped += 1
            logger.warning("Skipping row %d in %s: %s", rows_processed, csv_path.name, exc)
            return
        if not produced:
            skipped += 1
            return
        events.extend(produced)

    try:
        reader = pd.read_csv(
            csv_path,
            dtype=str,
            keep_default_na=False,
            encoding=enc,
            # Bytes invalid in the sniffed encoding past the sniff window become
            # U+FFFD instead of aborting the file (scan_csv_records warns).
            encoding_errors="replace",
            on_bad_lines="skip",
            sep=sep,
            chunksize=_CHUNK_SIZE,
        )
        for chunk in reader:
            # Column lists + zip instead of ``to_dict(orient="records")``: the
            # values are already ``str`` (dtype=str) and pandas' per-cell boxing
            # was a fifth of the parse time.
            columns = list(chunk.columns)
            for values in zip(*(chunk.iloc[:, i].tolist() for i in range(len(columns)))):
                consume(dict(zip(columns, values)))
    except pd.errors.EmptyDataError:
        pass  # empty or header-only file
    except OSError as exc:
        logger.error("Could not read %s CSV %s: %s", artifact, csv_path, exc)
        raise
    except pd.errors.ParserError as exc:
        # A file cut off inside a quoted field (an interrupted conversion, a
        # truncated copy) or holding a stray quote makes the C reader reject the
        # whole chunk holding the break. Re-read it with a lenient record
        # splitter: every complete record is kept and only the damaged lines are
        # dropped (and counted) — losing the whole file to one broken line would
        # hide all of its evidence.
        logger.error("%s CSV %s is truncated or malformed (%s); re-reading it "
                     "leniently and dropping only the damaged record(s).",
                     artifact, csv_path.name, exc)
        events.clear()
        rows_processed = skipped = 0
        dropped = 0
        with open(csv_path, encoding=enc, errors="replace", newline="") as handle:
            records = _lenient_csv_records(handle, sep)
            header = next((r for r in records if r), None)
            for values in records if header else ():
                # Same shape rules as the C reader: short rows are padded, rows
                # with surplus fields are dropped (their columns cannot be
                # trusted to line up).
                if values is None or len(values) > len(header):
                    dropped += 1
                    continue
                values = values + [""] * (len(header) - len(values))
                consume(dict(zip(header, values)))
        record_count = rows_processed + dropped

    malformed_lines = (max(record_count - rows_processed, 0)
                       if record_count is not None else 0)
    if malformed_lines:
        logger.warning(
            "%d malformed line(s) dropped by the CSV reader in %s",
            malformed_lines,
            csv_path.name,
        )
    _record(rows_processed, skipped, len(events))

    logger.info(
        "Parsed %d event(s) from %s (%d row(s) skipped, %d malformed line(s) dropped)",
        len(events),
        csv_path.name,
        skipped,
        malformed_lines,
    )
    return events


# --------------------------------------------------------------------------- #
# Payload field extraction (shared by the EvtxECmd parser and IOC extraction)
# --------------------------------------------------------------------------- #
#: EvtxECmd columns that hold mapped payload fragments ("Key: Value").
PAYLOAD_COLUMNS = (
    "PayloadData1",
    "PayloadData2",
    "PayloadData3",
    "PayloadData4",
    "PayloadData5",
    "PayloadData6",
)
#: Single consolidated JSON payload column (EventData) emitted by EvtxECmd.
CONSOLIDATED_PAYLOAD_COLUMN = "Payload"


#: Normalized ``(name, despaced alias)`` per raw field name: the same few hundred
#: names repeat on every row. Bounded like the model's share table.
_KEY_NORM: dict[object, tuple[str, str | None]] = {}
_KEY_NORM_CAP = 50_000
_PAIR_KEYS = frozenset(("@Name", "Name", "#text", "Value"))


def _norm_key(key: object) -> tuple[str, str | None]:
    found = _KEY_NORM.get(key)
    if found is None:
        key_norm = " ".join(str(key).strip().lower().split())
        despaced = key_norm.replace(" ", "")
        found = (key_norm, despaced if despaced != key_norm else None)
        if len(_KEY_NORM) >= _KEY_NORM_CAP:
            _KEY_NORM.clear()
        _KEY_NORM[key] = found
    return found


def _store_field(fields: dict[str, str], key: object, value: object) -> None:
    """Store a payload field under its lowercased name (plus a despaced alias)."""
    if value is None:
        return
    key_norm, despaced = _norm_key(key)
    value_norm = " ".join(str(value).split())
    if not key_norm or not value_norm:
        return
    fields.setdefault(key_norm, value_norm)
    if despaced is not None:
        fields.setdefault(despaced, value_norm)


def _flatten_payload(obj: object, fields: dict[str, str]) -> None:
    """Collect scalar leaves of a parsed JSON payload, incl. ``@Name``/``#text`` pairs."""
    if isinstance(obj, dict):
        name = obj.get("@Name") or obj.get("Name")
        if name is not None and ("#text" in obj or "Value" in obj):
            _store_field(fields, name, obj.get("#text", obj.get("Value")))
            if obj.keys() <= _PAIR_KEYS:
                return  # a bare EventData pair: nothing else to collect
        for key, value in obj.items():
            if isinstance(value, (dict, list)):
                _flatten_payload(value, fields)
            elif key not in ("@Name", "Name", "#text", "Value"):
                _store_field(fields, key, value)
    elif isinstance(obj, list):
        for item in obj:
            _flatten_payload(item, fields)


def payload_fields(row: dict[str, object]) -> dict[str, str]:
    """Normalize an event row's payload into a flat ``{field_name: value}`` dict.

    Reads both the consolidated JSON ``Payload`` column (EventData ``@Name``/``#text``
    pairs or flat dicts) and the ``PayloadData1..6`` ``Key: Value`` columns. Keys are
    lowercased; a despaced alias is also stored so ``"Threat Name"`` matches
    ``"ThreatName"``.
    """
    fields: dict[str, str] = {}
    raw = clean(row.get(CONSOLIDATED_PAYLOAD_COLUMN))
    if raw:
        try:
            _flatten_payload(json.loads(raw), fields)
        except (ValueError, TypeError):
            pass
    for col in PAYLOAD_COLUMNS:
        text = clean(row.get(col))
        if text and ":" in text:
            key, _, value = text.partition(":")
            _store_field(fields, key, value)
    return fields


def pget(fields: dict[str, str], *names: str) -> str | None:
    """Return the first present, meaningful value for any candidate field name."""
    for name in names:
        value = fields.get(name.lower()) or fields.get(name.lower().replace(" ", ""))
        if value and value != "-":
            return value
    return None
