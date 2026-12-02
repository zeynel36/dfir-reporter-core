"""KAPE / Eric Zimmerman output-folder auto-discovery and import.

A discovery + routing layer placed IN FRONT of the existing per-file parsers.
Given a folder of *previously produced* EZ/KAPE output (this version never runs
KAPE or the EZ tools themselves), it:

1. recursively and safely scans the folder,
2. classifies each file by its schema (CSV header / JSON keys), not just its name,
3. routes each recognized file to the correct existing parser,
4. de-duplicates identical files by SHA-256 (processed once, others reported),
5. isolates per-file errors (one bad file never aborts the case),
6. keeps unrecognized files in a list (never deleted, never counted as errors),
7. records only evidence-root-relative paths (no absolute local paths leak), and
8. produces a deterministic :data:`MANIFEST_FILENAME` for the whole import.

The normalized events feed the SAME timeline/detection/report pipeline as the
direct-file ``analyze`` flow, so the draft -> triage -> final gate is unchanged.
"""

from __future__ import annotations

import csv as _csv
import hashlib
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import __version__
from .models import TimelineEvent
from .parsers._common import detect_encoding, sniff_delimiter
from .parsers.amcache_parser import parse_amcache_csv
from .parsers.evtx_parser import parse_evtxecmd_csv, parse_evtxecmd_json
from .parsers.evtx_native import parse_evtx
from .parsers.usn_parser import parse_usnjrnl_csv
from .parsers.shimcache_parser import parse_shimcache_csv
from .parsers.hayabusa_parser import parse_hayabusa_csv
from .parsers.dispatch import detect_csv_format, detect_text_or_json
from .parsers.entra_parser import is_entra_header, parse_entra_signin_csv
from .parsers.lnk_parser import parse_jlecmd_csv, parse_lecmd_csv
from .parsers.m365_parser import is_ual_header, parse_m365_ual_csv
from .parsers.mft_parser import parse_mftecmd_csv
from .parsers.pecmd_parser import parse_pecmd_csv
from .parsers.registry_parser import parse_recmd_csv
from .parsers.activity_parser import (
    parse_rbcmd_csv,
    parse_sbecmd_csv,
    parse_srum_app_csv,
    parse_srum_network_csv,
)
from .parsers.textlog import is_text_log_candidate

logger = logging.getLogger(__name__)

#: Manifest schema version (bump on any breaking manifest-shape change).
MANIFEST_SCHEMA_VERSION = "1.0"
MANIFEST_FILENAME = "case_manifest.json"
#: Files this tool writes into an output folder; never treated as evidence.
_OWN_OUTPUTS = frozenset({MANIFEST_FILENAME, "dfir_audit_log.jsonl"})
APPLICATION_NAME = "DFIR Reporter"
#: File extensions the scanner considers (others are ignored entirely).
_SCANNED_SUFFIXES = frozenset({".csv", ".json", ".jsonl", ".ndjson", ".log", ".txt",
                               ".evtx"})
#: Companion files next to a tool's main output: KAPE's own logs and the side
#: tables of the EZ tools (PECmd's timeline copy, Amcache program / driver /
#: device tables, SrumECmd's other tables, MFTECmd $Boot / $SDS / $I30, SBECmd
#: messages). They stay "unrecognized" in the manifest but are reported apart
#: from files nothing here knows, so a report never implies unknown evidence went
#: unread. $LogFile is NOT one: it is an artifact this tool does not read yet.
_COMPANION_RE = re.compile(
    r"(?:_PECmd_Output_Timeline\.csv"
    r"|_Amcache_(?!(?:Unassociated|Associated)FileEntries\.csv)\w+\.csv"
    r"|_SrumECmd_(?!(?:NetworkUsages|AppResourceUseInfo)_Output\.csv)\w+_Output\.csv"
    r"|_MFTECmd_\$(?:Boot|SDS|I30)_Output\.csv"
    r"|_ConsoleLog\.txt|_CopyLog\.csv|_SkipLog\.csv|^!SBECmd_Messages\.txt)$",
    re.IGNORECASE)
#: All events are normalized to UTC on construction; EZ tools emit UTC.
_TIMEZONE = "UTC"
#: Bytes scanned when locating the first object of a multi-line JSON array.
_JSON_SNIFF_BYTES = 1 << 20
#: Absolute-path shapes stripped from any error text stored in the manifest.
_ABS_WIN_RE = re.compile(r"[A-Za-z]:\\[^\s'\"]*")
_ABS_USER_RE = re.compile(r"/(?:Users|home|root)/[^\s'\"]*", re.IGNORECASE)


@dataclass(frozen=True)
class SourceSpec:
    """A supported artifact source and the existing parser it routes to."""

    key: str        #: stable short type key ("evtx"/"mft"/"prefetch"/"amcache")
    tool: str       #: producing EZ tool ("EvtxECmd"/"MFTECmd"/"PECmd"/"AmcacheParser")
    importer: str   #: public parser function name (recorded in the manifest)
    #: Parser for non-EZ sources registered in parsers.dispatch (``parse(path,
    #: stats=...)``); ``None`` for the EZ sources routed in :func:`_run_parser`.
    parser: Callable | None = field(default=None, compare=False, repr=False)


_EVTX = SourceSpec("evtx", "EvtxECmd", "parse_evtxecmd_csv")
#: A raw Windows event log, read natively (no EvtxECmd needed).
_EVTX_RAW = SourceSpec("evtx", "Windows event log (.evtx)", "parse_evtx")
_MFT = SourceSpec("mft", "MFTECmd", "parse_mftecmd_csv")
_PREFETCH = SourceSpec("prefetch", "PECmd", "parse_pecmd_csv")
_AMCACHE = SourceSpec("amcache", "AmcacheParser", "parse_amcache_csv")
_HAYABUSA = SourceSpec("hayabusa", "Hayabusa", "parse_hayabusa_csv")
_M365 = SourceSpec("m365", "Microsoft 365 UAL", "parse_m365_ual_csv")
_ENTRA = SourceSpec("entra", "Entra ID sign-in export", "parse_entra_signin_csv")
_LNK = SourceSpec("lnk", "LECmd", "parse_lecmd_csv")
_JUMPLIST = SourceSpec("jumplist", "JLECmd", "parse_jlecmd_csv")
_REGISTRY = SourceSpec("registry", "RECmd", "parse_recmd_csv", parser=parse_recmd_csv)
_SRUM_NET = SourceSpec("srum", "SrumECmd", "parse_srum_network_csv",
                       parser=parse_srum_network_csv)
_SRUM_APP = SourceSpec("srum", "SrumECmd", "parse_srum_app_csv", parser=parse_srum_app_csv)
_SHELLBAGS = SourceSpec("shellbags", "SBECmd", "parse_sbecmd_csv", parser=parse_sbecmd_csv)
_RECYCLE = SourceSpec("recyclebin", "RBCmd", "parse_rbcmd_csv", parser=parse_rbcmd_csv)
_USNJRNL = SourceSpec("usnjrnl", "MFTECmd ($J)", "parse_usnjrnl_csv", parser=parse_usnjrnl_csv)
_SHIMCACHE = SourceSpec("shimcache", "AppCompatCacheParser", "parse_shimcache_csv",
                        parser=parse_shimcache_csv)


@dataclass(frozen=True)
class Detection:
    """The classification of one file: its source spec, format and delimiter."""

    spec: SourceSpec
    fmt: str             #: "csv" | "json"
    delimiter: str = ","  #: field separator for CSV (ignored for JSON)


@dataclass
class SourceResult:
    """Per-file import outcome recorded in the manifest and the summary."""

    relative_path: str
    filename: str
    sha256: str
    size_bytes: int
    status: str          #: "imported" | "duplicate" | "unrecognized" | "error"
    source_type: str = "unrecognized"
    tool: str = "unknown"
    tool_version: str = "unknown"
    fmt: str = "unknown"
    importer: str | None = None
    importer_version: str = __version__
    total_rows: int = 0
    ok_rows: int = 0
    skipped_rows: int = 0
    malformed_lines: int = 0
    normalized_records: int = 0
    error_reasons: list[str] = field(default_factory=list)
    duplicate_of: str | None = None
    timezone: str = "unknown"
    #: Absolute path of the imported file (for report chain-of-custody hashing).
    #: NOT serialized into the manifest — only relative paths are stored there.
    source_path: Path | None = None


def is_companion_output(name: str) -> bool:
    """Whether ``name`` is a known companion file of a tool whose main output is
    read (KAPE logs, EZ-tool side tables; see :data:`_COMPANION_RE`)."""
    return _COMPANION_RE.search(Path(name).name) is not None


def produced_nothing(source: "SourceResult") -> bool:
    """A recognised file whose every row was skipped: most likely a format the
    parser it was routed to does not really read (how $J and $LogFile CSVs once
    vanished without a word). Reported as a warning, never silently."""
    return source.total_rows > 0 and source.normalized_records == 0 and (
        source.skipped_rows >= source.total_rows)


@dataclass
class ImportResult:
    """Aggregate outcome of importing a KAPE/EZ folder."""

    case_id: str
    evidence_root_name: str
    events: list[TimelineEvent]
    sources: list[SourceResult]

    def by_status(self, status: str) -> list[SourceResult]:
        return [s for s in self.sources if s.status == status]

    @property
    def imported(self) -> list[SourceResult]:
        return self.by_status("imported")

    @property
    def duplicates(self) -> list[SourceResult]:
        return self.by_status("duplicate")

    @property
    def unrecognized(self) -> list[SourceResult]:
        return self.by_status("unrecognized")

    @property
    def errored(self) -> list[SourceResult]:
        return self.by_status("error")

    def by_type(self) -> dict[str, dict[str, int]]:
        """Per-source-type file/row/record tallies over the IMPORTED files."""
        agg: dict[str, dict[str, int]] = defaultdict(
            lambda: {"files": 0, "total_rows": 0, "ok_rows": 0,
                     "skipped_rows": 0, "normalized_records": 0})
        for s in self.imported:
            a = agg[s.source_type]
            a["files"] += 1
            a["total_rows"] += s.total_rows
            a["ok_rows"] += s.ok_rows
            a["skipped_rows"] += s.skipped_rows
            a["normalized_records"] += s.normalized_records
        return dict(agg)

    def skipped_rows_total(self) -> int:
        """All skipped + malformed rows across imported and errored files."""
        return sum(s.skipped_rows + s.malformed_lines for s in self.sources)


# --------------------------------------------------------------------------- #
# Classification (schema-based, case-insensitive column names)
# --------------------------------------------------------------------------- #
def _classify_csv_headers(headers_lower: set[str]) -> SourceSpec | None:
    """Route a CSV to a source spec by its (lowercased) header columns."""
    h = headers_lower
    if {"timecreated", "eventid"} <= h:
        return _EVTX
    if {"timestamp", "ruletitle", "level", "computer"} <= h:
        return _HAYABUSA
    if is_ual_header(h):
        return _M365
    if is_entra_header(h):
        return _ENTRA
    # Jump Lists before LNK (shared columns), both before MFT ("entrynumber").
    if {"sourcefile", "appid", "appiddescription"} <= h:
        return _JUMPLIST
    if {"sourcefile", "sourcecreated", "sourcemodified", "targetcreated"} <= h:
        return _LNK
    if {"executablename", "runcount", "lastrun"} <= h:
        return _PREFETCH
    if {"fullpath", "sha1", "filekeylastwritetimestamp"} <= h:
        return _AMCACHE
    if {"hivepath", "keypath", "valuename", "lastwritetimestamp"} <= h:
        return _REGISTRY
    if {"bytessent", "bytesreceived", "exeinfo"} <= h:
        return _SRUM_NET
    if {"foregroundbyteswritten", "backgroundbyteswritten", "exeinfo"} <= h:
        return _SRUM_APP
    if {"bagpath", "absolutepath", "shelltype"} <= h:
        return _SHELLBAGS
    if {"sourcename", "filetype", "filename", "filesize", "deletedon"} <= h:
        return _RECYCLE
    # The $J journal also has "entrynumber": before the $MFT check.
    if {"updatetimestamp", "updatereasons", "updatesequencenumber"} <= h:
        return _USNJRNL
    if {"controlset", "cacheentryposition", "path", "lastmodifiedtimeutc"} <= h:
        return _SHIMCACHE
    if {"lsn", "redooperation", "undooperation"} <= h:
        return None     # $LogFile (MFTECmd): not supported -> reported as unrecognized
    if "entrynumber" in h or {"filename", "parentpath"} <= h:
        return _MFT
    return None


def _sniff_csv(path: Path) -> tuple[set[str], str]:
    """Return the (lowercased header set, delimiter) for a CSV, or (empty, ',')."""
    enc = detect_encoding(path)
    try:
        with open(path, "r", newline="", encoding=enc, errors="replace") as handle:
            first = handle.readline()
    except OSError:
        return set(), ","
    delimiter = sniff_delimiter(path, enc)
    fields = next(_csv.reader([first], delimiter=delimiter), [])
    return {field_.strip().lower() for field_ in fields}, delimiter


def _first_dict_in(value: object) -> dict | None:
    """The value if it is a dict, else the first dict in a list, else None."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return next((item for item in value if isinstance(item, dict)), None)
    return None


def _scan_first_json_object(blob: str) -> dict | None:
    """First balanced, string-aware ``{...}`` object in ``blob`` (or None).

    Handles indented / multi-line JSON arrays where a single object spans several
    lines, so line-by-line parsing alone would miss it."""
    depth = 0
    start = -1
    in_str = escape = False
    for i, ch in enumerate(blob):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start >= 0:
                try:
                    obj = json.loads(blob[start:i + 1])
                except json.JSONDecodeError:
                    return None
                return obj if isinstance(obj, dict) else None
    return None


def _first_json_record(path: Path) -> dict | None:
    """First JSON object of a JSONL or JSON-array file (bounded read).

    Tries line-delimited JSON first (streaming — this covers JSONL, a single-line
    array, and a corrupt leading line, which is skipped), then falls back to a
    bounded string scan for the first ``{...}`` object (indented / multi-line
    arrays where an object spans several lines)."""
    enc = detect_encoding(path)
    try:
        with open(path, "r", encoding=enc, errors="replace") as handle:
            for line in handle:
                text = line.strip()
                if not text or text in "[]":
                    continue
                for candidate in (text, text.lstrip("[").rstrip(",").rstrip("]").strip()):
                    try:
                        record = _first_dict_in(json.loads(candidate))
                    except json.JSONDecodeError:
                        continue
                    if record is not None:
                        return record
        # No line parsed standalone -> objects span lines (indented array).
        with open(path, "r", encoding=enc, errors="replace") as handle:
            return _scan_first_json_object(handle.read(_JSON_SNIFF_BYTES))
    except (OSError, UnicodeDecodeError):
        return None


def classify(path: Path) -> Detection | None:
    """Detect the artifact source of ``path`` by schema, or ``None`` if unknown."""
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return Detection(_EVTX_RAW, "evtx")
    if suffix == ".csv":
        headers, delimiter = _sniff_csv(path)
        spec = _classify_csv_headers(headers)
        if spec is None:
            fmt = detect_csv_format(_raw_csv_headers(path, delimiter))
            spec = _spec(fmt) if fmt else None
        return Detection(spec, "csv", delimiter) if spec else None
    if suffix == ".json":
        record = _first_json_record(path)
        if record is not None:
            keys = {k.lower() for k in record}
            if {"timecreated", "eventid"} <= keys:
                return Detection(_EVTX, "json")
    fmt = detect_text_or_json(path)
    if fmt is not None:
        return Detection(_spec(fmt),
                         "json" if suffix in (".json", ".jsonl", ".ndjson") else "text")
    return None


def _spec(fmt) -> SourceSpec:
    return SourceSpec(fmt.key, fmt.tool, fmt.importer, parser=fmt.parse)


def _raw_csv_headers(path: Path, delimiter: str) -> set[str]:
    """Header names with their original case (vendor exports are matched on them)."""
    try:
        with open(path, newline="", encoding=detect_encoding(path), errors="replace") as handle:
            for row in _csv.reader(handle, delimiter=delimiter):
                return {cell.strip() for cell in row}
    except (OSError, _csv.Error):
        return set()
    return set()


# --------------------------------------------------------------------------- #
# File utilities (bounded memory, no absolute-path leakage)
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    """Streaming SHA-256 of a file (1 MiB blocks; never loads it all at once)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_relpath(path: Path, root: Path) -> str:
    """Path relative to ``root`` (POSIX separators), or the bare file name.

    Never returns an absolute path, so no analyst-local path can leak into the
    manifest or report."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return path.name


def _is_strict_descendant(child: Path, ancestor: Path) -> bool:
    """True iff ``child`` is inside ``ancestor`` AND is not ``ancestor`` itself
    (both already resolved). Uses resolved-path containment, not string prefixes."""
    if child == ancestor:
        return False
    try:
        child.relative_to(ancestor)
        return True
    except ValueError:
        return False


def _discover(root: Path, output_dir: Path | None = None) -> list[Path]:
    """Recursively find candidate files, deterministically ordered by rel-path.

    The application's own outputs are excluded so a second run over the same tree
    is stable: any file named :data:`MANIFEST_FILENAME` is never re-ingested, and
    when ``output_dir`` is a *strict subdirectory* of ``root`` its whole subtree
    is skipped. When ``output_dir`` equals ``root``, or is root's parent / a
    sibling / anywhere outside root, the evidence is scanned normally (only the
    manifest name is excluded) — the output subtree is skipped ONLY when it truly
    lives under the evidence root."""
    root_res = root.resolve()
    skip_dir: Path | None = None
    if output_dir is not None:
        out_res = output_dir.resolve()
        if _is_strict_descendant(out_res, root_res):
            skip_dir = out_res

    files: list[Path] = []
    for p in root.rglob("*"):
        if not (p.is_file() and (p.suffix.lower() in _SCANNED_SUFFIXES
                                 or is_text_log_candidate(p))):
            continue
        if p.name in _OWN_OUTPUTS:           # never re-ingest our own manifest / audit log
            continue
        if skip_dir is not None:
            try:
                p.resolve().relative_to(skip_dir)
                continue                     # inside the output folder -> skip
            except (ValueError, OSError):
                pass
        files.append(p)
    return sorted(files, key=lambda p: _safe_relpath(p, root))


def _run_parser(det: Detection, path: Path, lang: str, stats: dict) -> list[TimelineEvent]:
    """Invoke the existing parser the detection routes to, capturing ``stats``."""
    if det.spec.parser is not None:
        if det.fmt == "csv":
            return det.spec.parser(path, stats=stats, delimiter=det.delimiter)
        return det.spec.parser(path, stats=stats)
    key = det.spec.key
    if key == "evtx":
        if det.fmt == "evtx":
            return parse_evtx(path, lang, stats=stats)
        if det.fmt == "json":
            return parse_evtxecmd_json(path, lang, stats=stats)
        return parse_evtxecmd_csv(path, lang, stats=stats, delimiter=det.delimiter)
    if key == "mft":
        return parse_mftecmd_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "prefetch":
        return parse_pecmd_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "amcache":
        return parse_amcache_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "hayabusa":
        return parse_hayabusa_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "m365":
        return parse_m365_ual_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "entra":
        return parse_entra_signin_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "lnk":
        return parse_lecmd_csv(path, stats=stats, delimiter=det.delimiter)
    if key == "jumplist":
        return parse_jlecmd_csv(path, stats=stats, delimiter=det.delimiter)
    return []  # unreachable (classify only returns known specs)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def _leaf_name(value) -> str:
    """Lower-cased file name of a path in either slash style (``SourceFile`` of
    an EvtxECmd row is the converter machine's absolute path)."""
    return str(value or "").replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()


def _importer_name(spec: SourceSpec, fmt: str) -> str:
    """The parser function name for a (spec, format) pair — JSON vs CSV differ."""
    if spec.key == "evtx" and fmt == "json":
        return "parse_evtxecmd_json"
    return spec.importer


def _clean_reason(exc: Exception, rel: str, ev_root: Path) -> str:
    """Render an exception for the manifest WITHOUT any absolute path.

    Strips drive-letter and user-profile absolute paths and replaces the evidence
    root's absolute path with the safe relative path, keeping the exception type
    and a cleaned description — so the manifest's "no absolute path" guarantee
    holds even for parser/read errors whose message embeds a file path."""
    msg = _ABS_WIN_RE.sub("<path>", str(exc))
    for candidate in (_safe_str(ev_root.resolve), str(ev_root)):
        if candidate:
            msg = msg.replace(candidate, rel or "<evidence>")
    msg = _ABS_USER_RE.sub("<path>", msg)
    return f"{type(exc).__name__}: {msg}".strip()


def _safe_str(resolver) -> str | None:
    try:
        return str(resolver())
    except OSError:
        return None


def import_folder(
    root: str | Path,
    *,
    case_id: str,
    evidence_root: str | Path | None = None,
    lang: str = "tr",
    output_dir: str | Path | None = None,
    host_for: Callable[[str], str | None] | None = None,
    extra_files: list[Path] | None = None,
    on_file: Callable[[int, int, str], None] | None = None,
) -> ImportResult:
    """Discover, classify, de-duplicate and import a KAPE/EZ output folder.

    Args:
        root: Folder to scan (recursively).
        case_id: Case identifier recorded in the manifest.
        evidence_root: Root the manifest's relative paths are computed against
            (defaults to ``root``); only its basename is stored, never the full
            path.
        lang: Language for synthesized EvtxECmd event descriptions.
        output_dir: Where this run writes its manifest/report; excluded from
            discovery so a re-run over an evidence tree that contains it stays
            deterministic (the manifest is never re-ingested as a source).
        host_for: Optional resolver from a file's path RELATIVE TO ``root``
            (POSIX form) to the host it was collected from. Host-less events
            (Prefetch/Amcache/MFT) parsed from that file are attributed to it, so
            one folder holding several machines' output yields per-host findings.
        extra_files: Files outside ``root`` to import as well (the raw event logs
            of a collection read natively when EvtxECmd is not installed).

    Returns:
        An :class:`ImportResult` with the normalized events and per-file outcomes
        (sorted by relative path for determinism).
    """
    root = Path(root)
    ev_root = Path(evidence_root) if evidence_root else root
    out_dir = Path(output_dir) if output_dir else None

    events: list[TimelineEvent] = []
    sources: list[SourceResult] = []
    seen: dict[str, SourceResult] = {}  # sha256 -> first (canonical) occurrence
    attributed: list[TimelineEvent] = []  # host-less events given a folder host

    paths = _discover(root, out_dir) + sorted(Path(p) for p in extra_files or [])
    detections = {path: classify(path) for path in paths}
    # A KAPE folder often holds both the raw logs and their EvtxECmd conversion:
    # reading both would count every event twice, so the conversion wins and a
    # raw .evtx it covers is reported as a duplicate of it. The conversion is
    # read first; which logs it holds is then known from its ``SourceFile``
    # column, so a log it does NOT cover (a partial conversion) is still read.
    # A conversion without that column covers every raw log, as before.
    converted = next((p for p, d in detections.items()
                      if d is not None and d.spec.key == "evtx" and d.fmt != "evtx"), None)

    def is_raw_log(path: Path) -> bool:
        det = detections[path]
        return det is not None and det.fmt == "evtx"

    covered: set[str] | None = None  # log names the conversion holds (lazy)

    def conversion_covers(path: Path) -> bool:
        nonlocal covered
        if converted is None:
            return False
        if covered is None:
            covered = {_leaf_name(e.raw.get("SourceFile")) for e in events
                       if e.source_artifact == "EventLog" and e.raw.get("SourceFile")}
        return not covered or path.name.lower() in covered

    ordered = sorted(paths, key=is_raw_log)   # conversions before raw logs
    for number, path in enumerate(ordered, 1):
        if on_file is not None:   # progress (and a cancellation point) per file
            on_file(number, len(ordered), path.name)
        rel = _safe_relpath(path, ev_root)
        try:
            size = path.stat().st_size
            sha = _sha256(path)
        except OSError as exc:
            sources.append(SourceResult(
                relative_path=rel, filename=path.name, sha256="", size_bytes=0,
                status="error", error_reasons=[_clean_reason(exc, rel, ev_root)]))
            continue

        if sha in seen:  # identical bytes already imported -> report, do not reparse
            first = seen[sha]
            sources.append(SourceResult(
                relative_path=rel, filename=path.name, sha256=sha, size_bytes=size,
                status="duplicate", duplicate_of=first.relative_path,
                source_type=first.source_type, tool=first.tool, fmt=first.fmt))
            continue

        det = detections[path]
        if det is not None and det.fmt == "evtx" and conversion_covers(path):
            sources.append(SourceResult(
                relative_path=rel, filename=path.name, sha256=sha, size_bytes=size,
                status="duplicate", duplicate_of=_safe_relpath(converted, ev_root),
                source_type="evtx", tool=_EVTX_RAW.tool, fmt="evtx",
                error_reasons=["EvtxECmd output of the event logs is in the same folder; "
                               "the raw log is not read a second time"]))
            continue
        if det is None:  # keep, do not delete, do not count as an error
            result = SourceResult(
                relative_path=rel, filename=path.name, sha256=sha, size_bytes=size,
                status="unrecognized",
                error_reasons=["companion output of a recognised tool; not used"
                               if is_companion_output(path.name)
                               else "schema not recognized (kept for transparency)"])
        else:
            stats: dict = {}
            try:
                produced = _run_parser(det, path, lang, stats)
            except Exception as exc:  # noqa: BLE001 - one bad file must not abort the case
                logger.error("Failed to import %s: %s", rel, type(exc).__name__)
                result = SourceResult(
                    relative_path=rel, filename=path.name, sha256=sha, size_bytes=size,
                    status="error", source_type=det.spec.key, tool=det.spec.tool,
                    fmt=det.fmt, importer=_importer_name(det.spec, det.fmt),
                    error_reasons=[_clean_reason(exc, rel, ev_root)])
            else:
                if host_for is not None and (host := host_for(_safe_relpath(path, root))):
                    for event in produced:
                        if not event.host:
                            event.host = host
                            attributed.append(event)
                events.extend(produced)
                result = SourceResult(
                    relative_path=rel, filename=path.name, sha256=sha, size_bytes=size,
                    status="imported", source_type=det.spec.key, tool=det.spec.tool,
                    fmt=det.fmt, importer=_importer_name(det.spec, det.fmt),
                    timezone=_TIMEZONE,
                    total_rows=int(stats.get("total_rows", 0)),
                    ok_rows=int(stats.get("rows_ok", 0)),
                    skipped_rows=int(stats.get("rows_skipped", 0)),
                    malformed_lines=int(stats.get("malformed_lines", 0)),
                    normalized_records=len(produced), source_path=path)

        seen[sha] = result   # first occurrence of these bytes (recognized or not)
        sources.append(result)

    # A folder name is typed by a person ("ws01"); adopt the spelling the
    # evidence itself uses for that machine ("WS01") so one host is never split
    # into two in the host counts and charts.
    if attributed:
        attributed_ids = {id(e) for e in attributed}
        canonical = {e.host.lower(): e.host for e in events
                     if e.host and id(e) not in attributed_ids}
        for event in attributed:
            event.host = canonical.get(event.host.lower(), event.host)

    sources.sort(key=lambda s: s.relative_path)
    return ImportResult(
        case_id=case_id, evidence_root_name=ev_root.name or str(ev_root),
        events=events, sources=sources)


def _source_manifest(s: SourceResult) -> dict:
    """One source's manifest entry (fixed key order for determinism)."""
    return {
        "relative_path": s.relative_path,
        "filename": s.filename,
        "sha256": s.sha256,
        "size_bytes": s.size_bytes,
        "status": s.status,
        "source_type": s.source_type,
        "tool": s.tool,
        "tool_version": s.tool_version,
        "format": s.fmt,
        "timezone": s.timezone,
        "importer": s.importer,
        "importer_version": s.importer_version,
        "total_rows": s.total_rows,
        "ok_rows": s.ok_rows,
        "skipped_rows": s.skipped_rows,
        "malformed_lines": s.malformed_lines,
        "normalized_records": s.normalized_records,
        "error_reasons": list(s.error_reasons),
        "duplicate": s.status == "duplicate",
        "duplicate_of": s.duplicate_of,
    }


def build_manifest(result: ImportResult, *, created_at: str,
                   application_version: str = __version__) -> dict:
    """Assemble the deterministic case manifest (``created_at`` is the only
    time-dependent field; everything else is stable for the same inputs)."""
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "case_id": result.case_id,
        "created_at": created_at,
        "application_name": APPLICATION_NAME,
        "application_version": application_version,
        "evidence_root_name": result.evidence_root_name,
        "timezone": _TIMEZONE,
        "summary": {
            "files_scanned": len(result.sources),
            "sources_recognized": len(result.imported),
            "duplicates": len(result.duplicates),
            "unrecognized": len(result.unrecognized),
            "errors": len(result.errored),
            "skipped_or_error_rows": result.skipped_rows_total(),
            "normalized_records": len(result.events),
            "by_type": result.by_type(),
        },
        "sources": [_source_manifest(s) for s in result.sources],
    }


def write_manifest(manifest: dict, output_dir: str | Path) -> Path:
    """Write ``manifest`` to ``<output_dir>/case_manifest.json`` (UTF-8, stable)."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / MANIFEST_FILENAME
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
