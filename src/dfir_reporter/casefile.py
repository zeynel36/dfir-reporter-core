"""Persist and restore an analyzed case to a ``.dfircase`` file.

Format: a gzip-compressed, schema-versioned JSON document — deliberately NOT
pickle, so opening a case file never executes embedded code. A payload SHA-256 is
stored for corruption detection; this is an INTEGRITY check only, **not** a
digital signature — it proves nothing about authenticity (anyone can recompute
it after editing the file).

What is saved: the :class:`~dfir_reporter.service.AnalysisResult` (case, timeline
events, findings, analyst verdicts, audit trail, report provenance), the manifest
summary and the per-source SHA-256 digests, and the FINAL report's state. Events
are stored ONCE (a de-duplicated timeline); each finding references its supporting
events by index rather than copying them.

Privacy: the file records the evidence CONTENT and forensic Windows paths inside
events verbatim (e.g. ``C:\\Windows\\...`` — never stripped, that is evidence),
but it does NOT store the analyst's own machine paths — the evidence-root and the
output folder are dropped; only file *names* and the report/manifest *basenames*
are kept, so a case file is portable and leaks no local layout.

Loading is defensive: a corrupt file, a failed integrity check, an oversized file
(gzip-bomb guard) or an unsupported schema version each raise
:class:`CaseFileError` with a short, safe message (never a traceback).
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path

from .ingest import ImportResult, SourceResult
from .models import Case, Finding, Severity, TimelineEvent
from .service import AnalysisResult, FinalResult, safe_case_name

FORMAT = "dfircase"
SCHEMA_VERSION = 1
CASE_SUFFIX = ".dfircase"

#: Guards against a gzip bomb / accidental huge file (compressed + decompressed).
MAX_COMPRESSED_BYTES = 256 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 1024 * 1024 * 1024

#: Persistent recent-cases index (portable list of previously saved case files).
RECENT_PATH = Path.home() / ".dfir_reporter" / "recent_cases.json"
RECENT_LIMIT = 15


class CaseFileError(RuntimeError):
    """A case file could not be read/validated — carries a short, safe Turkish
    message (what the CLI prints) plus a ``key`` and format values the GUI
    translates into its own language (``wk_cf_<key>`` in the string table)."""

    def __init__(self, message: str, key: str = "unreadable", **fmt: object) -> None:
        super().__init__(message)
        self.key = key
        self.fmt = fmt


@dataclass
class LoadedCase:
    """The reconstructed session state from a ``.dfircase`` file."""

    result: AnalysisResult
    final: FinalResult | None
    final_current: bool
    source_path: Path
    #: Report/final files referenced by the case that are missing on disk.
    missing_files: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Value (de)serialization — datetime + Severity aware; everything else is
# JSON-native or stringified so a stray value never aborts a save.
# --------------------------------------------------------------------------- #
def _enc(value):
    # Severity is an IntEnum and datetime is not a primitive — check these BEFORE
    # the primitive branch so an IntEnum is never stored as a bare int.
    if isinstance(value, Severity):
        return {"__sev__": value.name}
    if isinstance(value, datetime):
        return {"__dt__": value.isoformat()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _enc(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_enc(v) for v in value]
    return str(value)  # e.g. a Path inside raw — stringify, never crash


def _dec(value):
    if isinstance(value, dict):
        if set(value) == {"__dt__"}:
            return datetime.fromisoformat(value["__dt__"])
        if set(value) == {"__sev__"}:
            return Severity[value["__sev__"]]
        return {k: _dec(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_dec(v) for v in value]
    return value


def _event_to_dict(event: TimelineEvent) -> dict:
    return {name: _enc(getattr(event, name)) for name in _EVENT_INIT}


def _event_from_dict(data: dict) -> TimelineEvent:
    kwargs = {k: _dec(v) for k, v in data.items() if k in _EVENT_FIELDS}
    return TimelineEvent(**kwargs)


def _finding_to_dict(finding: Finding, support_indices: list[int]) -> dict:
    out: dict = {}
    for f in fields(Finding):
        if f.name == "supporting_events":
            out["supporting_event_indices"] = support_indices
        else:
            out[f.name] = _enc(getattr(finding, f.name))
    return out


def _finding_from_dict(data: dict, events: list[TimelineEvent]) -> Finding:
    kwargs = {k: _dec(v) for k, v in data.items()
              if k in _FINDING_FIELDS and k != "supporting_events"}
    support = [events[i] for i in data.get("supporting_event_indices", []) if 0 <= i < len(events)]
    return Finding(supporting_events=support, **kwargs)


#: Constructor fields only (internal caches such as ``_sigma_payload`` are not saved).
_EVENT_INIT = [f.name for f in fields(TimelineEvent) if f.init]
_EVENT_FIELDS = set(_EVENT_INIT)
_FINDING_FIELDS = {f.name for f in fields(Finding)}


# --------------------------------------------------------------------------- #
# Save
# --------------------------------------------------------------------------- #
def case_file_path(output_dir, case_name: str) -> Path:
    """Canonical case-file path: ``<output_dir>/<safe-case-id>.dfircase``."""
    return Path(output_dir) / f"{safe_case_name(case_name)}{CASE_SUFFIX}"


def _build_payload(result: AnalysisResult, final: FinalResult | None,
                   final_current: bool) -> dict:
    case = result.case
    # De-duplicated event timeline: every supporting event references an index.
    events = list(case.events)
    index_of = {id(e): i for i, e in enumerate(events)}
    findings_payload = []
    for finding in result.findings:
        indices = []
        for ev in finding.supporting_events:
            i = index_of.get(id(ev))
            if i is None:  # a supporting event not on the case timeline — add it once
                i = len(events)
                events.append(ev)
                index_of[id(ev)] = i
            indices.append(i)
        findings_payload.append(_finding_to_dict(finding, indices))

    date_range = None
    if case.date_range:
        date_range = [case.date_range[0].isoformat(), case.date_range[1].isoformat()]

    payload = {
        "case": {
            "case_name": case.case_name,
            "analyst": case.analyst,
            "organization": case.organization,
            "date_range": date_range,
        },
        # A COPY (list()) — safe to serialize on a background thread even if the UI
        # thread appends another audit entry mid-serialization (no size-change crash).
        "audit_trail": list(case.audit_trail),
        "events": [_event_to_dict(e) for e in events],
        "findings": findings_payload,
        "result": {
            # Only BASENAMES — never the analyst's absolute output path.
            "manifest_filename": Path(result.manifest_path).name,
            "report_filename": Path(result.report_path).name,
            "report_state": result.report_state,
            "report_sha256": result.report_sha256,
            "files_scanned": result.files_scanned,
            "sources_recognized": result.sources_recognized,
            "events_total": result.events_total,
            "normalized_records": result.normalized_records,
            "findings_count": result.findings_count,
            "warnings": list(result.warnings),
            "durations": dict(result.durations),
            "config_digest": result.config_digest,
            "sigma_rules_loaded": result.sigma_rules_loaded,
            "language": result.language,
            "case_number": result.case_number,
            "source_files": list(result.source_files),
            "sigma_info": result.sigma_info,
            # Manifest source SHA-256 digests (honest provenance for the FINAL
            # chain of custody — file NAMES only, no absolute paths).
            "source_hashes": dict(result.source_hashes),
            # Manifest-derived artifact kinds / tool names, so a FINAL produced
            # from a reopened case still names the real evidence source and tools.
            "source_types": list(result.source_types),
            "tools": list(result.tools),
            # Analyst-supplied chain-of-custody metadata (never derived; absent
            # values render as "not specified"). Older case files simply lack
            # these keys and load with empty values — see _reconstruct.
            "collection_datetime": result.collection_datetime,
            "collected_by": result.collected_by,
            # Converted raw collections (report "Collection Sources" table).
            "collections": list(result.collections),
        },
        "final": None if final is None else {
            "report_filename": Path(final.report_path).name,
            "report_state": final.report_state,
            "report_sha256": final.report_sha256,
            "findings_included": final.findings_included,
            "current": bool(final_current),
        },
    }
    return payload


def serialize_case(result: AnalysisResult, final: FinalResult | None = None,
                   final_current: bool = False) -> bytes:
    """Serialize + gzip a case into the ``.dfircase`` blob (the heavy step).

    The payload is serialized ONCE (stored as a JSON string whose exact bytes are
    the integrity digest's input) — fast for large cases and free of any
    re-serialization ambiguity. Pure/CPU-only, so it is safe to run off the UI
    thread (see :mod:`dfir_reporter.gui.case_saver`)."""
    try:
        payload_json = json.dumps(_build_payload(result, final, final_current),
                                  ensure_ascii=False, separators=(",", ":"))
        envelope = {
            "format": FORMAT,
            "schema_version": SCHEMA_VERSION,
            "payload_sha256": hashlib.sha256(payload_json.encode("utf-8")).hexdigest(),
            "payload_json": payload_json,
        }
        return gzip.compress(json.dumps(envelope, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError, OSError) as exc:
        raise CaseFileError("Vaka verisi serileştirilemedi.", "write") from exc


def write_candidate(blob: bytes, path) -> Path:
    """Write ``blob`` to a temp sibling of ``path`` and verify it round-trips.

    Returns the temp path — NOT yet published. The caller publishes with
    :func:`publish_candidate` (a single, atomic ``os.replace``) once it has decided
    the candidate is still the latest. Raises :class:`CaseFileError` on failure."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_bytes(blob)
        _verify_file(tmp)
    except OSError as exc:
        _silent_unlink(tmp)
        raise CaseFileError("Vaka dosyası yazılamadı.", "write") from exc
    except CaseFileError:
        _silent_unlink(tmp)
        raise
    return tmp


def publish_candidate(tmp, path) -> None:
    """Atomically swap a verified candidate over the real file (the old good file
    is never lost — ``os.replace`` is atomic)."""
    os.replace(Path(tmp), Path(path))


def save_case(path, *, result: AnalysisResult, final: FinalResult | None = None,
              final_current: bool = False, update_recent: bool = True) -> Path:
    """Atomically save the case to ``path`` (serialize -> temp -> verify ->
    ``os.replace``). Synchronous; the GUI uses the background saver instead."""
    path = Path(path)
    blob = serialize_case(result, final, final_current)
    tmp = write_candidate(blob, path)
    try:
        publish_candidate(tmp, path)
    except OSError as exc:
        _silent_unlink(tmp)
        raise CaseFileError("Vaka dosyası yazılamadı.", "write") from exc

    if update_recent:
        try:
            record_recent(path, case_id=result.case.case_name,
                          findings=result.findings_count, events=result.events_total)
        except OSError:
            pass  # a recent-index write failure must never fail the case save
    return path


def _verify_file(path: Path) -> None:
    """Confirm a just-written case file decodes and passes its integrity check."""
    envelope = json.loads(_read_bounded(path))
    if envelope.get("format") != FORMAT or envelope.get("schema_version") != SCHEMA_VERSION:
        raise CaseFileError("Yazılan vaka dosyası doğrulanamadı.", "verify")
    payload_json = envelope.get("payload_json")
    if not isinstance(payload_json, str) or \
            hashlib.sha256(payload_json.encode("utf-8")).hexdigest() != envelope.get("payload_sha256"):
        raise CaseFileError("Yazılan vaka dosyası bütünlük kontrolünden geçemedi.", "verify")


def _silent_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Load
# --------------------------------------------------------------------------- #
def _read_bounded(path: Path) -> bytes:
    """Decompress ``path`` with size caps (rejects oversized / gzip-bomb files)."""
    try:
        if path.stat().st_size > MAX_COMPRESSED_BYTES:
            raise CaseFileError("Vaka dosyası çok büyük.", "too_big")
        with gzip.open(path, "rb") as handle:
            data = handle.read(MAX_DECOMPRESSED_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise CaseFileError("Vaka dosyası okunamadı veya bozuk.", "unreadable") from exc
    if len(data) > MAX_DECOMPRESSED_BYTES:
        raise CaseFileError("Vaka dosyası açıldığında çok büyük (bütünlük/güvenlik reddi).", "too_big")
    return data


def load_case(path) -> LoadedCase:
    """Load and reconstruct a case from a ``.dfircase`` file.

    Raises :class:`CaseFileError` (short, safe message) on any problem — a corrupt
    file, a failed integrity check, an oversized file, or an unsupported schema.
    """
    path = Path(path)
    raw = _read_bounded(path)
    try:
        envelope = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CaseFileError("Vaka dosyası bozuk: içerik çözümlenemedi.", "corrupt") from exc
    if not isinstance(envelope, dict) or envelope.get("format") != FORMAT:
        raise CaseFileError("Bu bir DFIR Reporter vaka dosyası değil.", "not_casefile")
    version = envelope.get("schema_version")
    if version != SCHEMA_VERSION:
        raise CaseFileError(
            f"Desteklenmeyen vaka dosyası sürümü ({version}); bu sürüm {SCHEMA_VERSION} bekliyor.",
            "version", found=version, expected=SCHEMA_VERSION)
    payload_json = envelope.get("payload_json")
    if not isinstance(payload_json, str):
        raise CaseFileError("Vaka dosyası bozuk: eksik içerik.", "corrupt")
    if hashlib.sha256(payload_json.encode("utf-8")).hexdigest() != envelope.get("payload_sha256"):
        raise CaseFileError("Vaka dosyası bütünlük kontrolünden geçemedi (bozuk veya değiştirilmiş).", "integrity")
    try:
        payload = json.loads(payload_json)
        return _reconstruct(payload, path)
    except (json.JSONDecodeError, KeyError, ValueError, TypeError, IndexError) as exc:
        raise CaseFileError("Vaka dosyası içeriği çözümlenemedi (uyumsuz veya bozuk).", "corrupt") from exc


def _reconstruct(payload: dict, path: Path) -> LoadedCase:
    base_dir = path.parent
    events = [_event_from_dict(d) for d in payload["events"]]
    findings = [_finding_from_dict(d, events) for d in payload["findings"]]

    cd = payload["case"]
    date_range = None
    if cd.get("date_range"):
        start, end = cd["date_range"]
        date_range = (datetime.fromisoformat(start), datetime.fromisoformat(end))
    case = Case(case_name=cd["case_name"], analyst=cd["analyst"],
                organization=cd["organization"], date_range=date_range)
    case.events = events
    case.findings = findings
    case.audit_trail = list(payload.get("audit_trail", []))

    rd = payload["result"]
    source_hashes = dict(rd.get("source_hashes", {}))
    # A minimal, path-free ImportResult reconstructed from the recorded sources
    # (nothing after load re-reads it; the stored counts are authoritative).
    sources = [
        SourceResult(relative_path=name, filename=name, sha256=meta.get("sha256", ""),
                     size_bytes=int(meta.get("size", 0)), status="imported")
        for name, meta in source_hashes.items()
    ]
    manifest_path = base_dir / rd["manifest_filename"]
    report_path = base_dir / rd["report_filename"]
    missing = [] if report_path.exists() else [report_path.name]

    result = AnalysisResult(
        case=case, findings=findings,
        import_result=ImportResult(case_id=case.case_name, evidence_root_name="",
                                   events=events, sources=sources),
        manifest_path=manifest_path, report_path=report_path,
        report_state=rd["report_state"], report_sha256=rd["report_sha256"],
        files_scanned=rd["files_scanned"], sources_recognized=rd["sources_recognized"],
        events_total=rd["events_total"], normalized_records=rd["normalized_records"],
        findings_count=rd["findings_count"], warnings=list(rd.get("warnings", [])),
        durations=dict(rd.get("durations", {})), config_digest=rd.get("config_digest"),
        sigma_rules_loaded=rd.get("sigma_rules_loaded", 0), language=rd.get("language", "tr"),
        evidence_root="", case_number=rd.get("case_number", case.case_name),
        source_files=list(rd.get("source_files", [])),
        # File NAMES only (no absolute paths). Absent on disk -> the FINAL chain
        # honestly falls back to the recorded manifest hashes below.
        input_paths=[Path(n) for n in rd.get("source_files", [])],
        sigma_info=rd.get("sigma_info"), source_hashes=source_hashes,
        # Added after schema v1 shipped: older case files lack these keys, so
        # default to empty — the report then honestly says "not specified"
        # instead of failing to load or inventing values.
        source_types=list(rd.get("source_types", [])),
        tools=list(rd.get("tools", [])),
        collection_datetime=rd.get("collection_datetime", "") or "",
        collected_by=rd.get("collected_by", "") or "",
        collections=list(rd.get("collections", [])))

    fd = payload.get("final")
    final = None
    if fd:
        final_path = base_dir / fd["report_filename"]
        if not final_path.exists():
            missing.append(final_path.name)
        final = FinalResult(report_path=final_path, report_state=fd["report_state"],
                            report_sha256=fd["report_sha256"],
                            findings_included=fd.get("findings_included", 0),
                            duration_seconds=0.0)
    final_current = bool(fd and fd.get("current"))
    return LoadedCase(result=result, final=final, final_current=final_current,
                      source_path=path, missing_files=missing)


# --------------------------------------------------------------------------- #
# Persistent recent-cases index
# --------------------------------------------------------------------------- #
def _read_recent_raw() -> list[dict]:
    try:
        data = json.loads(RECENT_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return []
    return data if isinstance(data, list) else []


def load_recent() -> list[dict]:
    """Recent saved cases (most recent first), pruned to those still on disk.

    Prunes missing files and rewrites the index so a moved/deleted case does not
    linger in the list."""
    entries = _read_recent_raw()
    kept = [e for e in entries if isinstance(e, dict) and e.get("path") and Path(e["path"]).is_file()]
    if len(kept) != len(entries):
        _write_recent(kept)
    return kept


def record_recent(path, *, case_id: str, findings: int, events: int) -> None:
    """Upsert ``path`` at the front of the recent index (deduplicated, capped)."""
    resolved = str(Path(path).resolve())
    entries = [e for e in _read_recent_raw()
               if isinstance(e, dict) and str(Path(e.get("path", "")).resolve()) != resolved]
    entries.insert(0, {
        "path": resolved, "case_id": case_id, "findings": int(findings),
        "events": int(events), "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    _write_recent(entries[:RECENT_LIMIT])


def _write_recent(entries: list[dict]) -> None:
    RECENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = RECENT_PATH.with_name(RECENT_PATH.name + ".tmp")
    tmp.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, RECENT_PATH)
