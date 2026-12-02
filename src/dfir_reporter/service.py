"""UI-independent analysis service: KAPE/EZ folder -> DRAFT incident report.

This is the single orchestration layer both the GUI and (future) callers use to
run a *draft* analysis without duplicating logic: it drives the same core
functions as the CLI — :func:`ingest.import_folder`, the detection engine and
:func:`report.docx_report.generate_report` — and returns a plain dataclass. It
imports no Qt and can be executed on a background thread. On Windows, its final
reporting stage also performs the same best-effort Word field refresh as the CLI
so GUI-produced reports open with a populated table of contents.

Scope (this iteration): DRAFT only. Triage and FINAL are intentionally not run
here; a caller that requests ``final`` gets :class:`FinalNotSupported`.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import workflow
from .ingest import ImportResult, produced_nothing
from .models import Case, Finding
from .workflow import build_sigma_info  # re-exported: single source (used by callers/tests)

logger = logging.getLogger(__name__)

#: Ordered analysis stages (map 1:1 to real work — no fake percentages).
STAGES: tuple[str, ...] = ("import", "normalize", "detect", "report")

#: Progress callback: ``callback(stage, info_dict)``. ``info["status"]`` is
#: ``"start"`` or ``"done"``; ``"done"`` carries per-stage counts.
ProgressCallback = Callable[[str, dict], None]


class FinalNotSupported(RuntimeError):
    """Raised when a FINAL report is requested via the DRAFT service entry point.

    The GUI produces a FINAL through :func:`generate_final_report` after triage —
    never by re-running the analysis with ``final=True``.
    """


class AnalysisCancelled(RuntimeError):
    """The user cancelled a running job (raised from its progress callback, at
    the next file or rule boundary)."""


class FinalGateNotMet(RuntimeError):
    """Raised when a FINAL report is requested while genuine findings are still
    unreviewed / ``needs_review`` — the report core's final gate is not satisfied,
    so NO final file is produced. ``pending`` is how many still need a verdict."""

    def __init__(self, pending: int) -> None:
        self.pending = pending
        super().__init__(
            f"{pending} genuine finding(s) still require an analyst verdict "
            "before a final report can be produced.")


@dataclass
class AnalysisRequest:
    """Inputs for one investigation (validated before any run)."""

    evidence_folder: str = ""
    case_id: str = ""
    analyst: str = ""
    organization: str = ""
    host: str = ""
    #: Attribute host-less artifacts to the top-level sub-folder they sit in
    #: (one evidence folder holding several machines' output, e.g. WS01/, WS02/).
    host_from_folder: bool = False
    #: The evidence folder is RAW collector output (Velociraptor offline
    #: collector / KAPE target tree, folder or .zip) to convert with the Eric
    #: Zimmerman tools first — the GUI counterpart of ``analyze --collection``.
    raw_collection: bool = False
    #: Directory holding EvtxECmd/PECmd/AmcacheParser (empty = the PATH).
    ez_tools_dir: str = ""
    language: str = "tr"
    output_folder: str = ""
    final: bool = False
    #: OPTIONAL chain-of-custody metadata. These are never derived or guessed: an
    #: empty value makes the report print "not specified" rather than inventing a
    #: date (previously the end of the event period was used as the collection
    #: date) or a collector ("Collection team"). Both default to "" so existing
    #: callers and older ``.dfircase`` files keep working unchanged.
    collection_datetime: str = ""
    collected_by: str = ""

    #: Fields that must be non-empty for a run.
    REQUIRED: tuple[str, ...] = field(
        default=("evidence_folder", "case_id", "output_folder"), init=False, repr=False)

    def missing_fields(self) -> list[str]:
        return [name for name in self.REQUIRED if not str(getattr(self, name)).strip()]

    def is_valid(self) -> bool:
        return not self.missing_fields()


@dataclass
class AnalysisResult:
    """Outcome of a draft analysis run."""

    case: Case
    findings: list[Finding]
    import_result: ImportResult
    manifest_path: Path
    report_path: Path
    report_state: str
    report_sha256: str
    files_scanned: int
    sources_recognized: int
    events_total: int
    normalized_records: int
    findings_count: int
    warnings: list[str]
    durations: dict[str, float]
    # Provenance actually used (never a silent fallback): the SHA-256 of the
    # detection-config file the run loaded, and how many Sigma rules were
    # evaluated. ``config_digest`` is None only if the config file was truly
    # absent (e.g. an explicit override path that does not exist).
    config_digest: str | None = None
    sigma_rules_loaded: int = 0
    # Report context captured at draft time so a FINAL can be regenerated from the
    # SAME case + provenance after triage — without re-importing evidence or
    # re-running detection (see :func:`generate_final_report`).
    language: str = "tr"
    evidence_root: str = ""
    case_number: str = ""
    source_files: list[str] = field(default_factory=list)
    input_paths: list = field(default_factory=list)
    sigma_info: dict | None = None
    #: Artifact kinds and tool names recorded in the manifest for the sources
    #: actually imported. The report describes the evidence source and the tools
    #: used from THESE — never a fixed roster (which credited MFTECmd on a case
    #: with no $MFT). Default empty for backward compatibility with older
    #: ``.dfircase`` files, in which case the report says "not specified".
    source_types: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    #: Chain-of-custody metadata as supplied by the analyst (never derived).
    collection_datetime: str = ""
    collected_by: str = ""
    #: Per-source manifest provenance ``{filename: {"sha256", "size"}}`` — the
    #: recorded evidence digests, used to honestly fill the FINAL chain of custody
    #: when the original files are absent (e.g. a case reopened on another machine).
    source_hashes: dict = field(default_factory=dict)
    #: Raw collections converted for this case (the report's "Collection
    #: Sources" table); empty for a plain CSV/KAPE-output import.
    collections: list = field(default_factory=list)

    @property
    def total_seconds(self) -> float:
        return sum(self.durations.values())


@dataclass
class FinalResult:
    """Outcome of a FINAL report generation (post-triage)."""

    report_path: Path
    report_state: str          # always "final" on success
    report_sha256: str
    findings_included: int      # confirmed/likely findings in the final body
    duration_seconds: float


def safe_case_name(text: str) -> str:
    """Filesystem-safe token from a case id (keeps [A-Za-z0-9._-])."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")
    return cleaned or "case"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _refresh_report_fields(path: Path) -> bool:
    """Populate TOC/list/page fields when desktop Word is available.

    The implementation stays shared with the CLI so both product surfaces have
    identical escaping, timeout and metadata-scrubbing behavior. Failure is a
    supported fallback: the DOCX still asks Word to update fields when opened.
    """
    from .cli import _scrub_metadata_after_word, _update_fields_with_word

    if not _update_fields_with_word(path):
        return False
    _scrub_metadata_after_word(path)
    return True


def import_notes(imported, lang: str) -> list[str]:
    """What did NOT (fully) enter the case, in the report language: errored
    files, damaged records dropped, recognised files that produced nothing,
    unrecognised files. Shown by the GUI after the run and listed in the
    report's scope section, so a missing source is never taken for a quiet one."""
    from .labels import _LABELS

    labels = _LABELS.get(lang, _LABELS["tr"])
    notes: list[str] = []
    for source in imported.errored:
        notes.append(labels["note_errored"].format(
            file=source.relative_path, reasons="; ".join(source.error_reasons)))
    for source in imported.imported:
        if source.malformed_lines:
            notes.append(labels["note_malformed"].format(
                file=source.relative_path, n=source.malformed_lines))
        if produced_nothing(source):
            notes.append(labels["note_nothing"].format(
                file=source.relative_path, tool=source.tool, n=source.total_rows))
    from .ingest import is_companion_output

    def shown(names: list[str]) -> str:
        return ", ".join(names[:8]) + (f" (+{len(names) - 8})" if len(names) > 8 else "")

    unknown = [s.relative_path for s in imported.unrecognized
               if not is_companion_output(s.filename)]
    companions = [s.relative_path for s in imported.unrecognized
                  if is_companion_output(s.filename)]
    if unknown:
        notes.append(labels["note_unrecognized"].format(n=len(unknown), files=shown(unknown)))
    if companions:
        notes.append(labels["note_companion"].format(n=len(companions), files=shown(companions)))
    return notes


def run_draft_analysis(
    request: AnalysisRequest,
    *,
    progress: ProgressCallback | None = None,
    detections_config: Path | None = None,
    sigma_dir: Path | None = None,
) -> AnalysisResult:
    """Run the full DRAFT pipeline for ``request`` and return an
    :class:`AnalysisResult`.

    Stages (each emitted via ``progress``): discover/import → normalize → detect →
    draft report. Raises :class:`FinalNotSupported` if ``request.final`` is set,
    and :class:`ValueError` if required inputs are missing.
    """
    if request.final:
        raise FinalNotSupported(
            "A final report requires triage, which is not available in this build.")
    missing = request.missing_fields()
    if missing:
        raise ValueError(f"Missing required field(s): {', '.join(missing)}")

    # Validate any explicit detection-config / Sigma override UP FRONT so an invalid
    # path fails before any import, manifest, or report is written (a bad override
    # must never silently degrade to defaults, nor leave a half-written case).
    workflow.resolve_detections_config(detections_config)
    workflow.resolve_sigma_dir(sigma_dir)

    def emit(stage: str, **info: object) -> None:
        if progress is not None:
            progress(stage, info)

    lang = request.language or "tr"
    root = Path(request.evidence_folder)
    out_dir = Path(request.output_folder)
    durations: dict[str, float] = {}
    warnings: list[str] = []
    generated_at = datetime.now(timezone.utc)

    # 1) Discovery + import (parsers normalize each row to the timeline) — the
    # SAME shared primitive the CLI import-kape uses (see dfir_reporter.workflow).
    emit("import", status="start")
    start = time.perf_counter()
    collections: list[dict] = []
    collection_paths: list[Path] = []
    import_root, collection_host = root, None
    native_logs: list[Path] = []
    if request.raw_collection:
        import_root, meta, collection_paths, collection_host, native_logs = (
            _convert_raw_collection(request, root, out_dir))
        collections.append(meta)
    imported = workflow.import_evidence(
        import_root, case_id=request.case_id, evidence_root=str(import_root), lang=lang,
        output_dir=out_dir, host_from_folder=request.host_from_folder,
        extra_files=native_logs,
        on_file=lambda n, total, name: emit("import", status="step", done=n, total=total,
                                            item=name))
    durations["import"] = time.perf_counter() - start
    warnings.extend(import_notes(imported, lang))
    emit("import", status="done",
         files_scanned=len(imported.sources),
         sources_recognized=len(imported.imported),
         normalized_records=len(imported.events))

    # Write the deterministic manifest (same shape as the CLI import).
    manifest_path = workflow.write_case_manifest(
        imported, out_dir, created_at=generated_at.isoformat(timespec="seconds"))

    # 2) Normalize: assemble the unified, host-attributed, sorted case timeline.
    emit("normalize", status="start")
    start = time.perf_counter()
    case = workflow.build_case(imported, case_id=request.case_id,
                               analyst=request.analyst, organization=request.organization)
    # A converted collection's host (derived, or the analyst's --host override)
    # labels its host-less Prefetch/Amcache events; otherwise the form's host.
    workflow.attribute_hostless_events(case.events, collection_host or request.host)
    durations["normalize"] = time.perf_counter() - start
    emit("normalize", status="done", events=len(case.events))

    # 3) Detect via the shared primitive. Unspecified config/sigma resolve to the
    # BUNDLED defaults (CWD-independent), so a run from any folder loads the real
    # tuning/rules and pins their digest — never a silent fallback with empty
    # provenance. An explicit override path is used verbatim.
    emit("detect", status="start")
    start = time.perf_counter()
    outcome = workflow.run_detections(
        case.events, detections_config=detections_config, sigma_dir=sigma_dir, lang=lang,
        on_rule=lambda n, total, name: emit("detect", status="step", done=n, total=total,
                                            item=name))
    findings = outcome.findings
    for finding in findings:
        case.add_finding(finding)
    durations["detect"] = time.perf_counter() - start
    emit("detect", status="done", findings=len(findings))

    # 4) Draft report. The GUI runs this service on its worker thread, so the
    # best-effort Word refresh does not freeze the interface.
    emit("report", status="start")
    start = time.perf_counter()
    from .report.docx_report import generate_report

    report_path = out_dir / f"{safe_case_name(request.case_id)}_draft.docx"
    source_files = [s.filename for s in imported.imported]
    input_paths = [s.source_path for s in imported.imported if s.source_path]
    # A converted collection is hashed at its ORIGINAL artifacts (and the zip),
    # not only at the derived CSVs, so the chain of custody names real evidence.
    input_paths += collection_paths
    # Recorded manifest digests (filename -> sha256/size) — provenance kept so a
    # FINAL can honestly cite the evidence hashes even if the files move away.
    source_hashes = {s.filename: {"sha256": s.sha256, "size": s.size_bytes}
                     for s in imported.imported}
    sigma_info = build_sigma_info(outcome.sigma_ruleset, lang)
    # Artifact kinds and tool names ACTUALLY imported — the report describes the
    # evidence source and "tools used" from these, so a tool that did not run
    # (e.g. MFTECmd with no $MFT) is never credited.
    source_types = sorted({s.source_type for s in imported.imported if s.source_type})
    tools = sorted({s.tool for s in imported.imported
                    if s.tool and s.tool.lower() != "unknown"})
    generate_report(
        case, report_path, language=lang,
        source_files=source_files,
        case_number=request.case_id,
        input_paths=input_paths,
        sigma_info=sigma_info,
        state="draft", config_digest=outcome.config_digest,
        import_notes=warnings or None,
        evidence_root=str(root), generated_at=generated_at,
        source_types=source_types, tools=tools,
        collection_date=request.collection_datetime or None,
        collected_by=request.collected_by or None,
        collections=collections or None)
    _refresh_report_fields(report_path)
    report_sha = sha256_file(report_path)
    durations["report"] = time.perf_counter() - start
    emit("report", status="done", report=str(report_path))

    logger.info("Draft analysis complete: %d events, %d findings, %.1fs",
                len(case.events), len(findings), sum(durations.values()))
    from .audit import record_run

    sources = [s for s in imported.imported if s.source_path]
    record_run(report_path.parent, "draft_analysis", case_name=case.case_name,
               case_number=request.case_id, inputs=[s.source_path for s in sources],
               outputs=[report_path, manifest_path], config_digest=outcome.config_digest,
               known_hashes={str(s.source_path): s.sha256 for s in sources},
               extra={"events": len(case.events), "findings": len(findings)})

    return AnalysisResult(
        case=case, findings=findings, import_result=imported,
        manifest_path=manifest_path, report_path=report_path, report_state="draft",
        report_sha256=report_sha, files_scanned=len(imported.sources),
        sources_recognized=len(imported.imported), events_total=len(case.events),
        normalized_records=len(imported.events), findings_count=len(findings),
        warnings=warnings, durations=durations,
        config_digest=outcome.config_digest, sigma_rules_loaded=outcome.sigma_rules_loaded,
        language=lang, evidence_root=str(root), case_number=request.case_id,
        source_files=source_files, input_paths=input_paths, sigma_info=sigma_info,
        source_hashes=source_hashes, source_types=source_types, tools=tools,
        collection_datetime=request.collection_datetime,
        collected_by=request.collected_by, collections=collections)


def generate_kvkk_draft_for(result: AnalysisResult, *, detected_at=None) -> Path:
    """Write the KVKK breach-notification draft next to the case's draft report."""
    from .report.legal_docs import generate_kvkk_draft

    path = result.report_path.with_name(
        f"{safe_case_name(result.case.case_name)}_kvkk_taslak.docx")
    return generate_kvkk_draft(result.case, path, detected_at=detected_at)


def generate_incident_notification_for(result: AnalysisResult, *, detected_at=None) -> Path:
    """Write the cyber-incident notification draft next to the case's draft report."""
    from .report.legal_docs import generate_incident_notification

    path = result.report_path.with_name(
        f"{safe_case_name(result.case.case_name)}_siber_olay_bildirimi.docx")
    return generate_incident_notification(result.case, path, detected_at=detected_at)


def generate_expert_report_for(
    result: AnalysisResult, *, court: str = "", file_no: str = "",
    questions: list[str] | None = None,
) -> Path:
    """Write the bilirkişi report for a fully triaged case (raises
    :class:`~dfir_reporter.report.legal_docs.ExpertReportNotAllowed` otherwise)."""
    from .report.legal_docs import generate_expert_report

    path = result.report_path.with_name(
        f"{safe_case_name(result.case.case_name)}_bilirkisi.docx")
    return generate_expert_report(
        result.case, path, court=court or None, file_no=file_no or None,
        questions=questions, input_paths=result.input_paths,
        source_hashes=result.source_hashes, config_digest=result.config_digest)


def _convert_raw_collection(
    request: AnalysisRequest, root: Path, out_dir: Path,
) -> tuple[Path, dict, list[Path], str | None, list[Path]]:
    """Extract/detect a raw collection and convert it to CSV with the EZ tools.

    Returns ``(csv_dir, report_meta, original_artifact_paths, host, native_logs)``
    — ``native_logs`` are raw ``.evtx`` files to read directly because EvtxECmd
    is not installed. Raises
    :class:`~dfir_reporter.collection.CollectionError` with an analyst-facing
    reason (missing tool, unsupported layout, zip guard) — never a half import.
    """
    from .collection import convert_collection, prepare_collection

    work = out_dir / f"{safe_case_name(request.case_id)}_work"
    col = prepare_collection(root, work_dir=work, host_override=request.host or None,
                             max_bytes=10 * 1024**3, used_labels=set())
    csv_dir = work / col.label / "csv"
    converted, versions = convert_collection(
        col, ez_tools_dir=Path(request.ez_tools_dir) if request.ez_tools_dir else None,
        out_dir=csv_dir)
    meta = {
        "name": col.source.name, "layout": col.layout, "host": col.host,
        "host_origin": col.host_origin, "tool": col.tool_info,
        "converters": ", ".join(f"{n.removesuffix('.exe')} {v}"
                                for n, v in sorted(versions.items())),
        "n_evtx": len(col.evtx), "n_prefetch": len(col.prefetch),
        "n_amcache": len(col.amcache),
    }
    originals = ([col.source] if col.source.is_file() else []) + list(col.artifact_paths)
    native = [p for p in converted if p.suffix.lower() == ".evtx"]
    return csv_dir, meta, originals, col.host, native


def generate_final_report(
    result: AnalysisResult, *, progress: ProgressCallback | None = None,
) -> FinalResult:
    """Produce the FINAL (analyst-reviewed) report from an already-analyzed
    :class:`AnalysisResult` whose findings now carry analyst verdicts.

    Reuses the SAME case, findings and provenance captured at draft time — no
    re-import, no re-detection. The report core's final gate is enforced via
    :func:`triage.resolve_report_state`; if it is not met (any genuine finding
    unreviewed / ``needs_review``), :class:`FinalGateNotMet` is raised and NO file
    is written. The draft is left untouched (the final is a distinct
    ``*_final.docx``).
    """
    from .models import FINAL_VERDICTS
    from .report.docx_report import generate_report
    from .triage import resolve_report_state, unreviewed_genuine

    def emit(stage: str, **info: object) -> None:
        if progress is not None:
            progress(stage, info)

    # Hard gate — the file is produced ONLY when triage is complete.
    if resolve_report_state(result.findings, requested_final=True) != "final":
        pending = unreviewed_genuine(result.findings)
        raise FinalGateNotMet(len(pending))

    emit("report", status="start")
    start = time.perf_counter()
    generated_at = datetime.now(timezone.utc)
    final_path = result.report_path.with_name(
        f"{safe_case_name(result.case.case_name)}_final.docx")
    generate_report(
        result.case, final_path, language=result.language,
        source_files=result.source_files,
        case_number=result.case_number or result.case.case_name,
        input_paths=result.input_paths, sigma_info=result.sigma_info,
        state="final", config_digest=result.config_digest,
        evidence_root=result.evidence_root or None, generated_at=generated_at,
        # Fall back to the recorded manifest digests when the evidence files are
        # gone (a reopened case) — honest hashes, never fabricated.
        source_hashes=result.source_hashes,
        # Same manifest-derived provenance the draft used, so the FINAL names the
        # real artifact kinds/tools and never re-invents chain-of-custody fields.
        source_types=result.source_types, tools=result.tools,
        collection_date=result.collection_datetime or None,
        collected_by=result.collected_by or None,
        collections=result.collections or None,
        import_notes=list(result.warnings) or None)
    _refresh_report_fields(final_path)
    report_sha = sha256_file(final_path)
    duration = time.perf_counter() - start
    included = sum(1 for f in result.findings
                   if f.analyst_verdict in FINAL_VERDICTS and not f.benign_reason)
    emit("report", status="done", report=str(final_path))
    logger.info("Final report generated: %s (%d findings, %.1fs)",
                final_path.name, included, duration)
    from .audit import record_run

    record_run(final_path.parent, "final_report", case_name=result.case.case_name,
               case_number=result.case_number, inputs=[result.report_path],
               outputs=[final_path], config_digest=result.config_digest,
               known_hashes={str(result.report_path): result.report_sha256},
               extra={"findings_included": included,
                      "verdicts": {v: sum(1 for f in result.findings if f.analyst_verdict == v)
                                   for v in sorted({f.analyst_verdict or "unreviewed"
                                                    for f in result.findings})}})
    return FinalResult(report_path=final_path, report_state="final",
                       report_sha256=report_sha, findings_included=included,
                       duration_seconds=duration)
