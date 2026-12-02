"""Command-line interface for the DFIR reporter.

Exposes the ``dfir-reporter`` console entry point. The ``analyze`` command now
parses EvtxECmd CSV output into a timeline and summarizes it; detection rules and
DOCX report generation are implemented in later milestones.
"""

from __future__ import annotations

import logging
import sys
from collections import Counter
from pathlib import Path

import click
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from . import __version__
from .edition import pro_status
from .models import Case, Severity

console = Console()
logger = logging.getLogger(__name__)

_APP_NAME = "DFIR Reporter"

#: Rich styles used to colorize each severity in the summary table.
_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _configure_logging(*, verbose: bool) -> None:
    """Configure root logging with a Rich handler.

    Args:
        verbose: When ``True`` set the level to ``DEBUG`` instead of ``INFO``.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=False)],
    )


def _parse_host_map(values: tuple[str, ...]) -> dict[str, str]:
    """Parse repeated ``SUBFOLDER=HOST`` options into a mapping."""
    mapping: dict[str, str] = {}
    for value in values:
        folder, sep, host = value.partition("=")
        if not sep or not folder.strip() or not host.strip():
            raise click.BadParameter(f"expected SUBFOLDER=HOST, got {value!r}",
                                     param_hint="--host-map")
        mapping[folder.strip()] = host.strip()
    return mapping


def _legal_options(func):
    """Options for the Turkish legal deliverables (shared by analyze/import-kape)."""
    options = [
        click.option("--kvkk-draft", "kvkk_draft", is_flag=True, default=False,
                     help="Also write a KVKK personal-data-breach notification DRAFT "
                          "(<report>_kvkk_taslak.docx, Turkish)."),
        click.option("--pdf", "pdf", is_flag=True, default=False,
                     help="Also save a PDF copy of the report (needs Microsoft Word; the "
                          "DOCX stays the master)."),
        click.option("--incident-notification", "incident_notification", is_flag=True,
                     default=False,
                     help="Also write a cyber-incident notification DRAFT for USOM / the "
                          "sectoral SOME / regulator (<report>_siber_olay_bildirimi.docx, "
                          "Turkish). --breach-detected-at sets the detection time."),
        click.option("--breach-detected-at", "breach_detected_at", default=None,
                     help="When the organization LEARNED of the breach (ISO date/time; "
                          "starts the 72-hour KVKK clock), e.g. 2026-03-02T09:00+03:00; "
                          "without an offset Türkiye time (UTC+3) is assumed."),
        click.option("--expert-report", "expert_report", is_flag=True, default=False,
                     help="Also write a court-expert (bilirkişi) report skeleton "
                          "(<report>_bilirkisi.docx). Requires every genuine finding triaged."),
        click.option("--court", "court", default=None,
                     help="Court / authority for the expert report."),
        click.option("--court-file-no", "court_file_no", default=None,
                     help="Court file number for the expert report (e.g. 2026/123 E.)."),
        click.option("--export-findings", "export_findings_path",
                     type=click.Path(dir_okay=False, path_type=Path), default=None,
                     help="Also write the findings for SIEM ingestion: .jsonl (Splunk / "
                          "Elastic / Sentinel), .cef (ArcSight) or .leef (QRadar)."),
        click.option("--expert-questions", "expert_questions",
                     type=click.Path(exists=True, dir_okay=False, path_type=Path),
                     default=None,
                     help="Text file with the court's questions, one per line."),
    ]
    for option in reversed(options):
        func = option(func)
    return func


def _write_legal_docs(
    ctx: click.Context, case: Case, report_path: Path, legal: dict, *,
    input_paths: list, config_digest: str | None,
) -> list[Path]:
    """Write the KVKK draft / expert report requested in ``legal`` next to the report.

    Returns the paths written (for the audit log)."""
    from .report.legal_docs import (
        ExpertReportNotAllowed,
        generate_expert_report,
        generate_incident_notification,
        generate_kvkk_draft,
        parse_breach_time,
    )

    stem = report_path.with_suffix("")
    written: list[Path] = []
    if legal.get("export_findings_path"):
        from .export import export_findings

        path = export_findings(case.findings, legal["export_findings_path"],
                               case_name=case.case_name)
        written.append(Path(path))
        console.print(f"[bold green]Bulgular SIEM için dışa aktarıldı:[/bold green] {path}")
    detected_at = None
    if legal.get("breach_detected_at") and (legal.get("kvkk_draft")
                                            or legal.get("incident_notification")):
        detected_at = parse_breach_time(legal["breach_detected_at"])
        if detected_at is None:
            console.print("[red]--breach-detected-at could not be parsed "
                          "(use e.g. 2026-03-02T09:00+03:00).[/red]")
            ctx.exit(2)
    if legal.get("incident_notification"):
        path = generate_incident_notification(case, f"{stem}_siber_olay_bildirimi.docx",
                                              detected_at=detected_at)
        written.append(Path(path))
        console.print(f"[bold green]Siber olay bildirim taslağı:[/bold green] {path}")
    if legal.get("kvkk_draft"):
        path = generate_kvkk_draft(case, f"{stem}_kvkk_taslak.docx", detected_at=detected_at)
        written.append(Path(path))
        console.print(f"[bold green]KVKK bildirim taslağı:[/bold green] {path}")
    if legal.get("expert_report"):
        questions = []
        if legal.get("expert_questions"):
            questions = Path(legal["expert_questions"]).read_text(
                encoding="utf-8-sig").splitlines()
        try:
            path = generate_expert_report(
                case, f"{stem}_bilirkisi.docx", court=legal.get("court"),
                file_no=legal.get("court_file_no"), questions=questions,
                input_paths=input_paths, config_digest=config_digest)
        except ExpertReportNotAllowed as exc:
            console.print(f"[red]Bilirkişi raporu reddedildi:[/red] {exc}")
            ctx.exit(2)
        written.append(Path(path))
        console.print(f"[bold green]Bilirkişi raporu:[/bold green] {path}")
    return written


def _collect_csv_files(input_path: Path) -> list[Path]:
    """Return the CSV files to parse for a file or directory input.

    A file path yields itself; a directory yields its ``.csv`` children
    (non-recursive, case-insensitive extension), sorted for deterministic
    ordering. Case-insensitive matching keeps behavior consistent across Windows
    and case-sensitive filesystems (Linux/macOS).
    """
    if input_path.is_file():
        return [input_path]
    if input_path.is_dir():
        from .audit import AUDIT_NAME
        from .parsers.textlog import is_text_log_candidate

        return sorted(
            child
            for child in input_path.iterdir()
            if child.is_file() and child.name != AUDIT_NAME
            and (child.suffix.lower() in (".csv", ".json", ".jsonl", ".evtx") or is_text_log_candidate(child))
        )
    return []


def _format_range(date_range: tuple | None) -> str:
    """Render a ``(start, end)`` datetime range for display, or ``"n/a"``."""
    if not date_range:
        return "n/a"
    start, end = date_range
    fmt = "%Y-%m-%d %H:%M:%S"
    return f"{start.strftime(fmt)} to {end.strftime(fmt)}"


def _print_findings(findings: list) -> None:
    """Render detection findings (already severity-sorted) as a Rich table."""
    if not findings:
        console.print("[green]No detections triggered.[/green]")
        return
    table = Table(title="Detections")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Host(s)")
    table.add_column("MITRE")
    table.add_column("Events", justify="right")
    for finding in findings:
        style = _SEVERITY_STYLE.get(finding.severity, "")
        table.add_row(
            f"[{style}]{finding.severity}[/{style}]",
            finding.title,
            ", ".join(finding.affected_hosts) or "-",
            ", ".join(finding.mitre_techniques) or "-",
            str(len(finding.supporting_events)),
        )
    console.print(table)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="dfir-reporter")
@click.option("-v", "--verbose", is_flag=True, help="Enable debug-level logging.")
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """Local-first DFIR timeline and incident-report generator.

    Reads CSV output from the Eric Zimmerman tools and KAPE, builds a unified
    timeline, flags suspicious indicators, and produces a DOCX report, all on
    the analyst's own machine.
    """
    _configure_logging(verbose=verbose)
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    logger.debug("CLI initialized (verbose=%s)", verbose)


@cli.command()
@click.option(
    "--input",
    "-i",
    "input_path",
    required=False,
    default=None,
    type=click.Path(exists=True, path_type=Path),
    help="EvtxECmd CSV file, or a directory of CSV files, to ingest "
         "(can be combined with --collection).",
)
@click.option(
    "--collection",
    "collections",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Raw collector output — a Velociraptor offline-collector zip/folder or a "
         "KAPE target tree. Layout is auto-detected, artifacts (EVTX/Prefetch/"
         "Amcache) are converted to CSV with the Eric Zimmerman tools and "
         "analyzed. Repeat the option for multiple hosts.",
)
@click.option(
    "--ez-tools-dir",
    "ez_tools_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Directory containing EvtxECmd.exe / PECmd.exe / AmcacheParser.exe for "
         "--collection conversion (fallbacks: tools.ez_tools_dir in the "
         "detections config, then the PATH).",
)
@click.option(
    "--work-dir",
    "work_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Case working directory for extracted collections and derived CSVs "
         "[default: '<output dir>/<output stem>_work'].",
)
@click.option(
    "--max-collection-gb",
    "max_collection_gb",
    type=float,
    default=10.0,
    show_default=True,
    help="Upper bound (GiB, uncompressed) when extracting one collection zip "
         "(zip-bomb / disk guard).",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("output/incident_report.docx"),
    show_default=True,
    help="Destination path for the generated DOCX report (not yet implemented).",
)
@click.option(
    "--case", "--case-name", "case_name", default="Untitled Case", show_default=True,
    help="Case identifier.",
)
@click.option("--analyst", default="Unknown", show_default=True, help="Analyst name.")
@click.option(
    "--org", "--organization", "organization", default="Unknown", show_default=True,
    help="Organization name.",
)
@click.option(
    "--case-number", "case_number", default=None,
    help="Formal case number for the chain of custody (defaults to the case name).",
)
@click.option(
    "--evidence-source", "evidence_source", default=None,
    help="Evidence source description (e.g. 'Windows Event Logs — collected with KAPE').",
)
@click.option(
    "--evidence-root", "evidence_root", default=None,
    help="Root path under which source-evidence files live. When set, the evidence "
         "trail shows paths RELATIVE to it; by default only file names are shown so "
         "an analyst's full local path never leaks into the report.",
)
@click.option(
    "--collection-date", "collection_date", default=None,
    help="Evidence collection date for the chain of custody (e.g. 2026-06-05).",
)
@click.option(
    "--sample", "sample", is_flag=True, default=False,
    help="Mark the report as a SAMPLE/demo (adds a red 'ÖRNEK RAPOR' banner to the cover).",
)
@click.option(
    "--anonymize", "anonymize", is_flag=True, default=False,
    help="Replace real human account names with generic placeholders (user01, ...) "
         "before analysis, so the report does not leak personnel identities.",
)
@click.option(
    "--host", "host_label", default=None,
    help="Host label for events from artifacts that carry no hostname "
         "(Prefetch/Amcache/MFT). Pass the machine the artifacts were collected "
         "from; unattributed events are labeled explicitly in the report otherwise.",
)
@click.option(
    "--triage-file", "triage_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
    help="Analyst triage decisions: lines of '<verdict>,<title substring>[,comment]' "
         "where verdict is confirmed / likely / needs_review / false_positive / "
         "excluded — matching findings get that analyst verdict (with an audit trail).",
)
@click.option(
    "--final", "final", is_flag=True, default=False,
    help="Produce a FINAL (analyst-reviewed) report instead of a draft. Requires "
         "every genuine finding to carry a verdict (via --triage-file); refuses "
         "otherwise. Without this flag the report is a watermarked DRAFT.",
)
@click.option(
    "--language", "--lang", "-l", type=click.Choice(["tr", "en"]), default="tr", show_default=True,
    help="Report language.",
)
@click.option(
    "--detections-config",
    "detections_config",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="YAML file with detection thresholds. Defaults to the BUNDLED config "
         "(resolved inside the package, so it works from any directory). An "
         "explicit path must exist and be a file, else the run is refused.",
)
@click.option(
    "--sigma-dir",
    "sigma_dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Directory of Sigma .yml rules to evaluate in addition to the built-in "
         "rules. Defaults to the BUNDLED ruleset. An explicit path must be an "
         "existing directory (an empty one means no external Sigma rules).",
)
@click.option(
    "--ioc-file",
    "ioc_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Plain-text IOC list (hash/ip/domain/filename per line) to match against "
         "the timeline — offline threat intel, nothing leaves the machine.",
)
@click.option(
    "--export-timeline",
    "export_timeline_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Also export the unified timeline to this path (.csv for Timeline "
         "Explorer/Excel, .jsonl for jq/SIEM).",
)
@_legal_options
@click.pass_context
def analyze(
    ctx: click.Context,
    input_path: Path | None,
    collections: tuple[Path, ...],
    ez_tools_dir: Path | None,
    work_dir: Path | None,
    max_collection_gb: float,
    output_path: Path,
    case_name: str,
    analyst: str,
    organization: str,
    case_number: str | None,
    evidence_source: str | None,
    evidence_root: str | None,
    collection_date: str | None,
    sample: bool,
    anonymize: bool,
    host_label: str | None,
    triage_file: Path | None,
    final: bool,
    language: str,
    detections_config: Path,
    sigma_dir: Path,
    ioc_file: Path | None,
    export_timeline_path: Path | None,
    **legal,
) -> None:
    """Parse forensic artifacts into a timeline and summarize them."""
    # Imported lazily so `--help` stays fast and does not pull in pandas.
    from .parsers import parse_artifact

    if input_path is None and not collections:
        console.print(
            "[red]Nothing to analyze: pass --input (CSV file/dir) and/or "
            "--collection (collector zip/folder).[/red]"
        )
        ctx.exit(1)
    if len(collections) > 1 and host_label:
        console.print(
            "[red]--host is ambiguous with multiple --collection inputs: each "
            "collection derives its own host label. Drop --host, or run per "
            "collection.[/red]"
        )
        ctx.exit(1)

    csv_files = _collect_csv_files(input_path) if input_path else []
    if input_path and not csv_files:
        console.print(f"[red]No CSV files found at[/red] {input_path}")
        ctx.exit(1)

    # (csv path, host label to back-fill on host-less events from that source).
    parse_jobs: list[tuple[Path, str | None]] = [(f, None) for f in csv_files]
    evidence_paths: list[Path] = list(csv_files)
    collection_meta: list[dict] = []
    converter_names: set[str] = set()
    if collections:
        from . import workflow
        from .collection import CollectionError, convert_collection, prepare_collection
        from .detections.engine import DetectionConfig

        # tools.ez_tools_dir in the (bundled or explicit) detection config is the
        # fallback for --ez-tools-dir; the PATH is searched last.
        effective_ez_dir = ez_tools_dir
        if effective_ez_dir is None:
            config_ez_dir = DetectionConfig.from_yaml(
                workflow.resolve_detections_config(detections_config)).ez_tools_dir
            if config_ez_dir:
                effective_ez_dir = Path(config_ez_dir)
        resolved_work = work_dir or output_path.parent / f"{output_path.stem}_work"
        max_bytes = int(max_collection_gb * 1024**3)
        used_labels: set[str] = set()  # same-basename sources must not share a work dir
        try:
            for source in collections:
                with console.status(f"[bold]Koleksiyon açılıyor: {source.name}..."):
                    col = prepare_collection(
                        source,
                        work_dir=resolved_work,
                        host_override=host_label if len(collections) == 1 else None,
                        max_bytes=max_bytes,
                        used_labels=used_labels,
                    )
                console.print(
                    f"[cyan]Koleksiyon: {col.source.name} → {col.layout}, "
                    f"host={col.host or 'belirlenemedi'} — {len(col.evtx)} EVTX, "
                    f"{len(col.prefetch)} Prefetch, {len(col.amcache)} Amcache. "
                    f"Dönüştürülüyor (EZ tools)...[/cyan]"
                )
                # NOT wrapped in a status spinner: the converters stream their own
                # output to the console (EvtxECmd crashes if stdout is captured).
                csvs, tool_versions = convert_collection(
                    col,
                    ez_tools_dir=effective_ez_dir,
                    out_dir=resolved_work / col.label / "csv",
                )
                parse_jobs += [(p, col.host) for p in csvs]
                if col.source.is_file():
                    evidence_paths.append(col.source)
                evidence_paths += col.artifact_paths
                converter_names |= {name.removesuffix(".exe") for name in tool_versions}
                collection_meta.append(
                    {
                        "name": col.source.name,
                        "layout": col.layout,
                        "host": col.host,
                        "host_origin": col.host_origin,
                        "tool": col.tool_info,
                        "converters": ", ".join(
                            f"{name.removesuffix('.exe')} {version}"
                            for name, version in sorted(tool_versions.items())
                        ),
                        "n_evtx": len(col.evtx),
                        "n_prefetch": len(col.prefetch),
                        "n_amcache": len(col.amcache),
                    }
                )
                console.print(
                    f"[cyan]Koleksiyon dönüştürüldü: "
                    f"{sum(p.suffix.lower() == '.csv' for p in csvs)} CSV üretildi"
                    + (f", {n_native} olay günlüğü doğrudan okunacak (EvtxECmd yok)"
                       if (n_native := sum(p.suffix.lower() == ".evtx" for p in csvs))
                       else "") + ".[/cyan]"
                )
        except CollectionError as exc:
            console.print(f"[red]Koleksiyon hatası:[/red] {exc}")
            ctx.exit(1)

    logger.info("Found %d CSV file(s) to parse", len(parse_jobs))
    case = Case(case_name=case_name, analyst=analyst, organization=organization)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Olaylar ayrıştırılıyor (parsing)", total=len(parse_jobs))
        for csv_file, job_host in parse_jobs:
            n_before = len(case.events)
            try:
                for event in parse_artifact(csv_file, lang=language):
                    case.add_event(event)
            except Exception as exc:  # noqa: BLE001 - one bad file should not abort the run
                logger.error("Failed to parse %s: %s", csv_file, exc)
            # Attribute this collection's host-less events (Prefetch/Amcache) to
            # the machine the collection came from — per collection, not global.
            if job_host:
                from .workflow import attribute_hostless_events

                attribute_hostless_events(case.events[n_before:], job_host)
            progress.advance(task)

    if anonymize:
        from .anonymize import anonymize_events

        mapping = anonymize_events(case.events)
        console.print(
            f"[cyan]Anonymized {len(mapping)} human account name(s) before analysis.[/cyan]"
        )

    # Attribute host-less artifacts (Prefetch/Amcache/MFT/web logs) to the collection
    # host, then unify host spellings across sources (shared workflow primitive).
    from .workflow import attribute_hostless_events

    n_attributed = attribute_hostless_events(case.events, host_label)
    if n_attributed:
        console.print(
            f"[cyan]{n_attributed} host-less event(s) attributed to '{host_label}'.[/cyan]"
        )

    case.sort_events()
    date_range = case.compute_date_range()

    console.print(
        Panel.fit(
            f"[bold]{_APP_NAME}[/bold]\n"
            f"Case: {case.case_name}\n"
            f"Analyst: {case.analyst}  |  Org: {case.organization}\n"
            f"Files parsed: {len(parse_jobs)}\n"
            f"Total events: {len(case.events)}\n"
            f"Time range (UTC): {_format_range(date_range)}",
            title=f"[bold]{_APP_NAME}[/bold]: analyze",
            border_style="cyan",
        )
    )

    if not case.events:
        console.print("[yellow]No events parsed.[/yellow]")
        return

    counts = Counter(event.severity for event in case.events)
    total = len(case.events)
    table = Table(title="Severity distribution")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    table.add_column("%", justify="right")
    for severity in sorted(Severity, reverse=True):
        count = counts.get(severity, 0)
        if count == 0:
            continue
        style = _SEVERITY_STYLE.get(severity, "")
        table.add_row(
            f"[{style}]{severity}[/{style}]",
            str(count),
            f"{count / total * 100:.1f}%",
        )
    table.add_section()
    table.add_row("[bold]Total[/bold]", f"[bold]{total}[/bold]", "100.0%")
    console.print(table)

    # Detect via the SAME shared primitive the GUI draft service uses. Unspecified
    # config/sigma resolve to the BUNDLED defaults (CWD-independent), so provenance
    # is always populated; an explicit path is used verbatim. The loaded Sigma
    # rule set drives both evaluation AND the report's provenance section.
    from . import workflow

    with console.status("[bold]Tespit kuralları çalıştırılıyor (detections)..."):
        outcome = workflow.run_detections(
            case.events, detections_config=detections_config, sigma_dir=sigma_dir,
            ioc_file=ioc_file, lang=language)
    findings = outcome.findings
    for finding in findings:
        case.add_finding(finding)

    # Analyst triage: record verdicts (confirmed/likely/needs_review/
    # false_positive/excluded) from the triage file, with an audit trail.
    if triage_file is not None:
        from .triage import apply_triage_file

        n_triaged, warnings = apply_triage_file(
            findings, triage_file, analyst=analyst, case=case
        )
        for warning in warnings:
            logger.warning("Triage: %s", warning)
        console.print(f"[cyan]Triage applied to {n_triaged} finding(s).[/cyan]")

    # Decide the report state. A FINAL report requires every genuine finding to
    # carry an analyst verdict; otherwise it can only be a (watermarked) draft.
    from .triage import resolve_report_state, unreviewed_genuine

    report_state = resolve_report_state(findings, requested_final=final)
    if final and report_state != "final":
        pending = unreviewed_genuine(findings)
        console.print(
            f"[red]--final reddedildi:[/red] {len(pending)} bulgu henüz analist "
            "incelemesinden geçmedi. Bir triage dosyasıyla (--triage-file) her gerçek "
            "bulguya bir karar (confirmed/likely/needs_review/false_positive/excluded) "
            "verin, sonra --final ile final raporu üretin. Taslak rapor için --final'i kaldırın."
        )
        ctx.exit(2)

    _print_findings(findings)

    # Optional timeline export for external tools (Timeline Explorer, jq, SIEM).
    if export_timeline_path is not None:
        from .export import export_timeline

        exported = export_timeline(case.events, export_timeline_path)
        console.print(f"[bold green]Timeline exported:[/bold green] {exported}")

    pro_ok, pro_message = pro_status()
    if not pro_ok:
        report_path, extra_outputs = _free_report(
            case, output_path, language=language, state=report_state, legal=legal,
            pro_message=pro_message)
        _audit(case, report_state, report_path, extra_outputs, evidence_paths,
               outcome.config_digest)
        return

    # Generate the DOCX incident-response report. Sigma provenance + config digest
    # come from the shared detection outcome (single source, no drift).
    from .report.docx_report import generate_report

    sigma_info = workflow.build_sigma_info(outcome.sigma_ruleset, language)
    # Collection mode fills the evidence-source default from what was actually
    # processed; an explicit --evidence-source always wins.
    if collection_meta and not evidence_source:
        evidence_source = ", ".join(
            f"{meta['name']} ({'Velociraptor' if meta['layout'] == 'velociraptor' else 'KAPE'})"
            for meta in collection_meta
        )
    with console.status("[bold]Rapor oluşturuluyor (report)..."):
        report_path = generate_report(
            case,
            output_path,
            language=language,
            source_files=[job_csv.name for job_csv, _ in parse_jobs],
            case_number=case_number,
            evidence_source=evidence_source,
            collection_date=collection_date,
            input_paths=evidence_paths,
            sample=sample,
            sigma_info=sigma_info,
            state=report_state,
            config_digest=outcome.config_digest,
            evidence_root=evidence_root,
            # Only the converters THIS run executed are named as tools used, and
            # only when every input came from a collection: --input CSVs were
            # produced by tools this run cannot attest to.
            tools=sorted(converter_names) if input_path is None else None,
            collections=collection_meta or None,
        )
    state_note = "FİNAL" if report_state == "final" else "TASLAK (analist incelemesi gerekli)"
    console.print(f"[bold green]Rapor oluşturuldu ({state_note}):[/bold green] {report_path}")
    extra_outputs = _write_legal_docs(ctx, case, Path(report_path), legal,
                                      input_paths=evidence_paths,
                                      config_digest=outcome.config_digest)

    # Best effort: refresh TOC/figure/table fields via Word COM so the document
    # opens with correct numbers (the F9 hint is removed on success). Without
    # Word/COM the updateFields-on-open behavior stays in place.
    with console.status("[bold]Alanlar güncelleniyor (Word)..."):
        if _update_fields_with_word(report_path):
            console.print("[green]TOC/şekil/tablo alanları Word ile güncellendi.[/green]")
            # Word re-stamps the last-author with the OS user on save; re-scrub the
            # metadata directly (python-docx never re-stamps) so no personal name
            # survives in the final on-disk document.
            _scrub_metadata_after_word(report_path)
        else:
            console.print(
                "[yellow]Word COM kullanılamadı; alanlar belge açılırken güncellenecek.[/yellow]"
            )
    extra_outputs += _pdf_copy(legal, Path(report_path))
    _audit(case, report_state, Path(report_path), extra_outputs, evidence_paths,
           outcome.config_digest)


def _pdf_copy(legal: dict, report_path: Path) -> list[Path]:
    """The ``--pdf`` copy (after the Word field refresh, so the PDF has page numbers)."""
    if not legal.get("pdf"):
        return []
    from .report.pdf_export import export_pdf

    pdf = export_pdf(report_path)
    if pdf is None:
        console.print("[yellow]PDF üretilemedi: Microsoft Word bulunamadı veya dönüştürme "
                      "başarısız oldu (DOCX rapor hazır).[/yellow]")
        return []
    console.print(f"[bold green]PDF kopyası:[/bold green] {pdf}")
    return [pdf]


def _free_report(case: Case, output_path: Path, *, language: str, state: str,
                 legal: dict, pro_message: str) -> tuple[Path, list[Path]]:
    """Free edition: Markdown findings report (+ the core SIEM export). Pro-only
    outputs that were asked for are named as skipped, never silently dropped."""
    from .md_report import generate_markdown_report

    console.print(f"[yellow]{pro_message}[/yellow]")
    path = generate_markdown_report(case, output_path, language=language, state=state)
    state_note = "FİNAL" if state == "final" else "TASLAK (analist incelemesi gerekli)"
    console.print(f"[bold green]Markdown rapor oluşturuldu ({state_note}):[/bold green] {path}")
    extra: list[Path] = []
    if legal.get("export_findings_path"):
        from .export import export_findings

        exported = export_findings(case.findings, legal["export_findings_path"],
                                   case_name=case.case_name)
        extra.append(Path(exported))
        console.print(f"[bold green]Bulgular SIEM için dışa aktarıldı:[/bold green] {exported}")
    skipped = [flag for key, flag in (("kvkk_draft", "--kvkk-draft"),
                                      ("incident_notification", "--incident-notification"),
                                      ("expert_report", "--expert-report"), ("pdf", "--pdf"))
               if legal.get(key)]
    if skipped:
        console.print(f"[yellow]Atlandı (Pro): {', '.join(skipped)}[/yellow]")
    return path, extra


def _audit(case: Case, state: str, report_path: Path, extra_outputs: list, inputs: list,
           config_digest: str | None) -> None:
    """Append this run to the output folder's hash-chained audit log."""
    from .audit import record_run

    log = record_run(report_path.parent, f"{state}_report", case_name=case.case_name,
                     inputs=[p for p in inputs if Path(p).is_file()],
                     outputs=[report_path, *extra_outputs], config_digest=config_digest,
                     extra={"events": len(case.events), "findings": len(case.findings)})
    if log:
        console.print(f"[dim]Denetim kaydı: {log}[/dim]")


def _detections_triage_report(
    ctx: click.Context, case: Case, output_path: Path, *,
    language: str, analyst: str, case_number: str | None,
    evidence_source: str | None, collection_date: str | None,
    input_paths: list, source_files: list[str], sample: bool,
    evidence_root: str | None, detections_config: Path | None, sigma_dir: Path | None,
    ioc_file: Path | None, triage_file: Path | None, final: bool,
    legal: dict | None = None, import_notes: list[str] | None = None,
) -> tuple[Path, str]:
    """Shared tail for a built case: detections -> triage -> draft/final gate ->
    DOCX report -> best-effort Word field refresh. Returns ``(path, state)``.

    Enforces the SAME final gate as ``analyze`` (``--final`` is refused with exit 2
    while any genuine finding is unreviewed), so an import can never bypass triage.
    """
    from . import workflow

    # Detect via the SAME shared primitive the GUI draft service uses (single
    # source of truth). Unspecified config/sigma resolve to the BUNDLED defaults.
    with console.status("[bold]Tespit kuralları çalıştırılıyor (detections)..."):
        outcome = workflow.run_detections(
            case.events, detections_config=detections_config, sigma_dir=sigma_dir,
            ioc_file=ioc_file, lang=language)
    findings = outcome.findings
    for finding in findings:
        case.add_finding(finding)

    if triage_file is not None:
        from .triage import apply_triage_file

        n_triaged, warnings = apply_triage_file(findings, triage_file, analyst=analyst, case=case)
        for warning in warnings:
            logger.warning("Triage: %s", warning)
        console.print(f"[cyan]Triage applied to {n_triaged} finding(s).[/cyan]")

    from .triage import resolve_report_state, unreviewed_genuine

    report_state = resolve_report_state(findings, requested_final=final)
    if final and report_state != "final":
        pending = unreviewed_genuine(findings)
        console.print(
            f"[red]--final reddedildi:[/red] {len(pending)} bulgu henüz analist "
            "incelemesinden geçmedi. Bir triage dosyasıyla (--triage-file) her gerçek "
            "bulguya bir karar (confirmed/likely/needs_review/false_positive/excluded) "
            "verin, sonra --final ile final raporu üretin. Taslak rapor için --final'i kaldırın."
        )
        ctx.exit(2)

    _print_findings(findings)

    pro_ok, pro_message = pro_status()
    if not pro_ok:
        report_path, extra_outputs = _free_report(
            case, output_path, language=language, state=report_state, legal=legal or {},
            pro_message=pro_message)
        _audit(case, report_state, report_path, extra_outputs, input_paths,
               outcome.config_digest)
        return report_path, report_state

    from .report.docx_report import generate_report

    with console.status("[bold]Rapor oluşturuluyor (report)..."):
        report_path = generate_report(
            case, output_path, language=language, source_files=source_files,
            case_number=case_number, evidence_source=evidence_source,
            collection_date=collection_date, input_paths=input_paths, sample=sample,
            sigma_info=workflow.build_sigma_info(outcome.sigma_ruleset, language),
            state=report_state, config_digest=outcome.config_digest,
            evidence_root=evidence_root, import_notes=import_notes or None)
    state_note = "FİNAL" if report_state == "final" else "TASLAK (analist incelemesi gerekli)"
    console.print(f"[bold green]Rapor oluşturuldu ({state_note}):[/bold green] {report_path}")
    extra_outputs = _write_legal_docs(ctx, case, Path(report_path), legal or {},
                                      input_paths=input_paths,
                                      config_digest=outcome.config_digest)

    with console.status("[bold]Alanlar güncelleniyor (Word)..."):
        if _update_fields_with_word(report_path):
            console.print("[green]TOC/şekil/tablo alanları Word ile güncellendi.[/green]")
            _scrub_metadata_after_word(report_path)
        else:
            console.print(
                "[yellow]Word COM kullanılamadı; alanlar belge açılırken güncellenecek.[/yellow]")
    extra_outputs += _pdf_copy(legal or {}, Path(report_path))
    _audit(case, report_state, report_path, extra_outputs, input_paths, outcome.config_digest)
    return report_path, report_state


def _safe_name(text: str) -> str:
    """Filesystem-safe token from a case id (keeps [A-Za-z0-9._-], else '_')."""
    import re

    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")
    return cleaned or "case"


@cli.command(name="hunt")
@click.option("--ioc", "ioc_file", required=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Indicator file: plain list, CSV, STIX 2.1 bundle or MISP export.")
@click.option("--cases", "cases_dir", required=True,
              type=click.Path(exists=True, file_okay=False, path_type=Path),
              help="Folder searched (recursively) for saved .dfircase files.")
@click.option("--out", "out_path", type=click.Path(dir_okay=False, path_type=Path),
              default=None, help="Also write the hits to .csv or .json.")
def hunt(ioc_file: Path, cases_dir: Path, out_path: Path | None) -> None:
    """Search earlier cases for indicators ("was this IP / hash seen before?")."""
    pro_ok, pro_message = pro_status()
    if not pro_ok:
        console.print(f"[yellow]{pro_message}[/yellow]")
        sys.exit(3)
    from rich.table import Table

    from .detections.ioc_match import load_iocs
    from .hunt import hunt_cases, write_hunt

    indicators = load_iocs(ioc_file)
    files = sorted(cases_dir.rglob("*.dfircase"))
    if not indicators or not files:
        console.print("[yellow]Gösterge veya vaka dosyası bulunamadı.[/yellow]")
        return
    result = hunt_cases(files, indicators)
    table = Table(title=f"IOC taraması — {result.cases_scanned} vaka, "
                        f"{result.events_scanned:,} olay".replace(",", "."))
    for column in ("IOC", "Tür", "Vaka", "Eşleşme", "Sistemler", "İlk", "Son"):
        table.add_column(column)
    for hit in result.hits:
        table.add_row(hit.ioc, hit.ioc_type, hit.case, str(hit.hits), ", ".join(hit.hosts[:4]),
                      hit.first_seen[:19], hit.last_seen[:19])
    console.print(table if result.hits else "[green]Göstergelerin hiçbiri vakalarda yok.[/green]")
    for name, error in result.errors:
        console.print(f"[red]Okunamadı:[/red] {name} — {error}")
    if out_path is not None:
        console.print(f"[bold green]Sonuçlar:[/bold green] {write_hunt(result, out_path)}")


@cli.command(name="activate")
@click.argument("license_key")
def activate(license_key: str) -> None:
    """Activate a DFIR Reporter Pro licence key (Gumroad)."""
    from .edition import activate as do_activate

    ok, message = do_activate(license_key)
    console.print(f"[{'green' if ok else 'red'}]{message}[/]")
    if not ok:
        sys.exit(1)


@cli.command(name="support-bundle")
@click.option("-o", "--output", "out_dir", type=click.Path(file_okay=False, path_type=Path),
              default=Path("."), show_default=True, help="Folder to write the zip into.")
def support_bundle(out_dir: Path) -> None:
    """Write a support zip (app logs + system info; no evidence) to send to support."""
    from .support import build_support_bundle

    path = build_support_bundle(out_dir)
    console.print(f"[bold green]Destek paketi:[/bold green] {path}")
    console.print("Göndermeden önce açıp okuyun: günlükler incelenen dosya adlarını içerebilir.")


@cli.command(name="verify-audit")
@click.argument("log_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--check-files", is_flag=True,
              help="Also re-hash recorded outputs that still exist (detects edited reports).")
def verify_audit(log_file: Path, check_files: bool) -> None:
    """Verify a dfir_audit_log.jsonl hash chain (exit 1 if it was altered)."""
    from .audit import verify_audit_log

    count, problems = verify_audit_log(log_file, check_files=check_files)
    if problems:
        for problem in problems:
            console.print(f"[red]{problem}[/red]")
        console.print(f"[bold red]Denetim kaydı BOZULMUŞ:[/bold red] {len(problems)} sorun, "
                      f"{count} kayıt.")
        raise SystemExit(1)
    console.print(f"[bold green]Denetim kaydı sağlam:[/bold green] {count} kayıt, zincir kesintisiz.")


@cli.command(name="import-kape")
@click.argument("folder", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--case-id", "case_id", required=True, help="Case identifier (e.g. CASE-001).")
@click.option(
    "--output", "-o", "output_dir",
    type=click.Path(file_okay=False, path_type=Path), default=Path("output"),
    show_default=True, help="Output FOLDER for the manifest and the report.")
@click.option("--analyst", default="Unknown", show_default=True, help="Analyst name.")
@click.option("--org", "--organization", "organization", default="Unknown", show_default=True,
              help="Organization name.")
@click.option("--case-number", "case_number", default=None,
              help="Formal case number (defaults to the case id).")
@click.option("--evidence-root", "evidence_root", default=None,
              help="Root the manifest's relative paths are computed against "
                   "(defaults to FOLDER). Only its basename is stored, never the full path.")
@click.option("--host", "host_label", default=None,
              help="Host label for artifacts that carry no hostname (Prefetch/Amcache/MFT).")
@click.option("--host-map", "host_map", multiple=True, metavar="SUBFOLDER=HOST",
              callback=lambda _ctx, _param, value: _parse_host_map(value),
              help="Attribute host-less artifacts under SUBFOLDER (relative to FOLDER) to "
                   "HOST. Repeatable, for a folder holding several machines' output.")
@click.option("--host-from-folder", "host_from_folder", is_flag=True, default=False,
              help="Attribute host-less artifacts to the name of the top-level sub-folder "
                   "they sit in (e.g. WS01/Prefetch/... -> WS01). --host-map wins.")
@click.option("--triage-file", "triage_file",
              type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="Analyst triage decisions (see 'analyze --triage-file').")
@click.option("--final", "final", is_flag=True, default=False,
              help="Produce a FINAL report (requires every genuine finding triaged; "
                   "refused otherwise). Without it the report is a watermarked DRAFT.")
@click.option("--language", "--lang", "-l", type=click.Choice(["tr", "en"]), default="tr",
              show_default=True, help="Report language.")
@click.option("--sample", "sample", is_flag=True, default=False,
              help="Mark the report as a SAMPLE/demo.")
@click.option("--anonymize", "anonymize", is_flag=True, default=False,
              help="Replace human account names with placeholders before analysis.")
@click.option("--detections-config", "detections_config",
              type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="Detection thresholds YAML (defaults to the BUNDLED config; an "
                   "explicit path must exist and be a file, else the run is refused).")
@click.option("--sigma-dir", "sigma_dir",
              type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Directory of Sigma .yml rules (defaults to the BUNDLED ruleset; an "
                   "explicit path must be an existing directory; an empty one means none).")
@click.option("--ioc-file", "ioc_file", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None, help="Plain-text IOC list to match against the timeline.")
@_legal_options
@click.pass_context
def import_kape(
    ctx: click.Context, folder: Path, case_id: str, output_dir: Path, analyst: str,
    organization: str, case_number: str | None, evidence_root: str | None,
    host_label: str | None, host_map: dict[str, str], host_from_folder: bool,
    triage_file: Path | None, final: bool, language: str,
    sample: bool, anonymize: bool, detections_config: Path | None, sigma_dir: Path | None,
    ioc_file: Path | None, **legal,
) -> None:
    """Auto-discover a KAPE / Eric Zimmerman OUTPUT folder and import it.

    Recursively scans FOLDER for previously produced EvtxECmd, MFTECmd, PECmd and
    AmcacheParser CSV/JSON output, routes each file to the right parser, writes a
    deterministic case_manifest.json, and produces the incident report. This
    command does NOT run KAPE or the EZ tools — it only imports their output.
    """
    from datetime import datetime, timezone

    from . import workflow

    ev_root = evidence_root or str(folder)
    with console.status("[bold]Klasör taranıyor (discovery + import)..."):
        # output_dir is excluded from discovery so a re-run over an evidence tree
        # that CONTAINS the output folder stays deterministic (own manifest/report
        # are never re-ingested). Same shared import primitive as the GUI service.
        result = workflow.import_evidence(folder, case_id=case_id, evidence_root=ev_root,
                                          lang=language, output_dir=output_dir,
                                          host_map=host_map,
                                          host_from_folder=host_from_folder)

    generated_at = datetime.now(timezone.utc)
    manifest_path = workflow.write_case_manifest(
        result, output_dir, created_at=generated_at.isoformat(timespec="seconds"))

    if anonymize and result.events:
        from .anonymize import anonymize_events

        mapping = anonymize_events(result.events)
        console.print(f"[cyan]Anonymized {len(mapping)} human account name(s).[/cyan]")

    n_attributed = workflow.attribute_hostless_events(result.events, host_label)
    if n_attributed:
        console.print(
            f"[cyan]{n_attributed} host-less event(s) attributed to '{host_label}'.[/cyan]")

    case = workflow.build_case(result, case_id=case_id, analyst=analyst,
                               organization=organization)

    _print_import_summary(result, manifest_path)

    from .service import import_notes as service_import_notes

    if not result.events:
        console.print("[yellow]No events normalized; wrote manifest only (no report).[/yellow]")
        return

    report_path = output_dir / f"{_safe_name(case_id)}_{'final' if final else 'draft'}.docx"
    report_path, report_state = _detections_triage_report(
        ctx, case, report_path, language=language, analyst=analyst,
        case_number=case_number or case_id, evidence_source=None, collection_date=None,
        input_paths=[s.source_path for s in result.imported if s.source_path],
        source_files=[s.filename for s in result.imported], sample=sample,
        evidence_root=ev_root, detections_config=detections_config, sigma_dir=sigma_dir,
        ioc_file=ioc_file, triage_file=triage_file, final=final, legal=legal,
        # The report names what was not (fully) read, as the console just did.
        import_notes=service_import_notes(result, language))

    console.print(
        Panel.fit(
            f"[bold]Oluşturulan çıktılar[/bold]\n"
            f"Manifest : {manifest_path}\n"
            f"Rapor    : {report_path}",
            border_style="green"))


def _print_import_summary(result, manifest_path: Path) -> None:
    """Render the required import summary (files, per-type counts, dup/unrec/errors)."""
    from .ingest import produced_nothing

    by_type = result.by_type()
    tool_of = {"evtx": "EvtxECmd", "mft": "MFTECmd", "prefetch": "PECmd", "amcache": "Amcache"}

    table = Table(title="KAPE/EZ Import Summary")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Taranan dosya (scanned)", str(len(result.sources)))
    table.add_row("Tanınan kaynak (recognized)", str(len(result.imported)))
    for key in ("evtx", "mft", "prefetch", "amcache"):
        t = by_type.get(key, {})
        files = t.get("files", 0)
        rows = t.get("total_rows", 0)
        recs = t.get("normalized_records", 0)
        table.add_row(f"{tool_of[key]} (dosya/satır→kayıt)", f"{files} / {rows} → {recs}")
    table.add_row("Duplicate dosya", str(len(result.duplicates)))
    table.add_row("Tanınmayan dosya (unrecognized)", str(len(result.unrecognized)))
    table.add_row("Hatalı dosya (errored)", str(len(result.errored)))
    table.add_row("Atlanan/hatalı satır (skipped rows)", str(result.skipped_rows_total()))
    table.add_row("Normalize kayıt (total records)", str(len(result.events)))
    table.add_row("Manifest", str(manifest_path))
    console.print(table)

    for s in result.duplicates:
        console.print(f"[dim]duplicate:[/dim] {s.relative_path} == {s.duplicate_of}")
    from .ingest import is_companion_output

    for s in result.unrecognized:
        note = " [dim](yan çıktı, kullanılmaz)[/dim]" if is_companion_output(s.filename) else ""
        console.print(f"[yellow]unrecognized:[/yellow] {s.relative_path}{note}")
    for s in result.errored:
        console.print(f"[red]error:[/red] {s.relative_path} — {'; '.join(s.error_reasons)}")
    for s in result.imported:
        if s.malformed_lines:
            console.print(f"[yellow]bozuk kayıt (malformed):[/yellow] {s.relative_path} — "
                          f"{s.malformed_lines} kayıt okunamadı, atlandı")
        if produced_nothing(s):
            console.print(f"[yellow]olay üretmedi:[/yellow] {s.relative_path} — {s.tool} olarak "
                          f"tanındı ama {s.total_rows} satırın hiçbiri olay üretmedi; dosyanın "
                          f"o aracın çıktısı olduğunu kontrol edin")


def _scrub_metadata_after_word(path: Path) -> None:
    """Re-scrub the DOCX core properties after the Word-COM refresh.

    Word stamps ``lastModifiedBy`` with the logged-in OS user when it saves;
    python-docx writes ``core.xml`` directly and never re-stamps, so re-opening
    and rewriting the author/last-author (to the product string) guarantees the
    final on-disk file leaks no personal name. Best effort — a failure here never
    aborts the run (the field refresh already succeeded)."""
    import time

    from docx import Document

    product = f"DFIR Reporter v{__version__}"
    # Word may still hold the file for a moment after COM Quit; retry briefly so
    # the scrub is not lost to a transient lock (observed on back-to-back runs).
    for attempt in range(5):
        try:
            document = Document(str(path))
            document.core_properties.author = product
            document.core_properties.last_modified_by = product
            document.save(str(path))
            return
        except Exception as exc:  # noqa: BLE001 - metadata scrub is best-effort
            if attempt == 4:
                logger.warning("Post-Word metadata scrub failed after retries (%s).", exc)
            else:
                time.sleep(0.4)


def _apply_triage(findings: list, triage_file: Path) -> int:
    """Backward-compatible shim over :func:`dfir_reporter.triage.apply_triage_file`.

    Returns the number of findings updated. New code should call the triage
    module directly (it also returns warnings and records an audit trail).
    """
    from .triage import apply_triage_file

    n_updated, warnings = apply_triage_file(findings, triage_file)
    for warning in warnings:
        logger.warning("Triage: %s", warning)
    return n_updated


def _update_fields_with_word(path: Path) -> bool:
    """Update TOC/figure/table fields via Word COM and drop the F9 hint notes.

    Returns ``True`` on success. Silently returns ``False`` when Word/COM is
    unavailable (non-Windows, no Office, headless failure) — in that case the
    document keeps its ``updateFields`` behavior and the F9 hint stays valid.
    """
    if sys.platform != "win32":
        return False
    # Double single quotes so a path containing an apostrophe (e.g. "O'Neil.docx")
    # cannot break out of the PowerShell single-quoted string / inject commands.
    safe_path = str(path.resolve()).replace("'", "''")
    prod = f"DFIR Reporter v{__version__}"
    script = (
        "$ErrorActionPreference='Stop';"
        "$w=New-Object -ComObject Word.Application;$w.Visible=$false;$w.DisplayAlerts=0;"
        # Word stamps 'Last author' from Application.UserName on save — set it to
        # the product string BEFORE saving so no personal/OS name leaks in.
        f"try{{$w.UserName='{prod}';$w.UserInitials='DFIR'}}catch{{}};"
        f"$d=$w.Documents.Open('{safe_path}');"
        # Delete the F9 hint paragraphs by their ASCII bookmark (encoding-safe;
        # never matches a hash paragraph that happens to contain 'F9'/'Word').
        "foreach($bm in @($d.Bookmarks)){"
        "if($bm.Name -like 'DFIR_F9_HINT*'){$bm.Range.Paragraphs.Item(1).Range.Delete()|Out-Null}};"
        # Update every field story (TOC, figure/table lists, SEQ, PAGE refs).
        "foreach($sr in $d.StoryRanges){$sr.Fields.Update()|Out-Null};"
        "foreach($t in $d.TablesOfContents){$t.Update()|Out-Null};"
        "foreach($t in $d.TablesOfFigures){$t.Update()|Out-Null};"
        # Also reset the stored Author (mirrors _scrub_document_metadata); the
        # Last-author is handled by the UserName set above (stamped on save).
        "try{$d.BuiltInDocumentProperties.Item('Author').Value=$w.UserName}catch{};"
        "$d.Saved=$false;$d.Save();$d.Close(0);$w.Quit();"
    )
    import subprocess

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=240,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        logger.warning("Word field update timed out; falling back to updateFields-on-open.")
        return False
    except Exception as exc:  # noqa: BLE001 - field refresh is best-effort, always fall back
        logger.debug("Word field update unavailable (%s); using updateFields fallback.", exc)
        return False


def _enable_utf8_output() -> None:
    """Make stdout/stderr UTF-8 so Turkish output works on legacy Windows consoles."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main() -> None:
    """Console-script entry point declared in ``pyproject.toml``."""
    _enable_utf8_output()
    cli()


if __name__ == "__main__":
    main()
