"""UI/Click/Rich-independent analysis primitives shared by the CLI and the GUI.

This is the SINGLE source of truth for the core pipeline steps — discover/import,
case assembly, detection, and report provenance — so the CLI (``analyze`` /
``import-kape``) and the GUI draft service run the SAME code and can never
diverge. Nothing here imports Qt, Click or Rich; every function takes plain
values and returns plain data, so it is equally callable from a console command
and from a background worker thread.

The consistency contract is verified two ways in the test-suite: a spy asserts
that both the CLI and the GUI service actually *call* these very functions
(``test_cli_and_gui_share_workflow``) — the primary proof that they cannot
diverge — and an equality check asserts the GUI service and CLI ``import-kape``
produce the same manifest summary, with the service's findings matching this
shared detection path (``test_gui_service_and_cli_are_consistent``).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .ingest import ImportResult, build_manifest, import_folder, write_manifest
from .models import Case
from .provenance import config_digest
from .resources import default_detections_config, default_sigma_dir


@dataclass
class DetectionOutcome:
    """Result of the shared detection stage, with the provenance actually used."""

    findings: list
    sigma_ruleset: object | None
    #: The detection-config file that was actually loaded (resolved path).
    detections_config_path: Path
    #: The Sigma directory actually evaluated, or ``None`` when none applied.
    sigma_dir: Path | None
    #: SHA-256 of ``detections_config_path`` (None only if it was truly absent).
    config_digest: str | None
    #: How many Sigma rules were evaluated (0 when no ruleset applied).
    sigma_rules_loaded: int = 0


# --------------------------------------------------------------------------- #
# 1) Discover + import
# --------------------------------------------------------------------------- #
def host_resolver(
    host_map: dict[str, str] | None = None, *, from_folder: bool = False,
) -> Callable[[str], str | None] | None:
    """Build a ``relative path -> host`` resolver for multi-host evidence folders.

    ``host_map`` maps a folder (relative to the scanned folder, any slash style,
    case-insensitive) to a host; the LONGEST matching folder wins. With
    ``from_folder`` a file inside a sub-folder that no mapping covers is
    attributed to that top-level sub-folder's name (``WS01/Prefetch/x.csv`` ->
    ``WS01``). Files directly in the scanned folder are left to ``--host``.
    Returns ``None`` when neither option is in use.
    """
    prefixes = sorted(
        ((k.replace("\\", "/").strip("/").lower(), v.strip())
         for k, v in (host_map or {}).items() if k.strip("/\\") and v.strip()),
        key=lambda kv: len(kv[0]), reverse=True,
    )
    if not prefixes and not from_folder:
        return None

    def resolve(rel_path: str) -> str | None:
        rel = rel_path.replace("\\", "/").strip("/")
        low = rel.lower()
        for prefix, host in prefixes:
            if low == prefix or low.startswith(prefix + "/"):
                return host
        if from_folder and "/" in rel:
            return rel.split("/", 1)[0]
        return None

    return resolve


def import_evidence(
    folder: str | Path, *, case_id: str, evidence_root: str | Path, lang: str,
    output_dir: str | Path, host_map: dict[str, str] | None = None,
    host_from_folder: bool = False, extra_files: list[Path] | None = None,
    on_file=None,
) -> ImportResult:
    """Auto-discover a KAPE/EZ output folder and import it to a normalized
    timeline (thin, faithful wrapper over :func:`ingest.import_folder`).
    ``host_map``/``host_from_folder`` attribute host-less artifacts per folder
    (see :func:`host_resolver`)."""
    return import_folder(Path(folder), case_id=case_id, evidence_root=evidence_root,
                         lang=lang, output_dir=Path(output_dir),
                         host_for=host_resolver(host_map, from_folder=host_from_folder),
                         extra_files=extra_files, on_file=on_file)


def write_case_manifest(result: ImportResult, output_dir: str | Path, *, created_at: str) -> Path:
    """Build and write the deterministic ``case_manifest.json``."""
    manifest = build_manifest(result, created_at=created_at)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    return write_manifest(manifest, out)


# --------------------------------------------------------------------------- #
# 2) Normalize / case assembly
# --------------------------------------------------------------------------- #
def attribute_hostless_events(events: list, host: str | None) -> int:
    """Label host-less events (Prefetch/Amcache/MFT) with ``host``; return the
    count attributed (0 when ``host`` is empty). Host spellings are then unified
    case-insensitively (see :func:`canonicalize_hosts`)."""
    attributed = 0
    if host:
        for event in events:
            if not event.host:
                event.host = host
                attributed += 1
    canonicalize_hosts(events)
    return attributed


def canonicalize_hosts(events: list) -> int:
    """Give each machine ONE spelling across all sources.

    Sources disagree on case — Windows logs say ``WS07``, an EDR export
    ``ws07``, a Linux syslog ``web01`` while the analyst typed ``--host WEB01`` —
    and host names are case-insensitive, so the same machine would otherwise
    appear as two hosts in counts, charts and findings. The spelling carried by
    the most events wins (ties: the upper-case form). Returns how many events
    were relabeled."""
    from collections import Counter

    counts: dict[str, Counter] = {}
    for event in events:
        if event.host:
            counts.setdefault(event.host.lower(), Counter())[event.host] += 1
    canonical = {
        key: sorted(spellings.items(), key=lambda kv: (-kv[1], kv[0] != kv[0].upper(), kv[0]))[0][0]
        for key, spellings in counts.items() if len(spellings) > 1
    }
    changed = 0
    for event in events:
        if event.host and (target := canonical.get(event.host.lower())) and event.host != target:
            event.host = target
            changed += 1
    return changed


def build_case(events_or_result, *, case_id: str, analyst: str = "Unknown",
               organization: str = "Unknown") -> Case:
    """Assemble the unified, sorted, date-ranged :class:`~dfir_reporter.models.Case`
    from parsed events (or an :class:`ImportResult`)."""
    events = events_or_result.events if hasattr(events_or_result, "events") else list(events_or_result)
    case = Case(case_name=case_id, analyst=analyst or "Unknown",
                organization=organization or "Unknown")
    case.events = list(events)
    canonicalize_hosts(case.events)
    case.sort_events()
    case.compute_date_range()
    return case


# --------------------------------------------------------------------------- #
# 3) Detection (with resolved provenance)
# --------------------------------------------------------------------------- #
def resolve_detections_config(detections_config: str | Path | None = None) -> Path:
    """The detection-config path to use: the bundled default when unspecified, else
    the explicit override — which MUST be an existing file. A caller-supplied path
    that is missing or not a file is a hard error (never a silent fall-back to
    built-in defaults), so a typo can't quietly drop the analyst's tuning."""
    if detections_config is None:
        return default_detections_config()
    path = Path(detections_config)
    if not path.is_file():
        raise ValueError(
            f"Detection config not found (or not a file): {path}. Pass an existing "
            "YAML file, or omit it to use the bundled default configuration.")
    return path


def resolve_sigma_dir(sigma_dir: str | Path | None = None) -> Path:
    """The Sigma directory to use: the bundled ruleset when unspecified, else the
    explicit override — which MUST be an existing directory (an empty one is valid
    and simply means no external Sigma rules). A caller-supplied path that is
    missing or not a directory is a hard error, never a silent skip."""
    if sigma_dir is None:
        return default_sigma_dir()
    path = Path(sigma_dir)
    if not path.is_dir():
        raise ValueError(
            f"Sigma directory not found (or not a directory): {path}. Pass an "
            "existing directory (an empty one means no external Sigma rules), or "
            "omit it to use the bundled ruleset.")
    return path


def run_detections(
    events: list, *, detections_config: str | Path | None = None,
    sigma_dir: str | Path | None = None, ioc_file: str | Path | None = None,
    lang: str = "tr", on_rule=None,
) -> DetectionOutcome:
    """Run every built-in + Sigma detection over ``events`` and return the findings
    together with the exact provenance used (config digest, Sigma count).

    Unspecified ``detections_config`` / ``sigma_dir`` resolve to the bundled
    defaults; an explicit path is used verbatim (a non-existent Sigma dir is
    skipped, mirroring the historical CLI behavior).
    """
    from .detections.engine import DetectionConfig, run_all_detections
    from .detections.sigma import load_sigma_ruleset

    # Both resolvers validate an explicit override and raise on a bad path, so the
    # returned paths are guaranteed to exist here.
    cfg_path = resolve_detections_config(detections_config)
    sig_dir = resolve_sigma_dir(sigma_dir)
    config = DetectionConfig.from_yaml(cfg_path)
    sigma_ruleset = load_sigma_ruleset(sig_dir)
    # An existing-but-empty directory (or one with only unloadable files) means
    # zero external Sigma rules — treat it as "no ruleset" so no spurious Sigma
    # provenance section is rendered.
    if not sigma_ruleset.rules and not sigma_ruleset.skipped:
        sigma_ruleset = None
    findings = run_all_detections(
        events, config, lang=lang, sigma_ruleset=sigma_ruleset, ioc_file=ioc_file,
        on_rule=on_rule)
    return DetectionOutcome(
        findings=findings, sigma_ruleset=sigma_ruleset,
        detections_config_path=cfg_path,
        sigma_dir=sig_dir,
        config_digest=config_digest(cfg_path),
        sigma_rules_loaded=len(sigma_ruleset.rules) if sigma_ruleset is not None else 0)


# --------------------------------------------------------------------------- #
# 4) Report provenance prep
# --------------------------------------------------------------------------- #
def build_sigma_info(sigma_ruleset, language: str) -> dict | None:
    """Assemble the report's Sigma provenance block (count, digest, per-rule
    inventory with evaluated/skipped status) from a loaded rule set."""
    if sigma_ruleset is None:
        return None
    from .labels import _LABELS

    labels = _LABELS.get(language, _LABELS["tr"])
    inventory = [
        {"file": r.source_file, "id": r.rule_id or "—", "level": r.level.upper(),
         "matches": r.match_count, "status": labels["sigma_status_evaluated"]}
        for r in sigma_ruleset.rules
    ]
    inventory += [
        {"file": name.split(" (")[0], "id": "—", "level": "—", "matches": 0,
         "status": labels["sigma_status_skipped"].format(reason=reason)}
        for name, reason in sigma_ruleset.skipped
    ]
    return {
        "count": len(sigma_ruleset.rules),
        "sha256": sigma_ruleset.sha256,
        "skipped": sigma_ruleset.skipped,
        "inventory": inventory,
    }
