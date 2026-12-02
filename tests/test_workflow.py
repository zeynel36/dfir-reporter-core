"""Shared workflow primitives (:mod:`dfir_reporter.workflow`).

The CLI and the GUI must run the SAME core code, not merely produce equal
results. ``test_cli_and_gui_share_workflow`` proves it with a spy: both the CLI
``import-kape`` and the GUI ``run_draft_analysis`` are shown to call the very same
``workflow.*`` functions. Plus a few direct unit tests of the primitives.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from dfir_reporter import workflow
from dfir_reporter.models import TimelineEvent

# A 1102 (Security-channel) log-clear yields a genuine finding.
_EVTX_FINDING = (
    "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    "2026-02-03 09:00:00,1102,The audit log was cleared,Security,WS01,\n"
)


def _fixture(tmp_path: Path) -> Path:
    src = tmp_path / "evidence"
    src.mkdir()
    (src / "evtx.csv").write_text(_EVTX_FINDING, encoding="utf-8")
    return src


def _empty_sigma(tmp_path: Path) -> Path:
    """An existing-but-empty Sigma dir = no external Sigma rules."""
    d = tmp_path / "empty_sigma"
    d.mkdir(exist_ok=True)
    return d


# --- direct unit tests of the primitives ----------------------------------- #
def test_attribute_hostless_events_only_fills_blanks() -> None:
    ts = datetime(2026, 2, 3, 9, 0, tzinfo=timezone.utc)
    events = [
        TimelineEvent(timestamp=ts, source_artifact="Prefetch", event_type="exec",
                      description="a"),
        TimelineEvent(timestamp=ts, source_artifact="EventLog", event_type="logon",
                      description="b", host="REAL"),
    ]
    attributed = workflow.attribute_hostless_events(events, "WS01")
    assert attributed == 1
    assert events[0].host == "WS01"
    assert events[1].host == "REAL"  # a real host is never overwritten
    assert workflow.attribute_hostless_events(events, "") == 0  # empty host is a no-op


def test_run_detections_reports_provenance(tmp_path: Path) -> None:
    from dfir_reporter.parsers import parse_artifact

    src = _fixture(tmp_path)
    empty_sigma = _empty_sigma(tmp_path)
    events = parse_artifact(src / "evtx.csv", lang="en")
    outcome = workflow.run_detections(events, sigma_dir=empty_sigma, lang="en")
    assert outcome.findings  # the 1102 log-clear fires
    assert outcome.config_digest is not None and len(outcome.config_digest) == 64
    assert outcome.detections_config_path == workflow.resolve_detections_config()
    assert outcome.sigma_dir == empty_sigma      # the (empty) override dir was used
    assert outcome.sigma_ruleset is None         # empty dir -> no external Sigma rules
    assert outcome.sigma_rules_loaded == 0


def test_run_detections_loads_bundled_sigma_by_default(tmp_path: Path) -> None:
    from dfir_reporter.parsers import parse_artifact

    src = _fixture(tmp_path)
    events = parse_artifact(src / "evtx.csv", lang="en")
    outcome = workflow.run_detections(events, lang="en")  # defaults -> bundled sigma
    assert outcome.sigma_rules_loaded >= 1
    assert outcome.sigma_dir is not None and outcome.sigma_dir.is_dir()


# --- the consistency contract: same functions, not just same results ------- #
def test_cli_and_gui_share_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = _fixture(tmp_path)
    no_sigma = _empty_sigma(tmp_path)
    calls: dict[str, list] = {"run_detections": [], "import_evidence": [], "build_case": []}

    real_rd, real_ie, real_bc = (
        workflow.run_detections, workflow.import_evidence, workflow.build_case)

    def spy_rd(events, **kw):
        calls["run_detections"].append(kw.get("lang"))
        return real_rd(events, **kw)

    def spy_ie(folder, **kw):
        calls["import_evidence"].append(str(folder))
        return real_ie(folder, **kw)

    def spy_bc(events_or_result, **kw):
        calls["build_case"].append(kw.get("case_id"))
        return real_bc(events_or_result, **kw)

    monkeypatch.setattr(workflow, "run_detections", spy_rd)
    monkeypatch.setattr(workflow, "import_evidence", spy_ie)
    monkeypatch.setattr(workflow, "build_case", spy_bc)

    # 1) GUI draft service.
    from dfir_reporter.service import AnalysisRequest, run_draft_analysis

    run_draft_analysis(AnalysisRequest(
        evidence_folder=str(src), case_id="C1", output_folder=str(tmp_path / "gui"),
        language="en"), sigma_dir=no_sigma)

    # 2) CLI import-kape over the same fixture (Word refresh disabled for speed).
    from click.testing import CliRunner

    import dfir_reporter.cli as climod
    from dfir_reporter.cli import cli

    monkeypatch.setattr(climod, "_update_fields_with_word", lambda _p: False)
    result = CliRunner().invoke(cli, [
        "import-kape", str(src), "--case-id", "C1", "--output", str(tmp_path / "cli"),
        "--lang", "en", "--sigma-dir", str(no_sigma)])
    assert result.exit_code == 0, result.output

    # Each shared primitive was invoked by BOTH paths — proving they call the same
    # code, not merely produce equal output.
    assert calls["run_detections"] == ["en", "en"]
    assert len(calls["import_evidence"]) == 2
    assert calls["build_case"] == ["C1", "C1"]


# --- explicit-override path validation (shared by CLI + service + direct) --- #
def test_run_detections_rejects_missing_detections_config(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Detection config not found"):
        workflow.run_detections([], detections_config=tmp_path / "nope.yaml", lang="en")


def test_run_detections_rejects_dir_as_detections_config(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Detection config not found"):
        workflow.run_detections([], detections_config=tmp_path, lang="en")  # a dir, not a file


def test_run_detections_rejects_missing_sigma_dir(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Sigma directory not found"):
        workflow.run_detections([], sigma_dir=tmp_path / "nope", lang="en")


def test_run_detections_rejects_file_as_sigma_dir(tmp_path: Path) -> None:
    afile = tmp_path / "afile"
    afile.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="Sigma directory not found"):
        workflow.run_detections([], sigma_dir=afile, lang="en")


def test_run_detections_accepts_empty_sigma_dir(tmp_path: Path) -> None:
    outcome = workflow.run_detections([], sigma_dir=_empty_sigma(tmp_path), lang="en")
    assert outcome.sigma_ruleset is None and outcome.sigma_rules_loaded == 0  # zero external


def test_service_rejects_bad_override_and_writes_nothing(tmp_path: Path) -> None:
    """A bad explicit override refuses the run before any manifest/report is written."""
    from dfir_reporter.service import AnalysisRequest, run_draft_analysis

    src = _fixture(tmp_path)
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="Sigma directory not found"):
        run_draft_analysis(AnalysisRequest(
            evidence_folder=str(src), case_id="C", output_folder=str(out)),
            sigma_dir=tmp_path / "does-not-exist")
    assert not out.exists()  # no manifest, no report

    with pytest.raises(ValueError, match="Detection config not found"):
        run_draft_analysis(AnalysisRequest(
            evidence_folder=str(src), case_id="C", output_folder=str(out)),
            detections_config=tmp_path / "missing.yaml")
    assert not out.exists()
