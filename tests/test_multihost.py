"""Tests for per-folder host attribution of host-less artifacts (multi-host cases)."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from dfir_reporter.cli import cli
from dfir_reporter.ingest import import_folder
from dfir_reporter.workflow import host_resolver

EVTX_CSV = (
    "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    "2026-02-03 09:00:00,4624,An account was successfully logged on,Security,WS01,\n"
)
PF_CSV = (
    "ExecutableName,RunCount,LastRun,FilesLoaded,SourceFilename,ParsingError\n"
    "EVIL.EXE,3,2026-02-03 09:05:00,,,False\n"
)
# Distinct bytes per machine (identical files would be de-duplicated by SHA-256).
PF2_CSV = PF_CSV.replace("EVIL.EXE,3", "EVIL.EXE,4")


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _hosts_by_artifact(result) -> dict[str, set]:
    out: dict[str, set] = {}
    for event in result.events:
        out.setdefault(event.source_artifact, set()).add(event.host)
    return out


def test_resolver_is_none_without_options() -> None:
    assert host_resolver() is None
    assert host_resolver({}) is None


def test_resolver_longest_prefix_wins_and_is_case_insensitive() -> None:
    resolve = host_resolver({"case": "A", "Case\\WS02": "B"})
    assert resolve("case/ws02/Prefetch/pf.csv") == "B"
    assert resolve("CASE/other/pf.csv") == "A"
    assert resolve("casefile.csv") is None  # a prefix must match a whole segment


def test_resolver_from_folder_uses_top_level_folder() -> None:
    resolve = host_resolver(from_folder=True)
    assert resolve("WS01/Prefetch/pf.csv") == "WS01"
    assert resolve("pf.csv") is None  # files at the root are left to --host


def test_import_attributes_each_machine_folder(tmp_path: Path) -> None:
    _write(tmp_path / "WS01" / "evtx.csv", EVTX_CSV)
    _write(tmp_path / "ws01" / "Prefetch" / "pf.csv", PF_CSV)
    _write(tmp_path / "WS02" / "Prefetch" / "pf.csv", PF2_CSV)
    result = import_folder(tmp_path, case_id="C1",
                           host_for=host_resolver(from_folder=True))
    hosts = _hosts_by_artifact(result)
    # "ws01" (typed folder name) adopts the spelling the evidence uses ("WS01").
    assert hosts["Prefetch"] == {"WS01", "WS02"}
    assert hosts["EventLog"] == {"WS01"}  # hosts carried by the data are untouched


def test_import_without_resolver_leaves_hostless_events(tmp_path: Path) -> None:
    _write(tmp_path / "WS02" / "pf.csv", PF_CSV)
    result = import_folder(tmp_path, case_id="C1")
    assert _hosts_by_artifact(result)["Prefetch"] == {None}


def test_cli_host_map_and_host_from_folder(tmp_path: Path, monkeypatch) -> None:
    from dfir_reporter import workflow

    seen: list = []
    real = workflow.import_evidence

    def spy(*args, **kwargs):
        result = real(*args, **kwargs)
        seen.append(result)
        return result

    monkeypatch.setattr(workflow, "import_evidence", spy)
    evidence = tmp_path / "evidence"
    _write(evidence / "srv" / "pf.csv", PF_CSV)
    _write(evidence / "WS02" / "pf.csv", PF2_CSV)
    sigma = tmp_path / "sigma"
    sigma.mkdir()
    result = CliRunner().invoke(cli, [
        "import-kape", str(evidence), "--case-id", "C1", "-o", str(tmp_path / "out"),
        "--sigma-dir", str(sigma), "--host-map", "srv=FILESERVER-01", "--host-from-folder",
    ])
    assert result.exit_code == 0, result.output
    assert _hosts_by_artifact(seen[0])["Prefetch"] == {"FILESERVER-01", "WS02"}


def test_cli_rejects_malformed_host_map(tmp_path: Path) -> None:
    (tmp_path / "e").mkdir()
    result = CliRunner().invoke(cli, [
        "import-kape", str(tmp_path / "e"), "--case-id", "C1", "-o", str(tmp_path / "o"),
        "--host-map", "no-equals-sign",
    ])
    assert result.exit_code != 0
    assert "SUBFOLDER=HOST" in result.output


def test_host_spellings_are_unified_case_insensitively() -> None:
    from datetime import datetime, timezone

    from dfir_reporter.models import TimelineEvent
    from dfir_reporter.workflow import attribute_hostless_events

    def ev(host):
        return TimelineEvent(timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                             source_artifact="X", host=host, event_type="x", description="d")

    events = [ev("web01"), ev("web01"), ev(None), ev("WS07"), ev("ws07")]
    assert attribute_hostless_events(events, "WEB01") == 1
    # "web01" carries 2 events vs 1 for "WEB01": the evidence's spelling wins;
    # WS07/ws07 tie -> upper case.
    assert [e.host for e in events] == ["web01", "web01", "web01", "WS07", "WS07"]
