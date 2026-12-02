"""Tests for the KAPE / Eric Zimmerman output-folder auto-discovery import.

Covers the required scenarios: single-tool and mixed folders, nested folders,
SHA-256 duplicates, unrecognized / corrupt / missing-column CSVs, UTF-8 BOM,
case-varied columns, absolute-path privacy, manifest schema + SHA-256,
determinism, backward compatibility of the direct-file import, and the
draft/final report gate driven through the CLI.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from dfir_reporter.cli import cli
from dfir_reporter.ingest import build_manifest, import_folder

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "sample_security.csv"


def _empty_sigma(tmp_path: Path) -> str:
    """An existing-but-empty Sigma dir = 'no external Sigma rules' (a non-existent
    path is now an explicit error, so tests use an empty real dir to opt out)."""
    d = tmp_path / "empty_sigma"
    d.mkdir(exist_ok=True)
    return str(d)

# --- Minimal, schema-valid synthetic tool CSVs ---------------------------- #
EVTX_CSV = (
    "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    "2026-02-03 09:00:00,4624,An account was successfully logged on,Security,WS01,\n"
)
# A 1102 (Security-channel) log-clear produces a genuine HIGH finding.
EVTX_FINDING_CSV = (
    "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    "2026-02-03 09:00:00,1102,The audit log was cleared,Security,WS01,\n"
)
MFT_CSV = (
    "EntryNumber,SequenceNumber,InUse,ParentPath,FileName,IsDirectory,"
    "Created0x10,LastModified0x10,LastAccess0x10,LastRecordChange0x10\n"
    "5,1,True,Users\\Public,evil.exe,False,2026-02-03 09:00:00,"
    "2026-02-03 09:00:00,2026-02-03 09:00:00,2026-02-03 09:00:00\n"
)
PF_CSV = (
    "ExecutableName,RunCount,LastRun,FilesLoaded,SourceFilename,ParsingError\n"
    "EVIL.EXE,3,2026-02-03 09:05:00,,,False\n"
)
AMC_CSV = (
    "FullPath,Name,SHA1,ProgramId,FileKeyLastWriteTimestamp\n"
    "C:\\Users\\Public\\evil.exe,evil.exe,"
    "da39a3ee5e6b4b0d3255bfef95601890afd80709,0001,2026-02-03 09:10:00\n"
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _rel(result) -> dict[str, str]:
    return {s.relative_path: s.status for s in result.sources}


# 1) Only EvtxECmd ---------------------------------------------------------- #
def test_only_evtx_folder(tmp_path: Path) -> None:
    _write(tmp_path / "evtx.csv", EVTX_CSV)
    r = import_folder(tmp_path, case_id="C1")
    assert [s.source_type for s in r.imported] == ["evtx"]
    assert len(r.events) == 1
    assert not r.unrecognized and not r.errored and not r.duplicates


# 2) Mixed EvtxECmd + MFTECmd + PECmd + Amcache ---------------------------- #
def test_mixed_folder(tmp_path: Path) -> None:
    _write(tmp_path / "EventLogs" / "evtx.csv", EVTX_CSV)
    _write(tmp_path / "FileSystem" / "mft.csv", MFT_CSV)
    _write(tmp_path / "Prefetch" / "pf.csv", PF_CSV)
    _write(tmp_path / "ProgramExecution" / "amcache.csv", AMC_CSV)
    r = import_folder(tmp_path, case_id="C1")
    assert {s.source_type for s in r.imported} == {"evtx", "mft", "prefetch", "amcache"}
    assert len(r.events) == 4
    assert set(r.by_type()) == {"evtx", "mft", "prefetch", "amcache"}


# 3) Nested KAPE folders ---------------------------------------------------- #
def test_nested_folders(tmp_path: Path) -> None:
    _write(tmp_path / "KAPE" / "2026" / "EventLogs" / "evtx.csv", EVTX_CSV)
    _write(tmp_path / "KAPE" / "2026" / "a" / "b" / "c" / "mft.csv", MFT_CSV)
    r = import_folder(tmp_path, case_id="C1")
    assert {s.source_type for s in r.imported} == {"evtx", "mft"}
    rels = {s.relative_path for s in r.imported}
    assert "KAPE/2026/EventLogs/evtx.csv" in rels           # POSIX-separated
    assert "KAPE/2026/a/b/c/mft.csv" in rels


# 4) Duplicate copy (same SHA-256) ----------------------------------------- #
def test_duplicate_copy(tmp_path: Path) -> None:
    _write(tmp_path / "a.csv", EVTX_CSV)
    _write(tmp_path / "b.csv", EVTX_CSV)  # identical bytes
    r = import_folder(tmp_path, case_id="C1")
    assert len(r.imported) == 1
    assert len(r.duplicates) == 1
    assert r.duplicates[0].duplicate_of == "a.csv"   # first in sorted order
    assert r.duplicates[0].source_type == "evtx"     # carries the original's type
    assert len(r.events) == 1                        # processed exactly once


# 5) Unrecognized CSV (kept, not an error) --------------------------------- #
def test_unrecognized_csv(tmp_path: Path) -> None:
    _write(tmp_path / "notes.csv", "foo,bar\n1,2\n")
    r = import_folder(tmp_path, case_id="C1")
    assert len(r.unrecognized) == 1
    assert not r.errored           # unrecognized is NOT counted as an error
    assert len(r.events) == 0


# 6) Corrupt/erroring file must not abort the whole case ------------------- #
def test_erroring_file_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "good.csv", EVTX_CSV)
    _write(tmp_path / "boom.csv", MFT_CSV)  # recognized as MFT
    import dfir_reporter.ingest as ing

    def boom(*_a, **_k):
        raise ValueError("simulated corrupt MFT")

    monkeypatch.setattr(ing, "parse_mftecmd_csv", boom)
    r = import_folder(tmp_path, case_id="C1")
    assert any(s.status == "imported" and s.source_type == "evtx" for s in r.sources)
    err = next(s for s in r.sources if s.relative_path == "boom.csv")
    assert err.status == "error"
    assert any("simulated corrupt MFT" in reason for reason in err.error_reasons)
    assert len(r.events) == 1      # the good file's event survived


def test_malformed_rows_skipped_not_fatal(tmp_path: Path) -> None:
    # Recognized as EvtxECmd (header ok) but the data rows are unparseable.
    _write(tmp_path / "evtx.csv", "TimeCreated,EventId\nnot-a-date,not-a-number\n,\n")
    r = import_folder(tmp_path, case_id="C1")
    src = r.sources[0]
    assert src.status == "imported" and src.source_type == "evtx"
    assert src.normalized_records == 0 and src.skipped_rows >= 1  # skipped, no crash


# 7) Missing required column ----------------------------------------------- #
def test_missing_required_column_is_unrecognized(tmp_path: Path) -> None:
    _write(tmp_path / "partial.csv", "TimeCreated,Something\n2026-02-03 09:00:00,x\n")
    r = import_folder(tmp_path, case_id="C1")
    assert len(r.unrecognized) == 1 and len(r.events) == 0


def test_missing_optional_columns_still_imports(tmp_path: Path) -> None:
    # Only the required detection columns present; optional ones absent.
    _write(tmp_path / "evtx.csv", "TimeCreated,EventId\n2026-02-03 09:00:00,4624\n")
    r = import_folder(tmp_path, case_id="C1")
    assert r.imported and r.imported[0].source_type == "evtx" and len(r.events) == 1


# 8) UTF-8 BOM -------------------------------------------------------------- #
def test_utf8_bom(tmp_path: Path) -> None:
    path = tmp_path / "evtx.csv"
    path.write_bytes(b"\xef\xbb\xbf" + EVTX_CSV.encode("utf-8"))
    r = import_folder(tmp_path, case_id="C1")
    assert r.imported and r.imported[0].source_type == "evtx" and len(r.events) == 1


# 9) Case-varied column names ---------------------------------------------- #
def test_case_varied_columns(tmp_path: Path) -> None:
    _write(tmp_path / "evtx.csv",
           "timecreated,EVENTID,MapDescription\n2026-02-03 09:00:00,4624,logon\n")
    r = import_folder(tmp_path, case_id="C1")
    assert r.imported and r.imported[0].source_type == "evtx"
    assert len(r.events) == 1 and r.events[0].event_id == 4624


# 10) Absolute-path privacy ------------------------------------------------- #
def test_no_absolute_paths_in_manifest(tmp_path: Path) -> None:
    _write(tmp_path / "deep" / "sub" / "evtx.csv", EVTX_CSV)
    man = build_manifest(import_folder(tmp_path, case_id="C1"), created_at="X")
    blob = json.dumps(man)
    assert str(tmp_path) not in blob
    root_name = man["evidence_root_name"]
    assert "/" not in root_name and "\\" not in root_name
    for s in man["sources"]:
        assert not Path(s["relative_path"]).is_absolute()
        assert ":" not in s["relative_path"]  # no Windows drive letter


# 11) Manifest schema + SHA-256 -------------------------------------------- #
def test_manifest_schema_and_sha256(tmp_path: Path) -> None:
    evtx = _write(tmp_path / "evtx.csv", EVTX_CSV)
    man = build_manifest(import_folder(tmp_path, case_id="CASE-9"), created_at="X")
    for key in ("schema_version", "case_id", "created_at", "application_name",
                "application_version", "evidence_root_name", "timezone", "summary", "sources"):
        assert key in man
    assert man["schema_version"] == "1.0" and man["case_id"] == "CASE-9"
    src = man["sources"][0]
    for key in ("relative_path", "filename", "sha256", "size_bytes", "status", "source_type",
                "tool", "tool_version", "format", "timezone", "importer", "importer_version",
                "total_rows", "ok_rows", "skipped_rows", "malformed_lines",
                "normalized_records", "error_reasons", "duplicate", "duplicate_of"):
        assert key in src, key
    assert src["sha256"] == hashlib.sha256(evtx.read_bytes()).hexdigest()
    assert len(src["sha256"]) == 64
    assert src["tool"] == "EvtxECmd" and src["tool_version"] == "unknown"  # never guessed


# 12) Determinism ----------------------------------------------------------- #
def test_determinism(tmp_path: Path) -> None:
    _write(tmp_path / "a" / "evtx.csv", EVTX_CSV)
    _write(tmp_path / "b" / "mft.csv", MFT_CSV)
    _write(tmp_path / "c" / "pf.csv", PF_CSV)
    _write(tmp_path / "dup.csv", EVTX_CSV)  # duplicate content of a/evtx.csv
    m1 = build_manifest(import_folder(tmp_path, case_id="C1"), created_at="T")
    m2 = build_manifest(import_folder(tmp_path, case_id="C1"), created_at="T")
    assert m1 == m2  # identical apart from the fixed created_at


# 13) Backward compatibility of the direct-file import --------------------- #
def test_direct_file_import_backward_compatible() -> None:
    from dfir_reporter.parsers import parse_artifact, parse_evtxecmd_csv

    direct = parse_evtxecmd_csv(SAMPLE)          # old positional signature
    dispatched = parse_artifact(SAMPLE)          # header auto-detection
    assert direct and len(dispatched) == len(direct)


# 14) Draft report produced after import (via CLI) ------------------------- #
def _no_word(monkeypatch: pytest.MonkeyPatch) -> None:
    import dfir_reporter.cli as climod

    monkeypatch.setattr(climod, "_update_fields_with_word", lambda _p: False)


def test_import_kape_produces_draft_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "src"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)
    _write(src / "notes.csv", "a,b\n1,2\n")          # not any tool's output
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "import-kape", str(src), "--case-id", "C1", "--output", str(out),
        "--lang", "en", "--sigma-dir", _empty_sigma(tmp_path)])
    assert result.exit_code == 0, result.output
    assert (out / "case_manifest.json").exists()
    assert (out / "C1_draft.docx").exists()
    # The console named the unrecognised file; so does the report's scope section.
    assert "unrecognized:" in result.output and "notes.csv" in result.output
    from docx import Document

    text = "\n".join(p.text for p in Document(str(out / "C1_draft.docx")).paragraphs)
    assert "Evidence Import Notes" in text and "1 unrecognized file(s) skipped: notes.csv" in text


# 15) Final report refused without triage ---------------------------------- #
def test_import_kape_final_refused_without_triage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "src"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)  # a genuine finding
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "import-kape", str(src), "--case-id", "C1", "--output", str(out),
        "--final", "--lang", "en", "--sigma-dir", _empty_sigma(tmp_path)])
    assert result.exit_code == 2
    assert "--final reddedildi" in result.output
    assert not (out / "C1_final.docx").exists()
    # The manifest is still written (import ran) even though the report was gated.
    assert (out / "case_manifest.json").exists()


# Explicit invalid config/sigma overrides must be refused (no silent fall-back),
# and no manifest/report may be produced. An omitted override uses bundled sources.
def test_import_kape_uses_bundled_defaults_without_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "src"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [  # NO --sigma-dir / --detections-config
        "import-kape", str(src), "--case-id", "C1", "--output", str(out), "--lang", "en"])
    assert result.exit_code == 0, result.output
    assert (out / "case_manifest.json").exists() and (out / "C1_draft.docx").exists()


def test_import_kape_rejects_missing_sigma_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "src"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "import-kape", str(src), "--case-id", "C1", "--output", str(out),
        "--lang", "en", "--sigma-dir", str(tmp_path / "does-not-exist")])
    assert result.exit_code != 0
    assert not (out / "case_manifest.json").exists()  # nothing written on a bad override


def test_import_kape_rejects_missing_detections_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "src"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "import-kape", str(src), "--case-id", "C1", "--output", str(out),
        "--lang", "en", "--detections-config", str(tmp_path / "missing.yaml")])
    assert result.exit_code != 0
    assert not (out / "case_manifest.json").exists()


def test_analyze_rejects_missing_sigma_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    csv = tmp_path / "e.csv"
    csv.write_text(EVTX_FINDING_CSV, encoding="utf-8")
    out = tmp_path / "r.docx"
    result = CliRunner().invoke(cli, [
        "analyze", "-i", str(csv), "-o", str(out), "--lang", "en",
        "--sigma-dir", str(tmp_path / "does-not-exist")])
    assert result.exit_code != 0
    assert not out.exists()


# --- Extra coverage: JSON, delimiter, summary tallies --------------------- #
def test_evtxecmd_json_import(tmp_path: Path) -> None:
    _write(tmp_path / "evtx.json",
           '{"TimeCreated":"2026-02-03 09:00:00","EventId":4624,"Channel":"Security"}\n'
           '{"TimeCreated":"2026-02-03 09:01:00","EventId":4625,"Channel":"Security"}\n')
    r = import_folder(tmp_path, case_id="C1", lang="en")
    assert r.imported and r.imported[0].source_type == "evtx"
    assert r.imported[0].fmt == "json" and len(r.events) == 2


def test_semicolon_delimited_csv(tmp_path: Path) -> None:
    _write(tmp_path / "evtx.csv",
           "TimeCreated;EventId;MapDescription\n2026-02-03 09:00:00;4624;logon\n")
    r = import_folder(tmp_path, case_id="C1")
    assert r.imported and r.imported[0].source_type == "evtx" and len(r.events) == 1


# === Independent-audit regressions (4 bugs the earlier tests missed) ======= #

# Bug 1 — multi-line / single-line JSON array classification -------------- #
def test_classify_jsonl(tmp_path: Path) -> None:
    _write(tmp_path / "e.json",
           '{"TimeCreated":"2026-02-03 09:00:00","EventId":4624}\n'
           '{"TimeCreated":"2026-02-03 09:01:00","EventId":4625}\n')
    r = import_folder(tmp_path, case_id="C", lang="en")
    assert r.imported and r.imported[0].source_type == "evtx"
    assert r.imported[0].fmt == "json" and len(r.events) == 2


def test_classify_single_line_json_array(tmp_path: Path) -> None:
    _write(tmp_path / "e.json",
           '[{"TimeCreated":"2026-02-03 09:00:00","EventId":4624},'
           '{"TimeCreated":"2026-02-03 09:01:00","EventId":4625}]')
    r = import_folder(tmp_path, case_id="C", lang="en")
    assert r.imported and r.imported[0].source_type == "evtx" and len(r.events) == 2


def test_classify_indented_json_array(tmp_path: Path) -> None:
    _write(tmp_path / "e.json",
           '[\n  {\n    "TimeCreated": "2026-02-03 09:00:00",\n'
           '    "EventId": 4624,\n    "Channel": "Security"\n  }\n]\n')
    r = import_folder(tmp_path, case_id="C", lang="en")
    assert r.imported and r.imported[0].source_type == "evtx" and len(r.events) == 1


def test_classify_jsonl_first_line_corrupt(tmp_path: Path) -> None:
    _write(tmp_path / "e.json",
           'THIS IS NOT JSON\n'
           '{"TimeCreated":"2026-02-03 09:00:00","EventId":4624}\n')
    r = import_folder(tmp_path, case_id="C", lang="en")
    assert r.imported and r.imported[0].source_type == "evtx"
    assert len(r.events) == 1   # corrupt line skipped, valid record imported


# Bug 2 — manifest importer name must match the format --------------------- #
def test_importer_name_matches_format(tmp_path: Path) -> None:
    _write(tmp_path / "c.csv", EVTX_CSV)
    _write(tmp_path / "j.json", '{"TimeCreated":"2026-02-03 09:00:00","EventId":4624}\n')
    man = build_manifest(import_folder(tmp_path, case_id="C", lang="en"), created_at="X")
    by_name = {s["filename"]: s for s in man["sources"]}
    assert by_name["c.csv"]["format"] == "csv"
    assert by_name["c.csv"]["importer"] == "parse_evtxecmd_csv"
    assert by_name["j.json"]["format"] == "json"
    assert by_name["j.json"]["importer"] == "parse_evtxecmd_json"


# Bug 3 — no absolute path in error_reasons (the value itself) ------------- #
def test_error_reasons_no_absolute_path_parser_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "mft.csv", MFT_CSV)
    import dfir_reporter.ingest as ing

    leak = str((tmp_path / "mft.csv").resolve())

    def boom(*_a, **_k):
        raise ValueError(f"cannot parse {leak}: bad data")

    monkeypatch.setattr(ing, "parse_mftecmd_csv", boom)
    r = import_folder(tmp_path, case_id="C")
    err = next(s for s in r.sources if s.filename == "mft.csv")
    assert err.status == "error"
    joined = " ".join(err.error_reasons)
    assert leak not in joined and str(tmp_path) not in joined
    assert not re.search(r"[A-Za-z]:\\", joined)   # no drive-letter path
    assert "ValueError" in joined                  # exception type retained


def test_error_reasons_no_absolute_path_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "evtx.csv", EVTX_CSV)
    import dfir_reporter.ingest as ing

    leak = str((tmp_path / "evtx.csv").resolve())

    def boom_sha(_p):
        raise OSError(f"permission denied: {leak}")

    monkeypatch.setattr(ing, "_sha256", boom_sha)
    r = import_folder(tmp_path, case_id="C")
    err = next(s for s in r.sources if s.filename == "evtx.csv")
    assert err.status == "error"
    joined = " ".join(err.error_reasons)
    assert leak not in joined and str(tmp_path) not in joined
    assert not re.search(r"[A-Za-z]:\\", joined)


# Bug 4 — generated output must not be re-scanned as a source -------------- #
def test_output_manifest_not_rescanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "case"
    _write(src / "EventLogs" / "evtx.csv", EVTX_FINDING_CSV)
    out = src / "_out"  # output folder INSIDE the evidence folder
    args = ["import-kape", str(src), "--case-id", "C1", "--output", str(out),
            "--lang", "en", "--sigma-dir", _empty_sigma(tmp_path)]
    assert CliRunner().invoke(cli, args).exit_code == 0
    m1 = json.loads((out / "case_manifest.json").read_text(encoding="utf-8"))
    assert CliRunner().invoke(cli, args).exit_code == 0     # second run
    m2 = json.loads((out / "case_manifest.json").read_text(encoding="utf-8"))
    assert all(s["filename"] != "case_manifest.json" for s in m2["sources"])
    del m1["created_at"], m2["created_at"]
    assert m1["summary"] == m2["summary"]
    assert m1["sources"] == m2["sources"]


def test_output_equals_evidence_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_word(monkeypatch)
    src = tmp_path / "case"
    _write(src / "evtx.csv", EVTX_FINDING_CSV)
    args = ["import-kape", str(src), "--case-id", "C1", "--output", str(src),
            "--lang", "en", "--sigma-dir", _empty_sigma(tmp_path)]
    assert CliRunner().invoke(cli, args).exit_code == 0
    assert CliRunner().invoke(cli, args).exit_code == 0     # second run
    m = json.loads((src / "case_manifest.json").read_text(encoding="utf-8"))
    assert any(s["filename"] == "evtx.csv" and s["status"] == "imported"
               for s in m["sources"])
    assert all(s["filename"] != "case_manifest.json" for s in m["sources"])
    assert m["summary"]["files_scanned"] == 1


# Bug 4b — output-exclusion boundary: only a STRICT descendant is skipped ---- #
def test_output_strict_child_subtree_skipped(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _write(root / "evtx.csv", EVTX_CSV)
    out = root / "out"                       # output is a strict child of root
    _write(out / "inner.csv", MFT_CSV)       # would import as MFT if scanned
    _write(out / "case_manifest.json", "{}")
    r = import_folder(root, case_id="T", output_dir=out)
    rels = {s.relative_path for s in r.sources}
    assert "evtx.csv" in rels and "out/inner.csv" not in rels   # subtree skipped
    assert all(s.filename != "case_manifest.json" for s in r.sources)
    assert {s.source_type for s in r.imported} == {"evtx"}


def test_output_equals_root_scans_evidence(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _write(root / "evtx.csv", EVTX_CSV)
    _write(root / "case_manifest.json", "{}")  # our own output, excluded by name
    r = import_folder(root, case_id="T", output_dir=root)
    assert any(s.filename == "evtx.csv" and s.status == "imported" for s in r.sources)
    assert all(s.filename != "case_manifest.json" for s in r.sources)
    assert len(r.imported) == 1


def test_output_parent_scans_evidence(tmp_path: Path) -> None:
    # P1 repro: output is the PARENT of the evidence root — evidence MUST import.
    root = tmp_path / "parent" / "evidence"
    _write(root / "evtx.csv", EVTX_CSV)
    r = import_folder(root, case_id="T", output_dir=tmp_path / "parent")
    assert len(r.imported) == 1 and len(r.events) == 1
    assert r.imported[0].relative_path == "evtx.csv"


def test_output_sibling_scans_evidence(tmp_path: Path) -> None:
    root = tmp_path / "parent" / "evidence"
    _write(root / "evtx.csv", EVTX_CSV)
    sibling = tmp_path / "parent" / "output"
    sibling.mkdir(parents=True)
    r = import_folder(root, case_id="T", output_dir=sibling)
    assert len(r.imported) == 1 and len(r.events) == 1


def test_summary_tallies(tmp_path: Path) -> None:
    _write(tmp_path / "EventLogs" / "evtx.csv", EVTX_CSV)
    _write(tmp_path / "EventLogs" / "evtx_dup.csv", EVTX_CSV)  # duplicate
    _write(tmp_path / "notes.csv", "x,y\n1,2\n")               # unrecognized
    man = build_manifest(import_folder(tmp_path, case_id="C1"), created_at="X")
    s = man["summary"]
    assert s["files_scanned"] == 3
    assert s["sources_recognized"] == 1
    assert s["duplicates"] == 1
    assert s["unrecognized"] == 1
    assert s["normalized_records"] == 1


def test_companion_outputs_are_told_apart_from_unknown_files() -> None:
    from dfir_reporter.ingest import is_companion_output

    for name in ("20260105_PECmd_Output_Timeline.csv", "20260105_Amcache_DevicePnps.csv",
                 "20260105_Amcache_ProgramEntries.csv", "20260105_SrumECmd_EnergyUsage_Output.csv",
                 "20260105_SrumECmd_Unknown312_Output.csv", "20260105_MFTECmd_$Boot_Output.csv",
                 "20260105_ConsoleLog.txt", "20260105_CopyLog.csv", "!SBECmd_Messages.txt"):
        assert is_companion_output(name), name
    for name in ("20260105_Amcache_UnassociatedFileEntries.csv",
                 "20260105_SrumECmd_NetworkUsages_Output.csv", "20260105_MFTECmd_$MFT_Output.csv",
                 "20260105_MFTECmd_$LogFile_Output.csv", "notes.csv", "auth.log"):
        assert not is_companion_output(name), name
