"""Golden-corpus regression tests over REAL EVTX fixtures.

Each fixture is a real Windows event log (from the pinned public corpora — see
`tests/corpus/SOURCES.md`) converted to EvtxECmd CSV. Every fixture is run through
the full engine (built-in rules + shipped Sigma rules) and its detection counts
are asserted against the analyst-approved `expected.json`.

The fixtures are NOT committed (license + size — see SOURCES.md); regenerate them
locally with `tests/corpus/fetch_corpus.py` + `build_fixtures.ps1`. When they are
absent, these tests are SKIPPED, so the normal unit suite (and CI without the
corpus step) is unaffected. All tests here carry the ``corpus`` marker.

If a test fails: decide REGRESSION vs INTENTIONAL change. An intentional rule
change updates `expected.json` together with a `CHANGELOG.md` entry (see the
"Updating the corpus" section in the project README).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.parsers import parse_artifact
from dfir_reporter.iocs import _finding_kind
from dfir_reporter.resources import default_sigma_dir

CORPUS = Path(__file__).parent / "corpus"
FIXTURES = CORPUS / "fixtures"
SIGMA_DIR = default_sigma_dir()  # the bundled ruleset (was config/sigma)
EXPECTED = json.loads((CORPUS / "expected.json").read_text(encoding="utf-8"))

pytestmark = pytest.mark.corpus

# Skip the whole module (collection included) when the fixtures are not present.
_missing = [
    fid for fid in EXPECTED["fixtures"] if not (FIXTURES / f"{fid}.csv").exists()
]
if _missing:
    pytest.skip(
        "corpus fixtures absent (run tests/corpus/fetch_corpus.py + build_fixtures.ps1); "
        f"missing: {', '.join(_missing[:3])}{'...' if len(_missing) > 3 else ''}",
        allow_module_level=True,
    )


#: Converter that produced the local fixtures (written by build_fixtures.ps1;
#: absent for fixtures built before it recorded one = the frozen baseline).
_VERSION_FILE = FIXTURES / "CONVERTER_VERSION"
_BASELINE = EXPECTED["engine"]["evtxecmd_version"]
_CONVERTER = (_VERSION_FILE.read_text(encoding="ascii").strip()
              if _VERSION_FILE.exists() else _BASELINE)
_SENSITIVE = EXPECTED["engine"].get("converter_sensitive", {})


def _skip_if_converter_sensitive(fid: str) -> None:
    if fid in _SENSITIVE and _CONVERTER != _BASELINE:
        pytest.skip(f"{fid}: converter {_CONVERTER} != baseline {_BASELINE} — {_SENSITIVE[fid]}")


def _kinds(findings) -> dict[str, int]:
    """Detection kinds of the GENUINE findings, keyed like expected.json:
    the language-independent `_finding_kind`, or `sigma:<rule title>` for a
    standalone Sigma finding."""
    counts: dict[str, int] = {}
    for f in findings:
        if f.benign_reason:
            continue
        key = ("sigma:" + f.title.split(" [Sigma]")[0]) if "[Sigma]" in f.title \
            else _finding_kind(f)
        counts[key] = counts.get(key, 0) + 1
    return counts


def _run(fid: str):
    events = parse_artifact(FIXTURES / f"{fid}.csv", lang="en")
    findings = run_all_detections(events, DetectionConfig(), lang="en", sigma_dir=SIGMA_DIR)
    return events, findings


@pytest.mark.parametrize("fid", list(EXPECTED["fixtures"]))
def test_corpus_fixture_matches_expected(fid: str) -> None:
    _skip_if_converter_sensitive(fid)
    exp = EXPECTED["fixtures"][fid]
    events, findings = _run(fid)
    real = [f for f in findings if not f.benign_reason]
    assert len(events) == exp["n_events"], (
        f"{fid}: event count drifted ({len(events)} vs {exp['n_events']}) — "
        "parser change or a re-fetched fixture?"
    )
    assert len(real) == exp["n_real"], f"{fid}: genuine-finding count changed"
    assert _kinds(findings) == exp["kinds"], f"{fid}: detection kinds changed"


def test_corpus_negatives_and_graceful_have_zero_findings() -> None:
    """FP guards + resilience: the `_negative` fixtures carry real events but must
    yield no findings, and `_graceful_failure` must parse to 0 events without a
    crash (a whole-corpus invariant, independent of the per-fixture counts)."""
    manifest = json.loads((CORPUS / "corpus_manifest.json").read_text(encoding="utf-8"))
    role = {f["id"]: f["rule"] for f in manifest["fixtures"]}
    for fid, _exp in EXPECTED["fixtures"].items():
        if role.get(fid) in ("_negative", "_graceful_failure"):
            if fid in _SENSITIVE and _CONVERTER != _BASELINE:
                continue  # premise only holds for the baseline converter
            _events, findings = _run(fid)
            assert not [f for f in findings if not f.benign_reason], f"{fid} must be clean"


def test_expected_matches_manifest() -> None:
    """expected.json and the manifest must list the same fixture ids (no drift)."""
    manifest = json.loads((CORPUS / "corpus_manifest.json").read_text(encoding="utf-8"))
    assert set(EXPECTED["fixtures"]) == {f["id"] for f in manifest["fixtures"]}
