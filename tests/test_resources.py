"""Bundled-resource resolution (:mod:`dfir_reporter.resources`).

Guards the forensic-correctness fix: the detection config and Sigma rules live
INSIDE the package, so they resolve to the same files from any working directory
— an analysis launched from an arbitrary folder must still load the real tuning
and rules and pin their digest in the report, never silently degrade to built-in
defaults with empty provenance.
"""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path

import pytest

from dfir_reporter.resources import (
    ResourceError,
    default_app_icon,
    default_detections_config,
    default_sigma_dir,
    resource_root,
)
from dfir_reporter.service import AnalysisRequest, run_draft_analysis

# A 1102 (Security-channel) log-clear yields a genuine finding AND matches the
# bundled "Security Event Log Cleared" Sigma rule — so it exercises both.
_EVTX_FINDING = (
    "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    "2026-02-03 09:00:00,1102,The audit log was cleared,Security,WS01,\n"
)
_PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _evidence(tmp_path: Path) -> Path:
    src = tmp_path / "evidence"
    src.mkdir()
    (src / "evtx.csv").write_text(_EVTX_FINDING, encoding="utf-8")
    return src


def test_bundled_resources_exist() -> None:
    cfg = default_detections_config()
    sig = default_sigma_dir()
    assert cfg.is_file() and cfg.name == "detections.yaml"
    assert sig.is_dir()
    rules = list(sig.glob("*.yml"))
    assert len(rules) >= 1, "bundled Sigma ruleset is empty"


def test_resolver_is_cwd_independent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from_root = default_detections_config()
    monkeypatch.chdir(tmp_path)  # a directory with no config/ at all
    from_elsewhere = default_detections_config()
    assert from_root == from_elsewhere
    assert from_elsewhere.is_file()
    assert default_sigma_dir().is_dir()


def test_missing_resource_raises_not_silent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Point the root at an empty directory: an absent bundled resource must raise
    # a clear ResourceError, NOT silently fall back.
    monkeypatch.setattr("dfir_reporter.resources.resource_root", lambda: tmp_path)
    with pytest.raises(ResourceError, match="detection config"):
        default_detections_config()
    with pytest.raises(ResourceError, match="Sigma"):
        default_sigma_dir()


def test_service_from_foreign_cwd_loads_bundled_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI service, run from a directory with no ``config/``, still loads the
    bundled config + Sigma and pins a real digest (config_digest is NOT None)."""
    src = _evidence(tmp_path)
    work = tmp_path / "somewhere_else"
    work.mkdir()
    monkeypatch.chdir(work)  # emphatically not the repo root

    res = run_draft_analysis(AnalysisRequest(
        evidence_folder=str(src), case_id="CWD", output_folder=str(tmp_path / "out"),
        language="en"))  # defaults -> bundled config + sigma

    assert res.config_digest is not None and len(res.config_digest) == 64
    assert res.sigma_rules_loaded >= 1  # the bundled ruleset was evaluated
    # The digest is the SHA-256 of the file that was ACTUALLY used.
    expected = hashlib.sha256(default_detections_config().read_bytes()).hexdigest()
    assert res.config_digest == expected


def test_findings_identical_from_root_and_foreign_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = _evidence(tmp_path)

    def _titles(out_name: str):
        res = run_draft_analysis(AnalysisRequest(
            evidence_folder=str(src), case_id="C", output_folder=str(tmp_path / out_name),
            language="en"))
        return sorted((f.title, str(f.severity)) for f in res.findings), res.config_digest

    from_root, digest_root = _titles("out_root")   # cwd == repo root
    monkeypatch.chdir(tmp_path)
    from_cwd, digest_cwd = _titles("out_cwd")       # cwd == tmp
    assert from_root == from_cwd
    assert digest_root == digest_cwd is not None


def test_wheel_packages_the_bundled_resources() -> None:
    """The build config MUST ship the resources as package-data, or a wheel/EXE
    would resolve an empty directory at runtime (silent provenance loss)."""
    data = tomllib.loads((_PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_data = data["tool"]["setuptools"]["package-data"]
    patterns = pkg_data.get("dfir_reporter.resources", [])
    assert "detections.yaml" in patterns
    assert any("sigma/" in p and p.endswith(".yml") for p in patterns)
    assert "app_icon.ico" in patterns
    # And the declared files really exist under the package tree.
    root = resource_root()
    assert (root / "detections.yaml").is_file()
    assert list((root / "sigma").glob("*.yml"))
    assert (root / "app_icon.ico").is_file()


def test_default_app_icon_resolves_a_multi_size_ico(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    icon = default_app_icon()
    assert icon is not None and icon.is_file() and icon.suffix == ".ico"
    Image = pytest.importorskip("PIL.Image")  # Pillow is a Pro (report) dependency

    with Image.open(icon) as img:
        assert img.format == "ICO"
        sizes = img.info["sizes"]  # the set of sizes actually encoded in the file
        assert (16, 16) in sizes and max(s[0] for s in sizes) >= 128  # small + a crisp large size

    # Missing icon is COSMETIC ONLY: return None, never raise (unlike config/sigma,
    # a missing window icon must never block the GUI from starting).
    monkeypatch.setattr("dfir_reporter.resources.resource_root", lambda: tmp_path)
    assert default_app_icon() is None
