"""Tests for the MFT ($MFT) detection rules (grouped findings + tool whitelist)."""

from __future__ import annotations

import csv as csvmod
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.rules import (
    detect_mft_ads,
    detect_mft_masquerade_extension,
    detect_mft_suspicious_executable,
    detect_mft_system_masquerade,
    detect_mft_timestomp,
)
from dfir_reporter.models import Severity
from dfir_reporter.parsers import parse_evtxecmd_csv, parse_mftecmd_csv

DATA = Path(__file__).parent / "data"
MAL = DATA / "sample_mft_malicious.csv"
EVTX = DATA / "sample_evtxecmd.csv"
CFG = DetectionConfig()

_BASE_COLS = [
    "EntryNumber", "SequenceNumber", "InUse", "ParentPath", "FileName",
    "Extension", "IsDirectory", "IsAds", "SI<FN", "Created0x10", "Created0x30",
]


def _write_mft(path: Path, rows: list[list[str]], columns: list[str] = _BASE_COLS) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csvmod.writer(handle)
        writer.writerow(columns)
        writer.writerows(rows)


def _filenames(finding) -> set[str]:
    return {e.filename for e in finding.supporting_events}


# --- grouping: one Finding per rule ---------------------------------------- #
def test_timestomp_grouped_single_finding() -> None:
    findings = detect_mft_timestomp(parse_mftecmd_csv(MAL), CFG)
    assert len(findings) == 1  # grouped, not one-per-file
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert "T1070.006" in finding.mitre_techniques
    assert "timestomp" in finding.title.lower()
    assert "1 dosya" in finding.title
    assert "stomped.exe" in _filenames(finding)
    assert finding.recommendation


def test_suspicious_location_grouped() -> None:
    findings = detect_mft_suspicious_executable(parse_mftecmd_csv(MAL), CFG)
    assert len(findings) == 1
    files = _filenames(findings[0])
    assert {"tool.exe", "svchost.exe"} <= files  # Temp + Public, grouped together
    assert findings[0].severity is Severity.MEDIUM
    assert "T1036" in findings[0].mitre_techniques


def test_ads_grouped_excludes_zone_and_metadata() -> None:
    findings = detect_mft_ads(parse_mftecmd_csv(MAL), CFG)
    assert len(findings) == 1
    files = _filenames(findings[0])
    assert "secret.txt:hidden" in files
    assert "host.txt:payload" in files  # shares parent's MFT entry
    assert not any("zone.identifier" in (f or "").lower() for f in files)
    assert not any((f or "").startswith("$") for f in files)
    assert "T1564.004" in findings[0].mitre_techniques


def test_masquerade_grouped() -> None:
    findings = detect_mft_system_masquerade(parse_mftecmd_csv(MAL), CFG)
    assert len(findings) == 1
    assert _filenames(findings[0]) == {"svchost.exe"}  # the System32 one is excluded
    assert findings[0].severity is Severity.HIGH
    assert "T1036.005" in findings[0].mitre_techniques


def test_double_extension_grouped() -> None:
    findings = detect_mft_masquerade_extension(parse_mftecmd_csv(MAL), CFG)
    assert len(findings) == 1
    assert "fatura.pdf.exe" in _filenames(findings[0])
    assert "T1036.007" in findings[0].mitre_techniques


def test_benign_files_not_flagged() -> None:
    events = parse_mftecmd_csv(MAL)
    for rule_fn in (
        detect_mft_timestomp,
        detect_mft_suspicious_executable,
        detect_mft_ads,
        detect_mft_system_masquerade,
        detect_mft_masquerade_extension,
    ):
        for finding in rule_fn(events, CFG):
            assert "notepad.exe" not in _filenames(finding)


def test_mft_rules_ignore_event_log_events() -> None:
    evtx_events = parse_evtxecmd_csv(EVTX)
    assert detect_mft_timestomp(evtx_events, CFG) == []
    assert detect_mft_suspicious_executable(evtx_events, CFG) == []
    assert detect_mft_system_masquerade(evtx_events, CFG) == []


def test_run_all_detections_includes_mft_findings() -> None:
    findings = run_all_detections(parse_mftecmd_csv(MAL), CFG)
    techniques = {t for f in findings for t in f.mitre_techniques}
    assert {"T1070.006", "T1564.004", "T1036.005", "T1036.007"}.issubset(techniques)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, reverse=True)


# --- known-tool whitelist (requirement 1) ---------------------------------- #
def test_known_tool_patterns_exempt_forensic_tools(tmp_path: Path) -> None:
    path = tmp_path / "tools.csv"
    _write_mft(path, [
        # RECmd/RegistryExplorer plugin with timestomp traits -> exempt
        ["4001", "1", "True", "C:\\Users\\a.demir\\Desktop\\RECmd", "RegistryPlugin.RBCmd.dll",
         ".dll", "False", "False", "True", "2020-01-01 10:00:00", "2026-06-02 10:00:00"],
        # Eric Zimmerman tool -> exempt
        ["4002", "1", "True", "C:\\Tools", "EvtxECmd.exe", ".exe",
         "False", "False", "True", "2020-01-01 10:00:00", "2026-06-02 10:00:00"],
        # genuine non-tool file with the same traits -> flagged
        ["4003", "1", "True", "C:\\Users\\jdoe\\AppData", "beacon.exe", ".exe",
         "False", "False", "True", "2020-01-01 10:00:00", "2026-06-02 10:00:00"],
    ])
    findings = detect_mft_timestomp(parse_mftecmd_csv(path), CFG)
    assert len(findings) == 1
    files = _filenames(findings[0])
    assert "beacon.exe" in files
    assert "RegistryPlugin.RBCmd.dll" not in files
    assert "EvtxECmd.exe" not in files


# --- review-fix regression tests ------------------------------------------- #
def test_masquerade_not_evaded_by_nested_system32(tmp_path: Path) -> None:
    path = tmp_path / "nested.csv"
    _write_mft(path, [
        ["3001", "1", "True", "C:\\Temp\\Windows\\System32", "svchost.exe", ".exe",
         "False", "False", "False", "2026-06-05 10:00:00", "2026-06-05 10:00:00"],
    ])
    findings = detect_mft_system_masquerade(parse_mftecmd_csv(path), CFG)
    assert len(findings) == 1
    assert "svchost.exe" in _filenames(findings[0])


def test_timestomp_requires_large_delta(tmp_path: Path) -> None:
    path = tmp_path / "delta.csv"
    _write_mft(path, [
        ["3101", "1", "True", "C:\\Users\\jdoe\\Desktop", "copied.exe", ".exe",
         "False", "False", "True", "2026-06-01 10:00:00", "2026-06-02 10:00:00"],  # ~1 day -> no
        ["3102", "1", "True", "C:\\Users\\jdoe\\Desktop", "stomped.exe", ".exe",
         "False", "False", "True", "2020-01-01 10:00:00", "2026-06-02 10:00:00"],  # years -> yes
    ])
    findings = detect_mft_timestomp(parse_mftecmd_csv(path), CFG)
    assert len(findings) == 1
    assert _filenames(findings[0]) == {"stomped.exe"}


def test_exclude_dirs_suppresses_findings(tmp_path: Path) -> None:
    path = tmp_path / "excl.csv"
    _write_mft(path, [
        ["3201", "1", "True", "C:\\Users\\jdoe\\MyStuff", "stomped.exe", ".exe",
         "False", "False", "True", "2020-01-01 10:00:00", "2026-06-02 10:00:00"],
    ])
    events = parse_mftecmd_csv(path)
    assert len(detect_mft_timestomp(events, DetectionConfig())) == 1
    excluded = DetectionConfig(mft_exclude_dirs=["\\mystuff\\"])
    assert detect_mft_timestomp(events, excluded) == []


def test_grouped_finding_caps_supporting_events(tmp_path: Path) -> None:
    path = tmp_path / "many.csv"
    rows = [
        [str(5000 + i), "1", "True", "C:\\Windows\\Temp", f"m{i}.exe", ".exe",
         "False", "False", "False", "2026-06-05 10:00:00", "2026-06-05 10:00:00"]
        for i in range(5)
    ]
    _write_mft(path, rows)
    config = DetectionConfig(mft_max_findings_per_rule=2)
    findings = detect_mft_suspicious_executable(parse_mftecmd_csv(path), config)
    assert len(findings) == 1  # still ONE grouped finding
    assert len(findings[0].supporting_events) == 2  # supporting list capped
    assert "5 dosya" in findings[0].title  # true total reported
    assert "daha var" in findings[0].description
