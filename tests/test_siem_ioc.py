"""Tests for STIX 2.1 / MISP indicator import and SIEM findings export."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from click.testing import CliRunner

from dfir_reporter.cli import cli
from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.ioc_match import load_iocs
from dfir_reporter.export import export_findings
from dfir_reporter.models import Finding, Severity, TimelineEvent

UTC = timezone.utc


def _event(**kw) -> TimelineEvent:
    base = dict(timestamp=datetime(2026, 1, 10, 6, 0, tzinfo=UTC), source_artifact="Proxy",
                host="WS01", event_type="Proxy Request", description="x",
                raw={"RecordId": "r1", "SourceFile": "access.log"})
    base.update(kw)
    return TimelineEvent(**base)


# --- STIX / MISP ------------------------------------------------------------------ #
def test_stix_bundle_indicators(tmp_path: Path) -> None:
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "indicator", "name": "C2 server", "pattern_type": "stix",
         "pattern": "[ipv4-addr:value = '198.51.100.66']"},
        {"type": "indicator", "name": "Loader",
         "pattern": "[file:hashes.'SHA-256' = 'AA" + "0" * 62 + "'] OR [file:name = 'evil.exe']"},
        {"type": "indicator", "pattern": "[url:value = 'https://bad.example/payload']"},
        {"type": "malware", "name": "ignored"},
    ]}
    path = tmp_path / "intel.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    iocs = {(i.ioc_type, i.value) for i in load_iocs(path)}
    assert ("ip", "198.51.100.66") in iocs
    assert ("sha256", "aa" + "0" * 62) in iocs and ("filename", "evil.exe") in iocs
    assert ("domain", "bad.example") in iocs


def test_misp_event_with_composite_and_objects(tmp_path: Path) -> None:
    event = {"Event": {"info": "Phishing campaign", "Attribute": [
        {"type": "ip-dst", "value": "203.0.113.200", "to_ids": True},
        {"type": "filename|sha1", "value": "inv.docm|" + "b" * 40, "to_ids": True},
        {"type": "domain", "value": "not-for-ids.example", "to_ids": False},
    ], "Object": [{"Attribute": [{"type": "hostname", "value": "c2.bad.example"}]}]}}
    path = tmp_path / "misp.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    iocs = {(i.ioc_type, i.value) for i in load_iocs(path)}
    assert iocs == {("ip", "203.0.113.200"), ("filename", "inv.docm"), ("sha1", "b" * 40),
                    ("domain", "c2.bad.example")}


def test_stix_indicator_matches_timeline(tmp_path: Path) -> None:
    path = tmp_path / "intel.json"
    path.write_text(json.dumps({"type": "bundle", "objects": [
        {"type": "indicator", "pattern": "[ipv4-addr:value = '198.51.100.66']"}]}),
        encoding="utf-8")
    findings = run_all_detections([_event(source_host="198.51.100.66")],
                                  DetectionConfig(lang="en"), ioc_file=path)
    assert any(f.source_engine == "ioc" for f in findings)


# --- SIEM export --------------------------------------------------------------------- #
def _finding() -> Finding:
    f = Finding(title="SSL-VPN: password guessing | bob", severity=Severity.HIGH,
                description="line1\nline=2", mitre_techniques=["T1110", "T1133"],
                affected_hosts=["FGT60F"], recommendation="r",
                supporting_events=[_event(user="bob", source_host="203.0.113.9")])
    f.analyst_verdict = "confirmed"
    return f


def test_export_jsonl(tmp_path: Path) -> None:
    out = export_findings([_finding()], tmp_path / "f.jsonl", case_name="C1")
    record = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert record["analyst_verdict"] == "confirmed" and record["case"] == "C1"
    assert record["mitre_techniques"] == ["T1110", "T1133"]
    assert record["source_files"] == ["access.log"] and record["record_ids"] == ["r1"]


def test_export_cef_escaping(tmp_path: Path) -> None:
    line = export_findings([_finding()], tmp_path / "f.cef").read_text(encoding="utf-8").strip()
    assert line.startswith("CEF:0|DFIR Reporter|DFIR Reporter|")
    assert "SSL-VPN: password guessing \\| bob|8|" in line      # header pipe escaped
    assert "msg=line1\\nline\\=2" in line                       # extension escaping
    assert "cs2=confirmed" in line and "dhost=FGT60F" in line
    assert line.count("\n") == 0


def test_export_leef(tmp_path: Path) -> None:
    line = export_findings([_finding()], tmp_path / "f.leef").read_text(encoding="utf-8").strip()
    assert line.startswith("LEEF:2.0|DFIR Reporter|DFIR Reporter|") and "|^|" in line
    assert "^sev=8^" in line and "verdict=confirmed" in line


def test_cli_export_findings_option(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("dfir_reporter.cli._update_fields_with_word", lambda path: False)
    src = tmp_path / "in"
    src.mkdir()
    (src / "fgt.log").write_text("\n".join(
        f'date=2026-01-10 time=06:0{i}:00 devname="FGT" tz="+0300" type="event" subtype="vpn" '
        f'action="ssl-login-fail" remip=203.0.113.9 user="bob"' for i in range(5)) + "\n",
        encoding="utf-8")
    sigma = tmp_path / "sigma"
    sigma.mkdir()
    out = tmp_path / "out" / "r.docx"
    result = CliRunner().invoke(cli, ["analyze", "-i", str(src), "-o", str(out), "--lang", "en",
                                      "--sigma-dir", str(sigma),
                                      "--export-findings", str(tmp_path / "out" / "f.leef")])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "out" / "f.leef").read_text(encoding="utf-8").startswith("LEEF:2.0")
