"""Tests for FortiGate / Sophos / Palo Alto parsing and the firewall-VPN rules."""

from __future__ import annotations

import csv
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.network import (
    detect_firewall_admin_attacks,
    detect_vpn_country_hop,
    detect_vpn_credential_attacks,
)
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.firewall_parser import (
    VPN_FAIL,
    VPN_OK,
    parse_fortigate_log,
    parse_panos_globalprotect_csv,
    parse_sophos_log,
)

EN = DetectionConfig(lang="en")


def _fgt(minute: int, *, action: str, user: str, ip: str, country: str = "Netherlands",
         subtype: str = "vpn", status: str = "", hour: int = 6) -> str:
    extra = f' status="{status}"' if status else ""
    return (f'date=2026-01-10 time={hour:02d}:{minute:02d}:00 devname="FGT60F" devid="FGT60F0001" '
            f'tz="+0300" logid="0101039426" type="event" subtype="{subtype}" level="alert" '
            f'logdesc="SSL VPN login" action="{action}" remip={ip} srcip={ip} user="{user}"'
            f'{extra} srccountry="{country}" msg="test"')


def _write(tmp_path: Path, name: str, lines: list[str]) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_fortigate_routing_and_fields(tmp_path: Path) -> None:
    path = _write(tmp_path, "fgt.log", [_fgt(0, action="ssl-login-fail", user="bob", ip="203.0.113.9")])
    assert detect_parser(path) is parse_fortigate_log
    assert classify(path).spec.key == "fortigate"
    event = parse_artifact(path)[0]
    assert event.event_type == VPN_FAIL
    assert (event.host, event.user, event.source_host) == ("FGT60F", "bob", "203.0.113.9")
    assert event.timestamp.hour == 3  # 06:00 +03:00 -> 03:00 UTC
    assert event.raw["Country"] == "Netherlands"


def test_fortigate_eventtime_wins(tmp_path: Path) -> None:
    line = _fgt(0, action="tunnel-up", user="bob", ip="203.0.113.9") + " eventtime=1768021200123456789"
    event = parse_artifact(_write(tmp_path, "fgt.log", [line]))[0]
    assert event.event_type == VPN_OK
    assert (event.timestamp.year, event.timestamp.hour) == (2026, 5)  # epoch ns, UTC


def test_vpn_password_guessing_then_success_is_high(tmp_path: Path) -> None:
    lines = [_fgt(i, action="ssl-login-fail", user="bob", ip="203.0.113.9") for i in range(5)]
    lines.append(_fgt(6, action="tunnel-up", user="bob", ip="203.0.113.9"))
    findings = detect_vpn_credential_attacks(parse_artifact(_write(tmp_path, "fgt.log", lines)), EN)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert set(findings[0].mitre_techniques) == {"T1110", "T1133"}
    assert "SSL-VPN" in findings[0].title


def test_vpn_spray_from_one_source(tmp_path: Path) -> None:
    lines = [_fgt(i, action="ssl-login-fail", user=f"user{i}", ip="198.51.100.7") for i in range(6)]
    findings = detect_vpn_credential_attacks(parse_artifact(_write(tmp_path, "fgt.log", lines)), EN)
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].mitre_techniques == ["T1110.003", "T1133"]


def test_vpn_country_hop(tmp_path: Path) -> None:
    lines = [_fgt(0, action="tunnel-up", user="ayse", ip="192.0.2.1", country="Turkey"),
             _fgt(50, action="tunnel-up", user="ayse", ip="203.0.113.9", country="Netherlands")]
    findings = detect_vpn_country_hop(parse_artifact(_write(tmp_path, "fgt.log", lines)), EN)
    assert len(findings) == 1 and "Turkey" in findings[0].description


def test_firewall_admin_login_failures(tmp_path: Path) -> None:
    lines = [_fgt(i, action="login", status="failed", subtype="system", user="admin",
                  ip="203.0.113.50") for i in range(5)]
    findings = detect_firewall_admin_attacks(parse_artifact(_write(tmp_path, "fgt.log", lines)), EN)
    assert len(findings) == 1 and "admin interface" in findings[0].title


def test_sophos_vpn_failures(tmp_path: Path) -> None:
    lines = [(f'device_name="SFW" timestamp="x" date=2026-01-10 time=06:0{i}:00 timezone="+03" '
              f'log_component="SSL VPN Authentication" log_subtype="Authentication" '
              f'status="Failed" user_name="bob" src_ip=203.0.113.9 message="User bob failed"')
             for i in range(5)]
    path = _write(tmp_path, "sophos.log", lines)
    assert detect_parser(path) is parse_sophos_log
    events = parse_artifact(path)
    assert {e.event_type for e in events} == {VPN_FAIL}
    assert events[0].timestamp.hour == 3
    assert detect_vpn_credential_attacks(events, EN)


def test_palo_alto_globalprotect_csv(tmp_path: Path) -> None:
    path = tmp_path / "gp.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Receive Time", "Serial #", "Type", "Event ID", "Stage",
                         "Source User", "Public IP", "Source Region", "Status", "Device Name"])
        for i in range(5):
            writer.writerow([f"2026/01/10 06:0{i}:00", "0123", "GLOBALPROTECT", "gateway-auth",
                             "login", "bob", "203.0.113.9", "NL", "failure", "PA-440"])
        writer.writerow(["2026/01/10 06:07:00", "0123", "GLOBALPROTECT", "gateway-auth",
                         "login", "bob", "203.0.113.9", "NL", "success", "PA-440"])
    assert detect_parser(path) is parse_panos_globalprotect_csv
    assert classify(path).spec.key == "panos_globalprotect"
    findings = run_all_detections(parse_artifact(path), EN)
    vpn = [f for f in findings if "T1133" in f.mitre_techniques]
    assert vpn and vpn[0].severity is Severity.HIGH and vpn[0].affected_hosts == ["PA-440"]


def test_globalprotect_prelogin_and_config_rows_are_not_logins(tmp_path: Path) -> None:
    from dfir_reporter.parsers.firewall_parser import GENERIC

    path = tmp_path / "gp.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Receive Time", "Serial #", "Type", "Event ID", "Stage",
                         "Source User", "Public IP", "Source Region", "Status", "Device Name"])
        for event_id in ("portal-prelogin", "gateway-prelogin", "portal-config",
                         "gateway-config", "gateway-auth", "gateway-logout"):
            writer.writerow(["2026/01/10 06:00:00", "0123", "GLOBALPROTECT", event_id, "login",
                             "bob", "203.0.113.9", "NL", "success", "PA-440"])
    types = [e.event_type for e in parse_artifact(path)]
    assert types == [GENERIC, GENERIC, GENERIC, GENERIC, VPN_OK, GENERIC]
