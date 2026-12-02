"""Tests for the enterprise sources: Check Point, Cisco ASA, Palo Alto threat/system,
IIS, database logs, Squid proxy, Google Workspace console CSV and macOS log output."""

from __future__ import annotations

import csv
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.enterprise import (
    detect_db_credential_attacks,
    detect_db_dangerous_config,
    detect_network_ips_alerts,
    detect_proxy_egress,
)
from dfir_reporter.detections.network import detect_firewall_admin_attacks, detect_vpn_credential_attacks
from dfir_reporter.detections.unix import detect_web_attacks
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.firewall_parser import ADMIN_FAIL, VPN_FAIL, VPN_OK
from dfir_reporter.parsers.perimeter_parser import IPS_ALERT

EN = DetectionConfig(lang="en")


def _write(tmp_path: Path, name: str, lines: list[str], encoding: str = "utf-8") -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding=encoding)
    return path


def _csv(path: Path, header: list[str], rows: list[list[str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    return path


# --- Check Point ---------------------------------------------------------------- #
def _cp(minute: int, body: str) -> str:
    return (f'<134>1 2026-01-10T06:{minute:02d}:00Z cpgw01 CheckPoint 1 - '
            f'[action:"Accept"; origin:"10.0.0.1"; {body}]')


def test_checkpoint_vpn_failures_and_ips(tmp_path: Path) -> None:
    lines = [_cp(i, f'product:"Mobile Access"; auth_status:"Failed Log In"; user:"bob"; '
                    f'src:"203.0.113.9"; loguid:"u{i}"') for i in range(5)]
    lines.append(_cp(6, 'product:"Mobile Access"; auth_status:"Successful Login"; user:"bob"; '
                        'src:"203.0.113.9"'))
    lines.append(_cp(7, 'product:"IPS"; protection_name:"Apache Log4j RCE"; severity:"Critical"; '
                        'src:"198.51.100.4"; dst:"10.0.0.8"'))
    path = _write(tmp_path, "cp.log", lines)
    assert classify(path).spec.key == "checkpoint"
    events = parse_artifact(path)
    assert [e.event_type for e in events[:2]] == [VPN_FAIL, VPN_FAIL]
    assert events[5].event_type == VPN_OK and events[0].host == "cpgw01"
    ips = events[6]
    assert ips.event_type == IPS_ALERT and ips.severity is Severity.CRITICAL
    assert detect_vpn_credential_attacks(events, EN)[0].severity is Severity.HIGH
    finding = detect_network_ips_alerts(events, EN)[0]
    assert finding.title == "Apache Log4j RCE [CheckPoint IPS]"
    assert finding.mitre_techniques == ["T1190"]  # traffic was not blocked


def test_checkpoint_blocked_ips_is_capped_low(tmp_path: Path) -> None:
    line = ('<134>1 2026-01-10T06:00:00Z cpgw01 CheckPoint 1 - [action:"Prevent"; '
            'product:"IPS"; protection_name:"SQLi"; severity:"High"; src:"198.51.100.4"]')
    events = parse_artifact(_write(tmp_path, "cp.log", [line]))
    assert events[0].severity is Severity.LOW
    assert detect_network_ips_alerts(events, EN)[0].mitre_techniques == []


# --- Cisco ASA ------------------------------------------------------------------ #
def test_cisco_asa_vpn_and_admin(tmp_path: Path) -> None:
    lines = [f"2026-01-10T06:0{i}:00+03:00 asa01 : %ASA-6-113005: AAA user authentication "
             f"Rejected : reason = AAA failure : server = 10.0.0.2 : user = bob : "
             f"user IP = 203.0.113.9" for i in range(5)]
    lines.append("2026-01-10T06:07:00+03:00 asa01 : %ASA-6-722051: Group <VPN> User <bob> "
                 "IP <203.0.113.9> IPv4 Address <10.10.0.5> assigned to session")
    lines += [f'2026-01-10T07:0{i}:00+03:00 asa01 : %ASA-6-605004: Login denied from '
              f'198.51.100.7/5100{i} to outside:10.0.0.1/ssh for user "admin"' for i in range(5)]
    path = _write(tmp_path, "asa.log", lines)
    assert classify(path).spec.key == "cisco_asa"
    events = parse_artifact(path)
    assert events[0].event_type == VPN_FAIL and events[0].user == "bob"
    assert events[0].host == "asa01" and events[0].timestamp.hour == 3
    assert events[5].event_type == VPN_OK and events[6].event_type == ADMIN_FAIL
    assert detect_vpn_credential_attacks(events, EN)[0].severity is Severity.HIGH
    assert detect_firewall_admin_attacks(events, EN)


# --- Palo Alto THREAT / SYSTEM --------------------------------------------------------- #
def test_palo_alto_threat_and_system(tmp_path: Path) -> None:
    threat = _csv(tmp_path / "threat.csv",
                  ["Receive Time", "Type", "Threat/Content Type", "Source address",
                   "Destination address", "Source User", "Threat/Content Name", "Severity",
                   "Action", "Device Name"],
                  [["2026/01/10 06:00:00", "THREAT", "vulnerability", "198.51.100.4", "10.0.0.8",
                    "", "Microsoft Exchange RCE(91368)", "critical", "alert", "PA-3220"]])
    system = _csv(tmp_path / "system.csv",
                  ["Receive Time", "Type", "Severity", "Event ID", "Description", "Device Name"],
                  [[f"2026/01/10 07:0{i}:00", "SYSTEM", "medium", "auth-fail",
                    "failed authentication for user 'admin'. Reason: Invalid username/password. "
                    "From: 198.51.100.7.", "PA-3220"] for i in range(5)])
    assert classify(threat).spec.key == "panos_threat"
    assert classify(system).spec.key == "panos_system"
    findings = run_all_detections(parse_artifact(threat) + parse_artifact(system), EN)
    titles = {f.title for f in findings}
    assert "Microsoft Exchange RCE(91368) [PaloAlto IPS]" in titles
    assert any("admin interface" in t for t in titles)


# --- IIS ------------------------------------------------------------------------------ #
def test_iis_w3c_feeds_web_rules(tmp_path: Path) -> None:
    lines = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0",
             "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
             "c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"]
    for i, query in enumerate(["id=1'+or+'1'='1", "f=../../../../windows/win.ini",
                               "q=<script>alert(1)</script>"]):
        lines.append(f"2026-01-10 06:00:0{i} 10.0.0.5 GET /app/page.aspx {query} 443 - "
                     f"198.51.100.4 Mozilla/5.0+(X11) - 200 0 0 15")
    path = _write(tmp_path, "u_ex260110.log", lines)
    assert classify(path).spec.key == "iis"
    events = parse_artifact(path)
    assert len(events) == 3 and events[0].source_artifact == "WebAccess"
    assert events[0].path.startswith("/app/page.aspx?id=1")
    findings = detect_web_attacks(events, EN)
    assert findings and findings[0].severity is Severity.MEDIUM


# --- Databases -------------------------------------------------------------------------- #
def test_mssql_errorlog_utf16_bruteforce_and_xp_cmdshell(tmp_path: Path) -> None:
    lines = [f"2026-01-10 06:00:0{i}.12 Logon       Login failed for user 'sa'. Reason: Password "
             f"did not match that for the login provided. [CLIENT: 198.51.100.4]" for i in range(5)]
    lines.append("2026-01-10 06:00:09.40 Logon       Login succeeded for user 'sa'. Connection "
                 "made using SQL Server authentication. [CLIENT: 198.51.100.4]")
    lines.append("2026-01-10 06:01:00.10 spid55      Configuration option 'xp_cmdshell' changed "
                 "from 0 to 1. Run the RECONFIGURE statement to install.")
    path = _write(tmp_path, "ERRORLOG", lines, encoding="utf-16")
    assert classify(path).spec.key == "database"
    events = parse_artifact(path)
    assert len(events) == 7 and events[0].source_artifact == "MSSQL"
    assert "server-local time" in events[0].raw["TimestampAssumption"]
    assert detect_db_credential_attacks(events, EN)[0].severity is Severity.HIGH
    cfg = detect_db_dangerous_config(events, EN)
    assert cfg and cfg[0].mitre_techniques == ["T1505.001"]


def test_postgres_and_mysql_failures(tmp_path: Path) -> None:
    pg = _write(tmp_path, "postgresql.log", [
        "2026-01-10 06:00:00.100 UTC [4411] LOG:  connection received: host=198.51.100.9 port=5122",
        '2026-01-10 06:00:00.200 UTC [4411] FATAL:  password authentication failed for user "postgres"',
    ])
    mysql = _write(tmp_path, "mysql-error.log", [
        "2026-01-10T06:00:00.123456Z 12 [Note] Access denied for user 'root'@'198.51.100.9' "
        "(using password: YES)"])
    pg_events = [e for e in parse_artifact(pg) if e.event_type == "DB Login Failure"]
    assert pg_events[0].user == "postgres" and pg_events[0].source_host == "198.51.100.9"
    my = parse_artifact(mysql)[0]
    assert (my.source_artifact, my.user, my.source_host) == ("MySQL", "root", "198.51.100.9")


# --- Proxy ------------------------------------------------------------------------------ #
def test_squid_exfiltration_and_tunnels(tmp_path: Path) -> None:
    path = _write(tmp_path, "access.log", [
        "1768024800.123    245 10.0.0.15 TCP_TUNNEL/200 5321 CONNECT mega.nz:443 alice HIER_DIRECT/1.2.3.4 -",
        "1768024860.123    245 10.0.0.15 TCP_TUNNEL/200 900 CONNECT eu.gofile.io:443 alice HIER_DIRECT/1.2.3.5 -",
        "1768024900.123    245 10.0.0.22 TCP_TUNNEL/200 900 CONNECT abc.ngrok-free.app:443 - HIER_DIRECT/1.2.3.6 -",
        "1768024950.123    245 10.0.0.15 TCP_MISS/200 900 GET http://www.example.com/ alice HIER_DIRECT/1.2.3.7 text/html",
    ])
    assert classify(path).spec.key == "proxy"
    findings = detect_proxy_egress(parse_artifact(path), EN)
    by_tech = {f.mitre_techniques[0]: f for f in findings}
    assert "alice" in by_tech["T1567.002"].title and "gofile.io" in by_tech["T1567.002"].description
    assert "10.0.0.22" in by_tech["T1572"].title


# --- Google Workspace console CSV ---------------------------------------------------------- #
def test_gws_console_csv(tmp_path: Path) -> None:
    path = _csv(tmp_path / "login_audit.csv",
                ["Event", "Description", "User", "Date", "IP address", "Login type"],
                [["Failed login", "x", f"u{i}@example.org", f"2026-01-10T06:0{i}:00Z",
                  "198.51.100.4", "Google password"] for i in range(5)]
                + [["Suspicious login", "x", "u1@example.org", "2026-01-10T06:09:00Z",
                    "198.51.100.4", "Google password"]])
    assert classify(path).spec.key == "google_workspace"
    findings = run_all_detections(parse_artifact(path), EN)
    techniques = {t for f in findings for t in f.mitre_techniques}
    assert {"T1110.003", "T1078.004"} <= techniques


# --- macOS ------------------------------------------------------------------------------ #
def test_macos_log_show_syslog_style_is_parsed(tmp_path: Path) -> None:
    lines = [f"2026-01-10 06:0{i}:00.123456+0300 mbp-ali sshd[512]: Failed password for ali "
             f"from 198.51.100.4 port 5{i} ssh2" for i in range(5)]
    path = _write(tmp_path, "system.log", lines)
    assert detect_parser(path) is not None
    events = parse_artifact(path)
    assert len(events) == 5 and events[0].host == "mbp-ali" and events[0].timestamp.hour == 3
