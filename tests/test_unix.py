"""Tests for Linux auth / web access log parsing and the server rules."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.unix import (
    detect_linux_privileged_accounts,
    detect_ssh_credential_attacks,
    detect_ssh_root_login,
    detect_web_attacks,
    detect_web_scanners,
    detect_web_shells,
)
from dfir_reporter.ingest import classify
from dfir_reporter.models import Severity
from dfir_reporter.parsers.dispatch import detect_parser, parse_artifact
from dfir_reporter.parsers.unix_parser import (
    GROUP_ADD,
    SSH_FAIL,
    SSH_OK,
    SUDO,
    USER_CREATED,
    parse_linux_auth_log,
    parse_web_access_log,
)

EN = DetectionConfig(lang="en")


def _write(tmp_path: Path, name: str, lines: list[str]) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _iso(minute: int, msg: str, prog: str = "sshd[812]") -> str:
    return f"2026-01-10T06:{minute:02d}:00+03:00 web01 {prog}: {msg}"


# --- Linux auth ------------------------------------------------------------------ #
def test_iso_auth_log_routing_and_event_types(tmp_path: Path) -> None:
    path = _write(tmp_path, "auth.log", [
        _iso(0, "Failed password for invalid user oracle from 203.0.113.9 port 4242 ssh2"),
        _iso(1, "Accepted password for deploy from 203.0.113.9 port 4243 ssh2"),
        _iso(2, "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash", "sudo"),
        _iso(3, "new user: name=backup2, UID=1002, GID=1002, home=/home/backup2", "useradd[9]"),
        _iso(4, "add 'backup2' to group 'sudo'", "usermod[10]"),
    ])
    assert detect_parser(path) is parse_linux_auth_log
    assert classify(path).spec.key == "linux_auth"
    events = parse_artifact(path)
    assert [e.event_type for e in events] == [SSH_FAIL, SSH_OK, SUDO, USER_CREATED, GROUP_ADD]
    assert events[0].user == "oracle" and events[0].source_host == "203.0.113.9"
    assert events[0].timestamp.hour == 3 and events[0].host == "web01"
    assert events[2].raw["Command"] == "/bin/bash"
    assert "TimestampAssumption" not in events[0].raw


def test_bsd_syslog_year_from_mtime_is_flagged(tmp_path: Path) -> None:
    path = _write(tmp_path, "secure",
                  ["Jan 10 06:00:00 db01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"])
    mtime = datetime(2026, 3, 1, tzinfo=timezone.utc).timestamp()
    os.utime(path, (mtime, mtime))
    event = parse_artifact(path)[0]
    assert event.timestamp == datetime(2026, 1, 10, 6, 0, tzinfo=timezone.utc)
    assert "year from file mtime (2026)" in event.raw["TimestampAssumption"]


def test_ssh_brute_force_then_success(tmp_path: Path) -> None:
    lines = [_iso(i, f"Failed password for admin from 203.0.113.9 port {i} ssh2") for i in range(5)]
    lines.append(_iso(6, "Accepted password for admin from 203.0.113.9 port 9 ssh2"))
    findings = detect_ssh_credential_attacks(parse_artifact(_write(tmp_path, "auth.log", lines)), EN)
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert "T1021.004" in findings[0].mitre_techniques


def test_new_account_added_to_sudo_is_high(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, "auth.log", [
        _iso(3, "new user: name=backup2, UID=1002", "useradd[9]"),
        _iso(4, "add 'backup2' to group 'sudo'", "usermod[10]"),
        _iso(5, "add 'alice' to group 'docker'", "usermod[11]"),
    ]))
    findings = detect_linux_privileged_accounts(events, EN)
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert "backup2 → sudo" in findings[0].description and "docker" not in findings[0].description


def test_root_ssh_from_public_address_only(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, "auth.log", [
        _iso(1, "Accepted publickey for root from 10.0.0.5 port 1 ssh2"),
        _iso(2, "Accepted password for root from 198.51.100.20 port 2 ssh2"),
    ]))
    findings = detect_ssh_root_login(events, EN)
    assert len(findings) == 1 and "198.51.100.20" in findings[0].description
    assert "10.0.0.5" not in findings[0].description


# --- Web access logs --------------------------------------------------------------- #
def _req(second: int, ip: str, method: str, target: str, status: int, ua: str = "Mozilla/5.0") -> str:
    return (f'{ip} - - [10/Jan/2026:06:00:{second:02d} +0300] "{method} {target} HTTP/1.1" '
            f'{status} 512 "-" "{ua}"')


def test_web_routing_and_fields(tmp_path: Path) -> None:
    path = _write(tmp_path, "access.log", [_req(1, "203.0.113.7", "GET", "/index.php?id=1", 200)])
    assert detect_parser(path) is parse_web_access_log
    assert classify(path).spec.key == "web_access"
    event = parse_artifact(path)[0]
    assert (event.source_host, event.path, event.raw["Status"]) == (
        "203.0.113.7", "/index.php?id=1", "200")
    assert event.host is None and event.timestamp.hour == 3


def test_web_attack_attempts_grouped_per_client(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, "access.log", [
        _req(1, "203.0.113.7", "GET", "/item.php?id=1%20UNION%20SELECT%201,2--", 200),
        _req(2, "203.0.113.7", "GET", "/download?f=../../../../etc/passwd", 404),
        _req(3, "203.0.113.7", "GET", "/ping?host=1;cat%20/etc/shadow", 500),
        _req(4, "198.51.100.1", "GET", "/item.php?id=2", 200),
    ]))
    findings = detect_web_attacks(events, EN)
    assert len(findings) == 1 and findings[0].severity is Severity.MEDIUM  # one 2xx
    assert "SQLi" in findings[0].description and "path traversal" in findings[0].description


def test_web_shell_candidates(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, "access.log", [
        _req(1, "203.0.113.7", "POST", "/wp-content/uploads/2026/01/x.php", 200),
        _req(2, "203.0.113.7", "GET", "/images/a.aspx?cmd=whoami", 200),
        _req(3, "203.0.113.7", "GET", "/uploads/photo.php", 404),
        _req(4, "10.0.0.2", "POST", "/login.php", 200),
    ]))
    targets = sorted(f.title for f in detect_web_shells(events, EN))
    assert targets == ["Candidate web shell access: /images/a.aspx",
                       "Candidate web shell access: /wp-content/uploads/2026/01/x.php"]


def test_web_scanner_user_agents(tmp_path: Path) -> None:
    events = parse_artifact(_write(tmp_path, "access.log", [
        _req(1, "203.0.113.8", "GET", "/", 200, ua="sqlmap/1.7.2#stable (https://sqlmap.org)"),
        _req(2, "203.0.113.8", "GET", "/admin", 404, ua="Mozilla/5.00 (Nikto/2.5.0)"),
    ]))
    findings = detect_web_scanners(events, EN)
    assert len(findings) == 1 and "nikto, sqlmap" in findings[0].description


def test_web_findings_attribute_to_host_label(tmp_path: Path) -> None:
    from dfir_reporter.workflow import attribute_hostless_events

    events = parse_artifact(_write(tmp_path, "access.log", [
        _req(i, "203.0.113.7", "GET", "/a.php?id=1%27%20or%20%271", 200) for i in range(3)]))
    attribute_hostless_events(events, "WEB01")
    findings = run_all_detections(events, EN)
    assert any(f.affected_hosts == ["WEB01"] and "T1190" in f.mitre_techniques for f in findings)


def test_web_shell_parameter_needs_a_command_not_a_word_containing_one(tmp_path: Path) -> None:
    """A CMS's ``?c=category`` / ``?c=video`` is not ``?c=cat`` / ``?c=id``."""
    events = parse_artifact(_write(tmp_path, "access.log", [
        _req(1, "203.0.113.7", "GET", "/index.php?c=category&id=5", 200),
        _req(2, "203.0.113.7", "GET", "/index.php?c=video_details", 200),
        _req(3, "203.0.113.7", "GET", "/list.php?cmd=listall", 200),
        _req(4, "203.0.113.9", "GET", "/a.php?cmd=cat+/etc/passwd", 200),
        _req(5, "203.0.113.9", "GET", "/b.php?c=id", 200),
        _req(6, "203.0.113.9", "GET", "/c.aspx?command=whoami&x=1", 200),
    ]))
    targets = sorted(f.title for f in detect_web_shells(events, EN))
    assert targets == ["Candidate web shell access: /a.php",
                       "Candidate web shell access: /b.php",
                       "Candidate web shell access: /c.aspx"]
