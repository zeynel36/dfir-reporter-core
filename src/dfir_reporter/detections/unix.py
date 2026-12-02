"""Linux server and web server rules.

Linux auth log: SSH password guessing / spraying (escalated on a following
``Accepted``), accounts added to privileged groups (sudo / wheel / admin /
root), and root SSH logins from non-internal addresses.

Web access log: injection / traversal / command-injection attempts per client,
candidate web shells, and automated scanners. These are request-pattern
heuristics over the URL and user agent only — the request body is not in an
access log, so a POST-based attack is visible only by its target.
"""

from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import unquote_plus

from ..models import Finding, Severity, TimelineEvent
from ..parsers.syslog_json_parser import MACOS_ARTIFACT, SCREEN_FAIL, SCREEN_OK
from ..parsers.unix_parser import GROUP_ADD, SSH_FAIL, SSH_OK, USER_CREATED
from .auth_patterns import credential_attacks
from .engine import DetectionConfig, rule
from .messages import messages

_PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "sudoers"}

# --------------------------------------------------------------------------- #
# Linux
# --------------------------------------------------------------------------- #


#: Other sources of the same login / account events: auditd and the macOS
#: unified log. Where a host's auth.log (or journald) is present it is the
#: source; these add only hosts it does not cover, so one login is never
#: counted twice.
_SECONDARY = ("LinuxAudit", MACOS_ARTIFACT)


def _primary_hosts(events: list[TimelineEvent]) -> set:
    return {e.host for e in events if e.source_artifact == "LinuxAuth"}


def _from_linux(event: TimelineEvent, primary: set) -> bool:
    return event.source_artifact == "LinuxAuth" or (
        event.source_artifact in _SECONDARY and event.host not in primary)


def _linux(event_type: str, primary: set):
    return lambda e: e.event_type == event_type and _from_linux(e, primary)


def _is_public(address: str | None) -> bool:
    """Outside the internal ranges the Windows rules use (RFC 1918, loopback,
    link-local, ULA) — the same definition of "external" everywhere."""
    from .rules import _is_internal_ip

    return _is_internal_ip(address or "") is False


@rule
def detect_ssh_credential_attacks(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """SSH password guessing / spraying from the auth log."""
    primary = _primary_hosts(events)
    return credential_attacks(events, config, surface_key="surf_ssh",
                              is_fail=_linux(SSH_FAIL, primary), is_ok=_linux(SSH_OK, primary),
                              techniques=["T1110", "T1021.004"])


@rule
def detect_screen_sharing_attacks(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """macOS Screen Sharing (VNC) password guessing, escalated on a success."""
    def kind(event_type: str):
        return lambda e: e.source_artifact == MACOS_ARTIFACT and e.event_type == event_type
    return credential_attacks(events, config, surface_key="surf_screenshare",
                              is_fail=kind(SCREEN_FAIL), is_ok=kind(SCREEN_OK),
                              techniques=["T1110", "T1021.005"])


@rule
def detect_linux_privileged_accounts(events: list[TimelineEvent], config: DetectionConfig
                                     ) -> list[Finding]:
    """Accounts added to sudo / wheel / admin / root groups (T1098, T1136.001)."""
    m = messages(config.lang)
    created: dict[str | None, set[str]] = defaultdict(set)
    adds: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    primary = _primary_hosts(events)
    for event in events:
        if not event.user or not _from_linux(event, primary):
            continue
        if event.event_type == USER_CREATED:
            created[event.host].add(event.user)
        elif event.event_type == GROUP_ADD and (event.raw.get("Group") or "").lower() in _PRIV_GROUPS:
            adds[event.host].append(event)
    findings = []
    for host, items in adds.items():
        items.sort()
        changes = list(dict.fromkeys(f"{e.user} → {e.raw.get('Group')}" for e in items))
        new_users = sorted({e.user for e in items} & created[host])
        findings.append(Finding(
            title=m["linux_priv_title"].format(host=host or m["unknown_host"]),
            severity=Severity.HIGH if new_users else Severity.MEDIUM,
            description=m["linux_priv_desc"].format(
                host=host or m["unknown_host"], changes="; ".join(changes),
                created=m["linux_priv_created"].format(users=", ".join(new_users))
                if new_users else ""),
            mitre_techniques=["T1098", "T1136.001"] if new_users else ["T1098"],
            affected_hosts=[host] if host else [], supporting_events=items,
            recommendation=m["linux_priv_reco"]))
    return findings


@rule
def detect_ssh_root_login(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Successful root SSH logins from non-internal addresses."""
    m = messages(config.lang)
    by_host: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    ok = _linux(SSH_OK, _primary_hosts(events))
    for event in events:
        if (ok(event) and (event.user or "").lower() in ("root", "0")   # auditd: uid
                and _is_public(event.source_host)):
            by_host[event.host].append(event)
    return [Finding(
        title=m["ssh_root_title"].format(host=host or m["unknown_host"]),
        severity=Severity.MEDIUM,
        description=m["ssh_root_desc"].format(
            host=host or m["unknown_host"],
            sources=", ".join(sorted({e.source_host for e in items}))),
        mitre_techniques=["T1021.004"], affected_hosts=[host] if host else [],
        supporting_events=sorted(items), recommendation=m["ssh_root_reco"])
        for host, items in by_host.items()]


# --------------------------------------------------------------------------- #
# Web access logs
# --------------------------------------------------------------------------- #
_ATTACKS: list[tuple[str, re.Pattern]] = [
    ("SQLi", re.compile(r"(union(\s|\+|/\*.*?\*/)+select|'\s*or\s*'?\d|sleep\(\d|benchmark\(|"
                        r"information_schema|xp_cmdshell|;\s*drop\s+table)", re.I)),
    ("path traversal", re.compile(r"(\.\./|\.\.\\){2,}|/etc/passwd|win\.ini|boot\.ini", re.I)),
    ("command injection", re.compile(r"(;|\||`|\$\()\s*(id|whoami|cat|wget|curl|nc|bash|sh|"
                                     r"powershell|cmd)(\s|$|;|\|)", re.I)),
    ("XSS", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("RCE / known exploit", re.compile(r"\$\{jndi:|class\.module\.classLoader|/cgi-bin/.*\.sh|"
                                       r"/\.env\b|/\.git/|phpunit/.*eval-stdin", re.I)),
]
_SCRIPT_EXT = re.compile(r"\.(php\d?|phtml|asp|aspx|ashx|asmx|jsp|jspx|cfm)$", re.I)
_SHELL_NAME = re.compile(r"(^|/)(c99|r57|wso|b374k|alfa|webshell|shell|cmd|backdoor|up)"
                         r"[\w-]*\.(php\d?|phtml|aspx?|jspx?)$", re.I)
_UPLOAD_DIR = re.compile(r"/(uploads?|images?|files|tmp|temp|media|wp-content/uploads)/", re.I)
#: A shell command as the VALUE of a command-like parameter (``?cmd=whoami``,
#: ``?c=cat /etc/passwd``). Anchored at the start of the value: a CMS's
#: ``?c=category`` or ``?c=video_details`` merely contains "cat" / "id" / "ls".
_SHELL_PARAM = re.compile(
    r"[?&](cmd|exec|command|c)=\s*[\"']?(?:"
    r"(whoami|ipconfig|ifconfig|uname|systeminfo|hostname|powershell|pwd)\b|"
    r"(id|ls|dir|cat|net|type|echo)(\s|$|;|\|))", re.I)
_SCANNERS = re.compile(r"(sqlmap|nikto|nmap|nuclei|gobuster|dirbuster|wpscan|masscan|zgrab|"
                       r"acunetix|netsparker|wfuzz|ffuf|feroxbuster|hydra)", re.I)


def _web(events: list[TimelineEvent]) -> list[TimelineEvent]:
    return sorted(e for e in events if e.source_artifact == "WebAccess")


@rule
def detect_web_attacks(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Injection / traversal / exploit attempts per client address (T1190)."""
    m = messages(config.lang)
    by_source: dict[tuple, list[tuple[TimelineEvent, str]]] = defaultdict(list)
    for event in _web(events):
        target = unquote_plus(unquote_plus(event.path or ""))
        for kind, pattern in _ATTACKS:
            if pattern.search(target):
                by_source[(event.host, event.source_host)].append((event, kind))
                break
    findings = []
    for (host, source), hits in by_source.items():
        if len(hits) < 3:
            continue
        ok = [e for e, _k in hits if e.raw.get("Status", "").startswith("2")]
        kinds = sorted({k for _e, k in hits})
        examples = list(dict.fromkeys((e.path or "")[:80] for e, _k in hits))[:3]
        findings.append(Finding(
            title=m["web_attack_title"].format(source=source),
            severity=Severity.MEDIUM if ok else Severity.LOW,
            description=m["web_attack_desc"].format(
                source=source, n=len(hits), kinds=", ".join(kinds), ok=len(ok),
                examples=" | ".join(examples)),
            mitre_techniques=["T1190"], affected_hosts=[host] if host else [],
            supporting_events=[e for e, _k in hits][:200], recommendation=m["web_attack_reco"]))
    return findings


@rule
def detect_web_shells(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Successful requests to script files that look like web shells (T1505.003)."""
    m = messages(config.lang)
    by_target: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _web(events):
        if not event.raw.get("Status", "").startswith("2"):
            continue
        full = event.path or ""
        target = full.split("?", 1)[0]
        if not _SCRIPT_EXT.search(target):
            continue
        suspicious = (_SHELL_NAME.search(target) or _SHELL_PARAM.search(unquote_plus(full))
                      or (_UPLOAD_DIR.search(target) and event.raw.get("Method") == "POST"))
        if suspicious:
            by_target[(event.host, target)].append(event)
    findings = []
    for (host, target), items in by_target.items():
        param = next((unquote_plus(e.path or "") for e in items
                      if _SHELL_PARAM.search(unquote_plus(e.path or ""))), None)
        findings.append(Finding(
            title=m["web_shell_title"].format(target=target),
            severity=Severity.HIGH,
            description=m["web_shell_desc"].format(
                target=target, n=len(items),
                methods=", ".join(sorted({e.raw.get("Method", "?") for e in items})),
                sources=", ".join(sorted({e.source_host or "?" for e in items}))[:120],
                example=f" {param[:120]}" if param else ""),
            mitre_techniques=["T1505.003"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["web_shell_reco"]))
    return findings


@rule
def detect_web_scanners(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Requests from known automated scanners, per client address (T1595)."""
    m = messages(config.lang)
    by_source: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    tools: dict[tuple, set[str]] = defaultdict(set)
    for event in _web(events):
        match = _SCANNERS.search(event.raw.get("UserAgent", ""))
        if match:
            key = (event.host, event.source_host)
            by_source[key].append(event)
            tools[key].add(match.group(1).lower())
    return [Finding(
        title=m["web_scan_title"].format(source=source),
        severity=Severity.LOW,
        description=m["web_scan_desc"].format(source=source, n=len(items),
                                               tools=", ".join(sorted(tools[(host, source)]))),
        mitre_techniques=["T1595"], affected_hosts=[host] if host else [],
        supporting_events=items[:200], recommendation=m["web_scan_reco"])
        for (host, source), items in by_source.items()]
