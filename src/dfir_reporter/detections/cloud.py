"""Cloud control-plane rules: AWS CloudTrail, Azure Activity Log, Google Workspace.

Each rule groups matching operations per (cloud scope, category, acting identity)
into one finding. Categories:

* AWS — console password attacks; root account use; CloudTrail / GuardDuty /
  Config / flow-log tampering (T1562.008); administrator policy attachment,
  access keys or login profiles for another user (T1098.001 / T1098.003);
  security-group ingress opened to 0.0.0.0/0 (T1562.007).
* Azure — diagnostic settings / activity log alerts deleted (T1562.008); role
  assignments (T1098.003); VM run command / extension write (T1651); NSG rules
  written (T1562.007). Failed operations are ignored.
* Google Workspace — login password attacks; suspicious-login / government-attack
  warnings (T1078.004); OAuth authorizations (T1528); admin role grants
  (T1098.003); forwarding-related setting changes (T1114.003, matched by name —
  best effort).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable

from ..models import Finding, Severity, TimelineEvent
from ..parsers.cloud_parser import AWS_ARTIFACT, AZURE_ARTIFACT, GWS_ARTIFACT, record
from .auth_patterns import credential_attacks
from .engine import DetectionConfig, rule
from .messages import messages

#: category -> (message key, severity, techniques)
_CATEGORY = {
    "root": ("cloud_root", Severity.HIGH, ["T1078.004"]),
    "logging": ("cloud_logging", Severity.HIGH, ["T1562.008"]),
    "priv": ("cloud_priv", Severity.MEDIUM, ["T1098.003"]),
    "priv_high": ("cloud_priv", Severity.HIGH, ["T1098.001", "T1098.003"]),
    "open_fw": ("cloud_open_fw", Severity.MEDIUM, ["T1562.007"]),
    "runcmd": ("cloud_runcmd", Severity.MEDIUM, ["T1651"]),
    "suspicious_login": ("cloud_suspicious_login", Severity.HIGH, ["T1078.004"]),
    "oauth": ("cloud_oauth", Severity.MEDIUM, ["T1528"]),
    "forward": ("cloud_forward", Severity.MEDIUM, ["T1114.003"]),
}


def _grouped(events: list[TimelineEvent], classify: Callable[[TimelineEvent], str | None],
             config: DetectionConfig) -> list[Finding]:
    m = messages(config.lang)
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in sorted(events):
        category = classify(event)
        if category:
            groups[(event.host, category, event.user or "?")].append(event)
    findings = []
    for (scope, category, actor), items in groups.items():
        key, severity, techniques = _CATEGORY[category]
        lines = list(dict.fromkeys(
            f"{e.timestamp:%Y-%m-%d %H:%M:%S} {e.event_type} ({actor}, {e.source_host or '?'})"
            for e in items))
        findings.append(Finding(
            title=m["cloud_title"].format(scope=scope, what=f"{m[key]} — {actor}"),
            severity=severity,
            description=m["cloud_desc"].format(scope=scope, n=len(items),
                                               lines=" | ".join(lines[:8])),
            mitre_techniques=list(techniques), affected_hosts=[scope] if scope else [],
            supporting_events=items[:200], recommendation=m["cloud_reco"]))
    return findings


# --------------------------------------------------------------------------- #
# AWS
# --------------------------------------------------------------------------- #
_AWS_LOGGING = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
                "DeleteDetector", "DeleteFlowLogs", "DeleteConfigurationRecorder",
                "StopConfigurationRecorder", "DeleteDeliveryChannel"}
_AWS_POLICY = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
               "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"}
#: An inline policy granting every action (policy documents arrive as JSON
#: strings inside requestParameters, so quotes may be escaped once).
_ACTION_STAR = re.compile(r'Action\\*"\s*:\s*\\*"\*\\*"')


def _console(outcome: str):
    def check(event: TimelineEvent) -> bool:
        if event.source_artifact != AWS_ARTIFACT or event.event_type != "ConsoleLogin":
            return False
        return (record(event).get("responseElements") or {}).get("ConsoleLogin") == outcome
    return check


def _aws_category(event: TimelineEvent) -> str | None:
    if event.source_artifact != AWS_ARTIFACT:
        return None
    rec = record(event)
    if rec.get("errorCode"):
        return None
    name = event.event_type
    params = rec.get("requestParameters") or {}
    identity = rec.get("userIdentity") or {}
    if name in _AWS_LOGGING:
        return "logging"
    if name in _AWS_POLICY:
        text = json.dumps(params)
        admin = "AdministratorAccess" in text or bool(_ACTION_STAR.search(text))
        return "priv_high" if admin else "priv"
    if name in ("CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"):
        target = params.get("userName") if isinstance(params, dict) else None
        actor = identity.get("userName")
        return "priv_high" if target and target != actor else "priv"
    if name == "AuthorizeSecurityGroupIngress" and ("0.0.0.0/0" in json.dumps(params)
                                                     or "::/0" in json.dumps(params)):
        return "open_fw"
    if identity.get("type") == "Root" and rec.get("eventType") != "AwsServiceEvent":
        return "root"
    return None


@rule
def detect_aws_console_attacks(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """AWS console password guessing / spraying (CloudTrail ConsoleLogin)."""
    return credential_attacks(events, config, surface_key="surf_aws",
                              is_fail=_console("Failure"), is_ok=_console("Success"),
                              techniques=["T1110", "T1078.004"])


@rule
def detect_aws_control_plane(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Root use, logging tampering, privilege changes and open security groups."""
    return _grouped(events, _aws_category, config)


# --------------------------------------------------------------------------- #
# Azure
# --------------------------------------------------------------------------- #
def _azure_category(event: TimelineEvent) -> str | None:
    if event.source_artifact != AZURE_ARTIFACT:
        return None
    rec = record(event)
    status = (rec.get("_status") or "").lower()
    if status in ("failed", "failure"):
        return None
    op = (rec.get("_operation") or event.event_type or "").lower()
    if op.endswith(("diagnosticsettings/delete", "activitylogalerts/delete",
                    "logprofiles/delete", "flowlogs/delete")):
        return "logging"
    if op.endswith("roleassignments/write"):
        return "priv"
    if op.endswith(("runcommand/action", "virtualmachines/extensions/write",
                    "runcommands/write")):
        return "runcmd"
    if op.endswith("securityrules/write"):
        return "open_fw"
    return None


@rule
def detect_azure_control_plane(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Logging removal, role assignments, VM run commands and NSG rule writes."""
    return _grouped(events, _azure_category, config)


# --------------------------------------------------------------------------- #
# Google Workspace
# --------------------------------------------------------------------------- #
def _gws(name: str):
    return lambda e: e.source_artifact == GWS_ARTIFACT and e.event_type == name


def _gws_category(event: TimelineEvent) -> str | None:
    if event.source_artifact != GWS_ARTIFACT:
        return None
    app, _, name = event.event_type.partition(":")
    lname = name.lower()
    if app == "login" and (lname.startswith("suspicious_login") or lname == "gov_attack_warning"
                           or lname.startswith("account_disabled_hijacked")):
        return "suspicious_login"
    if app == "token" and lname == "authorize":
        return "oauth"
    if app == "admin" and name.upper() in ("ASSIGN_ROLE", "GRANT_ADMIN_PRIVILEGE",
                                           "GRANT_DELEGATED_ADMIN_PRIVILEGES"):
        return "priv"
    if "forward" in lname:
        return "forward"
    return None


@rule
def detect_gws_login_attacks(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Google Workspace password guessing / spraying (login_failure)."""
    return credential_attacks(events, config, surface_key="surf_gws",
                              is_fail=_gws("login:login_failure"),
                              is_ok=_gws("login:login_success"), techniques=["T1110"])


@rule
def detect_gws_account_events(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """Suspicious-login warnings, OAuth grants, admin role grants, forwarding."""
    return _grouped(events, _gws_category, config)
