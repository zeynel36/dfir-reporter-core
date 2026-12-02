"""Business-email-compromise (BEC) rules over the Microsoft 365 Unified Audit Log.

Each rule reads events parsed by :mod:`dfir_reporter.parsers.m365_parser` and
reports the post-compromise moves that matter most in a mailbox takeover:

* inbox rules that forward, redirect, delete or hide mail (T1114.003 / T1564.008);
* mailbox-level forwarding (``Set-Mailbox -ForwardingSmtpAddress``) (T1114.003);
* OAuth application consent — the illicit-consent-grant path (T1528);
* MFA / security-info changes (T1556.006);
* password spraying against the tenant (``UserLoginFailed``) (T1110.003).

"External" means the target address domain differs from the acting user's
domain — a heuristic: a tenant with several accepted domains will see
internal-but-different-domain targets marked external (stated in the finding).
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers.m365_parser import M365_HOST, SOURCE_ARTIFACT, audit_data, parameters
from .engine import DetectionConfig, rule
from .messages import messages

_INBOX_RULE_OPS = {"new-inboxrule", "set-inboxrule", "updateinboxrules"}
_FORWARD_KEYS = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
_MAILBOX_FORWARD_KEYS = ("ForwardingSmtpAddress", "ForwardingAddress")
#: Folders attackers move mail to so the victim does not see replies.
_HIDING_FOLDERS = {"rss feeds", "rss subscriptions", "conversation history", "archive",
                   "junk email", "deleted items"}
_MFA_OPS = {"user registered security info", "user deleted security info",
            "user changed default security info", "admin registered security info",
            "admin deleted security info", "disable strong authentication."}
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TRUE = {"true", "1", "yes"}


def _ual(events: list[TimelineEvent], ops: set[str] | None = None) -> list[TimelineEvent]:
    return sorted(
        e for e in events
        if e.source_artifact == SOURCE_ARTIFACT
        and (ops is None or (e.event_type or "").lower() in ops)
    )


def _domain(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip().lower().rstrip(">")


def _addresses(text: str) -> list[str]:
    return list(dict.fromkeys(a.lower() for a in _EMAIL_RE.findall(text or "")))


def _external(targets: list[str], user: str | None) -> list[str]:
    own = _domain(user)
    return [t for t in targets if own is None or _domain(t) != own]


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _short(values: list[str], limit: int = 8) -> str:
    return ", ".join(values[:limit]) + (f" (+{len(values) - limit})" if len(values) > limit else "")


@rule
def detect_m365_inbox_rules(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Inbox rules that forward/redirect, delete, or move mail out of sight."""
    m = messages(config.lang)
    # user -> [(event, action texts, forward targets, external targets, hides mail)]
    flagged: dict[str, list[tuple]] = defaultdict(list)
    for event in _ual(events, _INBOX_RULE_OPS):
        params = parameters(audit_data(event))
        targets = _addresses(" ".join(params.get(k, "") for k in _FORWARD_KEYS))
        if event.event_type.lower() == "updateinboxrules":
            # Outlook-client rules: actions are serialized inside RuleActions.
            targets = targets or _addresses(params.get("RuleActions", ""))
        hides = (
            params.get("DeleteMessage", "").lower() in _TRUE
            or params.get("SoftDeleteMessage", "").lower() in _TRUE
            or params.get("MoveToFolder", "").strip().lower() in _HIDING_FOLDERS
            or bool(re.search(r"\b(Delete|PermanentDelete)\b", params.get("RuleActions", "")))
        )
        if not targets and not hides:
            continue
        name = params.get("Name") or params.get("Identity") or event.path or "?"
        actions = []
        if targets:
            actions.append(m["m365_act_forward"].format(targets=_short(targets)))
        if hides:
            actions.append(m["m365_act_hide"])
        flagged[event.user or m["unknown_account"]].append(
            (event, f"'{name}' — " + "; ".join(actions), targets,
             _external(targets, event.user), hides))

    findings = []
    for user, items in flagged.items():
        external = sorted({t for *_x, ext, _h in items for t in ext})
        forwards = any(targets for _e, _a, targets, *_ in items)
        hides = any(h for *_x, h in items)
        severity = Severity.HIGH if (external or hides) else Severity.MEDIUM
        techniques = sorted(
            ({"T1114.003"} if forwards else set()) | ({"T1564.008"} if hides else set())
        )
        lines = [f"{_ts(e)} {e.event_type}: {text}" for e, text, *_ in items]
        description = m["m365_rule_desc"].format(user=user, n=len(items), rules=" | ".join(lines))
        if external:
            description += m["m365_external_note"].format(targets=_short(external))
        findings.append(Finding(
            title=m["m365_rule_title"].format(user=user),
            severity=severity, description=description,
            mitre_techniques=techniques,
            affected_hosts=[M365_HOST], supporting_events=[e for e, *_ in items],
            recommendation=m["m365_rule_reco"],
        ))
    return findings


@rule
def detect_m365_mailbox_forwarding(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Mailbox-level forwarding set with Set-Mailbox (T1114.003)."""
    m = messages(config.lang)
    by_mailbox: dict[str, list[tuple[TimelineEvent, list[str]]]] = defaultdict(list)
    for event in _ual(events, {"set-mailbox"}):
        params = parameters(audit_data(event))
        targets = _addresses(" ".join(params.get(k, "") for k in _MAILBOX_FORWARD_KEYS))
        if not targets:
            continue
        mailbox = params.get("Identity") or event.path or event.user or m["unknown_account"]
        by_mailbox[mailbox].append((event, targets))

    findings = []
    for mailbox, items in by_mailbox.items():
        targets = sorted({t for _e, ts in items for t in ts})
        mailbox_owner = mailbox if "@" in mailbox else items[0][0].user
        external = _external(targets, mailbox_owner)
        actors = sorted({e.user for e, _t in items if e.user})
        description = m["m365_fwd_desc"].format(
            mailbox=mailbox, targets=_short(targets), actors=_short(actors) or "?",
            when=_ts(items[0][0]))
        if external:
            description += m["m365_external_note"].format(targets=_short(external))
        findings.append(Finding(
            title=m["m365_fwd_title"].format(mailbox=mailbox),
            severity=Severity.HIGH if external else Severity.MEDIUM,
            description=description, mitre_techniques=["T1114.003"],
            affected_hosts=[M365_HOST], supporting_events=[e for e, _t in items],
            recommendation=m["m365_fwd_reco"],
        ))
    return findings


@rule
def detect_m365_oauth_consent(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Consent granted to an OAuth application (illicit consent grant, T1528)."""
    m = messages(config.lang)
    findings = []
    for event in _ual(events, {"consent to application."}):
        data = audit_data(event)
        admin = any(
            isinstance(prop, dict) and "IsAdminConsent" in str(prop.get("Name"))
            and str(prop.get("NewValue")).strip().lower() in _TRUE
            for prop in data.get("ModifiedProperties") or []
        )
        app = None
        for target in data.get("Target") or []:
            if isinstance(target, dict) and target.get("Type") in (1, "1") and target.get("ID"):
                app = str(target["ID"])
                break
        app = app or event.path or "?"
        findings.append(Finding(
            title=m["m365_consent_title"].format(app=app, user=event.user or "?"),
            severity=Severity.HIGH if admin else Severity.MEDIUM,
            description=m["m365_consent_desc"].format(
                user=event.user or "?", app=app, when=_ts(event),
                scope=m["m365_consent_admin"] if admin else m["m365_consent_user"]),
            mitre_techniques=["T1528"], affected_hosts=[M365_HOST],
            supporting_events=[event], recommendation=m["m365_consent_reco"],
        ))
    return findings


@rule
def detect_m365_mfa_change(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Security-info / MFA method changes per account (T1556.006)."""
    m = messages(config.lang)
    by_target: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _ual(events):
        op = (event.event_type or "").lower()
        if op in _MFA_OPS or (
            op == "update user." and "StrongAuthentication" in str(audit_data(event))
        ):
            target = event.path if op.startswith(("admin", "disable", "update")) else event.user
            by_target[target or event.user or m["unknown_account"]].append(event)
    findings = []
    for target, items in by_target.items():
        ops = list(dict.fromkeys(f"{_ts(e)} {e.event_type} ({e.user or '?'})" for e in items))
        findings.append(Finding(
            title=m["m365_mfa_title"].format(user=target),
            severity=Severity.MEDIUM,
            description=m["m365_mfa_desc"].format(user=target, ops=" | ".join(ops[:8])),
            mitre_techniques=["T1556.006"], affected_hosts=[M365_HOST],
            supporting_events=items, recommendation=m["m365_mfa_reco"],
        ))
    return findings


@rule
def detect_m365_password_spray(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """One client IP failing sign-in for MANY accounts (T1110.003)."""
    from .rules import _distinct_bursts

    m = messages(config.lang)
    window = timedelta(minutes=config.password_spray_window_minutes)
    by_ip: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _ual(events, {"userloginfailed"}):
        if event.source_host and event.user:
            by_ip[event.source_host].append(event)
    logins = _ual(events, {"userloggedin"})

    findings = []
    for ip, failures in by_ip.items():
        for cluster in _distinct_bursts(failures, window, lambda e: e.user.lower(),
                                        config.password_spray_min_users):
            users = sorted({e.user.lower() for e in cluster})
            first, last = cluster[0].timestamp, cluster[-1].timestamp
            hits = [s for s in logins
                    if s.source_host == ip and s.user and s.user.lower() in users
                    and first <= s.timestamp <= last + window]
            description = m["m365_spray_desc"].format(
                ip=ip, n=len(cluster), n_users=len(users),
                win=config.password_spray_window_minutes, users=_short(users))
            if hits:
                description += m["m365_spray_success_note"].format(
                    users=_short(sorted({s.user for s in hits})))
            findings.append(Finding(
                title=m["m365_spray_title"].format(ip=ip, n_users=len(users)),
                severity=Severity.HIGH if hits else Severity.MEDIUM,
                description=description, mitre_techniques=["T1110.003"],
                affected_hosts=[M365_HOST], supporting_events=cluster + hits,
                recommendation=m["spray_reco"],
            ))
    return findings
