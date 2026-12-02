"""Identity-compromise rules over Microsoft Entra ID sign-in logs.

* **Country hop** — the same account signs in successfully from two different
  countries within ``entra_travel_window_hours`` (offline stand-in for
  "impossible travel": no geo-IP database, the export's own ``Location`` is used;
  VPN / mobile roaming are the classic false positives, stated in the finding).
* **Legacy authentication** — a SUCCESSFUL sign-in over a protocol that cannot
  do MFA (IMAP, POP, SMTP AUTH, ActiveSync, "Other clients") (T1078.004).
* **MFA fatigue** — repeated MFA denials / timeouts for one account in a short
  window, escalated when a success follows (T1621).
* **Password spraying** — one IP failing for MANY accounts (T1110.003).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers.entra_parser import (
    ENTRA_HOST,
    SOURCE_ARTIFACT,
    country,
    error_code,
    field,
    is_success,
)
from .auth_patterns import hop_baseline_ips
from .engine import DetectionConfig, rule
from .messages import messages

#: Client apps that use legacy (basic) authentication and therefore bypass MFA.
LEGACY_CLIENTS = {"imap4", "pop3", "authenticated smtp", "exchange activesync",
                  "other clients", "exchange web services", "autodiscover",
                  "exchange online powershell", "mapi over http", "offline address book",
                  "outlook anywhere (rpc over http)", "reporting web services",
                  "universal outlook"}
#: Sign-in error code of a FAILED/denied MFA prompt. 50074/50076 ("MFA required")
#: are deliberately absent: every normal MFA sign-in produces that interrupt.
MFA_DENIED_CODES = {"500121"}
#: ``Multifactor authentication result`` wording of a denied prompt.
_MFA_DENIED_WORDS = ("denied", "declined", "fraud", "timed out", "reddedildi")
#: Error codes of a wrong password (spray / brute-force signal).
BAD_PASSWORD_CODES = {"50126", "50053", "50055", "50056"}


def _signins(events: list[TimelineEvent]) -> list[TimelineEvent]:
    return sorted(e for e in events if e.source_artifact == SOURCE_ARTIFACT and e.user)


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _short(values: list[str], limit: int = 8) -> str:
    return ", ".join(values[:limit]) + (f" (+{len(values) - limit})" if len(values) > limit else "")


@rule
def detect_entra_country_hop(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Successful sign-ins of one account from two countries in a short window."""
    m = messages(config.lang)
    window = timedelta(hours=config.entra_travel_window_hours)
    by_user: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _signins(events):
        if is_success(event) and country(event):
            by_user[event.user.lower()].append(event)

    findings = []
    for successes in by_user.values():
        hops: list[tuple[TimelineEvent, TimelineEvent]] = []
        for prev, cur in zip(successes, successes[1:]):
            if country(prev) != country(cur) and cur.timestamp - prev.timestamp <= window:
                hops.append((prev, cur))
        if not hops:
            continue
        lines = [
            m["entra_hop_line"].format(
                t1=_ts(a), c1=country(a), ip1=a.source_host or "?",
                t2=_ts(b), c2=country(b), ip2=b.source_host or "?",
                mins=int((b.timestamp - a.timestamp).total_seconds() // 60))
            for a, b in hops
        ]
        user = hops[0][0].user
        findings.append(Finding(
            title=m["entra_hop_title"].format(user=user),
            severity=Severity.MEDIUM,
            description=m["entra_hop_desc"].format(
                user=user, hours=config.entra_travel_window_hours, hops=" | ".join(lines[:6])),
            mitre_techniques=["T1078.004"], affected_hosts=[ENTRA_HOST],
            supporting_events=list({id(e): e for pair in hops for e in pair}.values()),
            recommendation=m["entra_hop_reco"], not_indicators=hop_baseline_ips(hops),
        ))
    return findings


@rule
def detect_entra_legacy_auth(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Successful sign-ins over legacy (non-MFA) protocols, per account."""
    m = messages(config.lang)
    by_user: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _signins(events):
        client = (field(event, "Client app") or "").lower()
        if is_success(event) and client in LEGACY_CLIENTS:
            by_user[event.user.lower()].append(event)
    findings = []
    for items in by_user.values():
        clients = sorted({field(e, "Client app") or "?" for e in items})
        ips = sorted({e.source_host for e in items if e.source_host})
        findings.append(Finding(
            title=m["entra_legacy_title"].format(user=items[0].user),
            severity=Severity.MEDIUM,
            description=m["entra_legacy_desc"].format(
                user=items[0].user, n=len(items), clients=", ".join(clients),
                ips=_short(ips) or "?", first=_ts(items[0])),
            mitre_techniques=["T1078.004"], affected_hosts=[ENTRA_HOST],
            supporting_events=items, recommendation=m["entra_legacy_reco"],
        ))
    return findings


@rule
def detect_entra_mfa_fatigue(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Repeated MFA denials for one account (push bombing), T1621."""
    from .rules import _brute_force_clusters

    m = messages(config.lang)
    window = timedelta(minutes=config.mfa_fatigue_window_minutes)
    denials: dict[str, list[TimelineEvent]] = defaultdict(list)
    successes: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _signins(events):
        key = event.user.lower()
        if is_success(event):
            successes[key].append(event)
        elif error_code(event) in MFA_DENIED_CODES or any(
            word in (field(event, "Multifactor authentication result") or "").lower()
            for word in _MFA_DENIED_WORDS
        ):
            denials[key].append(event)

    findings = []
    for key, items in denials.items():
        for cluster in _brute_force_clusters(items, window, config.mfa_fatigue_min_denials):
            first, last = cluster[0].timestamp, cluster[-1].timestamp
            hits = [s for s in successes[key] if first <= s.timestamp <= last + window]
            description = m["entra_mfa_desc"].format(
                user=cluster[0].user, n=len(cluster), first=_ts(cluster[0]),
                last=_ts(cluster[-1]),
                ips=_short(sorted({e.source_host for e in cluster if e.source_host})) or "?")
            if hits:
                description += m["entra_mfa_success_note"].format(when=_ts(hits[0]))
            findings.append(Finding(
                title=m["entra_mfa_title"].format(user=cluster[0].user),
                severity=Severity.HIGH if hits else Severity.MEDIUM,
                description=description, mitre_techniques=["T1621"],
                affected_hosts=[ENTRA_HOST], supporting_events=cluster + hits[:1],
                recommendation=m["entra_mfa_reco"],
            ))
    return findings


@rule
def detect_entra_password_spray(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """One IP failing with a wrong password for MANY accounts (T1110.003)."""
    from .rules import _distinct_bursts

    m = messages(config.lang)
    window = timedelta(minutes=config.password_spray_window_minutes)
    by_ip: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in _signins(events):
        if not is_success(event) and error_code(event) in BAD_PASSWORD_CODES and event.source_host:
            by_ip[event.source_host].append(event)
    successes = [e for e in _signins(events) if is_success(e)]

    findings = []
    for ip, failures in by_ip.items():
        for cluster in _distinct_bursts(failures, window, lambda e: e.user.lower(),
                                        config.password_spray_min_users):
            users = sorted({e.user.lower() for e in cluster})
            first, last = cluster[0].timestamp, cluster[-1].timestamp
            hits = [s for s in successes
                    if s.source_host == ip and s.user.lower() in users
                    and first <= s.timestamp <= last + window]
            description = m["entra_spray_desc"].format(
                ip=ip, n=len(cluster), n_users=len(users),
                win=config.password_spray_window_minutes, users=_short(users))
            if hits:
                description += m["entra_spray_success_note"].format(
                    users=_short(sorted({s.user for s in hits})))
            findings.append(Finding(
                title=m["entra_spray_title"].format(ip=ip, n_users=len(users)),
                severity=Severity.HIGH if hits else Severity.MEDIUM,
                description=description, mitre_techniques=["T1110.003"],
                affected_hosts=[ENTRA_HOST], supporting_events=cluster + hits,
                recommendation=m["spray_reco"],
            ))
    return findings
