"""Credential-attack patterns shared by every external login surface.

SSL-VPN, firewall admin, SSH, the AWS console and Google Workspace all reduce to
the same two shapes, evaluated per host / tenant:

* **password guessing** — many failures for ONE account inside the brute-force
  window (threshold ``brute_force_threshold``);
* **password spraying** — ONE source failing for MANY accounts (``password_spray``
  thresholds);

escalated to HIGH "candidate successful" when a success for a targeted account
follows inside the window. A country hop (successes of one account from two
countries within ``entra_travel_window_hours``) is offered for surfaces whose
logs carry a country.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig
from .messages import messages

Predicate = Callable[[TimelineEvent], bool]


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _short(values: list[str], limit: int = 8) -> str:
    return ", ".join(values[:limit]) + (f" (+{len(values) - limit})" if len(values) > limit else "")


def credential_attacks(
    events: list[TimelineEvent], config: DetectionConfig, *, surface_key: str,
    is_fail: Predicate, is_ok: Predicate, techniques: list[str],
) -> list[Finding]:
    """Password-guessing and password-spraying findings for one login surface."""
    from .rules import _brute_force_clusters, _distinct_bursts

    m = messages(config.lang)
    surface = m[surface_key]
    failures = sorted(e for e in events if e.user and is_fail(e))
    successes = sorted(e for e in events if e.user and is_ok(e))
    findings: list[Finding] = []

    def first_success(host, users: set[str], first, last, window, source=None):
        for s in successes:
            if (s.host == host and s.user.lower() in users
                    and (source is None or s.source_host == source)
                    and first <= s.timestamp <= last + window):
                return s
        return None

    # Password guessing: per (host, account).
    window = timedelta(minutes=config.brute_force_window_minutes)
    by_account: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in failures:
        by_account[(event.host, event.user.lower())].append(event)
    for (host, user_key), items in by_account.items():
        for cluster in _brute_force_clusters(items, window, config.brute_force_threshold):
            hit = first_success(host, {user_key}, cluster[0].timestamp,
                                cluster[-1].timestamp, window)
            account = cluster[0].user
            sources = sorted({e.source_host for e in cluster if e.source_host})
            description = m["ext_bf_desc"].format(
                host=host or m["unknown_host"], account=account, n=len(cluster),
                win=config.brute_force_window_minutes, surface=surface,
                sources=_short(sources) or m["unknown_source"])
            if hit:
                description += m["ext_success_note"].format(who=hit.user, when=_ts(hit))
            findings.append(Finding(
                title=(m["ext_bf_success_title"] if hit else m["ext_bf_title"]).format(
                    surface=surface, account=account),
                severity=Severity.HIGH if hit else Severity.MEDIUM,
                description=description, mitre_techniques=list(techniques),
                affected_hosts=[host] if host else [],
                supporting_events=cluster + ([hit] if hit else []),
                recommendation=m["ext_bf_reco"]))

    # Password spraying: per (host, source).
    spray_window = timedelta(minutes=config.password_spray_window_minutes)
    by_source: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in failures:
        if event.source_host:
            by_source[(event.host, event.source_host)].append(event)
    for (host, source), items in by_source.items():
        for cluster in _distinct_bursts(items, spray_window, lambda e: e.user.lower(),
                                        config.password_spray_min_users):
            users = sorted({e.user.lower() for e in cluster})
            hit = first_success(host, set(users), cluster[0].timestamp, cluster[-1].timestamp,
                                spray_window, source=source)
            description = m["ext_spray_desc"].format(
                host=host or m["unknown_host"], source=source, n=len(cluster),
                n_users=len(users), win=config.password_spray_window_minutes,
                surface=surface, users=_short(users))
            if hit:
                description += m["ext_success_note"].format(who=hit.user, when=_ts(hit))
            findings.append(Finding(
                title=(m["ext_spray_success_title"] if hit else m["ext_spray_title"]).format(
                    surface=surface, source=source, n_users=len(users)),
                severity=Severity.HIGH if hit else Severity.MEDIUM,
                description=description,
                mitre_techniques=sorted((set(techniques) | {"T1110.003"}) - {"T1110"}),
                affected_hosts=[host] if host else [],
                supporting_events=cluster + ([hit] if hit else []),
                recommendation=m["ext_bf_reco"]))
    return findings


def hop_baseline_ips(hops) -> list[str]:
    """Source addresses of the location each hop LEFT (the account's prior
    sign-in), unless that address is itself the destination of a hop. They stay
    in the evidence as context but are not indicators: listing them would put
    the employee's own address on a block list."""
    arrived = {b.source_host for _, b in hops if b.source_host}
    return sorted({a.source_host for a, _ in hops
                   if a.source_host and a.source_host not in arrived})


def country_hops(
    events: list[TimelineEvent], config: DetectionConfig, *, surface_key: str,
    is_ok: Predicate, country: Callable[[TimelineEvent], str | None], techniques: list[str],
) -> list[Finding]:
    """Successful logins of one account from two countries within the travel window."""
    m = messages(config.lang)
    window = timedelta(hours=config.entra_travel_window_hours)
    by_user: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in sorted(events):
        if event.user and is_ok(event) and country(event):
            by_user[event.user.lower()].append(event)
    findings = []
    for items in by_user.values():
        hops = [(a, b) for a, b in zip(items, items[1:])
                if country(a) != country(b) and b.timestamp - a.timestamp <= window]
        if not hops:
            continue
        lines = [m["entra_hop_line"].format(
            t1=_ts(a), c1=country(a), ip1=a.source_host or "?", t2=_ts(b), c2=country(b),
            ip2=b.source_host or "?", mins=int((b.timestamp - a.timestamp).total_seconds() // 60))
            for a, b in hops]
        account = hops[0][0].user
        findings.append(Finding(
            title=m["ext_geo_title"].format(surface=m[surface_key], account=account),
            severity=Severity.MEDIUM,
            description=m["ext_geo_desc"].format(
                account=account, hours=config.entra_travel_window_hours,
                surface=m[surface_key], hops=" | ".join(lines[:6])),
            mitre_techniques=list(techniques),
            affected_hosts=sorted({e.host for pair in hops for e in pair if e.host}),
            supporting_events=list({id(e): e for pair in hops for e in pair}.values()),
            recommendation=m["entra_hop_reco"], not_indicators=hop_baseline_ips(hops)))
    return findings
