"""Multi-stage intrusion chains: findings on one host that cover several ATT&CK
tactics inside a time window are summarised as ONE storyline finding.

Individual rules each see one step — a macro spawning PowerShell, Mimikatz in
Prefetch, a PsExec service, rclone uploading 2 GB. An analyst (and a manager
reading the executive summary) needs the sequence: *initial access →
execution → credential access → lateral movement → exfiltration on WS07
between 09:12 and 11:40*. This pass runs after all rules, over the genuine
findings only (benign / informational ones and the weak off-hours signal are
ignored), and adds a chain finding per host when at least
``chain_min_tactics`` distinct tactics fall inside ``chain_window_hours``.

The chain is HIGH; CRITICAL when it spans four or more tactics or reaches
exfiltration / impact. It does not replace the step findings — each keeps its
own verdict — and it is itself a finding the analyst reviews.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from ..models import Finding, Severity
from .messages import messages

logger = logging.getLogger(__name__)

#: Kill-chain order of the tactics a chain can contain (ATT&CK Enterprise + ICS).
_ORDER = ["reconnaissance", "initial_access", "execution", "persistence",
          "privilege_escalation", "defense_evasion", "credential_access", "discovery",
          "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
          "ics_impair_process_control", "ics_inhibit_response"]
_SEVERE = {"exfiltration", "impact", "ics_impair_process_control", "ics_inhibit_response"}
#: Weak on its own (off-hours logon): never counts as a chain step.
_WEAK = {"T1078"}


def _tactic_catalog() -> dict[str, str]:
    from ..attack_catalog import TECHNIQUES

    return {tid: tactic for tid, (tactic, _name, _desc) in TECHNIQUES.items()}


def _tactics(finding: Finding, catalog: dict[str, str]) -> set[str]:
    out = set()
    for raw in finding.mitre_techniques:
        tid = raw.strip().upper()
        if tid in _WEAK:
            continue
        tactic = catalog.get(tid) or catalog.get(tid.split(".")[0])
        if tactic:
            out.add(tactic)
    return out


def _first_seen(finding: Finding):
    return min((e.timestamp for e in finding.supporting_events), default=None)


#: Timestamp kinds that are not when the activity happened (PowerShell history:
#: the file's modified time). A finding resting only on such events has no time
#: to place in a chain window or a campaign order.
_UNTIMED = {"history_file_modified"}


def _untimed(finding: Finding) -> bool:
    return bool(finding.supporting_events) and all(
        e.timestamp_type in _UNTIMED for e in finding.supporting_events)


def add_intrusion_chains(findings: list[Finding], config) -> list[Finding]:
    """Append one storyline finding per host whose genuine findings form a chain."""
    if config.chain_min_tactics <= 1:
        return findings
    from ..attack_catalog import _tactic_name

    catalog = _tactic_catalog()
    window = timedelta(hours=config.chain_window_hours)
    steps: dict[str, list[tuple]] = {}
    for finding in findings:
        if finding.benign_reason or finding.severity < Severity.MEDIUM or _untimed(finding):
            continue
        tactics = _tactics(finding, catalog)
        start = _first_seen(finding)
        if not tactics or start is None:
            continue
        for host in finding.affected_hosts:
            steps.setdefault(host, []).append((start, finding, tactics))
    m = messages(config.lang)
    added = []
    for host, items in steps.items():
        items.sort(key=lambda item: item[0])
        best: list[tuple] = []
        best_tactics: set[str] = set()
        lo = 0
        for hi in range(len(items)):
            while items[hi][0] - items[lo][0] > window:
                lo += 1
            span = items[lo:hi + 1]
            span_tactics = set().union(*(t for _, _, t in span))
            if len(span_tactics) > len(best_tactics):
                best, best_tactics = span, span_tactics
        if len(best_tactics) < config.chain_min_tactics:
            continue
        ordered = [t for t in _ORDER if t in best_tactics]
        names = [_tactic_name(t, config.lang) for t in ordered]
        lines = [f"{start:%Y-%m-%d %H:%M} — "
                 f"{', '.join(_tactic_name(t, config.lang) for t in _ORDER if t in tactics)}"
                 f" — {finding.title}" for start, finding, tactics in best]
        severity = (Severity.CRITICAL if len(best_tactics) >= 4 or best_tactics & _SEVERE
                    else Severity.HIGH)
        support, seen = [], set()
        for _, finding, _ in best:
            for event in finding.supporting_events[:20]:
                if id(event) not in seen:
                    seen.add(id(event))
                    support.append(event)
        support.sort()
        techniques = sorted({t for _, f, _ in best for t in f.mitre_techniques if t not in _WEAK})
        added.append(Finding(
            title=m["chain_title"].format(host=host, chain=" → ".join(names)),
            severity=severity,
            description=m["chain_desc"].format(
                host=host, n=len(best), k=len(best_tactics), first=f"{best[0][0]:%Y-%m-%d %H:%M}",
                last=f"{best[-1][0]:%Y-%m-%d %H:%M}", steps="; ".join(lines)),
            mitre_techniques=techniques, affected_hosts=[host], supporting_events=support[:200],
            recommendation=m["chain_reco"], status="unverified", source_engine="correlation"))
        logger.info("Intrusion chain on %s: %d tactic(s) from %d finding(s)",
                    host, len(best_tactics), len(best))
    findings.extend(added)
    return findings


#: Comment that marks a chain verdict as DERIVED (recomputed on every gate check)
#: rather than set by the analyst (left alone).
DERIVED_MARK = "[derived from step verdicts]"


def chain_steps(chain: Finding, findings: list[Finding]) -> list[Finding]:
    """The step findings behind a chain / campaign summary, in time order: the
    other findings on its hosts that share its supporting events."""
    ids = {id(e) for e in chain.supporting_events}
    steps = [f for f in findings if f is not chain and f.source_engine != "correlation"
             and set(f.affected_hosts) & set(chain.affected_hosts)
             and any(id(e) in ids for e in f.supporting_events)]
    return sorted(steps, key=lambda f: _first_seen(f) or datetime.max.replace(tzinfo=timezone.utc))


def story_steps(chain: Finding, findings: list[Finding], lang: str) -> list[dict]:
    """Display data for a chain: one dict per step (time, host, tactic key and
    name, title, severity name) — shared by the report figure and the GUI."""
    from ..attack_catalog import _tactic_name

    catalog = _tactic_catalog()
    out = []
    for step in chain_steps(chain, findings):
        tactics = [t for t in _ORDER if t in _tactics(step, catalog)]
        if not tactics:
            continue
        out.append({"time": _first_seen(step), "host": (step.affected_hosts or ["?"])[0],
                    "tactic": tactics[0], "tactic_name": _tactic_name(tactics[0], lang),
                    "title": step.title, "severity": str(step.effective_severity),
                    "finding": step})
    return out


def derive_chain_verdicts(findings: list[Finding]) -> None:
    """Give each chain the verdict its steps support, unless the analyst set one.

    A chain is a summary: it should not need a separate review, and an old
    triage file must not be blocked by it. Steps are the other findings on the
    chain's host that share its supporting events. All steps confirmed /
    likely -> the chain is ``confirmed`` (all confirmed) or ``likely``; some
    steps rejected but two or more still final -> ``likely``; fewer ->
    ``false_positive``. While any step is unreviewed the chain stays unreviewed.
    """
    from ..models import FINAL_VERDICTS

    for chain in findings:
        if chain.source_engine != "correlation":
            continue
        if chain.analyst_verdict is not None and chain.analyst_comment != DERIVED_MARK:
            continue  # the analyst decided explicitly
        steps = chain_steps(chain, findings)
        verdicts = [s.analyst_verdict for s in steps]
        if not steps or any(v is None or v == "needs_review" for v in verdicts):
            chain.analyst_verdict, chain.analyst_comment = None, None
            continue
        kept = [v for v in verdicts if v in FINAL_VERDICTS]
        if len(kept) == len(verdicts):
            verdict = "confirmed" if all(v == "confirmed" for v in kept) else "likely"
        else:
            verdict = "likely" if len(kept) >= 2 else "false_positive"
        chain.analyst_verdict, chain.analyst_comment = verdict, DERIVED_MARK


# --------------------------------------------------------------------------- #
# Campaign: compromised hosts linked by lateral movement
# --------------------------------------------------------------------------- #
_LOCAL = {"", "-", "::1", "127.0.0.1", "localhost"}


def _short(name: str) -> str:
    name = name.strip()
    return name if not name or name[0].isdigit() else name.split(".", 1)[0]


def _lateral_links(events, hosts: set[str]) -> dict[tuple[str, str], list]:
    """``(source host, target host) -> events`` between hosts of ``hosts``: remote
    logons (4624 type 3 / 10, source = WorkstationName or source address) and
    ShellBags admin-share browsing (``\\\\TARGET\\C$``)."""
    import re

    from ..parsers._common import payload_fields, pget, to_int

    by_lower = {h.lower(): h for h in hosts}
    share = re.compile(r"^\\\\([^\\]+)\\([a-z]\$|admin\$)", re.IGNORECASE)
    links: dict[tuple[str, str], list] = {}
    for event in events:
        src = dst = None
        if (event.event_id == 4624 and event.host
                and str(event.raw.get("Channel") or "").lower() == "security"):
            fields = payload_fields(event.raw)
            if to_int(pget(fields, "LogonType")) not in (3, 10):
                continue
            src = pget(fields, "WorkstationName") or event.source_host or ""
            dst = event.host
        elif event.source_artifact == "ShellBags" and event.host:
            match = share.match(event.path or "")
            if not match:
                continue
            src, dst = event.host, match.group(1)
        else:
            continue
        src, dst = by_lower.get(_short(src).lower()), by_lower.get(_short(dst).lower())
        if src and dst and src != dst and src.lower() not in _LOCAL:
            links.setdefault((src, dst), []).append(event)
    return links


def add_campaigns(findings: list[Finding], events, config) -> list[Finding]:
    """One finding per group of compromised hosts connected by lateral movement."""
    if config.chain_min_tactics <= 1:
        return findings
    first: dict[str, object] = {}
    worst: dict[str, Severity] = {}
    for finding in findings:
        if (finding.benign_reason or finding.severity < Severity.MEDIUM
                or finding.source_engine == "correlation"
                or set(finding.mitre_techniques) <= _WEAK or _untimed(finding)):
            continue
        start = _first_seen(finding)
        for host in finding.affected_hosts:
            if start is not None and (host not in first or start < first[host]):
                first[host] = start
            worst[host] = max(worst.get(host, Severity.INFO), finding.severity)
    if len(first) < 2:
        return findings
    links = _lateral_links(events, set(first))
    if not links:
        return findings
    parent = {h: h for h in first}

    def root(h: str) -> str:
        while parent[h] != h:
            parent[h] = parent[parent[h]]
            h = parent[h]
        return h

    for src, dst in links:
        parent[root(src)] = root(dst)
    groups: dict[str, list[str]] = {}
    for host in first:
        groups.setdefault(root(host), []).append(host)
    m = messages(config.lang)
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda h: first[h])
        inside = {(s, d): ev for (s, d), ev in links.items() if s in members and d in members}
        support, seen = [], set()
        for evs in inside.values():
            for event in sorted(evs)[:10]:
                if id(event) not in seen:
                    seen.add(id(event))
                    support.append(event)
        for finding in findings:
            if finding.source_engine != "correlation" and set(finding.affected_hosts) & set(members):
                for event in finding.supporting_events[:5]:
                    if id(event) not in seen:
                        seen.add(id(event))
                        support.append(event)
        support.sort()
        severity = (Severity.CRITICAL if len(members) >= 3
                    or any(worst[h] >= Severity.CRITICAL for h in members) else Severity.HIGH)
        hops = "; ".join(f"{s} → {d} ({len(ev)})" for (s, d), ev in
                         sorted(inside.items(), key=lambda kv: min(e.timestamp for e in kv[1])))
        findings.append(Finding(
            title=m["camp_title"].format(n=len(members), path=" → ".join(members)),
            severity=severity,
            description=m["camp_desc"].format(
                n=len(members), hosts=", ".join(members), first=f"{first[members[0]]:%Y-%m-%d %H:%M}",
                hops=hops),
            mitre_techniques=["T1021"], affected_hosts=list(members),
            supporting_events=support[:200], recommendation=m["camp_reco"],
            status="unverified", source_engine="correlation"))
        logger.info("Campaign across %d host(s): %s", len(members), ", ".join(members))
    return findings


def campaign_view(campaign: Finding, findings: list[Finding]) -> tuple[list[dict], list[dict]]:
    """Display data for a campaign: stations (host, first activity, worst
    severity, finding count) in its host order, and hops recomputed from its own
    supporting events (remote logons / admin-share access)."""
    steps = chain_steps(campaign, findings)
    stations = []
    for host in campaign.affected_hosts:
        mine = [f for f in steps if host in f.affected_hosts]
        stamps = [e.timestamp for f in mine for e in f.supporting_events]
        stations.append({"host": host, "first": min(stamps) if stamps else None,
                         "severity": str(max((f.severity for f in mine),
                                             default=campaign.severity)),
                         "count": len(mine)})
    links = _lateral_links(campaign.supporting_events, set(campaign.affected_hosts))
    hops = [{"src": src, "dst": dst, "count": len(events)}
            for (src, dst), events in sorted(links.items(),
                                             key=lambda kv: min(e.timestamp for e in kv[1]))]
    return stations, hops
