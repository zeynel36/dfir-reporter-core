"""Findings from imported Hayabusa alerts.

Hayabusa has already evaluated its (large) Sigma/Hayabusa rule set over the EVTX
files; this module only GROUPS those alerts into analyst-facing findings — one per
(rule, host) — so they go through the same triage gate, provenance, ATT&CK
mapping and report pipeline as the built-in rules. Informational alerts stay on
the timeline but do not become findings.

A Hayabusa finding that fires on the same Windows event record as a built-in
finding is folded into it as corroboration (see
:func:`~dfir_reporter.detections.engine._merge_corroborating_findings`).
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import clean
from ..parsers.hayabusa_parser import CHAINSAW_ARTIFACT, SOURCE_ARTIFACT
from .engine import DetectionConfig, rule
from .messages import messages

_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
#: Cap on supporting events kept per finding (all alerts are still counted).
_MAX_SUPPORT = 200


def _techniques(events: list[TimelineEvent]) -> list[str]:
    found: set[str] = set()
    for event in events:
        for column in ("MitreTags", "MitreTactics", "OtherTags"):
            found.update(t.upper() for t in _TECHNIQUE_RE.findall(str(event.raw.get(column) or "")))
    return sorted(found)


@rule
def detect_hayabusa_alerts(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """One finding per (tool, rule, host) for every Hayabusa / Chainsaw alert of
    level low or above."""
    m = messages(config.lang)
    groups: dict[tuple[str, str, str | None], list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if (event.source_artifact not in (SOURCE_ARTIFACT, CHAINSAW_ARTIFACT)
                or event.severity < Severity.LOW):
            continue
        groups[(event.source_artifact, clean(event.raw.get("RuleTitle")) or "?",
                event.host)].append(event)

    findings: list[Finding] = []
    for (tool, title, host), alerts in groups.items():
        alerts.sort()
        level = max(e.severity for e in alerts)
        rule_file = clean(alerts[0].raw.get("RuleFile"))
        sample = clean(alerts[0].raw.get("Details"))
        description = m["hayabusa_desc"].format(
            n=len(alerts), host=host or m["unknown_host"],
            first=alerts[0].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            last=alerts[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        )
        if rule_file:
            description += m["hayabusa_rule"].format(rule=rule_file)
        if sample:
            description += m["hayabusa_sample"].format(sample=sample[:300])
        findings.append(Finding(
            title=m["hayabusa_title"].format(title=title).replace("Hayabusa", tool),
            severity=level,
            description=description,
            mitre_techniques=_techniques(alerts),
            affected_hosts=[host] if host else [],
            supporting_events=alerts[:_MAX_SUPPORT],
            recommendation=m["hayabusa_reco"],
            status="unverified",
            source_engine="chainsaw" if tool == CHAINSAW_ARTIFACT else "hayabusa",
        ))
    return findings
