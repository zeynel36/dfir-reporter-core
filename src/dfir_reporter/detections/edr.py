"""Findings from imported EDR alerts (Defender for Endpoint, CrowdStrike, ...).

Like imported Hayabusa alerts, the vendor already decided these are worth an
alert; this module only groups them per (alert title, device) so they go through
the same triage gate, provenance and report pipeline. Informational alerts stay
on the timeline only.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from .messages import messages

EDR_ARTIFACTS = frozenset({"Defender", "CrowdStrike", "EDR"})
_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


@rule
def detect_edr_alerts(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """One finding per (EDR alert title, device) for alerts of severity low and above."""
    m = messages(config.lang)
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.source_artifact in EDR_ARTIFACTS and event.severity >= Severity.LOW:
            groups[(event.source_artifact, event.raw.get("AlertTitle") or "?", event.host)].append(event)
    findings = []
    for (vendor, title, host), alerts in groups.items():
        alerts.sort()
        techniques = sorted({t.upper() for e in alerts for t in _TECHNIQUE_RE.findall(
            f"{e.raw.get('Technique', '')} {e.raw.get('Category', '')}")})
        description = m["edr_desc"].format(
            vendor=vendor, n=len(alerts), host=host or m["unknown_host"],
            first=alerts[0].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            last=alerts[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S"))
        cmd = next((e.raw.get("CommandLine") for e in alerts if e.raw.get("CommandLine")), None)
        if cmd:
            description += m["edr_cmd"].format(cmd=cmd[:200])
        findings.append(Finding(
            title=m["edr_title"].format(title=title, vendor=vendor),
            severity=max(e.severity for e in alerts), description=description,
            mitre_techniques=techniques, affected_hosts=[host] if host else [],
            supporting_events=alerts[:200], recommendation=m["edr_reco"],
            status="unverified", source_engine="edr"))
    return findings
