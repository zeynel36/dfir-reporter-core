"""Cross-artifact correlation rules.

Correlates *execution evidence* (Prefetch runs, Amcache inventory entries)
with file-system evidence (MFT) so the report can say not just "a suspicious
file existed" but "a suspicious file existed AND was executed" — two independent
artifacts corroborating one another, which is a materially stronger finding than
either alone.

Three finding shapes, emitted by one rule with internal de-duplication (a file
never produces more than one finding):

* **Cross-artifact (HIGH)** — the same file name appears both in the MFT in a
  suspicious location and in Prefetch/Amcache execution records.
* **Suspicious-location execution (HIGH)** — Prefetch shows a program running
  from a suspicious location (Temp, Public, Recycle Bin, ...).
* **Suspicious-location inventory (MEDIUM)** — only an Amcache entry exists for
  a program in a suspicious location (presence + likely execution).

Location lists and exclusions are shared with the MFT rules
(``mft_suspicious_locations`` / ``mft_exclude_dirs`` / ``mft_known_tool_patterns``)
so one configuration governs "what counts as suspicious" everywhere.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from .messages import messages

logger = logging.getLogger(__name__)

#: Cap on MFT supporting events attached to a cross-artifact finding.
_MAX_MFT_SUPPORT = 5


def _norm_path(path: str) -> str:
    """Lowercase, unify slashes, and anchor with a leading backslash so directory
    patterns (``\\users\\public\\``) match regardless of drive prefix or slash style."""
    return "\\" + path.lower().replace("/", "\\").lstrip("\\")


def _is_suspicious(event: TimelineEvent, config: DetectionConfig) -> bool:
    """True when the event's path sits in a configured suspicious location and is
    not excluded (analyst toolkit dirs, known forensic-tool patterns)."""
    if not event.path:
        return False
    normalized = _norm_path(event.path)
    haystack = f"{(event.filename or '').lower()} {normalized}"
    if any(excl.lower() in normalized for excl in config.mft_exclude_dirs if excl):
        return False
    if any(pat.lower() in haystack for pat in config.mft_known_tool_patterns if pat):
        return False
    return any(loc.lower() in normalized for loc in config.mft_suspicious_locations if loc)


@rule
def detect_execution_evidence(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Suspicious-location execution + MFT×Prefetch cross-artifact corroboration.

    Groups Prefetch/Amcache evidence per file name (case-insensitive; prefetch
    names are uppercase, MFT/Amcache preserve case) and emits exactly one finding
    per file, preferring the strongest shape available.

    Deliberately asserts NO ATT&CK technique and caps severity at MEDIUM. These
    artifacts answer "did this run / was it here", not "was it malicious" and not
    "who caused it":

    * Prefetch proves EXECUTION (and when), nothing about intent.
    * Amcache proves PRESENCE in the inventory; it is not execution evidence.
    * MFT proves the file EXISTED at a path.

    In particular T1204 (User Execution) is not mapped: it claims a user was lured
    into running something, which needs evidence these artifacts cannot carry (they
    hold no user/SID — process creation 4688 or Sysmon 1 would). Nor is any other
    technique substituted, because guessing one would relabel a mechanical
    correlation as an attributed adversary behaviour. A real analyst-supplied IOC
    hit is a SEPARATE finding from :mod:`~dfir_reporter.detections.ioc_match`
    (``source_engine="ioc"``) and is unaffected by this.
    """
    m = messages(config.lang)

    prefetch: dict[str, list[TimelineEvent]] = defaultdict(list)
    amcache: dict[str, list[TimelineEvent]] = defaultdict(list)
    mft: dict[str, list[TimelineEvent]] = defaultdict(list)
    shim: dict[str, list[TimelineEvent]] = defaultdict(list)
    executable_exts = tuple(ext.lower() for ext in config.mft_executable_extensions)

    for event in events:
        if not event.filename:
            continue
        key = event.filename.strip().lower()
        if event.source_artifact == "Prefetch":
            if _is_suspicious(event, config):
                prefetch[key].append(event)
        elif event.source_artifact == "Amcache":
            # OS components are inventoried everywhere; not execution evidence.
            if str(event.raw.get("IsOsComponent", "")).strip().lower() == "true":
                continue
            if _is_suspicious(event, config):
                amcache[key].append(event)
        elif event.source_artifact == "MFT":
            if key.endswith(executable_exts) and _is_suspicious(event, config):
                mft[key].append(event)
        elif event.source_artifact == "ShimCache":
            if _is_suspicious(event, config):
                shim[key].append(event)

    def hosts_of(events: list[TimelineEvent]) -> list[str]:
        # Prefetch/Amcache carry no host natively, but --host attribution (or an
        # MFT event) may have set one — surface it so the finding is attributed.
        return sorted({e.host for e in events if e.host})

    findings: list[Finding] = []
    for key in sorted(set(prefetch) | set(amcache) | set(shim)):
        runs = sorted(prefetch.get(key, []))
        inventory = sorted(amcache.get(key, []))
        shims = sorted(shim.get(key, []))
        if not runs and not inventory:
            # ShimCache alone: the file was there (when it was last modified),
            # not that or when it ran.
            sample = shims[0]
            findings.append(Finding(
                title=m["presence_susp_title"].format(name=sample.filename or key),
                severity=Severity.MEDIUM,
                description=m["shim_susp_desc"].format(
                    name=sample.filename or key, path=sample.path or key),
                mitre_techniques=[], affected_hosts=hosts_of(shims), supporting_events=shims,
                recommendation=m["exec_susp_reco"]))
            continue
        execution = runs + inventory + shims
        sample = (runs or inventory)[0]
        display = sample.filename or key
        path = sample.path or display

        if key in mft:
            # Strongest shape available here: file present on disk (MFT) AND
            # executed. Still only EXECUTION + PRESENCE — see the note below.
            support = sorted(mft[key])[:_MAX_MFT_SUPPORT] + execution
            findings.append(
                Finding(
                    title=m["xexec_title"].format(name=display),
                    severity=Severity.MEDIUM,
                    description=m["xexec_desc"].format(name=display, n=len(execution)),
                    mitre_techniques=[],
                    affected_hosts=hosts_of(support),
                    supporting_events=support,
                    recommendation=m["xexec_reco"],
                )
            )
        elif runs:
            last = max(e.timestamp for e in runs).strftime("%Y-%m-%d %H:%M")
            findings.append(
                Finding(
                    title=m["exec_susp_title"].format(name=display),
                    severity=Severity.MEDIUM,
                    description=m["exec_susp_desc"].format(
                        name=display, path=path, n=len(runs), last=last
                    ),
                    mitre_techniques=[],
                    affected_hosts=hosts_of(execution),
                    supporting_events=execution,
                    recommendation=m["exec_susp_reco"],
                )
            )
        else:  # Amcache-only: PRESENCE in the inventory, not execution evidence.
            sha1 = (str(inventory[0].raw.get("SHA1", "")).strip().lower()) or None
            sha1_note = m["presence_susp_sha1"].format(sha1=sha1) if sha1 else ""
            findings.append(
                Finding(
                    title=m["presence_susp_title"].format(name=display),
                    severity=Severity.MEDIUM,
                    description=m["presence_susp_desc"].format(
                        name=display, path=path, sha1_note=sha1_note
                    ),
                    mitre_techniques=[],
                    affected_hosts=hosts_of(inventory),
                    supporting_events=inventory,
                    recommendation=m["exec_susp_reco"],
                )
            )
    if findings:
        logger.info("Execution-evidence correlation produced %d finding(s)", len(findings))
    return findings
