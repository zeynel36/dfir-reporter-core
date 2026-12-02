"""Analyst triage: apply verdicts to findings and gate draft vs final reports.

The tool never presents an automated match as a verified conclusion. A finding
starts *unreviewed* (``analyst_verdict is None``); an analyst records one of
:data:`~dfir_reporter.models.VERDICTS` via a triage file. Only ``confirmed`` /
``likely`` findings may appear in a **final** report; a report that still has
unreviewed genuine findings can only be produced as a **draft** (watermarked).

The triage file is line-oriented and analyst-friendly::

    # verdict,<title substring>[,comment]
    confirmed,brute-force,Confirmed from firewall logs
    false_positive,off-hours,Maintenance window
    excluded,scheduled task

A needle must identify ONE finding: when it matches several titles the line is
NOT applied (a warning names the matches) — otherwise a short needle such as
``WS01`` would silently confirm every finding on that host, which defeats the
"every finding was reviewed" guarantee of a final report. An exact title match
wins over partial matches. To apply one verdict to several findings on
purpose, prefix the needle with ``*`` (``false_positive,*scheduled task``).

Older two-value files (``confirmed`` / ``false_positive``) keep working.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from .models import FINAL_VERDICTS, VERDICTS, Case, Finding

logger = logging.getLogger(__name__)

#: Accepted verdict spellings in a triage file (mapped to the canonical value).
_VERDICT_ALIASES: dict[str, str] = {
    "confirmed": "confirmed", "true_positive": "confirmed", "tp": "confirmed",
    "likely": "likely", "probable": "likely",
    "needs_review": "needs_review", "review": "needs_review", "needsreview": "needs_review",
    "false_positive": "false_positive", "fp": "false_positive", "falsepositive": "false_positive",
    "excluded": "excluded", "exclude": "excluded",
}


def apply_verdict(
    finding: Finding, verdict: str, *, analyst: str | None = None,
    comment: str | None = None, reviewed_at: str | None = None,
    remediation: str | None = None,
) -> None:
    """Record an analyst verdict on ``finding`` (idempotent w.r.t. original data).

    The pre-triage severity is preserved once in ``original_severity``; ``status``
    is kept in sync for the legacy consumers (``confirmed``/``likely`` →
    ``"confirmed"``, ``false_positive`` → ``"false_positive"``, else unverified).
    """
    if verdict not in VERDICTS:
        raise ValueError(f"unknown verdict {verdict!r}; expected one of {VERDICTS}")
    if finding.original_severity is None:
        finding.original_severity = finding.severity
    finding.analyst_verdict = verdict
    finding.analyst_name = analyst
    finding.analyst_comment = comment
    finding.reviewed_at = reviewed_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    if remediation:
        finding.remediation_status = remediation
    # The FP reason belongs to a false-positive verdict only: a finding later
    # re-judged as confirmed must not carry the old reason into the report.
    finding.false_positive_reason = comment if verdict == "false_positive" else None
    if verdict == "false_positive":
        finding.status = "false_positive"
    elif verdict in ("confirmed", "likely"):
        finding.status = "confirmed"
    else:  # needs_review / excluded -> not a verified threat
        finding.status = "unverified"


def parse_triage_lines(lines: list[str]) -> tuple[list[tuple[str, str, str | None]], list[str]]:
    """Parse triage-file lines into ``(verdict, needle, comment)`` tuples.

    Returns ``(entries, warnings)`` — a malformed or unknown-verdict line is
    skipped with a warning string rather than aborting the whole file.
    """
    entries: list[tuple[str, str, str | None]] = []
    warnings: list[str] = []
    for line_no, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        verb = _VERDICT_ALIASES.get(parts[0].lower())
        needle = parts[1] if len(parts) > 1 else ""
        comment = ", ".join(parts[2:]).strip() or None if len(parts) > 2 else None
        if not verb or not needle:
            warnings.append(f"line {line_no} ignored (bad format or unknown verdict): {line!r}")
            continue
        entries.append((verb, needle, comment))
    return entries, warnings


def apply_triage_file(
    findings: list[Finding], path: Path, *, analyst: str | None = None,
    reviewed_at: str | None = None, case: Case | None = None,
) -> tuple[int, list[str]]:
    """Apply a triage file to ``findings`` (match by case-insensitive title
    substring). Returns ``(n_updated, warnings)`` and appends an audit record to
    ``case.audit_trail`` when a case is given."""
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return 0, [f"triage file {path} could not be read: {exc}"]
    entries, warnings = parse_triage_lines(lines)
    stamp = reviewed_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    n_updated = 0
    for verdict, needle, comment in entries:
        matched = _match(findings, needle, warnings)
        for finding in matched:
            apply_verdict(finding, verdict, analyst=analyst, comment=comment, reviewed_at=stamp)
            n_updated += 1
            if case is not None:
                case.audit_trail.append({
                    "reviewed_at": stamp, "analyst": analyst or "", "verdict": verdict,
                    "finding": finding.title, "comment": comment or "",
                })
    from .detections.chain import derive_chain_verdicts

    derive_chain_verdicts(findings)
    return n_updated, warnings


def _match(findings: list[Finding], needle: str, warnings: list[str]) -> list[Finding]:
    """Findings a triage needle applies to (see the module docstring)."""
    apply_all = needle.startswith("*")
    text = needle.lstrip("*").strip().lower()
    matched = [f for f in findings if text and text in f.title.lower()]
    if not matched:
        warnings.append(f"no finding matched triage needle {needle!r}")
        return []
    if apply_all or len(matched) == 1:
        return matched
    exact = [f for f in matched if f.title.lower() == text]
    if len(exact) == 1:
        return exact
    titles = "; ".join(f.title for f in matched[:5]) + (" …" if len(matched) > 5 else "")
    warnings.append(
        f"triage needle {needle!r} matches {len(matched)} findings and was NOT applied "
        f"({titles}); use a longer phrase, or prefix it with '*' to apply it to all")
    return []


def unreviewed_genuine(findings: list[Finding]) -> list[Finding]:
    """Genuine findings (not benign, not FP/excluded) that are NOT yet
    final-eligible — these block a FINAL report.

    A finding blocks the final unless its verdict is in
    :data:`~dfir_reporter.models.FINAL_VERDICTS` (confirmed / likely). This
    includes both an unreviewed finding (``analyst_verdict is None``) AND one the
    analyst explicitly marked ``needs_review`` — otherwise a ``needs_review``
    finding would slip past the gate and then be silently dropped from the final
    body, producing a watermark-free FINAL that omits a genuine threat.

    Intrusion-chain summaries take their verdict from their steps first (see
    :func:`~dfir_reporter.detections.chain.derive_chain_verdicts`).
    """
    from .detections.chain import derive_chain_verdicts

    derive_chain_verdicts(findings)
    return [
        f for f in findings
        if not f.benign_reason
        and f.analyst_verdict not in ("false_positive", "excluded")
        and f.status != "false_positive"
        and f.analyst_verdict not in FINAL_VERDICTS
    ]


def resolve_report_state(findings: list[Finding], *, requested_final: bool) -> str:
    """Decide the report state. A FINAL report requires every genuine finding to
    carry a verdict; if any are unreviewed, the report stays a DRAFT (the caller
    is expected to refuse or warn). Returns ``"draft"`` or ``"final"``."""
    if not requested_final:
        return "draft"
    return "final" if not unreviewed_genuine(findings) else "draft"
