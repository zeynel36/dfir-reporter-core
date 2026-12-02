"""Benign-indicator classification.

Separates genuine threats from known-legitimate OS/software behavior. A finding
that matches a benign indicator (a legitimate service name/path, or a built-in
system account) is downgraded to *informational* — but only when it also appears
in a NORMAL context.

The context check is deliberately conservative against masquerading: a binary
whose name matches a legitimate product but which runs from an unexpected path
(e.g. ``C:\\Temp\\VBoxService.exe``) is NOT cleared — it stays a real finding,
because an attacker can name malware after a trusted product (MITRE T1036).

The same caution applies to ACCOUNT names: only a configured built-in name or a
real ``$``-suffixed Windows machine account clears an account finding. A name that
merely looks like a host ("WORKSTATION-01") proves nothing — an attacker picks
account names freely — so it is never treated as a machine identity here.

Matching is case- and slash-insensitive. All indicator lists live on
:class:`~dfir_reporter.detections.engine.DetectionConfig` and are user-extensible
via ``config/detections.yaml``.
"""

from __future__ import annotations

import logging
import re

from ..models import Finding, Severity
from ..parsers._common import payload_fields, pget
from .accounts import is_machine_account
from .engine import DetectionConfig
from .messages import messages

logger = logging.getLogger(__name__)

#: Service-installation technique whose findings are eligible for benign review.
_SERVICE_TECHNIQUE = "T1543.003"
#: Account create / group-add techniques eligible for benign review.
_ACCOUNT_TECHNIQUES = {"T1136", "T1098"}
#: Windows Event ID for "a user account was created".
_ACCOUNT_CREATED_ID = 4720
#: Group-membership-add Event IDs (global/local/universal).
_GROUP_ADD_IDS = {4728, 4732, 4756}
#: Privileged-group marker (source data carries English group names).
_ADMIN_RE = re.compile(r"admin", re.IGNORECASE)


def classify_benign_findings(
    findings: list[Finding], config: DetectionConfig
) -> list[Finding]:
    """Reclassify known-legitimate findings as informational, in place.

    For each finding that matches a benign indicator in a normal context, set its
    severity to :attr:`Severity.INFO`, record a short Turkish justification on
    :attr:`Finding.benign_reason`, and drop its supporting events to ``INFO`` as
    well (so they leave the attack timeline). Findings that look benign by name
    but sit in an abnormal context are left untouched as real findings.

    Args:
        findings: Findings produced by the detection rules (mutated in place).
        config: Detection configuration carrying the benign-indicator lists.

    Returns:
        The same ``findings`` list, for convenience.
    """
    n_benign = 0
    for finding in findings:
        reason = _benign_reason(finding, config)
        if reason:
            # Exception: a MACHINE account added to a PRIVILEGED group is not
            # routine setup noise — keep it as a real (LOW) finding for review.
            if _privileged_machine_add(finding):
                finding.severity = Severity.LOW
                logger.info(
                    "Machine account added to a privileged group kept as LOW finding: %s",
                    finding.title,
                )
                continue
            finding.severity = Severity.INFO
            finding.benign_reason = reason
            for event in finding.supporting_events:
                event.severity = Severity.INFO
            n_benign += 1
    if n_benign:
        logger.info("Benign classification: %d finding(s) reclassified as informational", n_benign)
    return findings


def _privileged_machine_add(finding: Finding) -> bool:
    """True when the finding adds a MACHINE account to a PRIVILEGED group:
    an account-type finding whose group-add events mention an administrator group
    and whose accounts include a real machine account.

    "Machine account" means exactly what Windows means by it — a name ending in
    ``$`` (see :func:`~dfir_reporter.detections.accounts.is_machine_account`). A
    user account that merely happens to be NAMED after a host is not one, and must
    not reach this branch: naming an account after a computer is a masquerading
    move an attacker can make freely, so treating the name as proof of a machine
    identity is exactly backwards."""
    if not set(finding.mitre_techniques) & _ACCOUNT_TECHNIQUES:
        return False
    privileged = any(
        e.event_id in _GROUP_ADD_IDS
        and _ADMIN_RE.search(
            (e.description or "") + " " + " ".join(str(v) for v in e.raw.values())
        )
        for e in finding.supporting_events
    )
    if not privileged:
        return False
    return any(is_machine_account(e.user) for e in finding.supporting_events)


def _benign_reason(finding: Finding, config: DetectionConfig) -> str | None:
    """Return a Turkish benign justification for ``finding``, or ``None`` if it is
    a genuine threat (or not eligible for benign review)."""
    techniques = set(finding.mitre_techniques)
    if _SERVICE_TECHNIQUE in techniques:
        return _benign_service(finding, config)
    if techniques & _ACCOUNT_TECHNIQUES:
        return _benign_account(finding, config)
    return None


def _benign_service(finding: Finding, config: DetectionConfig) -> str | None:
    """Benign iff EVERY service event matches a legitimate name/path pattern AND
    sits in an expected system location (else: possible masquerade, keep real)."""
    if not finding.supporting_events:
        return None
    patterns = [p.lower() for p in config.benign_service_patterns if p]
    matched: set[str] = set()
    for event in finding.supporting_events:
        service_name = pget(payload_fields(event.raw), "ServiceName") or ""
        haystack = f"{service_name} {event.path or ''}".lower()
        hit = next((p for p in patterns if p in haystack), None)
        if hit is None:
            return None  # an unrecognized service -> not purely benign
        if not _normal_location(event.path, config):
            return None  # benign name in an abnormal path -> masquerade suspicion
        matched.add(hit)
    if not matched:
        return None
    pretty = ", ".join(sorted(matched))
    return messages(config.lang)["benign_service"].format(pretty=pretty)


def _benign_account(finding: Finding, config: DetectionConfig) -> str | None:
    """Benign iff EVERY created account is a built-in or machine account: a name on
    the configured built-in list, or a ``$``-suffixed Windows machine account.

    A name that merely MATCHES a host in the case is deliberately NOT accepted as
    evidence of a machine identity. Windows machine accounts always end in ``$``;
    an ordinary local user called ``WORKSTATION-01`` does not, and clearing it
    automatically would auto-dismiss a textbook masquerade (MITRE T1036) — the
    pilot produced exactly that account, added to BUILTIN\\Administrators."""
    names = {n.strip().lower() for n in config.benign_account_names if n}
    created = [e for e in finding.supporting_events if e.event_id == _ACCOUNT_CREATED_ID and e.user]
    if not created:
        return None
    accounts = sorted({e.user for e in created if e.user})
    for account in accounts:
        if account.strip().lower() in names or is_machine_account(account):
            continue
        return None  # a non-built-in / non-machine account -> keep as a real finding
    pretty = ", ".join(accounts)
    return messages(config.lang)["benign_account"].format(pretty=pretty)


def _normal_location(path: str | None, config: DetectionConfig) -> bool:
    """True if ``path`` is an expected system location and NOT a suspicious one.

    Missing paths are treated as abnormal (cannot verify -> not auto-cleared)."""
    if not path:
        return False
    # Prepend a separator so a leading directory (e.g. "system32\..." with no
    # leading backslash, as some ImagePaths arrive) still matches "\system32\".
    normalized = "\\" + path.lower().replace("/", "\\").lstrip("\\")
    if any(loc.lower() in normalized for loc in config.benign_suspicious_locations):
        return False
    return any(directory.lower() in normalized for directory in config.benign_expected_dirs)
