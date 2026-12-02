"""Core domain models for the DFIR reporter.

Data flows through these models end to end:

* Parsers convert artifact-specific CSV rows into :class:`TimelineEvent` objects.
* Detection rules correlate events and emit :class:`Finding` objects.
* A :class:`Case` aggregates every event and finding for report rendering.

Every timestamp is timezone-aware and normalized to UTC on construction so that
heterogeneous artifacts share a single chronological axis.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any

logger = logging.getLogger(__name__)


#: The analyst's verdict on a finding — the single source of truth for what a
#: FINAL report may assert. Ordered from strongest to weakest inclusion:
#: ``confirmed``/``likely`` appear in a final report; ``needs_review`` (and an
#: unreviewed finding, verdict ``None``) appear only in a DRAFT; ``false_positive``
#: is disclosed but excluded from all counts; ``excluded`` is removed entirely.
VERDICTS: tuple[str, ...] = (
    "confirmed", "likely", "needs_review", "false_positive", "excluded",
)
#: Verdicts that keep a finding as a genuine, counted threat.
GENUINE_VERDICTS = frozenset({"confirmed", "likely", "needs_review", None})
#: Verdicts eligible for a FINAL (analyst-reviewed) report body.
FINAL_VERDICTS = frozenset({"confirmed", "likely"})
#: Remediation-status vocabulary for a triaged finding (free-form also accepted).
REMEDIATION_STATES: tuple[str, ...] = ("open", "in_progress", "remediated", "accepted_risk")


class Severity(IntEnum):
    """Ordered severity levels for events and findings.

    Modeled as :class:`enum.IntEnum` so members compare and sort naturally
    (``Severity.LOW < Severity.HIGH``). This lets callers compute the maximum
    severity across a collection of events or findings with ``max(...)``.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        """Return the member name (e.g. ``"HIGH"``) for display in reports.

        Overridden because :class:`enum.IntEnum` renders as its numeric value on
        Python 3.11+, which is not what we want in human-facing output.
        """
        return self.name


#: Strings up to this length are shared: hosts, channels, providers, levels and
#: column values repeat across hundreds of thousands of rows.
_INTERN_MAX = 64
#: Bounded share table (NOT ``sys.intern``: interned strings are immortal on
#: Python 3.12, so a long GUI session would keep every case's values forever).
_SHARED: dict[str, str] = {}
_SHARED_CAP = 200_000


def _share(value: str) -> str:
    """Return one shared instance of a short, frequently repeated string."""
    found = _SHARED.get(value)
    if found is not None:
        return found
    if len(_SHARED) >= _SHARED_CAP:
        _SHARED.clear()
    _SHARED[value] = value
    return value


def _compact_raw(raw: dict[str, Any]) -> dict[str, Any]:
    """Return ``raw`` without empty cells, with short strings interned.

    An empty cell carries no evidence (every consumer already treats a missing
    key and ``""`` / ``None`` alike), but a 27-column EvtxECmd row is half empty,
    and the provenance row is the largest part of an event. Sharing keeps one copy
    of the many identical values (``Security``, the computer name, the source file) so
    a multi-million-event case fits in memory.
    """
    out: dict[str, Any] = {}
    shared = _SHARED
    if len(shared) >= _SHARED_CAP:
        shared.clear()
    share = shared.setdefault  # inlined _share(): this loop runs per cell
    for key, value in raw.items():
        if value is None or value == "":
            continue
        if type(key) is str:
            key = share(key, key)
        if type(value) is str and len(value) <= _INTERN_MAX:
            value = share(value, value)
        out[key] = value
    return out


@dataclass(kw_only=True, slots=True)
class TimelineEvent:
    """A single normalized event on the unified forensic timeline.

    Instances are keyword-only and ordered by :attr:`timestamp`, so events from
    mixed artifacts can be merged simply with :func:`sorted`.

    Many source artifacts carry several timestamps per row (e.g. MFT MACB sets,
    prefetch run times). The convention is to emit one ``TimelineEvent`` per
    ``(row, timestamp)`` and record which timestamp it is in
    :attr:`timestamp_type`, so the merged timeline keeps the
    created-vs-modified-vs-accessed distinction.

    Attributes:
        timestamp: Timezone-aware event time; normalized to UTC on construction.
        timestamp_type: What this timestamp represents, e.g. ``"created"``,
            ``"modified"``, ``"accessed"``, ``"changed"`` (the MFT MACB set),
            ``"run"`` (prefetch), ``"lastwrite"`` (registry), or ``"logon"``.
        source_artifact: Artifact the event came from (e.g. ``"EvtxECmd"``).
        host: Host the event was observed on, if known.
        event_type: Short normalized event category (e.g. ``"logon"``).
        event_id: Numeric source event identifier (e.g. a Windows Event ID).
        source_id: Non-numeric source identifier, e.g. an MFT entry/sequence
            number, a registry key path, or a provider GUID.
        user: Account associated with the event, if known.
        source_host: Remote host involved in the event (e.g. a logon source).
        path: File-system, registry, or object path the event concerns.
        filename: File name associated with the event, if distinct from ``path``.
        description: Human-readable summary rendered in the report timeline.
        severity: Triage severity, normally assigned by detection rules; raw
            events default to :attr:`Severity.INFO`.
        raw: Original parsed row, kept for provenance and drill-down.

    Raises:
        ValueError: If ``timestamp`` is naive (carries no timezone information).
    """

    timestamp: datetime
    timestamp_type: str | None = None
    source_artifact: str
    host: str | None = None
    event_type: str
    event_id: int | None = None
    source_id: str | None = None
    user: str | None = None
    source_host: str | None = None
    path: str | None = None
    filename: str | None = None
    description: str
    severity: Severity = Severity.INFO
    raw: dict[str, Any] = field(default_factory=dict)
    #: Sigma's parsed-payload cache (slotted: no per-event ``__dict__``).
    _sigma_payload: dict[str, str] | None = field(default=None, init=False, repr=False,
                                                  compare=False)

    def __post_init__(self) -> None:
        """Validate the timestamp is aware and normalize it to UTC."""
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError(
                "TimelineEvent.timestamp must be timezone-aware; received a naive "
                "datetime. Localize the value (e.g. to UTC) before constructing the event."
            )
        # Normalize to UTC so every artifact lands on the same timeline axis.
        if self.timestamp.tzinfo is not timezone.utc:
            self.timestamp = self.timestamp.astimezone(timezone.utc)
        if self.raw:
            self.raw = _compact_raw(self.raw)
        for name in ("source_artifact", "host", "event_type", "user", "source_host"):
            value = getattr(self, name)
            if type(value) is str and len(value) <= _INTERN_MAX:
                setattr(self, name, _share(value))

    def __lt__(self, other: object) -> bool:
        """Order events chronologically by their (UTC) timestamp."""
        if not isinstance(other, TimelineEvent):
            return NotImplemented
        return self.timestamp < other.timestamp


@dataclass(kw_only=True)
class Finding:
    """A correlated, analyst-facing conclusion derived from one or more events.

    Attributes:
        title: Short headline for the finding.
        severity: Overall severity assigned by the detection logic.
        description: Narrative explanation of what was observed and why it matters.
        mitre_techniques: Associated MITRE ATT&CK technique IDs (e.g. ``"T1059"``).
        affected_hosts: Hosts implicated by the finding.
        supporting_events: Timeline events that substantiate the finding.
        recommendation: Suggested containment or remediation action.
        benign_reason: If set, this finding was reviewed and assessed as
            known-legitimate behavior (not a threat); the string is a short
            human-readable justification. Such findings are reported as
            informational observations rather than as active threats.
        status: Analyst-verification state. ``None``/"unverified" for automated
            matches pending analyst review (reports render ``None`` as
            unverified), ``"confirmed"`` once an analyst validates the finding,
            ``"false_positive"`` when rejected. Rendered on the finding card so a
            report never presents an automated match as a verified conclusion.
        source_engine: Which detection engine produced the finding —
            ``"builtin"`` (curated rules), ``"sigma"``, or ``"ioc"``. Used to
            merge corroborating findings across engines and for the rule
            inventory.
    """

    title: str
    severity: Severity
    description: str
    mitre_techniques: list[str] = field(default_factory=list)
    affected_hosts: list[str] = field(default_factory=list)
    supporting_events: list[TimelineEvent] = field(default_factory=list)
    recommendation: str
    benign_reason: str | None = None
    status: str | None = None
    source_engine: str = "builtin"
    #: Analyst triage (all default to unset for an automated finding):
    analyst_verdict: str | None = None      #: one of models.VERDICTS, or None
    analyst_comment: str | None = None
    analyst_name: str | None = None
    reviewed_at: str | None = None          #: ISO-8601 review timestamp
    original_severity: Severity | None = None  #: automated severity before triage
    final_severity: Severity | None = None     #: analyst-adjusted severity, if any
    false_positive_reason: str | None = None
    remediation_status: str | None = None
    #: Values in this finding's evidence that are CONTEXT, not indicators — e.g.
    #: the account's usual sign-in address before a country hop. IOC lists
    #: never take them from this finding (another finding may still list them).
    not_indicators: list[str] = field(default_factory=list)

    @property
    def effective_severity(self) -> Severity:
        """The analyst-adjusted severity when set, otherwise the automated one."""
        return self.final_severity if self.final_severity is not None else self.severity

    @property
    def is_reviewed(self) -> bool:
        """True once an analyst has recorded a verdict on this finding."""
        return self.analyst_verdict is not None


@dataclass(kw_only=True)
class Case:
    """Top-level container for a single investigation.

    Attributes:
        case_name: Human-readable case identifier (e.g. ``"IR-2026-0001"``).
        analyst: Name of the analyst owning the case.
        organization: Organization the report is prepared for.
        date_range: Investigation window as ``(start, end)`` in UTC, or ``None``.
        events: All normalized timeline events collected for the case.
        findings: All findings produced by the detection stage.
    """

    case_name: str
    analyst: str
    organization: str
    date_range: tuple[datetime, datetime] | None = None
    events: list[TimelineEvent] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    #: Chronological analyst-triage audit records (verdict changes), each a dict
    #: of ``reviewed_at``/``analyst``/``verdict``/``finding``/``comment``.
    audit_trail: list[dict] = field(default_factory=list)

    def add_event(self, event: TimelineEvent) -> None:
        """Append a single event to the case timeline."""
        self.events.append(event)

    def add_finding(self, finding: Finding) -> None:
        """Append a single finding to the case."""
        self.findings.append(finding)

    def sort_events(self) -> None:
        """Sort the timeline in place, chronologically by timestamp."""
        self.events.sort()

    def compute_date_range(self) -> tuple[datetime, datetime] | None:
        """Derive and cache :attr:`date_range` from the current events.

        Returns:
            The ``(earliest, latest)`` timestamps, or ``None`` if there are no
            events to derive a range from.
        """
        if not self.events:
            logger.debug("compute_date_range called on a case with no events")
            return None
        timestamps = [event.timestamp for event in self.events]
        self.date_range = (min(timestamps), max(timestamps))
        return self.date_range

    def max_severity(self) -> Severity:
        """Return the highest severity across all findings (``INFO`` if none)."""
        if not self.findings:
            return Severity.INFO
        return max(finding.severity for finding in self.findings)
