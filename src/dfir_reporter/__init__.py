"""dfir_reporter — a local-first DFIR timeline and reporting toolkit.

The package ingests CSV output produced by the Eric Zimmerman tools
(EvtxECmd, MFTECmd, PECmd, RECmd) and KAPE, normalizes every record into a
single :class:`~dfir_reporter.models.TimelineEvent`, runs detection rules over
the merged timeline, and renders a professional incident-response report.

All processing happens locally; forensic data never leaves the analyst's host.
"""

from __future__ import annotations

from .models import Case, Finding, Severity, TimelineEvent

__version__ = "0.12.1"

__all__ = [
    "Case",
    "Finding",
    "Severity",
    "TimelineEvent",
    "__version__",
]
