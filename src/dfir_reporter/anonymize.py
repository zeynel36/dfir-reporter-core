"""Optional ingest-time anonymization of human account names.

A defensive pass that replaces real user accounts with stable, generic
placeholders (``user01``, ``user02``, ...) BEFORE detection/reporting, so a report
generated from sensitive evidence does not leak personnel identities. It is
opt-in (CLI ``--anonymize``) and deliberately conservative:

* Only **real human accounts** are renamed — system/service/machine/session
  accounts (SYSTEM, DWM-1, ``HOST$``, ...) are left intact, via the shared
  :func:`~dfir_reporter.detections.accounts.is_real_user` predicate, so detections
  and the timeline still read naturally.
* The mapping is **stable**: the same original name always maps to the same
  placeholder within a run, so correlation across events is preserved.
* Replacement reaches the raw payload and the description too, so values that the
  IOC extractor and the chart/evidence renderers read from the payload follow the
  same anonymization (no leak through a side channel).

Host anonymization is intentionally out of scope here; hostnames are handled by the
normalization layer and, for the shipped sample, by source-level renaming.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from .detections.accounts import is_real_user
from .models import TimelineEvent
from .parsers._common import payload_fields, pget

logger = logging.getLogger(__name__)

#: Payload fields that carry account names.
_ACCOUNT_FIELDS = ("TargetUserName", "SubjectUserName")


def build_account_map(
    events: Iterable[TimelineEvent], account_extra: Iterable[str] = ()
) -> dict[str, str]:
    """Return a stable ``{original_account: placeholder}`` map for real users.

    Placeholders are assigned ``user01``, ``user02``, ... in order of first
    appearance across ``events``. System/machine accounts are excluded.
    """
    order: list[str] = []
    seen: set[str] = set()

    def discover(name: str | None) -> None:
        if name and is_real_user(name, account_extra):
            key = name.strip()
            if key and key not in seen:
                seen.add(key)
                order.append(key)

    for event in events:
        discover(event.user)
        fields = payload_fields(event.raw)
        for field_name in _ACCOUNT_FIELDS:
            discover(pget(fields, field_name))

    return {name: f"user{i:02d}" for i, name in enumerate(order, start=1)}


def anonymize_events(
    events: list[TimelineEvent], account_extra: Iterable[str] = ()
) -> dict[str, str]:
    """Replace real human account names with placeholders, in place.

    Rewrites :attr:`TimelineEvent.user`, every string value in
    :attr:`TimelineEvent.raw`, and :attr:`TimelineEvent.description` so the rename
    is consistent everywhere downstream (detections, IOCs, charts, evidence cards).

    Args:
        events: Timeline events to anonymize in place.
        account_extra: Extra account names to treat as system (not anonymized),
            e.g. the configured benign account list.

    Returns:
        The ``{original: placeholder}`` mapping that was applied (empty if there
        were no real user accounts to anonymize).
    """
    mapping = build_account_map(events, account_extra)
    if not mapping:
        logger.info("Anonymization: no human accounts found to anonymize")
        return mapping

    # Longest-first so a longer name is replaced before a name that is its prefix.
    ordered = sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True)

    def scrub(text: str) -> str:
        for original, placeholder in ordered:
            if original in text:
                text = text.replace(original, placeholder)
        return text

    for event in events:
        if event.user:
            stripped = event.user.strip()
            event.user = mapping.get(stripped, scrub(event.user))
        for key, value in list(event.raw.items()):
            if isinstance(value, str) and value:
                event.raw[key] = scrub(value)
        if event.description:
            event.description = scrub(event.description)

    logger.info("Anonymization: %d human account(s) replaced with placeholders", len(mapping))
    return mapping
