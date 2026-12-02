"""Evidence traceability / provenance for findings.

Every genuine finding must be traceable back to concrete evidence: which source
file, which Windows EventRecordID(s), which channel/provider. Those fields are
already present on the parsed events' ``raw`` rows (standard Eric Zimmerman CSV
columns); this module surfaces them in a structured, language-independent form
so the report can render an "evidence trail" per finding and so the chain of
custody can list what each finding rests on.

The full lineage the tool can attest to::

    raw evidence file (SHA-256)
      → parser + version (EvtxECmd/MFTECmd/PECmd/AmcacheParser)
      → derived CSV (SHA-256, hashed in the chain of custody)
      → normalized TimelineEvent (channel/provider/EventID/EventRecordID/row)
      → detection rule (MITRE technique)
      → finding
      → analyst verdict
      → report (app version, config digest)
"""

from __future__ import annotations

import hashlib
from pathlib import Path, PureWindowsPath

from .models import Finding, TimelineEvent
from .parsers._common import clean

_RECORD_ID_KEYS = ("EventRecordId", "EventRecordID", "RecordNumber", "RecordId", "RecordID")
_SOURCE_FILE_KEYS = ("SourceFile", "Source File", "SourceFileName", "EvtxFile")


def _first(raw: dict, keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = clean(raw.get(key))
        if value:
            return value
    return None


def record_id(event: TimelineEvent) -> str | None:
    """The Windows EventRecordID (or row/record number) of an event."""
    return _first(event.raw, _RECORD_ID_KEYS)


def source_file(event: TimelineEvent) -> str | None:
    """The evidence file the event was parsed from (e.g. ``Security.evtx``)."""
    return _first(event.raw, _SOURCE_FILE_KEYS)


#: Hayabusa abbreviates channel names in its timelines ("Sec", "Sys", ...);
#: reports and coverage use the full Windows channel name.
HAYABUSA_CHANNELS = {
    "sec": "Security",
    "sys": "System",
    "app": "Application",
    "pwsh": "Microsoft-Windows-PowerShell/Operational",
    "pwshclassic": "Windows PowerShell",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
}


def full_channel(value: str | None) -> str | None:
    """``value`` with a Hayabusa channel abbreviation expanded."""
    if not value:
        return value
    return HAYABUSA_CHANNELS.get(value.strip().lower(), value)


def channel(event: TimelineEvent) -> str | None:
    return full_channel(clean(event.raw.get("Channel")))


def provider(event: TimelineEvent) -> str | None:
    return clean(event.raw.get("Provider"))


def finding_provenance(finding: Finding) -> dict:
    """Aggregate the evidence trail of a finding: source files, EventRecordIDs,
    channels/providers, event IDs, and the artifact types involved.

    Sorted + de-duplicated for deterministic rendering. A finding with no raw
    provenance (e.g. a synthetic unit-test event) yields empty lists — callers
    render "—" and should never invent a value."""
    files, records, channels, providers, event_ids, artifacts = (
        set(), [], set(), set(), set(), set()
    )
    for event in finding.supporting_events:
        if sf := source_file(event):
            files.add(sf)
        if rid := record_id(event):
            records.append(rid)
        if ch := channel(event):
            channels.add(ch)
        if pr := provider(event):
            providers.add(pr)
        if event.event_id is not None:
            event_ids.add(event.event_id)
        if event.source_artifact:
            artifacts.add(event.source_artifact)
    # Preserve first-seen order for record ids but drop duplicates.
    seen: set[str] = set()
    unique_records = [r for r in records if not (r in seen or seen.add(r))]
    return {
        "files": sorted(files),
        "record_ids": unique_records,
        "channels": sorted(channels),
        "providers": sorted(providers),
        "event_ids": sorted(event_ids),
        "artifacts": sorted(artifacts),
    }


def is_traceable(finding: Finding) -> bool:
    """True when a finding can be traced to at least one source file AND one
    EventRecordID/row (the minimum evidence-traceability bar)."""
    prov = finding_provenance(finding)
    return bool(prov["files"] and prov["record_ids"])


def _basename(value: str) -> str:
    """The file NAME of a (possibly absolute, possibly Windows) path.

    An analyst's local absolute path must never reach a deliverable or the UI, so
    only the leaf name is kept. Handles Windows separators even on POSIX."""
    return PureWindowsPath(str(value).replace("/", "\\")).name or str(value)


def evidence_descriptor(finding: Finding, *, max_items: int = 4) -> str:
    """A short, SAFE, deterministic evidence descriptor for a finding.

    Prefers the source-file names recorded on the events (leaf names only — never
    an absolute path). When the events carry no ``SourceFile`` — which is normal
    for Prefetch / Amcache / MFT artifacts — it falls back to
    ``Artifact:source_id`` pairs, so the UI never shows a bare "—" for a finding
    that demonstrably HAS supporting evidence.

    Repeated identical descriptors (e.g. the same Prefetch ``*.pf`` id appearing
    once per run timestamp) are de-duplicated while preserving first-seen order,
    so the string is stable across runs."""
    if not finding.supporting_events:
        return ""
    items: list[str] = []
    for event in finding.supporting_events:
        source = source_file(event)
        if source:
            items.append(_basename(source))
        elif event.source_artifact and event.source_id:
            items.append(f"{event.source_artifact}:{event.source_id}")
        elif event.source_artifact:
            items.append(str(event.source_artifact))
    # Deterministic de-dup: first-seen order, case-insensitive key.
    seen: set[str] = set()
    unique = [i for i in items if not (i.lower() in seen or seen.add(i.lower()))]
    if not unique:
        return ""
    shown = ", ".join(unique[:max_items])
    return f"{shown} …" if len(unique) > max_items else shown


def sha256_text(text: str) -> str:
    """SHA-256 hex digest of a text blob (e.g. a config file's contents)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def config_digest(path: str | Path) -> str | None:
    """SHA-256 of a configuration file's bytes, or ``None`` if it is absent —
    recorded in the chain of custody so a report pins the exact tuning it used."""
    config_path = Path(path)
    if not config_path.is_file():
        return None
    digest = hashlib.sha256()
    digest.update(config_path.read_bytes())
    return digest.hexdigest()
