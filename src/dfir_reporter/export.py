"""Timeline export for external analysis tools.

Writes the unified timeline to CSV (Timeline Explorer-friendly: UTF-8 with BOM so
Excel/TLE detect the encoding, one row per event, sortable ISO timestamps) or to
JSONL (one JSON object per line, for jq/SIEM ingestion). This lets an analyst
continue in the tools they already use — the report is the deliverable, the
export is the working data.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path

from .models import TimelineEvent

logger = logging.getLogger(__name__)

#: Column order for the CSV export (Timeline Explorer shows them in this order).
_COLUMNS = [
    "Timestamp (UTC)", "TimestampType", "Artifact", "Host", "EventType", "EventId",
    "User", "SourceHost", "Path", "FileName", "Severity", "Description",
]


#: Leading characters that make Excel / LibreOffice evaluate a cell as a formula.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: str) -> str:
    """Neutralize spreadsheet formula injection in one CSV cell.

    Every text field here comes from the evidence — an attacker can name an
    account, file or scheduled task ``=HYPERLINK(...)`` or ``=cmd|...`` — and the
    export is meant to be opened in Excel. A cell starting with a formula
    character is prefixed with ``'`` so it is shown as text, never evaluated
    (OWASP CSV-injection guidance). Plain numbers and the ``-`` placeholder are
    left unchanged. The JSONL export is not affected (no spreadsheet semantics).
    """
    if not value or not value.startswith(_FORMULA_PREFIXES) or value == "-":
        return value
    try:
        float(value)
        return value  # a signed number such as -5 is data, not a formula
    except ValueError:
        return "'" + value


def _row(event: TimelineEvent) -> dict[str, str]:
    return {
        "Timestamp (UTC)": event.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "TimestampType": event.timestamp_type or "",
        "Artifact": event.source_artifact,
        "Host": event.host or "",
        "EventType": event.event_type,
        "EventId": str(event.event_id) if event.event_id is not None else "",
        "User": event.user or "",
        "SourceHost": event.source_host or "",
        "Path": event.path or "",
        "FileName": event.filename or "",
        "Severity": str(event.severity),
        "Description": event.description or "",
    }


def export_timeline(events: list[TimelineEvent], out_path: str | Path) -> Path:
    """Write ``events`` (chronologically sorted) to ``out_path``.

    The format is chosen by extension: ``.jsonl`` (or ``.json``) writes one JSON
    object per line; anything else writes CSV. Parent directories are created.

    Returns:
        The path written.
    """
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(events)

    if path.suffix.lower() in (".jsonl", ".json"):
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            for event in ordered:
                record = _row(event)
                record["Timestamp (UTC)"] = event.timestamp.isoformat()
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    else:
        # utf-8-sig: Excel and Timeline Explorer auto-detect the encoding via BOM.
        with open(path, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=_COLUMNS)
            writer.writeheader()
            for event in ordered:
                writer.writerow({k: _csv_safe(v) for k, v in _row(event).items()})

    logger.info("Timeline exported: %d event(s) -> %s", len(ordered), path)
    return path


# --------------------------------------------------------------------------- #
# Findings export for SIEM / SOAR ingestion (offline: files only, no network)
# --------------------------------------------------------------------------- #
#: Severity -> CEF / LEEF numeric severity (0-10).
_SIEM_SEVERITY = {"INFO": 1, "LOW": 3, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}


def _finding_record(finding, case_name: str) -> dict:
    from .provenance import finding_provenance

    stamps = [e.timestamp for e in finding.supporting_events]
    prov = finding_provenance(finding)
    return {
        "case": case_name,
        "title": finding.title,
        "severity": str(finding.effective_severity),
        "first_seen": min(stamps).isoformat() if stamps else None,
        "last_seen": max(stamps).isoformat() if stamps else None,
        "hosts": list(finding.affected_hosts),
        "mitre_techniques": list(finding.mitre_techniques),
        "engine": finding.source_engine,
        "analyst_verdict": finding.analyst_verdict or "unreviewed",
        "analyst_comment": finding.analyst_comment or "",
        "informational": bool(finding.benign_reason),
        "event_count": len(finding.supporting_events),
        "source_files": prov["files"],
        "record_ids": prov["record_ids"][:50],
        "users": sorted({e.user for e in finding.supporting_events if e.user})[:20],
        "source_addresses": sorted({e.source_host for e in finding.supporting_events
                                    if e.source_host})[:20],
        "description": finding.description,
        "recommendation": finding.recommendation,
    }


def _cef_header(value: str) -> str:
    """CEF header field: escape backslash and pipe; no line breaks."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value: str) -> str:
    """CEF extension value: escape backslash and equals; newline as ``\\n``."""
    return (str(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", " ").replace("\n", "\\n"))


def _leef_value(value: str) -> str:
    return str(value).replace("^", " ").replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _signature_id(record: dict) -> str:
    import hashlib

    key = f"{record['engine']}|{'/'.join(record['mitre_techniques'])}|{record['title']}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def export_findings(findings, out_path: str | Path, *, case_name: str = "") -> Path:
    """Write findings for SIEM ingestion: ``.jsonl``/``.json`` (one JSON object per
    finding — Splunk, Elastic, Sentinel), ``.cef`` (ArcSight / generic syslog) or
    ``.leef`` (IBM QRadar). Every finding is exported with its analyst verdict,
    so the SIEM can filter on ``confirmed`` / ``likely``."""
    from . import __version__

    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    records = [_finding_record(f, case_name) for f in findings]
    suffix = path.suffix.lower()
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            if suffix in (".jsonl", ".json"):
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                continue
            sev = _SIEM_SEVERITY.get(record["severity"], 5)
            fields = {
                "rt": record["first_seen"] or "", "end": record["last_seen"] or "",
                "dhost": ",".join(record["hosts"]), "suser": ",".join(record["users"]),
                "src": ",".join(record["source_addresses"][:1]),
                "cs1Label": "mitre", "cs1": ",".join(record["mitre_techniques"]),
                "cs2Label": "verdict", "cs2": record["analyst_verdict"],
                "cs3Label": "case", "cs3": record["case"],
                "cs4Label": "records", "cs4": ",".join(record["record_ids"][:10]),
                "cnt": record["event_count"], "msg": record["description"][:1000],
            }
            if suffix == ".leef":
                attrs = "^".join(f"{k}={_leef_value(v)}" for k, v in {
                    "devTime": record["first_seen"] or "", "sev": sev,
                    "cat": record["engine"], "dst": ",".join(record["hosts"]),
                    "usrName": ",".join(record["users"]), "src": fields["src"],
                    "mitre": fields["cs1"], "verdict": record["analyst_verdict"],
                    "case": record["case"], "eventCount": record["event_count"],
                    "msg": record["description"][:1000]}.items())
                handle.write(f"LEEF:2.0|DFIR Reporter|DFIR Reporter|{__version__}|"
                             f"{_signature_id(record)}|^|{attrs}\n")
            else:
                ext = " ".join(f"{k}={_cef_ext(v)}" for k, v in fields.items())
                handle.write(f"CEF:0|DFIR Reporter|DFIR Reporter|{__version__}|"
                             f"{_signature_id(record)}|{_cef_header(record['title'])}|{sev}|{ext}\n")
    logger.info("Findings exported: %d -> %s", len(records), path)
    return path
