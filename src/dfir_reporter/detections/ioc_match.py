"""Local IOC-list matching (offline threat intelligence).

Loads a plain-text indicator list supplied by the analyst — e.g. hashes and file
names from a threat-intel report — and matches it against the parsed timeline.
Everything stays local (no online lookups), which keeps the tool's no-cloud
guarantee while still answering the "can it use threat intel?" question.

File format, one indicator per line (``#`` comments allowed)::

    # type,value[,note]           - explicit type
    sha1,4f1c9e2a...,Emotet dropper (vendor report 2026-05)
    filename,svchost_update.exe
    ip,203.0.113.99
    # bare values are auto-typed: IP -> ip, 32/40/64 hex -> hash, else filename
    44d88612fea8a8f36de82e1278abb02f

Matching: hashes against Amcache SHA-1 records and any hash-shaped payload text;
IPs against source hosts / payload addresses; file names against event file
names / path basenames; domains against the raw event text. Each matched
indicator becomes one HIGH finding carrying the matching events as evidence.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path

from ..models import Finding, Severity, TimelineEvent
from .messages import messages

logger = logging.getLogger(__name__)

_HEX_RE = re.compile(r"^[0-9a-f]+$")
#: Hash lengths -> canonical type names.
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
#: Cap on supporting events attached to one IOC finding.
_MAX_SUPPORT = 10


@dataclass(frozen=True, slots=True)
class Indicator:
    """One loaded indicator: a normalized (lowercased) value with its type."""

    ioc_type: str  # "ip" | "md5" | "sha1" | "sha256" | "domain" | "filename"
    value: str
    note: str | None = None


def _auto_type(value: str) -> str:
    """Best-effort type detection for a bare indicator value."""
    try:
        ip_address(value)
        return "ip"
    except ValueError:
        pass
    low = value.lower()
    if _HEX_RE.match(low) and len(low) in _HASH_TYPES:
        return _HASH_TYPES[len(low)]
    # Domain heuristic: dotted, path-less, no executable extension. ``.com`` is
    # deliberately NOT treated as an executable here — in an IOC list it is
    # almost always a TLD (use an explicit "filename,x.com" line for the rare
    # DOS-executable case).
    if "." in value and "\\" not in value and "/" not in value and not low.endswith(
        (".exe", ".dll", ".ps1", ".bat", ".scr", ".cmd", ".vbs", ".js")
    ):
        return "domain"
    return "filename"


#: STIX 2.1 pattern comparisons we can match offline: object path -> IOC type.
_STIX_PATH = {
    "ipv4-addr:value": "ip", "ipv6-addr:value": "ip", "domain-name:value": "domain",
    "url:value": "url", "file:name": "filename", "file:hashes.md5": "md5",
    "file:hashes.'md5'": "md5", "file:hashes.sha1": "sha1", "file:hashes.'sha-1'": "sha1",
    "file:hashes.sha256": "sha256", "file:hashes.'sha-256'": "sha256",
}
_STIX_CMP = re.compile(r"([\w:.'-]+)\s*=\s*'((?:[^'\\]|\\.)*)'")
#: MISP attribute type -> IOC type (composite "a|b" types are split).
_MISP_TYPE = {
    "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url",
    "md5": "md5", "sha1": "sha1", "sha256": "sha256", "filename": "filename",
}


def _url_domain(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]


def _structured_iocs(data: object) -> list[Indicator]:
    """Indicators from a STIX 2.1 bundle or a MISP event export (JSON)."""
    out: list[Indicator] = []

    def add(ioc_type: str, value: str, note: str | None) -> None:
        if not value:
            return
        if ioc_type == "url":
            ioc_type, value = "domain", _url_domain(value)
        out.append(Indicator(ioc_type=ioc_type, value=value.lower(), note=note))

    if isinstance(data, dict) and data.get("type") == "bundle":
        for obj in data.get("objects") or []:
            if not isinstance(obj, dict) or obj.get("type") != "indicator":
                continue
            note = obj.get("name") or obj.get("description")
            for path, value in _STIX_CMP.findall(obj.get("pattern") or ""):
                ioc_type = _STIX_PATH.get(path.lower())
                if ioc_type:
                    add(ioc_type, value.replace("\\'", "'"), note)
        return out

    events = []
    if isinstance(data, dict):
        if "Event" in data:
            events = [data["Event"]]
        elif isinstance(data.get("response"), list):
            events = [r.get("Event", r) for r in data["response"] if isinstance(r, dict)]
    elif isinstance(data, list):
        events = [r.get("Event", r) for r in data if isinstance(r, dict)]
    for event in events:
        if not isinstance(event, dict):
            continue
        note = event.get("info")
        attributes = list(event.get("Attribute") or [])
        for obj in event.get("Object") or []:
            attributes += obj.get("Attribute") or []
        for attr in attributes:
            if not isinstance(attr, dict) or attr.get("to_ids") is False:
                continue
            types = str(attr.get("type", "")).split("|")
            values = str(attr.get("value", "")).split("|")
            for ioc_type, value in zip(types, values):
                if ioc_type in _MISP_TYPE:
                    add(_MISP_TYPE[ioc_type], value, attr.get("comment") or note)
    return out


def load_iocs(path: str | Path) -> list[Indicator]:
    """Parse an IOC file into indicators: a plain list (``type,value[,note]`` or
    bare values, invalid lines logged and skipped), a STIX 2.1 bundle, or a MISP
    event export (JSON). Only offline-matchable types are kept (IP, domain / URL
    host, file name, MD5 / SHA-1 / SHA-256)."""
    indicators: list[Indicator] = []
    if Path(path).suffix.lower() == ".json":
        import json

        try:
            data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            logger.error("IOC file %s could not be read as JSON: %s", path, exc)
            return indicators
        indicators = _structured_iocs(data)
        logger.info("Loaded %d indicator(s) from STIX/MISP file %s", len(indicators), path)
        return indicators
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        logger.error("IOC file %s could not be read: %s", path, exc)
        return indicators
    known_types = {"ip", "md5", "sha1", "sha256", "hash", "domain", "filename"}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[0].lower() in known_types:
            ioc_type, value = parts[0].lower(), parts[1]
            note = parts[2] if len(parts) > 2 and parts[2] else None
            if ioc_type == "hash":
                ioc_type = _HASH_TYPES.get(len(value), "sha256")
        else:
            value, note = parts[0], (parts[1] if len(parts) > 1 and parts[1] else None)
            ioc_type = _auto_type(value)
        if not value:
            logger.warning("IOC file line %d: empty value; skipped", line_no)
            continue
        indicators.append(Indicator(ioc_type=ioc_type, value=value.lower(), note=note))
    logger.info("Loaded %d indicator(s) from %s", len(indicators), path)
    return indicators


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return path.replace("/", "\\").rstrip("\\").split("\\")[-1].lower() or None


def _matches(indicator: Indicator, event: TimelineEvent, blob: str) -> bool:
    value = indicator.value
    if indicator.ioc_type == "ip":
        if (event.source_host or "").strip().lower() == value:
            return True
        return re.search(rf"(?<![\d.]){re.escape(value)}(?![\d.])", blob) is not None
    if indicator.ioc_type in ("md5", "sha1", "sha256"):
        return value in blob  # hashes are long enough that substring match is exact
    if indicator.ioc_type == "filename":
        if (event.filename or "").strip().lower() == value:
            return True
        return _basename(event.path) == value
    if indicator.ioc_type == "domain":
        # The domain itself or a subdomain of it ("mail.evil.com" for "evil.com"),
        # never a longer name that merely contains it ("notevil.com", "evil.com.tr").
        return re.search(rf"(?<![\w-]){re.escape(value)}(?![\w-])(?!\.[\w-])", blob) is not None
    return False


def match_iocs(
    events: list[TimelineEvent], indicators: list[Indicator], lang: str = "tr"
) -> list[Finding]:
    """Match ``indicators`` against ``events``; one HIGH finding per matched IOC."""
    m = messages(lang)
    findings: list[Finding] = []
    blobs = [
        (event, ((event.description or "") + " "
                 + " ".join(str(v) for v in event.raw.values())).lower())
        for event in events
    ]
    for indicator in indicators:
        matched = [event for event, blob in blobs if _matches(indicator, event, blob)]
        if not matched:
            continue
        matched.sort()
        hosts = sorted({e.host for e in matched if e.host})
        note = m["ioc_note"].format(note=indicator.note) if indicator.note else ""
        findings.append(
            Finding(
                title=m["ioc_title"].format(type=indicator.ioc_type.upper(),
                                            value=indicator.value),
                severity=Severity.HIGH,
                description=m["ioc_desc"].format(
                    type=indicator.ioc_type.upper(), value=indicator.value,
                    n=len(matched), note=note,
                ),
                mitre_techniques=[],
                affected_hosts=hosts,
                supporting_events=matched[:_MAX_SUPPORT],
                recommendation=m["ioc_reco"],
                status="unverified",  # automated match — pending analyst review
                source_engine="ioc",
            )
        )
        logger.info("IOC %s:%s matched %d event(s)", indicator.ioc_type, indicator.value,
                    len(matched))
    return findings
