"""Rules over user-activity artifacts (ShellBags, browser / proxy URLs).

SRUM upload volume lives in :mod:`.srum`.

* **Admin shares browsed** (T1021.002) — ShellBags show a user opening
  ``\\\\host\\C$`` / ``ADMIN$``: interactive lateral movement or data staging.
* **Executable downloads from a bare IP** (T1105) — a browser visit or proxy
  request for an ``.exe`` / ``.ps1`` / ``.hta`` … whose host is an IP address.

Browser visits to file-sharing and tunnelling services are reported by the
proxy egress rule (:func:`.enterprise.detect_proxy_egress`), which reads both.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers.activity_parser import BROWSER, DOWNLOAD, FOLDER_OPENED, SHELLBAGS
from .engine import DetectionConfig, rule
from .messages import messages
from .sysmon import _findings

_ADMIN_SHARE = re.compile(r"^\\\\([^\\]+)\\([a-z]\$|admin\$)", re.IGNORECASE)
_PAYLOAD_EXT = re.compile(r"\.(exe|dll|scr|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|msi|lnk|iso|"
                          r"img|zip|rar|7z|jar)$", re.IGNORECASE)


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


@rule
def detect_admin_share_browsing(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """ShellBags entries for other hosts' administrative shares."""
    m = messages(config.lang)
    groups: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if (event.source_artifact == SHELLBAGS and event.event_type == FOLDER_OPENED
                and _ADMIN_SHARE.match(event.path or "")):
            groups[event.host].append(event)
    findings = []
    for host, items in groups.items():
        items.sort()
        targets = sorted({_ADMIN_SHARE.match(e.path).group(1) for e in items})
        findings.append(Finding(
            title=m["share_title"].format(host=host or m["unknown_host"]),
            severity=Severity.MEDIUM,
            description=m["share_desc"].format(
                n=len(items), targets=", ".join(targets[:10]), first=_ts(items[0]),
                last=_ts(items[-1]), paths="; ".join(sorted({e.path for e in items})[:10])),
            mitre_techniques=["T1021.002"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["share_reco"]))
    return findings


#: Downloaded file types that run code when opened, and that phishing uses to
#: get past mail filters. Disk images also carry ordinary software: LOW.
_RISKY_DOWNLOAD = re.compile(r"\.(hta|js|jse|vbs|vbe|wsf|wsh|scr|lnk|one|chm|xll|msc|"
                             r"application|appref-ms|library-ms|url)$", re.IGNORECASE)
_IMAGE_DOWNLOAD = re.compile(r"\.(iso|img|vhdx?)$", re.IGNORECASE)


@rule
def detect_risky_download(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """Browser downloads of script, shortcut, OneNote, HTML-application or disk-
    image files: the delivery step of phishing (T1566.002) before the user runs
    the file (T1204.002). MEDIUM for files that run code; LOW for disk images."""
    risky: dict = defaultdict(list)
    images: dict = defaultdict(list)
    for event in events:
        if event.source_artifact != BROWSER or event.event_type != DOWNLOAD:
            continue
        name = event.filename or event.path or ""
        if _RISKY_DOWNLOAD.search(name):
            risky[event.host].append(event)
        elif _IMAGE_DOWNLOAD.search(name):
            images[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return f"{_ts(e)} {e.user or '?'}: {e.filename or e.path} <- {e.raw.get('Url', '?')}"

    return (_findings(config, "dlrisk", ["T1566.002", "T1204.002"], Severity.MEDIUM, risky,
                      describe, prefix="act")
            + _findings(config, "dlrisk", ["T1566.002", "T1204.002"], Severity.LOW, images,
                        describe, prefix="act"))


def _ip_host(domain: str) -> bool:
    try:
        ipaddress.ip_address(domain.strip("[]"))
        return True
    except ValueError:
        return False


@rule
def detect_ip_payload_download(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Executable / script downloads from a bare IP address (browser or proxy)."""
    m = messages(config.lang)
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.source_artifact not in (BROWSER, "Proxy"):
            continue
        url = str(event.raw.get("Url") or "")
        domain = str(event.raw.get("Domain") or "")
        path = url.split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0]
        if _ip_host(domain) and "/" in path and _PAYLOAD_EXT.search(path):
            groups[(event.host, event.user or event.source_host or "?")].append(event)
    findings = []
    for (host, who), items in groups.items():
        items.sort()
        findings.append(Finding(
            title=m["ipdl_title"].format(who=who), severity=Severity.MEDIUM,
            description=m["ipdl_desc"].format(
                who=who, n=len(items), first=_ts(items[0]), last=_ts(items[-1]),
                urls="; ".join(sorted({str(e.raw.get("Url")) for e in items})[:8])),
            mitre_techniques=["T1105"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["ipdl_reco"]))
    return findings
