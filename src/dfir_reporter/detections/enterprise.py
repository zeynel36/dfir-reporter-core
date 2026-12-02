"""Enterprise rules: perimeter IPS verdicts, database servers, web proxy egress.

* **IPS alerts** (Check Point, Palo Alto THREAT) — grouped per (signature,
  device); a group whose traffic was never blocked keeps the vendor severity.
* **Database** — password guessing / spraying against SQL Server, PostgreSQL and
  MySQL logins; SQL Server features that run OS commands switched on
  (``xp_cmdshell``, ``Ole Automation Procedures``, ``clr enabled``,
  ``external scripts enabled``) — T1505.001.
* **Proxy egress** — connections to file-sharing / paste services (T1567.002)
  and to tunnelling services (T1572), per proxy user or client.
"""

from __future__ import annotations

from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers.perimeter_parser import IPS_ALERT
from ..parsers.server_parser import DB_CONFIG, DB_FAIL, DB_OK
from .auth_patterns import credential_attacks
from .engine import DetectionConfig, rule
from .messages import messages

_DB_ARTIFACTS = frozenset({"MSSQL", "PostgreSQL", "MySQL"})
_DANGEROUS_OPTIONS = {"xp_cmdshell", "ole automation procedures", "clr enabled",
                      "external scripts enabled", "ad hoc distributed queries"}
#: Domains whose traffic is reviewed as possible exfiltration (suffix match).
FILE_SHARING = ("mega.nz", "mega.io", "wetransfer.com", "we.tl", "dropbox.com",
                "dropboxusercontent.com", "anonfiles.com", "gofile.io", "transfer.sh",
                "pastebin.com", "paste.ee", "ghostbin.com", "file.io", "sendspace.com",
                "mediafire.com", "filemail.com", "temp.sh", "catbox.moe", "pixeldrain.com",
                "rapidgator.net", "uploadfiles.io", "privatebin.net", "hastebin.com")
TUNNELS = ("ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net",
           "loca.lt", "localtunnel.me", "pagekite.me", "localhost.run", "bore.pub",
           "playit.gg", "duckdns.org", "no-ip.com", "ddns.net")


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


@rule
def detect_network_ips_alerts(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """One finding per (IPS signature, device) for verdicts of LOW and above."""
    m = messages(config.lang)
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == IPS_ALERT and event.severity >= Severity.LOW:
            groups[(event.source_artifact, event.raw.get("Signature") or "?", event.host)].append(event)
    findings = []
    for (vendor, signature, host), alerts in groups.items():
        alerts.sort()
        allowed = [e for e in alerts if not any(
            w in (e.raw.get("Action") or "").lower()
            for w in ("drop", "block", "deny", "reset", "prevent", "sinkhole", "reject"))]
        sources = sorted({e.source_host for e in alerts if e.source_host})
        findings.append(Finding(
            title=m["ips_title"].format(signature=signature, vendor=vendor),
            severity=max(e.severity for e in alerts),
            description=m["ips_desc"].format(
                vendor=vendor, host=host or m["unknown_host"], n=len(alerts),
                first=_ts(alerts[0]), last=_ts(alerts[-1]), allowed=len(allowed),
                sources=", ".join(sources[:8]) or "?"),
            mitre_techniques=["T1190"] if allowed else [],
            affected_hosts=[host] if host else [], supporting_events=alerts[:200],
            recommendation=m["ips_reco"], status="unverified", source_engine="ips"))
    return findings


def _db(event_type: str):
    return lambda e: e.source_artifact in _DB_ARTIFACTS and e.event_type == event_type


@rule
def detect_db_credential_attacks(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """Password guessing / spraying against database logins."""
    return credential_attacks(events, config, surface_key="surf_db", is_fail=_db(DB_FAIL),
                              is_ok=_db(DB_OK), techniques=["T1110"])


@rule
def detect_db_dangerous_config(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """SQL Server command-execution features switched on (T1505.001)."""
    m = messages(config.lang)
    by_host: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if (_db(DB_CONFIG)(event) and event.raw.get("NewValue") == "1"
                and (event.raw.get("Option") or "").lower() in _DANGEROUS_OPTIONS):
            by_host[event.host].append(event)
    return [Finding(
        title=m["db_cfg_title"].format(host=host or m["unknown_host"]),
        severity=Severity.HIGH,
        description=m["db_cfg_desc"].format(changes="; ".join(
            f"{_ts(e)} {e.raw.get('Option')} = 1" for e in sorted(items))),
        mitre_techniques=["T1505.001"], affected_hosts=[host] if host else [],
        supporting_events=sorted(items), recommendation=m["db_cfg_reco"])
        for host, items in by_host.items()]


def _matches(domain: str, suffixes: tuple[str, ...]) -> str | None:
    return next((s for s in suffixes if domain == s or domain.endswith("." + s)), None)


@rule
def detect_proxy_egress(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """File-sharing (T1567.002) and tunnelling (T1572) destinations per user/client,
    from proxy requests and browser history."""
    m = messages(config.lang)
    sharing: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    tunnels: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.source_artifact not in ("Proxy", "Browser"):
            continue
        domain = event.raw.get("Domain", "")
        who = event.user or event.source_host or "?"
        if _matches(domain, TUNNELS):
            tunnels[(event.host, who)].append(event)
        elif _matches(domain, FILE_SHARING):
            sharing[(event.host, who)].append(event)
    findings = []
    for (host, who), items in sharing.items():
        items.sort()
        domains = sorted({e.raw.get("Domain") for e in items})
        findings.append(Finding(
            title=m["exfil_title"].format(who=who), severity=Severity.MEDIUM,
            description=m["exfil_desc"].format(who=who, n=len(items), domains=", ".join(domains),
                                               first=_ts(items[0]), last=_ts(items[-1])),
            mitre_techniques=["T1567.002"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["exfil_reco"]))
    for (host, who), items in tunnels.items():
        items.sort()
        findings.append(Finding(
            title=m["tunnel_title"].format(who=who), severity=Severity.MEDIUM,
            description=m["tunnel_desc"].format(
                who=who, n=len(items), domains=", ".join(sorted({e.raw.get("Domain") for e in items}))),
            mitre_techniques=["T1572"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["tunnel_reco"]))
    return findings
