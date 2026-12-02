"""Network-monitoring rules over Zeek logs, including OT / SCADA protocols.

* **Zeek notices** — grouped per notice type (``Scan::Port_Scan`` -> T1046,
  ``SSH::Password_Guessing`` -> T1110 …); imported as IDS verdicts.
* **DNS tunnelling** (T1071.004) — one client sending many distinct, long
  sub-domain labels under one parent domain.
* **Large outbound transfer** (T1048) — bytes sent from an internal host to one
  external address summed over the case, above ``network_exfil_min_mb``.
* **OT control commands** — Modbus writes and DNP3 operate / write requests
  (T0855 Unauthorized Command Message, T0836 Modify Parameter) and DNP3
  restarts / application stops (T0816 Device Restart/Shutdown). Hosts listed in
  ``ot_engineering_hosts`` are the expected masters (HMI / engineering
  workstation) and are not reported for writes; without that list every master
  that writes is reported for review.
"""

from __future__ import annotations

from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers.zeek_parser import ARTIFACT, CONN, DNP3, DNS, MODBUS, NOTICE
from .engine import DetectionConfig, rule
from .messages import messages
from .rules import _is_internal_ip

#: Zeek notice prefix -> (ATT&CK techniques, severity).
_NOTICE_MAP = {
    "Scan::": (["T1046"], Severity.MEDIUM),
    "SSH::Password_Guessing": (["T1110"], Severity.MEDIUM),
    "FTP::Bruteforcing": (["T1110"], Severity.MEDIUM),
    "Intel::": ([], Severity.MEDIUM),
    "SSL::Invalid_Server_Cert": ([], Severity.LOW),
    "Signatures::": ([], Severity.MEDIUM),
}
#: Modbus function codes that change a field device (name as Zeek prints it, or number).
_MODBUS_COIL_WRITES = {"WRITE_SINGLE_COIL", "WRITE_MULTIPLE_COILS", "5", "15"}
_MODBUS_REG_WRITES = {"WRITE_SINGLE_REGISTER", "WRITE_MULTIPLE_REGISTERS", "MASK_WRITE_REGISTER",
                      "READ_WRITE_MULTIPLE_REGISTERS", "WRITE_FILE_RECORD",
                      "6", "16", "21", "22", "23"}
_DNP3_OPERATE = {"SELECT", "OPERATE", "DIRECT_OPERATE", "DIRECT_OPERATE_NR"}
_DNP3_WRITE = {"WRITE", "DISABLE_UNSOLICITED", "ENABLE_UNSOLICITED", "ASSIGN_CLASS",
               "DELETE_FILE", "WRITE_FILE", "ACTIVATE_CONFIG"}
_DNP3_RESTART = {"COLD_RESTART", "WARM_RESTART", "STOP_APPL", "INITIALIZE_APPL",
                 "INITIALIZE_DATA", "START_APPL"}


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _zeek(event: TimelineEvent, event_type: str) -> bool:
    return event.source_artifact == ARTIFACT and event.event_type == event_type


@rule
def detect_zeek_notices(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """One finding per Zeek notice type."""
    m = messages(config.lang)
    groups: dict[str, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if _zeek(event, NOTICE):
            groups[event.raw.get("Note") or "?"].append(event)
    findings = []
    for note, items in groups.items():
        items.sort()
        techniques, severity = next(
            ((t, s) for prefix, (t, s) in _NOTICE_MAP.items() if note.startswith(prefix)),
            ([], Severity.LOW))
        sources = sorted({e.source_host for e in items if e.source_host})
        findings.append(Finding(
            title=m["zeek_title"].format(note=note), severity=severity,
            description=m["zeek_desc"].format(
                note=note, n=len(items), first=_ts(items[0]), last=_ts(items[-1]),
                sources=", ".join(sources[:8]) or "?",
                sample=(items[0].raw.get("Msg") or "")[:200]),
            mitre_techniques=list(techniques), affected_hosts=[],
            supporting_events=items[:200], recommendation=m["zeek_reco"],
            status="unverified", source_engine="ips"))
    return findings


def _parent_domain(name: str) -> str:
    labels = name.rstrip(".").lower().split(".")
    # example.co.uk / example.com.tr: keep three labels under a short second level.
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in (
            "co", "com", "net", "org", "gov", "edu", "ac", "gen", "bel", "k12"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


@rule
def detect_dns_tunneling(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Many distinct long sub-domains of one parent domain from one client (T1071.004)."""
    m = messages(config.lang)
    labels: dict[tuple, set[str]] = defaultdict(set)
    samples: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if not _zeek(event, DNS):
            continue
        query = (event.raw.get("Query") or "").lower()
        parent = _parent_domain(query)
        sub = query[: -len(parent)].rstrip(".") if query.endswith(parent) else ""
        if len(sub) < 20:
            continue
        key = (event.source_host or "?", parent)
        labels[key].add(sub)
        if len(samples[key]) < 200:
            samples[key].append(event)
    findings = []
    for (client, parent), subs in labels.items():
        if len(subs) < config.dns_tunnel_min_unique:
            continue
        items = sorted(samples[(client, parent)])
        avg = sum(len(s) for s in subs) // len(subs)
        findings.append(Finding(
            title=m["dnstun_title"].format(client=client, domain=parent),
            severity=Severity.MEDIUM,
            description=m["dnstun_desc"].format(client=client, domain=parent, n=len(subs),
                                                avg=avg, first=_ts(items[0]), last=_ts(items[-1])),
            mitre_techniques=["T1071.004"], affected_hosts=[client],
            supporting_events=items, recommendation=m["dnstun_reco"]))
    return findings


def _int(value: object) -> int:
    try:
        return int(float(str(value)))
    except (TypeError, ValueError):
        return 0


@rule
def detect_large_outbound(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Internal host -> one external address, total bytes sent over the threshold (T1048)."""
    m = messages(config.lang)
    limit = config.network_exfil_min_mb * 1024 * 1024
    sent: dict[tuple, int] = defaultdict(int)
    conns: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if not _zeek(event, CONN):
            continue
        src, dst = event.source_host or "", event.raw.get("DstIp") or ""
        if _is_internal_ip(src) is not True or _is_internal_ip(dst) is not False:
            continue
        size = _int(event.raw.get("OrigBytes"))
        if size <= 0:
            continue
        key = (src, dst)
        sent[key] += size
        conns[key].append(event)
    findings = []
    for (src, dst), total in sent.items():
        if total < limit:
            continue
        items = sorted(conns[(src, dst)], key=lambda e: -_int(e.raw.get("OrigBytes")))[:200]
        items.sort()
        ports = sorted({e.raw.get("DstPort") or "?" for e in conns[(src, dst)]})
        findings.append(Finding(
            title=m["netexfil_title"].format(src=src, dst=dst, mb=total // (1024 * 1024)),
            severity=Severity.HIGH if total >= 10 * limit else Severity.MEDIUM,
            description=m["netexfil_desc"].format(
                src=src, dst=dst, mb=total // (1024 * 1024), n=len(conns[(src, dst)]),
                ports=", ".join(ports[:10]), first=_ts(items[0]), last=_ts(items[-1])),
            mitre_techniques=["T1048"], affected_hosts=[src], supporting_events=items,
            recommendation=m["netexfil_reco"]))
    return findings


def _ot_kind(event: TimelineEvent) -> str | None:
    """``restart`` / ``operate`` / ``write`` for an OT request that changes a device."""
    if _zeek(event, MODBUS):
        func = (event.raw.get("Func") or "").upper()
        if func in _MODBUS_COIL_WRITES:
            return "operate"
        if func in _MODBUS_REG_WRITES:
            return "write"
    elif _zeek(event, DNP3):
        func = (event.raw.get("FcRequest") or "").upper()
        if func in _DNP3_RESTART:
            return "restart"
        if func in _DNP3_OPERATE:
            return "operate"
        if func in _DNP3_WRITE:
            return "write"
    return None


@rule
def detect_ot_commands(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Modbus / DNP3 commands that change field devices, per master and kind."""
    m = messages(config.lang)
    allowed = {h.strip().lower() for h in config.ot_engineering_hosts if h.strip()}
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        kind = _ot_kind(event)
        if kind is None:
            continue
        master = event.source_host or "?"
        if kind != "restart" and master.lower() in allowed:
            continue  # the configured HMI / engineering workstation
        groups[(master, kind)].append(event)
    findings = []
    for (master, kind), items in groups.items():
        items.sort()
        protocols = sorted({e.event_type.split()[0] for e in items})
        devices = sorted({e.raw.get("DstIp") or "?" for e in items})
        functions = sorted({e.raw.get("Func") or e.raw.get("FcRequest") or "?" for e in items})
        if kind == "restart":
            severity, techniques = Severity.HIGH, ["T0816"]
        else:
            severity = Severity.HIGH if allowed else Severity.MEDIUM
            techniques = ["T0855"] if kind == "operate" else ["T0836"]
        note = m["ot_unlisted"] if allowed else m["ot_no_list"]
        findings.append(Finding(
            title=m[f"ot_{kind}_title"].format(master=master, proto="/".join(protocols)),
            severity=severity,
            description=m["ot_desc"].format(
                master=master, n=len(items), devices=", ".join(devices[:10]),
                functions=", ".join(functions), first=_ts(items[0]), last=_ts(items[-1]),
                note="" if kind == "restart" else note),
            mitre_techniques=techniques, affected_hosts=[d for d in devices if d != "?"][:20],
            supporting_events=items[:200], recommendation=m["ot_reco"]))
    return findings
