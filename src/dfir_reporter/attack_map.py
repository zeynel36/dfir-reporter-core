"""The case as a map: outside infrastructure, the systems it touched, and the
moves between systems.

* **External nodes** — public IPs and URL domains from each genuine finding's
  indicators (the report's IOC rules: private addresses, accounts and file
  names are not infrastructure).
* **Host nodes** — the systems named by the genuine findings.
* **Links** — ``external`` (the indicator and the system appear in the same
  finding; no direction is claimed) and ``lateral`` (remote logon / admin-share
  access from one system to another, with direction).

Display data only; nothing here changes a finding.
"""

from __future__ import annotations

import copy

from .models import Finding, Severity

#: Most external nodes drawn (the busiest ones; the rest are counted).
MAX_EXTERNAL = 10
#: Evidence events scanned per finding for indicators (the map is drawn on the
#: UI thread; the report's IOC list still reads every event). Hitting it is
#: reported as ``sampled``.
MAX_EVENTS_SCANNED = 1000


def attack_map(findings: list[Finding], cache: dict | None = None) -> dict:
    """Map data for ``findings``. ``cache`` (any dict kept by the caller) holds
    each finding's indicators between calls — extracting them walks every
    supporting event, and the Story page re-renders after each verdict."""
    from .detections.chain import _lateral_links
    from .detections.ioc_match import _url_domain
    from .iocs import _is_ip
    from .iocs import _is_routable_ioc_ip, extract_iocs

    genuine = [f for f in findings if not f.benign_reason
               and f.analyst_verdict not in ("false_positive", "excluded")]
    steps = [f for f in genuine if f.source_engine != "correlation"]
    hosts: dict[str, dict] = {}
    for finding in steps:
        for host in finding.affected_hosts:
            node = hosts.setdefault(host, {"host": host, "severity": Severity.INFO, "count": 0})
            node["count"] += 1
            node["severity"] = max(node["severity"], finding.severity)

    externals: dict[str, dict] = {}
    sampled = False
    links: dict[tuple[str, str], dict] = {}
    for finding in steps:
        if not finding.affected_hosts:
            continue
        sampled |= len(finding.supporting_events) > MAX_EVENTS_SCANNED
        key = (id(finding), finding.analyst_verdict, len(finding.supporting_events))
        hit = cache.get(key) if cache is not None else None
        if hit is not None and hit[0] is finding:
            values = hit[1]
        else:
            source = finding
            if len(finding.supporting_events) > MAX_EVENTS_SCANNED:
                source = copy.copy(finding)
                source.supporting_events = finding.supporting_events[:MAX_EVENTS_SCANNED]
            iocs = extract_iocs([source])
            values = [("ip", ip) for ip in iocs.get("ip", []) if _is_routable_ioc_ip(ip)]
            domains = {_url_domain(url).lower() for url in iocs.get("url", [])}
            values += [("domain", d) for d in sorted(domains)
                       if d and "." in d and not _is_ip(d)]
            if cache is not None:
                cache[key] = (finding, values)
        for kind, value in values:
            node = externals.setdefault(value, {"id": value, "kind": kind,
                                                "severity": Severity.INFO, "count": 0})
            node["count"] += 1
            node["severity"] = max(node["severity"], finding.severity)
            for host in finding.affected_hosts:
                link = links.setdefault((value, host), {"src": value, "dst": host,
                                                        "kind": "external", "count": 0,
                                                        "severity": Severity.INFO})
                link["count"] += 1
                link["severity"] = max(link["severity"], finding.severity)

    ranked = sorted(externals.values(), key=lambda n: (n["severity"], n["count"], n["id"]),
                    reverse=True)
    shown = ranked[:MAX_EXTERNAL]
    keep = {n["id"] for n in shown}
    out_links = [link for link in links.values()
                 if link["src"] in keep and link["dst"] in hosts]

    events = {id(e): e for f in genuine for e in f.supporting_events}
    lateral = _lateral_links(events.values(), set(hosts))
    for (src, dst), evs in sorted(lateral.items(), key=lambda kv: min(e.timestamp for e in kv[1])):
        out_links.append({"src": src, "dst": dst, "kind": "lateral", "count": len(evs),
                          "severity": max(hosts[src]["severity"], hosts[dst]["severity"])})

    linked_hosts = {k["dst"] for k in out_links} | {k["src"] for k in out_links
                                                    if k["kind"] == "lateral"}
    host_nodes = sorted(hosts.values(), key=lambda n: (n["host"] not in linked_hosts,
                                                       -n["severity"], n["host"].lower()))
    for node in [*shown, *host_nodes]:
        node["severity"] = str(node["severity"])
    for link in out_links:
        link["severity"] = str(link["severity"])
    return {"externals": shown, "hosts": host_nodes, "links": out_links,
            "hidden_externals": len(ranked) - len(shown), "sampled": sampled}
