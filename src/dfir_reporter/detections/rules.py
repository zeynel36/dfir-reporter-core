"""Built-in detection rules.

Each rule is a function ``(events, config) -> list[Finding]`` registered with the
:func:`~dfir_reporter.detections.engine.rule` decorator. Rules are intentionally
conservative and self-contained so they can be unit-tested in isolation, and
every finding carries MITRE ATT&CK technique IDs, affected hosts, the supporting
events, and a concrete recommendation.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import timedelta
from ipaddress import ip_address, ip_network

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import clean, parse_timestamp, payload_fields, pget, to_int
from .accounts import (
    dedup_case_insensitive,
    is_privileged_group,
    is_system_account,
    same_account,
)
from .engine import DetectionConfig, rule, tz_label
from .event_catalog import EVENT_CHANNELS
from .messages import messages

logger = logging.getLogger(__name__)

# Requires at least one separator (matches the parser's regex), so a glued token
# like "logontype3" is not mistaken for a logon type.
_LOGON_TYPE_RE = re.compile(r"logon\s*type[\s:=\"']+(\d{1,2})\b", re.IGNORECASE)
# Structured malware name, e.g. "Trojan:Win32/Emotet.A".
_MALWARE_NAME_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*:[A-Za-z0-9]+/[^\s,;|]+)")
# Explicit Defender threat label. The bare word "name" is deliberately NOT
# accepted, so "User Name:" / "Computer Name:" fields are not mistaken for threats.
_THREAT_LABEL_RE = re.compile(
    r"(?:threat\s*name|threat\s*id|malware\s*name)\s*[:=]\s*([^|;,\n]+)", re.IGNORECASE
)

#: Logon types considered "interactive" for the off-hours rule.
INTERACTIVE_LOGON_TYPES = {2, 10, 11}
#: Event IDs that represent "member added to a security group".
GROUP_ADD_IDS = (4728, 4732, 4756)

#: EventID -> the Windows Event-Log channel(s) where that ID has the forensic
#: meaning the rules assume. The SAME numeric ID in a DIFFERENT channel (e.g. an
#: operational channel that happens to reuse 104/1102/1116) is an UNRELATED event
#: and MUST NOT match — so a rule keyed only on the number cannot false-positive
#: on it. An event whose channel is missing or does not match is dropped (see
#: :func:`_events_with_id`); an EventID absent from this map is not channel-gated
#: (MFT/Prefetch/Amcache artifacts carry no channel).
#:
#: Imported from :mod:`.event_catalog` so the rule gate and the EVTX parser's
#: event NAMING share one definition and can never drift apart.
_EVENT_CHANNELS = EVENT_CHANNELS

#: Running tallies of events dropped by the channel gate this run (surfaced in
#: the report's scope section / logged), reset by :func:`reset_channel_gate_stats`.
_channel_gate_stats = {"wrong_channel": 0, "no_channel": 0}


def reset_channel_gate_stats() -> None:
    """Zero the channel-gate drop counters (call once per analysis run)."""
    _channel_gate_stats["wrong_channel"] = 0
    _channel_gate_stats["no_channel"] = 0


def channel_gate_stats() -> dict[str, int]:
    """Copy of the channel-gate drop counters (wrong-channel / missing-channel)."""
    return dict(_channel_gate_stats)


def channel_coverage(events: list[TimelineEvent]) -> dict[str, int]:
    """Event-level channel-coverage figures for the report's scope section.

    Reports how many events carry a Channel, and — among events whose EventID is
    channel-gated — how many were excluded from those rules because their channel
    is MISSING vs because it MISMATCHES. Events without a channel are NOT deleted;
    they simply cannot be evaluated by rules that require a specific channel.
    Only event-log records count (an EventID or a channel): cloud sign-ins,
    Prefetch or Amcache never have a Windows channel, and counting them would
    read as missing data.
    """
    events = [e for e in events if e.event_id is not None or clean(e.raw.get("Channel"))]
    total = len(events)
    with_channel = sum(1 for e in events if clean(e.raw.get("Channel")))
    gated = [e for e in events if e.event_id in _EVENT_CHANNELS]
    gated_missing = sum(1 for e in gated if not clean(e.raw.get("Channel")))
    gated_wrong = sum(
        1 for e in gated if clean(e.raw.get("Channel")) and _channel_ok(e) is False
    )
    return {
        "total": total,
        "with_channel": with_channel,
        "without_channel": total - with_channel,
        "gated_excluded_missing": gated_missing,
        "gated_excluded_wrong": gated_wrong,
    }

#: Source-address values that mark a LOCAL (non-remote) logon origin. A failure/
#: success burst from these is never remote account compromise (loopback, the
#: unspecified address, empty/placeholder). Kept as a set of exact tokens; real
#: IP literals are additionally tested via :func:`ipaddress`.
_LOCAL_SOURCE_VALUES = {"", "-", "::1", "127.0.0.1", "localhost", "0.0.0.0", "::"}
#: Logon types that are automated/local rather than remote credential-attack
#: contexts: 4 = batch, 5 = service. (2/7/11 are local-interactive; 3/8/10 remote.)
_NON_ATTACK_LOGON_TYPES = {4, 5}

#: Networks treated as internal (so an RDP source outside these is "unusual").
_PRIVATE_NETS = [
    ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _event_channel(event: TimelineEvent) -> str | None:
    """The Windows Event-Log channel of an event (EvtxECmd ``Channel`` column)."""
    return clean(event.raw.get("Channel"))


def _channel_ok(event: TimelineEvent) -> bool | None:
    """Does the event's channel match the channel its EventID is expected in?

    Returns ``True`` (match / not channel-gated), ``False`` (wrong channel — a
    reused ID in an unrelated channel), or ``None`` (the event carries no channel
    information, so it cannot be trusted to mean what the ID implies).
    """
    allowed = _EVENT_CHANNELS.get(event.event_id)
    if allowed is None:
        return True  # this EventID is not channel-gated (e.g. an MFT source id)
    channel = _event_channel(event)
    if not channel:
        return None
    return channel.strip().lower() in allowed


def _events_with_id(events: list[TimelineEvent], *ids: int) -> list[TimelineEvent]:
    """Events with one of ``ids`` AND whose channel matches that ID's expected
    channel. EventID alone never matches: an ID that appears in an unrelated
    channel (or with no channel at all) is dropped and tallied so the report can
    disclose how many events were excluded (never silently)."""
    wanted = set(ids)
    matched: list[TimelineEvent] = []
    for event in events:
        if event.event_id not in wanted:
            continue
        verdict = _channel_ok(event)
        if verdict is True:
            matched.append(event)
        elif verdict is False:
            _channel_gate_stats["wrong_channel"] += 1
        else:
            _channel_gate_stats["no_channel"] += 1
    return matched


def _group_by_host(events: list[TimelineEvent]) -> dict[str | None, list[TimelineEvent]]:
    grouped: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        grouped[event.host].append(event)
    return grouped


def _hosts(host: str | None) -> list[str]:
    return [host] if host else []


def _raw_blob(event: TimelineEvent) -> str:
    return " ".join(str(value) for value in event.raw.values())


def _record_id(event: TimelineEvent) -> str | None:
    """The Windows EventRecordID of an event (provenance / cross-reference)."""
    for key in ("EventRecordId", "EventRecordID", "RecordNumber", "RecordId"):
        value = clean(event.raw.get(key))
        if value:
            return value
    return None


def _logon_source(event: TimelineEvent) -> tuple[str | None, str | None]:
    """``(source IP, source workstation)`` of a logon event, from structured
    payload fields (falling back to the parsed ``source_host``)."""
    fields = payload_fields(event.raw)
    ip = pget(
        fields, "IpAddress", "SourceNetworkAddress", "Source Network Address", "SourceAddress"
    ) or event.source_host
    ws = pget(fields, "WorkstationName", "Workstation")
    return clean(ip), clean(ws)


def _is_local_source(ip: str | None, ws: str | None, host: str | None) -> bool:
    """True when a logon originates LOCALLY (loopback / empty / same machine)
    rather than from a distinct remote host.

    A local origin can never be *remote* account compromise — this is precisely
    what keeps a ``::1`` UAC-elevation burst (or a batch/service logon) from being
    reported as a successful brute-force attack.

    A NON-IP source in the ``ip`` slot (EvtxECmd's ``RemoteHost`` column carries a
    NetBIOS/host name when no ``IpAddress`` field is present) is treated as a
    source *machine name*, NOT defaulted to local: it is local only when it is
    this same host — otherwise a real remote credential attack from a
    name-identified source would be wrongly downgraded to LOW local-auth (and it
    would disagree with :func:`_source_key`, which already treats such a name as a
    distinct remote origin).
    """
    host_short = (host or "").strip().lower().split(".", 1)[0]
    if ip:
        low = ip.strip().lower()
        if low in _LOCAL_SOURCE_VALUES:
            return True
        try:
            addr = ip_address(ip.strip())
            return bool(addr.is_loopback or addr.is_unspecified)
        except ValueError:
            # A non-IP host name in the ip slot -> local only if it is this host
            # (compare short forms so the host's own FQDN also counts as local).
            return low.split(".", 1)[0] == host_short
    if ws:
        wl = ws.strip().lower()
        if wl in _LOCAL_SOURCE_VALUES:
            return True
        return wl.split(".", 1)[0] == host_short  # same machine local; other = remote
    return True  # no source information at all -> cannot assert a remote origin


def _source_key(ip: str | None, ws: str | None) -> tuple[str, str]:
    """Grouping key for the ORIGIN of a logon, so failures from different sources
    are never merged into one attack cluster (and a success is correlated only to
    failures from the same origin)."""
    if ip and ip.strip().lower() not in _LOCAL_SOURCE_VALUES:
        return ("ip", ip.strip().lower())
    if ws and ws.strip().lower() not in _LOCAL_SOURCE_VALUES:
        return ("ws", ws.strip().lower())
    return ("local", "")


def _brute_correlation(
    m: dict, cluster: list[TimelineEvent], successes: list[TimelineEvent],
    ip: str | None, ws: str | None, logon_type: int | None, who: str, host: str | None,
) -> str:
    """A compact, human-readable correlation block appended to a brute-force
    finding's description — the exact fields an analyst needs to judge (or refute)
    the match: target, source, counts, timing, and EventRecordIDs (traceability)."""
    fields = payload_fields(cluster[-1].raw)
    pkg = pget(fields, "AuthenticationPackageName", "LmPackageName")
    unknown = m["unknown_source"]
    parts = [
        m["bf_corr_target"].format(user=who, host=host or m["unknown_host"]),
        m["bf_corr_source"].format(
            ip=ip or unknown, ws=ws or unknown,
            lt=logon_type if logon_type is not None else unknown, pkg=pkg or unknown,
        ),
        m["bf_corr_fails"].format(
            n=len(cluster),
            first=cluster[0].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            last=cluster[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        ),
    ]
    if successes:
        parts.append(
            m["bf_corr_success"].format(t=successes[0].timestamp.strftime("%Y-%m-%d %H:%M:%S"))
        )
    rec_ids = [r for r in (_record_id(e) for e in (*cluster, *successes)) if r]
    if rec_ids:
        shown = ", ".join(rec_ids[:12]) + (" …" if len(rec_ids) > 12 else "")
        parts.append(m["bf_corr_records"].format(ids=shown))
    return "  " + "  |  ".join(parts)


def _logon_type(event: TimelineEvent) -> int | None:
    """Extract the Windows logon type from a logon event.

    Reads the STRUCTURED ``LogonType`` payload field first — this is
    language-independent, so the off-hours/RDP rules behave identically regardless
    of the report language. Falls back to a regex over the (possibly localized)
    description and the raw blob only when the structured field is absent.
    """
    structured = to_int(pget(payload_fields(event.raw), "LogonType"))
    if structured is not None:
        return structured
    for text in (event.description, _raw_blob(event)):
        match = _LOGON_TYPE_RE.search(text or "")
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
    return None


def _is_internal_ip(value: str) -> bool | None:
    """Return ``True``/``False`` if ``value`` is an internal IP, ``None`` if not an IP."""
    try:
        ip = ip_address(value)
    except ValueError:
        return None
    return any(ip in net for net in _PRIVATE_NETS)


def _is_unusual_rdp_source(source_host: str | None, config: DetectionConfig) -> bool:
    """True for an RDP source outside the site's normal set.

    Placeholders Windows writes when it had no source address (``-``,
    ``0.0.0.0``, ``::``, loopback, link-local) are never unusual. With
    ``trusted_sources`` configured that list is the baseline — an IP, a CIDR
    range or a host name (case-insensitive; a short name also matches its FQDN)
    — and every other source, internal ones included, is unusual. Without a
    baseline an address outside the private ranges is unusual and a bare host
    name is not flagged.
    """
    source = (source_host or "").strip()
    if not source or source.lower() in _LOCAL_SOURCE_VALUES:
        return False
    try:
        ip = ip_address(source)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_unspecified or ip.is_loopback or ip.is_link_local):
        return False
    if config.trusted_rdp_sources:
        return not _trusted_source(source, ip, config.trusted_rdp_sources)
    if ip is None:
        return False  # a host name with no baseline -> do not flag
    return not any(ip in net for net in _PRIVATE_NETS)


def _trusted_source(source: str, ip, trusted: list[str]) -> bool:
    """Whether ``source`` (an IP or a host name; ``ip`` is its parsed form or
    ``None``) matches an entry of the analyst's baseline: equal text, an IP
    inside a CIDR entry, or a host name whose short form equals the entry's
    (``jump01`` vs ``jump01.acme.local``)."""
    low = source.lower()
    for raw_entry in trusted:
        entry = str(raw_entry).strip().lower()
        if not entry:
            continue
        if entry == low:
            return True
        if ip is not None:
            try:
                if ip in ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue  # a host-name entry cannot match an IP source
        elif entry.split(".", 1)[0] == low.split(".", 1)[0]:
            return True
    return False


def _brute_force_clusters(
    events_sorted: list[TimelineEvent], window: timedelta, threshold: int
) -> list[list[TimelineEvent]]:
    """Return every distinct burst of failures.

    A burst starts where >= ``threshold`` events fall inside ``window`` and then
    absorbs subsequent events while consecutive gaps stay within ``window`` (so a
    sustained attack is captured whole). Bursts separated by a gap larger than
    ``window`` are reported separately, so repeat attacks are not lost.
    """
    clusters: list[list[TimelineEvent]] = []
    n = len(events_sorted)
    i = 0
    while i < n:
        j = i
        while j < n and events_sorted[j].timestamp - events_sorted[i].timestamp <= window:
            j += 1
        if j - i >= threshold:
            end = j
            while (
                end < n
                and events_sorted[end].timestamp - events_sorted[end - 1].timestamp <= window
            ):
                end += 1
            clusters.append(events_sorted[i:end])
            i = end
        else:
            i += 1
    return clusters


def _is_off_hours(hour: int, start: int, end: int) -> bool:
    """Return ``True`` if ``hour`` is outside the working window.

    Supports overnight windows where ``start > end`` (e.g. 22:00-06:00).
    """
    if start == end:
        return False  # degenerate window -> treat everything as within hours
    if start < end:
        within = start <= hour < end
    else:
        within = hour >= start or hour < end
    return not within


def _extract_threat_name(event: TimelineEvent) -> str | None:
    """Extract the malware name from a Defender event.

    Prefers the structured malware name (``Category:Platform/Family``); falls back
    to an explicit ``Threat Name:`` label. A bare ``Name:`` is never matched, so a
    username/hostname is not reported as the threat.
    """
    for text in (event.description, _raw_blob(event)):
        match = _MALWARE_NAME_RE.search(text or "")
        if match:
            return match.group(1)
    for text in (event.description, _raw_blob(event)):
        match = _THREAT_LABEL_RE.search(text or "")
        if match:
            return match.group(1).strip()
    return None


def _dedup_events(events) -> list[TimelineEvent]:
    """De-duplicate events by identity (``TimelineEvent`` is not hashable) and
    return them chronologically."""
    seen: set[int] = set()
    unique: list[TimelineEvent] = []
    for event in events:
        if id(event) not in seen:
            seen.add(id(event))
            unique.append(event)
    return sorted(unique, key=lambda e: e.timestamp)


def _created_account(event: TimelineEvent) -> tuple[str | None, str | None]:
    """``(SID, name)`` of the account CREATED by a 4720 event."""
    fields = payload_fields(event.raw)
    return (pget(fields, "TargetSid", "TargetUserSid"),
            pget(fields, "TargetUserName") or event.user)


def _added_member(event: TimelineEvent) -> tuple[str | None, str | None]:
    """``(SID, name)`` of the MEMBER added by a 4728/4732/4756 event."""
    fields = payload_fields(event.raw)
    return (pget(fields, "MemberSid", "MemberSid"), pget(fields, "MemberName"))


def _target_group(event: TimelineEvent) -> tuple[str | None, str | None]:
    """``(SID, name)`` of the GROUP an add event targets (its TargetSid/Name)."""
    fields = payload_fields(event.raw)
    return (pget(fields, "TargetSid", "TargetDomainSid"),
            pget(fields, "TargetUserName", "GroupName"))


def _is_human_user(user: str | None, config: DetectionConfig) -> bool:
    """True only for a real human account: excludes system/service/session/machine
    accounts via the shared :func:`is_system_account` predicate (which recognizes a
    machine account by its ``$`` suffix — see
    :func:`~dfir_reporter.detections.accounts.is_machine_account`), sharing the
    configured benign account list.

    Deliberately does NOT treat "the username matches a host seen in this case" as
    machine-account evidence: an attacker can name an account after any host, so a
    name match alone proves nothing (this used to be a separate check here; it was
    removed because it let a masquerading account such as ``WORKSTATION-01`` be
    auto-excluded from off-hours review — the same fix already applied to the
    benign-account classifier in :mod:`~dfir_reporter.detections.benign`)."""
    if not user:
        return False
    return not is_system_account(user, config.benign_account_names)


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #
@rule
def detect_brute_force(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Correlated failed→successful logons per attack context (T1110).

    Failures (4625) are grouped by the FULL logon context — target host, target
    user (case-insensitive), source origin (IP/workstation), and logon type — so
    unrelated failures from different sources or of different logon types are
    never fused into one attack, and a success (4624) is correlated to a burst
    only when it shares that SAME context and lands inside the window.

    Escalation is conservative:

    * a burst with a correlated success from a genuine REMOTE origin over a
      remote-capable logon type -> HIGH "candidate successful brute-force"
      (analyst verification required; never asserted as confirmed compromise);
    * a burst with a correlated success from a LOCAL origin (loopback / console /
      batch / service — e.g. a ``::1`` UAC-elevation prompt) -> LOW local
      authentication observation, explicitly NOT remote compromise;
    * a burst with no correlated success -> MEDIUM attempt.

    Param-only 4625 records (no user and no source at all) are ignored so they
    cannot collapse into a bogus cluster.
    """
    findings: list[Finding] = []
    m = messages(config.lang)
    window = timedelta(minutes=config.brute_force_window_minutes)
    threshold = config.brute_force_threshold
    success_threshold = min(config.brute_force_success_threshold, threshold)
    win = config.brute_force_window_minutes

    def _is_real_logon(event: TimelineEvent) -> bool:
        ip, ws = _logon_source(event)
        return bool(event.user or ip or ws)

    def _ctx_key(event: TimelineEvent) -> tuple:
        # Windows accounts are case-insensitive; the origin + logon type keep
        # distinct attacks (different source IP or logon type) from merging.
        ip, ws = _logon_source(event)
        return (event.host, (event.user or "").lower() or None,
                _source_key(ip, ws), _logon_type(event))

    failed_by_ctx: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _events_with_id(events, 4625):
        if _is_real_logon(event):
            failed_by_ctx[_ctx_key(event)].append(event)
    success_by_ctx: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _events_with_id(events, 4624):
        success_by_ctx[_ctx_key(event)].append(event)

    for ctx, failures in failed_by_ctx.items():
        host, _user_key, _src, logon_type = ctx
        display = next((f.user for f in failures if f.user), None)
        who = display if display else m["unknown_account"]
        for cluster in _brute_force_clusters(sorted(failures), window, success_threshold):
            first_ts, last_ts = cluster[0].timestamp, cluster[-1].timestamp
            successes = sorted(
                s for s in success_by_ctx[ctx]
                if first_ts <= s.timestamp <= last_ts + window
            )
            ip, ws = _logon_source(cluster[-1])
            local = _is_local_source(ip, ws, host)
            remote_attack = (not local) and (logon_type not in _NON_ATTACK_LOGON_TYPES)
            corr = _brute_correlation(m, cluster, successes, ip, ws, logon_type, who, host)
            if successes and remote_attack:
                findings.append(Finding(
                    title=(m["bf_success_title"].format(account=display)
                           if display else m["bf_success_title_unknown"]),
                    severity=Severity.HIGH,
                    description=m["bf_success_desc"].format(
                        host=host, who=who, n=len(cluster), win=win) + corr,
                    mitre_techniques=["T1110"],
                    affected_hosts=_hosts(host),
                    supporting_events=cluster + successes,
                    recommendation=m["bf_success_reco"],
                ))
            elif successes:  # local/loopback/service success -> not remote compromise
                findings.append(Finding(
                    title=(m["bf_local_title"].format(account=display)
                           if display else m["bf_local_title_unknown"]),
                    severity=Severity.LOW,
                    description=m["bf_local_desc"].format(
                        host=host, who=who, n=len(cluster)) + corr,
                    mitre_techniques=["T1110"],
                    affected_hosts=_hosts(host),
                    supporting_events=cluster + successes,
                    recommendation=m["bf_local_reco"],
                ))
            elif len(cluster) >= threshold:
                findings.append(Finding(
                    title=(m["bf_attempt_title"].format(account=display)
                           if display else m["bf_attempt_title_unknown"]),
                    severity=Severity.MEDIUM,
                    description=m["bf_attempt_desc"].format(
                        host=host, who=who, n=len(cluster), win=win) + corr,
                    mitre_techniques=["T1110"],
                    affected_hosts=_hosts(host),
                    supporting_events=cluster,
                    recommendation=m["bf_attempt_reco"],
                ))
            # else: burst >= success_threshold but < threshold with no success -> skip
    return findings


def _remote_failures(events: list[TimelineEvent]) -> list[TimelineEvent]:
    """4625 events from a genuine REMOTE origin over a remote-capable logon type —
    the only failures that can be part of a credential attack from elsewhere."""
    out = []
    for event in _events_with_id(events, 4625):
        ip, ws = _logon_source(event)
        if _is_local_source(ip, ws, event.host):
            continue
        if _logon_type(event) in _NON_ATTACK_LOGON_TYPES:
            continue
        out.append(event)
    return out


def _distinct_bursts(
    events_sorted: list[TimelineEvent], window: timedelta, key, min_distinct: int,
) -> list[list[TimelineEvent]]:
    """Bursts in which at least ``min_distinct`` distinct ``key(event)`` values
    fall inside ``window``; a burst then absorbs following events while the gaps
    stay within ``window`` (the distinct-value analogue of
    :func:`_brute_force_clusters`)."""
    clusters: list[list[TimelineEvent]] = []
    n = len(events_sorted)
    i = 0
    while i < n:
        j = i
        seen: set = set()
        while j < n and events_sorted[j].timestamp - events_sorted[i].timestamp <= window:
            seen.add(key(events_sorted[j]))
            j += 1
        if len(seen) >= min_distinct:
            end = j
            while (
                end < n
                and events_sorted[end].timestamp - events_sorted[end - 1].timestamp <= window
            ):
                end += 1
            clusters.append(events_sorted[i:end])
            i = end
        else:
            i += 1
    return clusters


def _short_list(values: list[str], limit: int = 10) -> str:
    return ", ".join(values[:limit]) + (f" (+{len(values) - limit})" if len(values) > limit else "")


@rule
def detect_password_spray(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """One remote source failing against MANY distinct accounts (T1110.003).

    The per-context brute-force rule misses this by design: each account sees too
    few attempts to reach its threshold. Here failures are grouped by (host,
    source) and a burst is raised when the number of DISTINCT target accounts in
    the window reaches ``password_spray_min_users``. A later 4624 from the same
    source for one of the targeted accounts escalates to a HIGH candidate.
    """
    findings: list[Finding] = []
    m = messages(config.lang)
    window = timedelta(minutes=config.password_spray_window_minutes)
    win = config.password_spray_window_minutes

    by_src: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _remote_failures(events):
        if not event.user:
            continue
        by_src[(event.host, _source_key(*_logon_source(event)))].append(event)
    successes = [
        s for s in _events_with_id(events, 4624)
        if not _is_local_source(*_logon_source(s), s.host)
    ]

    def user_key(event: TimelineEvent) -> str:
        return event.user.lower()

    for (host, src_key), failures in by_src.items():
        for cluster in _distinct_bursts(
            sorted(failures), window, user_key, config.password_spray_min_users
        ):
            source = src_key[1]
            users = dedup_case_insensitive([e.user for e in cluster])
            targeted = {u.lower() for u in users}
            first_ts, last_ts = cluster[0].timestamp, cluster[-1].timestamp
            hits = sorted(
                s for s in successes
                if s.host == host and s.user and s.user.lower() in targeted
                and _source_key(*_logon_source(s)) == src_key
                and first_ts <= s.timestamp <= last_ts + window
            )
            description = m["spray_desc"].format(
                host=host or m["unknown_host"], source=source, win=win,
                n_users=len(users), n=len(cluster), users=_short_list(users),
            )
            if hits:
                won = dedup_case_insensitive([s.user for s in hits])
                description += m["spray_success_note"].format(users=_short_list(won))
            findings.append(Finding(
                title=(m["spray_success_title"] if hits else m["spray_title"]).format(
                    source=source, n_users=len(users)),
                severity=Severity.HIGH if hits else Severity.MEDIUM,
                description=description,
                mitre_techniques=["T1110.003"],
                affected_hosts=_hosts(host),
                supporting_events=cluster + hits,
                recommendation=m["spray_reco"],
            ))
    return findings


@rule
def detect_distributed_brute_force(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """MANY remote sources failing against ONE account (T1110).

    The counterpart of password spraying: an IP-rotating attack keeps each
    source below the per-context threshold. Failures are grouped by (host,
    account) and a burst is raised when the number of DISTINCT remote sources in
    the window reaches ``distributed_bf_min_sources``. A later 4624 for the
    account from one of those sources escalates to a HIGH candidate.
    """
    findings: list[Finding] = []
    m = messages(config.lang)
    window = timedelta(minutes=config.distributed_bf_window_minutes)
    win = config.distributed_bf_window_minutes

    by_account: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _remote_failures(events):
        if not event.user:
            continue
        by_account[(event.host, event.user.lower())].append(event)
    successes = [
        s for s in _events_with_id(events, 4624)
        if s.user and not _is_local_source(*_logon_source(s), s.host)
    ]

    def src_key(event: TimelineEvent) -> tuple[str, str]:
        return _source_key(*_logon_source(event))

    for (host, user_lower), failures in by_account.items():
        for cluster in _distinct_bursts(
            sorted(failures), window, src_key, config.distributed_bf_min_sources
        ):
            account = next(e.user for e in cluster if e.user)
            sources = list(dict.fromkeys(src_key(e)[1] for e in cluster))
            source_keys = {src_key(e) for e in cluster}
            first_ts, last_ts = cluster[0].timestamp, cluster[-1].timestamp
            hits = sorted(
                s for s in successes
                if s.host == host and s.user.lower() == user_lower
                and src_key(s) in source_keys
                and first_ts <= s.timestamp <= last_ts + window
            )
            description = m["dbf_desc"].format(
                host=host or m["unknown_host"], account=account, win=win,
                n_src=len(sources), n=len(cluster), sources=_short_list(sources),
            )
            if hits:
                description += m["dbf_success_note"].format(
                    sources=_short_list(list(dict.fromkeys(src_key(s)[1] for s in hits))))
            findings.append(Finding(
                title=(m["dbf_success_title"] if hits else m["dbf_title"]).format(
                    account=account, n_src=len(sources)),
                severity=Severity.HIGH if hits else Severity.MEDIUM,
                description=description,
                mitre_techniques=["T1110"],
                affected_hosts=_hosts(host),
                supporting_events=cluster + hits,
                recommendation=m["dbf_reco"],
            ))
    return findings


def _rdp_source(event: TimelineEvent) -> str | None:
    """The origin of an RDP logon: the structured source address, else the
    workstation name (``event.source_host`` is the fallback of both)."""
    ip, ws = _logon_source(event)
    return ip or ws


@rule
def detect_rdp_logon(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """4624 with logon type 10 from an unusual source (T1021.001)."""
    rdp = [
        event
        for event in _events_with_id(events, 4624)
        if _logon_type(event) == 10 and _is_unusual_rdp_source(_rdp_source(event), config)
    ]
    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(rdp).items():
        host_events = sorted(host_events)
        sources = sorted({s for s in map(_rdp_source, host_events) if s})
        findings.append(
            Finding(
                title=m["rdp_title"].format(host=host or m["unknown_host"]),
                severity=Severity.MEDIUM,
                description=m["rdp_desc"].format(
                    host=host, n=len(host_events),
                    sources=", ".join(sources) or m["unknown_source"],
                ),
                mitre_techniques=["T1021.001"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["rdp_reco"],
            )
        )
    return findings


@rule
def detect_off_hours_logon(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Interactive logon (4624) by a real human account outside working hours.

    Only HUMAN accounts are considered: system/service/session/machine accounts
    (SYSTEM, DWM-1, UMFD-0, ``HOST$``) routinely log on around the clock and are
    normal OS behavior, so flagging them is a false positive (and would contradict
    the benign section). A username that merely MATCHES a host name in the case is
    NOT treated as a machine account — see :func:`_is_human_user`. A single
    off-hours logon is a weak signal on its own, so uncorroborated off-hours
    findings are dropped later in :func:`run_all_detections` (kept only when the
    host has another genuine finding)."""
    offending: list[TimelineEvent] = []
    for event in _events_with_id(events, 4624):
        if _logon_type(event) not in INTERACTIVE_LOGON_TYPES:
            continue
        if not _is_human_user(event.user, config):
            continue
        local_hour = (event.timestamp.hour + config.working_hours_tz_offset) % 24
        if _is_off_hours(local_hour, config.working_hours_start, config.working_hours_end):
            offending.append(event)

    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(offending).items():
        host_events = sorted(host_events)
        users = dedup_case_insensitive(e.user for e in host_events if e.user)
        findings.append(
            Finding(
                title=m["offhours_title"].format(host=host or m["unknown_host"]),
                severity=Severity.MEDIUM,
                description=m["offhours_desc"].format(
                    start=f"{config.working_hours_start:02d}:00",
                    end=f"{config.working_hours_end:02d}:00",
                    tz=tz_label(config.working_hours_tz_offset),
                    n=len(host_events), users=", ".join(users) or m["unknown_source"],
                ),
                mitre_techniques=["T1078"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["offhours_reco"],
            )
        )
    return findings


_ROUTINE_SERVICE_DIRS = re.compile(
    r"^(\\\?\?\\)?\"?([a-z]:\\program files( \(x86\))?\\|"
    r"(\\systemroot\\|%systemroot%\\|[a-z]:\\windows\\)?system32\\drivers\\[^\\]+\.sys\"?$|"
    # Defender's own drivers / engine updates, Sysmon at its install path.
    r"[a-z]:\\programdata\\microsoft\\windows defender\\|"
    r"([a-z]:\\windows|%systemroot%|\\systemroot)\\sysmon(64|drv)?\.(exe|sys)\"?$)")
#: Services Windows installs when a server role is added (AD DS, DNS, DFS, ADWS,
#: certificate services …): their own binaries in System32 / the role folder.
_WINDOWS_ROLE_SERVICE = re.compile(
    r"^(%systemroot%|\\systemroot|[a-z]:\\windows)\\(system32\\)?(ismserv|lsass|dfsrs|dfssvc|"
    r"ntfrs|dns|certsrv|dhcpserver|wins|ntdsutil|kdcsvc|w32tm|adws\\microsoft\.activedirectory"
    r"\.webservices)\.exe\"?$|"
    # Windows' own print services (Spooler, PrintNotify) in their svchost group.
    r"^(%systemroot%|\\systemroot|[a-z]:\\windows)\\system32\\svchost\.exe -k print( -p)?$",
    re.IGNORECASE)
#: The per-user copy Windows makes of a user-service template at each logon
#: (CDPUserSvc_340dbd …): type flag 0x80 set, ``<template>_<logon hex>``, svchost.
_USER_SERVICE_NAME = re.compile(r"^[a-z]+_[0-9a-f]{4,8}$", re.IGNORECASE)
_SVCHOST_GROUP = re.compile(
    r"^(%systemroot%|\\systemroot|[a-z]:\\windows)\\system32\\svchost\.exe -k [a-z]+( -p)?$")
_SERVICE_NOT_ROUTINE = re.compile(
    r"%comspec%|\bcmd(\.exe)?\b|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|"
    r"\\\\|psexesvc|paexec|remcom|https?:")
_USER_DIR = re.compile(r"\\users\\|\\appdata\\|\\temp\\|\\public\\")
#: An argument naming a program or script under a user / temp folder (a folder
#: argument, such as Zoom's ``-user_path``, is data).
_USER_DIR_EXEC = re.compile(
    r"(\\users\\|\\appdata\\|\\temp\\|\\public\\)[^\"]*?\.(exe|dll|sys|ps1|bat|cmd|vbs|js|"
    r"hta|scr)\b")


def _service_binary(path: str) -> str:
    """The executable part of a service command line (quoted or up to .exe/.sys)."""
    if path.startswith('"'):
        return path[1:].split('"', 1)[0]
    match = re.match(r"^(.+?\.(exe|sys))(\s|$)", path)
    return match.group(1) if match else path


def _user_service_instance(event: TimelineEvent, path: str) -> bool:
    fields = payload_fields(event.raw)
    try:
        kind = int(pget(fields, "ServiceType") or "", 0)
    except ValueError:
        return False
    name = (pget(fields, "ServiceName") or "").lower()
    if not (kind & 0x80 and _USER_SERVICE_NAME.match(name)):
        return False
    if _SVCHOST_GROUP.match(path):
        return True
    # Or the template's own binary in System32 (CredentialEnrollmentManager.exe).
    own = re.match(r"^(%systemroot%|\\systemroot|[a-z]:\\windows)\\system32\\([a-z]+)\.exe$",
                   path)
    return bool(own) and name.startswith(own.group(2))


def _routine_service(event: TimelineEvent, config: DetectionConfig) -> bool:
    """A service whose binary is a program under Program Files, a driver under
    System32\\drivers, Defender / Sysmon at their own paths, or a service on the
    configured legitimate list (``benign_service_patterns``) in an expected folder —
    with no shell, script host, UNC / user / temp path in its command line (so
    PsExec, Impacket, Cobalt Strike, a dropped driver are not)."""
    from .benign import _normal_location

    fields = payload_fields(event.raw)
    path = (event.path or pget(fields, "ImagePath", "ServiceFileName") or "").strip().lower()
    if not path or _SERVICE_NOT_ROUTINE.search(path):
        return False
    binary = _service_binary(path)
    if _USER_DIR.search(binary) or _USER_DIR_EXEC.search(path.split(binary, 1)[1]):
        return False
    if (_ROUTINE_SERVICE_DIRS.match(path) or _WINDOWS_ROLE_SERVICE.match(path)
            or _user_service_instance(event, path)):
        return True
    haystack = f"{pget(fields, 'ServiceName') or ''} {path}".lower()
    return (any(p.lower() in haystack for p in config.benign_service_patterns if p)
            and _normal_location(path, config))


@rule
def detect_service_installation(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Service installation via 7045 / 4697 (T1543.003)."""
    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(_events_with_id(events, 7045, 4697)).items():
        host_events = sorted(host_events)
        # Routine installs (Program Files programs, System32\drivers drivers) are
        # reported apart, as informational: on a clean client they are dozens of
        # services (updaters, drivers) that would otherwise bury the one that matters.
        routine = [e for e in host_events if _routine_service(e, config)]
        if routine:
            names = sorted({pget(payload_fields(e.raw), "ServiceName") or e.path or "?"
                            for e in routine})
            for event in routine:
                event.severity = Severity.INFO
            findings.append(Finding(
                title=m["service_routine_title"].format(host=host or m["unknown_host"]),
                severity=Severity.INFO,
                description=m["service_routine_reason"].format(
                    n=len(routine), pretty=", ".join(names[:15])),
                mitre_techniques=["T1543.003"], affected_hosts=_hosts(host),
                supporting_events=routine, recommendation=m["service_reco"],
                benign_reason=m["service_routine_reason"].format(
                    n=len(routine), pretty=", ".join(names[:15]))))
            host_events = [e for e in host_events if e not in routine]
            if not host_events:
                continue
        binaries = sorted({e.path for e in host_events if e.path})
        description = m["service_desc"].format(host=host, n=len(host_events))
        if binaries:
            description += m["service_desc_bins"].format(bins="; ".join(binaries[:10]))
        findings.append(
            Finding(
                title=m["service_title"].format(host=host or m["unknown_host"]),
                severity=Severity.MEDIUM,
                description=description,
                mitre_techniques=["T1543.003"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["service_reco"],
            )
        )
    return findings


@rule
def detect_scheduled_task(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Scheduled task creation via 4698 (T1053.005)."""
    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(_events_with_id(events, 4698)).items():
        host_events = sorted(host_events)
        findings.append(
            Finding(
                title=m["schtask_title"].format(host=host or m["unknown_host"]),
                severity=Severity.MEDIUM,
                description=m["schtask_desc"].format(host=host, n=len(host_events)),
                mitre_techniques=["T1053.005"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["schtask_reco"],
            )
        )
    return findings


@rule
def detect_log_clearing(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Event/audit log clearing via 1102 / 104 (anti-forensics, T1070.001)."""
    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(_events_with_id(events, 1102, 104)).items():
        host_events = sorted(host_events)
        findings.append(
            Finding(
                title=m["logclear_title"].format(host=host or m["unknown_host"]),
                severity=Severity.HIGH,
                description=m["logclear_desc"].format(host=host, n=len(host_events)),
                mitre_techniques=["T1070.001"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["logclear_reco"],
            )
        )
    return findings


@rule
def detect_account_creation_and_group_add(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Account created (4720) then the SAME account added to a group shortly after.

    The creation and the group-add are correlated only when they refer to the
    SAME account — verified by SID first (authoritative, locale-independent) and
    by normalized username only when a SID is absent. This prevents fusing an
    unrelated create and add that merely happen to fall in the same time window.

    Severity depends on the target group: adding the new account to a PRIVILEGED
    group (Administrators, Domain/Enterprise/Schema Admins, operator groups, RDP
    users — matched by well-known SID) is HIGH (T1136 + T1098); adding it to a
    non-privileged group such as Users is a LOW observation (still surfaced, but
    never labeled "privileged").
    """
    findings: list[Finding] = []
    m = messages(config.lang)
    window = timedelta(minutes=config.account_change_window_minutes)
    relevant = _events_with_id(events, 4720, *GROUP_ADD_IDS)

    for host, host_events in _group_by_host(relevant).items():
        creations = sorted(e for e in host_events if e.event_id == 4720)
        adds = sorted(e for e in host_events if e.event_id in GROUP_ADD_IDS)
        if not creations or not adds:
            continue
        # Pair each add with a creation of the SAME account inside the window.
        pairs: list[tuple[TimelineEvent, TimelineEvent]] = []
        for add in adds:
            member_sid, member_name = _added_member(add)
            for creation in creations:
                if not (timedelta(0) <= (add.timestamp - creation.timestamp) <= window):
                    continue
                created_sid, created_name = _created_account(creation)
                if same_account(created_sid, created_name, member_sid, member_name):
                    pairs.append((creation, add))
                    break  # attribute this add once, to its earliest matching creation
        if not pairs:
            continue

        def _add_is_privileged(add: TimelineEvent) -> bool:
            group_sid, group_name = _target_group(add)
            return is_privileged_group(group_name, group_sid, config.privileged_groups)

        # Windows' own set-up accounts (defaultuser0 during the first sign-in …,
        # the configured benign list) do not make the finding "privileged": a
        # fresh install adds defaultuser0 to Administrators and removes it again.
        builtin = {n.strip().lower() for n in config.benign_account_names if n}
        setup_user = _setup_first_user(creations)
        privileged = any(_add_is_privileged(add) for c, add in pairs
                         if (_created_account(c)[1] or "").strip().lower() not in builtin
                         and c is not setup_user)
        oobe = setup_user is not None and all(
            c is setup_user or (_created_account(c)[1] or "").strip().lower() in builtin
            for c, _a in pairs)
        involved_creations = _dedup_events(c for c, _a in pairs)
        matched_adds = _dedup_events(a for _c, a in pairs)
        corr = _account_correlation(m, pairs)
        ids = ", ".join(sorted({str(add.event_id) for _c, add in pairs}))
        accounts = dedup_case_insensitive(
            (_created_account(c)[1] or "") for c, _a in pairs if _created_account(c)[1]
        )
        accounts_text = (
            m["account_accounts_text"].format(accounts=", ".join(accounts)) if accounts else ""
        )
        reason = None
        if oobe:
            reason = m["account_oobe_reason"].format(
                user=_created_account(setup_user)[1] or "?")
            for event in involved_creations + matched_adds:
                event.severity = Severity.INFO
        findings.append(
            Finding(
                title=m["account_title"].format(
                    host=host or m["unknown_host"], priv=m["account_priv"] if privileged else ""
                ),
                severity=(Severity.INFO if oobe else
                          Severity.HIGH if privileged else Severity.LOW),
                description=m["account_desc"].format(
                    host=host, n=len(involved_creations),
                    win=config.account_change_window_minutes, ids=ids,
                    admin=m["account_admin_note"] if privileged else "", accounts=accounts_text,
                ) + corr,
                mitre_techniques=["T1136", "T1098"],
                affected_hosts=_hosts(host),
                supporting_events=sorted(involved_creations + matched_adds),
                recommendation=m["account_reco"],
                benign_reason=reason,
            )
        )
    return findings


def _rid(sid: str | None) -> int | None:
    tail = (sid or "").rsplit("-", 1)[-1]
    return int(tail) if (sid or "").startswith("S-1-5-21-") and tail.isdigit() else None


def _setup_first_user(creations: list[TimelineEvent]) -> TimelineEvent | None:
    """The first user Windows setup (OOBE) creates: made by SYSTEM, with the RID
    right after the ``defaultuser0`` account SYSTEM created on the same host just
    before it. Any later account gets a higher RID, and one a person creates has
    that person, not SYSTEM, as its subject."""
    def by_system(event: TimelineEvent) -> bool:
        return pget(payload_fields(event.raw), "SubjectUserSid") == "S-1-5-18"

    placeholder = next((c for c in creations if by_system(c)
                        and (_created_account(c)[1] or "").lower() == "defaultuser0"), None)
    base = _rid(_created_account(placeholder)[0]) if placeholder else None
    if base is None:
        return None
    for creation in creations:
        sid = _created_account(creation)[0]
        if (creation.timestamp >= placeholder.timestamp and by_system(creation)
                and _rid(sid) == base + 1 and sid.rsplit("-", 1)[0]
                == _created_account(placeholder)[0].rsplit("-", 1)[0]):
            return creation
    return None


def _by_anonymous(event: TimelineEvent) -> bool:
    """Made by ANONYMOUS LOGON (S-1-5-7): what Active Directory installation does
    when it seeds the built-in groups and the DC's own account. A person cannot
    act under that identity, so it is not an intruder's change."""
    fields = payload_fields(event.raw)
    return ((pget(fields, "SubjectUserSid") or "").strip().upper() == "S-1-5-7"
            or (pget(fields, "SubjectUserName") or "").strip().lower() == "anonymous logon")


@rule
def detect_privileged_group_add(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """A member added to a PRIVILEGED group without a preceding creation (T1098).

    :func:`detect_account_creation_and_group_add` only covers the create-then-add
    pattern; promoting an EXISTING account into Administrators / Domain Admins /
    operator groups is the more common escalation and was not detected at all.
    Adds already explained by a creation of the same account inside the window
    are left to that rule (no double reporting). One finding per host.
    """
    findings: list[Finding] = []
    m = messages(config.lang)
    window = timedelta(minutes=config.account_change_window_minutes)
    relevant = _events_with_id(events, 4720, *GROUP_ADD_IDS)

    for host, host_events in _group_by_host(relevant).items():
        creations = [e for e in host_events if e.event_id == 4720]
        lone: list[TimelineEvent] = []
        for add in sorted(e for e in host_events if e.event_id in GROUP_ADD_IDS):
            group_sid, group_name = _target_group(add)
            if not is_privileged_group(group_name, group_sid, config.privileged_groups):
                continue
            if _by_anonymous(add):
                continue  # DC promotion seeding its groups; no person acts as ANONYMOUS
            member_sid, member_name = _added_member(add)
            if any(
                timedelta(0) <= add.timestamp - c.timestamp <= window
                and same_account(*_created_account(c), member_sid, member_name)
                for c in creations
            ):
                continue  # create+add pair: reported by the correlation rule
            lone.append(add)
        if not lone:
            continue
        changes = []
        for add in lone:
            member_sid, member_name = _added_member(add)
            fields = payload_fields(add.raw)
            changes.append(m["privgrp_change"].format(
                member=member_name or member_sid or m["unknown_account"],
                group=_target_group(add)[1] or _target_group(add)[0] or "?",
                actor=pget(fields, "SubjectUserName") or add.user or m["unknown_account"],
            ))
        changes = list(dict.fromkeys(changes))
        findings.append(Finding(
            title=m["privgrp_title"].format(host=host or m["unknown_host"]),
            severity=Severity.MEDIUM,
            description=m["privgrp_desc"].format(
                host=host or m["unknown_host"], n=len(lone),
                ids=", ".join(sorted({str(a.event_id) for a in lone})),
                changes="; ".join(changes[:10]) + (" …" if len(changes) > 10 else ""),
            ),
            mitre_techniques=["T1098"],
            affected_hosts=_hosts(host),
            supporting_events=lone,
            recommendation=m["privgrp_reco"],
        ))
    return findings


def _account_correlation(m: dict, pairs: list[tuple[TimelineEvent, TimelineEvent]]) -> str:
    """Correlation detail for an account-creation → group-add finding: the created
    account (+SID), the added member (+SID), the target group (+SID), how the two
    were matched, and the EventRecordIDs (evidence traceability)."""
    lines: list[str] = []
    for creation, add in pairs:
        c_sid, c_name = _created_account(creation)
        m_sid, m_name = _added_member(add)
        g_sid, g_name = _target_group(add)
        method = m["account_match_sid"] if (c_sid and m_sid) else m["account_match_name"]
        rec = ", ".join(r for r in (_record_id(creation), _record_id(add)) if r)
        lines.append(m["account_corr_line"].format(
            account=c_name or m["unknown_account"], account_sid=c_sid or "—",
            member=m_name or (c_name or m["unknown_account"]), member_sid=m_sid or "—",
            group=g_name or m["unknown_source"], group_sid=g_sid or "—",
            method=method, records=rec or "—",
        ))
    return "  " + "  ||  ".join(lines)


def _ps_excerpt(event: TimelineEvent, limit: int = 200) -> str:
    """A safe, truncated excerpt of a 4104 ScriptBlock (whitespace-collapsed)."""
    text = pget(payload_fields(event.raw), "ScriptBlockText") or event.description or ""
    text = " ".join(text.split())
    return (text[:limit] + " …") if len(text) > limit else text


_KEYWORD_RX: dict[str, re.Pattern] = {}


def _keyword_rx(keyword: str) -> re.Pattern:
    """A keyword that ends in a letter or digit must end there: ``-enc`` (the
    ``-EncodedCommand`` abbreviation) is not the start of ``-Encoding utf8``."""
    rx = _KEYWORD_RX.get(keyword)
    if rx is None:
        word_end = r"(?![a-z0-9])" if keyword[-1:].isalnum() else ""
        rx = _KEYWORD_RX[keyword] = re.compile(re.escape(keyword.lower()) + word_end)
    return rx


#: Where Chocolatey keeps its helper scripts (installed, and while installing).
_CHOCO_SCRIPT_DIR = re.compile(
    r"^[a-z]:\\(programdata\\chocolatey|users\\[^\\]+\\appdata\\local\\temp\\chocolatey"
    r"\\chocoinstall\\tools\\chocolateyinstall)\\helpers\\[^\\]+(\\[^\\]+)?\.ps1$")
_URL_HOST = re.compile(r"https?://([a-z0-9.-]+)(/[^\s'\"()]*)?")
#: Hosts Chocolatey's scripts download from or cite in their comments.
_CHOCO_URL = re.compile(
    r"^((community|docs|packages)\.)?chocolatey\.org$|^(www\.)?(apache\.org|leeholmes\.com|"
    r"jrsoftware\.org)$|^nsis\.sourceforge\.net$|^msdn\.microsoft\.com$")
_CHOCO_HITS = {"downloadstring", "-executionpolicy bypass", "-encodedcommand"}


def _chocolatey_block(event: TimelineEvent, hits: list[str]) -> bool:
    """A 4104 block that is Chocolatey's install bootstrap, its install.ps1 or one
    of its helper scripts: only the keywords those scripts carry, every web address
    on Chocolatey's own site (or a link in its comments), and either a
    Chocolatey download or a script from Chocolatey's helper folder."""
    if not set(hits) <= _CHOCO_HITS:
        return False
    fields = payload_fields(event.raw)
    path = (pget(fields, "Path") or "").strip().lower()
    text = (pget(fields, "ScriptBlockText") or "").lower()
    urls = _URL_HOST.findall(text)
    if any(not (_CHOCO_URL.match(host)
                or (host == "github.com" and rest.startswith("/chocolatey/")))
           for host, rest in urls):
        return False
    if path:
        return bool(_CHOCO_SCRIPT_DIR.match(path))
    return any(host.endswith("chocolatey.org") for host, _ in urls)


@rule
def detect_suspicious_powershell(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """PowerShell ScriptBlock (4104) containing suspicious keywords (T1059.001).

    The finding surfaces the flagged keywords, a truncated ScriptBlock excerpt,
    the script Path and ScriptBlockId (full content stays in the source EVTX,
    referenced by EventRecordID) so an analyst can judge intent without the report
    dumping arbitrarily long, potentially unsafe command text."""
    matches: list[tuple[TimelineEvent, list[str]]] = []
    for event in _events_with_id(events, 4104):
        blob = (event.description + " " + _raw_blob(event)).lower()
        hits = [kw for kw in config.powershell_keywords if _keyword_rx(kw).search(blob)]
        if hits:
            matches.append((event, hits))

    by_host: dict[str | None, list[tuple[TimelineEvent, list[str]]]] = defaultdict(list)
    for event, hits in matches:
        by_host[event.host].append((event, hits))

    findings: list[Finding] = []
    m = messages(config.lang)
    for host, items in by_host.items():
        # Chocolatey's own installer and helper scripts: reported apart, informational.
        choco = [event for event, hits in items if _chocolatey_block(event, hits)]
        if choco:
            for event in choco:
                event.severity = Severity.INFO
            reason = m["ps_choco_reason"].format(n=len(choco))
            findings.append(Finding(
                title=m["ps_choco_title"].format(host=host or m["unknown_host"]),
                severity=Severity.INFO, description=reason,
                mitre_techniques=["T1059.001"], affected_hosts=_hosts(host),
                supporting_events=sorted(choco), recommendation=m["ps_reco"],
                benign_reason=reason))
            items = [(event, hits) for event, hits in items if event not in choco]
            if not items:
                continue
        host_events = sorted(event for event, _ in items)
        all_hits = sorted({kw for _, hits in items for kw in hits})
        first = host_events[0]
        fields = payload_fields(first.raw)
        detail = m["ps_detail"].format(
            excerpt=_ps_excerpt(first) or m["unknown_source"],
            path=pget(fields, "Path") or m["unknown_source"],
            sbid=pget(fields, "ScriptBlockId") or m["unknown_source"],
        )
        findings.append(
            Finding(
                title=m["ps_title"].format(host=host or m["unknown_host"]),
                severity=Severity.HIGH,
                description=m["ps_desc"].format(
                    host=host, n=len(host_events), hits=", ".join(all_hits)
                ) + detail,
                mitre_techniques=["T1059.001"],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["ps_reco"],
            )
        )
    return findings


def _defender_action(event: TimelineEvent) -> tuple[str | None, str | None, str | None]:
    """``(action, action_success, category)`` from a Defender 1116/1117 event."""
    fields = payload_fields(event.raw)
    return (
        pget(fields, "Action Name", "ActionName", "Action"),
        pget(fields, "Action Success", "ActionSuccess", "Success"),
        pget(fields, "Category Name", "Category", "Threat Category"),
    )


@rule
def detect_defender(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Microsoft Defender malware detection via 1116 (detection) / 1117 (action).

    The finding distinguishes 1116 (a threat was DETECTED) from 1117 (an action
    was TAKEN) and surfaces the threat name(s), the action and whether it
    SUCCEEDED, and the category — because "Defender detected a threat" alone does
    not mean the threat executed successfully or was fully remediated. It is
    deliberately NOT auto-mapped to MITRE T1204 (User Execution): a detection is
    not by itself evidence of user execution (that mapping requires corroborating
    execution context, e.g. the cross-artifact correlation rule)."""
    findings: list[Finding] = []
    m = messages(config.lang)
    for host, host_events in _group_by_host(_events_with_id(events, 1116, 1117)).items():
        host_events = sorted(host_events)
        threats = sorted({t for e in host_events if (t := _extract_threat_name(e))})
        n_detect = sum(1 for e in host_events if e.event_id == 1116)
        n_action = sum(1 for e in host_events if e.event_id == 1117)
        action, success, category = next(
            (d for e in host_events if any(d := _defender_action(e))), (None, None, None)
        )
        description = m["defender_desc"].format(host=host, n=len(host_events))
        if threats:
            description += m["defender_desc_threats"].format(threats=", ".join(threats[:10]))
        description += m["defender_detail"].format(
            n1116=n_detect, n1117=n_action, action=action or m["unknown_source"],
            success=success or m["unknown_source"], category=category or m["unknown_source"],
        )
        description += m["defender_note"]
        findings.append(
            Finding(
                title=m["defender_title"].format(host=host or m["unknown_host"]),
                severity=Severity.HIGH,
                description=description,
                # No MITRE technique: a Defender detection is not, on its own,
                # evidence of a specific ATT&CK technique (see docstring).
                mitre_techniques=[],
                affected_hosts=_hosts(host),
                supporting_events=host_events,
                recommendation=m["defender_reco"],
            )
        )
    return findings


# --------------------------------------------------------------------------- #
# MFT ($MFT) rules
#
# MFT records produce one TimelineEvent per distinct 0x10 timestamp, so a file
# appears multiple times: these rules dedupe by source_id and read 0x30/SI<FN/
# IsAds from event.raw. They cap output (config.mft_max_findings_per_rule) so a
# huge $MFT cannot flood the report.
# --------------------------------------------------------------------------- #
_TRUE_SET = {"true", "1", "yes"}
_SPACE_EXT_RE = re.compile(r"\s{5,}\.[^.\\/:*?\"<>|]{1,6}$")
#: Outer extensions that make a double-extension dangerous (user double-clicks
#: these). Excludes .dll deliberately — DLLs are not launched by users, and many
#: legit DLLs are namespaced like "Windows.Data.Pdf.dll".
_LAUNCHABLE_EXTS = frozenset(
    {"exe", "scr", "com", "bat", "cmd", "pif", "vbs", "vbe", "js", "jse", "wsf", "hta"}
)
#: Unicode bidi/format code points abused to disguise file names (RTLO etc.):
#: U+202A..U+202E (overrides/embeddings), U+200E/U+200F (LRM/RLM), and the
#: bidi isolates U+2066..U+2069 (LRI/RLI/FSI/PDI -- the "Trojan Source" family).
_BIDI_CODEPOINTS = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x200E, 0x200F, 0x2066, 0x2067, 0x2068, 0x2069}
)


def _is_ads_event(event: TimelineEvent) -> bool:
    return _raw_is_true(event, "IsAds") or ":" in (event.filename or "")


def _mft_files(events: list[TimelineEvent]):
    """Yield one representative event per unique MFT *base file*.

    Deduped by source_id (EntryNumber-SequenceNumber). ADS stream rows are
    skipped so the representative is always the base-file record (an ADS shares
    its parent's source_id, and its filename is ``host:stream``); ADS handling
    belongs solely to :func:`detect_mft_ads`.
    """
    seen: set = set()
    for event in events:
        if event.source_artifact != "MFT" or _is_ads_event(event):
            continue
        key = event.source_id or event.path
        if key in seen:
            continue
        seen.add(key)
        yield event


def _raw_value(event: TimelineEvent, key: str) -> str | None:
    return clean(event.raw.get(key))


def _raw_is_true(event: TimelineEvent, key: str) -> bool:
    value = _raw_value(event, key)
    return value is not None and value.lower() in _TRUE_SET


def _file_extension(name: str | None) -> str:
    """Return the lowercased final extension (with dot) of the host file, or ``""``.

    ADS-aware: a stream suffix (``host.exe:stream``) is stripped first so the
    *host* file's real extension is returned.
    """
    if not name:
        return ""
    base = name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].split(":", 1)[0]
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[-1].lower()


def _parent_folder(path: str | None) -> str:
    if not path:
        return ""
    parts = [part for part in path.replace("/", "\\").split("\\") if part]
    return parts[-2] if len(parts) >= 2 else ""


def _normalize_path(path_lower: str) -> str:
    """Strip a drive letter / leading '.' and ensure a leading backslash."""
    p = path_lower.replace("/", "\\")
    if len(p) >= 2 and p[1] == ":":
        p = p[2:]
    elif p.startswith("."):
        p = p[1:]
    return p if p.startswith("\\") else "\\" + p


def _path_under_dir(path_lower: str, dirs: list[str]) -> bool:
    """Anchored membership: the (drive-stripped) path BEGINS with a trusted dir.

    Unlike a plain substring test, this is not defeated by nesting a fake
    ``\\windows\\system32\\`` deep under an attacker-controlled directory.
    """
    norm = _normalize_path(path_lower)
    return any(norm.startswith(directory) for directory in dirs)


def _normalize_match(text: str | None) -> str:
    """Lowercase and unify slashes (/ -> \\) so patterns match regardless of style."""
    return (text or "").lower().replace("/", "\\")


def _is_excluded(path_norm: str, exclude: list[str]) -> bool:
    """True if the normalized path contains any analyst-configured exclude substring."""
    return any(directory in path_norm for directory in exclude)


def _in_programdata_root(path: str | None) -> bool:
    """True if the file sits directly in C:\\ProgramData\\ (not a vendor subdir)."""
    return _parent_folder(path).lower() == "programdata"


def _ts_str(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "?"


def _deceptive_name_reason(name: str, doc_exts: set[str]) -> str | None:
    if any(ord(ch) in _BIDI_CODEPOINTS for ch in name):
        return "sağdan-sola yazım (RTLO/Unicode) hilesi"
    if _SPACE_EXT_RE.search(name):
        return "uzantı öncesi çok sayıda boşluk"
    parts = name.lower().split(".")
    # A document-like extension followed by a user-launchable one (e.g. .pdf.exe).
    if len(parts) >= 3 and parts[-1] in _LAUNCHABLE_EXTS and parts[-2] in doc_exts:
        return f"çift uzantı (.{parts[-2]}.{parts[-1]})"
    return None


def _matches_known_tool(name_norm: str, path_norm: str, patterns: list[str]) -> bool:
    """True if the normalized file name OR full path contains a known-tool pattern."""
    return any(pattern in name_norm or pattern in path_norm for pattern in patterns)


def _grouped_mft_finding(
    matches: list[TimelineEvent],
    *,
    m: dict[str, str],
    title: str,
    severity: Severity,
    techniques: list[str],
    summary: str,
    recommendation: str,
    cap: int,
) -> Finding:
    """Build ONE Finding covering all files matched by an MFT rule (grouped).

    ``supporting_events`` is limited to ``cap`` files; the description records the
    true total and a few example paths. ``m`` is the active message set.
    """
    total = len(matches)
    shown = matches[: cap if cap > 0 else 0]
    examples = "; ".join((event.path or event.filename or "?") for event in matches[:3])
    description = m["mft_desc"].format(summary=summary, total=total, examples=examples)
    if total > len(shown):
        description += m["mft_more"].format(shown=len(shown), extra=total - len(shown))
    return Finding(
        title=m["mft_title_suffix"].format(title=title, total=total),
        severity=severity,
        description=description,
        mitre_techniques=list(techniques),
        affected_hosts=[],
        supporting_events=shown,
        recommendation=recommendation,
    )


@rule
def detect_mft_timestomp(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Timestamp manipulation on executables: SI(0x10) Created predates FN(0x30)
    Created by a large margin (anti-forensics, T1070.006). Grouped into one finding."""
    extensions = {ext.lower() for ext in config.mft_executable_extensions}
    trusted = [_normalize_match(d) for d in config.mft_trusted_dirs]
    suspicious = [_normalize_match(s) for s in config.mft_suspicious_locations]
    exclude = [_normalize_match(d) for d in config.mft_exclude_dirs]
    tools = [_normalize_match(p) for p in config.mft_known_tool_patterns]
    min_delta = timedelta(days=config.mft_timestomp_min_delta_days)

    matches: list[TimelineEvent] = []
    whitelisted = 0
    for event in _mft_files(events):
        if event.event_type == "Directory":
            continue
        if _file_extension(event.filename) not in extensions:
            continue
        path_norm = _normalize_match(event.path)
        # Skip OS/install trees (legit files there routinely carry SI<FN) unless the
        # file ALSO sits in a known suspicious location such as \windows\temp\.
        if _path_under_dir(path_norm, trusted) and not any(s in path_norm for s in suspicious):
            continue
        # Whitelist (normalized, slash-agnostic, subfolders included): analyst exclude
        # dirs + known forensic tools / runtime. Applied to real candidates and counted
        # so the elimination is visible; runs before the costly timestamp parse.
        if _is_excluded(path_norm, exclude) or _matches_known_tool(
            _normalize_match(event.filename), path_norm, tools
        ):
            whitelisted += 1
            continue
        # Strong signal only: SI(0x10) Created predates FN(0x30) Created by a large
        # margin. SI<FN alone flags every copied/extracted file (toolkits) -> noise.
        si_created = parse_timestamp(event.raw.get("Created0x10"))
        fn_created = parse_timestamp(event.raw.get("Created0x30"))
        if si_created is None or fn_created is None or (fn_created - si_created) < min_delta:
            continue
        matches.append(event)

    if whitelisted:
        logger.info("MFT timestomp: %d olay bilinen-araç/dizin whitelist'i ile elendi.", whitelisted)
    if not matches:
        return []
    m = messages(config.lang)
    return [
        _grouped_mft_finding(
            matches, m=m,
            title=m["mft_timestomp_title"],
            severity=Severity.HIGH,
            techniques=["T1070.006"],
            summary=m["mft_timestomp_summary"],
            recommendation=m["mft_timestomp_reco"],
            cap=config.mft_max_findings_per_rule,
        )
    ]


@rule
def detect_mft_suspicious_executable(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Executable/script files in suspicious locations (T1036/T1564). Grouped."""
    extensions = {ext.lower() for ext in config.mft_executable_extensions}
    locations = [_normalize_match(loc) for loc in config.mft_suspicious_locations]
    exclude = [_normalize_match(d) for d in config.mft_exclude_dirs]
    tools = [_normalize_match(p) for p in config.mft_known_tool_patterns]

    matches: list[TimelineEvent] = []
    whitelisted = 0
    for event in _mft_files(events):
        if event.event_type == "Directory":
            continue
        if _file_extension(event.filename) not in extensions:
            continue
        path_norm = _normalize_match(event.path)
        if not any(loc in path_norm for loc in locations) and not _in_programdata_root(event.path):
            continue
        # Candidate in a suspicious location -> apply the tool/exclude whitelist (counted).
        if _is_excluded(path_norm, exclude) or _matches_known_tool(
            _normalize_match(event.filename), path_norm, tools
        ):
            whitelisted += 1
            continue
        matches.append(event)

    if whitelisted:
        logger.info("MFT şüpheli konum: %d olay bilinen-araç/dizin whitelist'i ile elendi.", whitelisted)
    if not matches:
        return []
    m = messages(config.lang)
    return [
        _grouped_mft_finding(
            matches, m=m,
            title=m["mft_susp_title"],
            severity=Severity.MEDIUM,
            techniques=["T1036", "T1564"],
            summary=m["mft_susp_summary"],
            recommendation=m["mft_susp_reco"],
            cap=config.mft_max_findings_per_rule,
        )
    ]


#: ADS stream names that are benign and should not be flagged.
_BENIGN_ADS_STREAMS = {"zone.identifier", "wof", "smartscreen"}


@rule
def detect_mft_ads(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Alternate Data Streams (T1564.004).

    Iterates events deduped by *path* (not source_id): an ADS stream shares its
    parent file's MFT entry number, so source_id dedup would hide it. Excludes
    benign streams (Zone.Identifier/Wof/SmartScreen) and NTFS system metadata
    streams (``$``-prefixed metafiles like ``$UsnJrnl:$J``).
    """
    exclude = [_normalize_match(d) for d in config.mft_exclude_dirs]
    seen: set = set()
    matches: list[TimelineEvent] = []
    for event in events:
        if event.source_artifact != "MFT":
            continue
        name = event.filename or ""
        if not (_raw_is_true(event, "IsAds") or ":" in name):
            continue
        if name.startswith("$"):  # NTFS system metadata stream ($Bitmap:$SRAT, $UsnJrnl:$J, ...)
            continue
        stream = name.split(":", 1)[1].lower() if ":" in name else ""
        if stream in _BENIGN_ADS_STREAMS or "zone.identifier" in name.lower():
            continue
        if _is_excluded(_normalize_match(event.path), exclude):
            continue
        key = event.path or name
        if key in seen:
            continue
        seen.add(key)
        matches.append(event)

    if not matches:
        return []
    m = messages(config.lang)
    return [
        _grouped_mft_finding(
            matches, m=m,
            title=m["mft_ads_title"],
            severity=Severity.MEDIUM,
            techniques=["T1564.004"],
            summary=m["mft_ads_summary"],
            recommendation=m["mft_ads_reco"],
            cap=config.mft_max_findings_per_rule,
        )
    ]


@rule
def detect_mft_system_masquerade(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Critical system process names living outside System32/SysWOW64/WinSxS (T1036.005)."""
    critical = {name.lower() for name in config.mft_critical_processes}
    system_dirs = [_normalize_match(d) for d in config.mft_system_dirs]
    exclude = [_normalize_match(d) for d in config.mft_exclude_dirs]

    matches: list[TimelineEvent] = []
    for event in _mft_files(events):
        if event.event_type == "Directory":
            continue
        if (event.filename or "").lower() not in critical:
            continue
        path_norm = _normalize_match(event.path)
        if _is_excluded(path_norm, exclude):
            continue
        # Allow legit homes: System32, SysWOW64, WinSxS. Anchored to the path root so
        # a nested "...\windows\system32\" cannot be used to evade.
        if _path_under_dir(path_norm, system_dirs):
            continue
        matches.append(event)

    if not matches:
        return []
    m = messages(config.lang)
    return [
        _grouped_mft_finding(
            matches, m=m,
            title=m["mft_masq_title"],
            severity=Severity.HIGH,
            techniques=["T1036.005"],
            summary=m["mft_masq_summary"],
            recommendation=m["mft_masq_reco"],
            cap=config.mft_max_findings_per_rule,
        )
    ]


@rule
def detect_mft_masquerade_extension(
    events: list[TimelineEvent], config: DetectionConfig
) -> list[Finding]:
    """Deceptive file names: double extension, RTLO/Unicode, padded spaces (T1036.007)."""
    doc_exts = {ext.lstrip(".").lower() for ext in config.mft_document_extensions}
    exclude = [_normalize_match(d) for d in config.mft_exclude_dirs]

    matches: list[TimelineEvent] = []
    for event in _mft_files(events):
        if event.event_type == "Directory":
            continue
        if _is_excluded(_normalize_match(event.path), exclude):
            continue
        if not _deceptive_name_reason(event.filename or "", doc_exts):
            continue
        matches.append(event)

    if not matches:
        return []
    m = messages(config.lang)
    return [
        _grouped_mft_finding(
            matches, m=m,
            title=m["mft_ext_title"],
            severity=Severity.MEDIUM,
            techniques=["T1036.007"],
            summary=m["mft_ext_summary"],
            recommendation=m["mft_ext_reco"],
            cap=config.mft_max_findings_per_rule,
        )
    ]
