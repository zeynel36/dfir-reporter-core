"""IOC extraction and finding classification helpers (free core).

Pure logic: no python-docx / matplotlib. The Pro Word report re-uses these."""
from __future__ import annotations

import re
from ipaddress import ip_address, ip_network

from .detections.accounts import is_system_account
from .models import Finding, Severity
from .parsers._common import payload_fields, pget


_HASH_RE = re.compile(r"\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


_URL_RE = re.compile(r"https?://[^\s\"'<>|)]+", re.IGNORECASE)


#: XML namespace / schema URLs that every event payload carries (e.g. the
#: ``xmlns`` of a 1102 "log cleared" record): never something the case contacted.
_SCHEMA_URL_RE = re.compile(
    r"^https?://(schemas\.microsoft\.com|manifests\.microsoft\.com|www\.w3\.org|"
    r"schemas\.xmlsoap\.org|schemas\.openxmlformats\.org|purl\.org)/", re.IGNORECASE)


#: Windows' own programs in their own folder: the process an attacker drove
#: (cmd.exe, powershell.exe …) is context, not a file to hunt or block.
_BUILTIN_IMAGE_RE = re.compile(
    r"^[a-z]:\\windows\\((system32|syswow64)\\(windowspowershell\\v1\.0\\)?)?"
    r"(cmd|powershell|pwsh|conhost|rundll32|regsvr32|svchost|wmic|net|net1|sc|reg|schtasks|"
    r"mshta|cscript|wscript|certutil|bitsadmin|whoami|wbem\\wmiprvse|lsass|services|"
    r"explorer|taskhostw|dllhost|msiexec|wevtutil|vssadmin|ntdsutil|nltest|ipconfig|"
    r"systeminfo|tasklist|netsh|at|bcdedit|wbadmin|hostname|notepad|mmc|winrshost|"
    r"wsmprovhost|wininit|winlogon|csrss|smss|spoolsv|taskmgr)\.exe$", re.IGNORECASE)


#: Built-in Windows group names (lowercased). When one of these shows up in a
#: TargetUserName/SubjectUserName field it is a *group*, not a user account, so
#: it must not be listed under the "User Names" IOC category.
_KNOWN_GROUPS: frozenset[str] = frozenset({
    "administrators", "users", "guests", "iis_iusrs", "power users",
    "remote desktop users", "backup operators", "domain admins", "domain users",
    "domain controllers", "domain computers", "enterprise admins", "schema admins",
    "account operators", "server operators", "print operators", "replicator",
    "network configuration operators", "performance log users",
    "performance monitor users", "distributed com users", "cryptographic operators",
    "event log readers", "remote management users", "hyper-v administrators",
    "access control assistance operators", "system managed accounts group",
    "device owners", "everyone", "authenticated users",
})


#: Finding kinds whose values are NOT IOC material unless the finding is HIGH+:
#: these are "verify legitimacy" observations (account ops, ...) whose values
#: would pollute a blocklist. Service installs are no longer here: routine ones
#: (Program Files, drivers, Windows role services) are informational and never
#: reach the IOC list, so what remains — the coreupdater.exe of a real intrusion
#: — is exactly the file to hunt for.
_IOC_EXCLUDED_KINDS = {"account_group", "off_hours", "scheduled_task"}


def _ioc_source_findings(findings: list[Finding]) -> list[Finding]:
    """Findings whose evidence qualifies as INDICATORS of compromise: assessed
    malicious/suspicious activity — not benign items and not MEDIUM "verify this"
    observations (e.g. service installs pending legitimacy checks).

    Returned MOST-SEVERE FIRST so the provenance map (setdefault first-wins) points
    each IOC value at its most severe contributing finding."""
    genuine = [
        f for f in findings
        if _is_real(f)  # excludes benign AND analyst-rejected false positives
        and not _is_summary(f)  # a chain's events are its steps' (incl. rejected ones)
        and (f.severity >= Severity.HIGH or _finding_kind(f) not in _IOC_EXCLUDED_KINDS)
    ]
    return sorted(genuine, key=lambda f: f.severity, reverse=True)


_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")


def _looks_like_file(value: str) -> bool:
    """A file system path or file name — not a mailbox, URL or application name
    that some (cloud) parsers keep in ``event.path``."""
    value = value.strip()
    if not value or "@" in value or "://" in value:
        return False
    return "\\" in value or "/" in value or bool(_FILE_EXT_RE.search(value))


def extract_iocs(findings: list[Finding]) -> dict[str, list[str]]:
    """Extract categorized IOCs from the events of malicious/suspicious findings.

    See :func:`_extract_iocs_meta`; this wrapper returns only the value lists.
    """
    return _extract_iocs_meta(findings)[0]


def _extract_iocs_meta(
    findings: list[Finding],
) -> tuple[dict[str, list[str]], dict[tuple[str, str], Finding]]:
    """Extract categorized IOCs plus per-value provenance.

    Digs into each event's payload (IpAddress, TargetUserName, ServiceName,
    ImagePath, ThreatName, ...) as well as its normalized fields, and regexes the
    raw blob for IPs/URLs/hashes. Account-shaped values are classified so that
    machine names/accounts and built-in group names never pollute the user list.

    Only findings assessed as malicious/suspicious contribute (benign findings
    and MEDIUM "verify legitimacy" observations are excluded — their file paths
    are not blocklist material). Returns ``(iocs, provenance)`` where ``iocs``
    maps category -> sorted values and ``provenance`` maps
    ``(category, value.lower())`` -> the first (most severe) contributing finding.
    """
    findings = _ioc_source_findings(findings)
    ips: set[str] = set()
    users: set[str] = set()
    groups: set[str] = set()
    files: set[str] = set()
    threats: set[str] = set()
    urls: set[str] = set()
    workstations: set[str] = set()
    hashes: set[str] = set()

    # Pre-pass: gather machine/host identities. ``host_names`` are the case's own
    # computers (from event.host); ``machine_names`` additionally includes observed
    # WorkstationName values. A value matching ``machine_names`` that leaks into a
    # user field is recognized as a machine, not a user; a WorkstationName is only
    # dropped from the IOC list when it matches a known HOST (``host_names``), so a
    # genuinely external source workstation is still surfaced.
    host_names: set[str] = set()
    machine_names: set[str] = set()
    for finding in findings:
        for event in finding.supporting_events:
            if event.host:
                host = event.host.strip().lower()
                host_names.add(host)
                host_names.add(host.split(".", 1)[0])
            if ws := pget(payload_fields(event.raw), "WorkstationName"):
                machine_names.add(ws.strip().lower())
    machine_names |= host_names

    provenance: dict[tuple[str, str], Finding] = {}
    current: Finding | None = None

    def record(bucket: set[str], category: str, value: str) -> None:
        if current is not None and value in current.not_indicators:
            return  # context in this finding (e.g. the pre-hop sign-in), not an IOC
        bucket.add(value)
        if current is not None:
            provenance.setdefault((category, value.lower()), current)

    def classify_account(value: str) -> None:
        """Route an account-shaped value to the right IOC bucket, dropping values
        that are not real indicators: machine accounts (``...$``), system/service/
        session pseudo-accounts (SYSTEM, DWM-1, ...), and host names that leaked
        into a user field carry no blocking value, so they are excluded."""
        candidate = value.strip()
        if not candidate or candidate == "-":
            return
        low = candidate.lower()
        if low in _KNOWN_GROUPS:
            record(groups, "group", candidate)  # built-in group name
        elif is_system_account(candidate):
            return  # machine/system/session account -> not an IOC
        elif low in machine_names:
            return  # host/computer name leaked into a user field -> not an IOC
        else:
            record(users, "user", candidate)  # a real human account

    seen: set[int] = set()
    for finding in findings:
        current = finding
        for event in finding.supporting_events:
            if id(event) in seen:
                continue
            if not finding.not_indicators:
                # A finding with context-only values does not consume its events:
                # another finding may still list what this one deliberately skips.
                seen.add(id(event))
            fields = payload_fields(event.raw)

            # IP indicators are pulled FIELD-BASED only — from fields that are
            # meant to carry an address (never a loose regex over the raw blob,
            # which catches version strings). Loopback and private/internal
            # ranges are excluded by _is_routable_ioc_ip.
            ip_field = pget(fields, "IpAddress", "SourceAddress",
                            "Source Network Address", "SourceNetworkAddress", "DestAddress")
            if ip_field and _is_routable_ioc_ip(ip_field):
                record(ips, "ip", ip_field)
            if event.source_host and _is_routable_ioc_ip(event.source_host):
                record(ips, "ip", event.source_host)

            # Accounts (target / subject account + the event's resolved user):
            # real users go to ``users``, groups to ``groups``; machine/system
            # accounts are dropped (see classify_account).
            for value in (event.user, pget(fields, "TargetUserName"), pget(fields, "SubjectUserName")):
                if value:
                    classify_account(value)

            # Source workstation name (skip machine/system identities and any host
            # already known in the case — only an unknown external source is an IOC).
            workstation = pget(fields, "WorkstationName")
            if (
                workstation
                and not is_system_account(workstation)
                and workstation.strip().lower() not in host_names
            ):
                record(workstations, "workstation", workstation)

            # Service / file indicators.
            for value in (pget(fields, "ServiceName"),
                          pget(fields, "ImagePath", "ServiceFileName")):
                if value:
                    record(files, "file", value)
            if (event.path and _looks_like_file(event.path)
                    and not _BUILTIN_IMAGE_RE.match(event.path.strip())):
                record(files, "file", event.path)

            # Threat name + threat path (Defender events).
            if threat := pget(fields, "ThreatName", "Threat Name"):
                record(threats, "threat", threat)
            if event.event_id in (1116, 1117) and (threat_path := pget(fields, "Path")):
                record(files, "file", threat_path)

            # URLs and hashes are still recovered from the raw blob (these have no
            # false-positive twin like version strings); IPs are field-based only.
            blob = (event.description or "") + " " + " ".join(
                str(value) for value in event.raw.values()
            )
            for url in _URL_RE.findall(blob):
                if not _SCHEMA_URL_RE.match(url):
                    record(urls, "url", url.rstrip(".,);'\"]"))
            for digest in _HASH_RE.findall(blob):
                record(hashes, "hash", digest.lower())

    return {
        "ip": sorted(ips),
        "user": _dedup_case_insensitive(users),
        "group": _dedup_case_insensitive(groups),
        "file": _dedup_paths(files),
        "threat": _dedup_case_insensitive(threats),
        "url": sorted(set(urls)),
        "workstation": _dedup_case_insensitive(workstations),
        "hash": sorted(hashes),  # already lowercased on record
    }, provenance


def _dedup_case_insensitive(values: set[str]) -> list[str]:
    """De-duplicate user names case-insensitively (Windows accounts are
    case-insensitive), preferring a form that carries capitalization
    (``Administrator`` over ``administrator``). Returns a sorted list."""
    best: dict[str, str] = {}
    for value in values:
        key = value.lower()
        current = best.get(key)
        if current is None or (value != value.lower() and current == current.lower()):
            best[key] = value
    return sorted(best.values(), key=str.lower)


def _dedup_paths(values: set[str]) -> list[str]:
    """De-duplicate path / file IOCs that differ only in case or slash direction.

    Windows file systems are case-insensitive and both ``\\`` and ``/`` are valid
    separators, so ``C:\\Temp\\evil.exe``, ``c:\\temp\\evil.exe`` and
    ``C:/Temp/evil.exe`` — and a drive-letter-stripped path (e.g. from Prefetch's
    ``\\VOLUME{..}`` form) vs the same path with a drive letter — are ONE
    indicator; listing them separately would inflate the IOC table. A display form
    that carries a drive letter is preferred (more complete)."""
    best: dict[str, str] = {}
    # Iterate in sorted order so the kept display form is DETERMINISTIC across
    # runs (set iteration order is not) — same input always yields same output.
    for value in sorted(values):
        stripped = value.strip()
        # Key: lowercased, slash-normalized, drive letter and leading slashes
        # dropped, so 'C:\Users\Public\x' and '\USERS\PUBLIC\x' collapse to one.
        key = re.sub(r"^[a-z]:", "", stripped.lower().replace("\\", "/")).lstrip("/")
        if not key:
            continue
        current = best.get(key)
        if current is None or (_has_drive(stripped) and not _has_drive(current)):
            best[key] = stripped
    return sorted(best.values(), key=str.lower)


def _has_drive(path: str) -> bool:
    """True when ``path`` starts with a Windows drive letter (e.g. ``C:``)."""
    return bool(re.match(r"^[A-Za-z]:", path.strip()))


#: MFT-specific techniques (timestomp / masquerade / ADS) — a finding carrying one
#: of these keeps the ``mft`` kind even if Amcache events corroborate it.
_MFT_TECHNIQUES = {"T1070.006", "T1036.005", "T1036.007", "T1564.004"}


#: Member added to a security group (4728 / 4732 / 4756): what the
#: "account_group" kind and its "account added to a group" wording need. A bare
#: account creation, a rename or a SID-history write is classified by its tactic.
_GROUP_ADD_IDS = {4728, 4732, 4756}


def _finding_kind(finding: Finding) -> str:
    """Classify a finding into a stable, LANGUAGE-INDEPENDENT kind.

    Derived from the MITRE techniques, supporting Event IDs, and severity — never
    from the localized title — so risk scoring, confidence, and the incident-type
    summary are identical in every report language. Returns one of: ``brute_success``,
    ``brute_attempt``, ``log_cleared``, ``defender``, ``powershell``, ``service``,
    ``account_group``, ``off_hours``, ``rdp``, ``scheduled_task``, ``mft``,
    ``execution_evidence`` (Prefetch/Amcache correlation), ``other``.
    """
    if _is_summary(finding):
        # A chain / campaign summary carries its steps' techniques; classifying it
        # by them would narrate the steps twice (and a CRITICAL chain containing a
        # MEDIUM service install would read as a critical service install).
        return "summary"
    tech = set(finding.mitre_techniques)
    event_ids = {e.event_id for e in finding.supporting_events}
    artifacts = {e.source_artifact for e in finding.supporting_events}
    if "T1070.001" in tech:
        return "log_cleared"
    # Execution-evidence correlations are recognized by their ARTIFACTS, not by a
    # technique code: the correlation deliberately asserts no technique (Prefetch
    # proves execution, not that a user was lured into it — see
    # detect_execution_evidence), so keying on T1204 would misfile them as "other".
    # Defender detections always carry 1116/1117 and are excluded here; an MFT
    # masquerade/timestomp finding keeps its own kind below.
    if (artifacts & {"Prefetch", "Amcache"}
            and not (event_ids & {1116, 1117})
            and not (tech & _MFT_TECHNIQUES)):
        return "execution_evidence"
    if "T1204" in tech or (event_ids & {1116, 1117}):
        return "defender"
    if "T1059.001" in tech:
        return "powershell"
    if any(t == "T1110" or t.startswith("T1110.") for t in tech):
        # A LOW-severity T1110 finding is the local-authentication case (repeated
        # failures then a loopback/console/service success) — never remote
        # compromise, so it is classified before the success/attempt split.
        if finding.severity <= Severity.LOW:
            return "local_auth"
        # The brute-force rule escalates to HIGH (with a correlated 4624 success)
        # only for a candidate remote compromise; an attempt has neither.
        success = 4624 in event_ids or finding.severity >= Severity.HIGH
        return "brute_success" if success else "brute_attempt"
    if "T1543.003" in tech:
        return "service"
    if tech & {"T1098", "T1136"} and event_ids & _GROUP_ADD_IDS:
        return "account_group"
    if "T1078" in tech:
        return "off_hours"
    if "T1021.001" in tech:
        return "rdp"
    if "T1053.005" in tech:
        return "scheduled_task"
    if tech & _MFT_TECHNIQUES:
        return "mft"
    return "other"


def _is_real(finding: Finding) -> bool:
    """A genuine, still-standing threat finding: NOT benign-reviewed and NOT
    rejected by the analyst (false positive or excluded). This is THE predicate
    for what COUNTS — so counts, charts, the IOC table, the ATT&CK mapping and the
    risk level all agree with the analyst's triage. It is state-INDEPENDENT
    (a needs-review finding still counts as a candidate threat)."""
    return (
        not finding.benign_reason
        and finding.status != "false_positive"
        and finding.analyst_verdict not in ("false_positive", "excluded")
    )


def _is_summary(finding: Finding) -> bool:
    """An intrusion-chain / campaign summary (correlation), not a finding itself."""
    return finding.source_engine == "correlation"


#: Internal ranges excluded from the IOC IP list: RFC1918 + loopback + link-local
#: + ULA. Defined EXPLICITLY (not via ``ip.is_private``) because Python 3.12's
#: is_private also flags the TEST-NET documentation ranges (198.51.100.0/24, ...)
#: that samples use to stand in for public attacker IPs — those must stay IOCs.
_NON_IOC_NETS = [
    ip_network(cidr) for cidr in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC1918
        "100.64.0.0/10",                                  # CGNAT (RFC6598)
        "127.0.0.0/8", "169.254.0.0/16",                  # loopback, link-local
        "255.255.255.255/32",                             # broadcast
        "::1/128", "fc00::/7", "fe80::/10",               # IPv6 loopback, ULA, link-local
    )
]


def _is_routable_ioc_ip(value: str) -> bool:
    """True only for a PUBLIC IP worth listing as an IOC.

    Excludes loopback, unspecified, link-local, broadcast, multicast, RFC1918/ULA
    private and CGNAT ranges — none of which are blockable threat-intel. Uses an
    EXPLICIT range list (not ``ip.is_private``/``is_reserved``) so the TEST-NET
    documentation ranges that samples use for public attacker IPs stay listed."""
    try:
        ip = ip_address(value)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_multicast:
        return False
    return not any(ip in net for net in _NON_IOC_NETS)


def _is_ip(value: str) -> bool:
    from ipaddress import ip_address

    try:
        ip_address(value)
    except ValueError:
        return False
    return True
