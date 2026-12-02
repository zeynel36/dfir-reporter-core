"""Detection engine.

Holds the rule registry, the tunable :class:`DetectionConfig`, and
:func:`run_all_detections`, which executes every registered rule over a list of
:class:`~dfir_reporter.models.TimelineEvent` objects and returns the resulting
:class:`~dfir_reporter.models.Finding` objects, sorted by severity.

Rules live in :mod:`dfir_reporter.detections.rules` and register themselves with
the :func:`rule` decorator.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..models import Finding, TimelineEvent
from ..parsers._common import clean, to_int
from ..provenance import record_id

logger = logging.getLogger(__name__)

#: A detection rule: takes the timeline and config, returns zero or more findings.
DetectionRule = Callable[[list[TimelineEvent], "DetectionConfig"], list[Finding]]

#: Registry populated by the :func:`rule` decorator when ``rules`` is imported.
RULES: list[DetectionRule] = []


def rule(func: DetectionRule) -> DetectionRule:
    """Register ``func`` as a detection rule and return it unchanged.

    Registration is idempotent so re-importing/reloading the rules module cannot
    duplicate entries (which would otherwise make every finding appear twice).
    """
    if func not in RULES:
        RULES.append(func)
    return func


def _section(data: dict, key: str) -> dict:
    """Return ``data[key]`` if it is a mapping, else an empty dict."""
    section = data.get(key)
    return section if isinstance(section, dict) else {}


def _as_int(value: object, default: int) -> int:
    """Coerce ``value`` to ``int``, falling back to ``default`` (logged) on failure."""
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        logger.warning("Invalid integer config value %r; using default %d", value, default)
        return default


def local_tz_offset_hours() -> int:
    """The analyst machine's UTC offset in whole hours (a half-hour zone rounds
    to the nearest hour). Turkey is a fixed UTC+3; most analysts sit in the
    organisation's own zone, so this is the default for working hours."""
    offset = datetime.now().astimezone().utcoffset() or timedelta(0)
    return round(offset.total_seconds() / 3600)


def tz_label(offset_hours: int) -> str:
    """``UTC``, ``UTC+03:00`` or ``UTC-05:00`` for an offset in whole hours."""
    if not offset_hours:
        return "UTC"
    sign = "+" if offset_hours > 0 else "-"
    return f"UTC{sign}{abs(offset_hours):02d}:00"


def _tz_offset(value: object, default: int) -> int:
    """``working_hours.timezone_offset``: whole hours added to UTC, or ``auto``
    for the machine's own zone. Out-of-range values fall back to ``default``."""
    if isinstance(value, str) and value.strip().lower() in ("auto", "local"):
        return local_tz_offset_hours()
    result = _as_int(value, default)
    if not -12 <= result <= 14:
        logger.warning("working_hours.timezone_offset %r out of range; using %d", value, default)
        return default
    return result


def _str_list(value: object, default: list[str]) -> list[str]:
    """Return a list of strings from ``value`` (a YAML list), else a copy of ``default``."""
    return [str(item) for item in value] if isinstance(value, list) else list(default)


@dataclass
class DetectionConfig:
    """Tunable parameters for the detection rules.

    Defaults are sensible for a typical Windows environment. Values can be
    overridden from ``config/detections.yaml`` via :meth:`from_yaml`.
    """

    #: Language for the generated finding text ("tr" | "en"); set by the report
    #: language so titles/descriptions/recommendations match the report.
    lang: str = "tr"
    #: Directory holding the Eric Zimmerman tools (EvtxECmd/PECmd/AmcacheParser)
    #: for --collection conversion; the --ez-tools-dir CLI option wins over this.
    ez_tools_dir: str | None = None
    brute_force_window_minutes: int = 5
    brute_force_threshold: int = 5
    # Fewer failures are needed when they are FOLLOWED BY A SUCCESS (a likely
    # successful password guess), since that pattern is high-signal on its own.
    brute_force_success_threshold: int = 3
    # Password spraying (T1110.003): ONE remote source failing against MANY
    # distinct accounts on a host inside the window.
    password_spray_window_minutes: int = 30
    password_spray_min_users: int = 5
    # Distributed brute force: MANY remote sources failing against ONE account.
    distributed_bf_window_minutes: int = 30
    distributed_bf_min_sources: int = 5
    # Microsoft Entra ID sign-ins.
    entra_travel_window_hours: int = 4
    mfa_fatigue_min_denials: int = 3
    mfa_fatigue_window_minutes: int = 60
    # Ransomware: mass same-extension writes / ransom notes in $MFT.
    ransomware_min_files: int = 100
    ransomware_window_minutes: int = 15
    ransomware_min_dirs: int = 3
    ransomware_note_min_dirs: int = 3
    # Network monitoring (Zeek): bytes sent to ONE external address over the case.
    network_exfil_min_mb: int = 500
    # Security 5145: distinct C$ / ADMIN$ paths one address touches in 10 minutes.
    share_bulk_min_files: int = 200
    # SRUM: bytes one program outside Windows / Program Files sent in 24 hours
    # (known transfer tools: a tenth of this).
    srum_exfil_min_mb: int = 500
    # DNS tunnelling: distinct long sub-domains of one parent domain per client.
    dns_tunnel_min_unique: int = 150
    #: OT / SCADA: expected Modbus / DNP3 masters (HMI, engineering workstation);
    #: writes from any other address are HIGH.
    ot_engineering_hosts: list[str] = field(default_factory=list)
    # Process creation (4688 / Sysmon 1): distinct reconnaissance commands by one
    # account on one host within the window.
    discovery_window_minutes: int = 10
    discovery_min_commands: int = 4
    #: Remote-access tools the organisation sanctions (name substrings, e.g.
    #: "teamviewer"); they are not reported by the tool-inventory rule.
    approved_remote_tools: list[str] = field(default_factory=list)
    # Recycle Bin: this many deletions inside the window is a mass deletion.
    mass_delete_window_minutes: int = 10
    mass_delete_min_files: int = 50
    # Intrusion chain: genuine findings on one host spanning at least this many
    # ATT&CK tactics inside the window become one storyline finding (0 = off).
    chain_window_hours: int = 72
    chain_min_tactics: int = 3
    working_hours_start: int = 8
    working_hours_end: int = 18
    working_hours_tz_offset: int = 0
    account_change_window_minutes: int = 10
    #: Extra privileged group NAMES (beyond the built-in well-known list) used
    #: only when a group's SID is absent/unrecognized; the SID is authoritative.
    privileged_groups: list[str] = field(default_factory=list)
    trusted_rdp_sources: list[str] = field(default_factory=list)
    powershell_keywords: list[str] = field(
        default_factory=lambda: [
            "downloadstring",
            "invoke-expression",
            "frombase64string",
            "-enc",
            "-encodedcommand",
            "-windowstyle hidden",
            "-w hidden",
            "-executionpolicy bypass",
            "-ep bypass",
        ]
    )
    # --- MFT ($MFT) rules ---
    mft_max_findings_per_rule: int = 50
    # Timestomp: flag only when SI(0x10) Created predates FN(0x30) Created by at
    # least this many days (a "strong signal"). SI<FN alone flags every copied/
    # extracted file (toolkits, installers) and is too noisy to report.
    mft_timestomp_min_delta_days: int = 30
    mft_executable_extensions: list[str] = field(
        default_factory=lambda: [
            ".exe", ".dll", ".scr", ".bat", ".ps1", ".vbs", ".com",
            ".cmd", ".js", ".jse", ".wsf", ".hta",
        ]
    )
    mft_document_extensions: list[str] = field(
        default_factory=lambda: [
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".txt", ".jpg", ".jpeg", ".png", ".gif", ".rtf",
            ".zip", ".rar", ".7z", ".iso",
        ]
    )
    mft_suspicious_locations: list[str] = field(
        default_factory=lambda: [
            "\\windows\\temp\\",
            "\\temp\\",
            "\\appdata\\local\\temp\\",
            "\\users\\public\\",
            "\\$recycle.bin\\",
            "\\perflogs\\",
            "\\windows\\tasks\\",
        ]
    )
    mft_critical_processes: list[str] = field(
        default_factory=lambda: [
            "svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
            "winlogon.exe", "wininit.exe", "smss.exe", "spoolsv.exe",
            "conhost.exe", "dllhost.exe", "taskhostw.exe",
        ]
    )
    # Legit homes of critical system binaries (incl. WinSxS copies). Used by the
    # masquerade rule to allow svchost/csrss/... in these locations.
    mft_system_dirs: list[str] = field(
        default_factory=lambda: [
            "\\windows\\system32\\",
            "\\windows\\syswow64\\",
            "\\windows\\winsxs\\",
        ]
    )
    # Broad OS/install trees where legit files routinely carry SI<FN. Used by the
    # timestomp rule to suppress that pervasive OS noise (a file is still flagged
    # if it also sits in a suspicious location such as \windows\temp\).
    mft_trusted_dirs: list[str] = field(
        default_factory=lambda: [
            "\\windows\\",
            "\\program files\\",
            "\\program files (x86)\\",
            "\\programdata\\microsoft\\",
        ]
    )
    # Analyst-supplied path substrings to suppress across ALL MFT rules (e.g. the
    # forensic collection toolkit's own folder like "\\desktop\\kape\\"). Empty by default.
    mft_exclude_dirs: list[str] = field(default_factory=list)
    # Known forensic-tool / runtime file-name (or path) substrings exempted from the
    # timestomp and suspicious-location rules (these legitimately carry SI<FN / sit in
    # odd places). Case-insensitive partial match against file name OR path.
    mft_known_tool_patterns: list[str] = field(
        default_factory=lambda: [
            # Tool folders (path substrings; matched against the full normalized path,
            # so subfolders are covered; slash style does not matter):
            "\\kape\\", "\\modules\\bin\\", "\\moduleresults\\", "\\targets\\",
            "\\recmd\\plugins\\", "\\eztools\\", "zimmerman",
            # File names:
            "registryplugin.",  # all RECmd / RegistryExplorer plugins
            "evtxecmd", "mftecmd", "pecmd", "recmd", "registryexplorer", "timelineexplorer",
            "appcompatcacheparser", "amcacheparser", "sbecmd", "jlecmd", "lecmd", "rbcmd",
            "wxtcmd", "bstrings", "hasher", "gkape",
            # Common runtime / compiler files:
            "microsoft.", "system.", ".net", "vcruntime", "api-ms-win",
        ]
    )
    # --- Benign-indicator classification (separate genuine threats from known-
    # legitimate OS/software behavior). Matching is case- and slash-insensitive.
    # A service/account matching these is downgraded to INFORMATIONAL ONLY when it
    # also appears in a NORMAL context (expected system path); a benign-named binary
    # in an abnormal path (e.g. \temp\) stays a real finding (possible masquerade).
    # All lists are user-extensible via config/detections.yaml.
    benign_service_patterns: list[str] = field(
        default_factory=lambda: [
            "vboxservice", "virtualbox", "vboxwddm", "vmtools", "vmware",
            "edgeupdate", "elevation_service", "microsoftedge",
            "windows defender", "windefend", "sense", "wdnissvc", "msmpeng",
            "googleupdate", "onedrive",
        ]
    )
    benign_account_names: list[str] = field(
        default_factory=lambda: [
            "wdagutilityaccount", "defaultuser0", "defaultaccount", "guest", "wdagutility",
        ]
    )
    # Expected (normal) locations for legitimate service binaries.
    benign_expected_dirs: list[str] = field(
        default_factory=lambda: [
            "\\system32\\", "\\syswow64\\", "\\winsxs\\",
            "\\program files\\", "\\program files (x86)\\", "\\programdata\\microsoft\\",
        ]
    )
    # Abnormal locations: a benign-named binary found here is NOT auto-cleared.
    benign_suspicious_locations: list[str] = field(
        default_factory=lambda: [
            "\\windows\\temp\\", "\\temp\\", "\\appdata\\local\\temp\\",
            "\\users\\public\\", "\\$recycle.bin\\", "\\perflogs\\",
            "\\windows\\tasks\\", "\\downloads\\",
        ]
    )

    @classmethod
    def from_mapping(cls, data: dict | None) -> "DetectionConfig":
        """Build a config from a (possibly partial or malformed) nested mapping.

        Missing, wrongly-typed, or out-of-range values fall back to the defaults
        (with a logged warning) instead of raising, so a single typo in the YAML
        cannot abort an analysis run.
        """
        data = data if isinstance(data, dict) else {}
        defaults = cls()
        brute = _section(data, "brute_force")
        spray = _section(data, "password_spray")
        distributed = _section(data, "distributed_brute_force")
        entra = _section(data, "entra")
        ransomware = _section(data, "ransomware")
        network = _section(data, "network")
        srum = _section(data, "srum")
        ot = _section(data, "ot")
        process = _section(data, "process_creation")
        tools_inv = _section(data, "tools_inventory")
        recycle = _section(data, "recycle_bin")
        chain = _section(data, "intrusion_chain")
        hours = _section(data, "working_hours")
        account = _section(data, "account_changes")
        rdp = _section(data, "rdp_logon")
        powershell = _section(data, "powershell")
        mft = _section(data, "mft")
        benign = _section(data, "benign_indicators")

        start = _as_int(hours.get("start"), defaults.working_hours_start)
        end = _as_int(hours.get("end"), defaults.working_hours_end)
        if not (0 <= start <= 23 and 0 <= end <= 24):
            logger.warning(
                "working_hours out of range (start=%s, end=%s); using defaults %d-%d",
                start,
                end,
                defaults.working_hours_start,
                defaults.working_hours_end,
            )
            start, end = defaults.working_hours_start, defaults.working_hours_end

        trusted = rdp.get("trusted_sources")
        keywords = powershell.get("keywords")
        tools = _section(data, "tools")
        raw_ez_dir = tools.get("ez_tools_dir")
        ez_tools_dir = (
            raw_ez_dir.strip()
            if isinstance(raw_ez_dir, str) and raw_ez_dir.strip()
            else defaults.ez_tools_dir
        )
        return cls(
            ez_tools_dir=ez_tools_dir,
            brute_force_window_minutes=_as_int(
                brute.get("window_minutes"), defaults.brute_force_window_minutes
            ),
            brute_force_threshold=_as_int(brute.get("threshold"), defaults.brute_force_threshold),
            brute_force_success_threshold=_as_int(
                brute.get("success_threshold"), defaults.brute_force_success_threshold
            ),
            password_spray_window_minutes=_as_int(
                spray.get("window_minutes"), defaults.password_spray_window_minutes
            ),
            password_spray_min_users=_as_int(
                spray.get("min_users"), defaults.password_spray_min_users
            ),
            distributed_bf_window_minutes=_as_int(
                distributed.get("window_minutes"), defaults.distributed_bf_window_minutes
            ),
            distributed_bf_min_sources=_as_int(
                distributed.get("min_sources"), defaults.distributed_bf_min_sources
            ),
            entra_travel_window_hours=_as_int(
                entra.get("travel_window_hours"), defaults.entra_travel_window_hours
            ),
            mfa_fatigue_min_denials=_as_int(
                entra.get("mfa_fatigue_min_denials"), defaults.mfa_fatigue_min_denials
            ),
            mfa_fatigue_window_minutes=_as_int(
                entra.get("mfa_fatigue_window_minutes"), defaults.mfa_fatigue_window_minutes
            ),
            ransomware_min_files=_as_int(
                ransomware.get("min_files"), defaults.ransomware_min_files),
            ransomware_window_minutes=_as_int(
                ransomware.get("window_minutes"), defaults.ransomware_window_minutes),
            ransomware_min_dirs=_as_int(ransomware.get("min_dirs"), defaults.ransomware_min_dirs),
            ransomware_note_min_dirs=_as_int(
                ransomware.get("note_min_dirs"), defaults.ransomware_note_min_dirs),
            share_bulk_min_files=_as_int(
                network.get("share_bulk_min_files"), defaults.share_bulk_min_files),
            network_exfil_min_mb=_as_int(
                network.get("exfil_min_mb"), defaults.network_exfil_min_mb),
            srum_exfil_min_mb=_as_int(srum.get("exfil_min_mb"), defaults.srum_exfil_min_mb),
            dns_tunnel_min_unique=_as_int(
                network.get("dns_tunnel_min_unique"), defaults.dns_tunnel_min_unique),
            ot_engineering_hosts=_str_list(
                ot.get("engineering_hosts"), defaults.ot_engineering_hosts),
            discovery_window_minutes=_as_int(
                process.get("discovery_window_minutes"), defaults.discovery_window_minutes),
            discovery_min_commands=_as_int(
                process.get("discovery_min_commands"), defaults.discovery_min_commands),
            approved_remote_tools=_str_list(
                tools_inv.get("approved_remote_tools"), defaults.approved_remote_tools),
            mass_delete_window_minutes=_as_int(
                recycle.get("window_minutes"), defaults.mass_delete_window_minutes),
            mass_delete_min_files=_as_int(recycle.get("min_files"), defaults.mass_delete_min_files),
            chain_window_hours=_as_int(chain.get("window_hours"), defaults.chain_window_hours),
            chain_min_tactics=_as_int(chain.get("min_tactics"), defaults.chain_min_tactics),
            working_hours_start=start,
            working_hours_end=end,
            working_hours_tz_offset=_tz_offset(
                hours.get("timezone_offset"), defaults.working_hours_tz_offset
            ),
            account_change_window_minutes=_as_int(
                account.get("window_minutes"), defaults.account_change_window_minutes
            ),
            privileged_groups=_str_list(
                account.get("privileged_groups"), defaults.privileged_groups
            ),
            trusted_rdp_sources=[str(s) for s in trusted] if isinstance(trusted, list) else [],
            powershell_keywords=(
                [str(k).lower() for k in keywords]
                if isinstance(keywords, list)
                else list(defaults.powershell_keywords)
            ),
            mft_max_findings_per_rule=_as_int(
                mft.get("max_findings_per_rule"), defaults.mft_max_findings_per_rule
            ),
            mft_timestomp_min_delta_days=_as_int(
                mft.get("timestomp_min_delta_days"), defaults.mft_timestomp_min_delta_days
            ),
            mft_executable_extensions=_str_list(
                mft.get("executable_extensions"), defaults.mft_executable_extensions
            ),
            mft_document_extensions=_str_list(
                mft.get("document_extensions"), defaults.mft_document_extensions
            ),
            mft_suspicious_locations=_str_list(
                mft.get("suspicious_locations"), defaults.mft_suspicious_locations
            ),
            mft_critical_processes=_str_list(
                mft.get("critical_processes"), defaults.mft_critical_processes
            ),
            mft_system_dirs=_str_list(mft.get("system_dirs"), defaults.mft_system_dirs),
            mft_trusted_dirs=_str_list(mft.get("trusted_dirs"), defaults.mft_trusted_dirs),
            mft_exclude_dirs=_str_list(mft.get("exclude_dirs"), defaults.mft_exclude_dirs),
            mft_known_tool_patterns=_str_list(
                mft.get("known_tool_patterns"), defaults.mft_known_tool_patterns
            ),
            benign_service_patterns=_str_list(
                benign.get("service_patterns"), defaults.benign_service_patterns
            ),
            benign_account_names=_str_list(
                benign.get("account_names"), defaults.benign_account_names
            ),
            benign_expected_dirs=_str_list(
                benign.get("expected_dirs"), defaults.benign_expected_dirs
            ),
            benign_suspicious_locations=_str_list(
                benign.get("suspicious_locations"), defaults.benign_suspicious_locations
            ),
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> "DetectionConfig":
        """Load config from a YAML file, falling back to defaults if it is absent or invalid."""
        config_path = Path(path)
        if not config_path.is_file():
            logger.info("Detection config %s not found; using defaults", config_path)
            return cls()
        import yaml

        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            logger.error("Could not load detection config %s: %s; using defaults", config_path, exc)
            return cls()
        return cls.from_mapping(data if isinstance(data, dict) else {})


#: Technique that marks an off-hours-logon finding (weak signal on its own).
_OFFHOURS_TECHNIQUE = "T1078"


#: Engines whose findings are folded into a covering built-in finding.
_SECONDARY_ENGINES = ("sigma", "ioc", "hayabusa", "chainsaw")


def _evidence_keys(event: TimelineEvent) -> set[tuple]:
    """Identity keys of the evidence behind an event.

    The object identity covers Sigma/IOC (they match the very same event
    objects). A Hayabusa alert is a DIFFERENT object describing the same Windows
    record, so it is also keyed by ``(host, EventRecordID, EventID)``, which an
    EvtxECmd event of that record shares.
    """
    keys: set[tuple] = {("obj", id(event))}
    rid = record_id(event)
    eid = event.event_id if event.event_id is not None else to_int(event.raw.get("EventID"))
    if rid and eid is not None and event.host:
        keys.add(("rec", event.host.lower(), clean(rid), eid))
    return keys


def _merge_corroborating_findings(findings: list[Finding], lang: str) -> list[Finding]:
    """Merge Sigma/IOC/Hayabusa findings that fire on the same evidence as a built-in finding.

    Different engines detecting the same activity should read as ONE finding with
    corroboration, not as duplicate findings inflating the executive counts. A
    secondary (Sigma/IOC) finding whose supporting events are covered (>= 50 %)
    by non-benign built-in findings is dropped and recorded against every covering
    primary. Each primary then gets a SINGLE sentence listing all corroborating
    sources (Sigma rules + IOC matches together), so nothing repeats. Mutates
    ``findings`` in place and returns it.
    """
    from .messages import messages

    m = messages(lang)
    builtin = [f for f in findings if f.source_engine == "builtin"]
    primaries = [f for f in builtin if not f.benign_reason]
    explained = [f for f in builtin if f.benign_reason]
    if not builtin:
        return findings
    primary_events = [
        (p, set().union(*(_evidence_keys(e) for e in p.supporting_events)))
        for p in primaries
    ]
    # Evidence a built-in rule explained as legitimate (Chocolatey's own scripts, a
    # routine service): a Sigma hit on ONLY such events is the same thing again.
    explained_events = [
        (p, set().union(*(_evidence_keys(e) for e in p.supporting_events)))
        for p in explained
    ]
    corroborations: dict[int, list[str]] = {}  # id(primary) -> corroborator titles

    merged: list[Finding] = []
    for finding in findings:
        if finding.source_engine not in _SECONDARY_ENGINES:
            merged.append(finding)
            continue
        event_keys = [_evidence_keys(e) for e in finding.supporting_events]
        if not event_keys:
            merged.append(finding)
            continue
        covering = [p for p, keys in primary_events if any(ek & keys for ek in event_keys)]
        n_covered = sum(
            1 for ek in event_keys if any(ek & keys for _p, keys in primary_events)
        )
        if not covering or n_covered / len(event_keys) < 0.5:
            benign_cover = [p for p, keys in explained_events
                            if any(ek & keys for ek in event_keys)]
            if not covering and benign_cover and all(
                    any(ek & keys for _p, keys in explained_events) for ek in event_keys):
                for primary in benign_cover:
                    corroborations.setdefault(id(primary), []).append(finding.title)
                logger.info("Corroboration merge: '%s' folded into %d informational "
                            "finding(s)", finding.title, len(benign_cover))
                continue
            merged.append(finding)  # mostly novel evidence -> stays a finding
            continue
        for primary in covering:
            corroborations.setdefault(id(primary), []).append(finding.title)
        logger.info(
            "Corroboration merge: '%s' folded into %d built-in finding(s)",
            finding.title, len(covering),
        )

    # Append ONE combined corroboration sentence per primary (no repetition).
    for primary in builtin:
        details = corroborations.get(id(primary))
        if details:
            primary.description += m["corr_note"].format(details="; ".join(details))
    findings[:] = merged
    return findings


def _suppress_uncorroborated_offhours(findings: list[Finding]) -> list[Finding]:
    """Remove off-hours-logon findings whose host has no other genuine finding.

    An off-hours interactive logon by a real user is a weak signal on its own (it
    can be legitimate overtime). It is only worth reporting when it CORROBORATES
    other activity on the same host, so we keep it only when another non-benign,
    non-off-hours finding shares one of its affected hosts. Mutates ``findings`` in
    place and returns it.
    """
    def is_offhours(f: Finding) -> bool:
        # The off-hours rule tags T1078 alone; a finding that also names another
        # technique (an RDP sweep: T1078 + T1021.001) is not this weak signal.
        return not f.benign_reason and f.mitre_techniques == [_OFFHOURS_TECHNIQUE]

    if not any(is_offhours(f) for f in findings):
        return findings

    corroborating_hosts: set[str] = set()
    for finding in findings:
        if finding.benign_reason or is_offhours(finding):
            continue
        corroborating_hosts.update(finding.affected_hosts)

    kept: list[Finding] = []
    for finding in findings:
        if is_offhours(finding) and not (set(finding.affected_hosts) & corroborating_hosts):
            logger.info(
                "Off-hours finding on %s dropped: no corroborating finding on the host",
                ", ".join(finding.affected_hosts) or "(unknown host)",
            )
            continue
        kept.append(finding)
    findings[:] = kept
    return findings


def run_all_detections(
    events: list[TimelineEvent],
    config: DetectionConfig | None = None,
    lang: str | None = None,
    sigma_dir: str | Path | None = None,
    ioc_file: str | Path | None = None,
    sigma_ruleset=None,
    on_rule: Callable[[int, int, str], None] | None = None,
) -> list[Finding]:
    """Run every registered detection rule over ``events``.

    ``on_rule(number, total, name)`` is called before each rule (progress, and a
    point where a caller may cancel by raising).

    Args:
        events: The unified timeline to analyze.
        config: Detection parameters; defaults are used when ``None``.
        lang: Finding-text language ("tr"|"en"); overrides ``config.lang`` when given.
        sigma_dir: Optional directory of Sigma ``.yml`` rules to evaluate in
            addition to the built-in rules (see :mod:`.sigma`).
        ioc_file: Optional analyst-supplied IOC list to match against the timeline
            (see :mod:`.ioc_match`).
        sigma_ruleset: Optional preloaded :class:`~.sigma.SigmaRuleset` (takes
            precedence over ``sigma_dir``; lets the caller reuse the load result
            for report provenance).

    Returns:
        Findings from all rules, sorted by severity (most severe first). A rule
        that raises is logged and skipped so one failure cannot abort the run.
    """
    from . import correlation as _correlation  # noqa: F401 - side effect: register rules
    from . import hayabusa as _hayabusa  # noqa: F401 - side effect: register rules
    from . import m365 as _m365  # noqa: F401 - side effect: register rules
    from . import entra as _entra  # noqa: F401 - side effect: register rules
    from . import cloud as _cloud  # noqa: F401 - side effect: register rules
    from . import edr as _edr  # noqa: F401 - side effect: register rules
    from . import enterprise as _enterprise  # noqa: F401 - side effect: register rules
    from . import network as _network  # noqa: F401 - side effect: register rules
    from . import nsm as _nsm  # noqa: F401 - side effect: register rules
    from . import registry as _registry  # noqa: F401 - side effect: register rules
    from . import process as _process  # noqa: F401 - side effect: register rules
    from . import sysmon as _sysmon  # noqa: F401 - side effect: register rules
    from . import privesc as _privesc  # noqa: F401 - side effect: register rules
    from . import adobjects as _adobjects  # noqa: F401 - side effect: register rules
    from . import commands as _commands  # noqa: F401 - side effect: register rules
    from . import winevents as _winevents  # noqa: F401 - side effect: register rules
    from . import behavior as _behavior  # noqa: F401 - side effect: register rules
    from . import activity as _activity  # noqa: F401 - side effect: register rules
    from . import srum as _srum  # noqa: F401 - side effect: register rules
    from . import tools as _tools  # noqa: F401 - side effect: register rules
    from . import ransomware as _ransomware  # noqa: F401 - side effect: register rules
    from . import unix as _unix  # noqa: F401 - side effect: register rules
    from . import linux_exec as _linux_exec  # noqa: F401 - side effect: register rules
    from . import rules as _rules  # noqa: F401 - import for side effect: register rules
    from .benign import classify_benign_findings

    config = config or DetectionConfig()
    if lang is not None:
        config.lang = lang
    _rules.reset_channel_gate_stats()
    findings: list[Finding] = []
    for number, detect in enumerate(RULES, 1):
        if on_rule is not None:
            on_rule(number, len(RULES), getattr(detect, "__name__", ""))
        try:
            findings.extend(detect(events, config))
        except Exception as exc:  # noqa: BLE001 - one rule must not break the others
            logger.error("Detection rule %s failed: %s", getattr(detect, "__name__", detect), exc)
    gate = _rules.channel_gate_stats()
    if gate["wrong_channel"] or gate["no_channel"]:
        logger.info(
            "Channel gate: %d event(s) dropped (wrong channel for their EventID), "
            "%d dropped (no channel) — a reused EventID in an unrelated channel is "
            "not a match.", gate["wrong_channel"], gate["no_channel"],
        )

    # Optional Sigma rules (community/customer-supplied .yml detections).
    if sigma_ruleset is not None or sigma_dir is not None:
        from .sigma import apply_sigma_rules, load_sigma_ruleset

        try:
            ruleset = sigma_ruleset or load_sigma_ruleset(sigma_dir)
            findings.extend(apply_sigma_rules(events, ruleset.rules, config.lang))
        except Exception as exc:  # noqa: BLE001 - sigma must not break the built-ins
            logger.error("Sigma evaluation failed: %s", exc)

    # Optional local IOC list (offline threat-intel matching).
    if ioc_file is not None:
        from .ioc_match import load_iocs, match_iocs

        try:
            findings.extend(match_iocs(events, load_iocs(ioc_file), config.lang))
        except Exception as exc:  # noqa: BLE001 - IOC matching must not break the run
            logger.error("IOC matching failed: %s", exc)
    # Separate genuine threats from known-legitimate behavior (informational).
    classify_benign_findings(findings, config)
    # Drop weak, uncorroborated off-hours findings (kept only when the host has
    # another genuine finding — see _suppress_uncorroborated_offhours).
    _suppress_uncorroborated_offhours(findings)
    # Merge cross-engine duplicates (Sigma/IOC firing on the same events as a
    # built-in rule) into single corroborated findings.
    _merge_corroborating_findings(findings, config.lang)
    # Summarise multi-tactic activity per host as one storyline finding.
    from .chain import add_campaigns, add_intrusion_chains

    try:
        add_intrusion_chains(findings, config)
        add_campaigns(findings, events, config)
    except Exception as exc:  # noqa: BLE001 - the summary must not break the run
        logger.error("Intrusion-chain correlation failed: %s", exc)
    findings.sort(key=lambda finding: finding.severity, reverse=True)
    n_real = sum(1 for finding in findings if not finding.benign_reason)
    logger.info(
        "Detection produced %d finding(s) from %d event(s): %d real, %d informational",
        len(findings),
        len(events),
        n_real,
        len(findings) - n_real,
    )
    return findings
