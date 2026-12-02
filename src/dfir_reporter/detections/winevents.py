"""Single-event signals from Security, System, Application and Defender logs.

Built from the gaps of the public EVTX attack corpora
(``benchmarks/attack_corpus_rate.py``); each rule reads one exact event and one
exact field value and groups per host:

* **LSASS terminated by another process** (T1003.001) — Application 3001
  (Process Exit Monitor) for ``lsass.exe``: the *SilentProcessExit* dump trick. HIGH.
* **NTDS.dit copy** (T1003.003) — ESENT 216 / 325 / 326 / 327 naming an
  ``ntds.dit`` outside an ``NTDS`` folder or inside a shadow copy / snapshot
  (``ntdsutil ifm`` and shadow-copy theft). MEDIUM: IFM is also a DC-promotion tool.
* **System time changed by a shell** (T1070.006) — 4616 by PowerShell, cmd or a
  script host, or by a program in a user folder. MEDIUM.
* **Firewall switched off / opened wide** (T1562.004) — 4950 / 2003 "Enable
  firewall = No", or 2004 / 2097 an inbound *allow* rule for any program, any
  protocol, any port and any address. MEDIUM.
* **Defender exclusion / protection change** (T1562.001) — Defender 5007 whose
  new value adds an exclusion or switches a ``Disable…`` setting on. MEDIUM.
* **Sysmon filter driver unloaded** (T1562.001) — FilterManager 1 for
  ``SysmonDrv``. MEDIUM.
* **Certificate with requester-supplied name** (T1649) — ADCS 4886 / 4887 whose
  request attributes carry ``SAN:`` (ESC1 / ESC6 pattern), or 4882 CA security
  permissions changed. MEDIUM.
* **Firewall rule added by hand** (T1562.004) — 2004 / 2097 by a user account
  through PowerShell (WMI) or netsh; an installer's allow rule for its own
  program under Program Files is skipped. LOW.
* **DNS server plugin DLL** (T1574.002) — DNS Server 770 / 150. HIGH.
* **Event log service down** (T1562.002) — System 7031 / 7034 crash, 7036 stop
  outside a shutdown, 7040 set to disabled. MEDIUM.
* **File share created / widened** (T1021.002 / T1222.001) — 5142, 5143 with a
  new ACE that can write, Sysmon 13 under ``LanmanServer\\Shares``. LOW; MEDIUM
  for a hidden ``$`` share or write access for Everyone / Users.
* **Suspicious BITS job** (T1197) — Bits-Client 3 by bitsadmin, PowerShell, a
  script host or an unexpected program, or 59 with a local / UNC source. MEDIUM.
* **OpenSSH server / WSL switched on** (T1021.004 / T1202) — install, start or
  "Server listening" lines; dism / Setup 9 for the Linux subsystem. LOW.
* **SQL Server single-user mode** (T1505.001) — ``net start MSSQL… /m``,
  ``sqlservr -m`` or Application 17115 with ``-m`` / ``-f``. MEDIUM.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from .commands import _command_text, _data_values
from .engine import DetectionConfig, rule
from .sysmon import _channel, _f, _findings, _mentions, _ts

_SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                 "mshta.exe"}
_USER_DIRS = ("\\users\\", "\\temp\\", "\\programdata\\", "\\appdata\\")
_NO = {"no", "hayır", "false", "0", "00000000"}
#: Exclusions, or one of the protection switches turned on. Not every
#: ``Disable…`` value: Windows itself sets e.g. ``NIS\\…\\DisableBmNetworkSensor``.
_DEFENDER_WEAK = re.compile(
    r"\\windows defender\\exclusions\\(paths|extensions|processes|ipaddresses)\\|"
    r"\\windows defender\\(real-time protection\\)?disable(antispyware|antivirus|"
    r"realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection|"
    r"scriptscanning|scanonrealtimeenable|intrusionpreventionsystem) = 0x1\b")


def _provider(event: TimelineEvent) -> str:
    return str(event.raw.get("Provider") or "").lower()


def _base(path: str) -> str:
    return path.lower().replace("/", "\\").rsplit("\\", 1)[-1]


@rule
def detect_lsass_silent_exit(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Application 3001: LSASS was terminated / dumped through SilentProcessExit."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 3001 and _channel(event) == "application"
                and "processexitmonitor" in _provider(event)
                and _f(event, "param1").lower().endswith("\\lsass.exe")):
            hits[event.host].append(event)
    return _findings(config, "lsassexit", ["T1003.001"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'param2')} -> {_f(e, 'param1')}", prefix="evt")


def _ntds_paths(event: TimelineEvent) -> list[str]:
    return [v for v in _data_values(event) if "ntds.dit" in v.lower()]


def _ntds_copy(path: str) -> bool:
    """A shadow-copy / snapshot path, or an ntds.dit outside an ``NTDS`` folder
    (the live database may sit on any drive, e.g. ``D:\\NTDS``; ``ntdsutil ifm``
    writes ``<dir>\\Active Directory\\ntds.dit``)."""
    p = path.lower().replace("/", "\\")
    return ("shadowcopy" in p or "$snap_" in p
            or not re.search(r"^[a-z]:\\(.+\\)?ntds\\ntds\.dit$", p))


@rule
def detect_ntds_copy(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """ESENT 216 / 325 / 326 / 327 naming an ntds.dit copy."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id in (216, 325, 326, 327) and _channel(event) == "application"
                and "esent" in _provider(event)
                and any(_ntds_copy(p) for p in _ntds_paths(event))):
            hits[event.host].append(event)
    return _findings(config, "ntdscopy", ["T1003.003"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] {'; '.join(_ntds_paths(e))[:200]}",
                     prefix="evt")


@rule
def detect_time_change_by_shell(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """4616: the system time changed by a shell, script host or user-folder program."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id != 4616 or _channel(event) != "security":
            continue
        process = _f(event, "ProcessName").lower()
        if _base(process) in _SCRIPT_HOSTS or any(d in process for d in _USER_DIRS):
            hits[event.host].append(event)
    return _findings(config, "timechg", ["T1070.006"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'SubjectUserName')} {_f(e, 'ProcessName')}: "
                               f"{_f(e, 'PreviousTime')} -> {_f(e, 'NewTime')}", prefix="evt")


def _firewall_off(event: TimelineEvent) -> bool:
    channel = _channel(event)
    if event.event_id == 4950 and channel == "security":
        return ("enable" in _f(event, "SettingType").lower()
                and _f(event, "SettingValue").strip().lower() in _NO)
    if "firewall" not in channel:
        return False
    if event.event_id == 2003:
        return (_f(event, "SettingType").strip() == "1"
                and (_f(event, "SettingValueString") or _f(event, "SettingValue"))
                .strip().lower() in _NO)
    if event.event_id in (2004, 2097):
        return (_f(event, "Direction").strip() == "1" and _f(event, "Action").strip() in ("1", "3")
                and _f(event, "Protocol").strip() == "256"
                and _f(event, "LocalPorts").strip() in ("", "*")
                and _f(event, "RemoteAddresses").strip() in ("", "*")
                and not _f(event, "ApplicationPath").strip()
                and not _f(event, "ServiceName").strip()
                # A Store app's rule names its package ("@{…}") instead of a
                # program path, and Windows' own service SID writes it.
                and not _f(event, "EmbeddedContext").strip().startswith("@{")
                and not _f(event, "RuleName").strip().startswith("@{")
                and not _f(event, "ModifyingUser").strip().startswith("S-1-5-80-"))
    return False


@rule
def detect_firewall_opened(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """4950 / 2003 firewall profile switched off, or a 2004 / 2097 any-any allow rule."""
    hits: dict = defaultdict(list)
    for event in events:
        if _firewall_off(event):
            hits[event.host].append(event)
    return _findings(config, "fwoff", ["T1562.004"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] "
                               f"{_f(e, 'ProfileChanged') or _f(e, 'Profiles')} "
                               f"{_f(e, 'RuleName') or _f(e, 'SettingType')}", prefix="evt")


@rule
def detect_defender_config_weakened(events: list[TimelineEvent], config: DetectionConfig
                                    ) -> list[Finding]:
    """Defender 5007: a new exclusion or a ``Disable…`` switch turned on."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 5007 and "defender" in _channel(event)
                and _DEFENDER_WEAK.search(_f(event, "New Value").lower())):
            hits[event.host].append(event)
    return _findings(config, "defexcl", ["T1562.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'New Value')[:160]}", prefix="evt")


@rule
def detect_sysmon_unloaded(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """FilterManager 1: the Sysmon file-system filter driver was unloaded."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 1 and "filtermanager" in _provider(event)
                and "sysmon" in _f(event, "DeviceName").lower()):
            hits[event.host].append(event)
    return _findings(config, "sysmonoff", ["T1562.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'DeviceName')}", prefix="evt")


@rule
def detect_certificate_abuse(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """ADCS 4886 / 4887 with a requester-supplied SAN, or 4882 CA permissions changed."""
    hits: dict = defaultdict(list)
    for event in events:
        if _channel(event) != "security":
            continue
        if (event.event_id in (4886, 4887)
                and re.search(r"(^|\s)san:", _f(event, "Attributes").lower())) or (
                event.event_id == 4882):
            hits[event.host].append(event)
    return _findings(config, "adcs", ["T1649"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] {_f(e, 'Requester')} "
                               f"{' '.join(_f(e, 'Attributes').split())[:120]}".rstrip(),
                     prefix="evt")


#: Programs that add firewall rules on a person's behalf: PowerShell's
#: ``New-NetFirewallRule`` (through WMI), ``netsh``.
_FIREWALL_TOOLS = {"wmiprvse.exe", "netsh.exe", "powershell.exe", "pwsh.exe"}
_PROGRAM_FILES = re.compile(r"^[a-z]:\\program files( \(x86\))?\\")


def _installer_allow(event: TimelineEvent) -> bool:
    """An allow rule for a program under Program Files: what an installer adds
    for its own application through netsh (e.g. Dropbox)."""
    return (_f(event, "Action").strip() in ("1", "3")
            and bool(_PROGRAM_FILES.match(_f(event, "ApplicationPath").strip().lower())))


@rule
def detect_firewall_rule_by_script(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """2004 / 2097: a firewall rule added by a user account through PowerShell
    (WMI) or netsh. Installers and Windows add theirs as SYSTEM or a service SID;
    a hand-made rule opens a port (OpenSSH, a backdoor) or blocks a security
    product's outbound traffic. Any-any allow rules are reported by
    :func:`detect_firewall_opened`."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id in (2004, 2097) and "firewall" in _channel(event)
                and _base(_f(event, "ModifyingApplication")) in _FIREWALL_TOOLS
                and _f(event, "ModifyingUser").strip().upper().startswith("S-1-5-21-")
                and not _firewall_off(event) and not _installer_allow(event)):
            hits[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        way = {"1": "in", "2": "out"}.get(_f(e, "Direction").strip(), "?")
        act = "allow" if _f(e, "Action").strip() in ("1", "3") else "block"
        what = _f(e, "ApplicationPath") or _f(e, "LocalPorts") or "*"
        return f"{_ts(e)} '{_f(e, 'RuleName')}' {way}/{act} {what}"

    return _findings(config, "fwrule", ["T1562.004"], Severity.LOW, hits, describe,
                     prefix="evt")


@rule
def detect_dns_plugin_dll(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """DNS Server 770 / 150: the DNS service loaded (or failed to load) a
    ``ServerLevelPluginDll``. A plugin DLL is code run as SYSTEM on a domain
    controller; DnsAdmins members can set it (the mimilib trick); 541 records
    the setting being written. Real
    deployments almost never use one."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id in (150, 770) and _channel(event) == "dns server") or (
                _dns_audit(event, 541)
                and _f(event, "Setting").strip().lower() == "serverlevelplugindll"):
            hits[event.host].append(event)
    return _findings(config, "dnsdll", ["T1574.002"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] {_f(e, 'param1') or _f(e, 'NewValue')}",
                     prefix="evt")


def _service_key(event: TimelineEvent) -> str:
    """The service key name SCM puts in the binary data (``EventLog/1``)."""
    try:
        return bytes.fromhex(_f(event, "Binary")).decode("utf-16le", "ignore").strip("\x00").lower()
    except ValueError:
        return ""


def _eventlog_service_down(event: TimelineEvent) -> bool:
    if event.event_id not in (7031, 7034, 7036, 7040) or _channel(event) != "system":
        return False
    key = _service_key(event)
    if not (key.startswith("eventlog") or _f(event, "param1").strip().lower() in (
            "windows event log", "windows olay günlüğü")):
        return False
    if event.event_id == 7036:  # entered a state: stopped (1), not running (4)
        return key == "eventlog/1" or _f(event, "param2").strip().lower() in ("stopped", "durduruldu")
    if event.event_id == 7040:  # start type changed: to disabled
        return _f(event, "param3").strip().lower() in ("disabled", "devre dışı")
    return True  # 7031 / 7034: terminated unexpectedly


#: Seconds around a stop searched for a shutdown; other services stopping in
#: that span that make it a shutdown.
_SHUTDOWN_SPAN = 120
_SHUTDOWN_STOPS = 5


def _amid_shutdown(system: list[TimelineEvent], index: int) -> bool:
    event = system[index]
    stops: set[str] = set()
    for other in system:
        if other.host != event.host:
            continue
        gap = abs((other.timestamp - event.timestamp).total_seconds())
        if gap > _SHUTDOWN_SPAN:
            continue
        if other.event_id in (6006, 1074) or (
                other.event_id == 13 and "kernel-general" in _provider(other)):
            return True
        if other.event_id == 7036 and gap <= 10 and other is not event and (
                _service_key(other).endswith("/1")
                or _f(other, "param2").strip().lower() in ("stopped", "durduruldu")):
            stops.add(_service_key(other).split("/")[0] or _f(other, "param1").lower())
    return len(stops) >= _SHUTDOWN_STOPS


@rule
def detect_eventlog_service_down(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """System 7031 / 7034 / 7036 / 7040: the Windows Event Log service crashed,
    was stopped or set to disabled. Nothing is logged while it is down; crashing
    it remotely or stopping it is how an intruder works unrecorded. A stop amid
    a shutdown (6006 / 1074 / Kernel-General 13 nearby, or many services stopping
    at once) is Windows going down, not an intruder."""
    system = sorted((e for e in events if _channel(e) == "system"), key=lambda e: e.timestamp)
    hits: dict = defaultdict(list)
    for index, event in enumerate(system):
        if not _eventlog_service_down(event):
            continue
        if event.event_id == 7036 and _amid_shutdown(system, index):
            continue
        hits[event.host].append(event)
    return _findings(config, "logsvc", ["T1562.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] {_f(e, 'param1')} "
                               f"{_f(e, 'param2')} {_f(e, 'param3')}".rstrip(), prefix="evt")


#: Shares Windows creates itself (domain controller, print server, CA).
_SYSTEM_SHARES = {"sysvol", "netlogon", "print$", "certenroll", "admin$", "ipc$"}
_ACE = re.compile(r"\(a;[^;]*;([^;]+);[^;]*;[^;]*;([^)]+)\)", re.I)
#: Everyone, Authenticated Users, Users, Guests, Anonymous.
_BROAD_SIDS = {"wd", "au", "bu", "bg", "an", "s-1-1-0", "s-1-5-11", "s-1-5-32-545",
               "s-1-5-32-546", "s-1-5-7"}


def _share_name(event: TimelineEvent) -> str:
    return _f(event, "ShareName").strip().lower().rsplit("\\", 1)[-1]


def _writes(rights: str) -> bool:
    """An SDDL access mask that lets the trustee write (or take over)."""
    r = rights.strip().lower()
    if r.startswith("0x"):
        try:
            return bool(int(r, 16) & 0x500C0002)  # write data, DAC, owner, generic all/write
        except ValueError:
            return False
    return any(r[i:i + 2] in ("fa", "fw", "ga", "gw", "wd", "wo") for i in range(0, len(r), 2))


def _new_write_aces(event: TimelineEvent) -> list[tuple[str, str]]:
    old = {(m.lower(), t.lower()) for m, t in _ACE.findall(_f(event, "OldSD"))}
    return [(m.lower(), t.lower()) for m, t in _ACE.findall(_f(event, "NewSD"))
            if (m.lower(), t.lower()) not in old and _writes(m)]


@rule
def detect_file_share_change(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """5142 a file share created by a user account, 5143 a share's permissions
    widened (a new ACE that can write), or a share written into ``LanmanServer``
    (Sysmon 13). A share is a staging point for data and a drop for lateral tools;
    a hidden ``$`` share or write access for Everyone / Users is MEDIUM."""
    hits: dict = defaultdict(list)
    medium: set = set()
    techniques: dict = defaultdict(set)
    for event in events:
        channel = _channel(event)
        if channel == "security" and event.event_id in (5142, 5143):
            if (_f(event, "SubjectUserSid").strip().upper() in ("S-1-5-18", "S-1-5-19", "S-1-5-20")
                    or _f(event, "SubjectUserName").strip().endswith("$")
                    or _share_name(event) in _SYSTEM_SHARES):
                continue
            if event.event_id == 5142:
                techniques[event.host].add("T1021.002")
                if _share_name(event).endswith("$"):
                    medium.add(event.host)
            else:
                aces = _new_write_aces(event)
                if not aces:
                    continue
                techniques[event.host].add("T1222.001")
                if any(t in _BROAD_SIDS for _m, t in aces):
                    medium.add(event.host)
            hits[event.host].append(event)
        elif "sysmon" in channel and event.event_id == 13 and _mentions(event, ("lanmanserver",)):
            target = _f(event, "TargetObject").lower()
            head, _, name = target.rpartition("\\")
            if (head.endswith("\\services\\lanmanserver\\shares") and name
                    and name not in _SYSTEM_SHARES):
                techniques[event.host].add("T1021.002")
                hits[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        if e.event_id == 13:
            return f"{_ts(e)} {_f(e, 'TargetObject').rsplit(chr(92), 1)[-1]}"
        return (f"{_ts(e)} [{e.event_id}] {_f(e, 'SubjectUserName')} {_f(e, 'ShareName')} "
                f"{_f(e, 'ShareLocalPath')} {_f(e, 'NewSD')}".rstrip())

    out: list[Finding] = []
    for host, items in hits.items():
        out += _findings(config, "newshare", sorted(techniques[host]),
                         Severity.MEDIUM if host in medium else Severity.LOW,
                         {host: items}, describe, prefix="evt")
    return out


#: Programs with no business creating BITS jobs: the BITS command-line tools,
#: shells and script hosts, and plain Windows programs malware injects into.
_BITS_ODD_CREATORS = {"bitsadmin.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
                      "desktopimgdownldr.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                      "mshta.exe", "rundll32.exe", "regsvr32.exe", "notepad.exe",
                      "certutil.exe", "wmic.exe"}
#: Not the creator's folder: updaters' bootstrap copies (OneDrive's first-run
#: ``Temp\…\target.exe``) create jobs from Temp on clean systems.
_SERVICE_OWNERS = ("nt authority\\", "nt yetkilisi\\")


def _bits_job(event: TimelineEvent) -> str:
    return (_f(event, "jobId") or _f(event, "Id")).strip().lower()


def _bits_name(event: TimelineEvent) -> str:
    return (_f(event, "name") or _f(event, "jobTitle") or _f(event, "string")).strip()


@rule
def detect_bits_job_abuse(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """Bits-Client 3 / 59 / 60: a BITS job created by bitsadmin, PowerShell
    (``Start-BitsTransfer``'s default "BITS Transfer" job), a script host or a
    program that never uses BITS, or a job whose source is a local / UNC file
    (copying a binary, the ``SetNotifyCmdLine`` persistence pattern). Windows
    Update, browsers' and OneDrive's updaters create their own jobs."""
    bits = [e for e in events if e.event_id in (3, 59, 60) and "bits-client" in _channel(e)]
    jobs: set = set()
    names: set = set()
    for event in bits:
        if event.event_id == 3:
            creator = _f(event, "processPath").strip().lower()
            owner = (_f(event, "jobOwner") or _f(event, "string2")).strip().lower()
            if (_base(creator) in _BITS_ODD_CREATORS
                    or (not creator and _bits_name(event) == "BITS Transfer"
                        and not owner.startswith(_SERVICE_OWNERS))):
                if _bits_job(event):
                    jobs.add(_bits_job(event))
                else:  # the older format names the job but carries no id
                    names.add(_bits_name(event).lower())
        elif event.event_id == 59:
            url = _f(event, "url").strip().lower()
            if url and not url.startswith(("http://", "https://")) and _bits_job(event):
                jobs.add(_bits_job(event))
    hits: dict = defaultdict(list)
    for event in bits:
        job = _bits_job(event)
        if job in jobs or (not job and event.event_id == 3
                           and _bits_name(event).lower() in names) or (
                event.event_id != 3 and _bits_name(event).lower() in names):
            hits[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        if e.event_id == 3:
            return (f"{_ts(e)} '{_bits_name(e)}' {_f(e, 'jobOwner') or _f(e, 'string2')} "
                    f"{_f(e, 'processPath')}").rstrip()
        return f"{_ts(e)} [{e.event_id}] '{_bits_name(e)}' {_f(e, 'url')}"

    return _findings(config, "bits", ["T1197"], Severity.MEDIUM, hits, describe, prefix="evt")


_SSHD_COMMAND = re.compile(
    r"add-windowscapability\s[^|;]*openssh\.server|dism(\.exe)?\"?\s[^|]*/add-capability\s[^|]*"
    r"openssh\.server|\b(start|set)-service\s[^|;]*\bsshd\b|\bsc(\.exe)?\"?\s+(start|config)\s+"
    r"sshd\b|\bnet1?(\.exe)?\"?\s+start\s+sshd\b")


def _excerpt(text: str) -> str:
    return " ".join(text.split())[:140]


@rule
def detect_openssh_server(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """The Windows OpenSSH server installed, started or listening: an
    ``Add-WindowsCapability OpenSSH.Server`` / ``Start-Service sshd`` command, or
    OpenSSH 4 "Server listening on". A remote shell service an intruder adds for
    lasting access; LOW because administrators install it too."""
    hits: dict = defaultdict(list)
    for event in events:
        if "openssh" in _channel(event):
            if event.event_id == 4 and _f(event, "payload").lower().startswith("server listening on"):
                hits[event.host].append(event)
        elif _SSHD_COMMAND.search(_command_text(event)):
            hits[event.host].append(event)
    return _findings(config, "sshd", ["T1021.004"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'payload') or _excerpt(_command_text(e))}",
                     prefix="evt")


_WSL_COMMAND = re.compile(
    r"/featurename:microsoft-windows-subsystem-linux\b|enable-windowsoptionalfeature\s[^|;]*"
    r"microsoft-windows-subsystem-linux|\bwsl(\.exe)?\"?\s+--install\b")


@rule
def detect_wsl_enabled(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """The Windows Subsystem for Linux switched on: a ``dism`` /
    ``Enable-WindowsOptionalFeature`` / ``wsl --install`` command, or Setup 9 for
    the ``Microsoft-Windows-Subsystem-Linux`` feature. Linux binaries run there
    outside most Windows logging (indirect command execution)."""
    hits: dict = defaultdict(list)
    for event in events:
        if _channel(event) == "setup":
            if (event.event_id == 9 and _f(event, "UpdateName").strip().lower()
                    == "microsoft-windows-subsystem-linux"):
                hits[event.host].append(event)
        elif _WSL_COMMAND.search(_command_text(event)):
            hits[event.host].append(event)
    return _findings(config, "wsl", ["T1202"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'UpdateName') or _excerpt(_command_text(e))}",
                     prefix="evt")


_SQL_SINGLE_COMMAND = re.compile(
    r"\bnet1?(\.exe)?\"?\s+start\s+\"?mssql(server|\$\S+)\"?\s+/[mf]\b|"
    r"sqlservr(\.exe)?\"?\s[^|]*\s[-/][mf](\s|\"|$)")


def _sql_single_user(event: TimelineEvent) -> bool:
    """Application 17115: SQL Server's startup parameters include ``-m`` / ``-f``."""
    if event.event_id != 17115 or _channel(event) != "application":
        return False
    if "mssql" not in _provider(event):
        return False
    tokens = " ".join(_data_values(event)).lower().split()
    return any(t[:2] in ("-m", "/m", "-f", "/f") for t in tokens)


@rule
def detect_sql_single_user(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """SQL Server started in single-user (``-m``) or minimal (``-f``) mode. Any
    local administrator then logs in as sysadmin: the documented way to recover a
    lost ``sa`` password, and an intruder's way into the database."""
    hits: dict = defaultdict(list)
    for event in events:
        if _sql_single_user(event) or _SQL_SINGLE_COMMAND.search(_command_text(event)):
            hits[event.host].append(event)
    return _findings(config, "sqlsingle", ["T1505.001", "T1078.003"], Severity.MEDIUM, hits,
                     lambda e: (f"{_ts(e)} "
                                f"{_excerpt(_command_text(e) or ' '.join(_data_values(e)))}"),
                     prefix="evt")



#: Security packages Windows itself loads into LSA (4622 "<dll> : <name>").
_WINDOWS_PACKAGES = {"lsasrv.dll", "negoexts.dll", "kerberos.dll", "msv1_0.dll", "tspkg.dll",
                     "pku2u.dll", "cloudap.dll", "wdigest.dll", "schannel.dll", "livessp.dll",
                     "msoidssp.dll", "msapsspc.dll", "credssp.dll", "digest.dll"}
_SYSTEM32 = re.compile(r"^([a-z]:\\windows\\system32\\)?[^\\]+$")


def _security_package_dll(event: TimelineEvent) -> str:
    return _f(event, "SecurityPackageName").split(" : ", 1)[0].strip().lower()


@rule
def detect_unknown_security_package(events: list[TimelineEvent], config: DetectionConfig
                                    ) -> list[Finding]:
    """4622: LSA loaded a security package that is not one of Windows' own, or
    one from outside System32. A custom SSP (mimilib, memssp) sees every
    password typed at logon and survives reboots. Smart-card and VPN vendors
    ship SSPs too, hence MEDIUM."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id != 4622 or _channel(event) != "security":
            continue
        dll = _security_package_dll(event)
        if dll and (_base(dll) not in _WINDOWS_PACKAGES or not _SYSTEM32.match(dll)):
            hits[event.host].append(event)
    return _findings(config, "ssp", ["T1547.005"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'SecurityPackageName')}", prefix="evt")


def _dns_audit(event: TimelineEvent, *ids: int) -> bool:
    return event.event_id in ids and "dnsserver/audit" in _channel(event).replace(" ", "")


#: DNS server settings an intruder changes to blind its logs or load code.
_DNS_SETTINGS = {"eventloglevel", "enablednssec", "loglevel",
                 "logfilepath"}


@rule
def detect_dns_server_tampering(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """DNS server audit: a wildcard record created (515 ``*.zone`` — answers
    every unknown name, the ADIDNS spoofing / relay trick), a zone transfer
    refused to a host (6004, someone asking for the whole zone), or a logging /
    DNSSEC / plugin setting changed (541)."""
    groups: dict = defaultdict(lambda: defaultdict(list))
    for event in events:
        if _dns_audit(event, 515) and _f(event, "Name").strip().startswith("*"):
            groups["dnswild"][event.host].append(event)
        elif event.event_id == 6004 and _channel(event) == "dns server":
            groups["dnsaxfr"][event.host].append(event)
        elif _dns_audit(event, 541) and _f(event, "Setting").strip().lower() in _DNS_SETTINGS:
            groups["dnscfg"][event.host].append(event)
    spec = {"dnswild": (["T1557"], Severity.MEDIUM), "dnsaxfr": (["T1016"], Severity.LOW),
            "dnscfg": (["T1562.002"], Severity.LOW)}

    def describe(e: TimelineEvent) -> str:
        if e.event_id == 515:
            return f"{_ts(e)} {_f(e, 'Name')} -> {_f(e, 'RData')} ({_f(e, 'Zone')})"
        if e.event_id == 6004:
            return f"{_ts(e)} {_f(e, 'param1')} -> {_f(e, 'param2')}"
        return f"{_ts(e)} {_f(e, 'Setting')} = {_f(e, 'NewValue')}"

    out: list[Finding] = []
    for key, hits in groups.items():
        out += _findings(config, key, spec[key][0], spec[key][1], hits, describe, prefix="evt")
    return out


@rule
def detect_proxy_set(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """WinINet-Config 5600: a proxy server set for the user. Routes the user's
    web traffic through a host the intruder controls (interception, C2)."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 5600 and "wininet-config" in _channel(event)
                and _f(event, "pwszProxy").strip()):
            hits[event.host].append(event)
    return _findings(config, "proxy", ["T1090"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'pwszProxy')}", prefix="evt")


#: Windows' accessibility programs: reachable from the logon screen as SYSTEM.
_ACCESSIBILITY_EXE = {"osk.exe", "sethc.exe", "utilman.exe", "magnify.exe", "narrator.exe",
                      "displayswitch.exe", "atbroker.exe"}
#: Raw shim fixes that load or redirect code; vendor databases name the app.
_CODE_SHIMS = {"injectdll", "redirectexe", "correctfilepaths", "shimviaeat",
               "loadlibraryredirect", "redirectshortcut"}
_DEFENDER_SERVICES = {"windefend", "wdnissvc", "wdnisdrv", "wdfilter", "wdboot", "sense",
                      "securityhealthservice"}


@rule
def detect_autostart_hijack_extra(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """Persistence through Windows' own loaders: an application shim that loads
    or redirects code, or any shim on an accessibility program (Application-
    Experience 500 / 505); a Winsock layered service provider installed (WS2HELP
    1, loaded into every networking program); an IEAK *PendingGPOs* entry (runs
    an INF at the next logon)."""
    groups: dict = defaultdict(lambda: defaultdict(list))
    for event in events:
        channel = _channel(event)
        if "application-experience" in channel and event.event_id in (500, 505):
            if (_base(_f(event, "ExePath")) in _ACCESSIBILITY_EXE
                    or _f(event, "FixName").strip().lower() in _CODE_SHIMS):
                groups["shim"][event.host].append(event)
        elif "ws2help" in channel and event.event_id == 1:
            groups["lsp"][event.host].append(event)
        elif ("sysmon" in channel and event.event_id == 13 and _mentions(event, ("pendinggpos",))
              and "\\software\\microsoft\\ieak\\grouppolicy\\pendinggpos\\"
              in _f(event, "TargetObject").lower()):
            groups["pendgpo"][event.host].append(event)
    spec = {"shim": (["T1546.011"], Severity.MEDIUM), "lsp": (["T1547"], Severity.LOW),
            "pendgpo": (["T1547"], Severity.MEDIUM)}

    def describe(e: TimelineEvent) -> str:
        if e.event_id in (500, 505):
            return f"{_ts(e)} {_f(e, 'FixName')} -> {_f(e, 'ExePath')}"
        if e.event_id == 1:
            return f"{_ts(e)} {_f(e, 'LspName')} ({_f(e, 'Installer')})"
        return f"{_ts(e)} {_f(e, 'TargetObject').rsplit(chr(92), 1)[-1]} = {_f(e, 'Details')}"

    out: list[Finding] = []
    for key, hits in groups.items():
        out += _findings(config, key, spec[key][0], spec[key][1], hits, describe, prefix="evt")
    return out


@rule
def detect_defender_service_disabled(events: list[TimelineEvent], config: DetectionConfig
                                     ) -> list[Finding]:
    """Sysmon 13: a Defender service or driver's ``Start`` set to 4 (disabled).
    Windows writes 0 / 2 / 3 there itself."""
    hits: dict = defaultdict(list)
    for event in events:
        if ("sysmon" not in _channel(event) or event.event_id != 13
                or not _mentions(event, tuple(_DEFENDER_SERVICES))):
            continue
        target = _f(event, "TargetObject").lower()
        parts = target.rsplit("\\", 2)
        if (len(parts) == 3 and parts[2] == "start" and parts[1] in _DEFENDER_SERVICES
                and "\\services\\" in target
                and _f(event, "Details").strip().lower() in ("dword (0x00000004)", "4", "0x4")):
            hits[event.host].append(event)
    return _findings(config, "defsvc", ["T1562.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} {_f(e, 'TargetObject')}", prefix="evt")


@rule
def detect_host_and_account_context(events: list[TimelineEvent], config: DetectionConfig
                                    ) -> list[Finding]:
    """Single Windows events worth an analyst's look, each LOW: the hosts file
    written (Sysmon 11, redirects names), BitLocker encryption started (768 /
    775, ransomware locking a disk), RDP refused to an account with valid
    credentials (4825), a monitored special-group logon (4964) or the special-
    group table changed (4908), the domain password / lockout policy changed by
    a user (4739); MEDIUM: Credential Manager credentials backed up (5376)."""
    groups: dict = defaultdict(lambda: defaultdict(list))
    for event in events:
        channel = _channel(event)
        i = event.event_id
        if "sysmon" in channel and i == 11:
            if _mentions(event, ("hosts",)) and _f(event, "TargetFilename").lower().endswith("\\drivers\\etc\\hosts"):
                groups["hosts"][event.host].append(event)
        elif "bitlocker" in channel and i in (768, 775):
            groups["bitlocker"][event.host].append(event)
        elif channel == "security":
            if i == 4825:
                groups["rdpdenied"][event.host].append(event)
            elif i in (4964, 4908):
                groups["specialgrp"][event.host].append(event)
            elif i == 4739 and not _f(event, "SubjectUserName").strip().endswith("$") and (
                    _f(event, "SubjectUserSid").strip().upper() not in ("S-1-5-18", "S-1-5-7")):
                groups["domainpol"][event.host].append(event)
            elif i == 5376:
                groups["credbackup"][event.host].append(event)
    spec = {"hosts": (["T1565.001"], Severity.LOW), "bitlocker": (["T1486"], Severity.LOW),
            "rdpdenied": (["T1021.001"], Severity.LOW),
            "specialgrp": (["T1078.002", "T1562.002"], Severity.LOW),
            "domainpol": (["T1484"], Severity.LOW), "credbackup": (["T1555.004"], Severity.MEDIUM)}

    def describe(e: TimelineEvent) -> str:
        if e.event_id == 11:
            return f"{_ts(e)} {_f(e, 'Image')}"
        if e.event_id == 4825:
            return f"{_ts(e)} {_f(e, 'AccountDomain')}\\{_f(e, 'AccountName')} {_f(e, 'ClientAddress')}"
        if e.event_id == 4964:
            return f"{_ts(e)} {_f(e, 'TargetUserName')} {_f(e, 'SidList')}"
        if e.event_id in (4908, 768, 775):
            return f"{_ts(e)} [{e.event_id}] {_f(e, 'SidList')}".rstrip()
        return f"{_ts(e)} [{e.event_id}] {_f(e, 'SubjectUserName')}"

    out: list[Finding] = []
    for key, hits in groups.items():
        out += _findings(config, key, spec[key][0], spec[key][1], hits, describe, prefix="evt")
    return out



@rule
def detect_txf_transaction(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """4985: a file-system transaction (TxF) used by a program outside the
    Windows and Program Files folders. Windows servicing is TxF's only common
    user; process doppelganging writes its payload inside a transaction that
    is never committed, so no file is ever left on disk."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id != 4985 or _channel(event) != "security":
            continue
        process = _f(event, "ProcessName").strip().lower()
        if process and not (process.startswith(("c:\\windows\\", "\\windows\\"))
                            or _PROGRAM_FILES.match(process)):
            hits[event.host].append(event)
    return _findings(config, "txf", ["T1055.013"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'ProcessName')} state {_f(e, 'NewState')}",
                     prefix="evt")



_LOOPBACK = ("127.", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.")


def _loopback(address: str) -> bool:
    return address.strip().strip("[]").lower().startswith(_LOOPBACK)


@rule
def detect_rdp_tunnel(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """An RDP logon from the machine itself: 4624 type 10 or RemoteConnection-
    Manager 1149 from a loopback address. Nobody RDPs into the computer they sit
    at; a loopback source means the session came through a tunnel (plink,
    ngrok, chisel, an SSH port forward) that hides the real client."""
    hits: dict = defaultdict(list)
    for event in events:
        channel = _channel(event)
        if channel == "security" and event.event_id == 4624:
            if _f(event, "LogonType").strip() == "10" and _loopback(_f(event, "IpAddress")):
                hits[event.host].append(event)
        elif "remoteconnectionmanager" in channel and event.event_id == 1149:
            if _loopback(_f(event, "param3")):
                hits[event.host].append(event)
    return _findings(config, "rdptunnel", ["T1572", "T1021.001"], Severity.MEDIUM, hits,
                     lambda e: (f"{_ts(e)} [{e.event_id}] "
                                f"{_f(e, 'TargetUserName') or _f(e, 'param1')} "
                                f"{_f(e, 'IpAddress') or _f(e, 'param3')}"), prefix="evt")


#: RdpCoreTS 131 connections from one address within the window that make a
#: scan / guessing burst (an analyst reconnecting a few times stays below).
_RDP_BURST = 8
_RDP_BURST_WINDOW = 600


def _rdp_client(event: TimelineEvent) -> str:
    ip = _f(event, "ClientIP").strip()
    if ip.startswith("["):
        return ip[1:].split("]", 1)[0]
    return ip.rsplit(":", 1)[0] if ip.count(":") == 1 else ip


@rule
def detect_rdp_burst(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """RdpCoreTS 131: a burst of RDP connections from one address, a scan or
    password guessing that leaves no user name in the Security log. LOW."""
    by_client: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 131 and "rdpcorets" in _channel(event)
                and _rdp_client(event)):
            by_client[(event.host, _rdp_client(event))].append(event)
    burst: dict = defaultdict(list)
    for (host, _client), items in by_client.items():
        items.sort(key=lambda e: e.timestamp)
        start = 0
        taken: set[int] = set()
        for end, event in enumerate(items):
            while (event.timestamp - items[start].timestamp).total_seconds() > _RDP_BURST_WINDOW:
                start += 1
            if end - start + 1 >= _RDP_BURST:
                for e in items[start:end + 1]:
                    if id(e) not in taken:
                        taken.add(id(e))
                        burst[host].append(e)
    return _findings(config, "rdpburst", ["T1110", "T1046"], Severity.LOW, burst,
                     lambda e: f"{_ts(e)} {_f(e, 'ConnType')} {_f(e, 'ClientIP')}",
                     prefix="evt")


#: 10016's launch-location word in the languages the tool targets.
_REMOTE_WORDS = {"remote", "uzak"}
#: Distinct hosts one account (from one address) authenticates to over RDP
#: within the window that make an automated sweep: people open a few sessions
#: by hand, not five in two minutes.
_RDP_SWEEP_HOSTS = 5
_RDP_SWEEP_WINDOW = 120


@rule
def detect_rdp_auth_sweep(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """RemoteConnectionManager 1149: one account, from one address,
    authenticated over RDP to many hosts within two minutes — valid credentials
    tried across the estate by a tool (after spraying or theft). MEDIUM."""
    by_actor: dict = defaultdict(list)
    for event in events:
        if event.event_id == 1149 and "remoteconnectionmanager" in _channel(event):
            user = _f(event, "param1").strip().lower()
            if user and event.host:
                by_actor[(user, _f(event, "param3").strip())].append(event)
    out: list[Finding] = []
    for (_user, source), items in by_actor.items():
        items.sort(key=lambda e: e.timestamp)
        best: list = []
        start = 0
        for end in range(len(items)):
            while (items[end].timestamp - items[start].timestamp).total_seconds() > _RDP_SWEEP_WINDOW:
                start += 1
            window = items[start:end + 1]
            if len({e.host.lower() for e in window}) > len({e.host.lower() for e in best}):
                best = window
        hosts = sorted({e.host for e in best})
        if len({h.lower() for h in hosts}) < _RDP_SWEEP_HOSTS:
            continue
        found = _findings(config, "rdpsweep", ["T1078", "T1021.001"], Severity.MEDIUM,
                          {f"{_f(best[0], 'param1')} <- {source or '?'}": best},
                          lambda e: f"{_ts(e)} {e.host}", prefix="evt")
        for finding in found:
            finding.affected_hosts = hosts
        out += found
    return out


#: COM objects used to run commands on another host over DCOM.
_LATERAL_CLSIDS = {"{49b2791a-b1ae-4c90-9b8e-e860ba07f889}",  # MMC20.Application
                   "{9ba05972-f6a8-11cf-a442-00a0c90a8f39}",  # ShellWindows
                   "{c08afd90-f2a1-11d1-8455-00a0c91f3880}",  # ShellBrowserWindow
                   "{00024500-0000-0000-c000-000000000046}",  # Excel.Application
                   "{0006f03a-0000-0000-c000-000000000046}"}  # Outlook.Application


@rule
def detect_dcom_remote_launch(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """System 10016 for a *remote* launch / activation: another host tried to
    start a COM object here and was refused. On clean systems these warnings
    are all local. MEDIUM for the objects used for DCOM lateral movement
    (MMC20, ShellWindows, ShellBrowserWindow, Office), LOW for any other."""
    lateral: dict = defaultdict(list)
    other: dict = defaultdict(list)
    for event in events:
        # "Remote" is a localised insertion string ("Uzak" on Turkish Windows).
        if (event.event_id != 10016 or _channel(event) != "system"
                or _f(event, "param2").strip().lower() not in _REMOTE_WORDS):
            continue
        clsid = _f(event, "param4").strip().lower()
        (lateral if clsid in _LATERAL_CLSIDS else other)[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return (f"{_ts(e)} {_f(e, 'param3')} {_f(e, 'param4')} "
                f"{_f(e, 'param6')}\\{_f(e, 'param7')} from {_f(e, 'param9')}")

    return (_findings(config, "dcomremote", ["T1021.003"], Severity.MEDIUM, lateral, describe,
                      prefix="evt")
            + _findings(config, "dcomremote", ["T1021.003"], Severity.LOW, other, describe,
                        prefix="evt"))


@rule
def detect_winrm_session(events: list[TimelineEvent], config: DetectionConfig
                         ) -> list[Finding]:
    """WinRM 169: a user authenticated to this host over WinRM (remote
    PowerShell, winrs). Server Manager's own local WinRM use logs 91 without
    169. LOW: administrators use it; listed so a remote session is not missed."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id == 169 and "winrm" in _channel(event) and _f(event, "username"):
            hits[event.host].append(event)
    return _findings(config, "winrm", ["T1021.006"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'username')} ({_f(e, 'authenticationMechanism')})",
                     prefix="evt")


_SQL_BLOCKED = re.compile(r"xp_cmdshell|ole automation procedures|ad hoc distributed queries|"
                          r"external scripts")


@rule
def detect_sql_blocked_feature(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Application 15281: SQL Server refused a call to a component switched off
    by configuration (``xp_cmdshell``, OLE automation, ad hoc queries). Someone
    tried to run operating-system commands through the database."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 15281 and _channel(event) == "application"
                and _SQL_BLOCKED.search(" ".join(_data_values(event)).lower())):
            hits[event.host].append(event)
    return _findings(config, "sqlblocked", ["T1505.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_excerpt(' '.join(_data_values(e)))}", prefix="evt")



#: Command-line tools whose 4798 / 4799 lookups are a person enumerating
#: accounts (``net user`` / ``net localgroup``, PowerShell, WMIC); Windows'
#: own components and browsers make the same calls silently all day.
_LOOKUP_TOOLS = {"net.exe", "net1.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe",
                 "whoami.exe", "cscript.exe", "wscript.exe", "rundll32.exe"}


@rule
def detect_local_account_lookup(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """4798 / 4799: a local user's group membership or a local group's members
    enumerated by a command-line tool (net, PowerShell, WMIC). LOW: context for
    an intruder's discovery phase, also routine for administrators."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id in (4798, 4799) and _channel(event) == "security"
                and _base(_f(event, "CallerProcessName")) in _LOOKUP_TOOLS):
            hits[event.host].append(event)
    return _findings(config, "localenum", ["T1087.001", "T1069.001"], Severity.LOW, hits,
                     lambda e: (f"{_ts(e)} [{e.event_id}] {_f(e, 'SubjectUserName')} "
                                f"{_f(e, 'CallerProcessName')} -> {_f(e, 'TargetUserName')}"),
                     prefix="evt")


#: Drivers with published kernel read / write flaws loaded to switch off
#: protections ("bring your own vulnerable driver").
_VULNERABLE_DRIVERS = {"rwdrv.sys", "rtcore64.sys", "rtcore32.sys", "gdrv.sys", "dbutil_2_3.sys",
                       "capcom.sys", "iqvw64e.sys", "aswarpot.sys", "mhyprot2.sys",
                       "atillk64.sys", "asrdrv103.sys", "asrdrv104.sys", "asrdrv106.sys",
                       "glckio2.sys", "kprocesshacker.sys", "zamguard64.sys", "ene.sys",
                       "nicm.sys", "nscm.sys", "procexp.sys", "speedfan.sys", "windbg.sys"}


@rule
def detect_vulnerable_driver(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Sysmon 6: a driver with a known kernel read / write flaw was loaded, or
    the pre-Oracle VirtualBox driver (``VBoxDrv.sys`` signed by innotek) that
    Turla Driver Loader uses to switch off driver signature checks. Signed, so
    Windows loads it; then any code it runs is in the kernel."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id != 6 or "sysmon" not in _channel(event):
            continue
        name = _base(_f(event, "ImageLoaded"))
        if name in _VULNERABLE_DRIVERS or (
                name == "vboxdrv.sys" and "innotek" in _f(event, "Signature").lower()):
            hits[event.host].append(event)
    return _findings(config, "vulndrv", ["T1068", "T1562.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'ImageLoaded')} ({_f(e, 'Signature')})",
                     prefix="evt")
