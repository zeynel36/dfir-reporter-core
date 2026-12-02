"""Credential-theft and persistence rules over Sysmon and Security object access.

Built from the gaps of the public EVTX attack corpora (see
``benchmarks/attack_corpus_rate.py``): recordings whose only evidence was a
Sysmon registry / file / thread event, or a Security handle request on LSASS.
Each rule groups per host and is deliberately narrow — the exact registry value,
the exact access right — so ordinary administration does not trigger it:

* **LSASS dump file** (T1003.001) — Sysmon 11: a ``.dmp`` file named after
  LSASS is created. HIGH.
* **LSASS handle with read rights** (T1003.001) — Security 4656 / 4663: a
  process outside the Windows / Program Files folders, or a Windows program
  that never reads it (script host, Task Manager, rundll32), requests read access to
  ``lsass.exe``. HIGH.
* **WDigest clear-text logon enabled** (T1112 / T1003) — Sysmon 13:
  ``UseLogonCredential`` set to 1, which makes Windows keep clear-text
  passwords in memory. HIGH.
* **LSA package added** (T1547.005) — Sysmon 13: the LSA ``Security Packages``,
  ``Authentication Packages`` or ``Notification Packages`` value is changed:
  a DLL loaded into LSASS sees every password. HIGH.
* **DSRM password changed** (T1098) — Security 4794: the domain controller's
  recovery-mode administrator password was set (a known DC backdoor). MEDIUM.
* **Remote thread into another process** (T1055) — Sysmon 8: a process outside
  the system folders starts a thread in another process; into LSASS it is
  HIGH, otherwise MEDIUM.
* **Autostart registry value pointing at a script host or user folder**
  (T1547.001 / T1546.012 / T1547.004) — Sysmon 13 on Run / RunOnce, Winlogon
  Shell / Userinit and IFEO Debugger values. MEDIUM.
* **Defender switched off in the registry** (T1562.001) — Sysmon 13:
  ``DisableAntiSpyware`` / ``DisableRealtimeMonitoring`` (and siblings) set to 1. HIGH.
* **Per-user COM hijack** (T1546.015) — Sysmon 13: a per-user ``CLSID``
  ``InprocServer32`` pointing into ProgramData, Public, Temp, Documents, Downloads
  or Desktop (not the AppData install folders of per-user software), or a
  per-user ``TreatAs`` redirect. MEDIUM.
* **SAM tampering** — Sysmon 12 / 13 on ``HKLM\\SAM``: an account name ending
  in ``$`` (hidden local account, T1136.001 / T1564.002), a user's ``F`` value
  written by a process other than LSASS (RID hijack, T1098), the local
  Administrators membership changed (T1098). HIGH / MEDIUM.
* **Security setting weakened** — Sysmon 13 against an exact table of
  (registry value, weak data): UAC off, PowerShell logging off, an event-log
  channel disabled, Office VBA object model opened, execution policy set to
  Bypass / Unrestricted, firewall off, netsh port proxy, null-session pipes,
  AppInit / netsh helper DLLs, SIP provider DLL outside System32, PowerShell
  ``__PSLockdownPolicy`` removed (Sysmon 12) or changed. MEDIUM.
* **Service binary path pointing at a shell or user folder** (T1543.003 /
  T1569.002) — Sysmon 13 ``ImagePath`` running ``cmd`` / PowerShell / a
  loopback admin share, a user-writable folder (``ProgramData\\Microsoft`` — e.g.
  Defender platform updates — excepted), a driver outside
  ``System32\\drivers``, or a PsExec-style service. MEDIUM.
* **LSASS writes a log file into System32** (T1547.005 / T1003) — Sysmon 11:
  what a memory-resident security package does with captured passwords. HIGH.
* **LSASS / NTDS extension DLL** (T1547.008) — Sysmon 13 ``NTDS\\
  DirectoryServiceExtPt`` set, or Sysmon 7 LSASS loading a DLL from a network
  path or from outside the Windows / Program Files folders. HIGH.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import PAYLOAD_COLUMNS, payload_fields, pget
from .engine import DetectionConfig, rule
from .messages import messages

_SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\program files\\",
                "\\program files (x86)\\", "\\programdata\\microsoft\\windows defender\\")
_LSASS_READ_MASKS = {"0x10", "0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1418",
                     "0x40"}
#: Windows programs that never read LSASS memory: a script host (MiniDump
#: through COM), Task Manager's "Create dump file", rundll32 comsvcs MiniDump.
_LSASS_LOLBINS = {"cscript.exe", "wscript.exe", "powershell.exe", "pwsh.exe", "taskmgr.exe",
                  "rundll32.exe", "mshta.exe", "regsvr32.exe", "cmd.exe", "msbuild.exe",
                  "installutil.exe", "wmic.exe"}
#: Windows binaries that never start threads in other processes on clean
#: systems (only csrss, winlogon and Defender do): their doing so is injection.
_INJECT_LOLBINS = {"powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe", "mshta.exe",
                   "rundll32.exe", "regsvr32.exe", "cmd.exe", "w3wp.exe", "msbuild.exe",
                   "installutil.exe", "regasm.exe", "regsvcs.exe", "notepad.exe"}
#: Password managers: their memory holds the unlocked vault.
_PASSWORD_VAULTS = {"keepass.exe", "keepassxc.exe", "1password.exe", "bitwarden.exe",
                    "lastpass.exe", "dashlane.exe", "teamviewer.exe"}
_HINT_LSA = ("lsa",)
_LSA_PACKAGES = re.compile(r"\\control\\lsa\\(osconfig\\)?(security|authentication|notification)"
                           r" packages$")
_AUTOSTART = re.compile(
    r"\\currentversion\\(run|runonce|runonceex|runservices)\\|"
    r"\\currentversion\\winlogon\\(shell|userinit)$|"
    r"\\image file execution options\\[^\\]+\\debugger$|"
    r"\\silentprocessexit\\[^\\]+\\monitorprocess$|"
    r"\\explorer\\(user )?shell folders\\(common )?startup$")
_SUSPICIOUS_TARGET = re.compile(
    r"\\users\\|\\appdata\\|\\temp\\|\\programdata\\|\\public\\|"
    r"\\windows\\tasks\\|"
    r"\b(powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript)(\.exe)?\b|https?://")
#: Installer bookkeeping seen on clean systems: a WiX bundle resuming from its
#: package cache, and a RunOnce cmd that only deletes a leftover file / folder.
_INSTALLER_RUNONCE = re.compile(
    r"^\"?[a-z]:\\(programdata|users\\[^\\]+\\appdata\\local)\\package cache\\\{[0-9a-f-]+\}"
    r"\\[^\\]+\.exe\"?\s+/burn\.runonce$|"
    r"^\"?[a-z]:\\windows\\system32\\cmd(\.exe)?\"?\s+/q\s+/c\s+(del|rmdir|rd)\s")
_DEFENDER_OFF = re.compile(r"\\windows defender\\(real-time protection\\)?"
                           r"(disableantispyware|disableantivirus|disablerealtimemonitoring|"
                           r"disablebehaviormonitoring|disableioavprotection)$")


def _channel(event: TimelineEvent) -> str:
    return str(event.raw.get("Channel") or "").lower()


def _sysmon(event: TimelineEvent, event_id: int) -> bool:
    return event.event_id == event_id and "sysmon" in _channel(event)


#: Pre-check keywords of the registry rules (see :func:`_mentions`).
_HINT_WDIGEST = ("wdigest",)
_HINT_AUTOSTART = ("currentversion", "shell folders", "silentprocessexit")
_HINT_DEFENDER = ("defender",)
_HINT_CLSID = ("clsid",)
_HINT_DSEXT = ("directoryserviceextpt",)


#: (raw row, its payload text lower-cased) of the last event pre-checked.
_LAST_TEXT: tuple[dict | None, str] = (None, "")


def _mentions(event: TimelineEvent, words: tuple[str, ...]) -> bool:
    """Cheap pre-check on the raw payload text before its JSON is parsed: a
    registry rule only looks at events that name one of its keys at all
    (plain substring tests — a case-insensitive regex over the payload costs
    more than the parse it saves)."""
    global _LAST_TEXT
    raw, text = _LAST_TEXT
    if raw is not event.raw:
        raw = event.raw
        payload = raw.get("Payload")
        text = (payload if isinstance(payload, str) else " ".join(
            str(raw.get(c) or "") for c in PAYLOAD_COLUMNS)).lower()
        _LAST_TEXT = (raw, text)
    return any(word in text for word in words)


def _system_image(path: str) -> bool:
    path = path.lower().replace("/", "\\")
    return any(d in path for d in _SYSTEM_DIRS)


def _image_name(path: str) -> str:
    return path.lower().replace("/", "\\").rsplit("\\", 1)[-1]


def _dword_is_one(details: str) -> bool:
    """Sysmon writes DWORD data as ``DWORD (0x00000001)``."""
    return bool(re.search(r"0x0*1\)?$|^1$", details.strip().lower()))


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _when(event: TimelineEvent) -> datetime:
    """When Sysmon saw it happen (UtcTime), which can be seconds before the
    event was written; the event time when UtcTime is missing."""
    try:
        return datetime.fromisoformat(_f(event, "UtcTime")[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return event.timestamp


def _findings(config: DetectionConfig, key: str, technique: list[str], severity: Severity,
              hits: dict, describe, prefix: str = "sysmon") -> list[Finding]:
    """One finding per host from ``hits`` (host -> events); texts come from the
    ``<prefix>_<key>_title/desc/reco`` messages."""
    m = messages(config.lang)
    out = []
    for host, items in hits.items():
        items = sorted(items)
        lines = [describe(e) for e in items[:8]]
        out.append(Finding(
            title=m[f"{prefix}_{key}_title"].format(host=host or m["unknown_host"]),
            severity=severity,
            description=m[f"{prefix}_{key}_desc"].format(
                n=len(items), first=_ts(items[0]), last=_ts(items[-1]), lines="; ".join(lines)),
            mitre_techniques=list(technique), affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m[f"{prefix}_{key}_reco"]))
    return out


#: (raw row, its parsed fields) of the last event read. A rule reads several
#: fields of one event in a row; parsing its JSON payload once instead of per
#: field halves these rules' cost. One tuple, swapped atomically (thread-safe).
_LAST_FIELDS: tuple[dict | None, dict] = (None, {})


def _f(event: TimelineEvent, *names: str) -> str:
    global _LAST_FIELDS
    raw, fields = _LAST_FIELDS
    if raw is not event.raw:
        fields = payload_fields(event.raw)
        _LAST_FIELDS = (event.raw, fields)
    return pget(fields, *names) or ""


@rule
def detect_lsass_dump_file(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """Sysmon 11: a ``.dmp`` file named after LSASS is written."""
    hits: dict = defaultdict(list)
    for event in events:
        if _sysmon(event, 11):
            name = _f(event, "TargetFilename").lower().replace("/", "\\").rsplit("\\", 1)[-1]
            if "lsass" in name and name.endswith(".dmp"):
                hits[event.host].append(event)
    return _findings(config, "lsassdump", ["T1003.001"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} -> {_f(e, 'TargetFilename')}")


@rule
def detect_lsass_handle_request(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """Security 4656 / 4663: a non-system process asks for read access to LSASS."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id not in (4656, 4663) or _channel(event) != "security":
            continue
        obj = _f(event, "ObjectName").lower()
        process = _f(event, "ProcessName")
        mask = _f(event, "AccessMask").lower()
        if (obj.endswith("\\lsass.exe") and mask in _LSASS_READ_MASKS and process and (
                not _system_image(process) or _image_name(process) in _LSASS_LOLBINS)):
            hits[event.host].append(event)
    return _findings(config, "lsassobj", ["T1003.001"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'ProcessName')} {_f(e, 'AccessMask')}")


@rule
def detect_wdigest_enabled(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """Sysmon 13: WDigest ``UseLogonCredential`` set to 1."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_sysmon(event, 13) and _mentions(event, _HINT_WDIGEST)
                and _f(event, "TargetObject").lower().endswith("\\wdigest\\uselogoncredential")
                and _dword_is_one(_f(event, "Details"))):
            hits[event.host].append(event)
    return _findings(config, "wdigest", ["T1112", "T1003"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')}")


@rule
def detect_lsa_package_added(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Sysmon 13: an LSA security / authentication / notification package value changed."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_sysmon(event, 13) and _mentions(event, _HINT_LSA)
                and _LSA_PACKAGES.search(_f(event, "TargetObject").lower())):
            hits[event.host].append(event)
    return _findings(config, "lsapkg", ["T1547.005"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'TargetObject')} = {_f(e, 'Details')}")


@rule
def detect_dsrm_password_change(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """Security 4794: the DSRM administrator password was set."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id == 4794 and _channel(event) == "security":
            hits[event.host].append(event)
    return _findings(config, "dsrm", ["T1098"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'SubjectUserName') or e.user or '?'}")


@rule
def detect_remote_thread(events: list[TimelineEvent], config: DetectionConfig
                         ) -> list[Finding]:
    """Sysmon 8: a non-system process — or a Windows shell / script host /
    proxy binary, which never does this on clean systems — starts a thread
    inside another process. HIGH when the target holds secrets (LSASS, a
    password manager: KeeThief / KeeFarce) or the source is such a Windows
    binary (PowerShell's unmanaged injection)."""
    lsass: dict = defaultdict(list)
    vault: dict = defaultdict(list)
    high: dict = defaultdict(list)
    other: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 8):
            continue
        source, target = _f(event, "SourceImage"), _f(event, "TargetImage")
        lolbin = _image_name(source) in _INJECT_LOLBINS
        if (not source or source.startswith("<") or (_system_image(source) and not lolbin)
                or source.lower() == target.lower()):
            continue   # "<unknown process>": the source had already exited
        name = _image_name(target)
        bucket = (lsass if name == "lsass.exe" else vault if name in _PASSWORD_VAULTS
                  else high if lolbin else other)
        bucket[event.host].append(event)
    describe = lambda e: f"{_ts(e)} {_f(e, 'SourceImage')} -> {_f(e, 'TargetImage')}"  # noqa: E731
    return (_findings(config, "inject", ["T1055", "T1003.001"], Severity.HIGH, lsass, describe)
            + _findings(config, "inject", ["T1055", "T1555.005"], Severity.HIGH, vault, describe)
            + _findings(config, "inject", ["T1055"], Severity.HIGH, high, describe)
            + _findings(config, "inject", ["T1055"], Severity.MEDIUM, other, describe))


@rule
def detect_autostart_registry(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """Sysmon 13: Run / Winlogon / IFEO Debugger / SilentProcessExit value pointing
    at a script host, a URL or a user-writable folder, or the Startup folder moved."""
    hits: dict = defaultdict(list)
    techniques: dict = defaultdict(set)   # per host: one host's IFEO is not another's Run key
    for event in events:
        if not _sysmon(event, 13) or not _mentions(event, _HINT_AUTOSTART):
            continue
        key = _f(event, "TargetObject").lower()
        match = _AUTOSTART.search(key)
        if not match:
            continue
        details = _f(event, "Details").lower()
        if "shell folders" in key:
            # Only a Startup folder moved away from its default location.
            if details and "\\start menu\\programs\\startup" not in details:
                hits[event.host].append(event)
                techniques[event.host].add("T1547.001")
        elif _INSTALLER_RUNONCE.search(details):
            continue
        elif ("debugger" in key or "winlogon" in key or "silentprocessexit" in key
              or _SUSPICIOUS_TARGET.search(details)):
            hits[event.host].append(event)
            techniques[event.host].add(
                "T1546.012" if ("debugger" in key or "silentprocessexit" in key)
                else "T1547.004" if "winlogon" in key else "T1547.001")
    out: list[Finding] = []
    for host, items in hits.items():
        out += _findings(config, "autorun", sorted(techniques[host]) or ["T1547.001"],
                         Severity.MEDIUM, {host: items},
                         lambda e: f"{_ts(e)} {_f(e, 'TargetObject')} = {_f(e, 'Details')}")
    return out


@rule
def detect_defender_disabled_registry(events: list[TimelineEvent], config: DetectionConfig
                                      ) -> list[Finding]:
    """Sysmon 13: a Defender protection switch set to 1 (off)."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_sysmon(event, 13) and _mentions(event, _HINT_DEFENDER)
                and _DEFENDER_OFF.search(_f(event, "TargetObject").lower())
                and _dword_is_one(_f(event, "Details"))):
            hits[event.host].append(event)
    return _findings(config, "defoff", ["T1562.001"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} {_f(e, 'TargetObject')}")


_COM_SERVER = re.compile(r"(_classes|\\software\\classes)\\clsid\\\{[0-9a-f-]+\}\\"
                         r"inprocserver32\\(\(default\)|\{default\})$")
_COM_TREATAS = re.compile(r"(_classes|\\software\\classes)\\clsid\\\{[0-9a-f-]+\}\\treatas\\")
#: Folders a per-user COM DLL has no business in. Per-user installs (OneDrive,
#: Teams, browser updaters) register their servers under AppData\\Local\\<vendor>,
#: which is deliberately not listed; AppData\\Local\\Temp is.
_COM_BAD_DIRS = ("\\programdata\\", "\\users\\public\\", "\\temp\\", "\\documents\\",
                 "\\downloads\\", "\\desktop\\")
_COM_ALLOWED = ("\\programdata\\microsoft\\",)


def _hkcu(key: str) -> bool:
    return key.startswith(("hku\\", "hkcu\\", "hkey_users\\", "hkey_current_user\\"))


@rule
def detect_com_hijack(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Sysmon 13: a per-user in-process COM server in ProgramData, Public, Temp,
    Documents, Downloads or Desktop, or a per-user ``TreatAs`` redirect."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 13) or not _mentions(event, _HINT_CLSID):
            continue
        key = _f(event, "TargetObject").lower()
        if not _hkcu(key):
            continue
        details = _f(event, "Details").lower().replace("/", "\\")
        if _COM_TREATAS.search(key) or (
                _COM_SERVER.search(key) and any(d in details for d in _COM_BAD_DIRS)
                and not any(a in details for a in _COM_ALLOWED)):
            hits[event.host].append(event)
    return _findings(config, "comhijack", ["T1546.015"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')}: {_f(e, 'TargetObject')} = "
                               f"{_f(e, 'Details')}")


_HINT_SAM = ("sam",)
_SAM_HIDDEN = re.compile(r"^hklm\\sam\\sam\\domains\\account\\users\\names\\[^\\]*\$(\\|$)")
_SAM_F = re.compile(r"^hklm\\sam\\sam\\domains\\account\\users\\[0-9a-f]{8}\\f$")
_SAM_ADMINS = re.compile(r"^hklm\\sam\\sam\\domains\\builtin\\aliases\\00000220\\c$")


@rule
def detect_sam_tampering(events: list[TimelineEvent], config: DetectionConfig
                         ) -> list[Finding]:
    """Sysmon 12 / 13 under ``HKLM\\SAM``: hidden ``$`` account, RID hijack,
    Administrators membership change."""
    hidden: dict = defaultdict(list)
    rid: dict = defaultdict(list)
    admins: dict = defaultdict(list)
    # lsass creating the SAM root key (HKLM\SAM\SAM) writes the whole tree at
    # once: the database being initialised, not a membership change.
    inits: dict = defaultdict(list)
    for event in events:
        if not (_sysmon(event, 12) or _sysmon(event, 13)) or not _mentions(event, _HINT_SAM):
            continue
        key = _f(event, "TargetObject").lower()
        image = _f(event, "Image").lower()
        if key == "hklm\\sam\\sam" and image.endswith("\\lsass.exe") and _sysmon(event, 12):
            inits[event.host].append(_when(event))
        elif _SAM_HIDDEN.search(key):
            if _sysmon(event, 13) or "createkey" in _f(event, "EventType").lower():
                hidden[event.host].append(event)
        elif _sysmon(event, 13) and _SAM_F.search(key) and not image.endswith("\\lsass.exe"):
            rid[event.host].append(event)
        elif _sysmon(event, 13) and _SAM_ADMINS.search(key):
            admins[event.host].append(event)
    for host, writes in list(admins.items()):
        admins[host] = [e for e in writes if not (
            _f(e, "Image").lower().endswith("\\lsass.exe")
            and any(abs((_when(e) - t).total_seconds()) <= 1 for t in inits[host]))]
        if not admins[host]:
            del admins[host]
    describe =lambda e: f"{_ts(e)} {_f(e, 'Image')}: {_f(e, 'TargetObject')}"  # noqa: E731
    return (_findings(config, "samhidden", ["T1136.001", "T1564.002"], Severity.HIGH, hidden,
                      describe)
            + _findings(config, "samrid", ["T1098"], Severity.HIGH, rid, describe)
            + _findings(config, "samadmins", ["T1098"], Severity.MEDIUM, admins, describe))


def _is_zero(details: str) -> bool:
    return bool(re.search(r"0x0+\)?$|^0$", details.strip().lower()))


def _not_empty(details: str) -> bool:
    return details.strip().lower() not in ("", "(empty)", "-")


def _outside_system32(details: str) -> bool:
    d = details.lower().replace("/", "\\")
    return _not_empty(d) and "\\" in d and not any(
        s in d for s in ("\\windows\\system32\\", "\\windows\\syswow64\\", "%systemroot%",
                         "%windir%"))


#: (registry key regex, data predicate, techniques) — the data that makes the
#: value a weakening, not the value merely being written.
_WEAKENED = [
    (re.compile(r"\\policies\\system\\(enablelua|consentpromptbehavioradmin)$"), _is_zero,
     ["T1548.002", "T1562.001"]),
    (re.compile(r"\\powershell\\(scriptblocklogging\\enablescriptblocklogging|"
                r"modulelogging\\enablemodulelogging|transcription\\enabletranscripting)$"),
     _is_zero, ["T1562.002"]),
    # Only channels an investigation relies on: installers (e.g. Office) switch
    # their own channels off routinely.
    (re.compile(r"\\winevt\\channels\\[^\\]*(sysmon|powershell|taskscheduler|terminalservices|"
                r"remotedesktop|wmi-activity|windows defender|bits-client|dns-client|firewall|"
                r"codeintegrity|applocker|smbserver|smbclient|ntlm|lsa|kerberos|winrm|"
                r"printservice|capi2|security|bitlocker|shell-core)[^\\]*\\enabled$"),
     _is_zero, ["T1562.002"]),
    (re.compile(r"\\microsoft\\office\\[^\\]+\\[^\\]+\\security\\(accessvbom|vbawarnings)$"),
     _dword_is_one, ["T1112"]),
    (re.compile(r"\\shellids\\microsoft\.powershell\\executionpolicy$"),
     lambda d: d.strip().lower() in ("bypass", "unrestricted"), ["T1112"]),
    (re.compile(r"\\firewallpolicy\\[^\\]+profile\\enablefirewall$"), _is_zero, ["T1562.004"]),
    (re.compile(r"\\services\\portproxy\\v4tov[46]\\tcp\\"), _not_empty, ["T1090"]),
    (re.compile(r"\\lanmanserver\\parameters\\nullsessionpipes$"), _not_empty,
     ["T1021.002", "T1112"]),
    (re.compile(r"\\windows nt\\currentversion\\windows\\appinit_dlls$"), _not_empty,
     ["T1546.010"]),
    (re.compile(r"^hklm\\software\\(wow6432node\\)?microsoft\\netsh\\"), _not_empty,
     ["T1546.007"]),
    (re.compile(r"\\cryptography\\oid\\encodingtype \d\\cryptsip[^\\]+\\\{[^\\]+\}\\dll$"),
     _outside_system32, ["T1553.003"]),
    (re.compile(r"\\services\\termservice\\parameters\\servicedll$"),
     lambda d: "termsrv.dll" not in d.lower(), ["T1112"]),
]


#: PowerShell Constrained Language Mode switch: removing it (or any value but 4)
#: lifts the lockdown.
_HINT_WEAKENED = ("policies", "powershell", "winevt", "office", "shellids", "firewallpolicy",
                  "portproxy", "lanmanserver", "appinit", "netsh", "cryptsip", "termservice",
                  "lockdown")
_PS_LOCKDOWN = re.compile(r"\\session manager\\environment\\__pslockdownpolicy$")


@rule
def detect_weakened_settings(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Sysmon 13: an exact security-relevant value set to its weak data; Sysmon
    12 / 13: the PowerShell ``__PSLockdownPolicy`` removed or changed."""
    hits: dict = defaultdict(list)
    techniques: dict = defaultdict(set)
    for event in events:
        if (not (_sysmon(event, 13) or _sysmon(event, 12))
                or not _mentions(event, _HINT_WEAKENED)):
            continue
        key = _f(event, "TargetObject").lower()
        if _PS_LOCKDOWN.search(key) and (
                (_sysmon(event, 12) and "deletevalue" in _f(event, "EventType").lower())
                or (_sysmon(event, 13) and _f(event, "Details").strip() not in (
                    "DWORD (0x00000004)", "4"))):
            hits[event.host].append(event)
            techniques[event.host].add("T1562.001")
            continue
        if not _sysmon(event, 13):
            continue
        details = _f(event, "Details")
        if _f(event, "Image").lower().endswith("\\lsass.exe"):
            continue   # LSASS itself sets e.g. NullSessionPipes when a DC is promoted
        for rx, weak, tech in _WEAKENED:
            if rx.search(key) and weak(details):
                hits[event.host].append(event)
                techniques[event.host].update(tech)
                break
    out: list[Finding] = []
    for host, items in hits.items():
        out += _findings(config, "weaken", sorted(techniques[host]), Severity.MEDIUM,
                         {host: items},
                         lambda e: f"{_ts(e)} {_f(e, 'Image')}: {_f(e, 'TargetObject')} = "
                                   f"{_f(e, 'Details')[:80]}")
    return out


_HINT_IMAGEPATH = ("imagepath",)
_SERVICE_IMAGEPATH = re.compile(r"\\services\\[^\\]+\\imagepath$")
#: Checked on the whole ImagePath (shell, loopback share).
_SERVICE_SHELL = re.compile(
    r"%comspec%|\bcmd(\.exe)?\"?\s+/[bcqk]|\bpowershell|\bpwsh|\bmshta|\brundll32|"
    r"\\\\127\.0\.0\.1\\")
#: Checked on the program path only: an argument such as Zoom's
#: ``-user_path "C:\\Users\\…"`` is not where the service runs from.
_SERVICE_USER_DIR = re.compile(
    r"\\users\\|\\appdata\\|\\temp\\|\\programdata\\(?!microsoft\\)|\\public\\")
_SERVICE_PSEXEC = re.compile(r"psexesvc|paexec|remcom|csexec")


def _program_path(image_path: str) -> str:
    """The executable part of a service ImagePath (quoted, or up to ``.exe``/``.sys``)."""
    text = image_path.strip()
    if text.startswith('"'):
        return text[1:].split('"', 1)[0]
    match = re.match(r"(.+?\.(exe|sys|dll|bat|cmd|ps1))\b", text)
    return match.group(1) if match else text.split(" ", 1)[0]


@rule
def detect_service_imagepath(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """Sysmon 13: a service ``ImagePath`` running a shell, a user-folder binary,
    a driver outside ``System32\\drivers`` or a PsExec-style service."""
    shell: dict = defaultdict(list)
    psexec: dict = defaultdict(list)
    for event in events:
        if (not _sysmon(event, 13) or not _mentions(event, _HINT_IMAGEPATH)
                or not _SERVICE_IMAGEPATH.search(
                _f(event, "TargetObject").lower())):
            continue
        details = _f(event, "Details").lower().replace("/", "\\")
        program = _program_path(details)
        if _SERVICE_PSEXEC.search(details):
            psexec[event.host].append(event)
        elif _SERVICE_SHELL.search(details) or _SERVICE_USER_DIR.search(program) or (
                program.endswith(".sys") and "\\" in program
                and not re.search(r"(^|\\)(system32|syswow64)\\drivers\\", program)
                and "\\programdata\\microsoft\\windows defender\\" not in program):
            shell[event.host].append(event)
    describe = lambda e: f"{_ts(e)} {_f(e, 'TargetObject')} = {_f(e, 'Details')[:160]}"  # noqa: E731
    return (_findings(config, "svcpath", ["T1543.003"], Severity.MEDIUM, shell, describe)
            + _findings(config, "svcpath", ["T1569.002", "T1021.002"], Severity.MEDIUM, psexec,
                        describe))


@rule
def detect_lsass_extension(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """Sysmon 13 ``NTDS\\DirectoryServiceExtPt`` set, or Sysmon 7 LSASS loading a
    DLL from a network path or from outside the Windows / Program Files folders."""
    hits: dict = defaultdict(list)
    for event in events:
        if _sysmon(event, 13):
            if (_mentions(event, _HINT_DSEXT) and _f(event, "TargetObject").lower().endswith(
                    "\\ntds\\directoryserviceextpt")
                    and _outside_system32(_f(event, "Details"))):   # not DC promotion's ntdsa.dll
                hits[event.host].append(event)
        elif _sysmon(event, 7) and _f(event, "Image").lower().endswith("\\lsass.exe"):
            dll = _f(event, "ImageLoaded").lower().replace("/", "\\")
            if dll and (dll.startswith("\\\\") or not (
                    "\\windows\\" in dll or "\\program files" in dll)):
                hits[event.host].append(event)
    return _findings(config, "lsaext", ["T1547.008"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')}: "
                               f"{_f(e, 'ImageLoaded') or _f(e, 'Details')}")



_SYSTEM32_LOG = re.compile(r"\\windows\\system32\\[^\\]+\.(log|txt)$")


@rule
def detect_lsass_writes_log(events: list[TimelineEvent], config: DetectionConfig
                            ) -> list[Finding]:
    """Sysmon 11: LSASS itself writes a .log / .txt file directly in System32 —
    what a malicious security package (e.g. a memory SSP) does with captured
    passwords."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_sysmon(event, 11) and _f(event, "Image").lower().endswith("\\lsass.exe")
                and _SYSTEM32_LOG.search(_f(event, "TargetFilename").lower())):
            hits[event.host].append(event)
    return _findings(config, "lsasslog", ["T1547.005", "T1003"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} -> {_f(e, 'TargetFilename')}")
