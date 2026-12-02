"""Behaviour signals from Sysmon and the Security log that no single command
line shows. Built from the misses of the public EVTX attack corpora
(``benchmarks/attack_corpus_rate.py``) and checked against clean systems
(``benchmarks/benign_baseline_rate.py``); each keys on one narrow trait:

* **Access from injected code** (T1055) — Sysmon 10 whose ``CallTrace`` STARTS
  in memory no module backs (``UNKNOWN(…)`` as the first frame: a call that skips
  ntdll), by a program outside the Windows and Program Files folders. JIT
  runtimes show UNKNOWN frames deeper in a trace that starts in ntdll and do not
  count. MEDIUM; HIGH into LSASS.
* **Program run from a shadow copy** (T1564, T1006) — Sysmon 1 / 4688 whose
  image is inside ``HarddiskVolumeShadowCopy``, or a ``wmic process call
  create`` / ``schtasks /tr`` that launches one: a planted binary hidden in a
  snapshot. HIGH.
* **cmstp with an INF / INI** (T1218.003) — the connection-manager installer
  fed a profile file: a UAC bypass and proxy-execution trick. MEDIUM.
* **Shell from an elevating COM object** (T1548.002) — a process started by
  ``dllhost.exe /Processid:`` of CMSTPLUA or ColorDataProxy, the
  auto-elevating COM classes UAC bypasses use. HIGH.
* **RDP over a loopback tunnel** (T1572, T1021.001) — Sysmon 3 to port 3389 of a
  127.x / ::1 address by a program other than the RDP service (plink, chisel,
  ngrok …). HIGH.
* **Script host on a shell port** (T1059, T1571) — PowerShell, cmd or a script
  host connecting from / to a classic reverse / bind shell port. MEDIUM.
* **WMI permanent subscription** (T1546.003) — Sysmon 19 / 20 / 21 filter,
  consumer or binding created (Windows' own ``SCM Event Log Consumer`` /
  ``BVTConsumer`` skipped). MEDIUM.
* **Remote service / task control pipe** (T1021.002, T1569.002 / T1053.005) —
  5145 to the ``svcctl`` or ``atsvc`` pipe from another machine: how PsExec,
  smbexec and atexec start code remotely. MEDIUM.
* **rundll32 on a user-folder DLL / .cpl** (T1218.011 / T1218.002) — the DLL or
  Control Panel item rundll32 loads lives in ProgramData, Temp, Downloads,
  Public or a profile. MEDIUM.
* **Dropped program started by a script / Office** (T1204.002, T1105) — an .exe
  in a temp or user folder whose parent is PowerShell, a script host or an
  Office application. MEDIUM.
* **Evidence files deleted** (T1070.004) — from the $UsnJrnl change journal: at
  least 20 Prefetch files deleted within 10 minutes, or an event log file deleted
  from ``winevt\\Logs``. MEDIUM.
* **Bulk access to an admin share** (T1039) — at least
  ``share_bulk_min_files`` distinct 5145 paths on ``C$`` / ``ADMIN$`` from one
  address within 10 minutes: remote collection or copying. MEDIUM.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from ipaddress import ip_address

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from .privesc import _base, _norm, _process
from .sysmon import _channel, _f, _findings, _mentions, _sysmon, _ts

_TRUSTED = ("\\windows\\", "\\program files\\", "\\program files (x86)\\",
            "\\programdata\\microsoft\\windows defender\\")
_SHADOW = "harddiskvolumeshadowcopy"
_SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                 "mshta.exe", "rundll32.exe", "regsvr32.exe"}
#: Ports reverse / bind shells default to (Metasploit, netcat / powercat, Empire …).
_SHELL_PORTS = {"4444", "4445", "1337", "31337", "6666", "6667", "7777", "8888", "9001",
                "9999", "5555", "1234", "12345"}
#: Auto-elevating COM classes abused for UAC bypass (CMSTPLUA, ColorDataProxy).
_ELEVATED_COM = ("{3e5fc7f9-9a51-4367-9063-a120244fbec7}", "{d2e7041b-2927-42fb-8e9f-7ce93b6dc937}")
_DEFAULT_WMI = ("scm event log consumer", "bvtconsumer", "bvtfilter",
                "scm event log filter")
_REMOTE_PIPES = {"svcctl": ["T1021.002", "T1569.002"], "atsvc": ["T1021.002", "T1053.005"]}
_CMSTP = re.compile(r"\bcmstp(\.exe)?\"?\s[^|]*/(au|s|ni)\b[^|]*\.(inf|ini)\b")


def _outside_trusted(path: str) -> bool:
    path = _norm(path)
    return bool(path) and not any(t in path for t in _TRUSTED)


@rule
def detect_injected_code_access(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """Sysmon 10 from code no module backs (CallTrace ``UNKNOWN(``)."""
    lsass: dict = defaultdict(list)
    other: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 10) or not _mentions(event, ("unknown(",)):
            continue
        # The FIRST frame: a call made straight from unbacked memory, not through
        # ntdll. JIT runtimes (Java, .NET) show UNKNOWN frames too, but deeper in
        # a trace that starts in ntdll.
        if not _f(event, "CallTrace").lower().startswith("unknown("):
            continue
        source = _f(event, "SourceImage")
        if not _outside_trusted(source):
            continue
        target = _f(event, "TargetImage").lower()
        (lsass if target.endswith("\\lsass.exe") else other)[event.host].append(event)
    describe = lambda e: (f"{_ts(e)} {_f(e, 'SourceImage')} -> {_f(e, 'TargetImage')} "  # noqa: E731
                          f"{_f(e, 'GrantedAccess')}")
    return (_findings(config, "unbacked", ["T1055", "T1003.001"], Severity.HIGH, lsass,
                      describe, prefix="bhv")
            + _findings(config, "unbacked", ["T1055"], Severity.MEDIUM, other, describe,
                        prefix="bhv"))


@rule
def detect_shadow_copy_execution(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """A program started from inside a volume shadow copy."""
    hits: dict = defaultdict(list)
    for event in events:
        proc = _process(event)
        if not proc:
            continue
        image, _parent, cmd, _ = proc
        if _SHADOW in image or (_SHADOW in cmd and re.search(
                r"process\s+call\s+create|/tr\s|\bstart\b", cmd)):
            hits[event.host].append(event)
    return _findings(config, "vssexec", ["T1564", "T1006"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {(_process(e) or ('', '', '', ''))[2][:160]}",
                     prefix="bhv")


@rule
def detect_cmstp_profile(events: list[TimelineEvent], config: DetectionConfig
                         ) -> list[Finding]:
    """cmstp.exe given an INF / INI profile."""
    hits: dict = defaultdict(list)
    for event in events:
        proc = _process(event)
        if proc and _base(proc[0]) == "cmstp.exe" and _CMSTP.search(proc[2]):
            hits[event.host].append(event)
    return _findings(config, "cmstp", ["T1218.003", "T1548.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_process(e)[2][:160]}", prefix="bhv")


@rule
def detect_elevated_com_child(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """A process launched by an auto-elevating COM class used in UAC bypasses."""
    hits: dict = defaultdict(list)
    for event in events:
        proc = _process(event)
        if not proc or _base(proc[1]) != "dllhost.exe":
            continue
        parent_cmd = proc[3]
        if any(clsid in parent_cmd for clsid in _ELEVATED_COM) and _base(proc[0]) != "dllhost.exe":
            hits[event.host].append(event)
    return _findings(config, "elevcom", ["T1548.002"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_process(e)[3][:90]} -> {_process(e)[0]}",
                     prefix="bhv")


def _loopback(address: str) -> bool:
    try:
        return ip_address(address.strip()).is_loopback
    except ValueError:
        return False


@rule
def detect_loopback_rdp(events: list[TimelineEvent], config: DetectionConfig
                        ) -> list[Finding]:
    """Sysmon 3: RDP (3389) to a loopback address by a non-RDP-service program."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 3) or not _mentions(event, ("3389",)):
            continue
        if (_f(event, "DestinationPort").strip() == "3389"
                and _loopback(_f(event, "DestinationIp"))
                and _base(_f(event, "Image")) not in {"svchost.exe", "mstsc.exe"}):
            hits[event.host].append(event)
    return _findings(config, "rdptun", ["T1572", "T1021.001"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} {_f(e, 'SourceIp')} -> "
                               f"{_f(e, 'DestinationIp')}:3389", prefix="bhv")


@rule
def detect_script_host_shell_port(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """Sysmon 3: a shell / script host on a classic reverse or bind shell port."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 3):
            continue
        if _base(_f(event, "Image")) not in _SCRIPT_HOSTS:
            continue
        ports = {_f(event, "SourcePort").strip(), _f(event, "DestinationPort").strip()}
        if ports & _SHELL_PORTS:
            hits[event.host].append(event)
    return _findings(config, "shellport", ["T1059", "T1571"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} {_f(e, 'SourceIp')}:"
                               f"{_f(e, 'SourcePort')} -> {_f(e, 'DestinationIp')}:"
                               f"{_f(e, 'DestinationPort')}", prefix="bhv")


@rule
def detect_wmi_subscription_sysmon(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """Sysmon 19 / 20 / 21: a WMI filter, consumer or binding created / changed."""
    hits: dict = defaultdict(list)
    for event in events:
        if event.event_id not in (19, 20, 21) or "sysmon" not in _channel(event):
            continue
        name = " ".join(_f(event, n) for n in ("Name", "Consumer", "Filter")).lower()
        if any(d in name for d in _DEFAULT_WMI):
            continue
        hits[event.host].append(event)
    return _findings(config, "wmisub", ["T1546.003"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} [{e.event_id}] {_f(e, 'Operation')} "
                               f"{(_f(e, 'Name') or _f(e, 'Consumer'))[:80]} "
                               f"{_f(e, 'Destination')[:80]}".rstrip(), prefix="bhv")


def _remote_address(event: TimelineEvent) -> str | None:
    address = _f(event, "IpAddress").strip()
    if not address or address in ("-", "::1") or _loopback(address):
        return None
    return address


@rule
def detect_remote_control_pipe(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """5145: the svcctl / atsvc pipe opened from another machine."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.event_id != 5145 or _channel(event) != "security":
            continue
        pipe = _f(event, "RelativeTargetName").strip().lower()
        if pipe in _REMOTE_PIPES and "ipc$" in _f(event, "ShareName").lower() and (
                _remote_address(event)):
            groups[(pipe, event.host)].append(event)
    out: list[Finding] = []
    for (pipe, host), items in groups.items():
        out += _findings(config, "rpipe", _REMOTE_PIPES[pipe], Severity.MEDIUM, {host: items},
                         lambda e: f"{_ts(e)} {_f(e, 'SubjectUserName')} <- "
                                   f"{_f(e, 'IpAddress')} \\pipe\\{_f(e, 'RelativeTargetName')}",
                         prefix="bhv")
    return out


@rule
def detect_bulk_admin_share_access(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """5145: many distinct paths on C$ / ADMIN$ from one address in 10 minutes."""
    window = timedelta(minutes=10)
    by_source: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.event_id != 5145 or _channel(event) != "security":
            continue
        share = _f(event, "ShareName").lower()
        if share.endswith(("\\c$", "\\admin$")) and (address := _remote_address(event)):
            by_source[(event.host, address)].append(event)
    hits: dict = defaultdict(list)
    for (host, _address), items in by_source.items():
        items.sort()
        start, best = 0, []
        for end in range(len(items)):
            while items[end].timestamp - items[start].timestamp > window:
                start += 1
            paths = {_f(e, "RelativeTargetName").lower() for e in items[start:end + 1]}
            if len(paths) >= config.share_bulk_min_files and end - start + 1 > len(best):
                best = items[start:end + 1]
        if best:
            hits[host] += best
    return _findings(config, "bulkshare", ["T1039", "T1021.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'SubjectUserName')} <- {_f(e, 'IpAddress')} "
                               f"{_f(e, 'ShareName')}\\{_f(e, 'RelativeTargetName')[:80]}",
                     prefix="bhv")


#: User-writable folders, long and 8.3 forms (``c:\\progra~3`` is ProgramData).
_USER_WRITABLE = re.compile(
    r"\\users\\|\\appdata\\|\\temp\\|\\downloads\\|\\public\\|"
    r"\\programdata\\(?!microsoft\\)|[a-z]:\\progra~3\\|[a-z]:\\perflogs\\")
_RUNDLL_TARGET = re.compile(r"[\"\s,]([a-z]:\\[^\",]+?\.(dll|cpl|ocx|tmp|dat|bin|png|jpg|txt|log))\b")
#: DISM unpacks its host into a GUID folder under Temp for every feature /
#: package change a script makes (Enable-WindowsOptionalFeature …).
_DISM_HOST = re.compile(r"\\temp\\\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?\\dismhost\.exe$")
_LAUNCHERS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
              "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
              "onenote.exe"}


@rule
def detect_rundll32_user_dll(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """rundll32 loading a DLL / Control Panel item from a user-writable folder."""
    hits: dict = defaultdict(list)
    techniques: dict = defaultdict(set)
    for event in events:
        proc = _process(event)
        if not proc or _base(proc[0]) != "rundll32.exe":
            continue
        for match in _RUNDLL_TARGET.finditer(proc[2]):
            if _USER_WRITABLE.search(match.group(1)):
                hits[event.host].append(event)
                techniques[event.host].add(
                    "T1218.002" if match.group(2) == "cpl" or "control_rundll" in proc[2]
                    else "T1218.011")
                break
    out: list[Finding] = []
    for host, items in hits.items():
        out += _findings(config, "rundll", sorted(techniques[host]), Severity.MEDIUM,
                         {host: items}, lambda e: f"{_ts(e)} {_process(e)[2][:160]}",
                         prefix="bhv")
    return out


@rule
def detect_dropped_exec_by_script(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """A program in a temp / user folder started by PowerShell, a script host or
    an Office application: the run step of download-and-execute."""
    hits: dict = defaultdict(list)
    for event in events:
        proc = _process(event)
        if not proc or _base(proc[1]) not in _LAUNCHERS:
            continue
        image = proc[0]
        if image.endswith(".exe") and _USER_WRITABLE.search(image) and not any(
                t in image for t in ("\\appdata\\local\\microsoft\\", "\\windowsapps\\")) and (
                not _DISM_HOST.search(image)):
            hits[event.host].append(event)
    return _findings(config, "dropexec", ["T1204.002", "T1105"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_base(_process(e)[1])} -> {_process(e)[0]}",
                     prefix="bhv")


#: Deleted Prefetch files within 10 minutes before it reads as a wipe (Windows
#: itself trims only a few old entries at a time).
_PREFETCH_WIPE_MIN = 20


@rule
def detect_evidence_file_deletion(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """$UsnJrnl: a burst of deleted Prefetch files, or an event log file deleted
    from ``winevt\\Logs`` — evidence removed, not just a log cleared."""
    window = timedelta(minutes=10)
    prefetch: dict = defaultdict(list)
    logs: dict = defaultdict(list)
    for event in events:
        if event.source_artifact != "UsnJrnl" or event.timestamp_type != "deleted":
            continue
        name = (event.filename or "").lower()
        path = (event.path or "").lower()
        if name.endswith(".pf"):
            prefetch[event.host].append(event)
        elif name.endswith(".evtx") and "\\winevt\\logs\\" in path:
            logs[event.host].append(event)
    hits: dict = defaultdict(list)
    for host, items in prefetch.items():
        items.sort()
        start, best = 0, []
        for end in range(len(items)):
            while items[end].timestamp - items[start].timestamp > window:
                start += 1
            if end - start + 1 > len(best):
                best = items[start:end + 1]
        if len(best) >= _PREFETCH_WIPE_MIN:
            hits[host] += best
    for host, items in logs.items():
        hits[host] += items
    return _findings(config, "evdel", ["T1070.004"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {e.path or e.filename}", prefix="bhv")
