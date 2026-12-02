"""Process-creation rules over Security 4688 and Sysmon 1 / 10.

Needs process command-line auditing (4688 with "Include command line in process
creation events") or Sysmon. Each rule groups per host and pattern:

* **Office / reader spawns a shell or script host** (T1566.001 / T1204.002) —
  the classic macro / malicious-document start of an intrusion. HIGH.
* **Credential dumping** — Mimikatz keywords, LSASS dumps via ProcDump /
  ``comsvcs.dll MiniDump`` (T1003.001), ``reg save`` of SAM / SECURITY / SYSTEM
  (T1003.002), ``ntdsutil ifm`` / shadow copy of ``ntds.dit`` (T1003.003), and
  Sysmon 10 LSASS handle opens with read access from a non-system process. HIGH.
* **LOLBin download / proxy execution** (T1105 / T1218 / T1059.001) — certutil
  ``-urlcache`` / ``-decode``, bitsadmin ``/transfer``, mshta / regsvr32 /
  rundll32 with a URL or script, ``msiexec`` from a URL, encoded PowerShell. MEDIUM.
* **Remote execution tools** (T1047 / T1569.002 / T1021.006) — ``wmic /node:
  … process call create``, PsExec and its service, ``winrs``, remote ``sc`` /
  ``schtasks`` against another host. MEDIUM.
* **Discovery burst** (T1087 / T1082 / T1016) — at least
  ``discovery_min_commands`` distinct reconnaissance commands by one account on
  one host within ``discovery_window_minutes``. MEDIUM.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import payload_fields, pget
from ..parsers.pshistory_parser import POWERSHELL, command_image
from ..parsers.pshistory_parser import SOURCE_ARTIFACT as PSHISTORY
from .engine import DetectionConfig, rule
from .messages import messages

_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
           "msaccess.exe", "mspub.exe", "visio.exe", "acrord32.exe", "acrobat.exe",
           "foxitpdfreader.exe", "wordpad.exe", "hwp.exe"}
_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
           "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe",
           "schtasks.exe", "wmic.exe", "curl.exe", "bash.exe", "forfiles.exe"}
#: Google's "Omaha" update client, which Dropbox, Google, Brave and others ship:
#: it runs from ``Temp\\GUMxxxx.tmp\\<Vendor>Update.exe`` and queries LSASS
#: (0x1410) while installing. Reported as informational, not as a dump attempt.
_OMAHA_UPDATER = re.compile(r"\\appdata\\local\\temp\\gum[0-9a-f]{3,5}\.tmp\\[a-z]*update\.exe$")
_SYSTEM_LSASS_READERS = ("\\windows\\system32\\", "\\windows\\syswow64\\",
                         "\\program files\\", "\\program files (x86)\\",
                         "\\programdata\\microsoft\\windows defender\\",
                         "\\windows\\sysmon64.exe", "\\windows\\sysmon.exe")
#: (technique, pattern) checked on the lower-cased command line, first match wins.
_CREDENTIAL = [
    ("T1003.001", re.compile(r"sekurlsa|lsadump::|kerberos::|privilege::debug|mimikatz")),
    ("T1003.001", re.compile(r"procdump[^|]*\blsass|comsvcs(\.dll)?[^|]*minidump|"
                             r"rundll32[^|]*comsvcs[^|]*#\s*24")),
    ("T1003.002", re.compile(r"reg(\.exe)?\s+save\s+\S*hklm\\(sam|security|system)\b")),
    ("T1003.003", re.compile(r"ntdsutil[^|]*\bifm\b|ntds\.dit|vssadmin[^|]*create\s+shadow")),
]
_LOLBIN = [
    ("T1105", re.compile(r"certutil[^|]*(-urlcache|-decode|-verifyctl[^|]*http)")),
    ("T1105", re.compile(r"bitsadmin[^|]*/transfer|start-bitstransfer")),
    ("T1218", re.compile(r"mshta(\.exe)?\s+[^|]*(https?://|javascript:|vbscript:)")),
    ("T1218", re.compile(r"regsvr32[^|]*/i:\s*https?://|regsvr32[^|]*scrobj")),
    ("T1218", re.compile(r"rundll32[^|]*(javascript:|https?://|\\\\[^\\]+\\)")),
    ("T1218", re.compile(r"msiexec[^|]*(/i|/package)\s*https?://")),
    ("T1059.001", re.compile(r"(powershell|pwsh)(\.exe)?(\s[^|]*)?\s-(e|en|enc|enco|encodedcommand)\s+"
                             r"[a-z0-9+/=]{20,}")),
    ("T1105", re.compile(r"(iwr|invoke-webrequest|downloadstring|downloadfile|net\.webclient)"
                         r"[^|]*https?://")),
]
_REMOTE = [
    ("T1047", re.compile(r"wmic[^|]*/node:\s*\S+[^|]*process\s+call\s+create")),
    ("T1569.002", re.compile(r"psexe(c|svc)|paexec|remcom")),
    ("T1021.006", re.compile(r"\bwinrs(\.exe)?\s|invoke-command\s[^|]*-computername")),
    ("T1569.002", re.compile(r"\bsc(\.exe)?\s+\\\\\S+\s+(create|config|start)")),
    ("T1053.005", re.compile(r"schtasks[^|]*/create[^|]*/s\s+\S+")),
]
_DISCOVERY = {
    "whoami": re.compile(r"\bwhoami(\.exe)?\b"),
    "net user/group": re.compile(r"\bnet1?(\.exe)?\s+(user|group|localgroup|accounts)\b"),
    "net view/share": re.compile(r"\bnet1?(\.exe)?\s+(view|share|session|use)\b"),
    "nltest": re.compile(r"\bnltest\b"),
    "systeminfo": re.compile(r"\bsysteminfo\b"),
    "ipconfig": re.compile(r"\bipconfig\b"),
    "quser/qwinsta": re.compile(r"\b(quser|qwinsta|query\s+user)\b"),
    "tasklist": re.compile(r"\btasklist\b"),
    "arp/route": re.compile(r"\b(arp\s+-a|route\s+print)\b"),
    "netstat": re.compile(r"\bnetstat\b"),
    "adfind/dsquery": re.compile(r"\b(adfind|dsquery|get-aduser|get-adcomputer)\b"),
    "domain trust": re.compile(r"domain_trusts|/trusted_domains|get-adtrust"),
}


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _channel(event: TimelineEvent) -> str:
    return str(event.raw.get("Channel") or "").lower()


def _base(path: str | None) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


class _Proc:
    """The process fields of one 4688 / Sysmon 1 event."""

    __slots__ = ("event", "image", "parent", "cmd", "user")

    def __init__(self, event: TimelineEvent, fields: dict[str, str]) -> None:
        self.event = event
        self.image = (pget(fields, "NewProcessName", "Image") or event.path or "").lower()
        self.parent = (pget(fields, "ParentProcessName", "ParentImage") or "").lower()
        self.cmd = (pget(fields, "CommandLine", "ProcessCommandLine") or "").lower()
        self.user = (pget(fields, "SubjectUserName", "User") or event.user or "?")


#: The last ``(events list, length, processes)``: the five rules of one detection
#: run share one payload pass over the same list.
_CACHE: list = [None, -1, []]


def _processes(events: list[TimelineEvent]) -> list[_Proc]:
    if _CACHE[0] is events and _CACHE[1] == len(events):
        return _CACHE[2]
    out = _extract(events)
    _CACHE[:] = [events, len(events), out]
    return out


def _extract(events: list[TimelineEvent]) -> list[_Proc]:
    out = []
    for event in events:
        if event.event_id == 4688 and _channel(event) == "security":
            out.append(_Proc(event, payload_fields(event.raw)))
        elif event.event_id == 1 and "sysmon" in _channel(event):
            out.append(_Proc(event, payload_fields(event.raw)))
        elif event.source_artifact == PSHISTORY:   # a command typed at a prompt
            command = str(event.raw.get("Command") or "")
            out.append(_Proc(event, {"image": command_image(command), "parentimage": POWERSHELL,
                                     "commandline": command}))
    return out


def _finding(m: dict, key: str, host: str | None, technique: str, items: list[TimelineEvent],
             severity: Severity, lines: list[str]) -> Finding:
    items = sorted(items)
    return Finding(
        title=m[f"proc_{key}_title"].format(host=host or m["unknown_host"],
                                           what=m.get(f"proc_label_{technique}", technique)),
        severity=severity,
        description=m[f"proc_{key}_desc"].format(
            n=len(items), first=_ts(items[0]), last=_ts(items[-1]),
            lines="; ".join(lines[:8])),
        mitre_techniques=[technique] + (["T1204.002"] if technique == "T1566.001" else []),
        affected_hosts=[host] if host else [], supporting_events=items[:200],
        recommendation=m[f"proc_{key}_reco"])


def _line(proc: _Proc) -> str:
    return f"{_ts(proc.event)} {proc.user}: {proc.cmd[:160] or proc.image}"


def _pattern_rule(events, config, patterns, key: str, severity: Severity) -> list[Finding]:
    m = messages(config.lang)
    groups: dict[tuple, list[_Proc]] = defaultdict(list)
    for proc in _processes(events):
        if not proc.cmd:
            continue
        technique = next((t for t, rx in patterns if rx.search(proc.cmd)), None)
        if technique:
            groups[(technique, proc.event.host)].append(proc)
    return [_finding(m, key, host, technique, [p.event for p in procs], severity,
                     [_line(p) for p in sorted(procs, key=lambda p: p.event.timestamp)])
            for (technique, host), procs in groups.items()]


@rule
def detect_office_child_process(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """An Office application or PDF reader starting a shell / script host."""
    m = messages(config.lang)
    groups: dict[str | None, list[_Proc]] = defaultdict(list)
    for proc in _processes(events):
        if _base(proc.parent) in _OFFICE and _base(proc.image) in _SHELLS:
            groups[proc.event.host].append(proc)
    return [_finding(m, "office", host, "T1566.001", [p.event for p in procs], Severity.HIGH,
                     [f"{_ts(p.event)} {_base(p.parent)} -> {p.cmd[:140] or p.image}"
                      for p in sorted(procs, key=lambda p: p.event.timestamp)])
            for host, procs in groups.items()]


@rule
def detect_credential_dumping(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """Credential-dumping command lines and LSASS memory reads (Sysmon 10)."""
    findings = _pattern_rule(events, config, _CREDENTIAL, "cred", Severity.HIGH)
    m = messages(config.lang)
    lsass: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    updaters: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.event_id != 10 or "sysmon" not in _channel(event):
            continue
        fields = payload_fields(event.raw)
        target = (pget(fields, "TargetImage") or "").lower()
        source = (pget(fields, "SourceImage") or "").lower().replace("/", "\\")
        access = (pget(fields, "GrantedAccess") or "").lower()
        if (target.endswith("\\lsass.exe") and access in ("0x1010", "0x1410", "0x1438", "0x143a",
                                                           "0x1fffff", "0x40", "0x1418")
                and not any(d in source for d in _SYSTEM_LSASS_READERS)):
            (updaters if _OMAHA_UPDATER.search(source) and access == "0x1410"
             else lsass)[event.host].append(event)
    for host, items in lsass.items():
        lines = [f"{_ts(e)} {pget(payload_fields(e.raw), 'SourceImage')} "
                 f"{pget(payload_fields(e.raw), 'GrantedAccess')}" for e in sorted(items)]
        findings.append(_finding(m, "lsass", host, "T1003.001", items, Severity.HIGH, lines))
    for host, items in updaters.items():
        lines = [f"{_ts(e)} {pget(payload_fields(e.raw), 'SourceImage')}" for e in sorted(items)]
        finding = _finding(m, "lsass", host, "T1003.001", items, Severity.INFO, lines)
        finding.benign_reason = m["proc_lsass_updater"]
        for event in finding.supporting_events:
            event.severity = Severity.INFO
        findings.append(finding)
    return findings


@rule
def detect_lolbin_abuse(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Living-off-the-land binaries used to download or proxy-execute code."""
    return _pattern_rule(events, config, _LOLBIN, "lolbin", Severity.MEDIUM)


@rule
def detect_remote_execution(events: list[TimelineEvent], config: DetectionConfig
                            ) -> list[Finding]:
    """Remote-execution tooling launched from this host (WMI, PsExec, WinRM, sc, schtasks)."""
    return _pattern_rule(events, config, _REMOTE, "remote", Severity.MEDIUM)


@rule
def detect_discovery_burst(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Many distinct reconnaissance commands by one account in a short window."""
    m = messages(config.lang)
    window = timedelta(minutes=config.discovery_window_minutes)
    by_actor: dict[tuple, list[tuple[_Proc, str]]] = defaultdict(list)
    for proc in _processes(events):
        if proc.event.source_artifact == PSHISTORY:
            continue   # no time per command: a "burst" would be the whole history
        kind = next((k for k, rx in _DISCOVERY.items() if rx.search(proc.cmd)), None)
        if kind:
            by_actor[(proc.event.host, proc.user.lower())].append((proc, kind))
    findings = []
    for (host, _user), hits in by_actor.items():
        hits.sort(key=lambda h: h[0].event.timestamp)
        start = 0
        best: list[tuple[_Proc, str]] = []
        for end in range(len(hits)):
            while hits[end][0].event.timestamp - hits[start][0].event.timestamp > window:
                start += 1
            span = hits[start:end + 1]
            if len({k for _, k in span}) > len({k for _, k in best}):
                best = span
        if len({k for _, k in best}) < config.discovery_min_commands:
            continue
        findings.append(_finding(
            m, "disc", host, "T1087", [p.event for p, _ in best], Severity.MEDIUM,
            [f"{', '.join(sorted({k for _, k in best}))} — {best[0][0].user}"]
            + [_line(p) for p, _ in best]))
    return findings
