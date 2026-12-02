"""Attacker-tool and remote-access-tool inventory across artifacts, and
Recycle Bin anti-forensics.

**Tool inventory.** Intrusions — ransomware above all — reuse the same small
tool kit: credential theft (Mimikatz, Rubeus, LaZagne), AD reconnaissance
(AdFind, SharpHound), network scanners (Advanced IP Scanner, SoftPerfect),
exfiltration (rclone, MEGAsync) and remote-access software (AnyDesk,
ScreenConnect, …). The rule looks for those names in every artifact that names
a program:

* EXECUTED — Prefetch, SRUM, process creation (4688 / Sysmon 1);
* PRESENT — Amcache (inventory, not proof of execution), ShimCache (unless its
  executed flag is set), ``$MFT``, browser
  downloads, Recycle Bin.

Offensive tools are HIGH when executed and MEDIUM when only present; dual-use
admin tools and remote-access software are MEDIUM when executed and LOW when
present. Remote-access tools listed in ``approved_remote_tools`` (the
organisation's sanctioned RMM) are not reported. Matching is by file name; for
Sysmon 1 the PE's original file name and publisher are matched too, so a
renamed copy is still named. Elsewhere a renamed binary is missed — hashes in
an IOC file catch those.

**Recycle Bin.** Mass deletion inside a short window (T1070.004) and deleted
archives / tools — staging or clean-up after exfiltration.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import payload_fields, pget
from ..parsers.activity_parser import DOWNLOAD, FILE_DELETED, RECYCLE_BIN, SRUM
from .engine import DetectionConfig, rule
from .messages import messages
from .process import _processes

#: (tool, kind, technique, filename pattern). kind: offensive | dual | rmm.
TOOLS: list[tuple[str, str, str, re.Pattern]] = [(name, kind, tech, re.compile(rx)) for name, kind, tech, rx in [
    ("Mimikatz", "offensive", "T1003.001", r"^mimi(katz|drv|lib)|^mimi\.exe$"),
    ("Rubeus", "offensive", "T1558.003", r"^rubeus"),
    ("SharpHound / BloodHound", "offensive", "T1087.002", r"^(sharphound|bloodhound|azurehound)"),
    ("LaZagne", "offensive", "T1555", r"^lazagne"),
    ("nanodump", "offensive", "T1003.001", r"^nanodump"),
    ("Kerbrute", "offensive", "T1110", r"^kerbrute"),
    ("Impacket", "offensive", "T1021.002", r"^(secretsdump|wmiexec|smbexec|atexec|psexec|dcomexec)\.py$"),
    ("CrackMapExec / NetExec", "offensive", "T1021.002", r"^(crackmapexec|cme|netexec|nxc)\.exe$"),
    ("Cobalt Strike beacon", "offensive", "T1071.001", r"^beacon(_x64)?\.(exe|dll)$"),
    ("Chisel", "offensive", "T1572", r"^chisel"),
    ("PowerSploit / PowerView", "offensive", "T1087.002", r"^(powerview|powersploit|invoke-mimikatz)"),
    ("SharpView / Seatbelt", "offensive", "T1082", r"^(sharpview|seatbelt|winpeas|sharpup)"),
    ("UACMe", "offensive", "T1548.002", r"^(uacme|akagi(32|64)?|fubuki)\.exe$"),
    ("Potato / service-account escalation", "offensive", "T1134.001",
     r"^(roguewinrm|roguepotato|juicypotato(ng)?|sweetpotato|godpotato|efspotato|"
     r"printspoofer(32|64)?|networkserviceexploit)\.exe$"),
    ("SharpRDP", "offensive", "T1021.001", r"^sharprdp\.exe$"),
    ("Turla Driver Loader", "offensive", "T1068", r"^furutaka\.exe$"),
    ("KeeFarce / KeeThief", "offensive", "T1555.005", r"^(keefarce|keethief)"),
    ("Frida", "dual", "T1055", r"^frida(-winjector-helper-(32|64)|-server|-inject)?\.exe$"),
    ("AdFind", "dual", "T1087.002", r"^adfind"),
    ("Advanced IP Scanner", "dual", "T1046", r"^advanced_ip_scanner|^advanced ip scanner"),
    ("SoftPerfect Network Scanner", "dual", "T1046", r"^netscan(_portable)?\.exe$"),
    ("Angry IP Scanner", "dual", "T1046", r"^ipscan.*\.exe$"),
    ("Nmap", "dual", "T1046", r"^nmap\.exe$"),
    ("PsExec", "dual", "T1569.002", r"^psexe(c|c64|svc)\.exe$"),
    ("ProcDump", "dual", "T1003.001", r"^procdump(64)?\.exe$"),
    ("rclone", "dual", "T1567.002", r"^rclone"),
    ("MEGAsync / MEGAcmd", "dual", "T1567.002", r"^mega(sync|cmd)"),
    ("WinSCP", "dual", "T1048", r"^winscp"),
    ("Process Hacker / System Informer", "dual", "T1562.001", r"^(processhacker|systeminformer)"),
    ("GMER / PCHunter", "dual", "T1562.001", r"^(gmer|pchunter)"),
    ("AnyDesk", "rmm", "T1219", r"^anydesk"),
    ("TeamViewer", "rmm", "T1219", r"^teamviewer"),
    ("ScreenConnect / ConnectWise", "rmm", "T1219", r"^(screenconnect|connectwisecontrol)"),
    ("RustDesk", "rmm", "T1219", r"^rustdesk"),
    ("Splashtop", "rmm", "T1219", r"^(splashtop|srserver|strwinclt)"),
    ("Atera", "rmm", "T1219", r"^ateraagent"),
    ("NetSupport", "rmm", "T1219", r"^client32\.exe$"),
    ("Radmin", "rmm", "T1219", r"^radmin|^rserver3\.exe$"),
    ("Ammyy Admin", "rmm", "T1219", r"^aa_v3|^ammyy"),
    ("Supremo", "rmm", "T1219", r"^supremo"),
    ("MeshCentral agent", "rmm", "T1219", r"^meshagent"),
    ("SimpleHelp", "rmm", "T1219", r"^(simplehelp|remote access\.exe$)"),
    ("Remote Utilities", "rmm", "T1219", r"^rutserv|^rfusclient"),
    ("UltraViewer", "rmm", "T1219", r"^ultraviewer"),
    ("Tactical RMM", "rmm", "T1219", r"^tacticalrmm"),
    ("DWService", "rmm", "T1219", r"^dwagent"),
    ("ngrok", "rmm", "T1572", r"^ngrok"),
]]
#: Artifacts that show a program ran (Windows Timeline: it was in use; auditd:
#: an execve).
_EXECUTED = {"Prefetch", SRUM, "WindowsTimeline", "LinuxAudit"}
_PRESENT = {"Amcache", "MFT", RECYCLE_BIN}
_ARCHIVE = re.compile(r"\.(zip|rar|7z|tar|gz|tgz|bz2|xz|cab|iso|vhdx?|pst|ost|sql|bak|dmp)$",
                      re.IGNORECASE)
#: Deleted archives become MEDIUM from this many files or this many bytes; one
#: small zip in a user's Recycle Bin is everyday housekeeping (LOW context).
_ARCHIVE_MANY = 3
_ARCHIVE_LARGE = 100 * 1024 * 1024


def _file_size(event: TimelineEvent) -> int:
    try:
        return max(int(float(str(event.raw.get("FileSize") or 0))), 0)
    except (TypeError, ValueError):
        return 0


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _base(value: str | None) -> str:
    return (value or "").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].strip().lower()


def _program(event: TimelineEvent) -> tuple[str, bool] | None:
    """``(file name, executed?)`` for an event that names a program, else ``None``."""
    artifact = event.source_artifact
    if artifact in _EXECUTED:
        return _base(event.filename or event.path), True
    if artifact in _PRESENT:
        return _base(event.filename or event.path), False
    if artifact == "ShimCache":
        # Presence on Windows 10+; "executed" only where the cache flag says so (Win 7/8).
        return (_base(event.filename or event.path),
                str(event.raw.get("Executed", "")).strip().lower() == "yes")
    if artifact == "Browser" and event.event_type == DOWNLOAD:
        return _base(event.filename or event.path), False
    return None  # process creation is read from process._processes (parsed once)


#: Version-info publishers of offensive tools -> a file name the table knows,
#: so a renamed copy is still named (Sysmon 1 carries the PE's Company field).
_TOOL_COMPANIES = {"hazardous environments": "uacme.exe",
                   "gentilkiwi (benjamin delpy)": "mimikatz.exe", "ug north": "furutaka.exe"}


def _process_names(event: TimelineEvent, image: str) -> list[str]:
    """File names to match for one process creation: the image, and for Sysmon 1
    the PE's original file name and publisher (a renamed tool keeps both)."""
    names = [_base(image)]
    if event.event_id == 1:
        fields = payload_fields(event.raw)
        original = _base(pget(fields, "OriginalFileName"))
        if original and original not in names:
            names.append(original)
        alias = _TOOL_COMPANIES.get((pget(fields, "Company") or "").strip().lower())
        if alias:
            names.append(alias)
    return names


def _match(name: str) -> tuple[str, str, str] | None:
    for tool, kind, technique, pattern in TOOLS:
        if pattern.search(name):
            return tool, kind, technique
    return None


_SEVERITY = {("offensive", True): Severity.HIGH, ("offensive", False): Severity.MEDIUM,
             ("dual", True): Severity.MEDIUM, ("dual", False): Severity.LOW,
             ("rmm", True): Severity.MEDIUM, ("rmm", False): Severity.LOW}


@rule
def detect_attack_tools(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Known attacker / dual-use / remote-access tools named in any artifact."""
    m = messages(config.lang)
    approved = [a.strip().lower() for a in config.approved_remote_tools if a.strip()]
    groups: dict[tuple, list[tuple[TimelineEvent, bool]]] = defaultdict(list)
    meta: dict[tuple, tuple[str, str]] = {}
    named = [(e, _program(e)) for e in events]
    for p in _processes(events):
        names = _process_names(p.event, p.image)
        found = next((n for n in names if _match(n)), names[0])
        named.append((p.event, (found, True)))
    # A running tool also shows as the source of a process access / remote
    # thread (Sysmon 10 / 8) when its own start was not logged.
    for event in events:
        if event.event_id in (8, 10) and "sysmon" in str(event.raw.get("Channel", "")).lower():
            source = _base(pget(payload_fields(event.raw), "SourceImage"))
            if source and _match(source):
                named.append((event, (source, True)))
    for event, found in named:
        if not found or not found[0]:
            continue
        hit = _match(found[0])
        if hit is None:
            continue
        tool, kind, technique = hit
        if kind == "rmm" and any(a in tool.lower() or a in found[0] for a in approved):
            continue
        key = (tool, event.host)
        groups[key].append((event, found[1]))
        meta[key] = (kind, technique)
    findings = []
    for (tool, host), hits in groups.items():
        kind, technique = meta[(tool, host)]
        executed = any(ran for _, ran in hits)
        items = sorted(e for e, _ in hits)
        sources = sorted({e.source_artifact if e.source_artifact != "EvtxECmd" else "4688/Sysmon"
                          for e in items})
        findings.append(Finding(
            title=m[f"tool_{kind}_title"].format(tool=tool, host=host or m["unknown_host"]),
            severity=_SEVERITY[(kind, executed)],
            description=m["tool_desc"].format(
                tool=tool, evidence=m["tool_ran"] if executed else m["tool_present"],
                sources=", ".join(sources), n=len(items), first=_ts(items[0]), last=_ts(items[-1]),
                paths="; ".join(sorted({e.path or e.filename or "?" for e in items})[:6]))
            + (m["tool_rmm_note"] if kind == "rmm" else ""),
            mitre_techniques=[technique], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m[f"tool_{kind}_reco"]))
    return findings


@rule
def detect_recycle_bin_cleanup(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Mass deletion in a short window, and deleted archives / dumps (T1070.004)."""
    m = messages(config.lang)
    window = timedelta(minutes=config.mass_delete_window_minutes)
    by_host: dict[str | None, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.source_artifact == RECYCLE_BIN and event.event_type == FILE_DELETED:
            by_host[event.host].append(event)
    findings = []
    for host, items in by_host.items():
        items.sort()
        best: list[TimelineEvent] = []
        start = 0
        for end in range(len(items)):
            while items[end].timestamp - items[start].timestamp > window:
                start += 1
            if end - start + 1 > len(best):
                best = items[start:end + 1]
        if len(best) >= config.mass_delete_min_files:
            findings.append(Finding(
                title=m["rb_mass_title"].format(host=host or m["unknown_host"], n=len(best)),
                severity=Severity.MEDIUM,
                description=m["rb_mass_desc"].format(n=len(best), first=_ts(best[0]),
                                                     last=_ts(best[-1])),
                mitre_techniques=["T1070.004"], affected_hosts=[host] if host else [],
                supporting_events=best[:200], recommendation=m["rb_reco"]))
        staged = [e for e in items if _ARCHIVE.search(e.path or "")]
        if staged:
            many = (len(staged) >= _ARCHIVE_MANY
                    or sum(_file_size(e) for e in staged) >= _ARCHIVE_LARGE)
            findings.append(Finding(
                title=m["rb_arch_title"].format(host=host or m["unknown_host"]),
                severity=Severity.MEDIUM if many else Severity.LOW,
                description=m["rb_arch_desc"].format(n=len(staged), files="; ".join(
                    f"{_ts(e)} {e.path} ({e.raw.get('FileSize') or '?'} B)" for e in staged[:10])),
                mitre_techniques=["T1070.004", "T1560.001"], affected_hosts=[host] if host else [],
                supporting_events=staged[:200], recommendation=m["rb_reco"]))
    return findings
