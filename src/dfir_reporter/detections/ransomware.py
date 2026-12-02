"""Ransomware impact rules.

* **Inhibit system recovery (T1490)** — shadow-copy deletion, boot-recovery
  disabling and backup-catalog deletion, found in any command line the timeline
  carries: Security 4688 / Sysmon 1 (``CommandLine``), PowerShell 4104
  (``ScriptBlockText``), Hayabusa alert details and EDR alert command lines.
* **Data encrypted for impact (T1486)** — from ``$MFT``: many files with the SAME
  uncommon extension created/modified across several directories within a short
  window, and ransom-note named files appearing in several directories.

Thresholds (``ransomware`` section of the detections YAML): ``min_files``
(default 100), ``window_minutes`` (15), ``min_dirs`` (3), ``note_min_dirs`` (3).
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import payload_fields, pget
from .engine import DetectionConfig, rule
from .messages import messages

_INHIBIT = re.compile(
    r"(vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)"
    r"|wmic(\.exe)?\s+shadowcopy\s+delete"
    r"|bcdedit(\.exe)?\s+/set\s+\S*\s*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"
    r"|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)"
    r"|win32_shadowcopy.*(delete|remove)"
    r"|diskshadow.*delete\s+shadows)", re.I)
#: Extensions that legitimately appear by the hundreds (never "encrypted").
_COMMON_EXT = {
    "", "txt", "log", "tmp", "dat", "xml", "json", "js", "css", "html", "htm", "png", "jpg",
    "jpeg", "gif", "ico", "svg", "dll", "exe", "sys", "mui", "pf", "etl", "evtx", "cab", "msi",
    "manifest", "cat", "inf", "ini", "lnk", "db", "sqlite", "py", "pyc", "pyd", "h", "c", "cpp",
    "cs", "java", "class", "jar", "go", "rs", "ts", "md", "yml", "yaml", "map", "woff", "woff2",
    "ttf", "otf", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "zip", "gz", "7z",
    "bak", "old", "lock", "pak", "bin", "chk", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "sh",
    "mp3", "mp4", "wav", "avi", "mov", "webp", "bmp", "tif", "tiff", "nupkg", "dmp", "mdmp",
    # Windows components written by the hundreds during updates / role installs
    # (seen in a real $UsnJrnl: .NET native-image *.ni.dll.aux, PowerShell *.cdxml).
    "aux", "cdxml", "ps1xml", "mof", "mfl", "mum", "nls", "admx", "adml", "resources",
    "resx", "config", "xsd", "xsl", "xslt", "winmd", "tlb", "olb", "ocx", "cpl", "drv",
    "msp", "mst", "wim", "esd", "appx", "msix", "edb", "jrs", "log1", "log2", "regtrans-ms",
    "blf", "evt", "sdb", "efi", "p7b", "p7s", "crt", "cer", "pri", "dat-ms", "ttc", "fon",
}
#: Folders ransomware leaves alone so the system still boots (and that Windows
#: updates fill with hundreds of new files of one kind).
_SYSTEM_DIRS = ("\\windows\\", "\\program files\\", "\\program files (x86)\\",
                "\\programdata\\microsoft\\")
_NOTE = re.compile(r"(read_?me|how[_ -]?to|decrypt|restore|recover|ransom|_help_|!!!)"
                   r"[^\\/]*\.(txt|html?|hta|rtf|url)$", re.I)


#: Event IDs whose payload holds a command line or script text.
_COMMAND_EVENT_IDS = {1, 4688, 4103, 4104, 800}


def _command_text(event: TimelineEvent) -> str:
    parts = [event.raw.get("CommandLine") or "", event.raw.get("Details") or ""]
    # Only process-creation and PowerShell events carry a command line: parsing
    # every other event log payload for one cost most of this rule's time.
    if event.source_artifact == "EventLog" and event.event_id in _COMMAND_EVENT_IDS:
        fields = payload_fields(event.raw)
        parts.append(pget(fields, "CommandLine", "ProcessCommandLine", "ScriptBlockText") or "")
    return " ".join(p for p in parts if p)


@rule
def detect_recovery_inhibition(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Shadow-copy / backup deletion and recovery disabling (T1490)."""
    m = messages(config.lang)
    by_host: dict[str | None, list[tuple[TimelineEvent, str]]] = defaultdict(list)
    for event in events:
        if event.source_artifact not in ("EventLog", "Hayabusa", "Defender", "CrowdStrike", "EDR",
                                         "PSHistory"):
            continue
        text = _command_text(event)
        match = _INHIBIT.search(text) if text else None
        if match:
            by_host[event.host].append((event, match.group(0)))
    findings = []
    for host, hits in by_host.items():
        commands = list(dict.fromkeys(cmd.strip() for _e, cmd in hits))
        findings.append(Finding(
            title=m["rw_inhibit_title"].format(host=host or m["unknown_host"]),
            severity=Severity.HIGH,
            description=m["rw_inhibit_desc"].format(host=host or m["unknown_host"],
                                                    commands="; ".join(commands[:6])),
            mitre_techniques=["T1490"], affected_hosts=[host] if host else [],
            supporting_events=sorted(e for e, _c in hits)[:200],
            recommendation=m["rw_inhibit_reco"]))
    return findings


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _dir(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[0].lower() if path else ""


@rule
def detect_mass_encryption(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """Mass same-extension file creation / renaming and ransom notes in $MFT or
    the $UsnJrnl change journal (T1486)."""
    m = messages(config.lang)
    window = timedelta(minutes=config.ransomware_window_minutes)
    files: dict[tuple, dict[str, TimelineEvent]] = defaultdict(dict)
    notes: dict[str | None, dict[str, TimelineEvent]] = defaultdict(dict)
    for event in events:
        if event.source_artifact not in ("MFT", "UsnJrnl") or not event.filename:
            continue
        stamp_kind = event.timestamp_type or ""
        # $MFT: created / modified; $UsnJrnl: created, or renamed to the new name
        # (many ransomware families rename the encrypted file in place).
        if not any(k in stamp_kind for k in ("created", "modified", "renamed")):
            continue
        path = event.path or event.filename
        if any(d in path.lower() for d in _SYSTEM_DIRS):
            continue
        if _NOTE.search(event.filename):
            notes[event.host].setdefault(path.lower(), event)
        ext = _ext(event.filename)
        if 2 <= len(ext) <= 24 and ext not in _COMMON_EXT and ext.isascii():
            files[(event.host, ext)].setdefault(path.lower(), event)
    findings = []
    for (host, ext), by_path in files.items():
        items = sorted(by_path.values())
        if len(items) < config.ransomware_min_files:
            continue
        # Densest window of distinct files.
        best: list[TimelineEvent] = []
        start = 0
        for end in range(len(items)):
            while items[end].timestamp - items[start].timestamp > window:
                start += 1
            if end - start + 1 > len(best):
                best = items[start:end + 1]
        dirs = {_dir(e.path or "") for e in best}
        if len(best) < config.ransomware_min_files or len(dirs) < config.ransomware_min_dirs:
            continue
        findings.append(Finding(
            title=m["rw_encrypt_title"].format(host=host or m["unknown_host"]),
            severity=Severity.HIGH,
            description=m["rw_encrypt_desc"].format(
                host=host or m["unknown_host"], n=len(best), ext="." + ext, dirs=len(dirs),
                win=config.ransomware_window_minutes,
                first=best[0].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                last=best[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                examples=", ".join((e.path or e.filename) for e in best[:3])),
            mitre_techniques=["T1486"], affected_hosts=[host] if host else [],
            supporting_events=best[:200], recommendation=m["rw_reco"]))
    for host, by_path in notes.items():
        items = sorted(by_path.values())
        dirs = {_dir(e.path or "") for e in items}
        if len(dirs) < config.ransomware_note_min_dirs:
            continue
        names = sorted({e.filename for e in items})
        findings.append(Finding(
            title=m["rw_note_title"].format(host=host or m["unknown_host"]),
            severity=Severity.HIGH,
            description=m["rw_note_desc"].format(host=host or m["unknown_host"], dirs=len(dirs),
                                                 names=", ".join(names[:5])),
            mitre_techniques=["T1486"], affected_hosts=[host] if host else [],
            supporting_events=items[:200], recommendation=m["rw_reco"]))
    return findings
