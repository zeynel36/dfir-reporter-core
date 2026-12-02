"""Registry rules over RECmd batch output.

* **Autoruns** — Run / RunOnce / policy Run keys and service ``ImagePath`` values
  pointing to a suspicious location or launching a script host / LOLBin
  (T1547.001, T1543.003); Image File Execution Options debuggers and
  SilentProcessExit monitors (T1546.012; accessibility binaries T1546.008),
  ``AppInit_DLLs`` (T1546.010) and non-default Winlogon ``Shell`` /
  ``Userinit`` (T1547.004) — always reported.
* **Defence evasion** — Defender switched off by policy (T1562.001), Defender
  exclusions (MEDIUM; HIGH when they cover a suspicious location or a whole
  drive), UAC disabled (``EnableLUA`` = 0, T1548.002).
* **Credential exposure / remote access** — WDigest ``UseLogonCredential`` = 1
  (clear-text passwords in LSASS, T1112 + T1003.001),
  ``LocalAccountTokenFilterPolicy`` = 1 (remote admin with local accounts,
  T1021.002), RDP enabled (``fDenyTSConnections`` = 0, LOW).

Keys are matched by suffix on the lowercased ``KeyPath`` so it does not matter
whether RECmd prints ``ROOT\\`` or the hive mount point in front.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers.registry_parser import ARTIFACT, EVENT_TYPE
from .engine import DetectionConfig, rule
from .messages import messages

_RUN_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce", "\\currentversion\\runonceex",
             "\\currentversion\\runservices", "\\currentversion\\runservicesonce",
             "\\policies\\explorer\\run")
_ACCESSIBILITY = {"sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe",
                  "displayswitch.exe", "atbroker.exe"}
_DEFAULT_WINLOGON = {"shell": {"explorer.exe"},
                     "userinit": {"c:\\windows\\system32\\userinit.exe,",
                                  "c:\\windows\\system32\\userinit.exe"}}
_LOLBIN_RE = re.compile(
    r"powershell|pwsh|mshta|wscript|cscript|regsvr32[^|]*/i:|rundll32[^|]*(http|javascript)|"
    r"cmd(\.exe)?\s+/c|bitsadmin|certutil[^|]*-urlcache|\.(vbs|vbe|js|jse|hta|wsf|ps1|bat)\b|"
    r"https?://", re.IGNORECASE)
_DEFENDER_OFF = {"disableantispyware", "disableantivirus", "disablerealtimemonitoring",
                 "disablebehaviormonitoring", "disableioavprotection", "disableonaccessprotection",
                 "disablescriptscanning"}


def _ts(event: TimelineEvent) -> str:
    return event.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def _key(event: TimelineEvent) -> str:
    return (event.path or "").lower().rstrip("\\")


def _name(event: TimelineEvent) -> str:
    return (event.filename or "").lower()


def _data(event: TimelineEvent) -> str:
    return str(event.raw.get("ValueData") or "").strip()


def _dword(event: TimelineEvent) -> int | None:
    """A DWORD value as RECmd prints it: ``1``, ``0x00000001`` or ``0x1 (1)``."""
    text = _data(event).lower()
    match = re.search(r"\((\d+)\)\s*$", text)
    try:
        return int(match.group(1)) if match else int(text.split()[0], 0)
    except (ValueError, IndexError):
        return None


def _suspicious_command(data: str, config: DetectionConfig) -> bool:
    low = data.lower().replace("/", "\\")
    return (any(loc in low for loc in config.benign_suspicious_locations)
            or bool(_LOLBIN_RE.search(data)))


def _registry(events: list[TimelineEvent]):
    return (e for e in events if e.source_artifact == ARTIFACT and e.event_type == EVENT_TYPE)


def _autorun_technique(event: TimelineEvent, config: DetectionConfig) -> str | None:
    key, name, data = _key(event), _name(event), _data(event)
    if not data:
        return None
    if key.endswith(_RUN_KEYS):
        return "T1547.001" if _suspicious_command(data, config) else None
    if "\\image file execution options\\" in key and name == "debugger":
        exe = key.rsplit("\\", 1)[-1]
        return "T1546.008" if exe in _ACCESSIBILITY else "T1546.012"
    if "\\silentprocessexit\\" in key and name == "monitorprocess":
        return "T1546.012"
    if key.endswith("\\windows nt\\currentversion\\windows") and name == "appinit_dlls":
        return "T1546.010"
    if key.endswith("\\windows nt\\currentversion\\winlogon") and name in _DEFAULT_WINLOGON:
        return None if data.lower() in _DEFAULT_WINLOGON[name] else "T1547.004"
    if "\\services\\" in key and name == "imagepath":
        return "T1543.003" if _suspicious_command(data, config) else None
    return None


def _group_findings(groups: dict[tuple, list[TimelineEvent]], m: dict, *, title_key: str,
                    desc_key: str, reco_key: str, severity_of) -> list[Finding]:
    findings = []
    for (technique, host), items in groups.items():
        items.sort()
        lines = "; ".join(f"{_ts(e)} {e.path}\\{e.filename} = {_data(e)[:120]}" for e in items[:15])
        findings.append(Finding(
            title=m[title_key].format(what=m.get(f"reg_label_{technique}", technique),
                                      host=host or m["unknown_host"]),
            severity=severity_of(technique, items),
            description=m[desc_key].format(n=len(items), entries=lines),
            mitre_techniques=[technique] + (["T1003.001"] if technique == "T1112" else []),
            affected_hosts=[host] if host else [], supporting_events=items[:200],
            recommendation=m[reco_key]))
    return findings


@rule
def detect_registry_autoruns(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Suspicious autostart entries in the registry, per technique and host."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in _registry(events):
        technique = _autorun_technique(event, config)
        if technique:
            groups[(technique, event.host)].append(event)
    return _group_findings(groups, messages(config.lang), title_key="reg_auto_title",
                           desc_key="reg_auto_desc", reco_key="reg_auto_reco",
                           severity_of=lambda t, items: Severity.HIGH)


def _evasion_technique(event: TimelineEvent, config: DetectionConfig) -> tuple[str, Severity] | None:
    key, name = _key(event), _name(event)
    if "\\windows defender" in key:
        if "\\exclusions\\" in key and name and name not in ("(default)", "exclusions_paths"):
            target = name.replace("/", "\\").rstrip("\\") + "\\"
            wide = re.fullmatch(r"[a-z]:\\", target) is not None
            risky = wide or any(loc in target for loc in config.benign_suspicious_locations)
            return "T1562.001", Severity.HIGH if risky else Severity.MEDIUM
        if name in _DEFENDER_OFF and _dword(event) == 1:
            return "T1562.001", Severity.HIGH
    if key.endswith("\\policies\\system") and name == "enablelua" and _dword(event) == 0:
        return "T1548.002", Severity.MEDIUM
    if key.endswith("\\securityproviders\\wdigest") and name == "uselogoncredential" \
            and _dword(event) == 1:
        return "T1112", Severity.HIGH
    if key.endswith("\\policies\\system") and name == "localaccounttokenfilterpolicy" \
            and _dword(event) == 1:
        return "T1021.002", Severity.MEDIUM
    if key.endswith("\\control\\terminal server") and name == "fdenytsconnections" \
            and _dword(event) == 0:
        return "T1021.001", Severity.LOW
    return None


@rule
def detect_registry_weakened_security(events: list[TimelineEvent], config: DetectionConfig
                                      ) -> list[Finding]:
    """Security settings switched off or loosened in the registry."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    severity: dict[tuple, Severity] = {}
    for event in _registry(events):
        found = _evasion_technique(event, config)
        if found:
            key = (found[0], event.host)
            groups[key].append(event)
            severity[key] = max(severity.get(key, Severity.INFO), found[1])
    return _group_findings(
        groups, messages(config.lang), title_key="reg_weak_title", desc_key="reg_weak_desc",
        reco_key="reg_weak_reco",
        severity_of=lambda t, items: severity[(t, items[0].host)])
