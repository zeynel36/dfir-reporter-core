"""Command and script patterns across process creation, PowerShell and SQL Server.

One text per event — the command line of Security 4688 / Sysmon 1, the script
block of PowerShell 4104, the invocation record of 4103 / 800, the statement of a
SQL Server audit record (Application 33205) — is matched against a table of
narrow patterns (exact cmdlet + parameter, exact ``sc`` / ``auditpol`` verb).
One finding per (pattern group, host). Built from the gaps of the public EVTX
attack corpora (``benchmarks/attack_corpus_rate.py``):

* **Security tooling switched off** (T1562.001 / .002 / .004, T1070.001) —
  ``Set-MpPreference -Disable… $true`` / exclusions / *allow* default action,
  Defender / firewall / event-log services set to *disabled*, ``auditpol
  /clear`` or ``/set … :disable``, firewall profile off, ``Clear-EventLog``,
  ``wevtutil cl``, Sysmon driver unloaded. MEDIUM.
* **Service created or re-pointed** (T1543.003) — ``New-Service``, ``sc create /
  config … binPath=``, ``sc failure … command=``, ``sc sdset``, registry writes to a
  service's ``ImagePath`` / ``FailureCommand`` / ``ServiceDll`` / ``Security``. MEDIUM.
* **WMI event subscription** (T1546.003) — ``Register-WmiEvent`` or an instance
  written under ``root\\subscription``. MEDIUM.
* **Impacket-style remote execution** (T1021.002 with T1047 / T1569.002) — output
  redirected to ``\\\\127.0.0.1\\ADMIN$\\__…`` or ``C$\\__output``. HIGH.
* **Obfuscated PowerShell** (T1027) — Invoke-Obfuscation launchers built from
  ``$PSHome`` / ``$ShellId`` characters, char-code ``-join`` blobs, cmdlet names
  assembled from string fragments, a PE file echoed as base64. MEDIUM.
* **Kerberoasting / SPN abuse** — ``KerberosRequestorSecurityToken`` (T1558.003,
  HIGH), ``setspn -Q */*`` (T1087.002), ``setspn -A / -S`` (T1098). MEDIUM.
* **Account / trust discovery** (T1069 / T1482) — single group-membership and
  forest-trust queries. LOW: routine for administrators, listed for context.
* **Others** — RDP session hijack ``tscon /dest:`` (T1563.002), ``at /interactive``
  (T1053.002), ``pktmon`` / ``netsh trace`` capture (T1040), ``diskshadow /s``
  (T1003.003), ``Add-PrinterPort`` with a DLL name (T1068, HIGH), DCOM
  ``MMC20.Application`` against another host (T1021.003), ``net use`` to an admin
  share (T1021.002, LOW), ``Start-BitsTransfer`` from a URL (T1197), UAC-bypass
  handler written with ``reg add`` (T1548.002, HIGH), IFEO / SilentProcessExit
  hijack written with ``reg add`` (T1546.012 / T1546.008).
* **SQL Server** — ``xp_cmdshell`` executed or switched on (15457), CLR assembly
  (T1505.001, HIGH); logins / role members added, ``sa`` enabled (T1098 / T1136);
  audits switched off or dropped (T1562.002); a burst of failed logins
  (18456 / 33205 ``LGIF``, T1110).
* **Signed-binary proxy execution** (T1218 / T1202 / T1220 / T1105 / T1059.005 /
  T1059.007) — ``rundll32`` with ``url`` / ``ieframe`` / ``shdocvw`` (non-web
  target), ``zipfldr``, ``advpack``, ``pcwutl``; ``/i:http`` scriptlets (also from a
  renamed ``regsvr32``); ``pcalua -a``; ``explorer /root,``; ``vshadow -exec``;
  ``forfiles /c cmd``; ``wmic /format:`` from a URL; ``msxsl``;
  ``desktopimgdownldr /lockscreenurl:``; the JScript9 engine GUID; ``wscript /e:``
  on a file with a non-script extension. MEDIUM.
* **LSASS dump from a script or tool** (T1003.001) — ``MiniDumpWriteDump`` near
  ``lsass``, ``rdrleakdiag /fullmemdmp``, ``Out-Minidump``. HIGH.
* **File hidden with attrib** (T1564.001) — ``attrib +h``. LOW.
* **SSH password guessing** (T1110) — a burst of Windows OpenSSH (event 4)
  failed-password / invalid-user lines.
* **Kerberos password guessing** (T1110) — a burst of 4771 bad-password /
  4768 unknown-account failures from one source; **AS-REP roasting**
  (T1558.004) — 4768 TGT issued without pre-authentication.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from .privesc import _process, _texts
from .sysmon import _channel, _f, _findings, _ts

#: (group key, techniques, severity, pattern) — checked on the lower-cased text.
_PATTERNS: list[tuple[str, list[str], Severity, re.Pattern]] = [
    ("defoff", ["T1562.001"], Severity.MEDIUM, re.compile(
        r"(set|add)-mppreference\s[^|;]*-(disable\w+\s+(\$true|1)\b|exclusion\w*\s|"
        r"\w*threatdefaultaction\s+(6|allow)\b|puaprotection\s+(0|disable)|"
        r"enablecontrolledfolderaccess\s+disable)|"
        r"commandinvocation\((set|add)-mppreference\).*name=\"(disable\w+\"; value=\"true|"
        r"exclusion\w*\"|\w*threatdefaultaction\"; value=\"(allow|6)\")")),
    ("defoff", ["T1562.001"], Severity.MEDIUM, re.compile(
        r"\bsc(\.exe)?\"?\s+config\s+\"?(windefend|sense|wdnissvc|wdboot|wdfilter|mpssvc|"
        r"wscsvc|securityhealthservice|eventlog|sysmon\w*)\"?\s+start=\s*disabled|"
        r"fltmc(\.exe)?\"?\s+unload\s+sysmon|\bsysmon(64)?(\.exe)?\"?\s+-u\b")),
    ("defoff", ["T1562.002"], Severity.MEDIUM, re.compile(
        r"auditpol(\.exe)?\"?\s+/(clear|remove)\b|"
        r"auditpol(\.exe)?\"?\s[^|]*/set\s[^|]*/(success|failure):\s*disable")),
    ("defoff", ["T1562.004"], Severity.MEDIUM, re.compile(
        r"set-netfirewallprofile\s[^|;]*-enabled\s+(\$?false|0)\b|"
        r"netsh(\.exe)?\"?\s+(advfirewall\s+set\s+\S+\s+state\s+off|"
        r"firewall\s+set\s+opmode\s+(mode=)?disable)")),
    ("defoff", ["T1070.001"], Severity.MEDIUM, re.compile(
        r"\b(clear|remove)-eventlog\s|wevtutil(\.exe)?\"?\s+(cl|clear-log)\s")),
    ("svcmod", ["T1543.003"], Severity.MEDIUM, re.compile(
        r"\bnew-service\s+[^|]*-binarypathname|commandinvocation\(new-service\)|"
        r"\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?(create|config)\s+\S+\s[^|]*binpath=|"
        r"\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?failure\s+\S+\s[^|]*command=|"
        r"\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?sdset\s|"
        r"(reg(\.exe)?\"?\s+add|set-itemproperty|new-itemproperty)\s[^|]*"
        r"\\services\\[^\\|]+(\\security\b|\"?\s[^|]*(imagepath|failurecommand|servicedll)\b)")),
    ("wmisub", ["T1546.003"], Severity.MEDIUM, re.compile(
        r"register-(wmievent|cimindicationevent)\s|"
        r"(set-wmiinstance|new-ciminstance|wmic)[^|]*root[\\/]+subscription")),
    ("impacket", ["T1021.002", "T1047"], Severity.HIGH, re.compile(
        r"1>\s*\\\\127\.0\.0\.1\\admin\$\\__\d")),
    ("impacket", ["T1021.002", "T1569.002"], Severity.HIGH, re.compile(
        r"\\\\127\.0\.0\.1\\c\$\\__output")),
    ("obfusc", ["T1027"], Severity.MEDIUM, re.compile(
        r"\$pshome\[\s*\d+\s*\]\s*\+\s*\$pshome\[|\$shellid\[\s*\d+\s*\]\s*\+|"
        r"\$env:comspec\[\s*\d+|"
        r"\(\s*'\d{2,3}[^0-9'\s]\d{2,3}[^0-9'\s]\d{2,3}[^0-9'\s]\d{2,3}|"
        r"\(\s*'[a-z-]{1,4}'\s*\+\s*'[a-z-]{1,4}'\s*\+\s*'[a-z-]{1,4}'\s*\)|"
        r"\becho\s+tvqqaa")),
    ("obfusc", ["T1027", "T1059.007"], Severity.MEDIUM, re.compile(
        r"/e:(jscript|vbscript)\.encode\b")),
    ("kerberoast", ["T1558.003"], Severity.HIGH, re.compile(
        r"kerberosrequestorsecuritytoken|invoke-kerberoast")),
    ("spn", ["T1087.002"], Severity.MEDIUM, re.compile(
        r"setspn(\.exe)?\"?\s[^|]*-q\s+\*/\*")),
    ("spn", ["T1098", "T1558.003"], Severity.MEDIUM, re.compile(
        r"setspn(\.exe)?\"?\s+-[as]\s+\S+/\S+\s+\S+")),
    ("discover", ["T1069"], Severity.LOW, re.compile(
        r"\b(get-adgroupmember|get-localgroupmember|get-netlocalgroup(member)?|"
        r"get-domaingroupmember)\s")),
    # Single discovery commands — LOW context, never an alarm on its own: what an
    # intruder (and an administrator) runs to learn accounts, groups, shares,
    # password policy and security settings.
    ("discover", ["T1087", "T1069"], Severity.LOW, re.compile(
        r"\bnet1?(\.exe)?\"?\s+(user|group|localgroup)\b[^|]*(/domain|\badministrators?\b|"
        r"domain admins|enterprise admins)")),
    ("discover", ["T1201"], Severity.LOW, re.compile(r"\bnet1?(\.exe)?\"?\s+accounts\b")),
    ("discover", ["T1135"], Severity.LOW, re.compile(r"\bnet1?(\.exe)?\"?\s+(view|share)\b")),
    ("discover", ["T1033"], Severity.LOW, re.compile(r"\bwhoami(\.exe)?\"?\s+/(all|groups|priv)\b")),
    ("discover", ["T1016"], Severity.LOW, re.compile(
        r"netsh(\.exe)?\"?\s+(advfirewall\s+(firewall\s+)?show|firewall\s+show)\b|"
        r"auditpol(\.exe)?\"?\s+/get\b")),
    ("discover", ["T1482"], Severity.LOW, re.compile(
        r"activedirectory\.forest\]::getcurrentforest|getalltrustrelationships|"
        r"\b(get-adtrust|get-domaintrust|get-foresttrust)\b|nltest[^|]*/domain_trusts")),
    ("misc", ["T1563.002"], Severity.MEDIUM, re.compile(r"\btscon(\.exe)?\"?\s+\d+\s+/dest:")),
    ("misc", ["T1053.002"], Severity.MEDIUM, re.compile(
        r"\bat(\.exe)?\"?\s+\d{1,2}:\d{2}\s[^|]*/interactive")),
    ("misc", ["T1040"], Severity.MEDIUM, re.compile(
        r"pktmon(\.exe)?\"?\s+(filter\s+add|start)\b|netsh(\.exe)?\"?\s+trace\s+start\s[^|]*"
        r"capture=yes")),
    ("misc", ["T1003.003"], Severity.MEDIUM, re.compile(r"diskshadow(\.exe)?\"?\s+/s\s")),
    ("misc", ["T1068"], Severity.HIGH, re.compile(
        r"add-printerport\s[^|;]*-name\s+\S*\.dll\b|"
        r"commandinvocation\(add-printerport\).*value=\"[^\"]*\.dll\"")),
    ("misc", ["T1021.003"], Severity.MEDIUM, re.compile(
        r"gettypefromprogid\(\s*[\"']mmc20\.application(\.1)?[\"']\s*,|"
        r"gettypefromclsid\(\s*[\"']?\{?(9ba05972-f6a8-11cf-a442-00a0c90a8f39|"
        r"c08afd90-f2a1-11d1-8455-00a0c91f3880)\}?[\"']?\s*,")),
    ("misc", ["T1021.002"], Severity.LOW, re.compile(
        r"\bnet1?(\.exe)?\"?\s+use\s[^|]*\\\\[^\\\s]+\\(admin|c|ipc)\$")),
    ("misc", ["T1197"], Severity.MEDIUM, re.compile(
        r"start-bitstransfer\s[^|;]*-source\s+[\"']?https?://")),
    ("proxyexec", ["T1218"], Severity.MEDIUM, re.compile(
        r"(url|ieframe|shdocvw)\.dll\"?\s*,\s*(openurl|fileprotocolhandler)\s+\"?(?!https?:)\S|"
        r"zipfldr\.dll\"?\s*,\s*routethecall|advpack\.dll\"?\s*,\s*(registerocx|launchinfsection)|"
        r"pcwutl\.dll\"?\s*,\s*launchapplication|\s/i:\s*\"?https?://")),
    ("proxyexec", ["T1105"], Severity.MEDIUM, re.compile(
        r"desktopimgdownldr(\.exe)?\"?\s[^|]*/lockscreenurl:\s*\"?https?://")),
    ("proxyexec", ["T1202"], Severity.MEDIUM, re.compile(
        r"pcalua(\.exe)?\"?\s+-a\s|\bexplorer(\.exe)?\"?\s+/root,\s*\"?[^\"\s]+\.(exe|bat|cmd|ps1)|"
        r"vshadow(\.exe)?\"?\s[^|]*-exec=|\bforfiles(\.exe)?\"?\s[^|]*/c\s+\"?cmd")),
    ("proxyexec", ["T1220"], Severity.MEDIUM, re.compile(
        r"wmic(\.exe)?\"?\s[^|]*/format:\s*\"?(https?://|\\\\)|\bmsxsl(\.exe)?\"?\s+\S+\s+\S+")),
    ("proxyexec", ["T1059.007"], Severity.MEDIUM, re.compile(
        r"//e:\{?16d51579-a30b-4c8b-a276-0ff4dc41e755")),
    ("proxyexec", ["T1059.005"], Severity.MEDIUM, re.compile(
        r"(wscript|cscript)(\.exe)?\"?\s[^|]*/e:(vbs|vbscript|jscript|javascript)\s+\"?\S+"
        r"\.(ico|jpg|jpeg|png|gif|bmp|txt|log|dat|tmp|bin|doc|pdf)\b")),
    ("creddump", ["T1003.001"], Severity.HIGH, re.compile(
        r"minidumpwritedump[\s\S]{0,4000}lsass|lsass[\s\S]{0,4000}minidumpwritedump|"
        r"rdrleakdiag(\.exe)?\"?\s[^|]*/fullmemdmp|out-minidump\b")),
    ("hide", ["T1564.001"], Severity.LOW, re.compile(r"\battrib(\.exe)?\"?\s+(\+s\s+)?\+h\b")),
    ("uaccmd", ["T1548.002"], Severity.HIGH, re.compile(
        r"(reg(\.exe)?\"?\s+add|set-itemproperty|new-itemproperty|new-item)\s+[\"']?"
        r"(hkcu|hkey_current_user|hkcu:)\\software\\classes\\(ms-settings|mscfile|exefile|"
        r"folder|launcher\.systemsettings|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)\\shell\\"
        r"(open|runas)\\command")),
    # Auto-elevating Windows installers handed a file from a temp folder: how
    # UAC-bypass kits (UACMe, WinPwnage) get their DLL / task into a protected place.
    ("uacinst", ["T1548.002"], Severity.MEDIUM, re.compile(
        r"wusa(\.exe)?\"?\s[^|]*/extract:|"
        r"wusa(\.exe)?\"?\s[^|]*\\temp\\[^\"|]*\.(msu|tmp)\b|"
        r"pkgmgr(\.exe)?\"?\s[^|]*/n:\s*\"?[^\"|]*\\temp\\|"
        r"dism(\.exe)?\"?\s[^|]*/apply-unattend:\s*\"?[^\"|]*\\temp\\|"
        r"\bmmc(\.exe)?\"?\s[^|]*\\temp\\[^\"|]*\.msc\b|"
        r"makecab(\.exe)?\"?\s[^|]*\.exe\.manifest\b")),
    # Not an Inno Setup installer registering its own task from its unpack
    # folder (Temp\is-XXXX.tmp\, e.g. K-Lite Codec Pack's updater).
    ("uacinst", ["T1548.002", "T1053.005"], Severity.MEDIUM, re.compile(
        r"schtasks(\.exe)?\"?\s[^|]*/create\s[^|]*/xml\s+\"?"
        r"(?![^\"|]*\\temp\\is-[a-z0-9]+\.tmp\\)[^\"|]*\\temp\\")),
    ("ifeo", ["T1546.012"], Severity.MEDIUM, re.compile(
        r"reg(\.exe)?\"?\s+add\s[^|]*(\\image file execution options\\[^|]*/v\s+\"?"
        r"(debugger|globalflag)\b|\\silentprocessexit\\[^|]*/v\s+\"?monitorprocess\b)")),
    # Initial access: a script / shortcut run straight from an Outlook attachment
    # cache, or from the temporary folder Explorer / WinRAR / 7-Zip open an
    # archive into (a zipped attachment double-clicked).
    ("phish", ["T1566.001", "T1204.002"], Severity.MEDIUM, re.compile(
        r"\\inetcache\\content\.outlook\\|\\olk[0-9a-f]{3,}\\[^\\\"]+\."
        r"(js|jse|vbs|vbe|wsf|hta|lnk|bat|cmd|ps1|exe|scr|iso|img|one)\b|"
        r"\\(temp\d*_[^\\]+\.(zip|rar|7z)|rar\$ex[a-z0-9.]+|7z[a-z0-9]{6,})\\[^|]*\."
        r"(js|jse|vbs|vbe|wsf|hta|lnk|bat|cmd|ps1|scr)\b")),
    # Collection: password-protected archives (staging for exfiltration),
    # screen capture, clipboard, keystrokes, mailbox files.
    ("collect", ["T1560.001"], Severity.MEDIUM, re.compile(
        r"\b7z[a-z]?(\.exe)?\"?\s+a\s[^|]*\s-p\S*|\b(win)?rar(\.exe)?\"?\s+a\s[^|]*\s-h?p\S*|"
        r"\bzip\s+(-[a-z]+\s+)*-[a-z]*e[a-z]*\s")),
    ("collect", ["T1113"], Severity.MEDIUM, re.compile(r"\bcopyfromscreen\b")),
    ("collect", ["T1115"], Severity.LOW, re.compile(
        r"\bget-clipboard\b|clipboard\]::gettext\b")),
    ("collect", ["T1056.001"], Severity.HIGH, re.compile(
        r"\bgetasynckeystate\b|\bsetwindowshookex[aw]?\s*\(\s*(13|0xd)\b")),
    ("collect", ["T1114.001"], Severity.MEDIUM, re.compile(
        r"\b(copy|xcopy|robocopy|copy-item|move|move-item|compress-archive)\b[^|]*\.(pst|ost)\b")),
    # Searching files for passwords and keys.
    ("credhunt", ["T1552.001"], Severity.MEDIUM, re.compile(
        r"\bfindstr(\.exe)?\"?\s+(/[a-z]+\s+)*/[a-z]*s[a-z]*\s[^|]*\b(password|passwd|pwd|"
        r"parola|şifre|sifre|kennwort)\b|"
        r"\bselect-string\s[^|]*-pattern\s+[\"']?[^\"'|]*(password|passwd|parola)|"
        r"\bdir(\.exe)?\s+(/[a-z]+\s+)*/s\s[^|]*\*\.(kdbx|pfx|p12|ppk|rdg)\b|"
        r"\bget-childitem\s[^|]*-(include|filter)\s+[^|]*\*\.(kdbx|pfx|p12|ppk|rdg)\b")),
]
_ACCESSIBILITY = re.compile(r"\\(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)"
                            r"\.exe")
_SQL_STATEMENT = re.compile(r"\nstatement:(.*?)(\n[a-z_]+:|$)", re.S)
_SQL_PATTERNS: list[tuple[str, list[str], Severity, re.Pattern]] = [
    ("sqlexec", ["T1505.001"], Severity.HIGH, re.compile(
        r"\bxp_cmdshell\b|\bcreate\s+assembly\b|"
        r"sp_configure\s+'?(xp_cmdshell|clr enabled|ole automation procedures)'?\s*,\s*1")),
    ("sqlacct", ["T1098"], Severity.MEDIUM, re.compile(
        r"alter\s+(server\s+)?role\s+\S+\s+add\s+member|sp_add(srv)?rolemember|"
        r"alter\s+login\s+\S+\s+enable")),
    ("sqlacct", ["T1136"], Severity.MEDIUM, re.compile(r"\bcreate\s+(login|user)\s")),
    ("sqlaudit", ["T1562.002"], Severity.MEDIUM, re.compile(
        r"\bdrop\s+(server\s+audit|(server|database)\s+audit\s+specification)\b|"
        r"\balter\s+(server\s+audit|(server|database)\s+audit\s+specification)\s[^;]*"
        r"state\s*=\s*off")),
]
#: What a software installer runs: ``sc create`` of a plain program in System32 /
#: Program Files, nothing else on the line (seen on clean systems).
_INSTALLER_SC_CREATE = re.compile(
    r"^\"?([a-z]:\\windows\\system32\\)?sc(\.exe)?\"?\s+create\s+\S+\s+binpath=\s*\"?"
    r"[a-z]:\\(windows\\system32|program files( \(x86\))?)\\[^\"|&;%]+\.exe\"?"
    r"(\s+(start|type|displayname)=\s*\S+)*\s*$")
_SQL_DANGEROUS = {"xp_cmdshell", "ole automation procedures", "clr enabled",
                  "external scripts enabled", "ad hoc distributed queries"}


def _command_text(event: TimelineEvent) -> str:
    """The command / script text of one event, lower-cased ("" if none)."""
    proc = _process(event)
    if proc is not None:
        return proc[2]
    channel = _channel(event)
    if "powershell" in channel:
        if event.event_id == 4104:
            return _f(event, "ScriptBlockText").lower()
        if event.event_id in (4103, 800):
            return _texts(event)
    return ""


def _data_values(event: TimelineEvent) -> list[str]:
    """The unnamed ``<Data>`` values of a classic event (e.g. SQL Server 15457)."""
    try:
        data = (json.loads(event.raw.get("Payload") or "{}").get("EventData") or {}).get("Data")
    except (TypeError, ValueError, AttributeError):
        return []
    if isinstance(data, dict):
        data = data.get("#text")
    if isinstance(data, str):
        return [data]
    if isinstance(data, list):
        return [d.get("#text", "") if isinstance(d, dict) else str(d) for d in data]
    return []


def _excerpt(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())
    return text[:limit] + (" …" if len(text) > limit else "")


def _application(event: TimelineEvent, *ids: int) -> bool:
    return event.event_id in ids and _channel(event) == "application"


@rule
def detect_command_patterns(events: list[TimelineEvent], config: DetectionConfig
                            ) -> list[Finding]:
    """Command lines and PowerShell text matching the narrow pattern table."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    techniques: dict[tuple, set[str]] = defaultdict(set)
    severity: dict[tuple, Severity] = {}
    for event in events:
        text = _command_text(event)
        if not text:
            continue
        for key, tech, sev, rx in _PATTERNS:
            if rx.search(text):
                if key == "svcmod" and _INSTALLER_SC_CREATE.search(text):
                    break
                group = (key, event.host)
                groups[group].append(event)
                techniques[group].update(tech)
                if key == "ifeo" and _ACCESSIBILITY.search(text):
                    techniques[group].add("T1546.008")
                severity[group] = max(severity.get(group, sev), sev)
                break
    out: list[Finding] = []
    for (key, host), items in groups.items():
        out += _findings(config, key, sorted(techniques[(key, host)]), severity[(key, host)],
                         {host: items}, lambda e: f"{_ts(e)} {_excerpt(_command_text(e))}",
                         prefix="cmd")
    return out


@rule
def detect_sql_server_abuse(events: list[TimelineEvent], config: DetectionConfig
                            ) -> list[Finding]:
    """SQL Server: dangerous option switched on (15457) and audited statements (33205)."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    techniques: dict[tuple, set[str]] = defaultdict(set)
    severity: dict[tuple, Severity] = {}
    for event in events:
        if _application(event, 15457):
            data = _data_values(event)
            if (len(data) >= 3 and data[0].strip().lower() in _SQL_DANGEROUS
                    and data[-1].strip() == "1"):
                group = ("sqlexec", event.host)
                groups[group].append(event)
                techniques[group].add("T1505.001")
                severity[group] = Severity.HIGH
            continue
        if not _application(event, 33205):
            continue
        match = _SQL_STATEMENT.search(_texts(event).replace("\r", ""))
        statement = match.group(1) if match else ""
        for key, tech, sev, rx in _SQL_PATTERNS:
            if statement and rx.search(statement):
                group = (key, event.host)
                groups[group].append(event)
                techniques[group].update(tech)
                severity[group] = max(severity.get(group, sev), sev)
                break

    def describe(e: TimelineEvent) -> str:
        found = _SQL_STATEMENT.search(_texts(e).replace("\r", ""))
        return f"{_ts(e)} {_excerpt(found.group(1) if found else _texts(e))}"

    out: list[Finding] = []
    for (key, host), items in groups.items():
        out += _findings(config, key, sorted(techniques[(key, host)]), severity[(key, host)],
                         {host: items}, describe, prefix="cmd")
    return out


def _bursts(items: list[TimelineEvent], window: timedelta, threshold: int
            ) -> list[TimelineEvent]:
    """The largest run of ``items`` inside ``window`` if it reaches ``threshold``."""
    items = sorted(items)
    best: list[TimelineEvent] = []
    start = 0
    for end in range(len(items)):
        while items[end].timestamp - items[start].timestamp > window:
            start += 1
        if end - start + 1 > len(best):
            best = items[start:end + 1]
    return best if len(best) >= threshold else []


def _sql_failed_login(event: TimelineEvent) -> bool:
    return _application(event, 18456) or (
        _application(event, 33205) and "action_id:lgif" in _texts(event))


def _ssh_failure(event: TimelineEvent) -> bool:
    if event.event_id != 4 or "openssh" not in _channel(event):
        return False
    text = _f(event, "payload").lower()
    return text.startswith(("failed password", "invalid user", "failed publickey"))


def _kerberos_failure(event: TimelineEvent) -> bool:
    if event.event_id not in (4768, 4771) or _channel(event) != "security":
        return False
    status = _f(event, "Status").strip().lower()
    return (event.event_id == 4771 and status == "0x18") or (
        event.event_id == 4768 and status in ("0x6", "0x12"))


@rule
def detect_password_guessing_extra(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """Bursts of SQL Server and Windows OpenSSH failed logins (per server) and of
    Kerberos pre-authentication / unknown-account failures (per source address)."""
    window = timedelta(minutes=config.brute_force_window_minutes)
    threshold = max(config.brute_force_threshold, 5)
    sql: dict = defaultdict(list)
    ssh: dict = defaultdict(list)
    kerberos: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if _sql_failed_login(event):
            sql[event.host].append(event)
        elif _ssh_failure(event):
            ssh[event.host].append(event)
        elif _kerberos_failure(event):
            kerberos[(event.host, _f(event, "IpAddress"))].append(event)
    sql_hits = {host: burst for host, items in sql.items()
                if (burst := _bursts(items, window, threshold))}
    ssh_hits = {host: burst for host, items in ssh.items()
                if (burst := _bursts(items, window, threshold))}
    krb_hits: dict = defaultdict(list)
    for (host, _ip), items in kerberos.items():
        krb_hits[host] += _bursts(items, window, threshold)
    krb_hits = {h: v for h, v in krb_hits.items() if v}
    return (_findings(config, "sqlguess", ["T1110"], Severity.MEDIUM, sql_hits,
                      lambda e: f"{_ts(e)} {_excerpt(_texts(e), 120)}", prefix="cmd")
            + _findings(config, "sshguess", ["T1110"], Severity.MEDIUM, ssh_hits,
                        lambda e: f"{_ts(e)} {_excerpt(_f(e, 'payload'), 120)}", prefix="cmd")
            + _findings(config, "krbguess", ["T1110"], Severity.MEDIUM, krb_hits,
                        lambda e: f"{_ts(e)} [{e.event_id} {_f(e, 'Status')}] "
                                  f"{_f(e, 'TargetUserName')} <- {_f(e, 'IpAddress')}",
                        prefix="cmd"))


@rule
def detect_asrep_roasting(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """4768: a TGT issued without Kerberos pre-authentication (PreAuthType 0)."""
    hits: dict = defaultdict(list)
    for event in events:
        if (event.event_id == 4768 and _channel(event) == "security"
                and _f(event, "Status").strip().lower() == "0x0"
                and _f(event, "PreAuthType").strip() == "0"):
            hits[event.host].append(event)
    return _findings(config, "asrep", ["T1558.004"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'TargetUserName')} <- {_f(e, 'IpAddress')}",
                     prefix="cmd")
