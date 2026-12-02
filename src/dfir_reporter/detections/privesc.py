"""Privilege-escalation and execution-hijack rules over Sysmon and Security 4688.

Built from the privilege-escalation gaps of the public EVTX attack corpora (see
``benchmarks/attack_corpus_rate.py``). Each rule groups per host and keys on a
narrow, documented signature — an exact registry path, an exact parent process —
so routine administration does not trigger it:

* **UAC bypass registry hijack** (T1548.002) — Sysmon 13: a per-user
  ``shell\\open\\command`` handler of a class that auto-elevating Windows binaries
  read (``ms-settings``, ``mscfile``, ``exefile``, ``Folder``,
  ``Launcher.SystemSettings``, the WSReset AppX class), a per-user ``windir`` /
  ``SystemRoot`` environment override, or a per-user ``App Paths\\control.exe``. HIGH.
* **Auto-elevating binary starts a shell** (T1548.002) — Sysmon 1 / 4688:
  ``fodhelper``, ``eventvwr``, ``sdclt``, ``ComputerDefaults``, ``WSReset``,
  ``slui``, ``changepk``, ``CompMgmtLauncher`` or ``consent`` as the parent of a
  shell or script host; ``wusa /extract`` into the Windows folder; a program run
  from a look-alike ``C:\\Windows \\`` folder (trailing space). HIGH / MEDIUM.
* **System or server process starts a shell** — LSASS, SMSS, WinInit, the
  print spooler or WerFault (T1068); Winlogon or an accessibility binary
  (T1546.008); a web server worker (T1505.003); SQL Server (T1505.001); the
  WMI provider host (T1047); WinRS / PowerShell-remoting hosts (T1021.006, the
  latter LOW: any child); MMC started through DCOM (T1021.003); Internet Explorer
  (T1203) or ``ftp.exe`` (T1202).
* **Named-pipe impersonation** (T1134.001) — Sysmon 17 / 18 pipe names that
  embed a second ``\\pipe\\`` path (the PrintSpoofer / Potato trick), or a
  command that echoes into ``\\\\.\\pipe\\`` (Meterpreter ``getsystem``). HIGH.
  PsExec / RemCom / PAExec service pipes (``…-stdin``) — T1569.002, MEDIUM.
* **DLL planted next to a trusted binary** (T1574.002, plus T1548.002 when the
  loader auto-elevates) — Sysmon 7: a DLL that Windows normally loads from
  System32 (``cryptbase``, ``winmm``, ``ntwdblib`` …) loaded from another folder,
  ``wow64log.dll`` loaded at all, or a Windows binary loading a DLL from a
  temporary folder; ``wuauclt`` loading a DLL from outside Windows (T1218). MEDIUM.
* **Accessibility binary replaced** (T1546.008) — Sysmon 11: ``sethc``,
  ``utilman``, ``osk`` … written by a process other than the Windows servicing
  stack. HIGH.
* **Printer driver folder abuse** (T1068) — Sysmon 11 / 13: a DLL dropped into
  ``spool\\drivers`` by a process other than the spooler, or a printer's
  ``SpoolDirectory`` / ``CopyFiles`` module pointed into it. MEDIUM.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from ..parsers.pshistory_parser import POWERSHELL, command_image
from ..parsers.pshistory_parser import SOURCE_ARTIFACT as PSHISTORY
from .sysmon import _channel, _f, _findings, _mentions, _sysmon, _ts

_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
#: Chromium starts native-messaging hosts (password managers, smart-card
#: helpers) through ``cmd /d /c host.exe chrome-extension://…``: not a shell
#: the page asked for.
_NATIVE_MESSAGING = re.compile(r"chrome-extension://|moz-extension://|--parent-window=")
_RECON = {"whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe", "nltest.exe",
          "tasklist.exe", "netstat.exe", "quser.exe", "certutil.exe", "bitsadmin.exe",
          "hostname.exe"}
_AUTO_ELEVATE = {"fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe",
                 "compmgmtlauncher.exe", "wsreset.exe", "slui.exe", "changepk.exe",
                 "consent.exe"}
#: Binaries that auto-elevate and are known DLL-hijack hosts for UAC bypasses.
_ELEVATED_LOADERS = _AUTO_ELEVATE | {"sysprep.exe", "migwiz.exe", "mcx2prov.exe",
                                     "cliconfg.exe", "winsat.exe", "mmc.exe", "pkgmgr.exe",
                                     "dism.exe", "taskhostw.exe", "werfault.exe", "wusa.exe",
                                     "oobe.exe", "setupsqm.exe"}
#: (parent base names, allowed children, techniques, severity, message key).
_PARENTS = [
    ({"lsass.exe", "smss.exe", "wininit.exe", "csrss.exe", "spoolsv.exe", "werfault.exe",
      "searchindexer.exe"}, _SHELLS, ["T1068"], Severity.HIGH, "sysshell"),
    ({"winlogon.exe", "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe",
      "displayswitch.exe", "atbroker.exe"}, _SHELLS | {"whoami.exe"}, ["T1546.008"],
     Severity.HIGH, "sysshell"),
    ({"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat.exe", "tomcat8.exe",
      "tomcat9.exe", "umworkerprocess.exe"}, _SHELLS | _RECON, ["T1505.003"], Severity.HIGH,
     "webshell"),
    ({"sqlservr.exe"}, _SHELLS | _RECON, ["T1505.001"], Severity.MEDIUM, "webshell"),
    ({"wmiprvse.exe"}, _SHELLS - {"cmd.exe"} | {"rundll32.exe"}, ["T1047"], Severity.MEDIUM,
     "remshell"),
    ({"winrshost.exe"}, _SHELLS | _RECON, ["T1021.006"], Severity.MEDIUM, "remshell"),
    # Not "any child": remote management (and DC promotion) runs dism, sc …
    ({"wsmprovhost.exe"}, _SHELLS | _RECON, ["T1021.006"], Severity.LOW, "remshell"),
    ({"iexplore.exe"}, _SHELLS, ["T1203"], Severity.MEDIUM, "clientshell"),
    # A script opened from the download bar starts with the browser as parent:
    # the user ran what the page delivered (or the browser was exploited).
    (_BROWSERS, _SHELLS, ["T1189", "T1204.002"], Severity.MEDIUM, "clientshell"),
    ({"ftp.exe"}, _SHELLS, ["T1202"], Severity.MEDIUM, "clientshell"),
]
#: Children never reported for a "any child" parent row.
_ANY_CHILD_SKIP = {"conhost.exe", "werfault.exe"}
_UAC_KEY = re.compile(
    r"^(hku|hkcu|hkey_users|hkey_current_user)\\.*("
    r"(_classes|\\software\\classes)\\(ms-settings|mscfile|exefile|folder|"
    r"launcher\.systemsettings|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)\\shell\\(open|runas)"
    r"\\command\\|"
    r"\\(volatile )?environment\\(windir|systemroot)$|"
    r"\\software\\microsoft\\windows\\currentversion\\app paths\\control\.exe\\)")
_HINT_UAC = ("classes", "environment", "app paths")
_HINT_PIPE = ("pipe",)
_HINT_PRINT = ("print",)
_WUSA_EXTRACT = re.compile(r"\bwusa(\.exe)?\"?\s.*/extract:\s*\"?[a-z]:\\windows\\")
_MOCK_WINDOWS = re.compile(r"^[a-z]:\\windows \\")
_PIPE_IN_PIPE = re.compile(r"^\\[^\\]+\\pipe\\")
#: PsExec-style service pipes: <service>-<host>-<pid>-stdin|stdout|stderr, RemCom, PAExec.
_PSEXEC_PIPE = re.compile(r"^\\[^\\]+-[^\\]+-\d+-std(in|out|err)$|^\\remcom_communica|^\\paexec")
_ECHO_TO_PIPE = re.compile(r"echo\s+\S+\s*>\s*\\\\\.\\pipe\\")
#: DLL name -> folders it legitimately loads from (substring of the lower-cased dir).
_HIJACK_DLLS = {
    "cryptbase.dll": (), "ntwdblib.dll": (), "winmm.dll": (), "dismcore.dll": ("\\dism",),
    "npmproxy.dll": (), "cdpsgshims.dll": (), "wbemcomn.dll": ("\\wbem",),
    "mscoree.dll": (), "wwlib.dll": ("\\microsoft office\\",),
    "comctl32.dll": ("\\winsxs\\",),
}
_SYSTEM_DLL_DIRS = ("\\windows\\system32", "\\windows\\syswow64")
_TEMP_DIRS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\")
#: The malicious-software removal tool unpacks its engine into Windows\\Temp.
_DLL_LOADERS_EXCLUDED = {"rundll32.exe", "regsvr32.exe", "msiexec.exe", "mrt.exe"}
_ACCESSIBILITY = re.compile(r"\\windows\\(system32|syswow64)\\(sethc|utilman|osk|magnify|"
                            r"narrator|displayswitch|atbroker)\.exe$")
_SERVICING = ("\\windows\\servicing\\", "\\windows\\winsxs\\", "\\tiworker.exe",
              "\\trustedinstaller.exe", "\\msiexec.exe")
_SPOOL_DRIVERS = "\\spool\\drivers\\"
_SPOOL_DRIVER_VERSION = re.compile(r"\\spool\\drivers\\[^\\]+\\\d+\\")
_PRINTER_KEY = re.compile(r"\\print\\printers\\[^\\]+\\(spooldirectory$|copyfiles\\.*\\module$)")


def _base(path: str) -> str:
    return path.lower().replace("/", "\\").rsplit("\\", 1)[-1]


def _norm(path: str) -> str:
    return path.lower().replace("/", "\\").strip().strip('"')


def _process(event: TimelineEvent) -> tuple[str, str, str, str] | None:
    """``(image, parent, command line, parent command line)`` of a 4688 /
    Sysmon 1 event, lower-cased; ``None`` for other events."""
    if event.event_id == 4688 and _channel(event) == "security":
        return (_norm(_f(event, "NewProcessName")), _norm(_f(event, "ParentProcessName")),
                _f(event, "CommandLine").lower(), "")
    if _sysmon(event, 1):
        return (_norm(_f(event, "Image")), _norm(_f(event, "ParentImage")),
                _f(event, "CommandLine").lower(), _f(event, "ParentCommandLine").lower())
    if event.source_artifact == PSHISTORY:   # typed at a PowerShell prompt
        command = str(event.raw.get("Command") or "")
        return (_norm(command_image(command)), POWERSHELL, command.lower(), "")
    return None


def _proc_line(event: TimelineEvent) -> str:
    proc = _process(event)
    if not proc:
        return _ts(event)
    image, parent, cmd, _ = proc
    return f"{_ts(event)} {_base(parent) or '?'} -> {cmd[:160] or image}"


@rule
def detect_uac_bypass_registry(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """Sysmon 13: a per-user handler or environment value read by auto-elevating binaries."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_sysmon(event, 13) and _mentions(event, _HINT_UAC)
                and _UAC_KEY.search(_f(event, "TargetObject").lower())):
            hits[event.host].append(event)
    return _findings(config, "uacreg", ["T1548.002"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')}: {_f(e, 'TargetObject')} = "
                               f"{_f(e, 'Details')[:120]}")


@rule
def detect_uac_bypass_process(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """An auto-elevating binary starting a shell, ``wusa /extract`` into the
    Windows folder, or a program run from a look-alike ``C:\\Windows \\`` folder."""
    high: dict = defaultdict(list)
    medium: dict = defaultdict(list)
    for event in events:
        proc = _process(event)
        if proc:
            image, parent, cmd, _ = proc
            if ((_base(parent) in _AUTO_ELEVATE and _base(image) in _SHELLS)
                    or _MOCK_WINDOWS.match(image) or _MOCK_WINDOWS.match(parent)):
                high[event.host].append(event)
            elif _WUSA_EXTRACT.search(cmd):
                medium[event.host].append(event)
        elif _sysmon(event, 11) and _MOCK_WINDOWS.match(_norm(_f(event, "TargetFilename"))):
            high[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return (_proc_line(e) if _process(e)
                else f"{_ts(e)} {_f(e, 'Image')} -> {_f(e, 'TargetFilename')}")

    return (_findings(config, "uacproc", ["T1548.002"], Severity.HIGH, high, describe)
            + _findings(config, "uacproc", ["T1548.002"], Severity.MEDIUM, medium, describe))


@rule
def detect_unusual_parent_shell(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """A system, server or remote-management process as the parent of a shell."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        proc = _process(event)
        if not proc:
            continue
        image, parent, _cmd, parent_cmd = proc
        child, par = _base(image), _base(parent)
        for index, (parents, children, _tech, _sev, _key) in enumerate(_PARENTS):
            if par in parents and (child in children if children is not None
                                   else child not in _ANY_CHILD_SKIP) and not (
                    par in _BROWSERS and _NATIVE_MESSAGING.search(_cmd)):
                groups[(index, event.host)].append(event)
                break
        else:
            if par == "mmc.exe" and "-embedding" in parent_cmd and child in _SHELLS:
                groups[(-1, event.host)].append(event)
    out: list[Finding] = []
    for (index, host), items in groups.items():
        if index < 0:
            techniques, severity, key = ["T1021.003"], Severity.MEDIUM, "remshell"
        else:
            _p, _c, techniques, severity, key = _PARENTS[index]
        out += _findings(config, key, techniques, severity, {host: items}, _proc_line)
    return out


def _texts(event: TimelineEvent) -> str:
    """All string values of the event payload, lower-cased and space-joined."""
    try:
        data = json.loads(event.raw.get("Payload") or "{}")
    except (TypeError, ValueError):
        return str(event.raw.get("Payload") or "").lower()
    out: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            out.append(node)

    walk(data)
    return " ".join(out).lower()


@rule
def detect_named_pipe_impersonation(events: list[TimelineEvent], config: DetectionConfig
                                    ) -> list[Finding]:
    """Sysmon 17 / 18 nested ``\\pipe\\`` names or a command echoing into a pipe
    (impersonation); PsExec / RemCom / PAExec-style service pipes (remote execution)."""
    hits: dict = defaultdict(list)
    psexec: dict = defaultdict(list)
    for event in events:
        if _sysmon(event, 17) or _sysmon(event, 18):
            pipe = _f(event, "PipeName").lower()
            if _PIPE_IN_PIPE.match(pipe):
                hits[event.host].append(event)
            elif _PSEXEC_PIPE.match(pipe):
                psexec[event.host].append(event)
        elif _process(event) is not None:
            if _ECHO_TO_PIPE.search(_process(event)[2]):
                hits[event.host].append(event)
        elif ((_sysmon(event, 13) or event.event_id in (7045, 4697))
              and _mentions(event, _HINT_PIPE) and _ECHO_TO_PIPE.search(_texts(event))):
            hits[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        if _process(e) is not None:
            return _proc_line(e)
        pipe = _f(e, "PipeName")
        return (f"{_ts(e)} {_f(e, 'Image')} {pipe}" if pipe
                else f"{_ts(e)} {_texts(e)[:160]}")

    return (_findings(config, "pipeimp", ["T1134.001"], Severity.HIGH, hits, describe)
            + _findings(config, "psexecpipe", ["T1569.002", "T1021.002"], Severity.MEDIUM,
                        psexec, describe))


def _dll_hijack(image: str, dll: str) -> bool:
    name = _base(dll)
    folder = dll.rsplit("\\", 1)[0] if "\\" in dll else ""
    if name == "wow64log.dll":
        return True
    if _MOCK_WINDOWS.match(dll) or _MOCK_WINDOWS.match(image):
        return True
    if name in _HIJACK_DLLS:
        allowed = _HIJACK_DLLS[name]
        if folder.endswith(_SYSTEM_DLL_DIRS) or any(a in folder for a in allowed):
            return False
        return bool(folder)
    return (("\\windows\\" in image and "\\temp\\" not in image)
            and any(t in dll for t in _TEMP_DIRS)
            and _base(image) not in _DLL_LOADERS_EXCLUDED)


@rule
def detect_dll_hijack(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """Sysmon 7: a Windows DLL loaded from the wrong folder, or a Windows binary
    loading a DLL out of a temporary folder."""
    uac: dict = defaultdict(list)
    other: dict = defaultdict(list)
    proxy: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 7):
            continue
        image, dll = _norm(_f(event, "Image")), _norm(_f(event, "ImageLoaded"))
        if _base(image) == "wuauclt.exe" and dll and "\\windows\\" not in dll:
            proxy[event.host].append(event)
        elif image and dll and _dll_hijack(image, dll):
            (uac if _base(image) in _ELEVATED_LOADERS else other)[event.host].append(event)
    describe = lambda e: f"{_ts(e)} {_f(e, 'Image')} <- {_f(e, 'ImageLoaded')}"  # noqa: E731
    return (_findings(config, "dllhijack", ["T1574.002", "T1548.002"], Severity.MEDIUM, uac,
                      describe)
            + _findings(config, "dllhijack", ["T1574.002"], Severity.MEDIUM, other, describe)
            + _findings(config, "dllhijack", ["T1218"], Severity.MEDIUM, proxy, describe))


@rule
def detect_accessibility_replaced(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """Sysmon 11: an accessibility binary in System32 written outside servicing."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _sysmon(event, 11):
            continue
        target, image = _norm(_f(event, "TargetFilename")), _norm(_f(event, "Image"))
        if _ACCESSIBILITY.search(target) and not any(s in image for s in _SERVICING):
            hits[event.host].append(event)
    return _findings(config, "accessib", ["T1546.008"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} -> {_f(e, 'TargetFilename')}")


@rule
def detect_spooler_driver_abuse(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """Sysmon 11 DLL dropped into ``spool\\drivers`` by a non-spooler process, or
    Sysmon 13 printer ``SpoolDirectory`` / ``CopyFiles`` module pointed into it."""
    hits: dict = defaultdict(list)
    for event in events:
        if _sysmon(event, 11):
            target, image = _norm(_f(event, "TargetFilename")), _norm(_f(event, "Image"))
            # Only a driver version folder (x64\3, x64\4 …): a driver installer
            # stages its files one level up, in spool\drivers\x64.
            if (_SPOOL_DRIVER_VERSION.search(target) and target.endswith(".dll")
                    and _base(image) not in {"spoolsv.exe", "printisolationhost.exe",
                                             "drvinst.exe"}
                    and not any(s in image for s in _SERVICING)):
                hits[event.host].append(event)
        elif (_sysmon(event, 13) and _mentions(event, _HINT_PRINT) and _PRINTER_KEY.search(_f(event, "TargetObject").lower())
              and _SPOOL_DRIVERS in _norm(_f(event, "Details"))):
            hits[event.host].append(event)
    return _findings(config, "spooldrv", ["T1068"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'Image')} -> "
                               f"{_f(e, 'TargetFilename') or _f(e, 'TargetObject')} "
                               f"{_f(e, 'Details')}".rstrip())

