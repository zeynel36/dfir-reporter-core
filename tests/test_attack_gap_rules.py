"""Rules added for the gaps of the public EVTX attack corpora (privesc.py,
adobjects.py, commands.py, winevents.py and the second half of sysmon.py).

Each case is (title prefix, events that must fire, look-alike events that must
not). The look-alikes are the ordinary administration each rule is meant to
stay quiet on."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.detections.messages import messages
from dfir_reporter.models import TimelineEvent

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SEC = "Security"
APP = "Application"
PS = "Microsoft-Windows-PowerShell/Operational"
_n = iter(range(10_000))


def ev(event_id: int, channel: str = SYSMON, provider: str = "", data=None, minute=None,
       **fields) -> TimelineEvent:
    """One event; named fields become ``<Data Name=…>`` values, ``data`` a list of
    unnamed values."""
    i = next(_n)
    payload = {"EventData": {"Data": data if data is not None else
                             [{"@Name": k, "#text": v} for k, v in fields.items()]}}
    return TimelineEvent(
        timestamp=T0 + timedelta(seconds=i if minute is None else minute * 60),
        source_artifact="EventLog", host="DC01", event_type="x", description="d",
        event_id=event_id,
        raw={"Channel": channel, "Provider": provider, "Payload": json.dumps(payload)})


def proc(cmd: str, image=r"C:\Windows\System32\cmd.exe",
         parent=r"C:\Windows\explorer.exe", parent_cmd="") -> TimelineEvent:
    return ev(1, Image=image, ParentImage=parent, CommandLine=cmd, ParentCommandLine=parent_cmd)


def proc4688(cmd: str, image=r"C:\Windows\System32\cmd.exe") -> TimelineEvent:
    return ev(4688, SEC, NewProcessName=image, ParentProcessName=r"C:\Windows\explorer.exe",
              CommandLine=cmd)


def reg(key: str, details: str = "", image=r"C:\Users\a\x.exe", eid=13, **extra):
    return ev(eid, Image=image, TargetObject=key, Details=details, **extra)


def ps_block(text: str) -> TimelineEvent:
    return ev(4104, PS, ScriptBlockText=text)


FW = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
BITS = "Microsoft-Windows-Bits-Client/Operational"
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
WINRM = "Microsoft-Windows-WinRM/Operational"
RDPCORE = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
DNSA = "Microsoft-Windows-DNSServer/Audit"
WININET = "Microsoft-Windows-WinINet-Config/ProxyConfigChanged"
APPEXP = "Microsoft-Windows-Application-Experience/Program-Telemetry"


def _svc_binary(text: str) -> str:
    """The service key name as SCM writes it into a 7036's binary data."""
    return (text + "\0").encode("utf-16le").hex().upper()


HKCU = r"HKU\S-1-5-21-1-1-1-1001"
SVC = r"HKLM\System\CurrentControlSet\Services"

CASES = [
    # --- privesc.py
    ("uacreg", [reg(HKCU + r"_Classes\ms-settings\Shell\Open\command\(Default)",
                    r"C:\Users\a\x.exe")],
     [reg(HKCU + r"_Classes\txtfile\Shell\Open\command\(Default)", "notepad.exe")]),
    ("uacproc", [proc("cmd.exe", parent=r"C:\Windows\System32\fodhelper.exe")],
     [proc("cmd.exe", parent=r"C:\Windows\System32\taskmgr.exe"),
      proc("notepad.exe", image=r"C:\Windows\System32\notepad.exe",
           parent=r"C:\Windows\System32\fodhelper.exe")]),
    ("sysshell", [proc("cmd.exe", parent=r"C:\Windows\System32\spoolsv.exe")],
     [proc("cmd.exe", parent=r"C:\Windows\System32\services.exe")]),
    ("webshell", [proc("whoami", image=r"C:\Windows\System32\whoami.exe",
                       parent=r"C:\Windows\System32\inetsrv\w3wp.exe")],
     [proc("csc.exe /noconfig", image=r"C:\Windows\Microsoft.NET\csc.exe",
           parent=r"C:\Windows\System32\inetsrv\w3wp.exe")]),
    ("pipeimp", [ev(17, PipeName=r"\x\pipe\spoolss", Image=r"C:\Users\a\x.exe")],
     [ev(17, PipeName=r"\spoolss", Image=r"C:\Windows\System32\spoolsv.exe")]),
    ("psexecpipe", [ev(17, PipeName=r"\svc-WS01-4242-stdin", Image="x.exe")],
     [ev(17, PipeName=r"\mojo.1234.5678", Image="chrome.exe")]),
    ("dllhijack", [ev(7, Image=r"C:\Windows\System32\sysprep\sysprep.exe",
                      ImageLoaded=r"C:\Windows\System32\sysprep\cryptbase.dll")],
     [ev(7, Image=r"C:\Windows\System32\sysprep\sysprep.exe",
         ImageLoaded=r"C:\Windows\System32\cryptbase.dll")]),
    ("accessib", [ev(11, Image=r"C:\Windows\System32\cmd.exe",
                     TargetFilename=r"C:\Windows\System32\sethc.exe")],
     [ev(11, Image=r"C:\Windows\WinSxS\x\TiWorker.exe",
         TargetFilename=r"C:\Windows\System32\sethc.exe")]),
    ("spooldrv", [ev(11, Image=r"C:\Users\a\x.exe",
                     TargetFilename=r"C:\Windows\System32\spool\drivers\x64\3\a.dll")],
     [ev(11, Image=r"C:\Windows\System32\spoolsv.exe",
         TargetFilename=r"C:\Windows\System32\spool\drivers\x64\3\a.dll")]),
    # --- sysmon.py (second half)
    ("comhijack", [reg(HKCU + r"_Classes\CLSID\{0a29ff9e-7f9c-4437-8b11-f424491e3931}"
                       r"\InprocServer32\(Default)", r"C:\Users\Public\a.dll")],
     [reg(HKCU + r"_Classes\CLSID\{0a29ff9e-7f9c-4437-8b11-f424491e3931}"
          r"\InprocServer32\(Default)", r"C:\Users\a\AppData\Local\Vendor\a.dll")]),
    ("samhidden", [reg(r"HKLM\SAM\SAM\Domains\Account\Users\Names\backup$", "",
                       eid=12, EventType="CreateKey")],
     [reg(r"HKLM\SAM\SAM\Domains\Account\Users\Names\backup", "",
          eid=12, EventType="CreateKey")]),
    ("samrid", [reg(r"HKLM\SAM\SAM\Domains\Account\Users\000003E9\F", "Binary Data")],
     [reg(r"HKLM\SAM\SAM\Domains\Account\Users\000003E9\F", "Binary Data",
          image=r"C:\Windows\System32\lsass.exe")]),
    ("weaken", [reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
                    r"\EnableLUA", "DWORD (0x00000000)")],
     [reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
          r"\EnableLUA", "DWORD (0x00000001)")]),
    ("svcpath", [reg(SVC + r"\upd\ImagePath", r"%COMSPEC% /c echo x > \\.\pipe\x")],
     [reg(SVC + r"\upd\ImagePath", r'"C:\Program Files\Vendor\svc.exe"'),
      reg(SVC + r"\WinDefend\ImagePath",
          r'"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"'),
      reg(SVC + r"\ZoomCptService\ImagePath", r'"C:\Program Files\Common Files\Zoom\Support'
          r'\CptService.exe" -user_path "C:\Users\user\AppData\Roaming\Zoom"'),
      reg(SVC + r"\vmci\ImagePath", r"System32\drivers\vmci.sys"),
      reg(SVC + r"\MpKsl1\ImagePath", r"\??\C:\ProgramData\Microsoft\Windows Defender"
          r"\Definition Updates\{94297FD4}\MpKslDrv.sys")]),
    ("svcpath", [reg(SVC + r"\drv\ImagePath", r"\??\C:\TOOLS\x\drv.sys")], []),
    ("lsaext", [ev(7, Image=r"C:\Windows\System32\lsass.exe",
                   ImageLoaded=r"C:\Users\Public\pkg.dll"),
                reg(SVC + r"\NTDS\DirectoryServiceExtPt", r"\\10.0.0.1\share\x.dll")],
     [ev(7, Image=r"C:\Windows\System32\lsass.exe",
         ImageLoaded=r"C:\Windows\System32\msv1_0.dll"),
      reg(SVC + r"\NTDS\DirectoryServiceExtPt", r"%%systemroot%%\system32\ntdsa.dll",
          image=r"C:\Windows\system32\lsass.exe")]),
    ("inject", [ev(8, SourceImage=r"C:\Users\Public\a.exe",
                   TargetImage=r"C:\Windows\explorer.exe")],
     [ev(8, SourceImage="<unknown process>", TargetImage=r"C:\Windows\system32\lsass.exe")]),
    ("autorun", [reg(HKCU + r"\Software\Microsoft\Windows\CurrentVersion\RunOnce\x",
                     r"C:\Users\a\AppData\Roaming\x.exe")],
     [reg(HKCU + r"\Software\Microsoft\Windows\CurrentVersion\RunOnce\{c60fd5ac-367d}",
          r'"C:\Users\u\AppData\Local\Package Cache\{c60fd5ac-367d}\python-3.10.2-amd64.exe"'
          r" /burn.runonce"),
      reg(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce\{e2d1ae32}",
          r'"C:\ProgramData\Package Cache\{e2d1ae32-dd1d}\windowsdesktop-runtime-5.0.13-win-x64'
          r'.exe" /burn.runonce'),
      reg(HKCU + r"\Software\Microsoft\Windows\CurrentVersion\RunOnce\Uninstall 21",
          r'C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\x\setup.exe"')]),
    ("weaken", [reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels"
                    r"\Microsoft-Windows-Sysmon/Operational\Enabled", "DWORD (0x00000000)"),
                reg(r"HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"
                    r"\NullSessionPipes", "Binary Data", image=r"C:\Windows\system32\reg.exe")],
     [reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\OfficeChannel"
          r"\Enabled", "DWORD (0x00000000)", image=r"C:\Windows\System32\wevtutil.exe"),
      reg(r"HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"
          r"\NullSessionPipes", "Binary Data", image=r"C:\Windows\system32\lsass.exe")]),
    ("dllhijack", [ev(7, Image=r"C:\Windows\System32\mmc.exe",
                      ImageLoaded=r"C:\Users\a\AppData\Local\Temp\x.dll")],
     [ev(7, Image=r"C:\Windows\System32\MRT.exe",
         ImageLoaded=r"C:\Windows\Temp\860611DE-BE7F\MPENGINE.DLL")]),
    ("spooldrv", [ev(11, Image=r"C:\Users\a\x.exe",
                     TargetFilename=r"C:\Windows\System32\spool\drivers\x64\4\Test.dll")],
     [ev(11, Image=r"C:\Windows\TEMP\is-VV7BP.tmp\Setup.exe",
         TargetFilename=r"C:\Windows\System32\spool\drivers\x64\PSCRIPT5.DLL")]),
    ("remshell", [proc("hostname.exe", image=r"C:\Windows\System32\hostname.exe",
                       parent=r"C:\Windows\System32\wsmprovhost.exe")],
     [proc("dism.exe /online /enable-feature", image=r"C:\Windows\System32\dism.exe",
           parent=r"C:\Windows\System32\wsmprovhost.exe")]),
    ("lsasslog", [ev(11, Image=r"C:\Windows\System32\lsass.exe",
                     TargetFilename=r"C:\Windows\System32\kiwissp.log")],
     [ev(11, Image=r"C:\Windows\System32\lsass.exe",
         TargetFilename=r"C:\Windows\System32\LogFiles\x\a.log")]),
    # --- adobjects.py
    ("uacflag", [ev(4738, SEC, SubjectUserName="admin", TargetUserName="svc",
                    UserAccountControl="%%2096")],
     [ev(4738, SEC, SubjectUserName="admin", TargetUserName="svc",
         UserAccountControl="%%2050")]),  # 'don't require password' switched OFF
    ("sidhist", [ev(4765, SEC, SubjectUserName="admin", TargetUserName="u")],
     [ev(4738, SEC, SubjectUserName="admin", TargetUserName="u", SidHistory="-")]),
    ("deleg", [ev(5136, SEC, OperationType="%%14674",
                  AttributeLDAPDisplayName="msDS-AllowedToActOnBehalfOfOtherIdentity",
                  ObjectDN="CN=SRV,DC=x")],
     [ev(5136, SEC, OperationType="%%14674", AttributeLDAPDisplayName="description",
         ObjectDN="CN=SRV,DC=x")]),
    ("spnuser", [ev(5136, SEC, OperationType="%%14674", ObjectClass="user",
                    AttributeLDAPDisplayName="servicePrincipalName", ObjectDN="CN=u")],
     [ev(5136, SEC, OperationType="%%14674", ObjectClass="computer",
         AttributeLDAPDisplayName="servicePrincipalName", ObjectDN="CN=PC")]),
    ("adminsd", [ev(5136, SEC, OperationType="%%14674",
                    AttributeLDAPDisplayName="nTSecurityDescriptor",
                    ObjectDN="CN=AdminSDHolder,CN=System,DC=corp,DC=local")],
     [ev(5136, SEC, OperationType="%%14674", AttributeLDAPDisplayName="nTSecurityDescriptor",
         ObjectDN="CN=Users,DC=corp,DC=local")]),
    ("dcsync", [ev(4662, SEC, SubjectUserName="jdoe",
                   Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")],
     [ev(4662, SEC, SubjectUserName="DC02$",
         Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"),
      ev(4662, SEC, SubjectUserName="MSOL_abc",
         Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")]),
    ("roguedc", [ev(5137, SEC, SubjectUserName="u", ObjectClass="server",
                    ObjectDN="CN=X,CN=Servers,CN=S,CN=Sites,CN=Configuration,DC=x")],
     [ev(5137, SEC, SubjectUserName="u", ObjectClass="user", ObjectDN="CN=u,DC=x")]),
    ("samspoof", [ev(4781, SEC, OldTargetUserName="PC1$", NewTargetUserName="DC01")],
     [ev(4781, SEC, OldTargetUserName="PC1$", NewTargetUserName="PC2$")]),
    ("fakepc", [ev(4720, SEC, SubjectUserName="a", SamAccountName="hidden$")],
     [ev(4720, SEC, SubjectUserName="a", SamAccountName="hidden")]),
    ("guest", [ev(4722, SEC, TargetSid="S-1-5-21-1-2-3-501", TargetUserName="Guest")],
     [ev(4722, SEC, TargetSid="S-1-5-21-1-2-3-1105", TargetUserName="u")]),
    ("trust", [ev(4706, SEC, DomainName="evil.local")], []),
    ("right", [ev(4704, SEC, TargetSid="S-1-5-21-1-2-3-1105",
                  PrivilegeList="SeDebugPrivilege")],
     [ev(4704, SEC, TargetSid="S-1-5-32-544", PrivilegeList="SeDebugPrivilege"),
      ev(4704, SEC, TargetSid="S-1-5-21-1-2-3-1105", PrivilegeList="SeChangeNotifyPrivilege")]),
    ("bootcfg", [ev(4826, SEC, KernelDebug="%%1842", TestSigning="%%1843")],
     [ev(4826, SEC, KernelDebug="%%1843", TestSigning="%%1843")]),
    # --- commands.py
    ("cmd_defoff", [proc4688(r"auditpol.exe /clear /y")],
     [proc4688(r"auditpol.exe /get /category:*")]),
    ("svcmod", [proc4688(r'sc.exe create upd binPath= "C:\Users\a\u.exe"'),
                proc4688(r"sc config xboxgip binpath= c:\windows\system32\x.exe")],
     [proc4688("sc.exe query upd"),
      proc4688(r"c:\windows\system32\sc.exe create dbxsvc "
               r"binpath=c:\windows\system32\dbxsvc.exe start=auto")]),
    ("wmisub", [ps_block("Register-WmiEvent -Query $q -Action {x}")],
     [ps_block("Get-WmiObject Win32_Service")]),
    ("impacket", [proc4688(r"cmd.exe /Q /c dir 1> \\127.0.0.1\ADMIN$\__1700000000.1 2>&1")],
     [proc4688(r"cmd.exe /c dir > C:\temp\out.txt")]),
    ("obfusc", [ps_block("& ( $PSHome[4]+$PSHome[30]+'x') ( 'a' )")],
     [ps_block("$PSHome; Get-ChildItem $PSHome")]),
    ("spn", [proc4688("setspn.exe -T corp -Q */*")], [proc4688("setspn.exe -L svc")]),
    ("discover", [ps_block("Get-ADGroupMember 'Domain Admins'")],
     [ps_block("Get-ADUser jdoe")]),
    ("discover", [proc4688("net group /domain"), proc4688("net accounts /domain"),
                  proc4688("net view"), proc4688("whoami /all"),
                  proc4688(r"C:\Windows\system32\net1 user administrator /domain")],
     [proc4688("net use"), proc4688("whoami"), proc4688("net user jdoe newpass")]),
    ("admenum", [ev(4799, SEC, TargetSid="S-1-5-32-544", TargetUserName="Administrators",
                    SubjectUserName="admmig", CallerProcessName="-")],
     [ev(4799, SEC, TargetSid="S-1-5-32-544", TargetUserName="Administrators",
         SubjectUserName="admmig", CallerProcessName=r"C:\Windows\System32\mmc.exe"),
      ev(4799, SEC, TargetSid="S-1-5-32-545", TargetUserName="Users",
         SubjectUserName="admmig", CallerProcessName="-"),
      ev(4799, SEC, TargetSid="S-1-5-32-544", TargetUserName="Administrators",
         SubjectUserName="WS01$", CallerProcessName="-")]),
    ("quotapc", [ev(4741, SEC, SubjectUserName="hack1", TargetUserName="compnay-88$",
                    PrivilegeList="SeMachineAccountPrivilege")],
     [ev(4741, SEC, SubjectUserName="admmig", TargetUserName="WS02$", PrivilegeList="-")]),
    ("userspn", [ev(4742, SEC, SubjectUserName="lambda-user", SubjectUserSid="S-1-5-21-1-1158",
                    TargetUserName="HACK-ME-PC$",
                    ServicePrincipalNames="HOST/HACK-ME-PC HTTP/HACK-ME-PC")],
     [ev(4742, SEC, SubjectUserName="HACK-ME-PC$", SubjectUserSid="S-1-5-21-1-1160",
         TargetUserName="HACK-ME-PC$", ServicePrincipalNames="HOST/HACK-ME-PC"),
      ev(4742, SEC, SubjectUserName="ANONYMOUS LOGON", SubjectUserSid="S-1-5-7",
         TargetUserName="WS9$", ServicePrincipalNames="HOST/WS9"),
      ev(4742, SEC, SubjectUserName="lambda-user", SubjectUserSid="S-1-5-21-1-1158",
         TargetUserName="WS9$", ServicePrincipalNames="-")]),
    ("adminname", [ev(4781, SEC, SubjectUserName="admmig", OldTargetUserName="hacker42",
                      NewTargetUserName="adminupn42")],
     [ev(4781, SEC, SubjectUserName="admmig", OldTargetUserName="Administrator",
         NewTargetUserName="lockedbuiltin"),
      ev(4781, SEC, SubjectUserName="admmig", OldTargetUserName="jdoe",
         NewTargetUserName="john.doe"),
      ev(4781, SEC, SubjectUserName="admmig", OldTargetUserName="adm-old",
         NewTargetUserName="adm-new")]),
    ("aclchg", [ev(5136, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                   ObjectDN="OU=Test-OU,DC=offsec,DC=lan", ObjectClass="organizationalUnit",
                   AttributeLDAPDisplayName="nTSecurityDescriptor",
                   AttributeValue="O:DAG:DAD:AI(A;;GA;;;S-1-5-21-1-1234)",
                   OperationType="%%14674")],
     [ev(5136, SEC, SubjectUserName="ROOTDC1$", SubjectUserSid="S-1-5-18",
         ObjectDN="OU=Test-OU,DC=offsec,DC=lan", ObjectClass="organizationalUnit",
         AttributeLDAPDisplayName="nTSecurityDescriptor", AttributeValue="O:DAG:DAD:AI",
         OperationType="%%14674"),
      ev(5136, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         ObjectDN="CN=jdoe,DC=offsec,DC=lan", ObjectClass="user",
         AttributeLDAPDisplayName="description", AttributeValue="x",
         OperationType="%%14674")]),
    ("extright", [ev(5136, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                     ObjectDN="CN=User-Force-Change-Password,CN=Extended-Rights,"
                              "CN=Configuration,DC=offsec,DC=lan",
                     AttributeLDAPDisplayName="localizationDisplayId", AttributeValue="3",
                     OperationType="%%14674")],
     [ev(5136, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         ObjectDN="CN=Sites,CN=Configuration,DC=offsec,DC=lan",
         AttributeLDAPDisplayName="description", AttributeValue="x",
         OperationType="%%14674")]),
    ("samenum", [ev(4661, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                    ObjectType="SAM_ALIAS", ObjectName=f"S-1-5-21-1-{500 + i}")
                 for i in range(12)],
     [ev(4661, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         ObjectType="SAM_GROUP", ObjectName="S-1-5-21-1-512"),
      ev(4661, SEC, SubjectUserName="DC01$", SubjectUserSid="S-1-5-21-1-1000",
         ObjectType="SAM_USER", ObjectName="S-1-5-21-1-500")]),
    ("misc", [proc4688("tscon.exe 2 /dest:rdp-tcp#1")], [proc4688("tscon.exe /?")]),
    ("uaccmd", [proc4688(r"reg.exe add HKCU\Software\Classes\ms-settings\shell\open\command "
                         r"/d C:\Users\a\x.exe /f")],
     [proc4688(r"reg.exe add HKCU\Software\Classes\.txt /d txtfile /f")]),
    ("ifeo", [proc4688(r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                       r'\Image File Execution Options\notepad.exe" /v Debugger /d x.exe')],
     [proc4688(r'reg.exe query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
               r'\Image File Execution Options"')]),
    ("proxyexec", [proc4688(r"forfiles.exe /p C:\Windows /m notepad.exe /c cmd /c calc")],
     [proc4688(r"forfiles.exe /p C:\logs /m *.log /d -30 /c " + '"del @file"')]),
    ("hide", [proc4688(r"attrib.exe +h C:\Users\a\x.exe")],
     [proc4688(r"attrib.exe -h C:\Users\a\x.exe")]),
    ("sqlexec", [ev(15457, APP, data=["xp_cmdshell", "0", "1"])],
     [ev(15457, APP, data=["xp_cmdshell", "1", "0"]),
      ev(15457, APP, data=["show advanced options", "0", "1"])]),
    ("asrep", [ev(4768, SEC, Status="0x0", PreAuthType="0", TargetUserName="u",
                  IpAddress="10.0.0.5")],
     [ev(4768, SEC, Status="0x0", PreAuthType="2", TargetUserName="u",
         IpAddress="10.0.0.5")]),
    # --- winevents.py
    ("lsassexit", [ev(3001, APP, "Microsoft-Windows-ProcessExitMonitor",
                      param1=r"C:\Windows\System32\lsass.exe", param2="x.exe")],
     [ev(3001, APP, "Microsoft-Windows-ProcessExitMonitor",
         param1=r"C:\Windows\System32\notepad.exe", param2="x.exe")]),
    ("ntdscopy", [ev(325, APP, "ESENT", data=["x", "1", "", r"C:\temp\ifm\ntds.dit"])],
     [ev(325, APP, "ESENT", data=["x", "1", "", r"C:\Windows\NTDS\ntds.dit"]),
      ev(325, APP, "ESENT", data=["x", "1", "", r"D:\NTDS\ntds.dit"])]),
    ("ntdscopy", [ev(325, APP, "ESENT", data=[
        "x", "1", "", r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\ntds.dit"])],
     []),
    ("timechg", [ev(4616, SEC, ProcessName=r"C:\Windows\System32\cmd.exe",
                    SubjectUserName="a")],
     [ev(4616, SEC, ProcessName=r"C:\Windows\System32\svchost.exe", SubjectUserName="LOCAL")]),
    ("fwoff", [ev(4950, SEC, SettingType="Enable Windows Defender Firewall",
                  SettingValue="No", ProfileChanged="Domain")],
     [ev(4950, SEC, SettingType="Enable Windows Defender Firewall",
         SettingValue="Yes", ProfileChanged="Domain")]),
    ("fwoff", [ev(2004, "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
                  RuleName="any rule", Direction="1", Action="3", Protocol="256",
                  RemoteAddresses="*", ModifyingUser="S-1-5-21-1-2-3-1111")],
     [ev(2004, "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
         RuleName="@{Microsoft.Windows.CloudExperienceHost_10?ms-resource://x}",
         EmbeddedContext="@{Microsoft.Windows.CloudExperienceHost_10?ms-resource://x}",
         Direction="1", Action="3", Protocol="256", RemoteAddresses="*",
         ModifyingUser="S-1-5-80-3088073201")]),
    ("defexcl", [ev(5007, "Microsoft-Windows-Windows Defender/Operational",
                    **{"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions"
                                    r"\Paths\C:\Users\a = 0x0"})],
     [ev(5007, "Microsoft-Windows-Windows Defender/Operational",
         **{"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates"
                         r"\SignatureType = 0x1"}),
      ev(5007, "Microsoft-Windows-Windows Defender/Operational",
         **{"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\NIS\Consumers\IPS"
                         r"\DisableBmNetworkSensor = 0x1"})]),
    ("adcs", [ev(4887, SEC, Requester="CORP\\u", Attributes="SAN:upn=admin@corp.local")],
     [ev(4887, SEC, Requester="CORP\\u", Attributes="CertificateTemplate:User")]),
    ("fwrule", [ev(2004, FW, RuleName="Gentil-rule", Direction="2", Action="2",
                   ApplicationPath=r"C:\Program Files\EDR\agent.exe",
                   ModifyingUser="S-1-5-21-1-2-3-1111",
                   ModifyingApplication=r"C:\Windows\System32\wbem\WmiPrvSE.exe"),
                ev(2004, FW, RuleName="OpenSSH Server (sshd)", Direction="1", Action="3",
                   Protocol="6", LocalPorts="22", ModifyingUser="S-1-5-21-1-2-3-1111",
                   ModifyingApplication=r"C:\Windows\System32\wbem\WmiPrvSE.exe")],
     [ev(2004, FW, RuleName="Dropbox", Direction="1", Action="3",
         ApplicationPath=r"C:\Program Files (x86)\Dropbox\Client\Dropbox.exe",
         ModifyingUser="S-1-5-21-1-2-3-1001",
         ModifyingApplication=r"C:\Windows\System32\netsh.exe"),
      ev(2004, FW, RuleName="Core Networking", Direction="1", Action="3", LocalPorts="22",
         ModifyingUser="S-1-5-80-1", ModifyingApplication=r"C:\Windows\System32\svchost.exe"),
      ev(2004, FW, RuleName="Network Discovery (WSD-In)", Direction="1", Action="3",
         LocalPorts="3702", ModifyingUser="S-1-5-21-1-2-3-500",
         ModifyingApplication=r"C:\Windows\System32\dllhost.exe")]),
    ("dnsdll", [ev(770, "DNS Server", param1=r"C:\TOOLS\mimilib.dll", param2="dc01.corp.local"),
                ev(150, "DNS Server", param1=r".\mimilib.dll")],
     [ev(770, "Microsoft-Windows-DNS-Client/Operational", param1="x"),
      ev(150, SEC, param1="x")]),
    ("logsvc", [ev(7034, "System", param1="Windows Event Log", param2="1"),
                ev(7036, "System", param1="Windows Event Log", param2="stopped",
                   Binary=_svc_binary("EventLog/1"))],
     [ev(7036, "System", param1="Windows Event Log", param2="running",
         Binary=_svc_binary("EventLog/4")),
      ev(7034, "System", param1="Print Spooler", param2="1"),
      ev(7040, "System", param1="Windows Event Log", param2="demand start",
         param3="auto start")]),
    ("newshare", [ev(5142, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                  ShareName=r"\\*\hidden-share$", ShareLocalPath=r"C:\TOOLS\hidden-share$"),
               ev(5143, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                  ShareName=r"\\*\data", OldSD="O:BAG:DUD:(A;;0x1200a9;;;WD)",
                  NewSD="O:BAG:DUD:(A;;0x1200a9;;;WD)(A;;0x1301bf;;;WD)"),
               reg(r"HKLM\System\CurrentControlSet\Services\LanmanServer\Shares\staging",
                   "Binary Data", image=r"C:\Windows\system32\svchost.exe")],
     [ev(5142, SEC, SubjectUserName="DC01$", SubjectUserSid="S-1-5-18",
         ShareName=r"\\*\SYSVOL", ShareLocalPath=r"C:\Windows\SYSVOL\sysvol"),
      ev(5143, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         ShareName=r"\\*\data", OldSD="O:BAG:DUD:(A;;FA;;;BA)",
         NewSD="O:BAG:DUD:(A;;FA;;;BA)(A;;0x1200a9;;;WD)"),
      reg(r"HKLM\System\CurrentControlSet\Services\LanmanServer\Shares\Security\staging",
          "Binary Data", image=r"C:\Windows\system32\svchost.exe")]),
    ("bits", [ev(3, BITS, jobTitle="hackingarticles", jobId="{5f28}", jobOwner=r"CORP\admmig",
                 processPath=r"C:\Windows\System32\bitsadmin.exe"),
              ev(59, BITS, name="backdoor", Id="{b35c}", url=r"C:\Windows\system32\cmd.exe")],
     [ev(3, BITS, jobTitle="Edge Component Updater", jobId="{1}", jobOwner=r"PC\user",
         processPath=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
      ev(3, BITS, jobTitle="Font Download", jobId="{2}", jobOwner=r"NT AUTHORITY\LOCAL SERVICE",
         processPath=r"C:\Windows\System32\svchost.exe"),
      ev(59, BITS, name="Edge Component Updater", Id="{1}",
         url="http://msedge.b.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/x"),
      ev(3, BITS, string="BITS Transfer", string2=r"NT AUTHORITY\SYSTEM"),
      # OneDrive's first-run bootstrap runs from Temp
      ev(3, BITS, jobTitle="PreSignInSettingsConfigJSON", jobId="{3}", jobOwner=r"PC\user",
         processPath=r"C:\Users\user\AppData\Local\Temp\75D097~1\target.exe")]),
    ("sshd", [ev(4, "OpenSSH/Operational", process="sshd",
                 payload="Server listening on 0.0.0.0 port 22."),
              ps_block("Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0"),
              ps_block("Set-Service -Name sshd -StartupType 'Automatic'")],
     [ev(4, "OpenSSH/Operational", process="sshd",
         payload="Accepted publickey for admin from 10.0.0.5 port 50000 ssh2"),
      ps_block("Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"),
      ps_block("Get-Service sshd")]),
    ("wsl", [proc4688('"C:\\WINDOWS\\system32\\Dism.exe" /online /enable-feature '
                      '/featurename:Microsoft-Windows-Subsystem-Linux /all /norestart',
                      image=r"C:\Windows\System32\Dism.exe"),
             ev(9, "Setup", UpdateName="Microsoft-Windows-Subsystem-Linux",
                PackageIdentifier="Microsoft-Windows-Lxss-Optional")],
     [ev(9, "Setup", UpdateName="IIS-WebServerRole", PackageIdentifier="x"),
      proc4688("wsl.exe --list --verbose", image=r"C:\Windows\System32\wsl.exe")]),
    ("sqlsingle", [proc4688('"C:\\Windows\\system32\\net.exe" start MSSQL$RADAR /m',
                            image=r"C:\Windows\System32\net.exe"),
                   ev(17115, APP, "MSSQL$RADAR", data='\r\n\t -s "RADAR"\r\n\t -m')],
     [proc4688('"C:\\Windows\\system32\\net.exe" start MSSQL$RADAR',
               image=r"C:\Windows\System32\net.exe"),
      ev(17115, APP, "MSSQL$RADAR", data='\r\n\t -s "RADAR"\r\n\t -T1118'),
      ev(17115, APP, "SomeApp", data="-m")]),
    ("krbspoof", [ev(4769, SEC, TargetUserName="dc01@OFFSEC.LAN", ServiceName="DC01$",
                     Status="0x0", IpAddress="::ffff:10.23.123.11")],
     [ev(4769, SEC, TargetUserName="DC01$@OFFSEC.LAN", ServiceName="DC01$",
         Status="0x0", IpAddress="::1"),
      ev(4769, SEC, TargetUserName="alice@OFFSEC.LAN", ServiceName="DC01$", Status="0x0"),
      # a laptop named after its user: an ordinary logon ticket, not noPac
      ev(4769, SEC, TargetUserName="ahmet@OFFSEC.LAN", ServiceName="AHMET$", Status="0x0")]),
    ("goldtkt", [ev(4769, SEC, TargetUserName="ROOTDC1$@OFFSEC.LAN", TargetDomainName="OFFSEC.LAN",
                    ServiceName="ROOTDC1$", Status="0x0"),
                 ev(4769, SEC, TargetUserName="gold-user@offsec.lan", TargetDomainName="offsec.lan",
                    ServiceName="ROOTDC2$", Status="0x0")],
     [ev(4769, SEC, TargetUserName="u@lab.local", TargetDomainName="lab.local",
         ServiceName="DC$", Status="0x0")]),
    ("uacflag", [ev(4738, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                    TargetUserName="hack1", UserAccountControl="%%2089")],
     [ev(4738, SEC, SubjectUserName="PC$", SubjectUserSid="S-1-5-18",
         TargetUserName="defaultuser0", UserAccountControl="%%2089"),
      ev(4738, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         TargetUserName="hack1", UserAccountControl="%%2057")]),
    ("evt_ssp", [ev(4622, SEC, SecurityPackageName=r"C:\Windows\system32\mimilib.dll : mimilib"),
                 ev(4622, SEC, SecurityPackageName=r"C:\Users\Public\kerberos.dll : Kerberos")],
     [ev(4622, SEC, SecurityPackageName=r"C:\Windows\system32\kerberos.DLL : Kerberos"),
      ev(4622, SEC, SecurityPackageName=r"C:\Windows\system32\lsasrv.dll : Negotiate"),
      ev(4622, SEC, SecurityPackageName=r"C:\Windows\system32\schannel.DLL : "
                                        r"Microsoft Unified Security Protocol Provider")]),
    ("evt_dnswild", [ev(515, DNSA, Name="*.corp", Zone="corp", RData="C0A801B2")],
     [ev(515, DNSA, Name="www.corp", Zone="corp", RData="C0A801B2")]),
    ("evt_dnsaxfr", [ev(6004, "DNS Server", param1="10.23.23.9", param2="corp.lan.")],
     [ev(6004, SEC, param1="10.23.23.9")]),
    ("evt_dnscfg", [ev(541, DNSA, Setting="EnableDnsSec", Scope=".", NewValue="0")],
     [ev(541, DNSA, Setting="AdminConfigured", Scope=".", NewValue="1")]),
    ("dnsdll", [ev(541, DNSA, Setting="ServerLevelPluginDll", NewValue=r"C:\x\mimilib.dll")],
     []),
    ("evt_proxy", [ev(5600, WININET, fAutoDetect="False", pwszProxy="http://evil.lan:123")],
     [ev(5600, WININET, fAutoDetect="True")]),
    ("evt_shim", [ev(500, APPEXP, FixName="CorrectFilePaths", ExePath=r"C:\Windows\System32\osk.exe"),
                  ev(500, APPEXP, FixName="Vendor", ExePath=r"C:\Windows\System32\sethc.exe")],
     [ev(500, APPEXP, FixName="Microsoft Apps",
         ExePath=r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe"),
      ev(500, APPEXP, FixName="Spotify", ExePath=r"C:\Users\u\AppData\Roaming\Spotify\Spotify.exe")]),
    ("evt_lsp", [ev(1, "Microsoft-Windows-Winsock-WS2HELP/Operational", LspName="PROXYCAP LSP",
                    Installer=r"C:\Windows\System32\MsiExec.exe")],
     [ev(1, "Microsoft-Windows-Winsock-AFD/Operational", LspName="x")]),
    ("evt_pendgpo", [reg(HKCU + r"\Software\Microsoft\IEAK\GroupPolicy\PendingGPOs\Path1",
                         r"c:\programdata\gpo.inf", image=r"C:\Windows\regedit.exe")],
     [reg(HKCU + r"\Software\Microsoft\IEAK\Branding\x", "1", image=r"C:\Windows\regedit.exe")]),
    ("evt_defsvc", [reg(SVC + r"\WinDefend\Start", "DWORD (0x00000004)",
                        image=r"C:\Windows\regedit.exe")],
     [reg(SVC + r"\WinDefend\Start", "DWORD (0x00000002)", image=r"C:\Windows\system32\services.exe"),
      reg(SVC + r"\Spooler\Start", "DWORD (0x00000004)", image=r"C:\Windows\regedit.exe")]),
    ("evt_hosts", [ev(11, Image=r"C:\Windows\notepad.exe",
                      TargetFilename=r"C:\Windows\System32\drivers\etc\hosts")],
     [ev(11, Image=r"C:\Windows\notepad.exe",
         TargetFilename=r"C:\Windows\System32\drivers\etc\hosts.bak.txt")]),
    ("evt_bitlocker", [ev(768, "Microsoft-Windows-BitLocker/BitLocker Management")],
     [ev(4122, "Microsoft-Windows-BitLocker/BitLocker Management")]),
    ("evt_rdpdenied", [ev(4825, SEC, AccountName="svc", AccountDomain="CORP",
                          ClientAddress="10.0.0.9")],
     [ev(4826, SEC)]),
    ("evt_specialgrp", [ev(4964, SEC, TargetUserName="admmig", SidList="%{S-1-5-21-1-1613}")],
     [ev(4672, SEC, SubjectUserName="admmig")]),
    ("evt_domainpol", [ev(4739, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111")],
     [ev(4739, SEC, SubjectUserName="MINWINPC$", SubjectUserSid="S-1-5-18")]),
    ("evt_credbackup", [ev(5376, SEC, SubjectUserName="u")],
     [ev(5379, SEC, SubjectUserName="u"), ev(5382, SEC, SubjectUserName="PC$")]),
    ("cmd_uacinst", [proc4688(r'"C:\Windows\system32\wusa.exe" C:\Users\u\AppData\Local\Temp\x.tmp '
                              r'/extract:C:\Windows /quiet', image=r"C:\Windows\System32\wusa.exe"),
                     proc4688(r'"C:\Windows\system32\pkgmgr.exe" /n:C:\Users\u\AppData\Local\Temp\o.xml',
                              image=r"C:\Windows\System32\pkgmgr.exe"),
                     proc4688(r'"C:\Windows\System32\schtasks.exe" /create /xml '
                              r'c:\users\u\appdata\local\temp\elevator.xml /tn elevator',
                              image=r"C:\Windows\System32\schtasks.exe")],
     [proc4688(r'"C:\Windows\system32\wusa.exe" C:\Users\u\Downloads\windows10.0-kb5005565-x64.msu',
               image=r"C:\Windows\System32\wusa.exe"),
      proc4688(r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\eventvwr.msc"',
               image=r"C:\Windows\System32\mmc.exe"),
      proc4688(r'"C:\Windows\System32\schtasks.exe" /create /xml C:\Deploy\backup.xml /tn backup',
               image=r"C:\Windows\System32\schtasks.exe"),
      proc4688(r'"c:\windows\system32\schtasks.exe" /create /tn "klcp_update" /xml '
               r'"c:\users\user\appdata\local\temp\is-lsrfq.tmp\klcp_update_task.xml" /f',
               image=r"C:\Windows\System32\schtasks.exe")]),
    ("sysmon_inject", [ev(8, SourceImage=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                          TargetImage=r"C:\Program Files\KeePass Password Safe 2\KeePass.exe",
                          StartFunction="DbgUiRemoteBreakin")],
     [ev(8, SourceImage=r"C:\Windows\System32\csrss.exe", TargetImage=r"C:\Windows\System32\svchost.exe",
         StartFunction="CtrlRoutine"),
      ev(8, SourceImage=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
         TargetImage=r"C:\Windows\System32\dllhost.exe", StartFunction="LoadLibraryW"),
      ev(8, SourceImage="<unknown process>", TargetImage=r"C:\Windows\System32\svchost.exe")]),
    ("sysmon_lsassobj", [ev(4663, SEC, ObjectName=r"\Device\HarddiskVolume4\Windows\System32\lsass.exe",
                            ObjectType="Process", AccessMask="0x10",
                            ProcessName=r"C:\Windows\System32\Taskmgr.exe")],
     [ev(4663, SEC, ObjectName=r"\Device\HarddiskVolume4\Windows\System32\lsass.exe",
         ObjectType="Process", AccessMask="0x10", ProcessName=r"C:\Windows\System32\svchost.exe")]),
    ("evt_txf", [ev(4985, SEC, ProcessName=r"C:\ProgramData\proc_doppel64.exe", NewState="48")],
     [ev(4985, SEC, ProcessName=r"C:\Windows\WinSxS\amd64_x\TiWorker.exe", NewState="48"),
      ev(4985, SEC, ProcessName=r"C:\Program Files\Vendor\setup.exe", NewState="48")]),
    ("evt_rdptunnel", [ev(4624, SEC, LogonType="10", IpAddress="127.0.0.1", TargetUserName="u"),
                       ev(1149, RCM, param1="admin01", param3="::1")],
     [ev(4624, SEC, LogonType="10", IpAddress="10.0.0.5", TargetUserName="u"),
      ev(4624, SEC, LogonType="2", IpAddress="127.0.0.1", TargetUserName="u"),
      ev(1149, RCM, param1="admin01", param3="10.0.0.5")]),
    ("evt_dcomremote", [ev(10016, "System", param2="Remote", param3="Launch",
                           param4="{49B2791A-B1AE-4C90-9B8E-E860BA07F889}", param6="PC",
                           param7="u", param9="10.0.2.17")],
     [ev(10016, "System", param2="Local", param3="Launch",
         param4="{49B2791A-B1AE-4C90-9B8E-E860BA07F889}", param7="SYSTEM"),
      ev(10016, "System", param2="Yerel", param3="Başlatma",
         param4="{49B2791A-B1AE-4C90-9B8E-E860BA07F889}", param7="SYSTEM")]),
    ("evt_winrm", [ev(169, WINRM, username="corp\\admin", authenticationMechanism="Kerberos")],
     [ev(91, WINRM)]),
    ("evt_sqlblocked", [ev(15281, APP, data=["procedure", "sys.xp_cmdshell", "xp_cmdshell"])],
     [ev(15281, APP, data=["procedure", "sys.sp_who", "Database Mail XPs"])]),
    ("evt_localenum", [ev(4798, SEC, SubjectUserName="u", TargetUserName="Administrator",
                          CallerProcessName=r"C:\Windows\System32\net1.exe")],
     [ev(4798, SEC, SubjectUserName="u", TargetUserName="u",
         CallerProcessName=r"C:\Windows\explorer.exe"),
      ev(4799, SEC, SubjectUserName="PC$", TargetUserName="Administrators",
         CallerProcessName=r"C:\Windows\System32\svchost.exe")]),
    ("evt_vulndrv", [ev(6, ImageLoaded=r"C:\Windows\System32\drivers\RwDrv.sys",
                        Signature="ChongKim Chan"),
                     ev(6, ImageLoaded=r"C:\Windows\System32\drivers\VBoxDrv.sys",
                        Signature="innotek GmbH")],
     [ev(6, ImageLoaded=r"C:\Windows\System32\drivers\VBoxDrv.sys", Signature="Oracle Corporation"),
      ev(6, ImageLoaded=r"C:\Windows\System32\drivers\VBoxSF.sys", Signature="Oracle Corporation")]),
    ("ad_pwpolicy", [ev(4661, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                        ObjectType="SAM_DOMAIN", ObjectName="DC=corp,DC=lan",
                        AccessList="%%1537 %%5392 %%5393")],
     [ev(4661, SEC, SubjectUserName="DC01$", SubjectUserSid="S-1-5-21-1-1000",
         ObjectType="SAM_DOMAIN", ObjectName="DC=corp,DC=lan", AccessList="%%5392"),
      ev(4661, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
         ObjectType="SAM_SERVER", ObjectName="CN=Server", AccessList="%%5392")]),
    ("ad_anondomain", [ev(4624, SEC, TargetUserSid="S-1-5-7", TargetUserName="ANONYMOUS LOGON",
                          TargetDomainName="offsec", LogonType="3", IpAddress="10.0.0.9")],
     [ev(4624, SEC, TargetUserSid="S-1-5-7", TargetUserName="ANONYMOUS LOGON",
         TargetDomainName="NT AUTHORITY", LogonType="3", IpAddress="10.0.0.9")]),
    # --- behavior.py
    ("bhv_unbacked", [ev(10, SourceImage=r"C:\Users\Public\z.exe",
                         TargetImage=r"C:\Windows\system32\notepad.exe",
                         GrantedAccess="0x1fffff", CallTrace="UNKNOWN(000001F3C35A0014)")],
     [ev(10, SourceImage=r"C:\Program Files\Vendor\agent.exe",
         TargetImage=r"C:\Windows\system32\notepad.exe", GrantedAccess="0x1410",
         CallTrace="UNKNOWN(000001F3C35A0014)"),
      ev(10, SourceImage=r"C:\Users\Public\z.exe", TargetImage=r"C:\Windows\notepad.exe",
         GrantedAccess="0x1410", CallTrace=r"C:\Windows\SYSTEM32\ntdll.dll+9c534"),
      # a JIT runtime: UNKNOWN frames, but deeper in a trace that starts in ntdll
      ev(10, SourceImage=r"C:\eclipse\eclipse.exe", TargetImage=r"C:\Windows\explorer.exe",
         GrantedAccess="0x1fffff",
         CallTrace=r"C:\Windows\SYSTEM32\ntdll.dll+9e664|UNKNOWN(00000214A0B1C2D3)")]),
    ("bhv_vssexec", [proc(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Windows\Temp\a.exe",
                          image=r"\Device\HarddiskVolumeShadowCopy7\Windows\Temp\a.exe")],
     [proc(r"vssadmin list shadows", image=r"C:\Windows\System32\vssadmin.exe")]),
    ("bhv_cmstp", [proc(r'"C:\Windows\System32\cmstp.exe" /au c:\users\u\appdata\local\temp\t.ini',
                        image=r"C:\Windows\System32\cmstp.exe")],
     [proc(r'"C:\Windows\System32\cmstp.exe"', image=r"C:\Windows\System32\cmstp.exe")]),
    ("bhv_elevcom", [proc("cmd.exe", parent=r"C:\Windows\System32\dllhost.exe",
                          parent_cmd=r"C:\Windows\system32\DllHost.exe "
                                     r"/Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")],
     [proc("cmd.exe", parent=r"C:\Windows\System32\dllhost.exe",
           parent_cmd=r"C:\Windows\system32\DllHost.exe "
                      r"/Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}")]),
    ("bhv_rdptun", [ev(3, Image=r"C:\Users\u\Desktop\plink.exe", SourceIp="127.0.0.1",
                       DestinationIp="127.0.0.2", DestinationPort="3389")],
     [ev(3, Image=r"C:\Windows\System32\mstsc.exe", SourceIp="10.0.0.5",
         DestinationIp="10.0.0.9", DestinationPort="3389"),
      ev(3, Image=r"C:\Windows\System32\svchost.exe", SourceIp="127.0.0.1",
         DestinationIp="127.0.0.1", DestinationPort="3389")]),
    ("bhv_shellport", [ev(3, Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                          SourceIp="10.0.2.13", SourcePort="4444", DestinationIp="10.0.2.18",
                          DestinationPort="38208")],
     [ev(3, Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         SourceIp="10.0.2.13", SourcePort="50111", DestinationIp="20.1.1.1",
         DestinationPort="443")]),
    ("bhv_wmisub", [ev(20, Operation="Created", Name="Updater",
                       Destination="powershell -enc AAAA")],
     [ev(20, Operation="Created", Name="SCM Event Log Consumer", Destination="x")]),
    ("bhv_rpipe", [ev(5145, SEC, ShareName=r"\\*\IPC$", RelativeTargetName="svcctl",
                      IpAddress="10.23.23.9", SubjectUserName="admmig")],
     [ev(5145, SEC, ShareName=r"\\*\IPC$", RelativeTargetName="svcctl", IpAddress="::1",
         SubjectUserName="admmig"),
      ev(5145, SEC, ShareName=r"\\*\IPC$", RelativeTargetName="lsarpc",
         IpAddress="10.23.23.9", SubjectUserName="admmig")]),
    ("bhv_rundll", [proc(r"rundll32.exe shell32.dll,control_rundll c:\progra~3\dataus~1.dll 46",
                         image=r"C:\Windows\System32\rundll32.exe"),
                    proc(r'"c:\windows\system32\rundll32.exe" shell32.dll,control_rundll '
                         r'"c:\users\u\downloads\invoice.cpl",',
                         image=r"C:\Windows\System32\rundll32.exe")],
     [proc(r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL desk.cpl",
           image=r"C:\Windows\System32\rundll32.exe"),
      proc(r'rundll32.exe "C:\Program Files\Vendor\x.dll",Run',
           image=r"C:\Windows\System32\rundll32.exe")]),
    ("bhv_dropexec", [proc(r'"c:\users\u\appdata\local\temp\word\2019\a.exe"',
                           image=r"c:\users\u\appdata\local\temp\word\2019\a.exe",
                           parent=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")],
     [proc(r'"c:\users\u\appdata\local\temp\setup.exe"',
           image=r"c:\users\u\appdata\local\temp\setup.exe", parent=r"C:\Windows\explorer.exe"),
      proc(r'"C:\Program Files\Vendor\tool.exe"', image=r"C:\Program Files\Vendor\tool.exe",
           parent=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
      proc("dismhost.exe {x}", image=r"c:\users\u\appdata\local\temp"
           r"\746e67f1-77fe-4a99-a4f6-e9b72bd6c276\dismhost.exe",
           parent=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]),
    ("obfusc", [proc4688(r"wscript.exe /e:jscript.encode /nologo c:\users\u\appdata\local\temp\i.txt")],
     [proc4688(r"wscript.exe c:\scripts\logon.vbs")]),
]


def test_bulk_admin_share_access_needs_many_distinct_paths() -> None:
    def access(i, path):
        return ev(5145, SEC, minute=i // 60, ShareName=r"\\*\C$", RelativeTargetName=path,
                  IpAddress="10.0.2.15", SubjectUserName="Administrator")
    many = [access(i, f"Users\\u\\Desktop\\f{i}.txt") for i in range(200)]
    same = [access(i, r"Users\u\Desktop\one.txt") for i in range(300)]
    assert _fires("bhv_bulkshare", many)
    assert not _fires("bhv_bulkshare", same)


def _title(key: str) -> str:
    m = messages("en")
    if f"{key}_title" in m:                       # already prefixed, e.g. "cmd_defoff"
        return m[f"{key}_title"].split("{host}")[0].rstrip(" —-–")
    for prefix in ("sysmon", "ad", "cmd", "evt"):
        if f"{prefix}_{key}_title" in m:
            return m[f"{prefix}_{key}_title"].split("{host}")[0].rstrip(" —-–")
    raise KeyError(key)


def _fires(key: str, events) -> bool:
    title = _title(key)
    return any(f.title.startswith(title)
               for f in run_all_detections(list(events), DetectionConfig(lang="en")))


@pytest.mark.parametrize("key,bad,good", CASES, ids=[c[0] for c in CASES])
def test_rule_fires_on_signature_and_not_on_look_alike(key, bad, good) -> None:
    assert _fires(key, bad), f"{key} did not fire"
    for event in good:
        assert not _fires(key, [event]), f"{key} fired on look-alike {event.raw['Payload']}"


def test_acl_change_is_medium_for_a_computer_or_a_new_owner() -> None:
    from dfir_reporter.models import Severity

    def acl(subject: str, sid: str, owner: str, op: str) -> TimelineEvent:
        return ev(5136, SEC, SubjectUserName=subject, SubjectUserSid=sid,
                  ObjectDN="CN=test56,OU=Test-OU,DC=offsec,DC=lan", ObjectClass="user",
                  AttributeLDAPDisplayName="nTSecurityDescriptor",
                  AttributeValue=f"O:{owner}G:DAD:AI(A;;RP;;;AU)", OperationType=op)

    def severity(events) -> Severity:
        found = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
                 if f.title.startswith(messages("en")["ad_aclchg_title"].split(" — ")[0])]
        assert len(found) == 1
        return found[0].severity

    user = ("admmig", "S-1-5-21-1-1111")
    assert severity([acl(*user, "S-1-5-21-1-1170", "%%14675"),
                     acl(*user, "S-1-5-21-1-1234", "%%14674")]) is Severity.MEDIUM
    assert severity([acl(*user, "DA", "%%14675"), acl(*user, "DA", "%%14674")]) is Severity.LOW
    assert severity([acl("SRVFS02$", "S-1-5-21-1-1235", "DA", "%%14674")]) is Severity.MEDIUM


def test_samr_enumeration_needs_many_objects_in_a_short_time() -> None:
    def opened(i: int, minute=None) -> TimelineEvent:
        return ev(4661, SEC, minute=minute, SubjectUserName="admmig",
                  SubjectUserSid="S-1-5-21-1-1111", ObjectType="SAM_USER",
                  ObjectName=f"S-1-5-21-1-{1100 + i}")

    assert _fires("samenum", [opened(i) for i in range(10)])
    assert not _fires("samenum", [opened(i) for i in range(9)])
    assert not _fires("samenum", [opened(0) for _ in range(30)])           # one object
    assert not _fires("samenum", [opened(i, minute=i * 3) for i in range(12)])  # spread out


def test_eventlog_stop_amid_a_shutdown_is_not_reported() -> None:
    def stop(name: str, second: int) -> TimelineEvent:
        e = ev(7036, "System", param1=name, param2="stopped", Binary=_svc_binary(f"{name}/1"))
        e.timestamp = T0 + timedelta(hours=5, seconds=second)
        return e

    shutdown = [stop(n, i) for i, n in enumerate(
        ["Dhcp", "WinHttpAutoProxySvc", "CryptSvc", "DPS", "Schedule"])] + [stop("EventLog", 3)]
    assert not _fires("logsvc", shutdown)
    assert _fires("logsvc", [stop("EventLog", 0), stop("Wecsvc", 1)])
    clean = ev(6006, "System", "EventLog")
    clean.timestamp = T0 + timedelta(hours=5, seconds=30)
    assert not _fires("logsvc", [stop("EventLog", 0), clean])


def test_share_creation_is_medium_only_for_hidden_or_world_writable() -> None:
    from dfir_reporter.models import Severity

    def severity(events) -> Severity:
        found = [f for f in run_all_detections(events, DetectionConfig(lang="en"))
                 if f.title.startswith(_title("newshare"))]
        assert len(found) == 1
        return found[0].severity

    user = {"SubjectUserName": "admmig", "SubjectUserSid": "S-1-5-21-1-1111"}
    assert severity([ev(5142, SEC, ShareName=r"\\*\projects", **user)]) is Severity.LOW
    assert severity([ev(5142, SEC, ShareName=r"\\*\loot$", **user)]) is Severity.MEDIUM
    assert severity([ev(5143, SEC, ShareName=r"\\*\projects", OldSD="O:BAG:DUD:",
                        NewSD="O:BAG:DUD:(A;;FA;;;S-1-5-21-1-1107)", **user)]) is Severity.LOW
    assert severity([ev(5143, SEC, ShareName=r"\\*\projects", OldSD="O:BAG:DUD:",
                        NewSD="O:BAG:DUD:(A;;FA;;;WD)", **user)]) is Severity.MEDIUM


def test_old_format_bits_job_named_by_powershell() -> None:
    """Older Bits-Client 3 events carry only the title and owner."""
    created = ev(3, BITS, string="BITS Transfer", string2=r"CORP\admmig")
    done = ev(60, BITS, name="BITS Transfer", Id="{ebfc}",
              url="https://releases.example.org/big.iso")
    assert _fires("bits", [created, done])
    assert not _fires("bits", [done])


def test_never_expiring_password_alone_is_low() -> None:
    from dfir_reporter.models import Severity

    def severity(code: str) -> Severity:
        found = [f for f in run_all_detections(
            [ev(4738, SEC, SubjectUserName="admmig", SubjectUserSid="S-1-5-21-1-1111",
                TargetUserName="hack1", UserAccountControl=code)], DetectionConfig(lang="en"))
            if f.title.startswith(_title("uacflag"))]
        assert len(found) == 1
        return found[0].severity

    assert severity("%%2089") is Severity.LOW
    assert severity("%%2089 %%2082") is Severity.MEDIUM


def test_attack_tool_named_by_pe_metadata_when_renamed() -> None:
    def tools(**fields) -> list[str]:
        e = proc("x.exe 23", image=r"C:\Users\u\Desktop\update.exe")
        payload = json.loads(e.raw["Payload"])
        payload["EventData"]["Data"] += [{"@Name": k, "#text": v} for k, v in fields.items()]
        e.raw["Payload"] = json.dumps(payload)
        return [f.title for f in run_all_detections([e], DetectionConfig(lang="en"))
                if f.title.startswith("Attack tool")]

    assert any("UACMe" in t for t in tools(Company="Hazardous Environments", Product="UACMe"))
    assert any("SharpRDP" in t for t in tools(OriginalFileName="SharpRDP.exe"))
    assert any("Mimikatz" in t for t in tools(Company="gentilkiwi (Benjamin DELPY)"))
    assert not tools(Company="Microsoft Corporation", OriginalFileName="update.exe")


def test_attack_tool_seen_only_as_an_access_source() -> None:
    """A tool whose own start was not logged still shows as a Sysmon 10 source."""
    access = ev(10, SourceImage=r"C:\Users\u\AppData\Local\Temp\frida-x\frida-winjector-helper-32.exe",
                TargetImage=r"C:\Program Files (x86)\TeamViewer\TeamViewer.exe", GrantedAccess="0x147a")
    titles = [f.title for f in run_all_detections([access], DetectionConfig(lang="en"))]
    assert any("Frida" in t for t in titles)


def test_rdp_burst_needs_many_connections_from_one_address() -> None:
    def conn(i: int, ip: str = "10.23.123.11", minute=None) -> TimelineEvent:
        return ev(131, RDPCORE, minute=minute, ConnType="TCP", ClientIP=f"{ip}:{40000 + i}")

    assert _fires("evt_rdpburst", [conn(i) for i in range(8)])
    assert not _fires("evt_rdpburst", [conn(i) for i in range(7)])
    assert not _fires("evt_rdpburst", [conn(i, ip=f"10.0.0.{i}") for i in range(10)])
    assert not _fires("evt_rdpburst", [conn(i, minute=i * 15) for i in range(10)])


def test_ticket_sweep_needs_many_hosts_from_one_user() -> None:
    def tgs(i: int, user: str = "admmig@CORP.LAN", minute=None) -> TimelineEvent:
        return ev(4769, SEC, minute=minute, TargetUserName=user, ServiceName=f"SRV{i:02d}$",
                  Status="0x0")

    assert _fires("ad_tgssweep", [tgs(i) for i in range(15)])
    assert not _fires("ad_tgssweep", [tgs(i) for i in range(14)])
    assert not _fires("ad_tgssweep", [tgs(0) for _ in range(40)])               # one server
    assert not _fires("ad_tgssweep", [tgs(i, user=f"PC{i}$@CORP.LAN") for i in range(20)])
    assert not _fires("ad_tgssweep", [tgs(i, minute=i * 2) for i in range(20)])  # spread out


def test_directory_sweep_needs_many_objects_from_one_user() -> None:
    def read(i: int, minute=None, user: str = "admmig") -> TimelineEvent:
        return ev(4662, SEC, minute=minute, SubjectUserName=user, SubjectUserSid="S-1-5-21-1-1111",
                  ObjectServer="DS", ObjectName=f"%{{0000-{i:04d}}}", AccessMask="0x100")

    assert _fires("ad_dsenum", [read(i) for i in range(20)])
    assert not _fires("ad_dsenum", [read(i) for i in range(19)])
    assert not _fires("ad_dsenum", [read(i, user="DC02$") for i in range(30)])
    assert not _fires("ad_dsenum", [read(i, minute=i * 3) for i in range(30)])


def test_every_new_message_has_a_turkish_text() -> None:
    en, tr = messages("en"), messages("tr")
    for key in en:
        if key.split("_", 1)[0] in ("ad", "cmd", "evt", "sysmon"):
            assert key in tr, key


def test_password_guessing_burst_needs_threshold() -> None:
    fails = [ev(4771, SEC, minute=i, Status="0x18", TargetUserName=f"u{i}",
                IpAddress="10.0.0.9") for i in range(6)]
    assert _fires("krbguess", fails)
    assert not _fires("krbguess", fails[:2])


def test_domain_controller_promotion_is_not_an_attack() -> None:
    """Found on a real DC's logs (Stolen Szechuan, DFIR Artifact Museum): AD
    installation seeds groups and the DC's own account as ANONYMOUS LOGON, and the
    new DC gets the replication SPN — none of it is an intruder's change."""
    anon = dict(SubjectUserName="ANONYMOUS LOGON", SubjectUserSid="S-1-5-7")
    assert not _fires("uacflag", [ev(4742, SEC, TargetUserName="DC01$",
                                     UserAccountControl="%%2093", **anon)])
    drs = "E3514235-4B06-11D1-AB04-00C04FC2DCD2/abc/corp.local"
    tgt = ev(4768, SEC, TargetUserName="u", Status="0x0", PreAuthType="2")   # host DC01 issues TGTs
    promoted = ev(4742, SEC, SubjectUserName="Administrator", TargetUserName="DC01$",
                  ServicePrincipalNames=drs)
    assert not _fires("roguedc", [tgt, promoted])
    rogue = ev(4742, SEC, SubjectUserName="Administrator", TargetUserName="WS07$",
               ServicePrincipalNames=drs)
    assert _fires("roguedc", [tgt, rogue])


def test_privileged_group_seeded_by_anonymous_is_skipped() -> None:
    from dfir_reporter.detections.rules import detect_privileged_group_add

    def add(subject, sid):
        return ev(4728, SEC, MemberName="CN=Administrator,CN=Users,DC=c,DC=local",
                  MemberSid="S-1-5-21-1-2-3-500", TargetUserName="Domain Admins",
                  TargetSid="S-1-5-21-1-2-3-512", SubjectUserName=subject, SubjectUserSid=sid)

    assert detect_privileged_group_add([add("ANONYMOUS LOGON", "S-1-5-7")],
                                       DetectionConfig(lang="en")) == []
    assert detect_privileged_group_add([add("eviladmin", "S-1-5-21-1-2-3-1105")],
                                       DetectionConfig(lang="en"))


def test_every_registered_rule_takes_events_and_config() -> None:
    """A helper accidentally decorated with @rule (once displaced the privileged-
    group rule from the registry) would be called with (events, config) and fail."""
    import inspect

    from dfir_reporter.detections import engine

    run_all_detections([], DetectionConfig())          # import every rule module
    for func in engine.RULES:
        params = list(inspect.signature(func).parameters)
        assert len(params) == 2 and func.__name__.startswith("detect_"), func.__name__


def test_nopac_ticket_to_another_domain_controller_still_fires() -> None:
    """The spoofed name may be any DC of the case, not only the one logging."""
    issued = ev(4768, SEC, TargetUserName="u", Status="0x0")
    issued.host = "ROOTDC1"
    ticket = ev(4769, SEC, TargetUserName="rootdc1@OFFSEC.LAN", ServiceName="ROOTDC1$",
                Status="0x0")
    assert _fires("krbspoof", [issued, ticket])
    assert not _fires("krbspoof", [ticket])        # ROOTDC1 is not known as a DC


def test_dcom_remote_launch_on_turkish_windows() -> None:
    event = ev(10016, "System", param2="Uzak", param3="Başlatma",
               param4="{49B2791A-B1AE-4C90-9B8E-E860BA07F889}", param6="PC", param7="u",
               param9="10.0.2.17")
    assert _fires("evt_dcomremote", [event])


def test_autostart_techniques_stay_with_their_host() -> None:
    from dfir_reporter.detections.sysmon import detect_autostart_registry

    run = reg(r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\x",
              r"C:\Users\a\AppData\x.exe")
    run.host = "WS01"
    ifeo = reg(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution "
               r"Options\sethc.exe\Debugger", r"C:\Windows\System32\cmd.exe")
    ifeo.host = "WS02"
    by_host = {f.affected_hosts[0]: f.mitre_techniques
               for f in detect_autostart_registry([run, ifeo], DetectionConfig(lang="en"))}
    assert by_host == {"WS01": ["T1547.001"], "WS02": ["T1546.012"]}
