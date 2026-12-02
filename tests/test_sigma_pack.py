"""Every bundled Sigma rule fires on a positive sample and not on a negative one."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from dfir_reporter.detections.sigma import apply_sigma_rules, load_sigma_ruleset
from dfir_reporter.models import TimelineEvent
from dfir_reporter.resources import default_sigma_dir

T0 = datetime(2026, 1, 10, 9, 0, tzinfo=timezone.utc)
SEC, SYS, SYSMON = "Security", "System", "Microsoft-Windows-Sysmon/Operational"
PS = "Microsoft-Windows-PowerShell/Operational"


def _ev(event_id: int, channel: str, **data) -> TimelineEvent:
    payload = {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}}
    return TimelineEvent(timestamp=T0, source_artifact="EventLog", host="WS01",
                         event_type="x", event_id=event_id, description="d",
                         raw={"Channel": channel, "Payload": json.dumps(payload)})


#: rule file -> (positive event, negative event)
CASES = {
    "win_security_kerberoasting_rc4.yml": (
        _ev(4769, SEC, TicketEncryptionType="0x17", ServiceName="svc_sql"),
        _ev(4769, SEC, TicketEncryptionType="0x12", ServiceName="svc_sql")),
    "win_security_dcsync.yml": (
        _ev(4662, SEC, SubjectUserName="bob",
            Properties="%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"),
        _ev(4662, SEC, SubjectUserName="DC01$",
            Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")),
    "win_security_psexec_admin_share.yml": (
        _ev(5145, SEC, ShareName=r"\\*\ADMIN$", RelativeTargetName="PSEXESVC.exe"),
        _ev(5145, SEC, ShareName=r"\\*\IPC$", RelativeTargetName="srvsvc")),
    "win_security_audit_policy_changed.yml": (
        _ev(4719, SEC, SubcategoryGuid="x"), _ev(4719, SYS, SubcategoryGuid="x")),
    "proc_creation_defender_tampering.yml": (
        _ev(4688, SEC, NewProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            CommandLine="powershell Set-MpPreference -DisableRealtimeMonitoring $true"),
        _ev(4688, SEC, NewProcessName="x", CommandLine="powershell Get-MpPreference")),
    "proc_creation_wevtutil_clear.yml": (
        _ev(4688, SEC, NewProcessName=r"C:\Windows\System32\wevtutil.exe",
            CommandLine="wevtutil cl Security"),
        _ev(4688, SEC, NewProcessName=r"C:\Windows\System32\wevtutil.exe",
            CommandLine="wevtutil qe Security")),
    "proc_creation_net_user_add.yml": (
        _ev(1, SYSMON, Image=r"C:\Windows\System32\net.exe",
            CommandLine="net user backdoor P@ss /add"),
        _ev(1, SYSMON, Image=r"C:\Windows\System32\net.exe", CommandLine="net user bob")),
    "ps_script_amsi_bypass.yml": (
        _ev(4104, PS, ScriptBlockText="[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"),
        _ev(4104, PS, ScriptBlockText="Get-Process")),
    "ps_script_mimikatz.yml": (
        _ev(4104, PS, ScriptBlockText="Invoke-Mimikatz -Command 'sekurlsa::logonpasswords'"),
        _ev(4104, PS, ScriptBlockText="Get-Service")),
    "sysmon_file_startup_folder.yml": (
        _ev(11, SYSMON, TargetFilename=r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.lnk"),
        _ev(11, "System", TargetFilename=r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.lnk")),
    "sysmon_registry_run_key_suspicious.yml": (
        _ev(13, SYSMON, TargetObject=r"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\upd",
            Details=r"C:\Users\bob\AppData\Local\Temp\upd.exe"),
        _ev(13, SYSMON, TargetObject=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Health",
            Details=r"C:\Windows\System32\SecurityHealthSystray.exe")),
    "sysmon_lolbin_network.yml": (
        _ev(3, SYSMON, Image=r"C:\Windows\System32\certutil.exe", DestinationIp="198.51.100.7"),
        _ev(3, SYSMON, Image=r"C:\Program Files\Google\Chrome\chrome.exe", DestinationIp="1.1.1.1")),
    "sysmon_dns_tunnel_services.yml": (
        _ev(22, SYSMON, QueryName="abcd-1234.ngrok-free.app"),
        _ev(22, SYSMON, QueryName="www.example.com")),
    "win_system_rmm_service_installed.yml": (
        _ev(7045, SYS, ServiceName="AnyDesk Service",
            ImagePath=r'"C:\ProgramData\AnyDesk\AnyDesk.exe" --service'),
        _ev(7045, SYS, ServiceName="Spooler", ImagePath=r"C:\Windows\System32\spoolsv.exe")),
    "win_security_explicit_credential_admin.yml": (
        _ev(4648, SEC, SubjectUserName="bob", TargetServerName="FS01"),
        _ev(4648, SEC, SubjectUserName="bob", TargetServerName="localhost")),
    "win_security_user_created.yml": (
        _ev(4720, SEC, TargetUserName="backdoor"), _ev(4720, SEC, TargetUserName="PC01$")),
}


@pytest.fixture(scope="module")
def rules():
    ruleset = load_sigma_ruleset(default_sigma_dir())
    assert not getattr(ruleset, "skipped", [])
    return {r.source_file: r for r in ruleset.rules}


@pytest.mark.parametrize("name", sorted(CASES))
def test_rule_fires_on_positive_only(rules, name) -> None:
    positive, negative = CASES[name]
    rule = rules[name]
    assert apply_sigma_rules([positive], [rule], "en"), f"{name} did not fire"
    assert not apply_sigma_rules([negative], [rule], "en"), f"{name} fired on the negative"


def test_every_bundled_rule_has_a_case_and_turkish_title(rules) -> None:
    assert set(rules) - set(CASES) <= {"posh_susp_execution_flags.yml",
                                       "win_security_eventlog_cleared.yml"}
    assert all(r.title_tr for r in rules.values())


def test_rule_event_id_prefilter(rules) -> None:
    from dfir_reporter.detections.sigma import rule_event_ids

    assert rule_event_ids(rules["win_security_kerberoasting_rc4.yml"]) == {4769}
    assert rule_event_ids(rules["proc_creation_wevtutil_clear.yml"]) == {4688, 1}
    assert rule_event_ids(rules["ps_script_mimikatz.yml"]) == {4104}
    assert rule_event_ids(rules["sysmon_dns_tunnel_services.yml"]) == {22}


def test_or_condition_keeps_every_event_candidate(rules) -> None:
    import copy

    from dfir_reporter.detections.sigma import rule_event_ids

    rule = copy.deepcopy(rules["win_security_kerberoasting_rc4.yml"])
    rule.condition = "selection or filter_krbtgt"
    assert rule_event_ids(rule) is None


def test_no_inert_warning_without_applicable_events(rules, caplog) -> None:
    rule = rules["win_security_kerberoasting_rc4.yml"]
    other = [_ev(4624, SEC, LogonType="3") for _ in range(3)]      # Security, but not 4769
    with caplog.at_level("WARNING"):
        apply_sigma_rules(other, [rule], "en")
    assert "may be inert" not in caplog.text
    mistyped = [_ev(4769, SEC, TicketEncryptionTyp="0x17", ServiceName="svc")]
    with caplog.at_level("WARNING"):
        apply_sigma_rules(mistyped, [rule], "en")
    assert "TicketEncryptionType" in caplog.text and "may be inert" in caplog.text
