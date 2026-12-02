"""Sysmon / Security object-access rules (detections/sysmon.py): each fires on
its exact signature and stays quiet on the ordinary look-alike."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
from dfir_reporter.models import Severity, TimelineEvent

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _ev(event_id: int, channel: str = SYSMON, minute: int = 0, **data) -> TimelineEvent:
    payload = {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}}
    return TimelineEvent(timestamp=T0 + timedelta(minutes=minute), source_artifact="EventLog",
                         host="WS07", event_type="x", description="d", event_id=event_id,
                         raw={"Channel": channel, "Payload": json.dumps(payload)})


def _titles(*events) -> dict[str, object]:
    findings = run_all_detections(list(events), DetectionConfig(lang="en"))
    return {f.title: f for f in findings}


def _has(titles: dict, prefix: str):
    return next((f for t, f in titles.items() if t.startswith(prefix)), None)


def test_lsass_dump_file() -> None:
    hit = _has(_titles(_ev(11, Image=r"C:\Users\a\x.exe",
                           TargetFilename=r"C:\Users\a\AppData\Local\Temp\lsass_1.dmp")),
               "LSASS memory dump file created")
    assert hit and hit.severity is Severity.HIGH and "T1003.001" in hit.mitre_techniques
    assert not _has(_titles(_ev(11, TargetFilename=r"C:\Windows\Temp\explorer.dmp")),
                    "LSASS memory dump file created")


def test_lsass_handle_request_from_non_system_process() -> None:
    bad = _ev(4656, "Security", ObjectName=r"\Device\HarddiskVolume2\Windows\System32\lsass.exe",
              ProcessName=r"C:\Users\Public\tool.exe", AccessMask="0x1010")
    assert _has(_titles(bad), "Read access to LSASS requested")
    benign = _ev(4656, "Security", ObjectName=r"C:\Windows\System32\lsass.exe",
                 ProcessName=r"C:\Windows\System32\svchost.exe", AccessMask="0x1010")
    assert not _has(_titles(benign), "Read access to LSASS requested")


def test_wdigest_enabled_only_when_set_to_one() -> None:
    key = r"HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential"
    assert _has(_titles(_ev(13, TargetObject=key, Details="DWORD (0x00000001)")),
                "WDigest clear-text")
    assert not _has(_titles(_ev(13, TargetObject=key, Details="DWORD (0x00000000)")),
                    "WDigest clear-text")


def test_lsa_package_change() -> None:
    hit = _has(_titles(_ev(13, TargetObject=r"HKLM\System\CurrentControlSet\Control\Lsa"
                                             r"\Security Packages", Details="kerberos msv1_0 x")),
               "LSA package list changed")
    assert hit and hit.mitre_techniques == ["T1547.005"]


def test_dsrm_password_change() -> None:
    hit = _has(_titles(_ev(4794, "Security", SubjectUserName="admin")), "DSRM administrator")
    assert hit and hit.severity is Severity.MEDIUM


def test_remote_thread_severity_depends_on_target() -> None:
    into_lsass = _ev(8, SourceImage=r"C:\Users\Public\a.exe",
                     TargetImage=r"C:\Windows\System32\lsass.exe")
    into_other = _ev(8, minute=1, SourceImage=r"C:\Users\Public\a.exe",
                     TargetImage=r"C:\Windows\explorer.exe")
    system = _ev(8, minute=2, SourceImage=r"C:\Windows\System32\csrss.exe",
                 TargetImage=r"C:\Windows\explorer.exe")
    findings = [f for f in run_all_detections([into_lsass, into_other, system],
                                              DetectionConfig(lang="en"))
                if f.title.startswith("Remote thread")]
    assert sorted(str(f.severity) for f in findings) == ["HIGH", "MEDIUM"]
    assert all(len(f.supporting_events) == 1 for f in findings)   # the system thread is ignored


def test_autostart_value_must_point_somewhere_suspicious() -> None:
    run = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    assert _has(_titles(_ev(13, TargetObject=run,
                            Details=r"C:\Users\a\AppData\Roaming\upd.exe")),
                "Suspicious autostart")
    assert not _has(_titles(_ev(13, TargetObject=run,
                                Details=r"C:\Program Files\Vendor\agent.exe")),
                    "Suspicious autostart")
    ifeo = (r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
            r"\sethc.exe\Debugger")
    hit = _has(_titles(_ev(13, TargetObject=ifeo, Details=r"C:\Windows\System32\cmd.exe")),
               "Suspicious autostart")
    assert hit and "T1546.012" in hit.mitre_techniques


def test_defender_switched_off() -> None:
    key = r"HKLM\Software\Policies\Microsoft\Windows Defender\DisableAntiSpyware"
    assert _has(_titles(_ev(13, TargetObject=key, Details="DWORD (0x00000001)")),
                "Defender protections switched off")
    assert not _has(_titles(_ev(13, TargetObject=key, Details="DWORD (0x00000000)")),
                    "Defender protections switched off")


def test_omaha_updater_reading_lsass_is_informational() -> None:
    """Dropbox / Google updaters (Omaha) query LSASS (0x1410) from a Temp GUMxxxx.tmp folder
    on every clean install: informational with its reason, not a HIGH dump finding.
    Another program there, or more access rights, stays HIGH."""
    lsass = r"C:\Windows\system32\lsass.exe"
    updater = r"C:\Users\u\AppData\Local\Temp\GUM1837.tmp\DropboxUpdate.exe"
    findings = run_all_detections(
        [_ev(10, SourceImage=updater, TargetImage=lsass, GrantedAccess="0x1410")],
        DetectionConfig(lang="en"))
    lsass_findings = [f for f in findings if "LSASS" in f.title]
    assert lsass_findings and all(f.benign_reason for f in lsass_findings)
    for source, access in ((updater, "0x1fffff"),
                           (r"C:\Users\u\AppData\Local\Temp\GUM1837.tmp\x.exe", "0x1410")):
        hit = [f for f in run_all_detections(
            [_ev(10, SourceImage=source, TargetImage=lsass, GrantedAccess=access)],
            DetectionConfig(lang="en")) if "LSASS" in f.title and not f.benign_reason]
        assert hit and hit[0].severity is Severity.HIGH, (source, access)
