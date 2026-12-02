from datetime import datetime, timezone

from dfir_reporter.coverage import WINDOWS_SOURCES, evidence_coverage
from dfir_reporter.models import TimelineEvent

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)


def _ev(artifact, channel=None, host="WS07"):
    return TimelineEvent(timestamp=T0, source_artifact=artifact, host=host, event_type="x",
                         description="d", raw={"Channel": channel} if channel else {})


def test_windows_checklist_counts_present_sources_and_lists_blind_spots() -> None:
    events = [_ev("EventLog", "Security"), _ev("EventLog", "Security", host="DC01"),
              _ev("EventLog", "Microsoft-Windows-Sysmon/Operational"),
              _ev("EventLog", "Application"),                 # another channel: not a source
              _ev("Prefetch"), _ev("ShellBags"), _ev("FortiGate", host="FW1")]
    cov = evidence_coverage(events)
    by_key = {s.key: s for s in cov.windows}
    assert len(cov.windows) == len(WINDOWS_SOURCES)
    assert by_key["security"].events == 2 and by_key["security"].hosts == {"WS07", "DC01"}
    assert by_key["sysmon"].present and by_key["prefetch"].present
    assert by_key["user_activity"].present                    # ShellBags counts as user activity
    assert set(cov.missing) == {"system", "powershell", "defender", "amcache", "mft", "registry",
                                "srum"}
    assert cov.present == 4
    assert cov.others == [("FortiGate", 1)]


def test_non_windows_case_skips_the_checklist() -> None:
    cov = evidence_coverage([_ev("CloudTrail", host="AWS 1"), _ev("M365UAL"), _ev("M365UAL")])
    assert cov.windows == [] and cov.missing == []
    assert cov.others == [("M365UAL", 2), ("CloudTrail", 1)]


def test_powershell_classic_channel_counts() -> None:
    cov = evidence_coverage([_ev("EventLog", "Windows PowerShell")])
    assert {s.key for s in cov.windows if s.present} == {"powershell"}


def test_srum_counts_as_a_checklist_source() -> None:
    cov = evidence_coverage([_ev("SRUM"), _ev("SRUM", host="WS08"), _ev("Prefetch")])
    by_key = {s.key: s for s in cov.windows}
    assert by_key["srum"].events == 2 and by_key["srum"].hosts == {"WS07", "WS08"}
    assert "srum" not in cov.missing and cov.others == []
    cov = evidence_coverage([_ev("Prefetch")])
    assert "srum" in cov.missing
