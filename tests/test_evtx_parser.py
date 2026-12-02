"""Tests for the EvtxECmd parser and the Event ID catalog."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from dfir_reporter.detections.event_catalog import EVENT_CATALOG, lookup
from dfir_reporter.models import Severity, TimelineEvent
from dfir_reporter.parsers._common import normalize_host
from dfir_reporter.parsers.evtx_parser import parse_evtxecmd_csv

DATA = Path(__file__).parent / "data" / "sample_evtxecmd.csv"

REQUIRED_IDS = [
    104, 1102, 1116, 1117, 4104, 4624, 4625, 4634, 4647, 4672, 4688,
    4697, 4698, 4719, 4720, 4726, 4728, 4732, 4738, 4756, 7045,
]


def test_catalog_has_required_ids() -> None:
    for event_id in REQUIRED_IDS:
        assert event_id in EVENT_CATALOG, f"missing Event ID {event_id}"


def test_normalize_host_strips_domain_preserves_ip() -> None:
    # FQDN -> short NetBIOS name (case preserved), so the two forms collapse.
    assert normalize_host("WORKSTATION-01.ornek.local") == "WORKSTATION-01"
    assert normalize_host("WORKSTATION-01") == "WORKSTATION-01"
    assert normalize_host("server-01.corp.local") == "server-01"
    # IP addresses must not be truncated at the first dot.
    assert normalize_host("10.0.0.5") == "10.0.0.5"
    assert normalize_host("::1") == "::1"
    assert normalize_host("  ") is None
    assert normalize_host(None) is None


def test_catalog_unknown_returns_other() -> None:
    info = lookup(999999)
    assert info.event_type == "Other"
    assert info.severity is Severity.INFO
    assert lookup(None).event_type == "Other"


def test_parse_returns_events_and_skips_bad_rows() -> None:
    events = parse_evtxecmd_csv(DATA)
    # 8 data rows; row 7 has an unparseable TimeCreated and is skipped.
    assert len(events) == 7
    assert all(isinstance(event, TimelineEvent) for event in events)
    assert all(event.source_artifact == "EventLog" for event in events)
    assert all(event.timestamp_type == "generated" for event in events)
    assert all(event.timestamp.utcoffset() == timedelta(0) for event in events)


def test_timestamp_subsecond_truncation() -> None:
    # Row 1 has 7 fractional digits (08:15:30.1234567) and must still parse.
    events = parse_evtxecmd_csv(DATA)
    first = events[0]
    assert first.event_id == 4624
    assert first.timestamp.year == 2026 and first.timestamp.hour == 8


def test_logon_events_mapping_and_logon_type() -> None:
    events = parse_evtxecmd_csv(DATA)
    logons = [event for event in events if event.event_id == 4624]
    assert len(logons) == 2

    network = next(event for event in logons if event.source_host == "10.0.0.5")
    assert network.event_type == "Logon"
    assert network.severity is Severity.LOW
    assert network.host == "WS01"  # FQDN "WS01.acme.local" canonicalized to short name
    assert "jdoe" in (network.user or "")
    assert "network" in network.description.lower()

    rdp = next(event for event in logons if event.source_host == "203.0.113.7")
    assert "rdp" in rdp.description.lower()


def test_failed_logon_severity() -> None:
    events = parse_evtxecmd_csv(DATA)
    failed = next(event for event in events if event.event_id == 4625)
    assert failed.event_type == "Failed Logon"
    assert failed.severity is Severity.MEDIUM


def test_audit_log_cleared_is_high() -> None:
    events = parse_evtxecmd_csv(DATA)
    cleared = next(event for event in events if event.event_id == 1102)
    assert cleared.event_type == "Audit Log Cleared"
    assert cleared.severity is Severity.HIGH


def test_service_install_path_and_description_fallback() -> None:
    events = parse_evtxecmd_csv(DATA)
    service = next(event for event in events if event.event_id == 7045)
    assert service.severity is Severity.MEDIUM
    assert service.path == r"C:\Windows\Temp\evil.exe"
    # MapDescription is empty for this row, so the catalog description + payload
    # summary is used instead.
    assert "EvilSvc" in service.description


def test_unknown_event_is_other() -> None:
    events = parse_evtxecmd_csv(DATA)
    other = next(event for event in events if event.event_id == 5379)
    assert other.event_type == "Other"
    assert other.severity is Severity.INFO


def test_raw_preserves_full_row() -> None:
    events = parse_evtxecmd_csv(DATA)
    assert "EventId" in events[0].raw
    assert "Channel" in events[0].raw


def test_partial_or_numeric_timestamps_are_rejected(tmp_path: Path) -> None:
    """Truncated / column-shifted TimeCreated must be skipped, not back-filled."""
    csv = tmp_path / "partial.csv"
    csv.write_text(
        "TimeCreated,EventId\n"
        "08:15:30,4624\n"  # time only
        "2026,4624\n"  # year only
        "4624,4624\n"  # numeric (column shift)
        "2026-03-04 05:06:07,4624\n",  # full -> accepted
        encoding="utf-8",
    )
    events = parse_evtxecmd_csv(csv)
    assert len(events) == 1
    assert events[0].timestamp.year == 2026
    assert events[0].timestamp.month == 3


def test_offset_timestamp_normalized_to_utc(tmp_path: Path) -> None:
    csv = tmp_path / "offset.csv"
    csv.write_text(
        "TimeCreated,EventId\n2026-01-10 11:00:00+03:00,4624\n",
        encoding="utf-8",
    )
    events = parse_evtxecmd_csv(csv)
    assert len(events) == 1
    assert events[0].timestamp.hour == 8  # 11:00 +03:00 -> 08:00 UTC
    assert events[0].timestamp.utcoffset() == timedelta(0)


def test_malformed_field_count_line_is_dropped_and_logged(tmp_path: Path, caplog) -> None:
    csv = tmp_path / "ragged.csv"
    csv.write_text(
        "TimeCreated,EventId\n"
        "2026-01-10 08:00:00,4624\n"
        "2026-01-10 08:01:00,4625,EXTRA,EXTRA2\n"  # too many fields -> dropped
        "2026-01-10 08:02:00,1102\n",
        encoding="utf-8",
    )
    with caplog.at_level("WARNING"):
        events = parse_evtxecmd_csv(csv)
    assert len(events) == 2
    assert any("malformed" in record.getMessage().lower() for record in caplog.records)


def test_nul_bytes_are_flagged(tmp_path: Path, caplog) -> None:
    csv = tmp_path / "nul.csv"
    csv.write_bytes(b"TimeCreated,EventId\n2026-01-10 08:00:00,4624\x00junk\n")
    with caplog.at_level("WARNING"):
        events = parse_evtxecmd_csv(csv)  # must not raise
    messages = " ".join(record.getMessage().lower() for record in caplog.records)
    assert "nul" in messages or "corrupt" in messages
    assert len(events) == 1


def test_empty_file_returns_empty_list(tmp_path: Path) -> None:
    csv = tmp_path / "empty.csv"
    csv.write_text("", encoding="utf-8")
    assert parse_evtxecmd_csv(csv) == []


def test_overlong_logon_type_not_enriched(tmp_path: Path) -> None:
    csv = tmp_path / "badlogon.csv"
    csv.write_text(
        "TimeCreated,EventId,PayloadData1\n2026-01-10 08:00:00,4624,LogonType: 999\n",
        encoding="utf-8",
    )
    events = parse_evtxecmd_csv(csv)
    assert len(events) == 1
    assert "Logon type" not in events[0].description


def test_consolidated_payload_column_logon_type(tmp_path: Path) -> None:
    # Channel is required for a channel-bound ID to be interpreted at all (see
    # test_event_channel.py) — EvtxECmd always emits it, so the fixture does too.
    csv = tmp_path / "payload.csv"
    csv.write_text(
        'TimeCreated,EventId,Channel,Payload\n'
        '2026-01-10 08:00:00,4624,Security,"{""LogonType"":""3""}"\n',
        encoding="utf-8",
    )
    events = parse_evtxecmd_csv(csv)
    assert len(events) == 1
    desc = events[0].description
    assert "{" not in desc  # never raw JSON
    assert "oturum türü: 3 (ağ)" in desc.lower()


def test_empty_mapdescription_yields_clean_turkish_summary_not_json(tmp_path: Path) -> None:
    """A raw 4625 with empty MapDescription must summarize cleanly, never dump JSON."""
    import csv as csvmod

    payload = (
        '{"TargetUserName":"HP","LogonType":"2",'
        '"ProcessName":"C:\\\\Windows\\\\chrome.exe","Status":"0xC000006D"}'
    )
    path = tmp_path / "raw4625.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csvmod.writer(handle)
        writer.writerow(["TimeCreated", "EventId", "Channel", "MapDescription", "Payload"])
        writer.writerow(["2026-02-03 09:00:00", "4625", "Security", "", payload])

    events = parse_evtxecmd_csv(path)
    assert len(events) == 1
    desc = events[0].description
    assert "{" not in desc and "}" not in desc  # no raw JSON
    assert "Başarısız oturum açma" in desc
    assert "HP" in desc  # extracted user
    assert "chrome.exe" in desc  # exe basename only, not full path
    assert "interaktif" in desc  # logon type 2 meaning in Turkish
    assert len(desc) <= 150      # capped, never an unbounded dump


def test_no_channel_column_is_treated_as_missing_channel(tmp_path: Path) -> None:
    """An export with NO Channel column cannot prove an EventID's meaning.

    A channel-bound ID is therefore left un-interpreted rather than named on the
    number alone — the same rule as an empty channel value. (The pilot showed why:
    4625 also occurs in the Application channel, where it is not a failed logon.)
    A non-channel-bound ID is unaffected."""
    csv = tmp_path / "nochannel.csv"
    csv.write_text(
        "TimeCreated,EventId,Payload\n"
        "2026-01-10 08:00:00,1102,\n"
        "2026-01-10 08:01:00,4688,\n",
        encoding="utf-8",
    )
    gated, ungated = parse_evtxecmd_csv(csv)
    assert gated.event_type == "Other"
    assert "kanal bilgisi yok" in gated.description
    assert "temizlendi" not in gated.description
    # 4688 is not channel-bound, so it still resolves normally.
    assert ungated.event_type == "Process Creation"


def test_handles_missing_columns(tmp_path: Path) -> None:
    csv = tmp_path / "minimal.csv"
    csv.write_text(
        "TimeCreated,EventId\n2026-01-01 00:00:00,4624\n",
        encoding="utf-8",
    )
    events = parse_evtxecmd_csv(csv)
    assert len(events) == 1
    event = events[0]
    assert event.event_id == 4624
    assert event.host is None
    assert event.user is None
    assert event.path is None


# --- logon events: the TARGET account, whatever UserName says -------------------- #
def _logon_csv(tmp_path: Path, rows: list[tuple[int, str, str, str]]) -> Path:
    """EvtxECmd-shaped rows: (event_id, UserName column, SubjectUserName, TargetUserName)."""
    import csv
    import json

    path = tmp_path / "logons.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["TimeCreated", "EventId", "Channel", "Computer", "UserName", "Payload"])
        for i, (eid, username, subject, target) in enumerate(rows):
            payload = {"EventData": {"Data": [
                {"@Name": "SubjectUserName", "#text": subject},
                {"@Name": "SubjectDomainName", "#text": "WIN"},
                {"@Name": "TargetUserName", "#text": target},
                {"@Name": "LogonType", "#text": "2"}]}}
            writer.writerow([f"2023-09-25 20:39:{i:02d}", eid, "Security", "WIN", username,
                             json.dumps(payload)])
    return path


def test_logon_event_user_is_target_even_when_username_is_subject(tmp_path: Path) -> None:
    # Newer EvtxECmd maps put r"WIN\Admin" (the SUBJECT) in UserName for a 4625
    # against "Administrator"; the brute-forced account is the target.
    events = parse_evtxecmd_csv(_logon_csv(tmp_path, [
        (4625, r"WIN\Admin", "Admin", "Administrator"),
        (4625, r"WIN\Admin", "Admin", "Admin"),
    ]), "en")
    assert [e.user for e in events] == ["Administrator", "Admin"]


def test_non_logon_event_keeps_username_column(tmp_path: Path) -> None:
    # 4732 (member added to group): TargetUserName is the GROUP, so the mapped
    # UserName column keeps priority for non-logon events.
    events = parse_evtxecmd_csv(_logon_csv(tmp_path, [
        (4732, r"WIN\Admin", "Admin", "Administrators"),
    ]), "en")
    assert events[0].user == r"WIN\Admin"


def test_logon_event_falls_back_to_username_without_target(tmp_path: Path) -> None:
    events = parse_evtxecmd_csv(_logon_csv(tmp_path, [(4624, r"WIN\Bob", "Bob", "-")]), "en")
    assert events[0].user == r"WIN\Bob"


def test_truncated_csv_keeps_the_rows_before_the_break(tmp_path) -> None:
    """A CSV cut off inside a quoted field (interrupted EvtxECmd run) must not
    lose the whole file: the complete rows are kept, the rest counted malformed."""
    from dfir_reporter.parsers.evtx_parser import parse_evtxecmd_csv

    header = "TimeCreated,EventId,MapDescription,Channel,Computer,Payload\n"
    rows = "".join(f'2026-02-03 09:00:0{i},4625,Failed logon,Security,WS01,"x"\n'
                   for i in range(3))
    broken = '2026-02-03 09:00:09,4625,Failed logon,Security,WS01,"{""unterminated'
    path = tmp_path / "trunc.csv"
    path.write_text(header + rows * 400 + broken, encoding="utf-8")
    stats: dict = {}
    events = parse_evtxecmd_csv(path, stats=stats)
    assert len(events) >= 1000
    assert stats["malformed_lines"] >= 1


def _payload(**data: str) -> str:
    import json

    return json.dumps({"EventData": {"Data": [
        {"@Name": name, "#text": value} for name, value in data.items()]}})


def _write_rows(path: Path, rows: list[dict[str, str]]) -> Path:
    import csv

    columns = ["TimeCreated", "EventId", "Channel", "Computer", "UserName", "RemoteHost",
               "MapDescription", "Payload"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in columns})
    return path


def test_evtxecmd_remote_host_column_yields_one_source_value(tmp_path) -> None:
    """EvtxECmd renders RemoteHost as "WorkstationName (IpAddress)"; the event's
    source is the address, or the workstation when there is no address."""
    rows = [
        {"TimeCreated": "2026-02-03 09:00:00.0000000", "EventId": "4624", "Channel": "Security",
         "Computer": "WS01", "RemoteHost": "ATTACKER (203.0.113.7)",
         "Payload": _payload(LogonType="10", IpAddress="203.0.113.7",
                             WorkstationName="ATTACKER", TargetUserName="jdoe")},
        {"TimeCreated": "2026-02-03 09:01:00.0000000", "EventId": "4624", "Channel": "Security",
         "Computer": "WS01", "RemoteHost": "WS01 (-)",
         "Payload": _payload(LogonType="2", IpAddress="-", WorkstationName="WS01",
                             TargetUserName="jdoe")},
        {"TimeCreated": "2026-02-03 09:02:00.0000000", "EventId": "4624", "Channel": "Security",
         "Computer": "WS01", "RemoteHost": " (-)"},
        {"TimeCreated": "2026-02-03 09:03:00.0000000", "EventId": "4625", "Channel": "Security",
         "Computer": "WS01", "RemoteHost": "198.51.100.23"},
    ]
    events = parse_evtxecmd_csv(_write_rows(tmp_path / "EvtxECmd_Output.csv", rows))
    assert [e.source_host for e in events] == ["203.0.113.7", "WS01", None, "198.51.100.23"]

    from dfir_reporter.detections.engine import DetectionConfig
    from dfir_reporter.detections.rules import detect_rdp_logon

    found = detect_rdp_logon(events, DetectionConfig())
    assert len(found) == 1 and "203.0.113.7" in found[0].description


def test_local_failures_with_evtxecmd_remote_host_stay_local(tmp_path) -> None:
    """Six console failures and a success on the machine itself ("WS01 (-)") are
    a LOCAL authentication observation, not a remote brute-force candidate."""
    payload = _payload(LogonType="2", IpAddress="-", WorkstationName="WS01",
                       TargetUserName="admin")
    rows = [
        {"TimeCreated": f"2026-02-03 09:00:{10 * i:02d}.0000000", "EventId": "4625",
         "Channel": "Security", "Computer": "WS01", "RemoteHost": "WS01 (-)",
         "Payload": payload}
        for i in range(6)
    ]
    rows.append({"TimeCreated": "2026-02-03 09:01:30.0000000", "EventId": "4624",
                 "Channel": "Security", "Computer": "WS01", "RemoteHost": "WS01 (-)",
                 "Payload": payload})
    events = parse_evtxecmd_csv(_write_rows(tmp_path / "EvtxECmd_Output.csv", rows))

    from dfir_reporter.detections.engine import DetectionConfig
    from dfir_reporter.detections.rules import detect_brute_force

    found = detect_brute_force(events, DetectionConfig())
    assert [f.severity for f in found] == [Severity.LOW]
