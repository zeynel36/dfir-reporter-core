"""Damaged / unusual input never silently loses evidence or crashes a parser.

Table-driven: every supported source has one small synthetic fixture
(:data:`SOURCES`), and every fixture is fed through the same set of damaged and
unusual variants — truncated mid-record, empty, header-only, other delimiters,
UTF-16 / UTF-8-BOM / cp1254 encodings, embedded newlines and quotes, extra and
missing columns, a huge field, a broken JSON Lines line, a truncated JSON
document and binary garbage. Expected behaviour for each:

* no exception escapes the parser,
* every intact record is kept (compared against the clean file's event count),
* the problem is reflected in the parse stats (``malformed_lines`` /
  ``rows_skipped``), and
* a variant is still routed to its own parser — and garbage to none — by both
  the import pipeline (:func:`ingest.classify`) and :func:`detect_parser`.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from dfir_reporter.ingest import classify, import_folder
from dfir_reporter.parsers import dispatch
from dfir_reporter.parsers.activity_parser import (
    parse_browser_downloads_csv,
    parse_browser_history_csv,
    parse_rbcmd_csv,
    parse_sbecmd_csv,
    parse_srum_app_csv,
    parse_srum_network_csv,
)
from dfir_reporter.parsers.amcache_parser import parse_amcache_csv
from dfir_reporter.parsers.cloud_parser import (
    parse_azure_activity_csv,
    parse_azure_activity_json,
    parse_cloudtrail,
    parse_google_workspace,
    parse_gws_console_csv,
)
from dfir_reporter.parsers.edr_parser import parse_edr_csv
from dfir_reporter.parsers.entra_parser import parse_entra_signin_csv
from dfir_reporter.parsers.evtx_parser import parse_evtxecmd_csv, parse_evtxecmd_json
from dfir_reporter.parsers.firewall_parser import (
    parse_fortigate_log,
    parse_panos_globalprotect_csv,
    parse_sophos_log,
)
from dfir_reporter.parsers.hayabusa_parser import (
    parse_chainsaw_csv,
    parse_chainsaw_json,
    parse_hayabusa_csv,
    parse_hayabusa_json,
)
from dfir_reporter.parsers.lnk_parser import parse_jlecmd_csv, parse_lecmd_csv
from dfir_reporter.parsers.m365_parser import parse_m365_ual_csv
from dfir_reporter.parsers.mft_parser import parse_mftecmd_csv
from dfir_reporter.parsers.pecmd_parser import parse_pecmd_csv
from dfir_reporter.parsers.perimeter_parser import (
    parse_checkpoint_log,
    parse_cisco_asa_log,
    parse_panos_system_csv,
    parse_panos_threat_csv,
)
from dfir_reporter.parsers.proxy_parser import parse_squid_log
from dfir_reporter.parsers.registry_parser import parse_recmd_csv
from dfir_reporter.parsers.server_parser import parse_db_log, parse_iis_log
from dfir_reporter.parsers.unix_parser import parse_linux_auth_log, parse_web_access_log
from dfir_reporter.parsers.zeek_parser import parse_zeek_json, parse_zeek_log

#: A Turkish name with every letter cp1252 would decode differently (Ş İ ğ ı ş).
TR = "Şükrü_İğdır_ış"
N = 6  #: records per clean fixture


@dataclass(frozen=True)
class Source:
    """One supported source: how to write a fixture and which parser reads it."""

    name: str
    kind: str                       #: "csv" | "text" | "json"
    parse: Callable                 #: parser(path, stats=...)
    key: str                        #: ingest.classify(...).spec.key
    #: CSV: header columns + ``row(i, user) -> fields``; text: ``row -> line``;
    #: JSON: ``row -> dict``.
    row: Callable[[int, str], object]
    header: tuple[str, ...] = ()
    prefix: tuple[str, ...] = ()    #: text: header lines before the records
    suffix: str = ""                #: file suffix (default by kind)
    #: dispatch.detect_parser result (None: not routed by dispatch, e.g. EvtxECmd
    #: JSON, which only the import pipeline reads).
    detect: Callable | None = None
    carries_user: bool = True       #: the user value ends up in the event
    list_key: str | None = None     #: JSON wrapper key ("Records", "value", ...)
    extra: dict = field(default_factory=dict)

    @property
    def ext(self) -> str:
        return self.suffix or {"csv": ".csv", "text": ".log", "json": ".json"}[self.kind]


def _hms(i: int) -> str:
    """A distinct, valid clock time for record ``i`` (up to 3600 records)."""
    return f"08:{i // 60 % 60:02d}:{i % 60:02d}"


def _t(i: int, sep: str = " ") -> str:
    return f"2026-01-10{sep}{_hms(i)}"


SOURCES: list[Source] = [
    # ---- EZ tools / KAPE CSV --------------------------------------------------
    Source("evtxecmd", "csv", parse_evtxecmd_csv, "evtx",
           header=("RecordNumber", "TimeCreated", "EventId", "Level", "Provider", "Channel",
                   "Computer", "UserName", "MapDescription", "PayloadData1"),
           row=lambda i, u: [str(i), _t(i), "4624", "Information",
                             "Microsoft-Windows-Security-Auditing", "Security", "WS01",
                             f"ACME\\{u}", "Successfully logged on", "LogonType: 3"],
           detect=parse_evtxecmd_csv),
    Source("pecmd", "csv", parse_pecmd_csv, "prefetch",
           header=("SourceFilename", "ExecutableName", "RunCount", "LastRun", "Directories"),
           row=lambda i, u: [f"C:\\Windows\\prefetch\\EVIL{i}.EXE-1A2B3C4D.pf", f"EVIL{i}.EXE",
                             "1", _t(i), f"\\VOLUME{{01}}\\USERS\\{u}\\EVIL{i}.EXE"],
           detect=parse_pecmd_csv, carries_user=False),
    Source("amcache", "csv", parse_amcache_csv, "amcache",
           header=("ProgramId", "FileKeyLastWriteTimestamp", "SHA1", "FullPath", "Name"),
           row=lambda i, u: [f"p{i}", _t(i), "a" * 40, f"C:\\Users\\{u}\\tool{i}.exe",
                             f"tool{i}.exe"],
           detect=parse_amcache_csv),
    Source("mftecmd", "csv", parse_mftecmd_csv, "mft",
           header=("EntryNumber", "SequenceNumber", "InUse", "ParentPath", "FileName",
                   "Extension", "IsDirectory", "Created0x10", "LastModified0x10"),
           row=lambda i, u: [str(5000 + i), "1", "True", f"C:\\Users\\{u}", f"f{i}.exe", ".exe",
                             "False", _t(i), _t(i)],
           detect=parse_mftecmd_csv),
    Source("lecmd", "csv", parse_lecmd_csv, "lnk",
           header=("SourceFile", "SourceCreated", "SourceModified", "SourceAccessed",
                   "TargetCreated", "TargetModified", "TargetAccessed", "LocalPath"),
           row=lambda i, u: [f"C:\\Users\\{u}\\Recent\\r{i}.lnk", _t(i), _t(i), _t(i), _t(i),
                             _t(i), _t(i), f"E:\\{u}\\r{i}.docx"],
           detect=parse_lecmd_csv),
    Source("jlecmd", "csv", parse_jlecmd_csv, "jumplist",
           header=("SourceFile", "SourceCreated", "SourceModified", "SourceAccessed", "AppId",
                   "AppIdDescription", "EntryNumber", "CreationTime", "LastModified", "Path",
                   "LocalPath"),
           row=lambda i, u: [f"C:\\Users\\{u}\\x{i}.automaticDestinations-ms", _t(i), _t(i),
                             _t(i), "5f7b5f1e01b83767", "Quick Access", str(i), _t(i), _t(i),
                             f"E:\\{u}\\d{i}.zip", f"E:\\{u}\\d{i}.zip"],
           detect=parse_jlecmd_csv),
    Source("recmd", "csv", parse_recmd_csv, "registry",
           header=("HivePath", "HiveType", "Description", "Category", "KeyPath", "ValueName",
                   "ValueData", "LastWriteTimestamp"),
           row=lambda i, u: [f"C:\\Users\\{u}\\NTUSER.DAT", "NtUser", "Run", "Autoruns",
                             "Software\\Microsoft\\Windows\\CurrentVersion\\Run", f"v{i}",
                             f"C:\\Users\\{u}\\run{i}.exe", _t(i)],
           detect=parse_recmd_csv),
    Source("srum_net", "csv", parse_srum_network_csv, "srum",
           header=("Id", "Timestamp", "ExeInfo", "UserName", "BytesReceived", "BytesSent"),
           row=lambda i, u: [str(i), _t(i), f"\\device\\{u}\\up{i}.exe", u, "100", "999999"],
           detect=parse_srum_network_csv),
    Source("srum_app", "csv", parse_srum_app_csv, "srum",
           header=("Id", "Timestamp", "ExeInfo", "UserName", "BackgroundBytesWritten",
                   "ForegroundBytesWritten"),
           row=lambda i, u: [str(i), _t(i), f"\\device\\{u}\\enc{i}.exe", u, "1", "999999"],
           detect=parse_srum_app_csv),
    Source("sbecmd", "csv", parse_sbecmd_csv, "shellbags",
           header=("BagPath", "AbsolutePath", "ShellType", "LastWriteTime"),
           row=lambda i, u: [f"BagMRU\\{i}", f"E:\\{u}\\folder{i}", "Directory", _t(i)],
           detect=parse_sbecmd_csv),
    Source("rbcmd", "csv", parse_rbcmd_csv, "recyclebin",
           header=("SourceName", "FileType", "FileName", "FileSize", "DeletedOn"),
           row=lambda i, u: [f"C:\\$Recycle.Bin\\S-1-5-21-1\\$I{i}", "$I",
                             f"C:\\Users\\{u}\\secret{i}.docx", "100", _t(i)],
           detect=parse_rbcmd_csv),
    Source("browser_history", "csv", parse_browser_history_csv, "browser",
           header=("URL", "Title", "Visit Time", "Visit Count", "Web Browser", "User Profile"),
           row=lambda i, u: [f"https://ornek{i}.com.tr/", f"Sayfa {u}", _t(i), "1", "Chrome",
                             f"C:\\Users\\{u}"],
           detect=parse_browser_history_csv),
    Source("browser_downloads", "csv", parse_browser_downloads_csv, "browser",
           header=("Download URL", "Full Path Filename", "Start Time", "Web Browser"),
           row=lambda i, u: [f"https://example.com/f{i}.zip", f"C:\\Users\\{u}\\f{i}.zip",
                             _t(i), "Chrome"],
           detect=parse_browser_downloads_csv),
    # ---- detection tools ----------------------------------------------------
    Source("hayabusa_csv", "csv", parse_hayabusa_csv, "hayabusa",
           header=("Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID",
                   "RecordID", "Details"),
           row=lambda i, u: [f"{_t(i)}.000 +00:00", f"Rule {i}", "high", "WS01", "Sec", "4624",
                             str(i), f"User: {u}"],
           detect=parse_hayabusa_csv),
    Source("chainsaw_csv", "csv", parse_chainsaw_csv, "chainsaw",
           header=("timestamp", "detections", "Computer", "Event ID", "Event Data"),
           row=lambda i, u: [_t(i, "T") + "Z", f"Rule {i}", "WS01", "4624", f"User: {u}"],
           detect=parse_chainsaw_csv, carries_user=False),
    Source("hayabusa_json", "json", parse_hayabusa_json, "hayabusa",
           row=lambda i, u: {"Timestamp": f"{_t(i)}.000 +00:00", "RuleTitle": f"Rule {i}",
                             "Level": "high", "Computer": "WS01", "Channel": "Sec",
                             "EventID": 4624, "RecordID": i, "Details": {"User": u}},
           detect=parse_hayabusa_json),
    Source("chainsaw_json", "json", parse_chainsaw_json, "chainsaw",
           row=lambda i, u: {"name": f"Rule {i}", "level": "high", "timestamp": _t(i, "T") + "Z",
                             "document": {"kind": "evtx", "data": {"Event": {
                                 "System": {"EventID": 4624, "Computer": "WS01",
                                            "Channel": "Security", "EventRecordID": i},
                                 "EventData": {"TargetUserName": u}}}}},
           detect=parse_chainsaw_json),
    Source("evtxecmd_json", "json", parse_evtxecmd_json, "evtx",
           row=lambda i, u: {"TimeCreated": _t(i, "T") + "Z", "EventId": 4624, "Computer": "WS01",
                             "Channel": "Security", "UserName": f"ACME\\{u}",
                             "Provider": "Microsoft-Windows-Security-Auditing"}),
    # ---- Microsoft 365 / Entra / cloud ---------------------------------------
    Source("m365_ual", "csv", parse_m365_ual_csv, "m365",
           header=("RecordId", "CreationDate", "RecordType", "Operation", "UserId", "AuditData"),
           row=lambda i, u: [f"r{i}", _t(i, "T") + "Z", "1", "UserLoginFailed",
                             f"{u}@example.com", json.dumps({"ClientIP": "203.0.113.7",
                                                              "UserId": u}, ensure_ascii=False)],
           detect=parse_m365_ual_csv),
    Source("entra", "csv", parse_entra_signin_csv, "entra",
           header=("Date (UTC)", "Request ID", "User", "Username", "IP address", "Location",
                   "Status", "Sign-in error code"),
           row=lambda i, u: [_t(i, "T") + "Z", f"req-{i}", u, f"{u}@example.com",
                             "203.0.113.77", "Ankara, TR", "Failure", "50126"],
           detect=parse_entra_signin_csv),
    Source("cloudtrail", "json", parse_cloudtrail, "cloudtrail", list_key="Records",
           row=lambda i, u: {"eventTime": _t(i, "T") + "Z", "eventSource": "signin.amazonaws.com",
                             "eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.7",
                             "userIdentity": {"type": "IAMUser", "userName": u},
                             "eventID": f"id{i}"},
           detect=parse_cloudtrail),
    Source("azure_json", "json", parse_azure_activity_json, "azure_activity", list_key="value",
           row=lambda i, u: {"operationName": {"value": "Microsoft.Compute/vm/delete"},
                             "eventTimestamp": _t(i, "T") + "Z", "caller": f"{u}@example.com",
                             "resourceId": "/subscriptions/s1/rg/vm1", "eventDataId": f"e{i}",
                             "status": {"value": "Succeeded"}},
           detect=parse_azure_activity_json),
    Source("azure_csv", "csv", parse_azure_activity_csv, "azure_activity",
           header=("TimeGenerated", "OperationNameValue", "Caller", "ActivityStatusValue",
                   "ResourceId"),
           row=lambda i, u: [_t(i, "T") + "Z", "Microsoft.Compute/vm/delete",
                             f"{u}@example.com", "Succeeded", "/subscriptions/s1/rg/vm1"],
           detect=parse_azure_activity_csv),
    Source("gws_json", "json", parse_google_workspace, "google_workspace", list_key="items",
           row=lambda i, u: {"id": {"time": _t(i, "T") + "Z", "applicationName": "login",
                                    "uniqueQualifier": str(i)},
                             "actor": {"email": f"{u}@example.com"}, "ipAddress": "203.0.113.7",
                             "events": [{"name": "login_failure", "type": "login"}]},
           detect=parse_google_workspace),
    Source("gws_csv", "csv", parse_gws_console_csv, "google_workspace",
           header=("Date", "Event name", "Actor", "IP address"),
           row=lambda i, u: [_t(i, "T") + "Z", "Failed login", f"{u}@example.com",
                             "203.0.113.7"],
           detect=parse_gws_console_csv),
    # ---- EDR -------------------------------------------------------------------
    Source("edr_defender", "csv", parse_edr_csv, "edr_defender",
           header=("Alert ID", "Alert title", "Severity", "Device name", "User", "Timestamp"),
           row=lambda i, u: [f"da{i}", f"Suspicious {i}", "High", "WS01", u, _t(i, "T") + "Z"],
           detect=parse_edr_csv),
    # ---- firewall / perimeter / proxy -----------------------------------------
    Source("panos_gp", "csv", parse_panos_globalprotect_csv, "panos_globalprotect",
           header=("Receive Time", "Event ID", "Status", "Source User", "Public IP",
                   "Source Region"),
           row=lambda i, u: [f"2026/01/10 {_hms(i)}", "gateway-auth", "failure", u,
                             "203.0.113.9", "TR"],
           detect=parse_panos_globalprotect_csv),
    Source("panos_threat", "csv", parse_panos_threat_csv, "panos_threat",
           header=("Receive Time", "Threat/Content Name", "Source address", "Action",
                   "Severity", "Source User"),
           row=lambda i, u: [f"2026/01/10 {_hms(i)}", f"Exploit {i}", "203.0.113.9",
                             "reset-both", "critical", u],
           detect=parse_panos_threat_csv),
    Source("panos_system", "csv", parse_panos_system_csv, "panos_system",
           header=("Receive Time", "Event ID", "Description", "Severity"),
           row=lambda i, u: [f"2026/01/10 {_hms(i)}", "auth-fail",
                             f"failed authentication for user '{u}'. From: 203.0.113.9.",
                             "medium"],
           detect=parse_panos_system_csv),
    Source("fortigate", "text", parse_fortigate_log, "fortigate",
           row=lambda i, u: (f'date=2026-01-10 time={_hms(i)} devname="FGT" '
                             f'logid="0101039426" type="event" subtype="vpn" '
                             f'action="ssl-login-fail" user="{u}" remip=203.0.113.9 '
                             f'msg="SSL user failed to logged in"'),
           detect=parse_fortigate_log),
    Source("sophos", "text", parse_sophos_log, "sophos",
           row=lambda i, u: (f'device_name="SFW" date=2026-01-10 time={_hms(i)} '
                             f'timezone="+03" log_component="SSL VPN Authentication" '
                             f'log_subtype="Authentication" status="Failed" user_name="{u}" '
                             f'src_ip=203.0.113.9 message="User failed"'),
           detect=parse_sophos_log),
    Source("checkpoint", "text", parse_checkpoint_log, "checkpoint",
           row=lambda i, u: (f'<134>1 {_t(i, "T")}Z cpgw01 CheckPoint 1 - [action:"Accept"; '
                             f'origin:"10.0.0.1"; product:"Mobile Access"; '
                             f'auth_status:"Failed Log In"; user:"{u}"; src:"203.0.113.9"; '
                             f'loguid:"u{i}"]'),
           detect=parse_checkpoint_log),
    Source("cisco_asa", "text", parse_cisco_asa_log, "cisco_asa",
           row=lambda i, u: (f"{_t(i, 'T')}+03:00 asa01 : %ASA-6-113005: AAA user "
                             f"authentication Rejected : reason = AAA failure : server = "
                             f"10.0.0.2 : user = {u} : user IP = 203.0.113.9"),
           detect=parse_cisco_asa_log),
    Source("squid", "text", parse_squid_log, "proxy",
           row=lambda i, u: (f"{1768024800 + i}.123    245 10.0.0.15 TCP_TUNNEL/200 5321 "
                             f"CONNECT mega.nz:443 {u} HIER_DIRECT/1.2.3.4 -"),
           detect=parse_squid_log),
    # ---- servers / unix --------------------------------------------------------
    Source("iis", "text", parse_iis_log, "iis",
           prefix=("#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0",
                   "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port "
                   "cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus "
                   "sc-win32-status time-taken"),
           row=lambda i, u: (f"2026-01-10 {_hms(i)} 10.0.0.5 GET /app/p{i}.aspx - 443 {u} "
                             f"198.51.100.4 Mozilla/5.0+(X11) - 200 0 0 15"),
           detect=parse_iis_log),
    Source("mssql", "text", parse_db_log, "database",
           row=lambda i, u: (f"2026-01-10 {_hms(i)}.12 Logon       Login failed for user "
                             f"'{u}'. Reason: Password did not match. [CLIENT: 203.0.113.9]"),
           detect=parse_db_log),
    Source("linux_auth", "text", parse_linux_auth_log, "linux_auth",
           row=lambda i, u: (f"{_t(i, 'T')}.123456+03:00 srv01 sshd[512]: Failed password for "
                             f"{u} from 203.0.113.9 port 4242 ssh2"),
           detect=parse_linux_auth_log),
    Source("web_access", "text", parse_web_access_log, "web_access",
           row=lambda i, u: (f'203.0.113.9 - {u} [10/Jan/2026:{_hms(i)} +0000] '
                             f'"GET /p{i} HTTP/1.1" 200 123 "-" "curl/8"'),
           detect=parse_web_access_log),
    Source("zeek_tsv", "text", parse_zeek_log, "zeek",
           prefix=("#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)",
                   "#unset_field\t-", "#path\tconn",
                   "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
                   "service\tduration\torig_bytes\tresp_bytes\tconn_state",
                   "#types\t" + "\t".join(["string"] * 12)),
           row=lambda i, u: "\t".join([f"{1768024800 + i}.0", f"C{u}{i}", "10.0.0.5", "50000",
                                       "203.0.113.9", "443", "tcp", "ssl", "1.0", "100", "200",
                                       "SF"]),
           detect=parse_zeek_log, carries_user=False),
    Source("zeek_json", "json", parse_zeek_json, "zeek",
           row=lambda i, u: {"_path": "conn", "ts": 1768024800 + i, "uid": f"C{u}{i}",
                             "id.orig_h": "10.0.0.5", "id.orig_p": 50000,
                             "id.resp_h": "203.0.113.9", "id.resp_p": 443, "proto": "tcp",
                             "conn_state": "SF"},
           detect=parse_zeek_json, carries_user=False),
]
CSV = [s for s in SOURCES if s.kind == "csv"]
TEXT = [s for s in SOURCES if s.kind == "text"]
JSON = [s for s in SOURCES if s.kind == "json"]


def ids(sources: list[Source]) -> list[str]:
    return [s.name for s in sources]


# --------------------------------------------------------------------------- #
# Fixture writers
# --------------------------------------------------------------------------- #
def csv_text(src: Source, rows: list[list[str]], *, delimiter: str = ",",
             quote_all: bool = False) -> str:
    out = io.StringIO()
    writer = csv.writer(out, delimiter=delimiter, lineterminator="\n",
                        quoting=csv.QUOTE_ALL if quote_all else csv.QUOTE_MINIMAL)
    writer.writerow(src.header)
    writer.writerows(rows)
    return out.getvalue()


def cut_inside_quotes(src: Source) -> str:
    """N intact records, then record N+1 cut off inside a quoted field (the
    shape of an interrupted conversion or a truncated copy)."""
    last = src.row(N + 1, "bob")
    head = io.StringIO()
    csv.writer(head, lineterminator="").writerow(last[:-1])
    return csv_text(src, rows_for(src)) + head.getvalue() + ',"' + "kesik deg"


def rows_for(src: Source, n: int = N, user: str = "bob") -> list:
    return [src.row(i, user) for i in range(1, n + 1)]


def text_lines(src: Source, lines: list[str]) -> str:
    return "\n".join([*src.prefix, *lines]) + "\n"


def jsonl(records: list[dict]) -> str:
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"


def json_doc(src: Source, records: list[dict], indent: int | None = None) -> str:
    body: object = {src.list_key: records} if src.list_key else records
    return json.dumps(body, ensure_ascii=False, indent=indent)


def clean_text(src: Source, n: int = N, user: str = "bob") -> str:
    rows = rows_for(src, n, user)
    if src.kind == "csv":
        return csv_text(src, rows)
    if src.kind == "text":
        return text_lines(src, rows)
    return jsonl(rows)


def write(tmp_path: Path, src: Source, data: str | bytes, tag: str = "x") -> Path:
    path = tmp_path / f"{src.name}_{tag}{src.ext}"
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


def run(src: Source, path: Path) -> tuple[list, dict]:
    stats: dict = {}
    events = src.parse(path, stats=stats)
    return events, stats


def per_record(tmp_path: Path, src: Source) -> int:
    """Events one clean record produces (some parsers emit several per row)."""
    events, stats = run(src, write(tmp_path, src, clean_text(src), "clean"))
    assert len(events) % N == 0 and events, f"{src.name}: clean fixture gave {len(events)}"
    assert stats["malformed_lines"] == 0 and stats["rows_skipped"] == 0, stats
    return len(events) // N


def same_parser(found, expected) -> bool:
    return getattr(found, "func", found) is expected


def assert_routed(src: Source, path: Path) -> None:
    """Both routers send ``path`` to ``src``'s parser."""
    detection = classify(path)
    assert detection is not None and detection.spec.key == src.key, (src.name, detection)
    if src.detect is not None:
        assert same_parser(dispatch.detect_parser(path), src.detect), src.name


def user_kept(events: list, user: str) -> bool:
    return any(user in f"{e.user} {e.path} {e.description} {e.raw}" for e in events)


# --------------------------------------------------------------------------- #
# Every source
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
def test_clean_fixture_is_routed_and_parsed(tmp_path: Path, src: Source) -> None:
    path = write(tmp_path, src, clean_text(src))
    assert_routed(src, path)
    assert per_record(tmp_path, src) >= 1


@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-8-sig", "cp1254"])
def test_encodings_keep_every_record_and_turkish_text(tmp_path: Path, src: Source,
                                                      encoding: str) -> None:
    """UTF-16 (PowerShell / Excel "Unicode text"), UTF-8 with BOM and Turkish
    Windows cp1254 exports parse like UTF-8 — no record lost, "Şİğış" intact."""
    unit = per_record(tmp_path, src)
    path = write(tmp_path, src, clean_text(src, user=TR).encode(encoding), encoding)
    assert_routed(src, path)
    events, stats = run(src, path)
    assert len(events) == unit * N, (src.name, encoding, stats)
    assert stats["malformed_lines"] == 0
    if src.carries_user:
        assert user_kept(events, TR), (src.name, encoding, [e.user for e in events][:2])


@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
@pytest.mark.parametrize("data", [b"", b"\n\n  \r\n"], ids=["empty", "blank"])
def test_empty_file(tmp_path: Path, src: Source, data: bytes) -> None:
    events, stats = run(src, write(tmp_path, src, data))
    assert events == [] and stats["total_rows"] == 0


@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
def test_binary_garbage_is_not_routed_and_does_not_crash(tmp_path: Path, src: Source) -> None:
    garbage = bytes(range(256)) * 64 + b"\x00\xff\xfe" * 500
    path = write(tmp_path, src, garbage)
    assert classify(path) is None
    assert dispatch.detect_parser(path) is None
    events, _ = run(src, path)  # forced through the parser anyway: no exception,
    assert events == []         # and no event conjured out of noise


@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
def test_invalid_byte_after_the_sniff_window_keeps_every_record(tmp_path: Path,
                                                                src: Source) -> None:
    """A UTF-8 file with one cp1254 byte beyond the bytes sniffed for the
    encoding (a hand-edited or concatenated export) must not abort the file."""
    unit = per_record(tmp_path, src)
    n = 1500
    text = clean_text(src, n=n)
    assert len(text.encode()) > 70_000
    path = write(tmp_path, src, text.encode() + clean_text(src, 1, TR).encode("cp1254")
                 .splitlines(keepends=True)[-1], "late")
    events, stats = run(src, path)
    assert len(events) >= unit * n, (src.name, stats)


@pytest.mark.parametrize("src", SOURCES, ids=ids(SOURCES))
def test_utf8_character_split_by_the_sniff_window_stays_utf8(tmp_path: Path,
                                                             src: Source) -> None:
    """A Turkish letter straddling the 64 KiB encoding-sniff boundary must not
    demote the whole file to a legacy code page (which garbles every "ş")."""
    unit = per_record(tmp_path, src)
    n = 2000
    data = clean_text(src, n=n, user=TR).encode()
    letter = TR[0].encode()                         # 2 bytes in UTF-8
    pad = 65535 - data.rfind(letter, 0, 65536)
    # Blank lines after the header move every later byte by ``pad`` without
    # changing anything a parser reads.
    head_lines = len(src.prefix) + (1 if src.kind == "csv" else 0)
    lines = data.split(b"\n")
    data = b"\n".join([*lines[:head_lines], b"\n" * (pad - 1), *lines[head_lines:]])
    assert data[65535:65537] == letter
    events, stats = run(src, write(tmp_path, src, data, "split"))
    assert stats["encoding"].startswith("utf-8"), stats
    assert len(events) == unit * n
    if src.carries_user:
        assert user_kept(events, TR)


# --------------------------------------------------------------------------- #
# CSV sources
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_header_only(tmp_path: Path, src: Source) -> None:
    events, stats = run(src, write(tmp_path, src, csv_text(src, [])))
    assert events == [] and stats["total_rows"] == 0 and stats["malformed_lines"] == 0


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_truncated_inside_a_quoted_field(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    path = write(tmp_path, src, cut_inside_quotes(src))
    events, stats = run(src, path)
    assert len(events) == unit * N, stats
    assert stats["malformed_lines"] == 1


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_truncated_mid_record_without_quotes(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    text = csv_text(src, rows_for(src, N + 1))
    last = text.rstrip("\n").rsplit("\n", 1)[1]
    path = write(tmp_path, src, text.rstrip("\n")[:-(len(last) // 2)])
    events, stats = run(src, path)
    assert len(events) >= unit * N
    assert stats["total_rows"] == N + 1


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_stray_quote_does_not_swallow_the_rest_of_the_file(tmp_path: Path,
                                                                src: Source) -> None:
    """An unbalanced quote at the start of a field used to turn every following
    line into one giant field: the whole tail of the file vanished uncounted."""
    unit = per_record(tmp_path, src)
    lines = csv_text(src, rows_for(src, 40)).splitlines()
    lines[2] = '"' + lines[2]                      # opens a quote that never closes
    events, stats = run(src, write(tmp_path, src, "\n".join(lines) + "\n"))
    assert len(events) == unit * 39, stats
    assert stats["total_rows"] == 40
    # Dropped as unreadable, or read as one mangled row the parser rejects —
    # either way counted, and the 38 records after it survive.
    assert stats["malformed_lines"] + stats["rows_skipped"] == 1, stats


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
@pytest.mark.parametrize("delimiter", [";", "\t", "|"], ids=["semicolon", "tab", "pipe"])
def test_csv_other_delimiters(tmp_path: Path, src: Source, delimiter: str) -> None:
    """Regional Excel (";"), "Unicode text" (TAB) and pipe exports are sniffed:
    previously every row was mapped into one column and silently skipped."""
    unit = per_record(tmp_path, src)
    path = write(tmp_path, src, csv_text(src, rows_for(src), delimiter=delimiter))
    assert_routed(src, path)
    events, stats = run(src, path)
    assert len(events) == unit * N, stats
    assert dispatch.parse_artifact(path), "direct analyze path lost the file"


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_embedded_newlines_and_quotes(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    rows = rows_for(src)
    rows[2] = src.row(3, 'çok "satırlı"\r\nde\u011ferli, alan\n')
    events, stats = run(src, write(tmp_path, src, csv_text(src, rows)))
    assert len(events) == unit * N, stats
    assert stats["total_rows"] == N and stats["malformed_lines"] == 0


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_extra_columns_are_counted_not_hidden(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    rows = rows_for(src)
    rows[1] = [*rows[1], "SURPLUS", "MORE"]
    events, stats = run(src, write(tmp_path, src, csv_text(src, rows)))
    assert len(events) == unit * (N - 1)
    assert stats["malformed_lines"] == 1 and stats["total_rows"] == N


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_missing_columns(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    rows = rows_for(src)
    rows[1] = rows[1][:2]
    events, stats = run(src, write(tmp_path, src, csv_text(src, rows)))
    assert len(events) >= unit * (N - 1)
    assert stats["total_rows"] == N
    # The short row is either parsed or counted as skipped — never just gone.
    assert len(events) == unit * N or stats["rows_skipped"] == 1


@pytest.mark.parametrize("src", CSV, ids=ids(CSV))
def test_csv_huge_single_field(tmp_path: Path, src: Source) -> None:
    """A field over the csv module's 128 KiB default limit (a long PowerShell
    script block, an AuditData blob) keeps its row and the accounting."""
    unit = per_record(tmp_path, src)
    rows = [[*row, ""] for row in rows_for(src)]
    rows[2][-1] = "A" * 600_000                    # in a free-text column of its own
    wide = Source(**{**src.__dict__, "header": (*src.header, "Notes")})
    events, stats = run(src, write(tmp_path, src, csv_text(wide, rows)))
    assert len(events) == unit * N
    assert stats["total_rows"] == N and stats["malformed_lines"] == 0


# --------------------------------------------------------------------------- #
# Text-log sources
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("src", TEXT, ids=ids(TEXT))
def test_text_truncated_last_line(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    text = clean_text(src, N + 1).rstrip("\n")
    events, stats = run(src, write(tmp_path, src, text[:-25]))
    assert len(events) >= unit * N
    assert stats["total_rows"] == N + 1


@pytest.mark.parametrize("src", TEXT, ids=ids(TEXT))
def test_text_garbage_and_huge_lines_are_counted(tmp_path: Path, src: Source) -> None:
    unit = per_record(tmp_path, src)
    lines = rows_for(src)
    lines.insert(2, "\x00\x01 not a log line \ufffd")
    lines.insert(4, "X" * 1_000_000)
    path = write(tmp_path, src, text_lines(src, lines))
    assert_routed(src, path)
    events, stats = run(src, path)
    assert len(events) == unit * N
    assert stats["total_rows"] == N + 2 and stats["rows_skipped"] == 2


# --------------------------------------------------------------------------- #
# JSON sources
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("src", JSON, ids=ids(JSON))
@pytest.mark.parametrize("indent", [None, 2], ids=["compact", "pretty"])
def test_json_document_is_parsed(tmp_path: Path, src: Source, indent: int | None) -> None:
    unit = per_record(tmp_path, src)
    path = write(tmp_path, src, json_doc(src, rows_for(src), indent))
    assert_routed(src, path)
    events, _ = run(src, path)
    assert len(events) == unit * N


@pytest.mark.parametrize("src", JSON, ids=ids(JSON))
@pytest.mark.parametrize("indent", [None, 2], ids=["compact", "pretty"])
def test_json_document_truncated_mid_record(tmp_path: Path, src: Source,
                                            indent: int | None) -> None:
    """An interrupted export / copy of a JSON array (or a CloudTrail
    ``{"Records": [...]}`` file) used to yield nothing at all."""
    unit = per_record(tmp_path, src)
    doc = json_doc(src, rows_for(src, N + 1), indent)
    shared = len(os.path.commonprefix([doc, json_doc(src, rows_for(src, N), indent)]))
    path = write(tmp_path, src, doc[:shared + (len(doc) - shared) // 2])  # mid last record
    assert_routed(src, path)
    events, stats = run(src, path)
    assert len(events) == unit * N, stats
    assert stats["malformed_lines"] == 1


@pytest.mark.parametrize("src", JSON, ids=ids(JSON))
@pytest.mark.parametrize("broken", [0, 2, N - 1], ids=["first", "middle", "last"])
def test_jsonl_with_one_broken_line(tmp_path: Path, src: Source, broken: int) -> None:
    unit = per_record(tmp_path, src)
    lines = jsonl(rows_for(src)).splitlines()
    lines[broken] = lines[broken][: len(lines[broken]) // 2]
    path = write(tmp_path, src, "\n".join(lines) + "\n")
    assert_routed(src, path)
    events, stats = run(src, path)
    assert len(events) == unit * (N - 1)
    assert stats["malformed_lines"] == 1 and stats["total_rows"] == N


# --------------------------------------------------------------------------- #
# Dispatch: wrong-type files are not mis-routed
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, data", [
    ("notes.txt", "Toplantı notları\nOlay 10 Ocak'ta görüşüldü.\nHerkes bilgilendirildi.\n"),
    ("prose.log", "this is not a log\nneither is this line\n"),
    ("numbers.json", "[1, 2, 3]"),
    ("wrapper.json", '{"Records": "not a list"}'),
    ("unknown.json", '{"foo": 1, "bar": [1, 2]}\n{"foo": 2}\n'),
    ("unknown.csv", "a,b,c\n1,2,3\n"),
    ("one_column.csv", "TimeCreated\n2026-01-10 08:00:00\n"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 20 else "")
def test_wrong_type_files_are_not_routed(tmp_path: Path, name: str, data: str) -> None:
    path = tmp_path / name
    path.write_text(data, encoding="utf-8")
    assert classify(path) is None
    assert dispatch.detect_parser(path) is None
    assert dispatch.parse_artifact(path) == []


@pytest.mark.parametrize("src", TEXT, ids=ids(TEXT))
def test_text_formats_do_not_claim_each_other(tmp_path: Path, src: Source) -> None:
    """A clean fixture of one text format yields no event in any other format's
    parser it might be forced through (no events fabricated from foreign lines).
    Exempt: the generic syslog reader (it honestly records any syslog line) and
    the two key=value firewall readers, which read each other's ``date= time=``
    lines faithfully — the sniffers keep those apart (see assert_routed)."""
    path = write(tmp_path, src, clean_text(src))
    kv_family = {"fortigate", "sophos"}
    for other in TEXT:
        if other is src or other.key == "linux_auth" or {src.key, other.key} <= kv_family:
            continue
        events, _ = run(other, path)
        assert events == [], (src.name, "->", other.name, events[:1])


# --------------------------------------------------------------------------- #
# Import pipeline reporting
# --------------------------------------------------------------------------- #
def test_import_reports_damaged_files_instead_of_hiding_them(tmp_path: Path,
                                                             caplog) -> None:
    evtx = SOURCES[0]
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "Security_truncated.csv").write_text(cut_inside_quotes(evtx), encoding="utf-8")
    trail = next(s for s in SOURCES if s.name == "cloudtrail")
    (root / "trail.json").write_text(json_doc(trail, rows_for(trail))[:-30], encoding="utf-8")
    (root / "garbage.csv").write_bytes(bytes(range(256)) * 10)
    (root / "Security_utf16.csv").write_bytes(clean_text(evtx, user=TR).encode("utf-16"))

    with caplog.at_level(logging.WARNING):
        result = import_folder(root, case_id="C-1")
    by_name = {s.filename: s for s in result.sources}

    truncated = by_name["Security_truncated.csv"]
    assert truncated.status == "imported" and truncated.normalized_records == N
    assert truncated.malformed_lines == 1 and truncated.total_rows == N + 1
    trail_src = by_name["trail.json"]
    assert trail_src.status == "imported" and trail_src.malformed_lines == 1
    assert trail_src.normalized_records == N - 1
    assert by_name["garbage.csv"].status == "unrecognized"
    utf16 = by_name["Security_utf16.csv"]
    assert utf16.status == "imported" and utf16.normalized_records == N
    assert result.skipped_rows_total() >= 2
    assert "malformed" in caplog.text


def test_service_warns_about_dropped_records(tmp_path: Path) -> None:
    """The GUI / service run lists imported files that lost records."""
    from dfir_reporter import service

    evtx = SOURCES[0]
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "Security.csv").write_text(cut_inside_quotes(evtx), encoding="utf-8")
    request = service.AnalysisRequest(evidence_folder=str(root), case_id="C1",
                                      output_folder=str(tmp_path / "out"), language="en")
    sigma = tmp_path / "empty_sigma"
    sigma.mkdir()
    result = service.run_draft_analysis(request, sigma_dir=sigma)
    assert any("Security.csv" in w and "malformed" in w for w in result.warnings), \
        result.warnings


def test_concatenated_json_objects_with_a_damaged_one_in_the_middle(tmp_path: Path) -> None:
    """Hayabusa json-timeline without ``-L`` writes pretty objects back to back:
    one damaged object costs only itself, not every record after it."""
    src = next(s for s in SOURCES if s.name == "hayabusa_json")
    parts = [json.dumps(r, indent=2) for r in rows_for(src)]
    parts[2] = parts[2][:40]
    events, stats = run(src, write(tmp_path, src, "\n".join(parts) + "\n"))
    assert len(events) == N - 1
    assert stats["malformed_lines"] == 1 and stats["total_rows"] == N
