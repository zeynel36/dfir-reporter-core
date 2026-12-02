"""Artifact auto-detection: route a file to the right parser by its content.

CSVs are recognized by their header columns, text logs (firewall syslog, Linux
auth, web access) by sniffing their first lines, and JSON exports (CloudTrail,
Azure Activity, Google Workspace) by the schema of their first record — never by
file name. Lets ``analyze`` ingest a directory of mixed sources without the user
having to say which tool produced each file.
"""

from __future__ import annotations

import csv as _csv
import functools
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..models import TimelineEvent
from ._common import detect_encoding, sniff_delimiter
from .amcache_parser import parse_amcache_csv
from .cloud_parser import (
    AZURE_CSV_HEADERS,
    is_gws_console_csv,
    parse_gws_console_csv,
    is_azure_activity,
    is_cloudtrail,
    is_google_workspace,
    parse_azure_activity_csv,
    parse_azure_activity_json,
    parse_cloudtrail,
    parse_google_workspace,
)
from .edr_parser import parse_edr_csv, vendor_for
from .evtx_parser import parse_evtxecmd_csv
from .firewall_parser import (
    is_fortigate,
    is_panos_globalprotect,
    is_sophos,
    parse_fortigate_log,
    parse_panos_globalprotect_csv,
    parse_sophos_log,
)
from .hayabusa_parser import REQUIRED_HEADERS as _HAYABUSA_HEADERS
from .hayabusa_parser import (
    CHAINSAW_CSV_HEADERS,
    is_chainsaw_json,
    is_hayabusa_json,
    parse_chainsaw_csv,
    parse_chainsaw_json,
    parse_hayabusa_csv,
    parse_hayabusa_json,
)
from .entra_parser import is_entra_header, parse_entra_signin_csv
from .lnk_parser import JLECMD_HEADERS, LECMD_HEADERS, parse_jlecmd_csv, parse_lecmd_csv
from .m365_parser import is_ual_header, parse_m365_ual_csv
from .mft_parser import parse_mftecmd_csv
from .pecmd_parser import parse_pecmd_csv
from .registry_parser import RECMD_HEADERS, parse_recmd_csv
from .wxtcmd_parser import WXTCMD_HEADERS, parse_wxtcmd_csv
from .evtx_native import parse_evtx
from .usn_parser import USN_HEADERS, parse_usnjrnl_csv
from .shimcache_parser import SHIMCACHE_HEADERS, parse_shimcache_csv
from .activity_parser import (
    RBCMD_HEADERS,
    SBECMD_HEADERS,
    SRUM_APP_HEADERS,
    SRUM_NET_HEADERS,
    is_browser_downloads,
    is_browser_history,
    parse_browser_downloads_csv,
    parse_browser_history_csv,
    parse_rbcmd_csv,
    parse_sbecmd_csv,
    parse_srum_app_csv,
    parse_srum_network_csv,
)
from .perimeter_parser import (
    is_checkpoint,
    is_cisco_asa,
    is_panos_system,
    is_panos_threat,
    parse_checkpoint_log,
    parse_cisco_asa_log,
    parse_panos_system_csv,
    parse_panos_threat_csv,
)
from .proxy_parser import is_squid, parse_squid_log
from .zeek_parser import (
    is_zeek_json,
    is_zeek_json_record,
    is_zeek_tsv,
    parse_zeek_json,
    parse_zeek_log,
)
from .server_parser import is_db_log, is_iis, parse_db_log, parse_iis_log
from .linux_audit_parser import is_linux_audit, parse_linux_audit
from .pshistory_parser import is_pshistory, parse_pshistory
from .syslog_json_parser import (
    is_journald,
    is_macos_unified,
    parse_journald,
    parse_macos_unified,
)
from .textlog import first_json_record, is_text_log_candidate, sniff_lines
from .unix_parser import is_linux_auth, is_web_access, parse_linux_auth_log, parse_web_access_log

logger = logging.getLogger(__name__)

Parser = Callable[[object], list[TimelineEvent]]


@dataclass(frozen=True)
class LogFormat:
    """A non-EZ source: manifest key, producing tool, and its parser
    (``parse(path, stats=None)`` — CSV parsers also accept ``delimiter``)."""

    key: str
    tool: str
    importer: str
    parse: Callable[..., list[TimelineEvent]]


FORTIGATE = LogFormat("fortigate", "FortiGate", "parse_fortigate_log", parse_fortigate_log)
SOPHOS = LogFormat("sophos", "Sophos Firewall", "parse_sophos_log", parse_sophos_log)
LINUX_AUTH = LogFormat("linux_auth", "Linux auth log", "parse_linux_auth_log", parse_linux_auth_log)
WEB_ACCESS = LogFormat("web_access", "Web access log", "parse_web_access_log", parse_web_access_log)
CLOUDTRAIL = LogFormat("cloudtrail", "AWS CloudTrail", "parse_cloudtrail", parse_cloudtrail)
AZURE_JSON = LogFormat("azure_activity", "Azure Activity Log", "parse_azure_activity_json",
                       parse_azure_activity_json)
GOOGLE_WS = LogFormat("google_workspace", "Google Workspace Reports API",
                      "parse_google_workspace", parse_google_workspace)
PANOS_GP = LogFormat("panos_globalprotect", "Palo Alto GlobalProtect",
                     "parse_panos_globalprotect_csv", parse_panos_globalprotect_csv)
AZURE_CSV = LogFormat("azure_activity", "Azure Activity Log (CSV)", "parse_azure_activity_csv",
                      parse_azure_activity_csv)
CHECKPOINT = LogFormat("checkpoint", "Check Point Log Exporter", "parse_checkpoint_log",
                       parse_checkpoint_log)
CISCO_ASA = LogFormat("cisco_asa", "Cisco ASA / FTD syslog", "parse_cisco_asa_log",
                      parse_cisco_asa_log)
IIS = LogFormat("iis", "IIS W3C log", "parse_iis_log", parse_iis_log)
DB_LOG = LogFormat("database", "Database server log", "parse_db_log", parse_db_log)
SQUID = LogFormat("proxy", "Squid proxy access log", "parse_squid_log", parse_squid_log)
ZEEK = LogFormat("zeek", "Zeek network log", "parse_zeek_log", parse_zeek_log)
HAYABUSA_JSON = LogFormat("hayabusa", "Hayabusa json-timeline", "parse_hayabusa_json",
                          parse_hayabusa_json)
CHAINSAW_JSON = LogFormat("chainsaw", "Chainsaw hunt (JSON)", "parse_chainsaw_json",
                          parse_chainsaw_json)
CHAINSAW_CSV = LogFormat("chainsaw", "Chainsaw hunt (CSV)", "parse_chainsaw_csv",
                         parse_chainsaw_csv)
ZEEK_JSON = LogFormat("zeek", "Zeek network log (JSON)", "parse_zeek_json", parse_zeek_json)
PANOS_THREAT = LogFormat("panos_threat", "Palo Alto THREAT log", "parse_panos_threat_csv",
                         parse_panos_threat_csv)
PANOS_SYSTEM = LogFormat("panos_system", "Palo Alto SYSTEM log", "parse_panos_system_csv",
                         parse_panos_system_csv)
BROWSER_DL_CSV = LogFormat("browser", "Browser downloads export", "parse_browser_downloads_csv",
                           parse_browser_downloads_csv)
BROWSER_CSV = LogFormat("browser", "Browser history export", "parse_browser_history_csv",
                        parse_browser_history_csv)
GWS_CSV = LogFormat("google_workspace", "Google Workspace console CSV", "parse_gws_console_csv",
                    parse_gws_console_csv)
PSHISTORY = LogFormat("pshistory", "PowerShell PSReadLine history", "parse_pshistory",
                      parse_pshistory)
LINUX_AUDIT = LogFormat("linux_audit", "Linux audit log (auditd)", "parse_linux_audit",
                        parse_linux_audit)
JOURNALD = LogFormat("linux_auth", "Linux journald export", "parse_journald", parse_journald)
MACOS_LOG = LogFormat("macos_log", "macOS unified log", "parse_macos_unified",
                      parse_macos_unified)
WXTCMD = LogFormat("windows_timeline", "WxTCmd (Windows Timeline)", "parse_wxtcmd_csv",
                   parse_wxtcmd_csv)

#: Text logs, in sniffing order: firewall key=value lines first (a syslog
#: header in front of them must not make them look like Linux auth lines).
TEXT_FORMATS: list[tuple[LogFormat, Callable[[list[str]], bool]]] = [
    (ZEEK, is_zeek_tsv), (ZEEK, is_zeek_json),
    (FORTIGATE, is_fortigate), (SOPHOS, is_sophos), (CHECKPOINT, is_checkpoint),
    (CISCO_ASA, is_cisco_asa), (LINUX_AUDIT, is_linux_audit), (IIS, is_iis),
    (WEB_ACCESS, is_web_access),
    (SQUID, is_squid), (DB_LOG, is_db_log), (LINUX_AUTH, is_linux_auth),
]
JSON_FORMATS: list[tuple[LogFormat, Callable[[dict | None], bool]]] = [
    (CLOUDTRAIL, is_cloudtrail), (AZURE_JSON, is_azure_activity), (GOOGLE_WS, is_google_workspace),
    (ZEEK_JSON, is_zeek_json_record), (HAYABUSA_JSON, is_hayabusa_json),
    (JOURNALD, is_journald), (MACOS_LOG, is_macos_unified),
    (CHAINSAW_JSON, is_chainsaw_json),
]
_JSON_LIST_KEYS = ("Records", "value", "records", "items")


def detect_csv_format(headers: set[str]) -> LogFormat | None:
    """A non-EZ CSV format by header (Palo Alto GP, Azure Activity, EDR alerts)."""
    if is_panos_globalprotect(headers):
        return PANOS_GP
    if is_panos_threat(headers):
        return PANOS_THREAT
    if is_panos_system(headers):
        return PANOS_SYSTEM
    if is_gws_console_csv(headers):
        return GWS_CSV
    if is_browser_history(headers):
        return BROWSER_CSV
    if CHAINSAW_CSV_HEADERS <= headers:
        return CHAINSAW_CSV
    if is_browser_downloads(headers):
        return BROWSER_DL_CSV
    if WXTCMD_HEADERS <= headers:
        return WXTCMD
    lowered = {h.lower().replace(" [utc]", "") for h in headers}
    if {h.lower() for h in AZURE_CSV_HEADERS} <= lowered:
        return AZURE_CSV
    vendor = vendor_for(headers)
    if vendor:
        return LogFormat(f"edr_{vendor.lower()}", f"{vendor} alert export", "parse_edr_csv",
                         functools.partial(parse_edr_csv, vendor=vendor))
    return None


def detect_text_or_json(path: str | Path) -> LogFormat | None:
    """The format of a text log or JSON export, or ``None``."""
    path = Path(path)
    suffix = path.suffix.lower()
    if is_pshistory(path):          # recognised by name: plain lines, no schema
        return PSHISTORY
    if suffix in (".json", ".jsonl", ".ndjson"):
        rec = first_json_record(path, _JSON_LIST_KEYS)
        for fmt, sniff in JSON_FORMATS:
            if sniff(rec):
                return fmt
        return None
    if is_text_log_candidate(path):
        lines = sniff_lines(path)
        for fmt, sniff in TEXT_FORMATS:
            if sniff(lines):
                return fmt
    return None


def _read_headers(path: Path) -> set[str]:
    """Return the CSV header column names (empty set if unreadable)."""
    enc = detect_encoding(path)
    try:
        with open(path, "r", newline="", encoding=enc, errors="replace") as handle:
            for row in _csv.reader(handle, delimiter=sniff_delimiter(path, enc)):
                return {field.strip() for field in row}
    except (OSError, _csv.Error):
        return set()
    return set()


#: MFTECmd's $LogFile output also has EntryNumber / FileName / ParentPath: it is
#: not a $MFT listing, and routing it there produced no events and no warning.
_LOGFILE_HEADERS = frozenset({"Lsn", "RedoOperation", "UndoOperation"})


def detect_parser(path: str | Path) -> Parser | None:
    """Return the parser for ``path`` (by CSV header, text sniff or JSON schema),
    or ``None`` if unrecognized."""
    if Path(path).suffix.lower() == ".evtx":
        return parse_evtx
    if Path(path).suffix.lower() != ".csv":
        fmt = detect_text_or_json(path)
        return fmt.parse if fmt else None
    headers = _read_headers(Path(path))
    if {"TimeCreated", "EventId"} <= headers:
        return parse_evtxecmd_csv
    if _HAYABUSA_HEADERS <= headers:
        return parse_hayabusa_csv
    if is_ual_header(headers):
        return parse_m365_ual_csv
    if is_entra_header(headers):
        return parse_entra_signin_csv
    # Jump Lists before LNK (they share the LNK columns) and both before MFT:
    # JLECmd output also has an "EntryNumber" column.
    if JLECMD_HEADERS <= headers:
        return parse_jlecmd_csv
    if LECMD_HEADERS <= headers:
        return parse_lecmd_csv
    if {"ExecutableName", "RunCount", "LastRun"} <= headers:
        return parse_pecmd_csv
    if {"FullPath", "SHA1", "FileKeyLastWriteTimestamp"} <= headers:
        return parse_amcache_csv
    if RECMD_HEADERS <= headers:
        return parse_recmd_csv
    if SRUM_NET_HEADERS <= headers:
        return parse_srum_network_csv
    if SRUM_APP_HEADERS <= headers:
        return parse_srum_app_csv
    if SBECMD_HEADERS <= headers:
        return parse_sbecmd_csv
    if RBCMD_HEADERS <= headers:
        return parse_rbcmd_csv
    if (fmt := detect_csv_format(headers)) is not None:
        return fmt.parse
    # The $J journal also has an "EntryNumber" column: before the $MFT check.
    if USN_HEADERS <= headers:
        return parse_usnjrnl_csv
    if SHIMCACHE_HEADERS <= headers:
        return parse_shimcache_csv
    if _LOGFILE_HEADERS <= headers:
        return None     # $LogFile: not supported, reported as unrecognized
    if "EntryNumber" in headers or {"FileName", "ParentPath"} <= headers:
        return parse_mftecmd_csv
    return None


def parse_artifact(path: str | Path, lang: str = "tr") -> list[TimelineEvent]:
    """Parse ``path`` with the auto-detected parser (empty list if unrecognized).

    ``lang`` selects the language of synthesized event descriptions and is passed
    only to parsers that build localized text (the EvtxECmd parser); the MFT
    parser emits language-neutral path descriptions and ignores it.
    """
    parser = detect_parser(path)
    if parser is None:
        logger.warning("No matching parser for %s; skipping.", Path(path).name)
        return []
    if parser in (parse_evtxecmd_csv, parse_evtx):
        return parser(path, lang)
    return parser(path)
