"""User-activity artifacts: SRUM (SrumECmd), ShellBags (SBECmd) and browser history.

* **SRUM** (``SrumECmd`` ``*_NetworkUsages_Output.csv`` and
  ``*_AppResourceUseInfo_Output.csv``): Windows records, per application and
  user, bytes sent / received per network interface and disk I/O — in hourly
  buckets, kept ~30-60 days. One ``SRUM Network Usage`` / ``SRUM App Usage``
  event per row; the timestamp is the END of the collection interval (UTC).
  The description carries the executable, the bytes (sent / received, or disk
  read / written), the user name with its SID and the interface type.
* **ShellBags** (``SBECmd`` CSV): folders a user opened in Explorer, including
  folders on removable media and other hosts' shares that may no longer exist.
  One ``Folder Opened`` event per interaction time (first / last interacted, or
  the bag's last-write time).
* **Browser history**: NirSoft BrowsingHistoryView CSV, or any export with a
  URL column, a visit-time column and a title / browser column (e.g. SQLECmd
  Chromium / Firefox history maps). One ``Web Visit`` event per row. Visit
  times WITHOUT an offset are read as UTC — export BrowsingHistoryView with
  "Use GMT time" or check the time zone note in the report.

None of these carries a reliable host name: ``host`` stays empty and is
attributed with ``--host`` / folder mapping like Prefetch and LNK.
"""

from __future__ import annotations

from ..models import Severity, TimelineEvent
from ._common import clean, parse_csv, parse_timestamp

SRUM = "SRUM"
SRUM_NET = "SRUM Network Usage"
SRUM_APP = "SRUM App Usage"
SHELLBAGS = "ShellBags"
FOLDER_OPENED = "Folder Opened"
BROWSER = "Browser"
WEB_VISIT = "Web Visit"

SRUM_NET_HEADERS = frozenset({"BytesSent", "BytesReceived", "ExeInfo"})
SRUM_APP_HEADERS = frozenset({"ForegroundBytesWritten", "BackgroundBytesWritten", "ExeInfo"})
SBECMD_HEADERS = frozenset({"BagPath", "AbsolutePath", "ShellType"})

_URL = ("url",)
_VISIT = ("visit time", "visittime", "visit_time", "last visit time", "lastvisittime",
          "last_visit_time", "visit date", "visited on", "visit_date")
_HINT = ("title", "web browser", "browser", "visit count", "visitcount", "visit_count",
         "typed count", "typedcount")
_PROFILE = ("user profile", "userprofile", "profile", "user")


def _lower(headers) -> dict[str, str]:
    return {str(h).strip().lower(): h for h in headers}


def is_browser_history(headers: set[str]) -> bool:
    low = _lower(headers)
    return (any(a in low for a in _URL) and any(a in low for a in _VISIT)
            and any(a in low for a in _HINT))


def _get(row: dict[str, object], aliases: tuple[str, ...]) -> str | None:
    low = _lower(row)
    for alias in aliases:
        if alias in low:
            value = clean(row.get(low[alias]))
            if value:
                return value
    return None


def _exe_name(value: str | None) -> str | None:
    if not value:
        return None
    return value.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1] or value


def _srum_user(row: dict[str, object]) -> str | None:
    return clean(row.get("UserName")) or clean(row.get("Sid"))


def _srum_who(row: dict[str, object]) -> str:
    """``user (SID)`` for descriptions; the SID is kept even when a name resolved."""
    name, sid = clean(row.get("UserName")), clean(row.get("Sid"))
    if name and sid and sid != name:
        return f"{name} ({sid})"
    return name or sid or "?"


def srum_bytes(value: object) -> int:
    """A SrumECmd byte counter as an int (0 when empty or unreadable)."""
    try:
        return max(int(float(str(clean(value) or 0))), 0)
    except (TypeError, ValueError):
        return 0


def human_bytes(size: int) -> str:
    """``1536`` -> ``1.5 KB``; SRUM counters can run into gigabytes."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"  # pragma: no cover - loop always returns


def _srum_net_row(row: dict[str, object]) -> list[TimelineEvent]:
    stamp = parse_timestamp(row.get("Timestamp"))
    exe = clean(row.get("ExeInfo"))
    if stamp is None or not exe:
        return []
    sent, received = srum_bytes(row.get("BytesSent")), srum_bytes(row.get("BytesReceived"))
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="interval_end", source_artifact=SRUM, host=None,
        event_type=SRUM_NET, event_id=None, source_id=clean(row.get("Id")),
        user=_srum_user(row), source_host=None, path=exe, filename=_exe_name(exe),
        description=(f"SRUM: {_exe_name(exe)} sent {human_bytes(sent)}, received "
                     f"{human_bytes(received)} — {_srum_who(row)} "
                     f"[{clean(row.get('InterfaceType')) or '?'}]")[:200],
        severity=Severity.INFO, raw=dict(row))]


def _srum_app_row(row: dict[str, object]) -> list[TimelineEvent]:
    stamp = parse_timestamp(row.get("Timestamp"))
    exe = clean(row.get("ExeInfo"))
    if stamp is None or not exe:
        return []
    written = (srum_bytes(row.get("ForegroundBytesWritten"))
               + srum_bytes(row.get("BackgroundBytesWritten")))
    read = srum_bytes(row.get("ForegroundBytesRead")) + srum_bytes(row.get("BackgroundBytesRead"))
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="interval_end", source_artifact=SRUM, host=None,
        event_type=SRUM_APP, event_id=None, source_id=clean(row.get("Id")),
        user=_srum_user(row), source_host=None, path=exe, filename=_exe_name(exe),
        description=(f"SRUM: {_exe_name(exe)} ran (disk read {human_bytes(read)}, written "
                     f"{human_bytes(written)}) — {_srum_who(row)}")[:200],
        severity=Severity.INFO, raw=dict(row))]


def parse_srum_network_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse SrumECmd NetworkUsages output."""
    return parse_csv(path, _srum_net_row, artifact="SrumECmd", stats=stats,
                     delimiter=delimiter, encoding=encoding)


def parse_srum_app_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse SrumECmd AppResourceUseInfo output."""
    return parse_csv(path, _srum_app_row, artifact="SrumECmd", stats=stats,
                     delimiter=delimiter, encoding=encoding)


def _shellbag_row(row: dict[str, object]) -> list[TimelineEvent]:
    folder = clean(row.get("AbsolutePath"))
    if not folder:
        return []
    stamps = [("FirstInteracted", "first_interacted"), ("LastInteracted", "last_interacted")]
    if not (clean(row.get("FirstInteracted")) or clean(row.get("LastInteracted"))):
        stamps = [("LastWriteTime", "lastwrite")]
    seen, out = set(), []
    for column, kind in stamps:
        stamp = parse_timestamp(row.get(column))
        if stamp is None or stamp in seen:
            continue
        seen.add(stamp)
        out.append(TimelineEvent(
            timestamp=stamp, timestamp_type=kind, source_artifact=SHELLBAGS, host=None,
            event_type=FOLDER_OPENED, event_id=None, source_id=clean(row.get("BagPath")),
            user=None, source_host=None, path=folder, filename=None,
            description=f"Folder opened (ShellBags): {folder}"[:150],
            severity=Severity.INFO, raw=dict(row)))
    return out


def parse_sbecmd_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse SBECmd (ShellBags) CSV output into folder-access events."""
    return parse_csv(path, _shellbag_row, artifact="SBECmd", stats=stats,
                     delimiter=delimiter, encoding=encoding)


def domain_of(url: str) -> str:
    target = url.split("://", 1)[-1]
    host = target.split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    return host.rsplit(":", 1)[0].lower() if host.count(":") <= 1 else host.lower()


def _browser_row(row: dict[str, object]) -> list[TimelineEvent]:
    url = _get(row, _URL)
    stamp = parse_timestamp(_get(row, _VISIT))
    if not url or stamp is None or url.lower().startswith(("about:", "chrome:", "edge:")):
        return []
    raw = dict(row)
    raw["Domain"] = domain_of(url)
    raw["Url"] = url
    title = _get(row, ("title",)) or ""
    browser = _get(row, ("web browser", "browser")) or ""
    profile = _get(row, _PROFILE)
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="visited", source_artifact=BROWSER, host=None,
        event_type=WEB_VISIT, event_id=None, source_id=None,
        user=_exe_name(profile) if profile else None, source_host=None, path=raw["Domain"],
        filename=None, description=f"{browser + ': ' if browser else ''}{url} {title}"[:150],
        severity=Severity.INFO, raw=raw)]


def parse_browser_history_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a browser-history CSV export (BrowsingHistoryView, SQLECmd maps …)."""
    return parse_csv(path, _browser_row, artifact="Browser history", stats=stats,
                     delimiter=delimiter, encoding=encoding)


# --------------------------------------------------------------------------- #
# Recycle Bin (RBCmd) and browser downloads
# --------------------------------------------------------------------------- #
RECYCLE_BIN = "RecycleBin"
FILE_DELETED = "File Deleted"
DOWNLOAD = "File Downloaded"
RBCMD_HEADERS = frozenset({"SourceName", "FileType", "FileName", "FileSize", "DeletedOn"})

_DL_URL = ("download url", "url", "source url", "tab url", "tab_url", "site url")
_DL_TARGET = ("full path filename", "target path", "targetpath", "target_path", "current path",
              "currentpath", "current_path", "save path")
_DL_TIME = ("start time", "starttime", "start_time", "download time", "end time", "endtime",
            "end_time")
_DL_HINT = ("web browser", "browser", "download size", "received bytes", "receivedbytes",
            "received_bytes", "total bytes", "totalbytes", "total_bytes", "danger type", "state")


def is_browser_downloads(headers: set[str]) -> bool:
    low = _lower(headers)
    return all(any(a in low for a in aliases) for aliases in (_DL_URL, _DL_TARGET, _DL_TIME,
                                                                _DL_HINT))


def _recycle_row(row: dict[str, object]) -> list[TimelineEvent]:
    stamp = parse_timestamp(row.get("DeletedOn"))
    original = clean(row.get("FileName"))
    if stamp is None or not original:
        return []
    source = clean(row.get("SourceName")) or ""
    sid = next((part for part in source.replace("/", "\\").split("\\")
                if part.upper().startswith("S-1-5-")), None)
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="deleted", source_artifact=RECYCLE_BIN, host=None,
        event_type=FILE_DELETED, event_id=None, source_id=_exe_name(source) or None,
        user=sid, source_host=None, path=original, filename=_exe_name(original),
        description=f"Deleted to Recycle Bin: {original} ({clean(row.get('FileSize')) or '?'} B)"[:150],
        severity=Severity.INFO, raw=dict(row))]


def parse_rbcmd_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse RBCmd (Recycle Bin $I files) CSV output into deletion events."""
    return parse_csv(path, _recycle_row, artifact="RBCmd", stats=stats, delimiter=delimiter,
                     encoding=encoding)


def _download_row(row: dict[str, object]) -> list[TimelineEvent]:
    url = _get(row, _DL_URL)
    target = _get(row, _DL_TARGET)
    stamp = parse_timestamp(_get(row, _DL_TIME))
    if not url or not target or stamp is None:
        return []
    raw = dict(row)
    raw["Url"], raw["Domain"] = url, domain_of(url)
    profile = _get(row, _PROFILE)
    return [TimelineEvent(
        timestamp=stamp, timestamp_type="download_started", source_artifact=BROWSER, host=None,
        event_type=DOWNLOAD, event_id=None, source_id=None,
        user=_exe_name(profile) if profile else None, source_host=None, path=target,
        filename=_exe_name(target), description=f"Downloaded {_exe_name(target)} from {url}"[:150],
        severity=Severity.INFO, raw=raw)]


def parse_browser_downloads_csv(path, *, stats=None, delimiter=None, encoding=None):
    """Parse a browser-downloads CSV export (BrowserDownloadsView, SQLECmd maps …)."""
    return parse_csv(path, _download_row, artifact="Browser downloads", stats=stats,
                     delimiter=delimiter, encoding=encoding)
