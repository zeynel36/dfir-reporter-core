"""Data-exfiltration rule over SRUM network usage (SrumECmd ``NetworkUsages``).

SRUM keeps, per application and user, the bytes sent and received in hourly
buckets for 30-60 days: the one local artefact that says *which program* moved
*how much* data, even after the program is gone. It does not say where the data
went, so the finding points at proxy / firewall logs for the destination.

* **Large upload by a program outside Windows / Program Files** (T1048) — one
  application, for one user, sent at least ``srum_exfil_min_mb`` within any 24
  hours (one SRUM hour is enough). Only executables that run from outside the
  Windows and Program Files folders count — installed software does not —
  and browsers, OneDrive, Teams, Zoom, Outlook and similar sync / meeting
  clients that legitimately live in AppData never do. MEDIUM; HIGH from a
  suspicious folder (Temp, Downloads, Public …).
* **Known transfer tool** — rclone, MEGAsync, WinSCP … count wherever they are
  installed, from a tenth of the threshold, HIGH: cloud-storage clients map to
  T1567.002, SFTP / FTP clients to T1048.

Service names and Store-app package IDs (``ExeInfo`` without a path) are left
out: they are Windows components or installed apps, not a dropped program.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ..models import Finding, Severity, TimelineEvent
from ..parsers.activity_parser import SRUM, SRUM_NET, human_bytes, srum_bytes
from .engine import DetectionConfig, rule
from .messages import messages

#: Window the upload is summed over; a single SRUM hour above the threshold is
#: always inside one.
WINDOW = timedelta(hours=24)

#: Cloud-storage sync / copy tools (T1567.002) and file-transfer clients (T1048).
_CLOUD_TOOLS = ("rclone", "megasync", "megacmd", "mega-cmd", "restic", "s3browser", "azcopy",
                "gsutil", "goodsync", "syncthing")
_TRANSFER_TOOLS = ("winscp", "filezilla", "pscp", "psftp", "cyberduck", "freefilesync")

#: Programs that legitimately upload a lot from per-user (AppData) installs.
_BENIGN_APPS = frozenset({
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "iexplore.exe",
    "onedrive.exe", "onedrivesetup.exe", "onedrivestandaloneupdater.exe", "filecoauth.exe",
    "teams.exe", "ms-teams.exe", "msteams.exe", "zoom.exe", "slack.exe", "outlook.exe",
    "skype.exe", "webex.exe", "ciscocollabhost.exe", "dropbox.exe", "googledrivefs.exe",
})

#: Folders that hold installed software (after the device / drive prefix is cut).
_TRUSTED_DIRS = ("\\windows\\", "\\program files\\", "\\program files (x86)\\")
_DEVICE = re.compile(r"^(\\device\\harddiskvolume\d+|[a-z]:)(?=\\)", re.IGNORECASE)


def _normalize(path: str) -> str:
    """Lower-cased Windows path with the ``\\Device\\HarddiskVolumeN`` / drive cut."""
    return _DEVICE.sub("", path.strip().replace("/", "\\").lower())


def _tool(name: str) -> str | None:
    """``"T1567.002"`` / ``"T1048"`` for a known transfer tool, else ``None``."""
    if any(t in name for t in _CLOUD_TOOLS):
        return "T1567.002"
    if any(t in name for t in _TRANSFER_TOOLS):
        return "T1048"
    return None


def _peak_window(items: list[TimelineEvent]) -> tuple[int, int, int]:
    """``(bytes, first, last)`` of the busiest 24-hour window (indices into the
    time-sorted ``items``)."""
    best, best_lo, best_hi = 0, 0, 0
    lo, total = 0, 0
    for hi, event in enumerate(items):
        total += srum_bytes(event.raw.get("BytesSent"))
        while event.timestamp - items[lo].timestamp >= WINDOW:
            total -= srum_bytes(items[lo].raw.get("BytesSent"))
            lo += 1
        if total > best:
            best, best_lo, best_hi = total, lo, hi
    return best, best_lo, best_hi


@rule
def detect_srum_exfiltration(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """A program outside Windows / Program Files (or a known transfer tool) that
    uploaded a lot within 24 hours, per SRUM."""
    m = messages(config.lang)
    limit = config.srum_exfil_min_mb * 1024 * 1024
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        if event.source_artifact != SRUM or event.event_type != SRUM_NET or not event.path:
            continue
        if srum_bytes(event.raw.get("BytesSent")) <= 0:
            continue
        path = _normalize(event.path)
        if "\\" not in path:          # service name / Store-app package ID
            continue
        groups[(event.host, path, event.user or "?")].append(event)

    findings = []
    for (host, path, user), items in groups.items():
        name = path.rsplit("\\", 1)[-1]
        technique = _tool(name)
        if technique is None and (name in _BENIGN_APPS or path.startswith(_TRUSTED_DIRS)):
            continue
        items.sort()
        total, lo, hi = _peak_window(items)
        if total < (limit // 10 if technique else limit):
            continue
        window = items[lo:hi + 1]
        peak_hour = max(srum_bytes(e.raw.get("BytesSent")) for e in window)
        odd = any(loc in path for loc in config.benign_suspicious_locations)
        why = m["srum_why_tool"] if technique else m["srum_why_path"]
        findings.append(Finding(
            title=m["srum_title"].format(app=window[0].filename or name, user=user,
                                         size=human_bytes(total)),
            severity=Severity.HIGH if technique or odd else Severity.MEDIUM,
            description=m["srum_desc"].format(
                app=window[0].path, why=why, user=user, size=human_bytes(total),
                first=window[0].timestamp.strftime("%Y-%m-%d %H:%M"),
                last=window[-1].timestamp.strftime("%Y-%m-%d %H:%M"),
                n=len(window), peak=human_bytes(peak_hour)),
            mitre_techniques=[technique or "T1048"],
            affected_hosts=[host] if host else [],
            # the 200 biggest hours, shown in time order
            supporting_events=sorted(sorted(
                window, key=lambda e: -srum_bytes(e.raw.get("BytesSent")))[:200]),
            recommendation=m["srum_reco"]))
    return findings
