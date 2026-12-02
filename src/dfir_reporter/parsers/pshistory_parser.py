"""PowerShell command history (PSReadLine ``ConsoleHost_history.txt``).

PSReadLine saves every command typed into an interactive PowerShell window,
per user, under ``AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine``
(KAPE's ``PowerShellConsole`` target collects it). It survives log clearing and
holds commands script-block logging never saw — often the intruder's exact
keystrokes.

The file has NO time per command. Every event carries the history file's
last-modified time (the moment the newest command was saved, on an evidence
copy that kept the file times) and says so (``raw["TimestampAssumption"]``);
``timestamp_type`` is ``history_file_modified`` so rules that reason about time
(chains, bursts) can leave these events out. Commands continued over several
lines (a trailing backtick) are joined into one. The user is the profile folder
in the file's path; the host is attributed like Prefetch (``--host`` / folder).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Severity, TimelineEvent
from .textlog import _encoding

logger = logging.getLogger(__name__)

SOURCE_ARTIFACT = "PSHistory"
EVENT_TYPE = "PowerShell Command (history)"
#: The timestamp kind of every history event: not when the command ran.
TIMESTAMP_TYPE = "history_file_modified"
_NAME_RE = re.compile(r"host_history\.txt$", re.IGNORECASE)
#: The profile that owns the file: the LAST ``\Users\<name>\AppData`` of the path
#: (the evidence often sits under the analyst's own ``C:\Users\<analyst>``).
_USER_RE = re.compile(r"[\\/]users[\\/]([^\\/]+)[\\/]appdata[\\/]", re.IGNORECASE)


def is_pshistory(path: str | Path) -> bool:
    """A PSReadLine history file (``ConsoleHost_history.txt`` and the ISE / VS
    Code host variants)."""
    return bool(_NAME_RE.search(Path(path).name))


def command_image(command: str) -> str:
    """The program a typed command runs, for the process rules: the first word
    (``net``, ``C:\\Users\\x\\a.exe``, ``.\\tool``) as an ``.exe`` path; a cmdlet
    (``Invoke-WebRequest``) or a script block runs in ``powershell.exe``."""
    token = command.strip().lstrip("&. ").split(None, 1)[0] if command.strip() else ""
    token = token.strip("'\"").lower()
    if not token or token.startswith(("$", "(", "{", "[")) or (
            "-" in token and "." not in token and "\\" not in token and "/" not in token):
        return POWERSHELL
    if "." not in token.replace("\\", "/").rsplit("/", 1)[-1]:
        token += ".exe"
    return token


POWERSHELL = "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe"


def _commands(lines) -> list[str]:
    commands: list[str] = []
    buffer: list[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not buffer and not line.strip():
            continue
        if line.endswith("`"):
            buffer.append(line[:-1])
            continue
        buffer.append(line)
        command = "\n".join(buffer).strip()
        buffer = []
        if command:
            commands.append(command)
    if buffer and "\n".join(buffer).strip():
        commands.append("\n".join(buffer).strip())
    return commands


def parse_pshistory(path, *, stats=None) -> list[TimelineEvent]:
    """One event per command of a PSReadLine history file (see module doc)."""
    path = Path(path)
    encoding = _encoding(path)
    with open(path, encoding=encoding, errors="replace") as handle:
        commands = _commands(handle)
    modified = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    owners = _USER_RE.findall(str(path))
    user = owners[-1] if owners else None
    note = (f"PSReadLine keeps no time per command; this is the history file's "
            f"last-modified time ({modified:%Y-%m-%d %H:%M:%S} UTC)")
    events = []
    for number, command in enumerate(commands, 1):
        events.append(TimelineEvent(
            timestamp=modified, timestamp_type=TIMESTAMP_TYPE,
            source_artifact=SOURCE_ARTIFACT, host=None, event_type=EVENT_TYPE,
            event_id=None, source_id=f"{path.name}:{number}", user=user, source_host=None,
            path=None, filename=None,
            description=f"PowerShell history #{number}/{len(commands)}: "
                        f"{' '.join(command.split())}"[:150],
            severity=Severity.INFO,
            raw={"Command": command, "CommandLine": command, "Line": str(number),
                 "Commands": str(len(commands)), "SourceFile": path.name,
                 "TimestampAssumption": note}))
    if stats is not None:
        stats.update(total_rows=len(commands), rows_processed=len(commands),
                     rows_ok=len(events), rows_skipped=0, malformed_lines=0,
                     events=len(events), encoding=encoding, delimiter=None)
    logger.info("PowerShell history: %d command(s) in %s", len(events), path.name)
    return events
