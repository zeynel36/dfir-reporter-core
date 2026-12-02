"""Command patterns on Linux and macOS: what an intruder types after getting in.

Read from the command lines auditd records (``EXECVE`` -> ``Process Execution``,
:mod:`..parsers.linux_audit_parser`) and the commands run through ``sudo``
(auth.log, journald, macOS unified log, auditd ``USER_CMD``). One finding per
(pattern group, host); each pattern is narrow — the exact redirection, the
exact flag — so package managers and administration scripts stay quiet:

* **Reverse shell** (T1059.004) — ``/dev/tcp/host/port``, ``nc -e /bin/sh``,
  ``socat … exec:``, Python / Perl socket one-liners, ``mkfifo … | nc``. HIGH.
* **Download and run** (T1105) — ``curl|wget … | sh``, or a download into
  ``/tmp`` / ``/dev/shm`` made executable in the same command. MEDIUM.
* **Decode and run** (T1140) — ``base64 -d … | sh``. MEDIUM.
* **Shell history cleared** (T1070.003) — ``history -c``, ``unset HISTFILE``,
  ``HISTFILE=/dev/null``, the history file deleted or linked to ``/dev/null``. MEDIUM.
* **Logs wiped / auditing stopped** (T1070.002, T1562.012) — auth / syslog /
  wtmp / audit log truncated or deleted, ``auditctl -e 0`` / ``-D``, auditd or
  rsyslog stopped. MEDIUM.
* **Cron persistence** (T1053.003) — output appended to ``/etc/crontab``,
  ``/etc/cron.*`` or ``/var/spool/cron``. MEDIUM.
* **SSH key planted** (T1098.004) — output appended to ``authorized_keys``. MEDIUM.
* **Start-up file modified** (T1037.004 / T1546.004) — ``/etc/rc.local``,
  ``/etc/profile``, ``.bashrc`` written by redirection. MEDIUM.
* **Library preload** (T1574.006) — ``/etc/ld.so.preload`` written. HIGH.
* **Password hashes read** (T1003.008) — ``/etc/shadow`` read or copied,
  ``unshadow``. MEDIUM.
* **SUID bit set** (T1548.001) — ``chmod u+s`` / a 4xxx–7xxx mode. MEDIUM.
* **Crypto miner** (T1496) — ``xmrig`` / ``minerd`` / a ``stratum+tcp://`` pool. HIGH.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from ..parsers.linux_audit_parser import EXEC
from ..parsers.linux_audit_parser import SOURCE_ARTIFACT as AUDIT
from ..parsers.syslog_json_parser import MACOS_ARTIFACT
from ..parsers.unix_parser import SUDO
from .engine import DetectionConfig, rule
from .sysmon import _findings, _ts

_SH = r"(sudo\s+)?(/bin/|/usr/bin/)?(ba|z|da|k)?sh\b"
_PATTERNS: list[tuple[str, list[str], Severity, re.Pattern]] = [
    ("revshell", ["T1059.004"], Severity.HIGH, re.compile(
        r"/dev/(tcp|udp)/[\w.\-]+/\d+|\bn(c|cat)(\.traditional|\.openbsd)?\s[^|;]*-[a-z]*e\s+"
        r"(/bin/|/usr/bin/)?(ba|z|da)?sh\b|\bsocat\b[^|;]*\bexec:|"
        r"python[23]?\s+-c\s+[^|]*\bsocket\b[^|]*\bconnect\b|\bperl\s+-e\s+[^|]*\bsocket\b|"
        r"mkfifo\s+\S+\s*;[^|]*\|\s*n(c|cat)\b")),
    ("dlexec", ["T1105", "T1059.004"], Severity.MEDIUM, re.compile(
        r"\b(curl|wget)\b[^|;]*\|\s*" + _SH + "|"
        r"\b(curl|wget)\b[^;|&]*(/tmp/|/dev/shm/|/var/tmp/)[^;|&]*(;|&&)\s*chmod\s+"
        r"(\+x|[0-7]*[1357][0-7]{0,2}\b|u\+x)")),
    ("decode", ["T1140", "T1027"], Severity.MEDIUM, re.compile(
        r"base64\s+(-d|--decode)\b[^|]*\|\s*" + _SH)),
    ("histclear", ["T1070.003"], Severity.MEDIUM, re.compile(
        r"\bhistory\s+-c\b|\bunset\s+histfile\b|\bhistfile=/dev/null\b|\bhistsize=0\b|"
        r"\b(rm|shred)\s[^|;]*\.(bash|zsh|sh)_history\b|ln\s+-sf?\s+/dev/null\s+\S*_history")),
    ("logwipe", ["T1070.002", "T1562.012"], Severity.MEDIUM, re.compile(
        r"((^|[;&|]\s*)(cat\s+/dev/null\s*)?>\s*|truncate\s+-s\s*0\s+|\bshred\b[^|;]*\s|"
        r"\brm\s+-[a-z]*\s+)/var/log/(auth\.log|secure|syslog|messages|wtmp|btmp|lastlog|"
        r"audit/audit\.log)\b|\bauditctl\s+(-e\s*0\b|-d\b)|"
        r"\b(service\s+(auditd|rsyslog)\s+stop|systemctl\s+(stop|disable)\s+(auditd|rsyslog)"
        r")\b|\bjournalctl\s+--vacuum-(time|size)")),
    ("cron", ["T1053.003"], Severity.MEDIUM, re.compile(
        r">>?\s*(/etc/crontab|/etc/cron\.\w+|/var/spool/cron/)")),
    ("sshkey", ["T1098.004"], Severity.MEDIUM, re.compile(
        r">>?\s*\S*\.ssh/authorized_keys2?\b")),
    ("startup", ["T1037.004", "T1546.004"], Severity.MEDIUM, re.compile(
        r">>?\s*(/etc/rc\.local|/etc/profile(\.d/\S+)?|\S*/\.(bashrc|bash_profile|profile|zshrc))\b")),
    ("preload", ["T1574.006"], Severity.HIGH, re.compile(r">>?\s*/etc/ld\.so\.preload\b")),
    ("shadow", ["T1003.008"], Severity.MEDIUM, re.compile(
        r"\b(cat|cp|head|tail|less|more|tar|base64|xxd|scp)\b[^|;]*\s/etc/shadow\b|\bunshadow\b")),
    ("suid", ["T1548.001"], Severity.MEDIUM, re.compile(
        r"\bchmod\s+(-[a-z]+\s+)*(u\+s|g\+s|[4-7][0-7]{3})\b")),
    ("miner", ["T1496"], Severity.HIGH, re.compile(
        r"\b(xmrig|minerd|cpuminer|xmr-stak|nbminer)\b|stratum\+(tcp|ssl)://")),
]


def _command(event: TimelineEvent) -> str:
    """The command text of a Linux / macOS event ("" if none), lower-cased."""
    if event.source_artifact == AUDIT and event.event_type == EXEC:
        return str(event.raw.get("CommandLine") or "").lower()
    if event.event_type == SUDO and event.source_artifact in ("LinuxAuth", AUDIT,
                                                              MACOS_ARTIFACT):
        return str(event.raw.get("Command") or "").lower()
    return ""


@rule
def detect_linux_command_patterns(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """Linux / macOS command lines matching the narrow pattern table."""
    groups: dict[tuple, list[TimelineEvent]] = defaultdict(list)
    for event in events:
        text = _command(event)
        if not text:
            continue
        for key, _tech, _sev, rx in _PATTERNS:
            if rx.search(text):
                groups[(key, event.host)].append(event)
                break
    spec = {key: (tech, sev) for key, tech, sev, _rx in _PATTERNS}
    out: list[Finding] = []
    for (key, host), items in groups.items():
        technique, severity = spec[key]
        out += _findings(config, key, technique, severity, {host: items},
                         lambda e: f"{_ts(e)} {e.user or '?'}: {_command(e)[:160]}",
                         prefix="lnx")
    return out
