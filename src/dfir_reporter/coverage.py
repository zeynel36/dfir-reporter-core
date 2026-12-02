"""Evidence coverage: which key sources this case holds, and what a missing one
leaves unseen.

An investigation is only as good as its evidence. When a Windows case has no
Security log, a "no brute force found" means "could not be seen", not "did not
happen". This module checks a fixed list of the Windows sources the detections
lean on and reports, for each, how many events and systems it covers — or the
blind spot its absence leaves. Every other source present (firewall, cloud,
EDR, ...) is listed with its counts. Read-only; nothing here changes the case.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .provenance import full_channel

#: (key, matcher) — a matcher is ``("channel", prefixes)`` against the lower-cased
#: event-log Channel, or ``("artifact", names)`` against ``source_artifact``.
WINDOWS_SOURCES: tuple[tuple[str, tuple[str, tuple[str, ...]]], ...] = (
    ("security", ("channel", ("security",))),
    ("system", ("channel", ("system",))),
    ("sysmon", ("channel", ("microsoft-windows-sysmon/",))),
    ("powershell", ("channel", ("microsoft-windows-powershell/operational", "windows powershell"))),
    ("defender", ("channel", ("microsoft-windows-windows defender/",))),
    ("prefetch", ("artifact", ("Prefetch",))),
    ("amcache", ("artifact", ("Amcache",))),
    ("mft", ("artifact", ("MFT", "UsnJrnl"))),
    ("registry", ("artifact", ("Registry",))),
    ("user_activity", ("artifact", ("LNK", "JumpList", "ShellBags"))),
    ("srum", ("artifact", ("SRUM",))),
)

#: Display name and the blind spot a missing source leaves, per language.
SOURCE_TEXT: dict[str, dict[str, tuple[str, str]]] = {
    "tr": {
        "security": ("Security günlüğü",
                     "Oturum açma, kaba kuvvet, hesap ve grup değişiklikleri görülemez."),
        "system": ("System günlüğü",
                     "Servis kurulumu (7045) ve günlük silme (104) görülemez."),
        "sysmon": ("Sysmon",
                     "Süreç zinciri, komut satırı, hash ve ağ bağlantısı ayrıntısı yok."),
        "powershell": ("PowerShell günlüğü",
                     "Çalıştırılan PowerShell betiklerinin içeriği (4104) görülemez."),
        "defender": ("Defender günlüğü",
                     "Antivirüs tespitleri ve koruma kapatma olayları görülemez."),
        "prefetch": ("Prefetch",
                     "Programların çalıştırıldığına dair Prefetch kanıtı yok."),
        "amcache": ("Amcache",
                     "Çalışan dosyaların hash ve ilk görülme kaydı yok."),
        "mft": ("$MFT / $UsnJrnl",
                     "Dosya oluşturma / silme zaman çizelgesi çıkarılamaz."),
        "registry": ("Kayıt defteri",
                     "Run anahtarı gibi kalıcılık izleri doğrulanamaz."),
        "user_activity": ("Kullanıcı izleri",
                     "LNK / Jump List / ShellBags yok: açılan dosya ve klasör izi görülemez."),
        "srum": ("SRUM",
                     "Hangi programın ne kadar veri gönderdiği görülemez; veri sızdırma "
                     "hacmi ölçülemez."),
    },
    "en": {
        "security": ("Security log",
                     "Logons, brute force, account and group changes cannot be seen."),
        "system": ("System log",
                     "Service installs (7045) and log clearing (104) cannot be seen."),
        "sysmon": ("Sysmon",
                     "No process tree, command lines, hashes or network connections."),
        "powershell": ("PowerShell log",
                     "The content of PowerShell scripts that ran (4104) cannot be seen."),
        "defender": ("Defender log",
                     "Antivirus detections and protection being turned off cannot be seen."),
        "prefetch": ("Prefetch",
                     "No Prefetch evidence that programs were run."),
        "amcache": ("Amcache",
                     "No hashes or first-seen times of executed files."),
        "mft": ("$MFT / $UsnJrnl",
                     "No file creation / deletion timeline."),
        "registry": ("Registry",
                     "Persistence such as Run keys cannot be confirmed."),
        "user_activity": ("User activity",
                     "No LNK / Jump List / ShellBags: files and folders opened cannot be seen."),
        "srum": ("SRUM",
                     "Which program sent how much data cannot be seen; the volume of any "
                     "exfiltration cannot be measured."),
    },
}


def source_text(key: str, lang: str) -> tuple[str, str]:
    """``(name, blind spot)`` of checklist source ``key``."""
    return SOURCE_TEXT.get(lang, SOURCE_TEXT["tr"])[key]


#: Artifacts that make a case a Windows case (so the checklist applies).
_WINDOWS_ARTIFACTS = frozenset(
    {"EventLog", "EvtxECmd", "Prefetch", "Amcache", "MFT", "Registry", "LNK", "JumpList",
     "ShellBags", "SRUM", "SRUM Network Usage", "SRUM App Usage", "RecycleBin", "Hayabusa",
     "UsnJrnl", "ShimCache", "PSHistory", "WindowsTimeline",
     "Chainsaw"})


@dataclass
class SourceCoverage:
    key: str
    events: int = 0
    hosts: set[str] = field(default_factory=set)

    @property
    def present(self) -> bool:
        return self.events > 0


@dataclass
class Coverage:
    windows: list[SourceCoverage]          # the checklist (empty for non-Windows cases)
    others: list[tuple[str, int]]          # every other source_artifact present, busiest first

    @property
    def present(self) -> int:
        return sum(1 for s in self.windows if s.present)

    @property
    def missing(self) -> list[str]:
        return [s.key for s in self.windows if not s.present]


def _classify(artifact: str, channel: str) -> str | None:
    for key, (kind, values) in WINDOWS_SOURCES:
        if kind == "channel" and channel and channel.startswith(values):
            return key
        if kind == "artifact" and artifact in values:
            return key
    return None


def evidence_coverage(events) -> Coverage:
    """One pass over ``events`` (counting distinct artifact / channel / host
    combinations), then the few distinct combinations are classified."""
    combos: Counter[tuple[str, str, str]] = Counter(
        (e.source_artifact or "", str((e.raw or {}).get("Channel") or "").strip().lower(),
         e.host or "")
        for e in events)
    checklist = {key: SourceCoverage(key) for key, _ in WINDOWS_SOURCES}
    unclaimed: Counter[str] = Counter()
    windows_case = False
    for (artifact, channel, host), count in combos.items():
        windows_case |= artifact in _WINDOWS_ARTIFACTS
        channel = (full_channel(channel) or "").lower()
        key = _classify(artifact, channel)
        if key is None:
            unclaimed[artifact or "?"] += count
            continue
        entry = checklist[key]
        entry.events += count
        if host:
            entry.hosts.add(host)
    windows_case |= any(s.present for s in checklist.values())
    others = sorted(((name, n) for name, n in unclaimed.items()
                     if name not in ("EventLog", "EvtxECmd")),   # other channels: not a source
                    key=lambda kv: (-kv[1], kv[0]))
    return Coverage(windows=list(checklist.values()) if windows_case else [], others=others)
