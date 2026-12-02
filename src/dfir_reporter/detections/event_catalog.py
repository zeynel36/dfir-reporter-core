"""Windows Event ID knowledge base.

Maps notable Windows Event IDs to a normalized event type, a default
human-readable description, and a baseline triage severity. Parsers call
:func:`lookup` to enrich raw event-log rows; any Event ID not in the catalog
falls back to a neutral ``"Other"`` / :attr:`Severity.INFO` entry.

Note: a handful of Event IDs are reused across providers/channels (for example
104 in the System channel is "log cleared"). This catalog keys on the Event ID
alone and encodes the most security-relevant meaning for each.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from ..models import Severity

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class EventInfo:
    """Catalog entry describing a single Windows Event ID.

    Attributes:
        event_type: Normalized, human-readable category for the event.
        description: Default Turkish description used when the row has no
            MapDescription.
        severity: Baseline triage severity for the event.
        description_en: English counterpart of ``description``. Falls back to the
            Turkish text when empty (so partially-translated catalogs degrade
            gracefully).
    """

    event_type: str
    description: str
    severity: Severity
    description_en: str = ""

    def describe(self, lang: str = "tr") -> str:
        """Localized default description for ``lang`` (``"tr"``/``"en"``)."""
        if lang == "en" and self.description_en:
            return self.description_en
        return self.description


#: Returned for any Event ID that is not present in :data:`EVENT_CATALOG`.
UNKNOWN_EVENT = EventInfo(
    event_type="Other",
    description="Tanınmayan olay",
    severity=Severity.INFO,
    description_en="Unrecognized event",
)


#: Knowledge base of notable Windows Event IDs.
EVENT_CATALOG: dict[int, EventInfo] = {
    104: EventInfo("Event Log Cleared", "Sistem olay günlüğü temizlendi", Severity.HIGH,
                   description_en="The system event log was cleared"),
    1102: EventInfo("Audit Log Cleared", "Güvenlik denetim günlüğü temizlendi", Severity.HIGH,
                    description_en="The security audit log was cleared"),
    1116: EventInfo("Malware Detected", "Microsoft Defender zararlı yazılım tespit etti", Severity.HIGH,
                    description_en="Microsoft Defender detected malware"),
    1117: EventInfo(
        "Malware Action Taken", "Microsoft Defender zararlıya karşı işlem aldı", Severity.HIGH,
        description_en="Microsoft Defender took action against malware"
    ),
    4104: EventInfo("PowerShell ScriptBlock", "PowerShell betik bloğu çalıştırıldı", Severity.LOW,
                    description_en="A PowerShell script block was executed"),
    4624: EventInfo("Logon", "Bir hesap başarıyla oturum açtı", Severity.LOW,
                    description_en="An account was successfully logged on"),
    4625: EventInfo("Failed Logon", "Bir hesap oturum açamadı", Severity.MEDIUM,
                    description_en="An account failed to log on"),
    4634: EventInfo("Logoff", "Bir hesap oturumu kapattı", Severity.INFO,
                    description_en="An account was logged off"),
    4647: EventInfo("Logoff", "Kullanıcı oturumu kapattı", Severity.INFO,
                    description_en="A user initiated logoff"),
    4672: EventInfo("Special Privileges", "Yeni oturuma özel ayrıcalıklar atandı", Severity.LOW,
                    description_en="Special privileges assigned to a new logon"),
    4688: EventInfo("Process Creation", "Yeni bir süreç oluşturuldu", Severity.LOW,
                    description_en="A new process was created"),
    4697: EventInfo("Service Installed", "Sisteme bir servis kuruldu", Severity.MEDIUM,
                    description_en="A service was installed on the system"),
    4698: EventInfo("Scheduled Task Created", "Bir zamanlanmış görev oluşturuldu", Severity.MEDIUM,
                    description_en="A scheduled task was created"),
    4719: EventInfo("Audit Policy Changed", "Sistem denetim politikası değiştirildi", Severity.MEDIUM,
                    description_en="The system audit policy was changed"),
    4720: EventInfo("Account Created", "Bir kullanıcı hesabı oluşturuldu", Severity.MEDIUM,
                    description_en="A user account was created"),
    4726: EventInfo("Account Deleted", "Bir kullanıcı hesabı silindi", Severity.MEDIUM,
                    description_en="A user account was deleted"),
    4728: EventInfo(
        "Added to Security Group",
        "Güvenlik grubuna üye eklendi (global)",
        Severity.MEDIUM,
        description_en="A member was added to a security group (global)",
    ),
    4732: EventInfo(
        "Added to Security Group",
        "Güvenlik grubuna üye eklendi (yerel)",
        Severity.MEDIUM,
        description_en="A member was added to a security group (local)",
    ),
    4738: EventInfo("Account Changed", "Bir kullanıcı hesabı değiştirildi", Severity.LOW,
                    description_en="A user account was changed"),
    4756: EventInfo(
        "Added to Security Group",
        "Güvenlik grubuna üye eklendi (evrensel)",
        Severity.MEDIUM,
        description_en="A member was added to a security group (universal)",
    ),
    7045: EventInfo("Service Installed", "Sisteme yeni bir servis kuruldu", Severity.MEDIUM,
                    description_en="A new service was installed on the system"),
    # Security-log events the newer rules rely on (named, low baseline severity:
    # a finding, not the event type, decides how much they matter).
    4616: EventInfo("System Time Changed", "Sistem saati değiştirildi", Severity.INFO,
                    description_en="The system time was changed"),
    4648: EventInfo("Explicit Credential Logon", "Açıkça belirtilen kimlik bilgileriyle oturum açıldı", Severity.INFO,
                    description_en="A logon was attempted using explicit credentials"),
    4656: EventInfo("Object Handle Requested", "Bir nesneye erişim tanıtıcısı istendi", Severity.INFO,
                    description_en="A handle to an object was requested"),
    4662: EventInfo("Directory Object Access", "Bir dizin nesnesi üzerinde işlem yapıldı", Severity.INFO,
                    description_en="An operation was performed on a directory object"),
    4663: EventInfo("Object Access", "Bir nesneye erişim girişiminde bulunuldu", Severity.INFO,
                    description_en="An attempt was made to access an object"),
    4699: EventInfo("Scheduled Task Deleted", "Zamanlanmış görev silindi", Severity.LOW,
                    description_en="A scheduled task was deleted"),
    4704: EventInfo("User Right Assigned", "Bir kullanıcı hakkı atandı", Severity.INFO,
                    description_en="A user right was assigned"),
    4706: EventInfo("Domain Trust Created", "Etki alanına yeni bir güven ilişkisi eklendi", Severity.LOW,
                    description_en="A new trust was created to a domain"),
    4742: EventInfo("Computer Account Changed", "Bir bilgisayar hesabı değiştirildi", Severity.INFO,
                    description_en="A computer account was changed"),
    4765: EventInfo("SID History Added", "Bir hesaba SID History eklendi", Severity.LOW,
                    description_en="SID History was added to an account"),
    4766: EventInfo("SID History Add Failed", "SID History ekleme girişimi başarısız oldu", Severity.LOW,
                    description_en="An attempt to add SID History to an account failed"),
    4768: EventInfo("Kerberos TGT Requested", "Kerberos bileti (TGT) istendi", Severity.INFO,
                    description_en="A Kerberos authentication ticket (TGT) was requested"),
    4769: EventInfo("Kerberos Service Ticket", "Kerberos servis bileti istendi", Severity.INFO,
                    description_en="A Kerberos service ticket was requested"),
    4771: EventInfo("Kerberos Pre-auth Failed", "Kerberos ön kimlik doğrulaması başarısız oldu", Severity.LOW,
                    description_en="Kerberos pre-authentication failed"),
    4776: EventInfo("NTLM Credential Validation", "Bir hesabın NTLM kimlik bilgileri doğrulandı", Severity.INFO,
                    description_en="The computer attempted to validate an account's NTLM credentials"),
    4781: EventInfo("Account Renamed", "Bir hesabın adı değiştirildi", Severity.LOW,
                    description_en="The name of an account was changed"),
    4794: EventInfo("DSRM Password Set", "Dizin hizmetleri kurtarma modu parolası ayarlandı", Severity.LOW,
                    description_en="An attempt was made to set the Directory Services Restore Mode password"),
    4886: EventInfo("Certificate Requested", "Sertifika hizmetleri bir sertifika isteği aldı", Severity.INFO,
                    description_en="Certificate Services received a certificate request"),
    4887: EventInfo("Certificate Issued", "Sertifika hizmetleri bir sertifika verdi", Severity.INFO,
                    description_en="Certificate Services approved a certificate request and issued a certificate"),
    5136: EventInfo("Directory Object Modified", "Bir dizin hizmeti nesnesi değiştirildi", Severity.INFO,
                    description_en="A directory service object was modified"),
    5137: EventInfo("Directory Object Created", "Bir dizin hizmeti nesnesi oluşturuldu", Severity.INFO,
                    description_en="A directory service object was created"),
    5140: EventInfo("Network Share Accessed", "Bir ağ paylaşımına erişildi", Severity.INFO,
                    description_en="A network share object was accessed"),
    5145: EventInfo("Share Object Access Check", "Bir ağ paylaşımı nesnesine erişim denetlendi", Severity.INFO,
                    description_en="A network share object was checked for access"),
}


#: Windows logon-type codes (used to enrich 4624/4625 descriptions).
LOGON_TYPES: dict[int, str] = {
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network cleartext",
    9: "new credentials",
    10: "remote interactive (RDP)",
    11: "cached interactive",
    12: "cached remote interactive",
    13: "cached unlock",
}


#: Sysmon event names, applied only to events of the Sysmon channel (see
#: :func:`lookup`).
SYSMON_CATALOG: dict[int, EventInfo] = {
    1: EventInfo("Sysmon Process Create", "Süreç oluşturuldu (Sysmon)", Severity.LOW,
                   description_en="Process created (Sysmon)"),
    3: EventInfo("Sysmon Network Connection", "Ağ bağlantısı (Sysmon)", Severity.INFO,
                   description_en="Network connection (Sysmon)"),
    7: EventInfo("Sysmon Image Loaded", "DLL / görüntü yüklendi (Sysmon)", Severity.INFO,
                   description_en="Image loaded (Sysmon)"),
    8: EventInfo("Sysmon Remote Thread", "Başka bir süreçte iş parçacığı başlatıldı (Sysmon)", Severity.LOW,
                   description_en="Remote thread created (Sysmon)"),
    10: EventInfo("Sysmon Process Access", "Bir sürecin belleğine erişildi (Sysmon)", Severity.INFO,
                   description_en="Process accessed (Sysmon)"),
    11: EventInfo("Sysmon File Created", "Dosya oluşturuldu (Sysmon)", Severity.INFO,
                   description_en="File created (Sysmon)"),
    12: EventInfo("Sysmon Registry Key", "Kayıt defteri anahtarı oluşturuldu / silindi (Sysmon)", Severity.INFO,
                   description_en="Registry key created or deleted (Sysmon)"),
    13: EventInfo("Sysmon Registry Value Set", "Kayıt defteri değeri yazıldı (Sysmon)", Severity.INFO,
                   description_en="Registry value set (Sysmon)"),
    17: EventInfo("Sysmon Pipe Created", "Adlandırılmış kanal oluşturuldu (Sysmon)", Severity.INFO,
                   description_en="Named pipe created (Sysmon)"),
    18: EventInfo("Sysmon Pipe Connected", "Adlandırılmış kanala bağlanıldı (Sysmon)", Severity.INFO,
                   description_en="Named pipe connected (Sysmon)"),
    22: EventInfo("Sysmon DNS Query", "DNS sorgusu (Sysmon)", Severity.INFO,
                   description_en="DNS query (Sysmon)"),
    23: EventInfo("Sysmon File Deleted", "Dosya silindi (Sysmon)", Severity.INFO,
                   description_en="File deleted (Sysmon)"),
}


#: EventID -> the Windows Event-Log channel(s) (lowercased) in which that ID
#: carries the meaning this catalog assigns it. Windows reuses low numeric IDs
#: across unrelated providers: 1102 is "security audit log cleared" ONLY in the
#: Security channel, while 1102 in e.g.
#: ``Microsoft-Windows-ShellCommon-StartLayoutPopulation/Operational`` is an
#: unrelated Start-menu event. An ID absent from this map is not channel-bound
#: (or carries no channel at all — MFT/Prefetch/Amcache artifacts).
#:
#: THE single source of truth for channel binding: the detection rules gate
#: matches with it (see ``detections.rules._channel_ok``) and the EVTX parser
#: refuses to apply an authoritative event name outside the right channel (see
#: ``parsers.evtx_parser``), so a rule and a rendered event description can never
#: disagree about what an EventID means.
EVENT_CHANNELS: dict[int, set[str]] = {
    # Security channel (Microsoft-Windows-Security-Auditing)
    4624: {"security"}, 4625: {"security"},
    4720: {"security"}, 4728: {"security"}, 4732: {"security"}, 4756: {"security"},
    4697: {"security"}, 4698: {"security"}, 4699: {"security"},
    1102: {"security"},
    # System channel (Service Control Manager / EventLog providers)
    7045: {"system"}, 104: {"system"},
    # Application-specific operational channels
    4104: {"microsoft-windows-powershell/operational"},
    1116: {"microsoft-windows-windows defender/operational"},
    1117: {"microsoft-windows-windows defender/operational"},
}


def channel_matches(event_id: int | None, channel: str | None) -> bool | None:
    """Does ``channel`` match the channel ``event_id`` is expected in?

    Returns:
        ``True`` when the ID is not channel-bound or the channel matches,
        ``False`` when the channel is present but WRONG (a reused ID in an
        unrelated provider), and ``None`` when the event carries no channel at
        all (so the ID cannot be trusted to mean what the catalog says).
    """
    allowed = EVENT_CHANNELS.get(event_id)
    if allowed is None:
        return True  # not channel-bound (e.g. an MFT/Prefetch source id)
    if not channel or not channel.strip():
        return None
    return channel.strip().lower() in allowed


def lookup(event_id: int | None, channel: str | None = None) -> EventInfo:
    """Return the catalog entry for ``event_id``, honoring its channel binding.

    Args:
        event_id: The Windows Event ID, or ``None`` if unknown/unparsed.
        channel: The event's Windows Event-Log channel, when known. When the ID
            is channel-bound and ``channel`` does not match (or is missing), the
            catalog's authoritative meaning does NOT apply and
            :data:`UNKNOWN_EVENT` is returned — so a report never names an
            unrelated operational-channel event "Security audit log cleared".
            Omitting ``channel`` keeps the legacy ID-only behavior.

    Returns:
        The matching :class:`EventInfo`, or :data:`UNKNOWN_EVENT` when the ID is
        ``None``, absent from the catalog, or not valid in ``channel``.
    """
    if event_id is None:
        return UNKNOWN_EVENT
    if channel is not None and "sysmon" in channel.lower():
        # Sysmon reuses low IDs (1, 3, 13 …) that mean something else in other
        # providers, so its names apply only inside its own channel.
        return SYSMON_CATALOG.get(event_id, UNKNOWN_EVENT)
    if channel is not None and channel_matches(event_id, channel) is not True:
        return UNKNOWN_EVENT
    return EVENT_CATALOG.get(event_id, UNKNOWN_EVENT)
