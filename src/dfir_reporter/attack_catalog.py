"""MITRE ATT&CK tactic/technique catalog (free core, no matplotlib)."""
from __future__ import annotations

#: Ordered ATT&CK tactics (kill-chain order) with (key, Turkish, English) names.
TACTICS: list[tuple[str, str, str]] = [
    ("reconnaissance", "Keşif (Ön Hazırlık)", "Reconnaissance"),
    ("initial_access", "İlk Erişim", "Initial Access"),
    ("execution", "Yürütme", "Execution"),
    ("persistence", "Kalıcılık", "Persistence"),
    ("privilege_escalation", "Ayrıcalık Yükseltme", "Privilege Escalation"),
    ("defense_evasion", "Savunmadan Kaçınma", "Defense Evasion"),
    ("credential_access", "Kimlik Bilgisi Erişimi", "Credential Access"),
    ("discovery", "Keşif", "Discovery"),
    ("lateral_movement", "Yanal Hareket", "Lateral Movement"),
    ("collection", "Toplama", "Collection"),
    ("command_and_control", "Komuta-Kontrol", "Command & Control"),
    ("exfiltration", "Sızdırma", "Exfiltration"),
    ("impact", "Etki", "Impact"),
    # ATT&CK for ICS (OT / SCADA networks); shown only when observed.
    ("ics_impair_process_control", "ICS: Süreç Kontrolünü Bozma", "ICS: Impair Process Control"),
    ("ics_inhibit_response", "ICS: Müdahaleyi Engelleme", "ICS: Inhibit Response Function"),
]


_TACTIC_NAME = {key: {"tr": tr, "en": en} for key, tr, en in TACTICS}


def _tactic_name(key: str, lang: str) -> str:
    return _TACTIC_NAME.get(key, {}).get(lang) or _TACTIC_NAME.get(key, {}).get("tr", key)


#: Catalog of techniques the detection rules can emit:
#: technique id -> (tactic key, English name, {"tr","en"} description).
TECHNIQUES: dict[str, tuple[str, str, dict[str, str]]] = {
    "T1078": ("initial_access", "Valid Accounts", {
        "tr": "Geçerli hesapların olağan dışı kullanımı (ör. mesai dışı oturum açma).",
        "en": "Use of valid accounts in an unusual way (e.g. logon outside working hours)."}),
    "T1110": ("credential_access", "Brute Force", {
        "tr": "Parola deneme (kaba kuvvet) ile hesap ele geçirme.",
        "en": "Compromising an account by password guessing (brute force)."}),
    "T1110.003": ("credential_access", "Password Spraying", {
        "tr": "Tek kaynaktan çok sayıda hesaba az sayıda ortak parola denemesi.",
        "en": "Trying a few common passwords against many accounts from one source."}),
    "T1114.003": ("collection", "Email Forwarding Rule", {
        "tr": "E-postaları saldırgan adresine ileten kural veya yönlendirme.",
        "en": "A rule or setting that forwards mail to an attacker-controlled address."}),
    "T1564.008": ("defense_evasion", "Email Hiding Rules", {
        "tr": "Postaları silerek/taşıyarak kurbandan gizleyen gelen kutusu kuralı.",
        "en": "Inbox rules that delete or move mail to hide it from the victim."}),
    "T1528": ("credential_access", "Steal Application Access Token", {
        "tr": "Kötü amaçlı OAuth uygulamasına izin verdirerek erişim belirteci elde etme.",
        "en": "Obtaining access tokens by getting consent for a malicious OAuth app."}),
    "T1556.006": ("persistence", "Multi-Factor Authentication", {
        "tr": "Hesaba saldırganın MFA yöntemini ekleyerek kalıcılık sağlama.",
        "en": "Registering an attacker-controlled MFA method on an account for persistence."}),
    "T1078.004": ("initial_access", "Cloud Accounts", {
        "tr": "Bulut kimlik hesaplarının (Entra ID) yetkisiz kullanımı.",
        "en": "Unauthorized use of cloud identity (Entra ID) accounts."}),
    "T1621": ("credential_access", "Multi-Factor Authentication Request Generation", {
        "tr": "Kullanıcıyı onaylamaya zorlamak için art arda MFA isteği gönderme.",
        "en": "Spamming MFA prompts to push the user into approving one."}),
    "T1133": ("initial_access", "External Remote Services", {
        "tr": "VPN gibi dışa açık uzaktan erişim servisleri üzerinden giriş.",
        "en": "Access through internet-facing remote services such as VPN."}),
    "T1190": ("initial_access", "Exploit Public-Facing Application", {
        "tr": "İnternete açık uygulamadaki zafiyetin istismarı.",
        "en": "Exploiting a vulnerability in an internet-facing application."}),
    "T1595": ("reconnaissance", "Active Scanning", {
        "tr": "Otomatik araçlarla hedef sistemleri tarama.",
        "en": "Scanning targets with automated tools."}),
    "T1021.004": ("lateral_movement", "SSH", {
        "tr": "SSH ile uzak sisteme giriş.",
        "en": "Logging on to a remote system over SSH."}),
    "T1136.001": ("persistence", "Local Account", {
        "tr": "Kalıcılık için yerel hesap oluşturma.",
        "en": "Creating a local account for persistence."}),
    "T1505.003": ("persistence", "Web Shell", {
        "tr": "Web sunucusuna komut çalıştıran betik (web shell) yerleştirme.",
        "en": "Planting a script on a web server that runs commands (web shell)."}),
    "T1562.007": ("defense_evasion", "Disable or Modify Cloud Firewall", {
        "tr": "Bulut güvenlik grubu/ağ kuralını gevşetme.",
        "en": "Loosening a cloud security group / network rule."}),
    "T1562.008": ("defense_evasion", "Disable or Modify Cloud Logs", {
        "tr": "Bulut denetim kayıtlarını kapatma veya silme.",
        "en": "Disabling or deleting cloud audit logging."}),
    "T1098.001": ("persistence", "Additional Cloud Credentials", {
        "tr": "Bulut hesabına ek erişim anahtarı/parola ekleme.",
        "en": "Adding access keys or a password to a cloud identity."}),
    "T1098.003": ("persistence", "Additional Cloud Roles", {
        "tr": "Bulut kimliğine ek rol/yetki atama.",
        "en": "Assigning additional roles or permissions to a cloud identity."}),
    "T1651": ("execution", "Cloud Administration Command", {
        "tr": "Bulut yönetim düzleminden sanal makinede komut çalıştırma.",
        "en": "Running commands on a VM through the cloud control plane."}),
    "T1490": ("impact", "Inhibit System Recovery", {
        "tr": "Gölge kopya ve yedekleri silerek kurtarmayı engelleme.",
        "en": "Deleting shadow copies and backups to prevent recovery."}),
    "T1486": ("impact", "Data Encrypted for Impact", {
        "tr": "Verileri şifreleyerek erişilemez hale getirme (fidye yazılımı).",
        "en": "Encrypting data to make it unavailable (ransomware)."}),
    "T1003": ("credential_access", "OS Credential Dumping", {
        "tr": "İşletim sisteminden kimlik bilgisi dökme.",
        "en": "Dumping credentials from the operating system."}),
    "T1003.001": ("credential_access", "LSASS Memory", {
        "tr": "LSASS belleğinden kimlik bilgisi dökme.",
        "en": "Dumping credentials from LSASS memory."}),
    "T1505.001": ("persistence", "SQL Stored Procedures", {
        "tr": "Veritabanında komut çalıştıran özellik/prosedürleri kötüye kullanma (xp_cmdshell).",
        "en": "Abusing database features/procedures that run commands (xp_cmdshell)."}),
    "T1567.002": ("exfiltration", "Exfiltration to Cloud Storage", {
        "tr": "Verileri bulut depolama / dosya paylaşım servislerine çıkarma.",
        "en": "Exfiltrating data to cloud storage / file-sharing services."}),
    "T1547.001": ("persistence", "Registry Run Keys / Startup Folder", {
        "tr": "Kayıt defteri Run anahtarlarıyla oturum açılışında otomatik çalıştırma.",
        "en": "Automatic execution at logon through registry Run keys."}),
    "T1547.004": ("persistence", "Winlogon Helper DLL", {
        "tr": "Winlogon Shell / Userinit değerlerini değiştirerek kalıcılık.",
        "en": "Persistence by changing the Winlogon Shell / Userinit values."}),
    "T1546.012": ("privilege_escalation", "Image File Execution Options Injection", {
        "tr": "IFEO hata ayıklayıcı veya SilentProcessExit ile program başlatılışını ele geçirme.",
        "en": "Hijacking program start through an IFEO debugger or SilentProcessExit."}),
    "T1546.008": ("privilege_escalation", "Accessibility Features", {
        "tr": "Giriş ekranındaki erişilebilirlik programlarını (sethc, utilman) arka kapıya çevirme.",
        "en": "Turning logon-screen accessibility programs (sethc, utilman) into a backdoor."}),
    "T1546.010": ("privilege_escalation", "AppInit DLLs", {
        "tr": "AppInit_DLLs ile her sürece DLL yükletme.",
        "en": "Loading a DLL into every process through AppInit_DLLs."}),
    "T1562.001": ("defense_evasion", "Disable or Modify Tools", {
        "tr": "Antivirüs/EDR'yi kapatma veya klasörleri taramadan dışlama.",
        "en": "Switching off antivirus / EDR or excluding folders from scanning."}),
    "T1548.002": ("privilege_escalation", "Bypass User Account Control", {
        "tr": "Kullanıcı Hesabı Denetimi'ni (UAC) devre dışı bırakma.",
        "en": "Disabling User Account Control (UAC)."}),
    "T1112": ("defense_evasion", "Modify Registry", {
        "tr": "Güvenliği zayıflatan kayıt defteri değişikliği (ör. WDigest açık parola).",
        "en": "Registry change that weakens security (e.g. WDigest clear-text passwords)."}),
    "T1021": ("lateral_movement", "Remote Services", {
        "tr": "Uzak oturum / paylaşım üzerinden sistemden sisteme geçiş.",
        "en": "Moving from system to system through remote logons / shares."}),
    "T1021.002": ("lateral_movement", "SMB/Windows Admin Shares", {
        "tr": "Yönetim paylaşımları üzerinden yerel hesaplarla uzaktan erişim.",
        "en": "Remote access with local accounts over admin shares."}),
    "T1566.001": ("initial_access", "Spearphishing Attachment", {
        "tr": "Zararlı ek / makrolu belge ile ilk erişim (Ofis uygulaması kabuk başlatır).",
        "en": "Initial access through a malicious attachment / macro document."}),
    "T1204.002": ("execution", "Malicious File", {
        "tr": "Kullanıcının zararlı dosyayı açmasıyla kod çalışması.",
        "en": "Code runs when the user opens a malicious file."}),
    "T1003.002": ("credential_access", "Security Account Manager", {
        "tr": "SAM / SECURITY kayıt kovanlarından parola özetlerinin alınması.",
        "en": "Extracting password hashes from the SAM / SECURITY hives."}),
    "T1003.003": ("credential_access", "NTDS", {
        "tr": "Etki alanı veritabanının (NTDS.dit) kopyalanması.",
        "en": "Copying the domain database (NTDS.dit)."}),
    "T1105": ("command_and_control", "Ingress Tool Transfer", {
        "tr": "Yerleşik araçlarla saldırı aracı / zararlı indirme.",
        "en": "Downloading tools or malware with built-in utilities."}),
    "T1218": ("defense_evasion", "System Binary Proxy Execution", {
        "tr": "İmzalı Windows ikilileriyle (mshta, regsvr32, rundll32) kod çalıştırma.",
        "en": "Running code through signed Windows binaries (mshta, regsvr32, rundll32)."}),
    "T1047": ("execution", "Windows Management Instrumentation", {
        "tr": "WMI ile uzak sistemde süreç başlatma.",
        "en": "Starting processes on a remote system through WMI."}),
    "T1569.002": ("execution", "Service Execution", {
        "tr": "PsExec / uzak servis oluşturarak komut çalıştırma.",
        "en": "Running commands by creating a (remote) service, e.g. PsExec."}),
    "T1021.006": ("lateral_movement", "Windows Remote Management", {
        "tr": "WinRM / PowerShell Remoting ile uzak komut.",
        "en": "Remote commands over WinRM / PowerShell Remoting."}),
    "T1087": ("discovery", "Account Discovery", {
        "tr": "Hesapların, grupların ve ağın komutlarla keşfi.",
        "en": "Discovering accounts, groups and the network with commands."}),
    "T1558.003": ("credential_access", "Kerberoasting", {
        "tr": "Servis hesaplarının Kerberos biletlerini çevrimdışı kırmak için alma (Rubeus).",
        "en": "Requesting service tickets to crack service-account passwords offline (Rubeus)."}),
    "T1087.002": ("discovery", "Domain Account Discovery", {
        "tr": "Etki alanı hesaplarının ve ilişkilerin keşfi (AdFind, SharpHound).",
        "en": "Discovering domain accounts and relationships (AdFind, SharpHound)."}),
    "T1555": ("credential_access", "Credentials from Password Stores", {
        "tr": "Tarayıcı ve uygulamalarda kayıtlı parolaların çalınması (LaZagne).",
        "en": "Stealing passwords saved in browsers and applications (LaZagne)."}),
    "T1071.001": ("command_and_control", "Web Protocols", {
        "tr": "HTTP(S) üzerinden komuta-kontrol (ör. Cobalt Strike beacon).",
        "en": "Command and control over HTTP(S) (e.g. a Cobalt Strike beacon)."}),
    "T1082": ("discovery", "System Information Discovery", {
        "tr": "Sistem ve yetki bilgilerinin toplanması (Seatbelt, winPEAS).",
        "en": "Collecting system and privilege information (Seatbelt, winPEAS)."}),
    "T1219": ("command_and_control", "Remote Access Software", {
        "tr": "Uzaktan erişim yazılımıyla (AnyDesk, ScreenConnect…) kalıcı erişim.",
        "en": "Persistent access through remote-access software (AnyDesk, ScreenConnect …)."}),
    "T1070.004": ("defense_evasion", "File Deletion", {
        "tr": "İz gizlemek için dosyaların toplu silinmesi.",
        "en": "Deleting files in bulk to hide traces."}),
    "T1560.001": ("collection", "Archive via Utility", {
        "tr": "Verilerin sızdırma öncesi arşivlenmesi (zip/7z/rar).",
        "en": "Archiving data before exfiltration (zip / 7z / rar)."}),
    "T1003.006": ("credential_access", "DCSync", {
        "tr": "Etki alanı denetleyicisi gibi davranarak tüm parola özetlerini çoğaltma.",
        "en": "Posing as a domain controller to replicate every password hash."}),
    "T1562.002": ("defense_evasion", "Disable Windows Event Logging", {
        "tr": "Denetim ilkesini değiştirerek olay kaydını kapatma.",
        "en": "Switching off event logging by changing the audit policy."}),
    "T1048": ("exfiltration", "Exfiltration Over Alternative Protocol", {
        "tr": "Verileri ağ üzerinden dış bir adrese büyük hacimde aktarma.",
        "en": "Moving large volumes of data to an external address over the network."}),
    "T1071.004": ("command_and_control", "Application Layer Protocol: DNS", {
        "tr": "DNS sorgularına gömülü veri ile komuta-kontrol / veri kaçırma.",
        "en": "Command and control / exfiltration with data embedded in DNS queries."}),
    "T1046": ("discovery", "Network Service Discovery", {
        "tr": "Ağdaki servis ve portların taranması.",
        "en": "Scanning the network for services and open ports."}),
    "T0855": ("ics_impair_process_control", "Unauthorized Command Message", {
        "tr": "Saha cihazlarına (PLC/RTU) yetkisiz kumanda komutu gönderme.",
        "en": "Sending unauthorised control commands to field devices (PLC/RTU)."}),
    "T0836": ("ics_impair_process_control", "Modify Parameter", {
        "tr": "Saha cihazlarındaki ayar noktası / parametre değerlerini değiştirme.",
        "en": "Changing set points / parameters on field devices."}),
    "T0816": ("ics_inhibit_response", "Device Restart/Shutdown", {
        "tr": "Saha cihazını yeniden başlatma veya uygulamasını durdurma.",
        "en": "Restarting a field device or stopping its application."}),
    "T1572": ("command_and_control", "Protocol Tunneling", {
        "tr": "Tünel servisleriyle iç sistemlere dışarıdan erişim ve komuta-kontrol.",
        "en": "Using tunnelling services for remote access and command and control."}),
    "T1059.001": ("execution", "PowerShell", {
        "tr": "PowerShell ile kötü amaçlı komut/betik çalıştırma.",
        "en": "Executing malicious commands/scripts via PowerShell."}),
    "T1204": ("execution", "User Execution", {
        "tr": "Şüpheli konumdan program yürütme (Prefetch/Amcache ile doğrulanan "
              "çalıştırma kanıtı).",
        "en": "Program execution from a suspicious location (execution evidence "
              "corroborated by Prefetch/Amcache)."}),
    "T1053.005": ("persistence", "Scheduled Task", {
        "tr": "Zamanlanmış görev ile kalıcılık/yürütme.",
        "en": "Persistence/execution via a scheduled task."}),
    "T1543.003": ("persistence", "Windows Service", {
        "tr": "Kalıcılık için Windows servisi oluşturma.",
        "en": "Creating a Windows service for persistence."}),
    "T1136": ("persistence", "Create Account", {
        "tr": "Yeni kullanıcı hesabı oluşturma.",
        "en": "Creating a new user account."}),
    "T1098": ("persistence", "Account Manipulation", {
        "tr": "Hesap/ayrıcalıklı grup üyeliği değiştirme.",
        "en": "Modifying account / privileged group membership."}),
    "T1070.001": ("defense_evasion", "Clear Windows Event Logs", {
        "tr": "Windows olay günlüklerini temizleme (iz gizleme).",
        "en": "Clearing Windows event logs (covering tracks)."}),
    "T1070.006": ("defense_evasion", "Timestomp", {
        "tr": "Dosya zaman damgalarını değiştirerek gizleme.",
        "en": "Hiding by altering file timestamps."}),
    "T1036.005": ("defense_evasion", "Match Legitimate Name/Location", {
        "tr": "Meşru ad/konum taklidi (masquerading).",
        "en": "Masquerading via a legitimate name/location."}),
    "T1036.007": ("defense_evasion", "Double File Extension", {
        "tr": "Çift dosya uzantısı ile gerçek türü gizleme.",
        "en": "Hiding the real file type with a double extension."}),
    "T1564.004": ("defense_evasion", "NTFS Alternate Data Streams", {
        "tr": "Alternatif veri akışlarında (ADS) veri gizleme.",
        "en": "Hiding data in NTFS alternate data streams (ADS)."}),
    "T1021.001": ("lateral_movement", "Remote Desktop Protocol", {
        "tr": "RDP ile uzak sisteme yanal hareket.",
        "en": "Lateral movement to a remote system via RDP."}),
    "T1068": ("privilege_escalation", "Exploitation for Privilege Escalation", {
        "tr": "Bir açığı istismar ederek daha yüksek yetki elde etme.",
        "en": "Exploiting a vulnerability to gain higher privileges."}),
    "T1134": ("privilege_escalation", "Access Token Manipulation", {
        "tr": "Erişim belirteçlerini ya da hassas kullanıcı haklarını kötüye kullanarak yetki yükseltme.",
        "en": "Abusing access tokens or sensitive user rights to raise privileges."}),
    "T1134.001": ("privilege_escalation", "Token Impersonation/Theft", {
        "tr": "Başka bir sürecin (ör. SYSTEM) belirtecini taklit etme ya da çalma.",
        "en": "Impersonating or stealing another process's token (e.g. SYSTEM)."}),
    "T1134.005": ("privilege_escalation", "SID-History Injection", {
        "tr": "Hesaba SID History ekleyerek başka bir hesabın yetkilerini kazanma.",
        "en": "Adding SID History to an account to gain another account's rights."}),
    "T1546.003": ("privilege_escalation", "WMI Event Subscription", {
        "tr": "Kalıcı WMI olay aboneliğiyle olay tetiklendiğinde kod çalıştırma.",
        "en": "Running code when an event fires through a permanent WMI subscription."}),
    "T1546.007": ("privilege_escalation", "Netsh Helper DLL", {
        "tr": "netsh'e yardımcı DLL kaydederek kod çalıştırma.",
        "en": "Running code by registering a netsh helper DLL."}),
    "T1546.015": ("privilege_escalation", "Component Object Model Hijacking", {
        "tr": "COM sınıfı kaydını değiştirerek meşru programlara kod yükletme.",
        "en": "Changing a COM class registration so legitimate programs load attacker code."}),
    "T1574.002": ("defense_evasion", "DLL Side-Loading", {
        "tr": "Güvenilir bir programın yanına konan DLL'in onun adına yüklenmesi.",
        "en": "A DLL planted next to a trusted program and loaded under its name."}),
    "T1055": ("defense_evasion", "Process Injection", {
        "tr": "Başka bir sürecin belleğinde kod çalıştırma.",
        "en": "Running code inside another process's memory."}),
    "T1547.005": ("persistence", "Security Support Provider", {
        "tr": "LSA paket listesine DLL ekleyerek her açılışta LSASS'a yükletme.",
        "en": "Adding a DLL to the LSA package lists so LSASS loads it at every boot."}),
    "T1547.008": ("persistence", "LSASS Driver", {
        "tr": "LSASS'ın yüklediği bir eklenti (ör. NTDS uzantısı) ile kalıcılık.",
        "en": "Persistence through an extension LSASS loads (e.g. an NTDS extension)."}),
    "T1136.002": ("persistence", "Create Domain Account", {
        "tr": "Etki alanında yeni hesap oluşturma.",
        "en": "Creating a new domain account."}),
    "T1564.002": ("defense_evasion", "Hidden Users", {
        "tr": "Hesabı listelerde görünmeyecek şekilde adlandırma ya da gizleme.",
        "en": "Naming or hiding an account so it does not show in listings."}),
    "T1484.002": ("privilege_escalation", "Domain or Tenant Trust Modification", {
        "tr": "Etki alanı / orman güveni ekleme ya da değiştirme.",
        "en": "Adding or changing a domain / forest trust."}),
    "T1207": ("defense_evasion", "Rogue Domain Controller", {
        "tr": "Sahte bir etki alanı denetleyicisi kaydedip dizine değişiklik itme (DCShadow).",
        "en": "Registering a rogue domain controller to push directory changes (DCShadow)."}),
    "T1222.001": ("defense_evasion", "Windows File and Directory Permissions Modification", {
        "tr": "Nesne izinlerini (ACL) değiştirerek erişim kazanma.",
        "en": "Changing object permissions (ACLs) to gain access."}),
    "T1558.004": ("credential_access", "AS-REP Roasting", {
        "tr": "Ön kimlik doğrulaması kapalı hesapların parola özetini çevrimdışı kırma.",
        "en": "Cracking offline the hashes of accounts without Kerberos pre-authentication."}),
    "T1553.003": ("defense_evasion", "SIP and Trust Provider Hijacking", {
        "tr": "İmza doğrulama (SIP) sağlayıcısını değiştirerek imzasız kodu geçerli gösterme.",
        "en": "Hijacking a signature (SIP) provider so unsigned code verifies."}),
    "T1553.006": ("defense_evasion", "Code Signing Policy Modification", {
        "tr": "Test imzalama / hata ayıklama ile sürücü imza zorunluluğunu gevşetme.",
        "en": "Relaxing driver signature enforcement with test signing / debugging."}),
    "T1562.004": ("defense_evasion", "Disable or Modify System Firewall", {
        "tr": "Güvenlik duvarını kapatma ya da kurallarını gevşetme.",
        "en": "Turning off the firewall or loosening its rules."}),
    "T1027": ("defense_evasion", "Obfuscated Files or Information", {
        "tr": "Komut ya da dosya içeriğini gizleyerek incelemeyi zorlaştırma.",
        "en": "Hiding command or file content to make analysis harder."}),
    "T1218.002": ("defense_evasion", "Control Panel", {
        "tr": "Denetim Masası öğesi (.cpl) üzerinden kod çalıştırma.",
        "en": "Running code through a Control Panel item (.cpl)."}),
    "T1218.011": ("defense_evasion", "Rundll32", {
        "tr": "rundll32.exe ile bir DLL'i imzalı Windows aracı üzerinden çalıştırma.",
        "en": "Running a DLL through the signed rundll32.exe binary."}),
    "T1135": ("discovery", "Network Share Discovery", {
        "tr": "Ağdaki paylaşılan klasörleri listeleme.",
        "en": "Listing shared folders on the network."}),
    "T1201": ("discovery", "Password Policy Discovery", {
        "tr": "Parola ilkesini (uzunluk, kilitleme eşiği) öğrenme.",
        "en": "Learning the password policy (length, lockout threshold)."}),
    "T1016": ("discovery", "System Network Configuration Discovery", {
        "tr": "Ağ, güvenlik duvarı ve denetim ayarlarını öğrenme.",
        "en": "Learning network, firewall and audit settings."}),
    "T1033": ("discovery", "System Owner/User Discovery", {
        "tr": "Oturumdaki kullanıcıyı, gruplarını ve yetkilerini öğrenme.",
        "en": "Learning the logged-on user, its groups and privileges."}),
    "T1571": ("command_and_control", "Non-Standard Port", {
        "tr": "Komuta-kontrol trafiği için alışılmadık bir port kullanma.",
        "en": "Using an unusual port for command-and-control traffic."}),
    "T1039": ("collection", "Data from Network Shared Drive", {
        "tr": "Ağ paylaşımlarından veri toplama.",
        "en": "Collecting data from network shares."}),
    "T1006": ("defense_evasion", "Direct Volume Access", {
        "tr": "Dosya sistemi denetimlerini atlayıp birime / anlık görüntüye doğrudan erişme.",
        "en": "Bypassing file-system controls by reading a volume / snapshot directly."}),
    "T1564": ("defense_evasion", "Hide Artifacts", {
        "tr": "Dosya, süreç ya da hesapları gözden saklama.",
        "en": "Hiding files, processes or accounts from view."}),
    "T1218.003": ("defense_evasion", "CMSTP", {
        "tr": "cmstp.exe ile bir profil dosyası üzerinden kod çalıştırma.",
        "en": "Running code through a profile file with cmstp.exe."}),
    "T1059": ("execution", "Command and Scripting Interpreter", {
        "tr": "Komut ya da betik yorumlayıcısıyla kod çalıştırma.",
        "en": "Running code with a command or script interpreter."}),
    "T1563.002": ("lateral_movement", "RDP Hijacking", {
        "tr": "Başka bir kullanıcının RDP oturumunu devralma.",
        "en": "Taking over another user's RDP session."}),
    "T1053.002": ("execution", "At", {
        "tr": "'at' komutuyla zamanlanmış görev çalıştırma.",
        "en": "Running a scheduled job with the 'at' command."}),
    "T1040": ("credential_access", "Network Sniffing", {
        "tr": "Ağ trafiğini yakalayarak kimlik bilgisi ya da veri toplama.",
        "en": "Capturing network traffic to collect credentials or data."}),
    "T1021.003": ("lateral_movement", "Distributed Component Object Model", {
        "tr": "DCOM nesneleriyle uzak sistemde komut çalıştırma.",
        "en": "Running commands on a remote system through DCOM objects."}),
    "T1197": ("persistence", "BITS Jobs", {
        "tr": "BITS işleriyle dosya indirme ya da kalıcılık.",
        "en": "Downloading files or persisting with BITS jobs."}),
    "T1069": ("discovery", "Permission Groups Discovery", {
        "tr": "Grup ve üyeliklerini listeleme.",
        "en": "Listing groups and their members."}),
    "T1482": ("discovery", "Domain Trust Discovery", {
        "tr": "Etki alanı / orman güvenlerini listeleme.",
        "en": "Listing domain / forest trusts."}),
    "T1090": ("command_and_control", "Proxy", {
        "tr": "Trafiği bir ara sistem ya da port yönlendirmesi üzerinden geçirme.",
        "en": "Relaying traffic through an intermediate host or a port forward."}),
    "T1203": ("execution", "Exploitation for Client Execution", {
        "tr": "Tarayıcı ya da istemci uygulamasındaki açığı istismar ederek kod çalıştırma.",
        "en": "Running code by exploiting a browser or client application."}),
    "T1202": ("defense_evasion", "Indirect Command Execution", {
        "tr": "Komutu pcalua, forfiles, ftp gibi bir aracı program üzerinden dolaylı çalıştırma.",
        "en": "Running a command indirectly through a helper program such as pcalua, forfiles or ftp."}),
    "T1220": ("defense_evasion", "XSL Script Processing", {
        "tr": "XSL dosyasına gömülü betiği wmic / msxsl ile çalıştırma.",
        "en": "Running script embedded in an XSL file through wmic / msxsl."}),
    "T1059.005": ("execution", "Visual Basic", {
        "tr": "VBScript ile komut çalıştırma.",
        "en": "Running commands with VBScript."}),
    "T1059.007": ("execution", "JavaScript", {
        "tr": "JScript / JavaScript ile komut çalıştırma.",
        "en": "Running commands with JScript / JavaScript."}),
    "T1564.001": ("defense_evasion", "Hidden Files and Directories", {
        "tr": "Dosya ya da klasörü gizli özniteliğiyle saklama.",
        "en": "Hiding a file or folder with the hidden attribute."}),
    "T1649": ("credential_access", "Steal or Forge Authentication Certificates", {
        "tr": "Sertifika hizmetlerini kötüye kullanarak başka bir kimlik adına sertifika alma.",
        "en": "Abusing certificate services to obtain a certificate in another identity's name."}),
    "T1003.008": ("credential_access", "/etc/passwd and /etc/shadow", {
        "tr": 'Linux parola özetlerinin (/etc/shadow) okunması.',
        "en": 'Reading the Linux password hashes (/etc/shadow).'}),
    "T1018": ("discovery", "Remote System Discovery", {
        "tr": 'Ağdaki diğer sistemlerin listelenmesi (ör. birçok bilgisayara bilet isteme).',
        "en": 'Listing other systems on the network (e.g. tickets requested for many computers).'}),
    "T1021.005": ("lateral_movement", "VNC", {
        "tr": 'VNC / Ekran Paylaşımı ile uzaktan oturum.',
        "en": 'Remote session over VNC / Screen Sharing.'}),
    "T1036": ("defense_evasion", "Masquerading", {
        "tr": 'Zararlı bir şeyi meşru bir ad / konumla gizleme.',
        "en": 'Hiding something malicious behind a legitimate name or location.'}),
    "T1037.004": ("persistence", "RC Scripts", {
        "tr": 'Açılışta çalışan rc.local / başlangıç betiğine komut ekleme.',
        "en": 'Adding a command to rc.local or another boot script.'}),
    "T1053.003": ("persistence", "Cron", {
        "tr": 'Cron ile zamanlanmış komut (Linux / macOS kalıcılığı).',
        "en": 'A command scheduled with cron (Linux / macOS persistence).'}),
    "T1055.013": ("defense_evasion", "Process Doppelgänging", {
        "tr": 'Hiç diske yazılmayan bir NTFS işlemi içinden kod çalıştırma.',
        "en": 'Running code from an NTFS transaction that never reaches the disk.'}),
    "T1056.001": ("collection", "Keylogging", {
        "tr": 'Tuş vuruşlarını kaydetme.',
        "en": 'Recording keystrokes.'}),
    "T1059.004": ("execution", "Unix Shell", {
        "tr": 'Unix kabuğuyla komut çalıştırma (ör. ters kabuk).',
        "en": 'Running commands through a Unix shell (e.g. a reverse shell).'}),
    "T1069.001": ("discovery", "Local Groups", {
        "tr": 'Yerel grupların ve üyelerinin listelenmesi.',
        "en": 'Listing local groups and their members.'}),
    "T1069.002": ("discovery", "Domain Groups", {
        "tr": 'Etki alanı gruplarının ve üyelerinin listelenmesi.',
        "en": 'Listing domain groups and their members.'}),
    "T1070.002": ("defense_evasion", "Clear Linux or Mac System Logs", {
        "tr": 'Linux / macOS sistem günlüklerinin silinmesi veya boşaltılması.',
        "en": 'Deleting or emptying Linux / macOS system logs.'}),
    "T1070.003": ("defense_evasion", "Clear Command History", {
        "tr": 'Kabuk komut geçmişinin silinmesi veya kapatılması.',
        "en": 'Deleting or switching off the shell command history.'}),
    "T1078.001": ("initial_access", "Default Accounts", {
        "tr": 'Yerleşik / varsayılan hesapların (ör. Guest) kullanılması.',
        "en": 'Use of built-in / default accounts (e.g. Guest).'}),
    "T1078.002": ("initial_access", "Domain Accounts", {
        "tr": 'Etki alanı hesaplarının kötüye kullanılması.',
        "en": 'Misuse of domain accounts.'}),
    "T1078.003": ("initial_access", "Local Accounts", {
        "tr": 'Yerel hesapların kötüye kullanılması.',
        "en": 'Misuse of local accounts.'}),
    "T1087.001": ("discovery", "Local Account", {
        "tr": 'Yerel hesapların listelenmesi.',
        "en": 'Listing local accounts.'}),
    "T1098.004": ("persistence", "SSH Authorized Keys", {
        "tr": 'authorized_keys dosyasına SSH anahtarı ekleme.',
        "en": 'Adding an SSH key to an authorized_keys file.'}),
    "T1113": ("collection", "Screen Capture", {
        "tr": 'Ekran görüntüsü alma.',
        "en": 'Capturing the screen.'}),
    "T1114.001": ("collection", "Local Email Collection", {
        "tr": 'Yerel posta dosyalarının (.pst / .ost) toplanması.',
        "en": 'Collecting local mailbox files (.pst / .ost).'}),
    "T1115": ("collection", "Clipboard Data", {
        "tr": 'Pano içeriğinin okunması.',
        "en": 'Reading the clipboard.'}),
    "T1140": ("defense_evasion", "Deobfuscate/Decode Files or Information", {
        "tr": 'Kodlanmış / gizlenmiş içeriği çözüp çalıştırma.',
        "en": 'Decoding obfuscated content to run it.'}),
    "T1189": ("initial_access", "Drive-by Compromise", {
        "tr": 'Ziyaret edilen sayfa ya da indirilen içerik üzerinden ilk erişim.',
        "en": 'Initial access through a visited page or downloaded content.'}),
    "T1484": ("privilege_escalation", "Domain or Tenant Policy Modification", {
        "tr": 'Etki alanı ilkesinin (parola / kilitleme, GPO) değiştirilmesi.',
        "en": 'Changing domain policy (password / lockout policy, GPO).'}),
    "T1496": ("impact", "Resource Hijacking", {
        "tr": 'Sistem kaynaklarının kripto para madenciliği için kullanılması.',
        "en": 'Using system resources for crypto-currency mining.'}),
    "T1546.004": ("persistence", "Unix Shell Configuration Modification", {
        "tr": '.bashrc / profile gibi kabuk başlangıç dosyalarına komut ekleme.',
        "en": 'Adding commands to shell start-up files such as .bashrc / profile.'}),
    "T1546.011": ("persistence", "Application Shimming", {
        "tr": 'Uygulama uyumluluk katmanı (shim) ile kod yükleme.',
        "en": 'Loading code through an application compatibility shim.'}),
    "T1547": ("persistence", "Boot or Logon Autostart Execution", {
        "tr": 'Açılışta / oturumda otomatik çalışma (ör. Winsock LSP, IEAK).',
        "en": 'Running automatically at boot or logon (e.g. Winsock LSP, IEAK).'}),
    "T1548.001": ("privilege_escalation", "Setuid and Setgid", {
        "tr": 'Dosyaya SUID / SGID izni vererek yetki yükseltme.',
        "en": 'Escalating privileges by giving a file the SUID / SGID permission.'}),
    "T1552.001": ("credential_access", "Credentials In Files", {
        "tr": 'Dosyalarda parola / anahtar arama.',
        "en": 'Searching files for passwords or keys.'}),
    "T1555.004": ("credential_access", "Windows Credential Manager", {
        "tr": "Windows Kimlik Bilgisi Yöneticisi'ndeki parolaların alınması.",
        "en": 'Taking the passwords stored in Windows Credential Manager.'}),
    "T1555.005": ("credential_access", "Password Managers", {
        "tr": 'Parola yöneticisinin belleğinden / kasasından parola alma.',
        "en": "Taking passwords from a password manager's memory or vault."}),
    "T1557": ("credential_access", "Adversary-in-the-Middle", {
        "tr": 'Ağ trafiğinin araya girilerek yönlendirilmesi (ör. DNS joker kaydı).',
        "en": 'Redirecting traffic through the attacker (e.g. a DNS wildcard record).'}),
    "T1558": ("credential_access", "Steal or Forge Kerberos Tickets", {
        "tr": 'Kerberos biletlerinin çalınması ya da sahtesinin üretilmesi.',
        "en": 'Stealing or forging Kerberos tickets.'}),
    "T1558.001": ("credential_access", "Golden Ticket", {
        "tr": 'krbtgt anahtarıyla sahte Kerberos bileti (golden ticket).',
        "en": 'A Kerberos ticket forged with the krbtgt key (golden ticket).'}),
    "T1562.012": ("defense_evasion", "Disable or Modify Linux Audit System", {
        "tr": 'Linux denetim sisteminin (auditd) durdurulması veya kurallarının silinmesi.',
        "en": 'Stopping the Linux audit system (auditd) or deleting its rules.'}),
    "T1565.001": ("impact", "Stored Data Manipulation", {
        "tr": 'Saklanan verinin değiştirilmesi (ör. hosts dosyası).',
        "en": 'Changing stored data (e.g. the hosts file).'}),
    "T1566.002": ("initial_access", "Spearphishing Link", {
        "tr": 'Bağlantı ile kimlik avı: indirilen zararlı dosya.',
        "en": 'Phishing through a link: a malicious file downloaded.'}),
    "T1574.006": ("persistence", "Dynamic Linker Hijacking", {
        "tr": '/etc/ld.so.preload ile her programa kütüphane yükleme.',
        "en": 'Loading a library into every program through /etc/ld.so.preload.'}),
}
