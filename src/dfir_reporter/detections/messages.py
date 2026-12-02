"""Bilingual message templates for detection findings (Turkish + English).

Detection rules and the benign classifier build their finding titles,
descriptions and recommendations from these templates so the report can be
produced in either language. The active language comes from
:attr:`DetectionConfig.lang`; use :func:`messages` to fetch the right set.

Each value is a ``str.format`` template; placeholders match the call sites in
``rules.py`` / ``benign.py``. Keep ``tr`` and ``en`` key sets identical.
"""

from __future__ import annotations

MESSAGES: dict[str, dict[str, str]] = {
    "tr": {
        "unknown_host": "bilinmeyen host",
        "unknown_account": "bilinmeyen hesap",
        "unknown_source": "bilinmeyen",
        # Brute force (T1110)
        "bf_success_title": "Olası başarılı brute-force: {account} (doğrulama gerekli)",
        "bf_success_title_unknown": "Olası başarılı brute-force: bilinmeyen hesap (doğrulama gerekli)",
        "bf_success_desc": (
            "'{host}' üzerinde {who} için {n} başarısız oturum açma (4625) {win} dk içinde "
            "gerçekleşti ve ardından AYNI uzak kaynak ve oturum türünden başarılı bir oturum "
            "açma (4624) görüldü. Bu, olası bir hesap ele geçirme göstergesidir; kesin sonuç "
            "için analist doğrulaması gerekir."
        ),
        "bf_success_reco": (
            "Host'u izole etmeyi değerlendirin, hesabın kimlik bilgilerini sıfırlayın ve "
            "başarılı oturum açma sonrasındaki tüm aktiviteyi inceleyin."
        ),
        "bf_attempt_title": "{account} hesabına yönelik brute force denemeleri",
        "bf_attempt_title_unknown": "Bilinmeyen hesaba yönelik brute force denemeleri",
        "bf_attempt_desc": (
            "'{host}' üzerinde {who} için {n} başarısız oturum açma (4625) {win} dk içinde "
            "gerçekleşti (aynı bağlamda başarılı giriş gözlenmedi)."
        ),
        "bf_attempt_reco": (
            "Denemelerin kaynağını inceleyin; hesap kilitleme politikasını uygulayın ve kaynak "
            "dışarıdaysa adresi engelleyin."
        ),
        # Local / non-remote authentication failures (UAC/batch/service; NOT remote compromise)
        "bf_local_title": "{account} için yerel kimlik doğrulama başarısızlıkları",
        "bf_local_title_unknown": "Yerel kimlik doğrulama başarısızlıkları",
        "bf_local_desc": (
            "'{host}' üzerinde {who} için {n} başarısız oturum açma ardından YEREL bir kaynaktan "
            "(loopback/konsol/servis) başarılı oturum açma görüldü. Bu, uzaktan hesap ele "
            "geçirme DEĞİL; büyük olasılıkla yerel UAC/oturum davranışıdır. Düşük güven — "
            "bağlamı analist doğrulamalıdır."
        ),
        "bf_local_reco": (
            "Yerel/UAC oturum davranışının beklenip beklenmediğini doğrulayın; uzaktan erişim "
            "göstergesi yoksa düşük öncelikli değerlendirin."
        ),
        # Correlation detail block appended to a brute-force finding's description.
        "bf_corr_target": "Hedef: {user} @ {host}",
        "bf_corr_source": "Kaynak IP: {ip}; kaynak workstation: {ws}; oturum türü: {lt}; "
                          "kimlik doğrulama paketi: {pkg}",
        "bf_corr_fails": "Başarısız deneme: {n} ({first} – {last} UTC)",
        "bf_corr_success": "Başarılı giriş zamanı: {t} UTC",
        "bf_corr_records": "İlgili EventRecordID: {ids}",
        # Password spraying (T1110.003)
        "spray_title": "{source} kaynağından olası password spraying ({n_users} hesap)",
        "spray_success_title": (
            "{source} kaynağından olası başarılı password spraying (doğrulama gerekli)"
        ),
        "spray_desc": (
            "'{host}' üzerinde tek bir uzak kaynaktan ({source}) {win} dk içinde {n_users} farklı "
            "hesaba toplam {n} başarısız oturum açma (4625) görüldü. Hesap başına deneme sayısı "
            "düşük olduğu için hesap bazlı brute-force eşiğine takılmayan bu desen, password "
            "spraying ile uyumludur. Hedef hesaplar: {users}."
        ),
        "spray_success_note": (
            " Aynı kaynaktan şu hesaplar için ardından BAŞARILI oturum açma (4624) görüldü: "
            "{users}."
        ),
        "spray_reco": (
            "Kaynak adresi engelleyin; hedeflenen tüm hesaplarda MFA ve parola politikasını "
            "doğrulayın; başarılı giriş yapan hesapların parolalarını sıfırlayıp oturum "
            "sonrası aktiviteyi inceleyin."
        ),
        # Distributed / rotating-source brute force (T1110)
        "dbf_title": "{account} hesabına dağıtık brute force ({n_src} kaynak)",
        "dbf_success_title": (
            "{account} hesabına olası başarılı dağıtık brute force (doğrulama gerekli)"
        ),
        "dbf_desc": (
            "'{host}' üzerinde {account} hesabına {win} dk içinde {n_src} farklı uzak kaynaktan "
            "toplam {n} başarısız oturum açma (4625) görüldü. Kaynak başına deneme sayısı düşük "
            "olduğundan bu desen kaynak bazlı brute-force eşiğine takılmaz; IP rotasyonu "
            "yapan dağıtık bir saldırıyla uyumludur. Kaynaklar: {sources}."
        ),
        "dbf_success_note": (
            " Bu kaynaklardan birinden ({sources}) ardından BAŞARILI oturum açma (4624) görüldü."
        ),
        "dbf_reco": (
            "Hesap kilitleme ve MFA'yı doğrulayın; kaynak adresleri engelleyin; başarılı giriş "
            "varsa hesabın parolasını sıfırlayıp oturum sonrası aktiviteyi inceleyin."
        ),
        # Hayabusa alerts (imported)
        "hayabusa_title": "{title} [Hayabusa]",
        "hayabusa_desc": (
            "Hayabusa '{host}' üzerinde bu kural için {n} uyarı üretti ({first} – {last} UTC). "
            "Uyarı Hayabusa tarafından EVTX üzerinde değerlendirildi ve bu raporda yalnızca "
            "gruplandı; analist doğrulaması gerekir."
        ),
        "hayabusa_rule": " Kural dosyası: {rule}.",
        "hayabusa_sample": " Örnek ayrıntı: {sample}",
        "hayabusa_reco": (
            "Uyarının dayandığı olay kayıtlarını (EventRecordID) inceleyin ve kuralın bilinen "
            "yanlış pozitiflerini dışlayarak bulguyu doğrulayın."
        ),
        # Privileged group membership change (T1098)
        "privgrp_title": "{host} üzerinde ayrıcalıklı gruba üye eklendi",
        "privgrp_desc": (
            "'{host}' üzerinde ayrıcalıklı gruplara {n} üye ekleme olayı ({ids}) görüldü: "
            "{changes}. Eklenen hesaplar bu oturum içinde oluşturulmamış; mevcut bir hesaba "
            "yetki yükseltme, değişiklik yönetimi kaydıyla doğrulanmalıdır."
        ),
        "privgrp_change": "{member} → {group} (ekleyen: {actor})",
        "privgrp_reco": (
            "Değişikliğin onaylı bir talebe dayanıp dayanmadığını doğrulayın; dayanmıyorsa "
            "üyeliği kaldırın, ekleyen hesabın kimlik bilgilerini sıfırlayın ve hesabın "
            "sonraki aktivitesini inceleyin."
        ),
        # Microsoft 365 / BEC
        "m365_act_forward": "postaları şuraya iletiyor: {targets}",
        "m365_act_hide": "postaları siliyor veya görünmeyen bir klasöre taşıyor",
        "m365_external_note": (
            " Kuruluş dışı görünen hedefler (kullanıcının alan adından farklı; birden "
            "fazla kabul edilmiş alan adı olan kiracılarda doğrulayın): {targets}."
        ),
        "m365_rule_title": "{user} posta kutusunda şüpheli gelen kutusu kuralı",
        "m365_rule_desc": (
            "{user} için {n} gelen kutusu kuralı oluşturuldu/değiştirildi: {rules}. "
            "Postaları dışarı ileten veya kurbandan gizleyen kurallar, e-posta hesabı ele "
            "geçirme (BEC) sonrası en yaygın adımdır."
        ),
        "m365_rule_reco": (
            "Kuralı devre dışı bırakın, kullanıcının parolasını sıfırlayıp tüm oturumlarını "
            "iptal edin, MFA'yı doğrulayın ve kuralın oluşturulduğu IP'den yapılan diğer "
            "işlemleri inceleyin."
        ),
        "m365_fwd_title": "{mailbox} posta kutusuna yönlendirme tanımlandı",
        "m365_fwd_desc": (
            "{when} UTC'de {mailbox} posta kutusuna Set-Mailbox ile yönlendirme tanımlandı "
            "(hedef: {targets}; işlemi yapan: {actors}). Tüm gelen postaların bir kopyası "
            "hedef adrese gider."
        ),
        "m365_fwd_reco": (
            "Yönlendirmeyi kaldırın, işlemi yapan hesabın yetkisini ve oturumlarını "
            "doğrulayın, dış yönlendirmeyi kiracı genelinde engellemeyi değerlendirin."
        ),
        "m365_consent_title": "{user} tarafından OAuth uygulamasına izin verildi: {app}",
        "m365_consent_desc": (
            "{when} UTC'de {user} '{app}' uygulamasına {scope} izin verdi. Kötü amaçlı "
            "uygulamaya verilen izin, parola sıfırlansa bile posta/dosya erişimini sürdürür "
            "(illicit consent grant)."
        ),
        "m365_consent_admin": "YÖNETİCİ (kiracı genelinde)",
        "m365_consent_user": "kullanıcı düzeyinde",
        "m365_consent_reco": (
            "Uygulamanın yayıncısını ve istediği izinleri doğrulayın; tanınmıyorsa izni ve "
            "hizmet sorumlusunu (service principal) kaldırın, uygulamanın erişim kayıtlarını "
            "inceleyin."
        ),
        "m365_mfa_title": "{user} hesabında MFA / güvenlik bilgisi değişikliği",
        "m365_mfa_desc": (
            "{user} hesabının kimlik doğrulama yöntemlerinde değişiklik görüldü: {ops}. "
            "Saldırganlar ele geçirdikleri hesaba kendi MFA yöntemlerini ekleyerek "
            "kalıcılık sağlar."
        ),
        "m365_mfa_reco": (
            "Değişikliği kullanıcıyla bant dışı bir kanaldan doğrulayın; tanınmayan "
            "yöntemleri kaldırın ve oturumları iptal edin."
        ),
        "m365_spray_title": "{ip} adresinden M365'e olası password spraying ({n_users} hesap)",
        "m365_spray_desc": (
            "{ip} adresinden {win} dk içinde {n_users} farklı hesaba toplam {n} başarısız "
            "Microsoft 365 oturum açma denemesi (UserLoginFailed) görüldü. Hedef hesaplar: "
            "{users}."
        ),
        "m365_spray_success_note": (
            " Aynı IP'den şu hesaplar için ardından BAŞARILI oturum açma (UserLoggedIn) "
            "görüldü: {users}."
        ),
        # Microsoft Entra ID sign-ins
        "entra_hop_title": "{user} hesabında kısa sürede farklı ülkelerden giriş",
        "entra_hop_line": "{t1} {c1} ({ip1}) → {t2} {c2} ({ip2}), {mins} dk",
        "entra_hop_desc": (
            "{user} hesabı {hours} saat içinde farklı ülkelerden başarılı oturum açtı: {hops}. "
            "Bu, kimlik bilgilerinin başka biri tarafından kullanıldığını gösterebilir; VPN ve "
            "mobil dolaşım yaygın yanlış pozitif nedenleridir (konum Entra dışa aktarımındaki "
            "Location alanından alınır, ayrı bir coğrafi IP veritabanı kullanılmaz)."
        ),
        "entra_hop_reco": (
            "Kullanıcıyla bant dışı kanaldan doğrulayın; tanınmayan girişte oturumları iptal "
            "edin, parolayı sıfırlayın ve o IP'den yapılan işlemleri inceleyin."
        ),
        "entra_legacy_title": "{user} hesabına eski kimlik doğrulama protokolüyle giriş",
        "entra_legacy_desc": (
            "{user} hesabına {first} UTC'den itibaren MFA desteklemeyen protokollerle {n} "
            "başarılı giriş yapıldı ({clients}; IP: {ips}). Eski protokoller MFA'yı atlar ve "
            "password spraying sonrası en sık kullanılan giriş yoludur."
        ),
        "entra_legacy_reco": (
            "Kiracıda eski kimlik doğrulamayı Koşullu Erişim ile engelleyin; girişin "
            "beklenen bir uygulamadan gelip gelmediğini doğrulayın."
        ),
        "entra_mfa_title": "{user} hesabına olası MFA yorgunluğu (push bombing) saldırısı",
        "entra_mfa_desc": (
            "{user} hesabında {first} – {last} UTC arasında {n} reddedilen/başarısız MFA "
            "isteği görüldü (IP: {ips}). Saldırgan, doğru parolayla kullanıcıyı onay vermeye "
            "zorlamak için arka arkaya MFA bildirimi gönderiyor olabilir."
        ),
        "entra_mfa_success_note": (
            " Ardından {when} UTC'de BAŞARILI giriş görüldü — kullanıcı isteği onaylamış "
            "olabilir."
        ),
        "entra_mfa_reco": (
            "Parolayı derhal sıfırlayın (saldırgan parolayı biliyor), oturumları iptal edin, "
            "numara eşleştirmeli MFA'yı zorunlu kılın ve kullanıcıyla görüşün."
        ),
        "entra_spray_title": "{ip} adresinden Entra ID'ye olası password spraying ({n_users} hesap)",
        "entra_spray_desc": (
            "{ip} adresinden {win} dk içinde {n_users} farklı hesaba toplam {n} hatalı parola "
            "girişi (Entra hata kodu 50126 vb.) görüldü. Hedef hesaplar: {users}."
        ),
        "entra_spray_success_note": (
            " Aynı IP'den şu hesaplar için ardından BAŞARILI giriş görüldü: {users}."
        ),
        # External surfaces: VPN / SSH / firewall admin / cloud consoles
        "surf_vpn": "SSL-VPN",
        "surf_fw_admin": "Güvenlik duvarı yönetim arayüzü",
        "surf_ssh": "SSH",
        "surf_screenshare": "macOS Ekran Paylaşımı (VNC)",
        "surf_aws": "AWS konsolu",
        "surf_gws": "Google Workspace",
        "ext_bf_title": "{surface}: {account} hesabına parola denemeleri",
        "ext_bf_success_title": "{surface}: {account} hesabına olası başarılı parola saldırısı (doğrulama gerekli)",
        "ext_bf_desc": (
            "'{host}' üzerinde {account} hesabına {win} dk içinde {n} başarısız giriş ({surface}) "
            "görüldü. Kaynaklar: {sources}."
        ),
        "ext_spray_title": "{surface}: {source} adresinden olası password spraying ({n_users} hesap)",
        "ext_spray_success_title": (
            "{surface}: {source} adresinden olası başarılı password spraying (doğrulama gerekli)"
        ),
        "ext_spray_desc": (
            "'{host}' üzerinde {source} adresinden {win} dk içinde {n_users} farklı hesaba {n} "
            "başarısız giriş ({surface}) görüldü. Hesaplar: {users}."
        ),
        "ext_success_note": " Ardından BAŞARILI giriş görüldü: {who} ({when} UTC).",
        "ext_bf_reco": (
            "Kaynak adresleri engelleyin; hedeflenen hesaplarda MFA ve hesap kilitleme politikasını "
            "doğrulayın; başarılı giriş varsa parolayı sıfırlayıp oturum sonrası etkinliği inceleyin."
        ),
        "ext_geo_title": "{surface}: {account} hesabına kısa sürede farklı ülkelerden giriş",
        "ext_geo_desc": (
            "{account} hesabı {hours} saat içinde farklı ülkelerden başarılı giriş yaptı ({surface}): "
            "{hops}. VPN çıkış noktaları ve mobil dolaşım yanlış pozitif nedeni olabilir."
        ),
        # Linux
        "linux_priv_title": "{host} üzerinde ayrıcalıklı Linux hesabı değişikliği",
        "linux_priv_desc": (
            "'{host}' üzerinde ayrıcalıklı gruplara (sudo/wheel/admin/root) hesap eklendi: "
            "{changes}.{created}"
        ),
        "linux_priv_created": " Eklenen hesaplardan bazıları aynı log içinde oluşturuldu: {users}.",
        "linux_priv_reco": (
            "Değişikliğin onaylı olup olmadığını doğrulayın; değilse hesabı kilitleyin, "
            "authorized_keys ve cron girdilerini inceleyin."
        ),
        "ssh_root_title": "{host} üzerinde dış adresten root SSH girişi",
        "ssh_root_desc": (
            "'{host}' üzerinde root hesabına iç ağ dışındaki adreslerden SSH ile giriş yapıldı: "
            "{sources}. Doğrudan root girişi kapatılmalıdır."
        ),
        "ssh_root_reco": (
            "PermitRootLogin'i kapatın, root parolasını ve authorized_keys dosyasını gözden geçirin, "
            "giriş sonrası komut geçmişini inceleyin."
        ),
        # Web
        "web_attack_title": "{source} adresinden web uygulamasına saldırı denemeleri",
        "web_attack_desc": (
            "{source} adresinden {n} şüpheli istek görüldü ({kinds}); bunlardan {ok} tanesi 2xx "
            "yanıt aldı. Örnekler: {examples}."
        ),
        "web_attack_reco": (
            "Adresi engelleyin; 2xx yanıt alan istekleri uygulama loglarıyla birlikte inceleyin ve "
            "ilgili parametreleri doğrulayın (WAF kuralı ekleyin)."
        ),
        "web_shell_title": "Olası web shell erişimi: {target}",
        "web_shell_desc": (
            "{target} dosyasına {n} istek yapıldı ({methods}; kaynaklar: {sources}); dosya adı/konumu "
            "veya parametreleri web shell kullanımıyla uyumlu.{example}"
        ),
        "web_shell_reco": (
            "Dosyayı karantinaya alıp içeriğini inceleyin, aynı dizindeki yeni dosyaları ve "
            "dosyanın yüklenme zamanını (MFT / dosya sistemi) kontrol edin."
        ),
        "web_scan_title": "{source} adresinden otomatik tarama aracı",
        "web_scan_desc": "{source} adresinden {n} istek tarama aracı imzası taşıyor ({tools}).",
        "web_scan_reco": "Adresi engellemeyi değerlendirin; taramanın hedef aldığı yolları kontrol edin.",
        # Cloud control plane
        "cloud_title": "{scope}: {what}",
        "cloud_desc": "{scope} üzerinde {n} işlem: {lines}.",
        "cloud_root": "root hesabı kullanıldı",
        "cloud_logging": "denetim kaydı / izleme devre dışı bırakıldı veya silindi",
        "cloud_priv": "kimlik ve yetki değişikliği",
        "cloud_open_fw": "ağ erişimi tüm internete açıldı",
        "cloud_runcmd": "sanal makinede uzaktan komut çalıştırma",
        "cloud_suspicious_login": "şüpheli oturum açma uyarısı",
        "cloud_oauth": "OAuth uygulamasına yetki verildi",
        "cloud_forward": "e-posta yönlendirme ayarı değişti",
        "cloud_reco": (
            "İşlemi yapan kimliği ve kaynağı doğrulayın; onaysızsa değişikliği geri alın, kimlik "
            "bilgilerini döndürün ve aynı kimliğin diğer işlemlerini inceleyin."
        ),
        # Ransomware
        "rw_inhibit_title": "{host} üzerinde sistem kurtarmayı engelleme komutları",
        "rw_inhibit_desc": (
            "'{host}' üzerinde gölge kopyaları/yedekleri silen veya kurtarmayı kapatan komutlar "
            "görüldü: {commands}. Fidye yazılımı saldırılarının tipik ön adımıdır."
        ),
        "rw_inhibit_reco": (
            "Sistemi derhal ağdan izole edin, çevrimdışı yedeklerin bütünlüğünü doğrulayın ve "
            "komutu çalıştıran süreç ile hesabı inceleyin."
        ),
        "rw_encrypt_title": "{host} üzerinde toplu dosya şifreleme belirtisi",
        "rw_encrypt_desc": (
            "'{host}' üzerinde {win} dk içinde {n} dosya '{ext}' uzantısıyla {dirs} farklı dizinde "
            "oluştu/değişti ({first} – {last} UTC). Örnekler: {examples}."
        ),
        "rw_note_title": "{host} üzerinde fidye notu dosyaları",
        "rw_note_desc": "'{host}' üzerinde {dirs} farklı dizinde fidye notu adlı dosyalar oluştu: {names}.",
        "rw_reco": (
            "Etkilenen sistemleri izole edin, şifrelemenin başlangıç zamanından geriye doğru ilk "
            "erişimi araştırın ve yedeklerden geri dönüş planını başlatın."
        ),
        # EDR alerts
        "edr_title": "{title} [{vendor}]",
        "edr_desc": (
            "{vendor} '{host}' üzerinde bu tespit için {n} uyarı üretti ({first} – {last} UTC). "
            "Uyarı EDR tarafından üretildi ve burada yalnızca gruplandı; analist doğrulaması gerekir."
        ),
        "edr_cmd": " Örnek komut satırı: {cmd}",
        "edr_reco": (
            "Uyarıyı EDR konsolundaki süreç ağacı ve zaman çizelgesiyle doğrulayın; gerekiyorsa "
            "cihazı EDR üzerinden izole edin."
        ),
        # Enterprise: IPS, database, proxy
        "surf_db": "Veritabanı",
        "ips_title": "{signature} [{vendor} IPS]",
        "ips_desc": (
            "{vendor} '{host}' üzerinde bu imza için {n} uyarı üretti ({first} – {last} UTC); "
            "{allowed} tanesinde trafik ENGELLENMEDİ. Kaynaklar: {sources}."
        ),
        "ips_reco": (
            "Engellenmeyen trafiği hedef sistemin logları ile doğrulayın; imza gerçek bir istismara "
            "işaret ediyorsa hedef sistemi inceleyin ve kaynağı engelleyin."
        ),
        "db_cfg_title": "{host} üzerinde tehlikeli veritabanı özelliği açıldı",
        "db_cfg_desc": (
            "SQL Server'da komut çalıştırmaya izin veren özellik(ler) etkinleştirildi: {changes}. "
            "Saldırganlar xp_cmdshell gibi özellikleri işletim sisteminde komut çalıştırmak için açar."
        ),
        "db_cfg_reco": (
            "Değişikliği yapan oturumu ve zamanı SQL Server denetim kayıtlarıyla doğrulayın; "
            "onaysızsa özelliği kapatın ve sunucuda çalıştırılan komutları inceleyin."
        ),
        "exfil_title": "{who}: dosya paylaşım servislerine trafik",
        "exfil_desc": (
            "{who} {n} istekle şu dosya paylaşım / yapıştırma servislerine bağlandı: {domains} "
            "({first} – {last} UTC). Veri sızdırma ile uyumlu olabilir; kurumsal kullanım "
            "olup olmadığı doğrulanmalıdır."
        ),
        "exfil_reco": (
            "Kullanıcıyla ve DLP kayıtlarıyla doğrulayın; onaysızsa bağlantıları engelleyin ve "
            "o dönemde erişilen dosyaları (LNK/Jump List, dosya sunucusu logları) inceleyin."
        ),
        "tunnel_title": "{who}: tünel servisine bağlantı",
        "tunnel_desc": (
            "{who} {n} istekle tünel / ters bağlantı servislerine bağlandı: {domains}. Bu servisler "
            "iç sistemleri internete açmak ve komuta-kontrol için kötüye kullanılır."
        ),
        "tunnel_reco": "Bağlantıyı başlatan süreci ve kullanıcıyı belirleyin; onaysızsa engelleyin.",
        "zeek_title": "Ağ izleme (Zeek) uyarısı: {note}",
        "zeek_desc": ("Zeek {n} kez '{note}' bildirimi üretti ({first} – {last}). "
                      "Kaynaklar: {sources}. Örnek: {sample}"),
        "zeek_reco": ("Bildirimi üreten trafiği ve kaynak adresleri doğrulayın; tarama veya "
                      "parola denemesi ise kaynağı engelleyip hedef sistemleri inceleyin."),
        "dnstun_title": "DNS tünelleme şüphesi: {client} → {domain}",
        "dnstun_desc": ("{client}, {domain} alan adının {n} farklı uzun alt alan adını sorguladı "
                        "(ortalama {avg} karakter; {first} – {last}). Bu desen DNS üzerinden "
                        "veri kaçırma veya komuta-kontrol trafiğinde görülür."),
        "dnstun_reco": ("Sorguyu yapan süreci belirleyin; alan adı tanınmıyorsa DNS'te engelleyin "
                        "ve istemciyi zararlı yazılım açısından inceleyin."),
        "netexfil_title": "Büyük veri çıkışı: {src} → {dst} ({mb} MB)",
        "netexfil_desc": ("{src} iç adresi, {dst} dış adresine {n} bağlantıda toplam {mb} MB "
                          "gönderdi (hedef portlar: {ports}; {first} – {last})."),
        "netexfil_reco": ("Hedef adresin kime ait olduğunu ve aktarımın iş gereği olup olmadığını "
                          "doğrulayın; değilse aktarılan verinin kapsamını belirleyin."),
        "ot_operate_title": "OT: saha cihazına kumanda komutu — {master} ({proto})",
        "ot_write_title": "OT: saha cihazı parametresi değiştirildi — {master} ({proto})",
        "ot_restart_title": "OT: saha cihazı yeniden başlatma / durdurma — {master} ({proto})",
        "ot_desc": ("{master} adresi {n} komut gönderdi; cihazlar: {devices}; fonksiyonlar: "
                    "{functions} ({first} – {last}).{note}"),
        "ot_unlisted": " Bu adres tanımlı mühendislik istasyonları arasında DEĞİL.",
        "reg_auto_title": "Kayıt defteri kalıcılığı: {what} — {host}",
        "reg_auto_desc": ("Kayıt defterinde {n} şüpheli otomatik başlatma girdisi bulundu "
                          "(zaman, anahtarın son yazılma zamanıdır): {entries}"),
        "reg_auto_reco": ("Girdinin başlattığı dosyayı karantinaya alıp karma değerini inceleyin; "
                          "yetkisizse girdiyi kaldırın ve oluşturulduğu zamandaki oturumları "
                          "ve süreçleri araştırın."),
        "reg_weak_title": "Güvenlik ayarı zayıflatılmış: {what} — {host}",
        "reg_weak_desc": ("Kayıt defterinde {n} gevşetilmiş güvenlik ayarı bulundu "
                          "(zaman, anahtarın son yazılma zamanıdır): {entries}"),
        "reg_weak_reco": ("Ayarın kurumsal politika (GPO/Intune) ile yapılıp yapılmadığını doğrulayın; "
                          "değilse varsayılana döndürün ve değişikliği yapan hesabı belirleyin."),
        "reg_label_T1547.001": "Run/RunOnce anahtarı",
        "reg_label_T1547.004": "Winlogon Shell/Userinit",
        "reg_label_T1546.012": "IFEO hata ayıklayıcı / SilentProcessExit",
        "reg_label_T1546.008": "erişilebilirlik programı ele geçirme (sethc/utilman)",
        "reg_label_T1546.010": "AppInit_DLLs",
        "reg_label_T1543.003": "şüpheli servis yolu",
        "reg_label_T1562.001": "Microsoft Defender kapatma / dışlama",
        "reg_label_T1548.002": "UAC kapalı",
        "reg_label_T1112": "WDigest açık parola önbelleği",
        "reg_label_T1021.002": "yerel hesapla uzaktan yönetici erişimi",
        "reg_label_T1021.001": "RDP açık",
        "proc_office_title": "Ofis/PDF uygulaması komut kabuğu başlattı — {host}",
        "proc_office_desc": ("Bir Ofis veya PDF uygulaması {n} kez komut kabuğu / betik "
                             "yorumlayıcı başlattı ({first} – {last}): {lines}. Bu, makrolu veya "
                             "zararlı belgeyle başlayan saldırıların tipik ilk adımıdır."),
        "proc_office_reco": ("Belgeyi ve gönderen e-postayı bulun; başlatılan komutun indirdiği "
                             "dosyaları karantinaya alın ve aynı belgeyi alan diğer kullanıcıları "
                             "kontrol edin."),
        "proc_cred_title": "Kimlik bilgisi dökümü: {what} — {host}",
        "proc_cred_desc": ("{n} komut kimlik bilgisi dökümüne işaret ediyor ({first} – {last}): "
                           "{lines}"),
        "proc_cred_reco": ("Bu sistemde oturum açmış tüm hesapların parolalarını (ayrıcalıklı "
                           "hesaplar ve krbtgt dahil) sıfırlayın; dökümün nereye taşındığını "
                           "araştırın."),
        "proc_lsass_title": "LSASS belleğine şüpheli erişim — {host}",
        "proc_lsass_desc": ("Sistem dışı bir süreç LSASS'a okuma yetkisiyle {n} kez erişti "
                            "({first} – {last}): {lines}"),
        "proc_lsass_reco": ("Erişen süreci karantinaya alın; bu sistemde oturum açmış hesapların "
                            "parolalarını sıfırlayın ve LSA korumasını (RunAsPPL) etkinleştirin."),
        "proc_lolbin_title": "Sistem aracı kötüye kullanımı: {what} — {host}",
        "proc_lolbin_desc": ("Yerleşik Windows araçları {n} kez kod indirme / çalıştırma için "
                             "kullanıldı ({first} – {last}): {lines}"),
        "proc_lolbin_reco": ("İndirilen dosyaları ve bağlanılan adresleri belirleyin; adresleri "
                             "engelleyin ve dosyaları karantinaya alın."),
        "proc_remote_title": "Uzaktan komut çalıştırma: {what} — {host}",
        "proc_remote_desc": ("Bu sistemden {n} kez başka sistemlerde komut çalıştırıldı "
                             "({first} – {last}): {lines}"),
        "proc_remote_reco": ("Hedef sistemleri belirleyip aynı zaman aralığında oralarda "
                             "oluşturulan süreç ve servisleri inceleyin; yetkili yönetim işi "
                             "değilse kullanılan hesabı kilitleyin."),
        "proc_disc_title": "Keşif komutları dizisi — {host}",
        "proc_disc_desc": ("Kısa sürede {n} keşif komutu çalıştırıldı ({first} – {last}): "
                           "{lines}. Saldırganlar ilk erişimden sonra ağı ve yetkili hesapları "
                           "böyle tanır."),
        "proc_disc_reco": ("Komutları çalıştıran hesabın bu işi yapması beklenip beklenmediğini "
                           "doğrulayın; değilse oturumu sonlandırıp hesabı inceleyin."),
        "sysmon_lsassdump_title": "LSASS bellek dökümü dosyası oluşturuldu — {host}",
        "sysmon_lsassdump_desc": "LSASS adını taşıyan {n} döküm (.dmp) dosyası yazıldı ({first} – {last}): {lines}. LSASS dökümü, oturum açmış kullanıcıların parola özetlerini ve biletlerini içerir.",
        "sysmon_lsassdump_reco": "Döküm dosyasını ve onu yazan süreci karantinaya alın, dosyanın kopyalanıp kopyalanmadığını araştırın; bu sistemde oturum açmış hesapların parolalarını sıfırlayın.",
        'sysmon_lsassobj_title': "LSASS'a okuma yetkisiyle erişim isteği — {host}",
        'sysmon_lsassobj_desc': "Windows / Program Files dışındaki bir süreç LSASS'a okuma yetkisiyle {n} kez erişim istedi ({first} – {last}): {lines}.",
        "sysmon_lsassobj_reco": "Süreci karantinaya alın; oturum açmış hesapların parolalarını sıfırlayın ve LSA korumasını (RunAsPPL) etkinleştirin.",
        "sysmon_wdigest_title": "WDigest açık metin parola saklama etkinleştirildi — {host}",
        "sysmon_wdigest_desc": "WDigest UseLogonCredential değeri 1 yapıldı ({n} kez, {first} – {last}): {lines}. Bu ayar, sonraki oturumların parolalarını bellekte açık metin olarak tutturur.",
        'sysmon_wdigest_reco': "Değeri 0'a geri alın, değişikliği yapan süreci ve hesabı inceleyin; o tarihten sonra oturum açan hesapların parolalarını sıfırlayın.",
        "sysmon_lsapkg_title": "LSA paket listesi değiştirildi — {host}",
        'sysmon_lsapkg_desc': "LSA güvenlik / kimlik doğrulama / bildirim paketleri {n} kez değiştirildi ({first} – {last}): {lines}. LSASS'a yüklenen bir DLL girilen her parolayı görebilir.",
        'sysmon_lsapkg_reco': "Eklenen DLL'i belirleyip karantinaya alın, değeri varsayılana döndürün ve sistemi yeniden başlatın; parolaları sıfırlayın.",
        "sysmon_dsrm_title": "DSRM yönetici parolası değiştirildi — {host}",
        "sysmon_dsrm_desc": "Etki alanı denetleyicisinin dizin hizmetleri kurtarma modu (DSRM) parolası {n} kez ayarlandı ({first} – {last}): {lines}. Saldırganlar bunu etki alanı denetleyicisine kalıcı arka kapı olarak kullanır.",
        "sysmon_dsrm_reco": "Değişikliğin planlı olup olmadığını doğrulayın; değilse DSRM parolasını yeniden belirleyin ve DsrmAdminLogonBehavior değerini kontrol edin.",
        "sysmon_inject_title": "Başka bir sürece uzak iş parçacığı enjeksiyonu — {host}",
        "sysmon_inject_desc": "Sistem klasörleri dışındaki bir süreç ya da bunu temiz sistemlerde hiç yapmayan bir Windows programı (PowerShell, betik yorumlayıcısı, rundll32) başka bir süreçte {n} kez iş parçacığı başlattı ({first} – {last}): {lines}. Bu, kod enjeksiyonunun tipik izidir.",
        "sysmon_inject_reco": "Kaynak süreci ve hedef süreci inceleyin, kaynak dosyayı karantinaya alın; hedef LSASS ya da bir parola yöneticisiyse içindeki parolaları değiştirin.",
        "sysmon_autorun_title": "Şüpheli otomatik başlatma kaydı — {host}",
        "sysmon_autorun_desc": "Run / Winlogon / IFEO Debugger değerleri {n} kez, betik yorumlayıcısını, bir adresi ya da kullanıcı klasörünü gösterecek şekilde ayarlandı ({first} – {last}): {lines}.",
        "sysmon_autorun_reco": "Değerin gösterdiği dosyayı inceleyip karantinaya alın ve kaydı kaldırın; değişikliği yapan süreci araştırın.",
        "sysmon_defoff_title": "Defender korumaları kayıt defterinden kapatıldı — {host}",
        "sysmon_defoff_desc": "Defender koruma anahtarları {n} kez kapalı (1) yapıldı ({first} – {last}): {lines}.",
        "sysmon_defoff_reco": "Korumaları yeniden açın, değişikliği yapan süreci ve hesabı inceleyin; o andan sonra çalışan dosyaları tarayın.",
        "proc_label_T1003.001": "LSASS belleği",
        "proc_label_T1003.002": "SAM/SECURITY kayıt kovanı",
        "proc_label_T1003.003": "NTDS.dit (etki alanı veritabanı)",
        "proc_label_T1105": "dosya indirme",
        "proc_label_T1218": "imzalı ikili ile çalıştırma",
        "proc_label_T1059.001": "kodlanmış PowerShell",
        "proc_label_T1047": "WMI",
        "proc_label_T1569.002": "PsExec / uzak servis",
        "proc_label_T1021.006": "WinRM",
        "proc_label_T1053.005": "uzak zamanlanmış görev",
        "srum_title": "Yüksek veri gönderimi (SRUM): {app} — {user} ({size} / 24 saat)",
        "srum_desc": ("SRUM kayıtlarına göre {app} ({why}), {user} hesabıyla {first} – {last} "
                      "arasında {n} saatlik dilimde toplam {size} veri gönderdi; en yoğun saatte "
                      "{peak}. SRUM uygulama başına saatlik toplam tutar, hedef adresi tutmaz."),
        "srum_why_path": "Windows / Program Files dışından çalışan program",
        "srum_why_tool": "bilinen dosya aktarım / bulut eşitleme aracı",
        "srum_reco": ("Uygulamanın kimin tarafından ve hangi amaçla çalıştırıldığını, verinin "
                      "nereye gittiğini (proxy / güvenlik duvarı günlükleri) doğrulayın; "
                      "programın dosyasını ve hash değerini (Amcache / $MFT) inceleyin."),
        "share_title": "Başka sistemlerin yönetim paylaşımlarına göz atıldı — {host}",
        "share_desc": ("ShellBags kayıtlarına göre {n} kez yönetim paylaşımı (C$ / ADMIN$) "
                       "açıldı; hedefler: {targets} ({first} – {last}). Klasörler: {paths}"),
        "share_reco": ("Hedef sistemlerde aynı zaman aralığındaki oturum açma ve dosya "
                       "kopyalama izlerini inceleyin; yetkili yönetim işi değilse hesabı "
                       "kilitleyin."),
        "camp_title": "Saldırı {n} sisteme yayıldı: {path}",
        "camp_desc": ("Bulgu bulunan {n} sistem ({hosts}) birbirine uzak oturum açma veya "
                      "yönetim paylaşımı erişimleriyle bağlı; ilk etkinlik {first}. Geçişler "
                      "(kayıt sayısı): {hops}. Bu sistemler tek bir saldırının parçası olarak "
                      "birlikte ele alınmalıdır."),
        "camp_reco": ("Listelenen tüm sistemleri birlikte yalıtın; geçişte kullanılan hesapların "
                      "parolalarını sıfırlayın ve aynı hesapların eriştiği diğer sistemleri "
                      "kontrol edin."),
        "chain_title": "Çok aşamalı saldırı zinciri — {host}: {chain}",
        "chain_desc": ("{host} üzerinde {first} – {last} arasında {n} bulgu, {k} farklı saldırı "
                       "aşamasını kapsıyor. Bu bulgular tek tek değil, aynı saldırının adımları "
                       "olarak değerlendirilmelidir. Sıra: {steps}"),
        "chain_reco": ("Sistemi ağdan yalıtın; zincirdeki her bulguyu sırasıyla doğrulayın, ilk "
                       "erişim noktasını ve ele geçirilen hesapları belirleyin; aynı göstergeleri "
                       "diğer sistemlerde arayın."),
        "tool_offensive_title": "Saldırı aracı: {tool} — {host}",
        "tool_dual_title": "Saldırganların sık kullandığı araç: {tool} — {host}",
        "tool_rmm_title": "Uzaktan erişim yazılımı: {tool} — {host}",
        "tool_desc": ("{tool} {evidence} (kaynaklar: {sources}; {n} kayıt; {first} – {last}). "
                      "Yollar: {paths}."),
        "tool_ran": "bu sistemde ÇALIŞTIRILMIŞ",
        "tool_present": "bu sistemde bulunuyor (çalıştırıldığına dair kayıt yok)",
        "tool_rmm_note": (" Kurumunuzun onayladığı bir araçsa detections.yaml içinde "
                          "tools_inventory.approved_remote_tools listesine ekleyin."),
        "tool_offensive_reco": ("Aracı kimin, ne zaman çalıştırdığını süreç oluşturma ve oturum "
                                "açma kayıtlarıyla belirleyin; bu sistemdeki ve aracın erişebildiği "
                                "hesapların parolalarını sıfırlayın."),
        "tool_dual_reco": ("Aracın yetkili BT personelince kullanılıp kullanılmadığını doğrulayın; "
                           "fidye yazılımı ekipleri bu aracı keşif / sızdırma için sık kullanır."),
        "tool_rmm_reco": ("Yazılımın onaylı olup olmadığını doğrulayın; değilse kaldırın, "
                          "kurulumdan bu yana yapılan bağlantıları ve oturumları inceleyin."),
        "rb_mass_title": "Toplu dosya silme: {n} dosya — {host}",
        "rb_mass_desc": ("Kısa sürede {n} dosya Geri Dönüşüm Kutusu'na gönderildi "
                         "({first} – {last}). İz gizleme veya fidye yazılımı öncesi temizlik "
                         "olabilir."),
        "rb_arch_title": "Silinmiş arşiv / döküm dosyaları — {host}",
        "rb_arch_desc": ("{n} arşiv, yedek veya döküm dosyası silinmiş: {files}. Sızdırma için "
                         "hazırlanıp sonra silinen veriler bu şekilde görünür."),
        "rb_reco": ("Silinen dosyaları Geri Dönüşüm Kutusu'ndan ($R dosyaları) veya $MFT'den "
                    "kurtarıp içeriklerini inceleyin; silen hesabı (SID) belirleyin."),
        "ipdl_title": "IP adresinden program/betik indirildi — {who}",
        "ipdl_desc": ("{who}, alan adı yerine çıplak IP adresinden {n} çalıştırılabilir / betik "
                      "dosyası istedi ({first} – {last}): {urls}"),
        "ipdl_reco": ("İndirilen dosyaları bulup karma değerini inceleyin; IP adresini engelleyin "
                      "ve dosyanın çalıştırılıp çalıştırılmadığını (Prefetch / Amcache) "
                      "kontrol edin."),
        "ot_no_list": (" Mühendislik istasyonu listesi (ot.engineering_hosts) tanımlanmadığından "
                       "tüm yazma yapan adresler raporlanır; beklenen HMI/EWS ise listeye ekleyin."),
        "ot_reco": ("Komutların operasyon ekibince yapılıp yapılmadığını vardiya kayıtlarıyla "
                    "doğrulayın; yetkisizse kaynağı OT ağından yalıtın ve cihaz programlarını/"
                    "ayar noktalarını bilinen iyi yedekle karşılaştırın."),
        # RDP (T1021.001)
        "rdp_title": "{host} üzerinde olağandışı kaynaktan RDP oturumu",
        "rdp_desc": (
            "'{host}' üzerinde {n} RDP oturumu (4624, oturum türü 10); kaynak: {sources}."
        ),
        "rdp_reco": (
            "RDP oturumlarının yetkili olduğunu doğrulayın; RDP erişimini kısıtlayın ve uzaktan "
            "erişim için VPN/MFA zorunlu kılın."
        ),
        # Off-hours logon (T1078)
        "offhours_title": "{host} üzerinde mesai dışı interaktif oturum açma",
        "offhours_desc": (
            "Çalışma saatleri ({start}-{end}, {tz}) dışında {n} interaktif oturum açma; "
            "kullanıcı(lar): {users}."
        ),
        "offhours_reco": (
            "Oturum açmaların beklenen olup olmadığını doğrulayın; kullanıcı vardiya "
            "planlarıyla karşılaştırın."
        ),
        # Service install (T1543.003)
        "service_title": "{host} üzerinde servis kurulumu",
        "service_desc": "'{host}' üzerinde {n} servis kurulum olayı (7045/4697).",
        "service_desc_bins": " Çalıştırılabilir: {bins}",
        "service_reco": (
            "Servisin meşru olduğunu doğrulayın; ikili dosya yolunu, imzalayanı ve oluşturan "
            "hesabı inceleyin."
        ),
        # Scheduled task (T1053.005)
        "schtask_title": "{host} üzerinde zamanlanmış görev oluşturuldu",
        "schtask_desc": "'{host}' üzerinde {n} zamanlanmış görev oluşturma olayı (4698).",
        "schtask_reco": (
            "Görevin eylemini ve tetikleyicisini inceleyin; yetkisiz kalıcılığı kaldırın."
        ),
        # Log clearing (T1070.001)
        "logclear_title": "{host} üzerinde olay günlüğü temizlendi",
        "logclear_desc": (
            "'{host}' üzerinde {n} günlük temizleme olayı (1102/104) - olası anti-forensics."
        ),
        "logclear_reco": (
            "Anti-forensics olarak değerlendirin: kalan günlükleri koruyun ve günlükleri "
            "temizleyen hesabı araştırın."
        ),
        # Account creation + group add (T1136/T1098)
        "account_title": "{host} üzerinde yeni hesap {priv}gruba eklendi",
        "account_priv": "ayrıcalıklı ",
        "account_desc": (
            "'{host}' üzerinde {n} hesap oluşturma (4720) ardından {win} dk içinde grup üyeliği "
            "değişikliği ({ids}){admin}.{accounts}"
        ),
        "account_admin_note": " (ayrıcalıklı grup dahil)",
        "account_accounts_text": " Oluşturulan hesap(lar): {accounts}.",
        "account_match_sid": "SID eşleşmesi",
        "account_match_name": "kullanıcı adı eşleşmesi (SID yok)",
        "account_corr_line": (
            "Oluşturulan hesap: {account} (SID: {account_sid}); eklenen üye: {member} "
            "(SID: {member_sid}); hedef grup: {group} (SID: {group_sid}); doğrulama: {method}; "
            "EventRecordID: {records}"
        ),
        "account_oobe_reason": (
            "Windows kurulumu (ilk açılış, OOBE): '{user}' hesabını SYSTEM, kurulumun "
            "geçici defaultuser0 hesabından hemen sonraki RID ile oluşturup "
            "Administrators grubuna ekledi; bu, makinenin ilk kullanıcısıdır. Kurulum "
            "zamanının olay zaman çizelgesiyle uyuştuğunu doğrulayın."
        ),
        "account_reco": (
            "Hesapların onaylı bir süreçle oluşturulduğunu doğrulayın; tanınmayan hesapları "
            "devre dışı bırakın ve oluşturan hesabı inceleyin."
        ),
        # Suspicious PowerShell (T1059.001)
        "ps_title": "{host} üzerinde şüpheli PowerShell",
        "ps_desc": (
            "'{host}' üzerinde şüpheli anahtar kelimeler içeren {n} PowerShell ScriptBlock "
            "olayı (4104): {hits}."
        ),
        "ps_reco": (
            "Tam script bloklarını inceleyin; indirilen yükleri ve script ile kurulan "
            "kalıcılığı araştırın."
        ),
        "ps_choco_title": "{host} üzerinde Chocolatey kurulum betikleri",
        "ps_choco_reason": (
            "{n} PowerShell betiği Chocolatey paket yöneticisinin kendi kurulum/yardımcı "
            "betikleri: yalnızca chocolatey.org adresleri ve Chocolatey klasöründeki "
            "betikler. Chocolatey kurulumunun onaylı olduğunu doğrulayın."
        ),
        "ps_detail": (
            " İlk şüpheli betik örneği: \"{excerpt}\". Yol: {path}. ScriptBlockId: {sbid}. "
            "(Tam betik kaynak EVTX'te, EventRecordID ile referanslanır.)"
        ),
        # Defender (T1204)
        "defender_title": "{host} üzerinde Defender tehdit tespiti",
        "defender_desc": "'{host}' üzerinde {n} Microsoft Defender tespiti (1116/1117).",
        "defender_desc_threats": " Tehditler: {threats}",
        "defender_reco": (
            "Tespitin giderildiğini doğrulayın; kaynağı ve kapsamı araştırın, tehdidin yalnızca "
            "tespit edilip kaldırılmadığını kontrol edin."
        ),
        "defender_detail": (
            " Tespit (1116): {n1116}, aksiyon (1117): {n1117}. Aksiyon: {action} "
            "(başarılı: {success}); kategori: {category}."
        ),
        "defender_note": (
            " Not: Defender'ın bir tehdit tespit etmesi, tehdidin başarıyla çalıştığı veya "
            "tamamen temizlendiği anlamına gelmez; aksiyon/sonuç alanları incelenmelidir."
        ),
        # MFT (grouped)
        "mft_title_suffix": "{title} — {total} dosya",
        "mft_desc": "{summary} Toplam {total} dosya. Örnekler: {examples}.",
        "mft_more": " (Raporda ilk {shown} dosya listelenir, {extra} tane daha var.)",
        "mft_timestomp_title": "Zaman damgası manipülasyonu (timestomp)",
        "mft_timestomp_summary": (
            "Çalıştırılabilir dosyalarda zaman damgası manipülasyonu (anti-forensics): SI (0x10) "
            "oluşturma zamanı, FN (0x30) oluşturma zamanından belirgin şekilde önce."
        ),
        "mft_timestomp_reco": (
            "Bu dosyaların kaynağını ve oluşturulma yöntemini araştırın; zaman damgası "
            "manipülasyonu anti-forensics göstergesidir. Dosyaları ve onları oluşturan "
            "süreçleri inceleyin."
        ),
        "mft_susp_title": "Şüpheli konumda çalıştırılabilir dosya",
        "mft_susp_summary": (
            "Geçici/genel/gizli konumlarda (Temp, Public, Recycle Bin, ProgramData kökü vb.) "
            "çalıştırılabilir dosyalar bulundu."
        ),
        "mft_susp_reco": (
            "Dosyaların meşru olup olmadığını doğrulayın; bu konumlardaki çalıştırılabilir "
            "dosyalar sıklıkla zararlı yazılım göstergesidir. İmza ve hash kontrolü yapın."
        ),
        "mft_ads_title": "Alternate Data Stream (ADS)",
        "mft_ads_summary": "Ana akış dışında alternatif veri akışları (ADS) tespit edildi.",
        "mft_ads_reco": (
            "ADS içeriklerini inceleyin (örn. 'dir /R', PowerShell 'Get-Item -Stream *'). "
            "Gizli yürütülebilir kod veya veri barındırabilirler."
        ),
        "mft_masq_title": "Sistem aracı taklidi",
        "mft_masq_summary": (
            "Kritik sistem işlemi adlarını taşıyan dosyalar güvenilir sistem dizinleri "
            "(System32/SysWOW64/WinSxS) dışında bulundu."
        ),
        "mft_masq_reco": (
            "Bu dosyalar büyük olasılıkla meşru sistem ikililerini taklit eden zararlı "
            "yazılımdır. İzole edin, hash/imza doğrulaması yapın ve çalıştıran süreçleri "
            "inceleyin."
        ),
        "mft_ext_title": "Gizlenmiş/çift uzantı",
        "mft_ext_summary": (
            "Aldatıcı dosya adları (çift uzantı, RTLO/Unicode hilesi veya uzantı öncesi dolgu "
            "boşluk) tespit edildi."
        ),
        "mft_ext_reco": (
            "Bu dosya adları kullanıcıyı yanıltmak için tasarlanmış olabilir; gerçek dosya "
            "türünü ve içeriğini doğrulayın."
        ),
        # Execution evidence / cross-artifact correlation (Prefetch/Amcache/MFT, T1204)
        "exec_susp_title": "Şüpheli konumdan program yürütme: {name}",
        "exec_susp_desc": (
            "Prefetch kayıtlarına göre '{path}' konumundaki '{name}' programı çalıştırıldı "
            "({n} yürütme kaydı, son: {last} UTC). Prefetch YALNIZCA yürütmeyi ve zamanını "
            "kanıtlar; dosyanın zararlı olduğunu veya yürütmenin bir kullanıcı eylemiyle "
            "başladığını kanıtlamaz (bu artefakt kullanıcı/SID taşımaz). Geçici/genel "
            "konumlardan yürütme incelemeyi gerektiren bir şüphe nedenidir."
        ),
        "exec_susp_reco": (
            "Zararlılık henüz doğrulanmadı: dosyayı izole edin, hash'ini bağımsız olarak "
            "hesaplayıp imza doğrulaması ve itibar/IOC sorgusu yapın. Yürütmeyi başlatan "
            "süreci ve hesabı belirlemek için süreç oluşturma kaydına (4688 / Sysmon 1) bakın."
        ),
        "presence_susp_title": "Şüpheli konumda program envanteri kaydı: {name}",
        "shim_susp_desc": (
            "ShimCache (AppCompatCache) kaydına göre '{path}' konumundaki '{name}' programı "
            "sistemdeydi. Kayıttaki zaman dosyanın son değiştirilme zamanıdır, çalıştırıldığı "
            "zaman DEĞİLDİR; Windows 10 / 11'de bu kayıt yürütme kanıtı da değildir ve "
            "zararlılık göstermez."),
        "presence_susp_desc": (
            "Amcache envanterine göre '{path}' konumundaki '{name}' programı sistemde "
            "kayıtlı{sha1_note}. Amcache YALNIZCA dosyanın varlığını ve kaydedilmiş "
            "özniteliklerini gösterir; yürütme kanıtı DEĞİLDİR ve zararlılık göstermez. "
            "Buradaki SHA1 de Amcache'in kaydettiği değerdir; bağımsız olarak hesaplanmamıştır."
        ),
        "presence_susp_sha1": " (SHA1: {sha1})",
        "xexec_title": "{name}: şüpheli konumdaki dosya çalıştırıldı (MFT + Prefetch doğrulaması)",
        "xexec_desc": (
            "İki bağımsız artefakt örtüşüyor: MFT, '{name}' dosyasının şüpheli bir konumda "
            "oluşturulduğunu; Prefetch/Amcache ise aynı dosyanın çalıştırıldığını gösteriyor "
            "({n} yürütme kanıtı). Örtüşme, dosyanın VARLIĞI ve YÜRÜTÜLDÜĞÜ olgusunu "
            "güçlendirir; dosyanın zararlı olduğunu doğrulamaz — bunun için hash/imza "
            "doğrulaması ve içerik analizi gerekir."
        ),
        "xexec_reco": (
            "Zararlılık henüz doğrulanmadı: dosyayı izole edin ve tam triyaj yapın — hash'ini "
            "bağımsız hesaplayıp bilinen-kötü listeleriyle karşılaştırın, imzasını doğrulayın, "
            "dosyayı oluşturan ve çalıştıran süreçleri/hesapları inceleyin."
        ),
        # Cross-engine corroboration (merged findings) — one combined sentence.
        "corr_note": " Bu bulgu ayrıca şu bağımsız kaynaklarla da doğrulandı: {details}.",
        # Brute force source attribution
        # Sigma rule findings
        "sigma_title": "{title} [Sigma]",
        "sigma_desc": (
            "{desc} — Sigma kuralı '{rule}' bu vakada {n} olayla eşleşti."
        ),
        "sigma_gist": " Özet: {gist}",
        "sigma_fps": " Olası yanlış pozitifler (kural notu): {fps}.",
        "sigma_reco": (
            "Eşleşen olayları inceleyin ve kuralın işaret ettiği tehdide göre müdahale edin; "
            "kural bir topluluk/müşteri kuralıysa eşiğini ortamınıza göre ayarlayın."
        ),
        # IOC list matches (offline threat intel)
        "ioc_title": "Bilinen-kötü gösterge eşleşmesi: {value} ({type})",
        "ioc_desc": (
            "Analist tarafından sağlanan gösterge listesindeki {type} değeri '{value}', bu "
            "vakadaki {n} olayla eşleşti.{note} Bilinen-kötü gösterge eşleşmesi yüksek "
            "öncelikli bir sinyaldir."
        ),
        "ioc_note": " Liste notu: {note}.",
        "ioc_reco": (
            "Eşleşen olayların geçtiği sistemleri izole edin; göstergenin kaynağı olan tehdit "
            "raporundaki müdahale adımlarını uygulayın ve göstergeyi engelleme listelerine "
            "ekleyin."
        ),
        # Benign classification (informational reasons)
        "proc_lsass_updater": (
            "Google Omaha tabanlı bir güncelleyici (Dropbox, Google, Brave …) kurulum "
            "sırasında geçici klasörden (Temp\\GUMxxxx.tmp) LSASS'ı sorgu yetkisiyle (0x1410) "
            "açtı; temiz kurulumlarda görülen olağan davranış. Dosyanın imzasını doğrulayın."),
        "benign_service": (
            "Bilinen meşru servis(ler) ({pretty}) beklenen sistem konumunda kuruldu; olağan "
            "yazılım/sürücü davranışı."
        ),
        "service_routine_title": "{host} üzerinde olağan yazılım servisi kurulumu",
        "service_routine_reason": (
            "Program Files altındaki bir programı ya da System32\\drivers altındaki bir "
            "sürücüyü, komut yorumlayıcısı veya kullanıcı klasörü içermeden çalıştıran {n} "
            "servis ({pretty}); olağan yazılım kurulumu. Kurumun kurulum kayıtlarıyla "
            "karşılaştırın."
        ),
        "benign_account": (
            "Yerleşik/sistem veya makine hesabı/hesapları ({pretty}); olağan Windows kurulum "
            "davranışı, tehdit değil."
        ),
    },
    "en": {
        "unknown_host": "unknown host",
        "unknown_account": "an unknown account",
        "unknown_source": "unknown",
        # Brute force (T1110)
        "bf_success_title": "Candidate successful brute-force: {account} (review required)",
        "bf_success_title_unknown": "Candidate successful brute-force: unknown account (review required)",
        "bf_success_desc": (
            "{n} failed logons (4625) for {who} on '{host}' occurred within {win} min, followed "
            "by a successful logon (4624) from the SAME remote source and logon type. This is a "
            "candidate account-compromise indicator; analyst verification is required to confirm."
        ),
        "bf_success_reco": (
            "Consider isolating the host, reset the account's credentials, and review all "
            "activity after the successful logon."
        ),
        "bf_attempt_title": "Brute-force attempts against {account}",
        "bf_attempt_title_unknown": "Brute-force attempts against an unknown account",
        "bf_attempt_desc": (
            "{n} failed logons (4625) for {who} on '{host}' within {win} min (no successful "
            "logon observed in the same context)."
        ),
        "bf_attempt_reco": (
            "Investigate the source of the attempts; apply an account-lockout policy and block "
            "the address if the source is external."
        ),
        # Local / non-remote authentication failures (UAC/batch/service; NOT remote compromise)
        "bf_local_title": "Local authentication failures for {account}",
        "bf_local_title_unknown": "Local authentication failures",
        "bf_local_desc": (
            "{n} failed logons for {who} on '{host}' followed by a successful logon from a LOCAL "
            "source (loopback/console/service). This is NOT remote account compromise; it is "
            "most likely local UAC/session behavior. Low confidence — an analyst should verify "
            "the context."
        ),
        "bf_local_reco": (
            "Verify whether the local/UAC logon behavior is expected; treat as low priority "
            "absent any remote-access indicator."
        ),
        # Correlation detail block appended to a brute-force finding's description.
        "bf_corr_target": "Target: {user} @ {host}",
        "bf_corr_source": "Source IP: {ip}; source workstation: {ws}; logon type: {lt}; "
                          "authentication package: {pkg}",
        "bf_corr_fails": "Failed attempts: {n} ({first} – {last} UTC)",
        "bf_corr_success": "Successful logon at: {t} UTC",
        "bf_corr_records": "Related EventRecordID: {ids}",
        # Password spraying (T1110.003)
        "spray_title": "Candidate password spraying from {source} ({n_users} accounts)",
        "spray_success_title": (
            "Candidate successful password spraying from {source} (review required)"
        ),
        "spray_desc": (
            "On '{host}', a single remote source ({source}) produced {n} failed logons (4625) "
            "against {n_users} distinct accounts within {win} min. Each account saw too few "
            "attempts to trip the per-account brute-force threshold — the pattern is "
            "consistent with password spraying. Targeted accounts: {users}."
        ),
        "spray_success_note": (
            " A SUCCESSFUL logon (4624) from the same source followed for: {users}."
        ),
        "spray_reco": (
            "Block the source address; verify MFA and password policy on every targeted "
            "account; reset the credentials of accounts that logged on successfully and "
            "review their post-logon activity."
        ),
        # Distributed / rotating-source brute force (T1110)
        "dbf_title": "Distributed brute force against {account} ({n_src} sources)",
        "dbf_success_title": (
            "Candidate successful distributed brute force against {account} (review required)"
        ),
        "dbf_desc": (
            "On '{host}', the account {account} received {n} failed logons (4625) from {n_src} "
            "distinct remote sources within {win} min. Each source made too few attempts to "
            "trip the per-source brute-force threshold — consistent with a distributed, "
            "IP-rotating attack. Sources: {sources}."
        ),
        "dbf_success_note": (
            " A SUCCESSFUL logon (4624) followed from one of these sources ({sources})."
        ),
        "dbf_reco": (
            "Verify account lockout and MFA; block the source addresses; if a logon "
            "succeeded, reset the account's credentials and review post-logon activity."
        ),
        # Hayabusa alerts (imported)
        "hayabusa_title": "{title} [Hayabusa]",
        "hayabusa_desc": (
            "Hayabusa raised {n} alert(s) for this rule on '{host}' ({first} – {last} UTC). "
            "The alert was evaluated by Hayabusa over the EVTX files and is only grouped "
            "here; analyst verification is required."
        ),
        "hayabusa_rule": " Rule file: {rule}.",
        "hayabusa_sample": " Sample details: {sample}",
        "hayabusa_reco": (
            "Review the underlying event records (EventRecordID) and verify the finding, "
            "ruling out the rule's known false positives."
        ),
        # Privileged group membership change (T1098)
        "privgrp_title": "Member added to a privileged group on {host}",
        "privgrp_desc": (
            "On '{host}', {n} membership addition(s) to privileged groups ({ids}) were "
            "observed: {changes}. The added accounts were not created in this window — "
            "a privilege escalation of an existing account must be verified against a "
            "change record."
        ),
        "privgrp_change": "{member} → {group} (by {actor})",
        "privgrp_reco": (
            "Verify the change against an approved request; if there is none, remove the "
            "membership, reset the credentials of the account that made the change and "
            "review the added account's subsequent activity."
        ),
        # Microsoft 365 / BEC
        "m365_act_forward": "forwards mail to: {targets}",
        "m365_act_hide": "deletes mail or moves it to a hidden folder",
        "m365_external_note": (
            " Targets that look external (domain differs from the user's; verify in tenants "
            "with several accepted domains): {targets}."
        ),
        "m365_rule_title": "Suspicious inbox rule in the mailbox of {user}",
        "m365_rule_desc": (
            "{n} inbox rule(s) were created/changed for {user}: {rules}. Rules that forward "
            "mail out or hide it from the victim are the most common step after a "
            "business-email compromise (BEC)."
        ),
        "m365_rule_reco": (
            "Disable the rule, reset the user's password and revoke all sessions, verify "
            "MFA, and review every other action from the IP that created the rule."
        ),
        "m365_fwd_title": "Forwarding configured on mailbox {mailbox}",
        "m365_fwd_desc": (
            "At {when} UTC, forwarding was set on mailbox {mailbox} with Set-Mailbox "
            "(target: {targets}; set by: {actors}). A copy of all incoming mail goes to the "
            "target."
        ),
        "m365_fwd_reco": (
            "Remove the forwarding, verify the acting account's rights and sessions, and "
            "consider blocking external forwarding tenant-wide."
        ),
        "m365_consent_title": "OAuth application consent by {user}: {app}",
        "m365_consent_desc": (
            "At {when} UTC, {user} granted {scope} consent to the application '{app}'. A "
            "malicious app keeps mail/file access even after a password reset (illicit "
            "consent grant)."
        ),
        "m365_consent_admin": "ADMIN (tenant-wide)",
        "m365_consent_user": "user-level",
        "m365_consent_reco": (
            "Verify the app's publisher and requested permissions; if unrecognized, remove "
            "the consent and the service principal and review the app's access logs."
        ),
        "m365_mfa_title": "MFA / security-info change on account {user}",
        "m365_mfa_desc": (
            "The authentication methods of {user} changed: {ops}. Attackers add their own "
            "MFA method to a compromised account for persistence."
        ),
        "m365_mfa_reco": (
            "Confirm the change with the user out of band; remove unrecognized methods and "
            "revoke sessions."
        ),
        "m365_spray_title": "Candidate password spraying against M365 from {ip} ({n_users} accounts)",
        "m365_spray_desc": (
            "{ip} produced {n} failed Microsoft 365 sign-ins (UserLoginFailed) against "
            "{n_users} distinct accounts within {win} min. Targeted accounts: {users}."
        ),
        "m365_spray_success_note": (
            " A SUCCESSFUL sign-in (UserLoggedIn) from the same IP followed for: {users}."
        ),
        # Microsoft Entra ID sign-ins
        "entra_hop_title": "Sign-ins from different countries in a short time for {user}",
        "entra_hop_line": "{t1} {c1} ({ip1}) → {t2} {c2} ({ip2}), {mins} min",
        "entra_hop_desc": (
            "{user} signed in successfully from different countries within {hours} h: {hops}. "
            "This can mean someone else is using the credentials; VPNs and mobile roaming are "
            "common false positives (location comes from the Entra export's Location field — "
            "no separate geo-IP database is used)."
        ),
        "entra_hop_reco": (
            "Confirm with the user out of band; for an unrecognized sign-in revoke sessions, "
            "reset the password and review activity from that IP."
        ),
        "entra_legacy_title": "Legacy-authentication sign-in to {user}",
        "entra_legacy_desc": (
            "{user} had {n} successful sign-in(s) over protocols that cannot do MFA since "
            "{first} UTC ({clients}; IP: {ips}). Legacy protocols bypass MFA and are the most "
            "common way in after password spraying."
        ),
        "entra_legacy_reco": (
            "Block legacy authentication tenant-wide with Conditional Access; confirm whether "
            "the sign-in came from an expected application."
        ),
        "entra_mfa_title": "Candidate MFA fatigue (push bombing) against {user}",
        "entra_mfa_desc": (
            "{user} had {n} denied/failed MFA requests between {first} and {last} UTC "
            "(IP: {ips}). An attacker holding the password may be spamming MFA prompts to "
            "get the user to approve one."
        ),
        "entra_mfa_success_note": (
            " A SUCCESSFUL sign-in followed at {when} UTC — the user may have approved a prompt."
        ),
        "entra_mfa_reco": (
            "Reset the password immediately (the attacker knows it), revoke sessions, enforce "
            "number-matching MFA and talk to the user."
        ),
        "entra_spray_title": "Candidate password spraying against Entra ID from {ip} ({n_users} accounts)",
        "entra_spray_desc": (
            "{ip} produced {n} wrong-password sign-ins (Entra error 50126 etc.) against "
            "{n_users} distinct accounts within {win} min. Targeted accounts: {users}."
        ),
        "entra_spray_success_note": (
            " A SUCCESSFUL sign-in from the same IP followed for: {users}."
        ),
        # External surfaces: VPN / SSH / firewall admin / cloud consoles
        "surf_vpn": "SSL-VPN",
        "surf_fw_admin": "Firewall admin interface",
        "surf_ssh": "SSH",
        "surf_screenshare": "macOS Screen Sharing (VNC)",
        "surf_aws": "AWS console",
        "surf_gws": "Google Workspace",
        "ext_bf_title": "{surface}: password guessing against {account}",
        "ext_bf_success_title": "{surface}: candidate successful password attack on {account} (review required)",
        "ext_bf_desc": (
            "On '{host}', the account {account} had {n} failed logins ({surface}) within {win} min. "
            "Sources: {sources}."
        ),
        "ext_spray_title": "{surface}: candidate password spraying from {source} ({n_users} accounts)",
        "ext_spray_success_title": (
            "{surface}: candidate successful password spraying from {source} (review required)"
        ),
        "ext_spray_desc": (
            "On '{host}', {source} produced {n} failed logins ({surface}) against {n_users} distinct "
            "accounts within {win} min. Accounts: {users}."
        ),
        "ext_success_note": " A SUCCESSFUL login followed: {who} ({when} UTC).",
        "ext_bf_reco": (
            "Block the source addresses; verify MFA and lockout policy on the targeted accounts; "
            "if a login succeeded, reset the password and review post-login activity."
        ),
        "ext_geo_title": "{surface}: sign-ins from different countries in a short time for {account}",
        "ext_geo_desc": (
            "{account} logged in successfully from different countries within {hours} h ({surface}): "
            "{hops}. VPN egress points and mobile roaming are possible false positives."
        ),
        # Linux
        "linux_priv_title": "Privileged Linux account change on {host}",
        "linux_priv_desc": (
            "On '{host}', accounts were added to privileged groups (sudo/wheel/admin/root): "
            "{changes}.{created}"
        ),
        "linux_priv_created": " Some of them were created in the same log: {users}.",
        "linux_priv_reco": (
            "Confirm the change was approved; otherwise lock the account and review "
            "authorized_keys and cron entries."
        ),
        "ssh_root_title": "Root SSH login from an external address on {host}",
        "ssh_root_desc": (
            "On '{host}', root logged in over SSH from non-internal addresses: {sources}. "
            "Direct root login should be disabled."
        ),
        "ssh_root_reco": (
            "Disable PermitRootLogin, review the root password and authorized_keys, and inspect "
            "the post-login command history."
        ),
        # Web
        "web_attack_title": "Web application attack attempts from {source}",
        "web_attack_desc": (
            "{source} sent {n} suspicious requests ({kinds}); {ok} of them got a 2xx response. "
            "Examples: {examples}."
        ),
        "web_attack_reco": (
            "Block the address; review the 2xx requests together with application logs and "
            "validate the affected parameters (add a WAF rule)."
        ),
        "web_shell_title": "Candidate web shell access: {target}",
        "web_shell_desc": (
            "{target} received {n} request(s) ({methods}; sources: {sources}); its name/location or "
            "parameters match web shell use.{example}"
        ),
        "web_shell_reco": (
            "Quarantine and inspect the file, check other new files in the same directory and "
            "when the file was written (MFT / file system)."
        ),
        "web_scan_title": "Automated scanner from {source}",
        "web_scan_desc": "{n} request(s) from {source} carry scanner signatures ({tools}).",
        "web_scan_reco": "Consider blocking the address; check the paths the scan targeted.",
        # Cloud control plane
        "cloud_title": "{scope}: {what}",
        "cloud_desc": "{n} operation(s) on {scope}: {lines}.",
        "cloud_root": "root account used",
        "cloud_logging": "audit logging / monitoring disabled or deleted",
        "cloud_priv": "identity and permission change",
        "cloud_open_fw": "network access opened to the whole internet",
        "cloud_runcmd": "remote command execution on a virtual machine",
        "cloud_suspicious_login": "suspicious sign-in alert",
        "cloud_oauth": "OAuth application authorized",
        "cloud_forward": "email forwarding setting changed",
        "cloud_reco": (
            "Verify the acting identity and source; if unapproved, revert the change, rotate the "
            "credentials and review the identity's other operations."
        ),
        # Ransomware
        "rw_inhibit_title": "System recovery inhibition commands on {host}",
        "rw_inhibit_desc": (
            "On '{host}', commands deleting shadow copies/backups or disabling recovery were seen: "
            "{commands}. This is a typical ransomware pre-encryption step."
        ),
        "rw_inhibit_reco": (
            "Isolate the system immediately, verify offline backups, and investigate the process "
            "and account that ran the command."
        ),
        "rw_encrypt_title": "Mass file encryption indicator on {host}",
        "rw_encrypt_desc": (
            "On '{host}', {n} files with the '{ext}' extension appeared/changed in {dirs} directories "
            "within {win} min ({first} – {last} UTC). Examples: {examples}."
        ),
        "rw_note_title": "Ransom note files on {host}",
        "rw_note_desc": "On '{host}', ransom-note named files appeared in {dirs} directories: {names}.",
        "rw_reco": (
            "Isolate the affected systems, trace initial access backwards from the encryption "
            "start time, and start the backup restore plan."
        ),
        # EDR alerts
        "edr_title": "{title} [{vendor}]",
        "edr_desc": (
            "{vendor} raised {n} alert(s) for this detection on '{host}' ({first} – {last} UTC). "
            "The alert was produced by the EDR and is only grouped here; analyst verification is "
            "required."
        ),
        "edr_cmd": " Sample command line: {cmd}",
        "edr_reco": (
            "Verify the alert against the process tree and timeline in the EDR console; isolate the "
            "device through the EDR if needed."
        ),
        # Enterprise: IPS, database, proxy
        "surf_db": "Database",
        "ips_title": "{signature} [{vendor} IPS]",
        "ips_desc": (
            "{vendor} raised {n} alert(s) for this signature on '{host}' ({first} – {last} UTC); "
            "{allowed} of them were NOT blocked. Sources: {sources}."
        ),
        "ips_reco": (
            "Verify the unblocked traffic against the target system's logs; if the signature points "
            "to a real exploit, investigate the target and block the source."
        ),
        "db_cfg_title": "Dangerous database feature enabled on {host}",
        "db_cfg_desc": (
            "SQL Server features that allow command execution were enabled: {changes}. Attackers "
            "enable features such as xp_cmdshell to run operating-system commands."
        ),
        "db_cfg_reco": (
            "Verify the session and time against SQL Server audit records; if unapproved, disable the "
            "feature and review the commands executed on the server."
        ),
        "exfil_title": "{who}: traffic to file-sharing services",
        "exfil_desc": (
            "{who} connected {n} time(s) to file-sharing / paste services: {domains} "
            "({first} – {last} UTC). This may indicate data exfiltration; verify whether it is "
            "sanctioned business use."
        ),
        "exfil_reco": (
            "Confirm with the user and DLP records; if unsanctioned, block the services and review "
            "the files accessed in that period (LNK/Jump Lists, file-server logs)."
        ),
        "tunnel_title": "{who}: connection to a tunnelling service",
        "tunnel_desc": (
            "{who} connected {n} time(s) to tunnelling / reverse-connection services: {domains}. "
            "These services are abused to expose internal systems and for command and control."
        ),
        "tunnel_reco": "Identify the process and user behind the connection; block it if unsanctioned.",
        "zeek_title": "Network monitoring (Zeek) notice: {note}",
        "zeek_desc": ("Zeek raised '{note}' {n} time(s) ({first} – {last}). "
                      "Sources: {sources}. Example: {sample}"),
        "zeek_reco": ("Verify the traffic behind the notice and the source addresses; for a scan "
                      "or password guessing, block the source and review the targets."),
        "dnstun_title": "Possible DNS tunnelling: {client} → {domain}",
        "dnstun_desc": ("{client} queried {n} distinct long sub-domains of {domain} (average "
                        "{avg} characters; {first} – {last}). This pattern is typical of data "
                        "exfiltration or command and control over DNS."),
        "dnstun_reco": ("Identify the querying process; if the domain is unknown, block it in DNS "
                        "and examine the client for malware."),
        "netexfil_title": "Large outbound transfer: {src} → {dst} ({mb} MB)",
        "netexfil_desc": ("Internal address {src} sent {mb} MB in total to external address {dst} "
                          "over {n} connection(s) (destination ports: {ports}; {first} – {last})."),
        "netexfil_reco": ("Establish who owns the destination and whether the transfer is a "
                          "business need; if not, scope the data that left."),
        "ot_operate_title": "OT: control command to a field device — {master} ({proto})",
        "ot_write_title": "OT: field-device parameter changed — {master} ({proto})",
        "ot_restart_title": "OT: field-device restart / stop — {master} ({proto})",
        "ot_desc": ("{master} sent {n} command(s); devices: {devices}; functions: {functions} "
                    "({first} – {last}).{note}"),
        "ot_unlisted": " This address is NOT one of the configured engineering workstations.",
        "reg_auto_title": "Registry persistence: {what} — {host}",
        "reg_auto_desc": ("{n} suspicious autostart entr(y/ies) in the registry (time is the "
                          "key's last-write time): {entries}"),
        "reg_auto_reco": ("Quarantine and hash the file the entry starts; if unauthorised, remove "
                          "the entry and investigate the sessions and processes around the time "
                          "it was written."),
        "reg_weak_title": "Security setting weakened: {what} — {host}",
        "reg_weak_desc": ("{n} loosened security setting(s) in the registry (time is the key's "
                          "last-write time): {entries}"),
        "reg_weak_reco": ("Check whether corporate policy (GPO / Intune) set it; if not, restore "
                          "the default and identify the account that changed it."),
        "reg_label_T1547.001": "Run / RunOnce key",
        "reg_label_T1547.004": "Winlogon Shell / Userinit",
        "reg_label_T1546.012": "IFEO debugger / SilentProcessExit",
        "reg_label_T1546.008": "accessibility-binary hijack (sethc / utilman)",
        "reg_label_T1546.010": "AppInit_DLLs",
        "reg_label_T1543.003": "suspicious service path",
        "reg_label_T1562.001": "Microsoft Defender disabled / excluded",
        "reg_label_T1548.002": "UAC disabled",
        "reg_label_T1112": "WDigest clear-text credential caching",
        "reg_label_T1021.002": "remote admin with local accounts",
        "reg_label_T1021.001": "RDP enabled",
        "proc_office_title": "Office / PDF application started a shell — {host}",
        "proc_office_desc": ("An Office or PDF application started a shell / script host {n} "
                             "time(s) ({first} – {last}): {lines}. This is the typical first step "
                             "of an attack that starts with a macro or malicious document."),
        "proc_office_reco": ("Find the document and the e-mail that delivered it; quarantine what "
                             "the command downloaded and check other recipients of the same "
                             "document."),
        "proc_cred_title": "Credential dumping: {what} — {host}",
        "proc_cred_desc": "{n} command(s) indicate credential dumping ({first} – {last}): {lines}",
        "proc_cred_reco": ("Reset the passwords of every account that logged on to this system "
                           "(privileged accounts and krbtgt included); trace where the dump "
                           "went."),
        "proc_lsass_title": "Suspicious access to LSASS memory — {host}",
        "proc_lsass_desc": ("A non-system process opened LSASS with read access {n} time(s) "
                            "({first} – {last}): {lines}"),
        "proc_lsass_reco": ("Quarantine the accessing process; reset the passwords of accounts "
                            "that logged on here and enable LSA protection (RunAsPPL)."),
        "proc_lolbin_title": "Living-off-the-land abuse: {what} — {host}",
        "proc_lolbin_desc": ("Built-in Windows tools were used {n} time(s) to download or run code "
                             "({first} – {last}): {lines}"),
        "proc_lolbin_reco": ("Identify the downloaded files and contacted addresses; block the "
                             "addresses and quarantine the files."),
        "proc_remote_title": "Remote command execution: {what} — {host}",
        "proc_remote_desc": ("Commands were run on other systems from this one {n} time(s) "
                             "({first} – {last}): {lines}"),
        "proc_remote_reco": ("Identify the target systems and review the processes and services "
                             "created there in the same window; if it is not authorised "
                             "administration, lock the account used."),
        "proc_disc_title": "Reconnaissance command burst — {host}",
        "proc_disc_desc": ("{n} reconnaissance command(s) in a short time ({first} – {last}): "
                           "{lines}. Attackers map the network and privileged accounts like this "
                           "after initial access."),
        "proc_disc_reco": ("Confirm whether the account is expected to do this; if not, end the "
                           "session and investigate the account."),
        "sysmon_lsassdump_title": "LSASS memory dump file created — {host}",
        "sysmon_lsassdump_desc": "{n} dump (.dmp) file(s) named after LSASS were written ({first} – {last}): {lines}. An LSASS dump holds the password hashes and tickets of logged-on users.",
        "sysmon_lsassdump_reco": "Quarantine the dump and the process that wrote it, check whether it was copied off, and reset the passwords of accounts logged on to this system.",
        "sysmon_lsassobj_title": "Read access to LSASS requested — {host}",
        "sysmon_lsassobj_desc": "A process outside Windows / Program Files requested read access to LSASS {n} time(s) ({first} – {last}): {lines}.",
        "sysmon_lsassobj_reco": "Quarantine the process; reset the passwords of logged-on accounts and enable LSA protection (RunAsPPL).",
        "sysmon_wdigest_title": "WDigest clear-text credential storage enabled — {host}",
        "sysmon_wdigest_desc": "WDigest UseLogonCredential was set to 1 ({n} time(s), {first} – {last}): {lines}. This makes later logons keep their passwords in memory as clear text.",
        "sysmon_wdigest_reco": "Set the value back to 0, investigate the process and account that changed it, and reset the passwords of accounts that logged on since.",
        "sysmon_lsapkg_title": "LSA package list changed — {host}",
        "sysmon_lsapkg_desc": "The LSA security / authentication / notification packages were changed {n} time(s) ({first} – {last}): {lines}. A DLL loaded into LSASS sees every password entered.",
        "sysmon_lsapkg_reco": "Identify and quarantine the added DLL, restore the default value and reboot; reset passwords.",
        "sysmon_dsrm_title": "DSRM administrator password changed — {host}",
        'sysmon_dsrm_desc': "The domain controller's Directory Services Restore Mode password was set {n} time(s) ({first} – {last}): {lines}. Attackers use it as a persistent backdoor to the domain controller.",
        "sysmon_dsrm_reco": "Confirm whether the change was planned; if not, reset the DSRM password and check DsrmAdminLogonBehavior.",
        "sysmon_inject_title": "Remote thread injected into another process — {host}",
        "sysmon_inject_desc": "A process outside the system folders, or a Windows program that never does this on clean systems (PowerShell, a script host, rundll32), started a thread in another process {n} time(s) ({first} – {last}): {lines}. This is the typical trace of code injection.",
        "sysmon_inject_reco": "Investigate the source and target processes and quarantine the source file; if the target is LSASS or a password manager, change the passwords it holds.",
        "sysmon_autorun_title": "Suspicious autostart registry value — {host}",
        "sysmon_autorun_desc": "Run / Winlogon / IFEO Debugger values were set {n} time(s) to a script host, a URL or a user folder ({first} – {last}): {lines}.",
        "sysmon_autorun_reco": "Inspect and quarantine the file the value points to and remove the entry; investigate the process that set it.",
        "sysmon_defoff_title": "Defender protections switched off in the registry — {host}",
        "sysmon_defoff_desc": "Defender protection switches were set to off (1) {n} time(s) ({first} – {last}): {lines}.",
        "sysmon_defoff_reco": "Turn the protections back on, investigate the process and account that changed them, and scan files run since then.",
        "proc_label_T1003.001": "LSASS memory",
        "proc_label_T1003.002": "SAM / SECURITY hive",
        "proc_label_T1003.003": "NTDS.dit (domain database)",
        "proc_label_T1105": "file download",
        "proc_label_T1218": "signed-binary proxy execution",
        "proc_label_T1059.001": "encoded PowerShell",
        "proc_label_T1047": "WMI",
        "proc_label_T1569.002": "PsExec / remote service",
        "proc_label_T1021.006": "WinRM",
        "proc_label_T1053.005": "remote scheduled task",
        "srum_title": "High upload volume (SRUM): {app} — {user} ({size} / 24 h)",
        "srum_desc": ("Per SRUM, {app} ({why}) sent {size} in total as {user} between {first} "
                      "and {last} over {n} hourly interval(s); {peak} in the busiest hour. SRUM "
                      "keeps hourly totals per application, not the destination address."),
        "srum_why_path": "a program running from outside Windows / Program Files",
        "srum_why_tool": "a known file-transfer / cloud-sync tool",
        "srum_reco": ("Establish who ran the application and why, and where the data went "
                      "(proxy / firewall logs); examine the program file and its hash "
                      "(Amcache / $MFT)."),
        "share_title": "Other hosts' administrative shares browsed — {host}",
        "share_desc": ("Per ShellBags, administrative shares (C$ / ADMIN$) were opened {n} "
                       "time(s); targets: {targets} ({first} – {last}). Folders: {paths}"),
        "share_reco": ("Review logons and file copies on the target systems in the same window; "
                       "if it is not authorised administration, lock the account."),
        "camp_title": "Attack spread across {n} systems: {path}",
        "camp_desc": ("{n} systems with findings ({hosts}) are linked by remote logons or "
                      "admin-share access; first activity {first}. Hops (record count): {hops}. "
                      "Treat them together as parts of one intrusion."),
        "camp_reco": ("Isolate all listed systems together; reset the passwords of the accounts "
                      "used for the hops and check the other systems those accounts reached."),
        "chain_title": "Multi-stage intrusion chain — {host}: {chain}",
        "chain_desc": ("On {host}, {n} findings between {first} and {last} cover {k} distinct "
                       "attack stages. Treat them as steps of one intrusion, not as separate "
                       "events. Sequence: {steps}"),
        "chain_reco": ("Isolate the system; verify each finding of the chain in order, identify "
                       "the initial access point and the compromised accounts; hunt for the same "
                       "indicators on other systems."),
        "tool_offensive_title": "Attack tool: {tool} — {host}",
        "tool_dual_title": "Tool favoured by attackers: {tool} — {host}",
        "tool_rmm_title": "Remote-access software: {tool} — {host}",
        "tool_desc": ("{tool} {evidence} (sources: {sources}; {n} record(s); {first} – {last}). "
                      "Paths: {paths}."),
        "tool_ran": "was EXECUTED on this system",
        "tool_present": "is present on this system (no record of execution)",
        "tool_rmm_note": (" If your organisation sanctions it, add it to "
                          "tools_inventory.approved_remote_tools in detections.yaml."),
        "tool_offensive_reco": ("Establish who ran the tool and when from process-creation and "
                                "logon records; reset the passwords of accounts on this system and "
                                "of those the tool could reach."),
        "tool_dual_reco": ("Confirm whether authorised IT staff used the tool; ransomware crews use "
                           "it for reconnaissance / exfiltration."),
        "tool_rmm_reco": ("Confirm the software is sanctioned; if not, remove it and review the "
                          "connections and sessions since it was installed."),
        "rb_mass_title": "Mass file deletion: {n} files — {host}",
        "rb_mass_desc": ("{n} files were sent to the Recycle Bin in a short time ({first} – "
                         "{last}). This can be clean-up to hide traces or before ransomware."),
        "rb_arch_title": "Deleted archives / dumps — {host}",
        "rb_arch_desc": ("{n} archive, backup or dump file(s) were deleted: {files}. Data staged "
                         "for exfiltration and then removed looks like this."),
        "rb_reco": ("Recover the deleted files from the Recycle Bin ($R files) or $MFT and review "
                    "their content; identify the deleting account (SID)."),
        "ipdl_title": "Program / script downloaded from an IP address — {who}",
        "ipdl_desc": ("{who} requested {n} executable / script file(s) from a bare IP address "
                      "instead of a domain ({first} – {last}): {urls}"),
        "ipdl_reco": ("Locate and hash the downloaded files; block the IP address and check "
                      "whether the file was run (Prefetch / Amcache)."),
        "ot_no_list": (" No engineering-workstation list (ot.engineering_hosts) is configured, so "
                       "every writing master is reported; add the expected HMI / EWS to the list."),
        "ot_reco": ("Check the commands against the operations shift log; if unauthorised, "
                    "isolate the source from the OT network and compare device programs / set "
                    "points with a known-good backup."),
        # RDP (T1021.001)
        "rdp_title": "RDP session from an unusual source on {host}",
        "rdp_desc": "{n} RDP sessions (4624, logon type 10) on '{host}'; source: {sources}.",
        "rdp_reco": (
            "Verify the RDP sessions are authorized; restrict RDP access and require VPN/MFA "
            "for remote access."
        ),
        # Off-hours logon (T1078)
        "offhours_title": "Off-hours interactive logon on {host}",
        "offhours_desc": (
            "{n} interactive logons outside working hours ({start}-{end} {tz}); user(s): {users}."
        ),
        "offhours_reco": (
            "Verify whether the logons are expected; compare against user shift schedules."
        ),
        # Service install (T1543.003)
        "service_title": "Service installation on {host}",
        "service_desc": "{n} service-installation events (7045/4697) on '{host}'.",
        "service_desc_bins": " Executables: {bins}",
        "service_reco": (
            "Verify the service is legitimate; inspect the binary path, signer, and creating "
            "account."
        ),
        # Scheduled task (T1053.005)
        "schtask_title": "Scheduled task created on {host}",
        "schtask_desc": "{n} scheduled-task creation events (4698) on '{host}'.",
        "schtask_reco": (
            "Review the task's action and trigger; remove unauthorized persistence."
        ),
        # Log clearing (T1070.001)
        "logclear_title": "Event log cleared on {host}",
        "logclear_desc": (
            "{n} log-clearing events (1102/104) on '{host}' — possible anti-forensics."
        ),
        "logclear_reco": (
            "Treat as anti-forensics: preserve the remaining logs and investigate the account "
            "that cleared them."
        ),
        # Account creation + group add (T1136/T1098)
        "account_title": "New account added to a {priv}group on {host}",
        "account_priv": "privileged ",
        "account_desc": (
            "{n} account creations (4720) on '{host}' followed by group-membership changes "
            "({ids}) within {win} min{admin}.{accounts}"
        ),
        "account_admin_note": " (including a privileged group)",
        "account_accounts_text": " Created account(s): {accounts}.",
        "account_match_sid": "SID match",
        "account_match_name": "username match (no SID)",
        "account_corr_line": (
            "Created account: {account} (SID: {account_sid}); added member: {member} "
            "(SID: {member_sid}); target group: {group} (SID: {group_sid}); verified by: "
            "{method}; EventRecordID: {records}"
        ),
        "account_oobe_reason": (
            "Windows setup (first start, OOBE): SYSTEM created '{user}' with the RID "
            "right after setup's temporary defaultuser0 account and added it to "
            "Administrators; this is the machine's first user. Confirm the install "
            "time fits the case timeline."
        ),
        "account_reco": (
            "Verify the accounts were created through an approved process; disable unrecognized "
            "accounts and review the creating account."
        ),
        # Suspicious PowerShell (T1059.001)
        "ps_title": "Suspicious PowerShell on {host}",
        "ps_desc": (
            "{n} PowerShell ScriptBlock events (4104) containing suspicious keywords on "
            "'{host}': {hits}."
        ),
        "ps_reco": (
            "Review the full script blocks; investigate downloaded payloads and any persistence "
            "the script established."
        ),
        "ps_choco_title": "Chocolatey install scripts on {host}",
        "ps_choco_reason": (
            "{n} PowerShell script block(s) are the Chocolatey package manager's own "
            "install/helper scripts: only chocolatey.org addresses and scripts from "
            "Chocolatey's folder. Confirm the Chocolatey install was approved."
        ),
        "ps_detail": (
            " First suspicious script excerpt: \"{excerpt}\". Path: {path}. ScriptBlockId: {sbid}. "
            "(The full script stays in the source EVTX, referenced by EventRecordID.)"
        ),
        # Defender (T1204)
        "defender_title": "Defender threat detection on {host}",
        "defender_desc": "{n} Microsoft Defender detections (1116/1117) on '{host}'.",
        "defender_desc_threats": " Threats: {threats}",
        "defender_reco": (
            "Verify the detection was remediated; investigate the source and scope, and confirm "
            "the threat was removed, not merely detected."
        ),
        "defender_detail": (
            " Detections (1116): {n1116}, actions (1117): {n1117}. Action: {action} "
            "(succeeded: {success}); category: {category}."
        ),
        "defender_note": (
            " Note: Defender detecting a threat does not mean the threat executed "
            "successfully or was fully remediated; review the action/result fields."
        ),
        # MFT (grouped)
        "mft_title_suffix": "{title} — {total} files",
        "mft_desc": "{summary} {total} files in total. Examples: {examples}.",
        "mft_more": " (The first {shown} files are listed; {extra} more exist.)",
        "mft_timestomp_title": "Timestamp manipulation (timestomp)",
        "mft_timestomp_summary": (
            "Timestamp manipulation on executables (anti-forensics): the SI (0x10) creation "
            "time predates the FN (0x30) creation time by a large margin."
        ),
        "mft_timestomp_reco": (
            "Investigate the origin and creation method of these files; timestamp manipulation "
            "is an anti-forensics indicator. Examine the files and the processes that created "
            "them."
        ),
        "mft_susp_title": "Executable in a suspicious location",
        "mft_susp_summary": (
            "Executable files were found in temporary/public/hidden locations (Temp, Public, "
            "Recycle Bin, ProgramData root, etc.)."
        ),
        "mft_susp_reco": (
            "Verify whether the files are legitimate; executables in these locations are "
            "frequently a malware indicator. Check signatures and hashes."
        ),
        "mft_ads_title": "Alternate Data Stream (ADS)",
        "mft_ads_summary": "Alternate data streams (ADS) beyond the main stream were detected.",
        "mft_ads_reco": (
            "Inspect the ADS contents (e.g. 'dir /R', PowerShell 'Get-Item -Stream *'). They "
            "may hold hidden executable code or data."
        ),
        "mft_masq_title": "System tool masquerade",
        "mft_masq_summary": (
            "Files bearing critical system-process names were found outside the trusted system "
            "directories (System32/SysWOW64/WinSxS)."
        ),
        "mft_masq_reco": (
            "These files are most likely malware masquerading as legitimate system binaries. "
            "Isolate them, verify hash/signature, and examine the processes that ran them."
        ),
        "mft_ext_title": "Disguised / double extension",
        "mft_ext_summary": (
            "Deceptive file names (double extension, RTLO/Unicode trick, or padding spaces "
            "before the extension) were detected."
        ),
        "mft_ext_reco": (
            "These file names may be designed to deceive the user; verify the real file type "
            "and contents."
        ),
        # Execution evidence / cross-artifact correlation (Prefetch/Amcache/MFT, T1204)
        "exec_susp_title": "Program executed from a suspicious location: {name}",
        "exec_susp_desc": (
            "According to Prefetch records, '{name}' at '{path}' was executed ({n} run "
            "record(s), last: {last} UTC). Prefetch proves ONLY that it ran and when; it does "
            "not prove the file is malicious, nor that a user action started it (the artifact "
            "carries no user/SID). Execution from temporary/public locations is a reason to "
            "investigate, not a verdict."
        ),
        "exec_susp_reco": (
            "Maliciousness is NOT yet established: isolate the file, compute its hash "
            "independently, verify its signature and check it against reputation/IOC sources. "
            "To identify the process and account that launched it, review process-creation "
            "records (4688 / Sysmon 1)."
        ),
        "presence_susp_title": "Program inventory entry in a suspicious location: {name}",
        "shim_susp_desc": (
            "According to the ShimCache (AppCompatCache), '{name}' at '{path}' was on the "
            "system. The time recorded is the file's last modification, NOT when it ran; on "
            "Windows 10 / 11 the entry is not execution evidence either, and says nothing "
            "about maliciousness."),
        "presence_susp_desc": (
            "According to the Amcache inventory, '{name}' at '{path}' was registered on the "
            "system{sha1_note}. Amcache shows ONLY that the file was present and what "
            "attributes were recorded; it is NOT execution evidence and says nothing about "
            "maliciousness. The SHA1 shown is the value Amcache recorded — it was not computed "
            "independently."
        ),
        "presence_susp_sha1": " (SHA1: {sha1})",
        "xexec_title": "{name}: suspicious file was executed (MFT + Prefetch corroboration)",
        "xexec_desc": (
            "Two independent artifacts corroborate: the MFT shows '{name}' was created in a "
            "suspicious location, and Prefetch/Amcache records show the same file was executed "
            "({n} execution-evidence event(s)). The overlap strengthens that the file EXISTED "
            "and RAN; it does not confirm the file is malicious — that requires hash/signature "
            "verification and content analysis."
        ),
        "xexec_reco": (
            "Maliciousness is NOT yet established: isolate the file and perform full triage — "
            "compute its hash independently and compare it against known-bad lists, verify its "
            "signature, and examine the processes/accounts that created and executed it."
        ),
        # Cross-engine corroboration (merged findings) — one combined sentence.
        "corr_note": " This finding was additionally corroborated by independent sources: {details}.",
        # Brute force source attribution
        # Sigma rule findings
        "sigma_title": "{title} [Sigma]",
        "sigma_desc": (
            "{desc} — Sigma rule '{rule}' matched {n} event(s) in this case."
        ),
        "sigma_gist": " Özet: {gist}",
        "sigma_fps": " Possible false positives (rule note): {fps}.",
        "sigma_reco": (
            "Review the matched events and respond according to the threat the rule describes; "
            "if it is a community/customer rule, tune its threshold for your environment."
        ),
        # IOC list matches (offline threat intel)
        "ioc_title": "Known-bad indicator match: {value} ({type})",
        "ioc_desc": (
            "The {type} indicator '{value}' from the analyst-supplied IOC list matched {n} "
            "event(s) in this case.{note} A known-bad indicator match is a high-priority "
            "signal."
        ),
        "ioc_note": " List note: {note}.",
        "ioc_reco": (
            "Isolate the systems where the matching events occurred; follow the response steps "
            "from the threat report the indicator came from, and add the indicator to blocking "
            "lists."
        ),
        # Benign classification (informational reasons)
        "proc_lsass_updater": (
            "A Google Omaha-based updater (Dropbox, Google, Brave …) opened LSASS with query "
            "rights (0x1410) from its temporary folder (Temp\\GUMxxxx.tmp) while installing; "
            "normal behaviour seen on clean installs. Verify the file's signature."),
        "benign_service": (
            "Known legitimate service(s) ({pretty}) installed in an expected system location; "
            "normal software/driver behavior."
        ),
        "service_routine_title": "Routine software service installation on {host}",
        "service_routine_reason": (
            "{n} service(s) ({pretty}) running a program under Program Files or a driver "
            "under System32\\drivers, with no command interpreter or user folder; ordinary "
            "software installation. Compare with the organisation's install records."
        ),
        "benign_account": (
            "Built-in/system or machine account(s) ({pretty}); normal Windows setup behavior, "
            "not a threat."
        ),
    },
}


#: Texts of the rules added for the attack-corpus detection rate (sysmon.py,
#: privesc.py, adobjects.py, commands.py): key -> (TR title, TR description,
#: TR recommendation, EN title, EN description, EN recommendation). Merged into
#: ``MESSAGES`` below as ``<key>_title`` / ``<key>_desc`` / ``<key>_reco``, so the
#: two languages cannot drift apart. Descriptions take {n}, {first}, {last}, {lines}.
_RULE_TEXTS: dict[str, tuple[str, str, str, str, str, str]] = {
    # --- privesc.py -------------------------------------------------------
    "sysmon_uacreg": (
        "UAC atlatma için kayıt defteri yönlendirmesi (aday) — {host}",
        "Otomatik yükseltilen Windows programlarının okuduğu kullanıcıya özel bir komut "
        "işleyicisi, ortam değişkeni (windir / SystemRoot) ya da App Paths değeri {n} kez "
        "yazıldı ({first} – {last}): {lines}. Bu iz, yönetici onayı istemeden yüksek "
        "yetkiyle kod çalıştırmak (UAC atlatma) için bilinen bir yöntemle eşleşiyor.",
        "Değeri yazan süreci ve hesabı inceleyin, değeri silin; aynı oturumda yüksek "
        "yetkiyle başlatılan süreçleri gözden geçirin.",
        "Registry redirect used for UAC bypass (candidate) — {host}",
        "A per-user command handler, environment value (windir / SystemRoot) or App Paths "
        "entry read by auto-elevating Windows binaries was written {n} time(s) ({first} – "
        "{last}): {lines}. This matches a known way to run code elevated without a consent "
        "prompt (UAC bypass).",
        "Investigate the process and account that wrote the value and delete it; review "
        "processes started elevated in the same session."),
    "sysmon_uacproc": (
        "Otomatik yükseltilen program üzerinden kabuk / UAC atlatma izi — {host}",
        "Otomatik yükseltilen bir Windows programı kabuk ya da betik yorumlayıcısı başlattı, "
        "wusa /extract Windows klasörüne yazdı ya da sondaki boşluklu sahte bir "
        "'C:\\Windows \\' klasörü kullanıldı ({n} olay, {first} – {last}): {lines}.",
        "Başlatılan kabuğun yaptıklarını ve onu tetikleyen süreci inceleyin; sahte klasör "
        "ya da çıkarılan dosyalar varsa karantinaya alın.",
        "Shell started through an auto-elevating binary / UAC bypass trace — {host}",
        "An auto-elevating Windows binary started a shell or script host, wusa /extract "
        "wrote into the Windows folder, or a look-alike 'C:\\Windows \\' folder (trailing "
        "space) was used ({n} event(s), {first} – {last}): {lines}.",
        "Review what the started shell did and which process triggered it; quarantine the "
        "look-alike folder or extracted files if present."),
    "sysmon_sysshell": (
        "Sistem sürecinden kabuk başlatıldı — {host}",
        "Normalde kabuk başlatmayan bir sistem süreci (LSASS, SMSS, yazdırma biriktiricisi, "
        "WerFault, Winlogon ya da erişilebilirlik programı) {n} kez kabuk başlattı ({first} "
        "– {last}): {lines}. Bu, istismar ya da yapışkan tuşlar (sticky keys) tarzı bir "
        "arka kapı için adaydır.",
        "Kabuğun hangi hesapla ne çalıştırdığını inceleyin; erişilebilirlik programlarının "
        "ve IFEO kayıtlarının bütünlüğünü doğrulayın, sistemi yamalayın.",
        "Shell started by a system process — {host}",
        "A system process that does not normally start shells (LSASS, SMSS, the print "
        "spooler, WerFault, Winlogon or an accessibility binary) started a shell {n} "
        "time(s) ({first} – {last}): {lines}. This is a candidate for exploitation or a "
        "sticky-keys style backdoor.",
        "Check which account the shell ran as and what it executed; verify the integrity "
        "of accessibility binaries and IFEO entries, and patch the system."),
    "sysmon_webshell": (
        "Web / veritabanı sunucusu kabuk ya da keşif komutu başlattı — {host}",
        "Bir web sunucusu çalışan süreci ya da SQL Server, {n} kez kabuk veya keşif komutu "
        "başlattı ({first} – {last}): {lines}. Web kabuğu (web shell) ya da xp_cmdshell "
        "kullanımı için adaydır.",
        "Web kök dizininde yakın tarihli dosyaları ve sunucu erişim kayıtlarını inceleyin; "
        "SQL Server'da xp_cmdshell gerekli değilse kapatın.",
        "Web / database server started a shell or recon command — {host}",
        "A web-server worker process or SQL Server started a shell or reconnaissance "
        "command {n} time(s) ({first} – {last}): {lines}. Candidate web shell or "
        "xp_cmdshell use.",
        "Review recently changed files in the web root and the server access logs; "
        "disable xp_cmdshell on SQL Server if it is not needed."),
    "sysmon_remshell": (
        "Uzaktan yönetim altyapısından kabuk başlatıldı — {host}",
        "WMI sağlayıcısı, WinRS ya da DCOM ile başlatılan MMC {n} kez kabuk veya betik "
        "yorumlayıcısı başlattı ({first} – {last}): {lines}. Uzaktan komut çalıştırma "
        "(yanal hareket) için adaydır; yönetim araçları da aynı izi bırakabilir.",
        "Komutun hangi kaynaktan ve hangi hesapla geldiğini oturum açma olaylarıyla "
        "eşleştirin; beklenen yönetim işi değilse kaynak sistemi de inceleyin.",
        "Shell started through remote-management plumbing — {host}",
        "The WMI provider host, WinRS or DCOM-started MMC launched a shell or script host "
        "{n} time(s) ({first} – {last}): {lines}. Candidate remote command execution "
        "(lateral movement); management tools can leave the same trace.",
        "Match the command to logon events to find the source host and account; if it is "
        "not expected administration, investigate the source system too."),
    "sysmon_pipeimp": (
        "Adlandırılmış kanal ile kimlik taklidi (aday) — {host}",
        "İç içe '\\pipe\\' yolu içeren adlandırılmış kanal ya da bir kanala 'echo' yazan "
        "komut {n} kez görüldü ({first} – {last}): {lines}. Bu iz PrintSpoofer / Potato "
        "türü araçların ve Meterpreter getsystem'in SYSTEM yetkisi elde etme yöntemiyle "
        "eşleşiyor.",
        "Kanalı oluşturan süreci karantinaya alın; SeImpersonate yetkisine sahip servis "
        "hesaplarını ve o andan sonra SYSTEM ile çalışan süreçleri inceleyin.",
        "Named-pipe impersonation (candidate) — {host}",
        "A named pipe embedding a second '\\pipe\\' path, or a command echoing into a "
        "pipe, was seen {n} time(s) ({first} – {last}): {lines}. This matches how "
        "PrintSpoofer / Potato tools and Meterpreter getsystem obtain SYSTEM.",
        "Quarantine the process that created the pipe; review service accounts holding "
        "SeImpersonate and processes running as SYSTEM after that time."),
    "sysmon_dllhijack": (
        "Güvenilir programa yanlış klasörden DLL yüklendi — {host}",
        "Windows'un normalde System32'den yüklediği bir DLL başka bir klasörden yüklendi, "
        "wow64log.dll yüklendi ya da bir Windows programı geçici klasörden DLL yükledi "
        "({n} olay, {first} – {last}): {lines}. DLL ele geçirme / yan yükleme için adaydır.",
        "DLL dosyasının imzasını ve kaynağını doğrulayın; beklenmiyorsa karantinaya alın "
        "ve onu bırakan süreci inceleyin.",
        "DLL loaded from the wrong folder by a trusted binary — {host}",
        "A DLL that Windows normally loads from System32 was loaded from another folder, "
        "wow64log.dll was loaded, or a Windows binary loaded a DLL from a temporary "
        "folder ({n} event(s), {first} – {last}): {lines}. Candidate DLL hijacking / "
        "side-loading.",
        "Verify the DLL's signature and origin; if unexpected, quarantine it and "
        "investigate the process that dropped it."),
    "sysmon_accessib": (
        "Erişilebilirlik programı değiştirildi — {host}",
        "System32 altındaki bir erişilebilirlik programı (sethc, utilman, osk …) Windows "
        "güncelleme bileşenleri dışında bir süreç tarafından {n} kez yazıldı ({first} – "
        "{last}): {lines}. Oturum açma ekranından SYSTEM kabuğu açan bilinen bir arka "
        "kapıdır.",
        "Dosyanın karmasını özgün Windows dosyasıyla karşılaştırın, sfc /scannow ile "
        "onarın; dosyayı yazan süreci ve hesabı inceleyin.",
        "Accessibility binary replaced — {host}",
        "An accessibility binary in System32 (sethc, utilman, osk …) was written {n} "
        "time(s) by a process other than the Windows servicing stack ({first} – {last}): "
        "{lines}. This is a known backdoor that opens a SYSTEM shell from the logon screen.",
        "Compare the file hash with the genuine Windows file and repair it (sfc /scannow); "
        "investigate the process and account that wrote it."),
    "sysmon_spooldrv": (
        "Yazıcı sürücü klasörü kötüye kullanımı (aday) — {host}",
        "Yazdırma biriktiricisi dışındaki bir süreç spool\\drivers altına DLL bıraktı ya da "
        "bir yazıcının SpoolDirectory / CopyFiles modülü bu klasöre yönlendirildi ({n} "
        "olay, {first} – {last}): {lines}. Yazdırma biriktiricisi açıklarıyla yetki "
        "yükseltme için adaydır.",
        "DLL'i karantinaya alın, yazıcı ve sürücü listesini inceleyin; biriktirici "
        "güncellemelerini uygulayın ve gerekmeyen sistemlerde servisi kapatın.",
        "Printer driver folder abuse (candidate) — {host}",
        "A process other than the spooler dropped a DLL under spool\\drivers, or a "
        "printer's SpoolDirectory / CopyFiles module was pointed into it ({n} event(s), "
        "{first} – {last}): {lines}. Candidate privilege escalation through a print "
        "spooler flaw.",
        "Quarantine the DLL, review printers and drivers; apply spooler updates and "
        "disable the service where it is not needed."),
    # --- sysmon.py --------------------------------------------------------
    "sysmon_comhijack": (
        "Kullanıcıya özel COM nesnesi yönlendirmesi — {host}",
        "Kullanıcıya özel bir COM sınıfı, kullanıcının yazabildiği bir klasördeki dosyaya "
        "ya da TreatAs ile başka bir sınıfa yönlendirildi ({n} kez, {first} – {last}): "
        "{lines}. COM ele geçirme ile kalıcılık için adaydır.",
        "Gösterilen dosyayı inceleyip karantinaya alın ve kullanıcı kaydındaki CLSID "
        "anahtarını kaldırın.",
        "Per-user COM object redirected — {host}",
        "A per-user COM class was pointed at a file in a user-writable folder, or "
        "redirected with TreatAs ({n} time(s), {first} – {last}): {lines}. Candidate COM "
        "hijacking for persistence.",
        "Inspect and quarantine the referenced file and remove the CLSID key from the "
        "user hive."),
    "sysmon_samhidden": (
        "SAM'de '$' ile biten gizli yerel hesap — {host}",
        "SAM kayıt kovanında adı '$' ile biten bir yerel hesap {n} kez oluşturuldu "
        "({first} – {last}): {lines}. Bu tür adlar bazı listelemelerde görünmez.",
        "Hesabı devre dışı bırakıp kaldırın, oluşturan süreci ve oturumu inceleyin.",
        "Hidden local account ending in '$' in SAM — {host}",
        "A local account whose name ends in '$' was created in the SAM hive {n} time(s) "
        "({first} – {last}): {lines}. Such names are hidden from some listings.",
        "Disable and remove the account; investigate the process and session that "
        "created it."),
    "sysmon_samrid": (
        "SAM hesap kaydı LSASS dışında değiştirildi (RID ele geçirme adayı) — {host}",
        "Bir kullanıcının SAM 'F' değeri LSASS dışındaki bir süreç tarafından {n} kez "
        "yazıldı ({first} – {last}): {lines}. Bu, bir hesaba yönetici RID'i atama (RID "
        "hijacking) yöntemiyle eşleşiyor.",
        "Etkilenen hesabın RID'ini doğrulayın, hesabı devre dışı bırakın ve değişikliği "
        "yapan süreci inceleyin.",
        "SAM account record written outside LSASS (RID hijack candidate) — {host}",
        "A user's SAM 'F' value was written {n} time(s) by a process other than LSASS "
        "({first} – {last}): {lines}. This matches assigning an administrator RID to an "
        "account (RID hijacking).",
        "Verify the RID of the affected account, disable it and investigate the process "
        "that made the change."),
    "sysmon_samadmins": (
        "Yerel Administrators üyeliği değişti — {host}",
        "Yerel Administrators grubunun SAM kaydı {n} kez değişti ({first} – {last}): "
        "{lines}.",
        "Grup üyelerini listeleyip değişikliğin planlı olup olmadığını doğrulayın.",
        "Local Administrators membership changed — {host}",
        "The SAM record of the local Administrators group changed {n} time(s) ({first} – "
        "{last}): {lines}.",
        "List the group members and confirm whether the change was planned."),
    "sysmon_weaken": (
        "Güvenlik ayarı zayıflatıldı — {host}",
        "Güvenlikle ilgili bir kayıt defteri değeri zayıf değerine getirildi ({n} kez, "
        "{first} – {last}): {lines}. Örnekler: UAC kapatma, PowerShell / olay günlüğü "
        "kaydını kapatma, Office VBA nesne modeline erişim, güvenlik duvarını kapatma, "
        "port yönlendirme, AppInit / netsh yardımcı DLL'i.",
        "Değeri güvenli değerine döndürün; değişikliği yapan süreci ve hesabı, ayar "
        "kapalıyken oluşan etkinliği inceleyin.",
        "Security setting weakened — {host}",
        "A security-relevant registry value was set to its weak data ({n} time(s), "
        "{first} – {last}): {lines}. Examples: UAC off, PowerShell / event logging off, "
        "Office VBA object model access, firewall off, port forwarding, AppInit / netsh "
        "helper DLL.",
        "Restore the secure value; investigate the process and account that changed it "
        "and activity while the setting was off."),
    "sysmon_svcpath": (
        "Servis yolu kabuğa, kullanıcı klasörüne ya da uzak çalıştırma aracına işaret "
        "ediyor — {host}",
        "Bir servisin ImagePath değeri cmd / PowerShell çalıştıran, kullanıcının "
        "yazabildiği klasördeki, System32\\drivers dışındaki bir sürücüyü ya da PsExec "
        "türü bir aracı gösterecek şekilde {n} kez yazıldı ({first} – {last}): {lines}.",
        "Servisi ve gösterdiği dosyayı inceleyin; beklenmiyorsa servisi silin ve "
        "oluşturan hesabın oturumlarını araştırın.",
        "Service path points at a shell, user folder or remote-execution tool — {host}",
        "A service ImagePath was written {n} time(s) to run cmd / PowerShell, a binary "
        "in a user-writable folder, a driver outside System32\\drivers or a PsExec-style "
        "tool ({first} – {last}): {lines}.",
        "Inspect the service and the file it points at; if unexpected, delete the service "
        "and investigate the sessions of the account that created it."),
    "sysmon_lsaext": (
        "LSASS'a eklenti DLL'i yüklendi / tanımlandı — {host}",
        "NTDS DirectoryServiceExtPt değeri yazıldı ya da LSASS ağ yolundan veya Windows / "
        "Program Files dışından bir DLL yükledi ({n} olay, {first} – {last}): {lines}. "
        "LSASS içine yüklenen kod tüm kimlik bilgilerini görebilir.",
        "DLL'i karantinaya alın, değeri silip sistemi yeniden başlatın; bu sistemde oturum "
        "açmış hesapların parolalarını sıfırlayın.",
        "Extension DLL loaded into / registered for LSASS — {host}",
        "The NTDS DirectoryServiceExtPt value was written, or LSASS loaded a DLL from a "
        "network path or from outside Windows / Program Files ({n} event(s), {first} – "
        "{last}): {lines}. Code loaded into LSASS sees every credential.",
        "Quarantine the DLL, remove the value and reboot; reset the passwords of accounts "
        "that logged on to this system."),
    # --- adobjects.py -----------------------------------------------------
    "ad_uacflag": (
        "Hesap güvenlik bayrağı zayıflatıldı — {host}",
        "Bir hesapta 'parola gerekmez', 'Kerberos ön kimlik doğrulaması gerekmez', 'geri "
        "döndürülebilir parola', 'yalnızca DES', 'yetki devri için güvenilir' bayraklarından "
        "biri açıldı ya da yetki devri listesi yazıldı ({n} olay, {first} – {last}): "
        "{lines}.",
        "Değişikliğin planlı olup olmadığını doğrulayın; değilse bayrağı geri alın ve "
        "değişikliği yapan hesabı inceleyin.",
        "Account security flag weakened — {host}",
        "'Password not required', 'Kerberos pre-authentication not required', "
        "'reversible password encryption', 'DES only' or 'trusted for delegation' was "
        "switched on for an account, or a delegation list was written ({n} event(s), "
        "{first} – {last}): {lines}.",
        "Confirm whether the change was planned; if not, revert the flag and investigate "
        "the account that made it."),
    "ad_sidhist": (
        "Hesaba SID geçmişi (SID History) eklendi — {host}",
        "Bir hesabın SID History özniteliği {n} kez dolduruldu ({first} – {last}): "
        "{lines}. SID History, hesaba eklenen SID'in tüm yetkilerini verir; taşıma "
        "dışında kullanımı nadirdir.",
        "Eklenen SID'i ve hesabı inceleyin; etki alanı taşıması yoksa özniteliği temizleyin.",
        "SID History added to an account — {host}",
        "An account's SID History attribute was filled {n} time(s) ({first} – {last}): "
        "{lines}. SID History grants every right of the added SID; outside migrations it "
        "is rare.",
        "Investigate the added SID and the account; clear the attribute if no domain "
        "migration is under way."),
    "ad_deleg": (
        "Dizinde yetki devri (delegation) yazıldı — {host}",
        "msDS-AllowedToActOnBehalfOfOtherIdentity (kaynak tabanlı kısıtlı yetki devri) ya "
        "da msDS-AllowedToDelegateTo özniteliğine {n} kez değer eklendi ({first} – "
        "{last}): {lines}.",
        "Yetki devrinin planlı olup olmadığını doğrulayın; değilse değeri kaldırın ve "
        "yazan hesabı inceleyin.",
        "Delegation written in the directory — {host}",
        "A value was added {n} time(s) to msDS-AllowedToActOnBehalfOfOtherIdentity "
        "(resource-based constrained delegation) or msDS-AllowedToDelegateTo ({first} – "
        "{last}): {lines}.",
        "Confirm whether the delegation was planned; if not, remove the value and "
        "investigate the account that wrote it."),
    "ad_spnuser": (
        "Kullanıcı hesabına SPN eklendi — {host}",
        "Bir kullanıcı nesnesine servicePrincipalName {n} kez eklendi ({first} – "
        "{last}): {lines}. SPN'li kullanıcı hesaplarının parolası Kerberoasting ile "
        "çevrimdışı kırılmaya açıktır.",
        "SPN'in bir servise ait olup olmadığını doğrulayın; değilse kaldırın ve hesabın "
        "parolasını güçlü bir parolayla değiştirin.",
        "SPN added to a user account — {host}",
        "A servicePrincipalName was added {n} time(s) to a user object ({first} – "
        "{last}): {lines}. User accounts with an SPN can be Kerberoasted (offline "
        "password cracking).",
        "Confirm the SPN belongs to a real service; if not, remove it and set a strong "
        "password on the account."),
    "ad_adminsd": (
        "AdminSDHolder izinleri değiştirildi — {host}",
        "AdminSDHolder nesnesinin güvenlik tanımlayıcısı {n} kez değiştirildi ({first} – "
        "{last}): {lines}. Buradaki izinler tüm korunan yönetici hesaplarına kopyalanır.",
        "Eklenen izinleri inceleyip kaldırın; değişikliği yapan hesabı araştırın.",
        "AdminSDHolder permissions changed — {host}",
        "The security descriptor of AdminSDHolder was changed {n} time(s) ({first} – "
        "{last}): {lines}. Its permissions are copied to every protected admin account.",
        "Review and remove the added permissions; investigate the account that made the "
        "change."),
    "ad_rootacl": (
        "Etki alanı kökünün izinleri değiştirildi — {host}",
        "Etki alanı kök nesnesinin güvenlik tanımlayıcısı {n} kez değiştirildi ({first} – "
        "{last}): {lines}. Yeni izinler dizin çoğaltma (DCSync) haklarını içeriyorsa "
        "önem derecesi yüksektir.",
        "Eklenen ACE'leri inceleyin, çoğaltma haklarını yalnızca etki alanı "
        "denetleyicilerine bırakın; değişikliği yapan hesabı araştırın.",
        "Domain root permissions changed — {host}",
        "The security descriptor of the domain root object was changed {n} time(s) "
        "({first} – {last}): {lines}. Severity is high when the new permissions include "
        "directory replication (DCSync) rights.",
        "Review the added ACEs, keep replication rights to domain controllers only; "
        "investigate the account that made the change."),
    "ad_dcsync": (
        "Bilgisayar olmayan hesap dizin çoğaltma istedi (DCSync adayı) — {host}",
        "Dizin çoğaltma hakları (DS-Replication-Get-Changes) {n} kez bilgisayar hesabı "
        "olmayan bir hesap tarafından kullanıldı ({first} – {last}): {lines}. Etki alanı "
        "denetleyicileri kendi bilgisayar hesaplarıyla çoğaltır.",
        "Hesabı ve kaynak sistemi hemen inceleyin; krbtgt dahil ayrıcalıklı hesapların "
        "parolalarının ele geçirilmiş olabileceğini varsayın.",
        "Directory replication requested by a non-computer account (DCSync candidate) "
        "— {host}",
        "Directory replication rights (DS-Replication-Get-Changes) were used {n} time(s) "
        "by an account that is not a computer account ({first} – {last}): {lines}. Domain "
        "controllers replicate with their computer accounts.",
        "Investigate the account and its source system immediately; assume privileged "
        "account hashes, krbtgt included, may be compromised."),
    "ad_roguedc": (
        "Sahte etki alanı denetleyicisi kaydı izi (DCShadow adayı) — {host}",
        "Bir kullanıcı hesabı DS-Install-Replica hakkını kullandı, Sites altında yeni bir "
        "sunucu nesnesi oluşturuldu ya da bir bilgisayara çoğaltma SPN'i verildi ({n} "
        "olay, {first} – {last}): {lines}. Planlı bir DC kurulumu da aynı izi bırakır.",
        "Planlı bir DC kurulumu olup olmadığını doğrulayın; değilse ilgili sunucu "
        "nesnesini ve SPN'leri kaldırın, hesabı inceleyin.",
        "Rogue domain controller registration trace (DCShadow candidate) — {host}",
        "A user account used the DS-Install-Replica right, a server object was created "
        "under Sites, or a computer was given the replication SPN ({n} event(s), {first} "
        "– {last}): {lines}. A planned DC promotion leaves the same trace.",
        "Confirm whether a DC promotion was planned; if not, remove the server object and "
        "SPNs and investigate the account."),
    "ad_samspoof": (
        "Bilgisayar hesabı '$' olmadan yeniden adlandırıldı — {host}",
        "Bir bilgisayar hesabı sondaki '$' olmadan yeniden adlandırıldı ({n} kez, "
        "{first} – {last}): {lines}. Bu, CVE-2021-42278 / 42287 (sAMAccountName "
        "taklidi) ile etki alanı yöneticisi yetkisi alma yöntemiyle eşleşiyor.",
        "Hesabın adını geri alın, etki alanı denetleyicilerinin güncel olduğunu doğrulayın "
        "ve hesabı değiştiren kullanıcıyı inceleyin.",
        "Computer account renamed without '$' — {host}",
        "A computer account was renamed without its trailing '$' ({n} time(s), {first} – "
        "{last}): {lines}. This matches CVE-2021-42278 / 42287 (sAMAccountName spoofing) "
        "used to obtain domain admin rights.",
        "Restore the account name, confirm domain controllers are patched and investigate "
        "the user who changed it."),
    "ad_fakepc": (
        "Bilgisayar adı gibi görünen kullanıcı hesabı oluşturuldu — {host}",
        "Adı '$' ile biten bir kullanıcı hesabı {n} kez oluşturuldu ({first} – {last}): "
        "{lines}. Bu adlar bilgisayar hesabı gibi görünür ve bazı listelemelerde gizlenir.",
        "Hesabın amacını doğrulayın; beklenmiyorsa devre dışı bırakın ve oluşturan "
        "hesabı inceleyin.",
        "User account named like a computer created — {host}",
        "A user account whose name ends in '$' was created {n} time(s) ({first} – "
        "{last}): {lines}. Such names look like computer accounts and are hidden from some "
        "listings.",
        "Confirm the account's purpose; if unexpected, disable it and investigate the "
        "account that created it."),
    "ad_guest": (
        "Konuk (Guest) hesabı etkinleştirildi — {host}",
        "Yerleşik Konuk hesabı (RID 501) {n} kez etkinleştirildi ({first} – {last}): "
        "{lines}.",
        "Hesabı yeniden devre dışı bırakın ve etkinleştiren hesabı inceleyin.",
        "Guest account enabled — {host}",
        "The built-in Guest account (RID 501) was enabled {n} time(s) ({first} – {last}): "
        "{lines}.",
        "Disable the account again and investigate the account that enabled it."),
    "ad_trust": (
        "Etki alanı güveni eklendi — {host}",
        "Yeni bir etki alanı / orman güveni {n} kez kaydedildi ({first} – {last}): {lines}.",
        "Güvenin planlı olup olmadığını ve SID filtrelemesinin açık olduğunu doğrulayın.",
        "Domain trust added — {host}",
        "A new domain / forest trust was recorded {n} time(s) ({first} – {last}): {lines}.",
        "Confirm the trust was planned and that SID filtering is enabled."),
    "ad_right": (
        "Hassas kullanıcı hakkı atandı — {host}",
        "Bir etki alanı ya da yerel hesaba SeDebug / SeTcb / SeCreateToken / SeLoadDriver "
        "/ SeImpersonate gibi hassas bir hak {n} kez atandı ({first} – {last}): {lines}.",
        "Hakkın neden atandığını doğrulayın; gerekli değilse grup ilkesinden kaldırın.",
        "Sensitive user right granted — {host}",
        "A sensitive right such as SeDebug / SeTcb / SeCreateToken / SeLoadDriver / "
        "SeImpersonate was granted to a domain or local account {n} time(s) ({first} – "
        "{last}): {lines}.",
        "Confirm why the right was granted; if not needed, remove it from group policy."),
    "ad_bootcfg": (
        "Önyüklemede çekirdek hata ayıklama / test imzalama açık — {host}",
        "Önyükleme yapılandırmasında KernelDebug, TestSigning ya da "
        "DisableIntegrityChecks açık ({n} olay, {first} – {last}): {lines}. Bu ayarlar "
        "imzasız sürücü yüklemeye izin verir.",
        "Ayarın bir geliştirme makinesi için mi açıldığını doğrulayın; değilse bcdedit ile "
        "kapatın ve yüklü sürücüleri inceleyin.",
        "Kernel debugging / test signing on at boot — {host}",
        "KernelDebug, TestSigning or DisableIntegrityChecks is on in the boot "
        "configuration ({n} event(s), {first} – {last}): {lines}. These settings allow "
        "unsigned drivers to load.",
        "Confirm whether this is a development machine; if not, switch it off with "
        "bcdedit and review loaded drivers."),
    # --- commands.py ------------------------------------------------------
    "cmd_defoff": (
        "Güvenlik aracı / kayıt kapatma komutu — {host}",
        "Defender ayarlarını zayıflatan, Defender / güvenlik duvarı / olay günlüğü "
        "servisini kapatan, denetim ilkesini silen ya da olay günlüğünü temizleyen {n} "
        "komut görüldü ({first} – {last}): {lines}.",
        "Ayarları geri alın; komutu çalıştıran hesabı ve ayar kapalıyken gerçekleşen "
        "etkinliği inceleyin.",
        "Command switching off security tooling / logging — {host}",
        "{n} command(s) weakening Defender settings, disabling the Defender / firewall / "
        "event-log service, clearing the audit policy or clearing an event log were seen "
        "({first} – {last}): {lines}.",
        "Restore the settings; investigate the account that ran the command and activity "
        "while the setting was off."),
    "cmd_svcmod": (
        "Servis oluşturma / değiştirme komutu — {host}",
        "Servis oluşturan ya da bir servisin çalıştırılabilir yolunu, hata komutunu veya "
        "izinlerini değiştiren {n} komut görüldü ({first} – {last}): {lines}.",
        "Servisin gösterdiği dosyayı ve değişikliğin planlı olup olmadığını doğrulayın.",
        "Service created or re-pointed by command — {host}",
        "{n} command(s) creating a service or changing a service's binary path, failure "
        "command or permissions were seen ({first} – {last}): {lines}.",
        "Check the file the service points at and whether the change was planned."),
    "cmd_wmisub": (
        "WMI olay aboneliği oluşturuldu — {host}",
        "Kalıcı WMI olay aboneliği (root\\subscription) oluşturan ya da WMI olayı "
        "kaydeden {n} komut görüldü ({first} – {last}): {lines}.",
        "Get-WmiObject -Namespace root\\subscription ile filtre, tüketici ve bağlantıları "
        "listeleyin; beklenmeyenleri kaldırın.",
        "WMI event subscription created — {host}",
        "{n} command(s) creating a permanent WMI event subscription (root\\subscription) "
        "or registering a WMI event were seen ({first} – {last}): {lines}.",
        "List filters, consumers and bindings with Get-WmiObject -Namespace "
        "root\\subscription and remove unexpected ones."),
    "cmd_impacket": (
        "Impacket türü uzaktan komut çalıştırma — {host}",
        "Çıktısını \\\\127.0.0.1\\ADMIN$\\__… ya da C$\\__output dosyasına yönlendiren {n} "
        "komut görüldü ({first} – {last}): {lines}. Bu, wmiexec / smbexec araçlarının "
        "bilinen izidir.",
        "Kaynak sistemi oturum açma olaylarından bulun, kullanılan hesabın parolasını "
        "sıfırlayın ve iki sistemi de inceleyin.",
        "Impacket-style remote command execution — {host}",
        "{n} command(s) redirecting output to \\\\127.0.0.1\\ADMIN$\\__… or C$\\__output "
        "were seen ({first} – {last}): {lines}. This is the known trace of the wmiexec / "
        "smbexec tools.",
        "Find the source host from logon events, reset the password of the account used "
        "and investigate both systems."),
    "cmd_obfusc": (
        "Gizlenmiş (obfuscated) PowerShell / komut — {host}",
        "Karakter parçalarından komut üreten, karakter kodlarını birleştiren ya da "
        "base64 olarak çalıştırılabilir dosya yazan {n} komut / betik görüldü ({first} – "
        "{last}): {lines}.",
        "Betik bloğu kayıtlarından (4104) çözülmüş içeriği inceleyin; indirilen ya da "
        "oluşturulan dosyaları karantinaya alın.",
        "Obfuscated PowerShell / command — {host}",
        "{n} command(s) / script(s) building commands from character fragments, joining "
        "character codes or writing an executable as base64 were seen ({first} – "
        "{last}): {lines}.",
        "Review the decoded content in script-block logs (4104); quarantine any "
        "downloaded or created files."),
    "cmd_kerberoast": (
        "PowerShell ile Kerberos servis bileti istendi (Kerberoasting adayı) — {host}",
        "KerberosRequestorSecurityToken ya da Invoke-Kerberoast kullanan {n} komut / "
        "betik görüldü ({first} – {last}): {lines}.",
        "Bilet istenen servis hesaplarının parolalarını uzun ve rastgele parolalarla "
        "değiştirin; komutu çalıştıran hesabı inceleyin.",
        "Kerberos service ticket requested from PowerShell (Kerberoasting candidate) — "
        "{host}",
        "{n} command(s) / script(s) using KerberosRequestorSecurityToken or "
        "Invoke-Kerberoast were seen ({first} – {last}): {lines}.",
        "Change the passwords of the targeted service accounts to long random ones; "
        "investigate the account that ran the command."),
    "cmd_spn": (
        "SPN listeleme / ekleme komutu — {host}",
        "Tüm SPN'leri listeleyen (setspn -Q */*) ya da bir hesaba SPN ekleyen {n} komut "
        "görüldü ({first} – {last}): {lines}.",
        "Komutun bir yönetici işi olup olmadığını doğrulayın; eklenen SPN beklenmiyorsa "
        "kaldırın.",
        "SPN enumeration / addition command — {host}",
        "{n} command(s) listing every SPN (setspn -Q */*) or adding an SPN to an account "
        "were seen ({first} – {last}): {lines}.",
        "Confirm whether this was administration; remove the added SPN if unexpected."),
    "cmd_discover": (
        "Grup üyeliği / etki alanı güveni sorgusu — {host}",
        "Grup üyeliği ya da orman / etki alanı güvenlerini sorgulayan {n} komut görüldü "
        "({first} – {last}): {lines}. Yöneticiler için olağan bir iştir; bağlam için "
        "listelenmiştir.",
        "Diğer bulgularla aynı hesap ve zaman aralığına denk geliyorsa birlikte "
        "değerlendirin.",
        "Group membership / domain trust query — {host}",
        "{n} command(s) querying group membership or forest / domain trusts were seen "
        "({first} – {last}): {lines}. Routine for administrators; listed for context.",
        "Weigh it together with other findings for the same account and time range."),
    "cmd_misc": (
        "Bilinen saldırı tekniğiyle eşleşen komut — {host}",
        "Bilinen bir saldırı tekniğiyle eşleşen {n} komut görüldü (ör. RDP oturumu "
        "devralma, etkileşimli 'at' görevi, ağ trafiği yakalama, diskshadow betiği, DLL "
        "adlı yazıcı portu, DCOM ile uzak MMC, yönetim paylaşımına 'net use', BITS ile "
        "indirme) ({first} – {last}): {lines}.",
        "Her komutun planlı bir yönetim işi olup olmadığını doğrulayın; değilse "
        "çalıştıran hesabı ve sonrasındaki etkinliği inceleyin.",
        "Command matching a known attack technique — {host}",
        "{n} command(s) matching a known attack technique were seen (e.g. RDP session "
        "hijack, interactive 'at' job, traffic capture, diskshadow script, printer port "
        "named like a DLL, remote MMC over DCOM, 'net use' to an admin share, BITS "
        "download) ({first} – {last}): {lines}.",
        "Confirm whether each command was planned administration; if not, investigate the "
        "account that ran it and the activity that followed."),
    "cmd_uaccmd": (
        "UAC atlatma için komut ile kayıt yönlendirmesi — {host}",
        "Otomatik yükseltilen Windows programlarının okuduğu kullanıcıya özel bir komut "
        "işleyicisini yazan {n} komut görüldü ({first} – {last}): {lines}.",
        "Kayıt anahtarını silin, komutu çalıştıran süreci ve sonra yüksek yetkiyle "
        "başlayan süreçleri inceleyin.",
        "Registry redirect for UAC bypass written by command — {host}",
        "{n} command(s) writing a per-user command handler read by auto-elevating Windows "
        "binaries were seen ({first} – {last}): {lines}.",
        "Delete the key; investigate the process that ran the command and processes that "
        "started elevated afterwards."),
    "cmd_ifeo": (
        "IFEO / SilentProcessExit ele geçirme komutu — {host}",
        "Image File Execution Options (Debugger / GlobalFlag) ya da SilentProcessExit "
        "MonitorProcess değerini yazan {n} komut görüldü ({first} – {last}): {lines}.",
        "Değeri kaldırın ve gösterilen programı inceleyin.",
        "IFEO / SilentProcessExit hijack command — {host}",
        "{n} command(s) writing an Image File Execution Options (Debugger / GlobalFlag) "
        "or SilentProcessExit MonitorProcess value were seen ({first} – {last}): {lines}.",
        "Remove the value and inspect the program it points at."),
    "cmd_sqlexec": (
        "SQL Server üzerinden işletim sistemi komutu (xp_cmdshell / CLR) — {host}",
        "xp_cmdshell çalıştırıldı ya da açıldı veya CLR derlemesi oluşturuldu ({n} olay, "
        "{first} – {last}): {lines}.",
        "Gerekli değilse xp_cmdshell / CLR'ı kapatın; komutu çalıştıran oturumu ve "
        "SQL Server servis hesabının yetkilerini inceleyin.",
        "Operating-system command through SQL Server (xp_cmdshell / CLR) — {host}",
        "xp_cmdshell was executed or switched on, or a CLR assembly was created ({n} "
        "event(s), {first} – {last}): {lines}.",
        "Disable xp_cmdshell / CLR if not needed; investigate the session that ran it and "
        "the rights of the SQL Server service account."),
    "cmd_sqlacct": (
        "SQL Server oturum açma / rol değişikliği — {host}",
        "SQL Server'da oturum açma ya da kullanıcı oluşturuldu, bir role üye eklendi veya "
        "devre dışı bir oturum açma (ör. sa) etkinleştirildi ({n} olay, {first} – "
        "{last}): {lines}.",
        "Değişikliğin planlı olup olmadığını doğrulayın; sysadmin üyeliklerini gözden "
        "geçirin.",
        "SQL Server login / role change — {host}",
        "A SQL Server login or user was created, a member was added to a role, or a "
        "disabled login (e.g. sa) was enabled ({n} event(s), {first} – {last}): {lines}.",
        "Confirm whether the change was planned; review sysadmin memberships."),
    "cmd_sqlaudit": (
        "SQL Server denetimi kapatıldı / silindi — {host}",
        "Bir SQL Server denetim nesnesi ya da denetim belirtimi kapatıldı veya silindi "
        "({n} olay, {first} – {last}): {lines}.",
        "Denetimi yeniden açın ve kapalı kaldığı süredeki etkinliği başka kaynaklardan "
        "inceleyin.",
        "SQL Server audit switched off / dropped — {host}",
        "A SQL Server audit object or audit specification was switched off or dropped "
        "({n} event(s), {first} – {last}): {lines}.",
        "Re-enable auditing and review activity during the gap from other sources."),
    "cmd_sqlguess": (
        "SQL Server'a art arda başarısız oturum açma — {host}",
        "Kısa bir süre içinde {n} başarısız SQL Server oturum açma denemesi oldu "
        "({first} – {last}): {lines}. Parola tahmini için adaydır.",
        "Kaynak adresleri engelleyin, hedeflenen hesapların (özellikle sa) parolalarını "
        "değiştirin ve başarılı oturum açma olup olmadığını kontrol edin.",
        "Burst of failed SQL Server logins — {host}",
        "{n} failed SQL Server login attempts happened within a short time ({first} – "
        "{last}): {lines}. Candidate password guessing.",
        "Block the source addresses, change the passwords of targeted logins (especially "
        "sa) and check whether any login succeeded."),
    "cmd_krbguess": (
        "Kerberos ön kimlik doğrulama hatası patlaması — {host}",
        "Tek bir kaynaktan kısa sürede {n} Kerberos hatalı parola / bilinmeyen hesap "
        "olayı görüldü ({first} – {last}): {lines}. Parola tahmini ya da kullanıcı adı "
        "keşfi için adaydır.",
        "Kaynak sistemi inceleyin; hedeflenen hesaplarda başarılı oturum açma olup "
        "olmadığını kontrol edin.",
        "Burst of Kerberos pre-authentication failures — {host}",
        "{n} Kerberos bad-password / unknown-account events came from one source within a "
        "short time ({first} – {last}): {lines}. Candidate password guessing or user "
        "enumeration.",
        "Investigate the source host; check whether any targeted account logged on "
        "successfully."),
    "cmd_asrep": (
        "Ön kimlik doğrulamasız Kerberos bileti verildi (AS-REP roasting adayı) — {host}",
        "Ön kimlik doğrulaması istenmeden {n} TGT verildi ({first} – {last}): {lines}. "
        "Bu hesapların parola özeti çevrimdışı kırılmaya açıktır.",
        "Hesaplarda 'Kerberos ön kimlik doğrulaması gerekmez' bayrağını kapatın ve "
        "parolalarını değiştirin.",
        "Kerberos ticket issued without pre-authentication (AS-REP roasting candidate) "
        "— {host}",
        "{n} TGT(s) were issued without pre-authentication ({first} – {last}): {lines}. "
        "The password hash of these accounts is open to offline cracking.",
        "Clear 'Do not require Kerberos pre-authentication' on the accounts and change "
        "their passwords."),
    # --- batch 2 -----------------------------------------------------------
    "sysmon_clientshell": (
        "Tarayıcı ya da ftp istemcisi kabuk başlattı — {host}",
        "Bir tarayıcı (Chrome, Edge, Firefox, Internet Explorer …) ya da ftp.exe {n} kez "
        "kabuk veya betik yorumlayıcısı başlattı ({first} – {last}): {lines}. İndirme "
        "çubuğundan açılan bir betik (ilk erişim), tarayıcı açığı istismarı ya da dolaylı "
        "komut çalıştırma için adaydır.",
        "Kabuğun çalıştırdığı komutları ve o sırada açılan sayfa / dosyayı inceleyin; "
        "tarayıcı ve eklentilerini güncelleyin.",
        "Browser or ftp client started a shell — {host}",
        "A browser (Chrome, Edge, Firefox, Internet Explorer …) or ftp.exe started a shell "
        "or script host {n} time(s) ({first} – {last}): {lines}. Candidate for a script "
        "opened from the download bar (initial access), browser exploitation or indirect "
        "command execution.",
        "Review the commands the shell ran and the page / file open at the time; update "
        "the browser and its plug-ins."),
    "sysmon_psexecpipe": (
        "PsExec türü uzaktan çalıştırma kanalı — {host}",
        "PsExec / RemCom / PAExec servislerinin kullandığı adlandırılmış kanallar ({n} "
        "olay, {first} – {last}) görüldü: {lines}. Servis adı değiştirilmiş olsa da kanal "
        "adı biçimi aynı kalır.",
        "Kaynak sistemi ve kullanılan hesabı oturum açma olaylarından bulun; uzaktan "
        "çalıştırmanın planlı olup olmadığını doğrulayın.",
        "PsExec-style remote execution pipe — {host}",
        "Named pipes used by PsExec / RemCom / PAExec services were seen ({n} event(s), "
        "{first} – {last}): {lines}. The pipe-name format stays the same even when the "
        "service is renamed.",
        "Find the source host and account from logon events; confirm whether the remote "
        "execution was planned."),
    "sysmon_lsasslog": (
        "LSASS System32 altına günlük dosyası yazdı — {host}",
        "LSASS süreci System32 klasörüne doğrudan {n} .log / .txt dosyası yazdı ({first} – "
        "{last}): {lines}. Kötü amaçlı bir güvenlik paketi (bellekte SSP) yakaladığı "
        "parolaları böyle kaydeder.",
        "Dosyayı inceleyip saklayın, LSA paketlerini ve LSASS'a yüklenen DLL'leri "
        "kontrol edin; sistemi yeniden başlatın ve oturum açmış hesapların parolalarını "
        "sıfırlayın.",
        "LSASS wrote a log file into System32 — {host}",
        "The LSASS process wrote {n} .log / .txt file(s) directly into System32 ({first} "
        "– {last}): {lines}. A malicious security package (in-memory SSP) stores captured "
        "passwords this way.",
        "Preserve and inspect the file, check LSA packages and DLLs loaded into LSASS; "
        "reboot and reset the passwords of accounts that logged on."),
    "evt_lsassexit": (
        "LSASS başka bir süreç tarafından sonlandırıldı / döküldü — {host}",
        "Process Exit Monitor, LSASS'ın başka bir süreç tarafından {n} kez sonlandırıldığını "
        "kaydetti ({first} – {last}): {lines}. SilentProcessExit ayarıyla LSASS belleğini "
        "dökmenin bilinen izidir.",
        "Sonlandıran programı karantinaya alın, SilentProcessExit kayıtlarını ve dump "
        "klasörünü inceleyin; oturum açmış hesapların parolalarını sıfırlayın.",
        "LSASS terminated / dumped by another process — {host}",
        "Process Exit Monitor recorded LSASS being terminated by another process {n} "
        "time(s) ({first} – {last}): {lines}. This is the known trace of dumping LSASS "
        "memory through the SilentProcessExit setting.",
        "Quarantine the terminating program, review the SilentProcessExit entries and "
        "dump folder; reset the passwords of logged-on accounts."),
    "evt_ntdscopy": (
        "NTDS.dit kopyası oluşturuldu — {host}",
        "Veritabanı motoru, Windows\\NTDS dışındaki ya da gölge kopya / anlık görüntü "
        "içindeki bir ntds.dit için {n} olay kaydetti ({first} – {last}): {lines}. Bu, "
        "ntdsutil IFM ya da gölge kopyadan etki alanı veritabanı çalma ile eşleşiyor; DC "
        "kurulumu için yapılan planlı IFM de aynı izi bırakır.",
        "Kopyanın yerini ve dışarı çıkarılıp çıkarılmadığını araştırın; planlı değilse "
        "krbtgt dahil tüm hesapların parolalarının ele geçirildiğini varsayın.",
        "NTDS.dit copy created — {host}",
        "The database engine logged {n} event(s) for an ntds.dit outside Windows\\NTDS or "
        "inside a shadow copy / snapshot ({first} – {last}): {lines}. This matches ntdsutil "
        "IFM or domain-database theft from a shadow copy; a planned IFM for DC promotion "
        "leaves the same trace.",
        "Find where the copy is and whether it left the host; if not planned, assume "
        "every account password, krbtgt included, is compromised."),
    "evt_timechg": (
        "Sistem saati kabuk ya da betik ile değiştirildi — {host}",
        "Sistem saati PowerShell, cmd, bir betik yorumlayıcısı ya da kullanıcı klasöründeki "
        "bir program tarafından {n} kez değiştirildi ({first} – {last}): {lines}. Zaman "
        "damgalarını karıştırmak için kullanılabilir.",
        "Değişikliğin nedenini doğrulayın; zaman çizelgesinde bu aralıktaki olayları "
        "dikkatle yorumlayın.",
        "System time changed by a shell or script — {host}",
        "The system time was changed {n} time(s) by PowerShell, cmd, a script host or a "
        "program in a user folder ({first} – {last}): {lines}. This can be used to confuse "
        "timestamps.",
        "Confirm why the time was changed; interpret timeline events around this range "
        "with care."),
    "evt_fwoff": (
        "Güvenlik duvarı kapatıldı ya da her şeye açıldı — {host}",
        "Bir güvenlik duvarı profili kapatıldı ya da her program, protokol, port ve adres "
        "için gelen trafiğe izin veren bir kural eklendi ({n} olay, {first} – {last}): "
        "{lines}.",
        "Profili yeniden açın, kuralı kaldırın; değişikliği yapan hesabı ve süreci "
        "inceleyin.",
        "Firewall switched off or opened to everything — {host}",
        "A firewall profile was switched off, or an inbound rule allowing any program, "
        "protocol, port and address was added ({n} event(s), {first} – {last}): {lines}.",
        "Turn the profile back on and remove the rule; investigate the account and process "
        "that made the change."),
    "evt_defexcl": (
        "Defender istisnası eklendi / koruma kapatıldı — {host}",
        "Defender yapılandırmasında yeni bir istisna (yol, uzantı, süreç) eklendi ya da bir "
        "'Disable…' ayarı açıldı ({n} olay, {first} – {last}): {lines}.",
        "İstisnayı kaldırın ve istisna kapsamındaki dosyaları tarayın; değişikliği yapan "
        "hesabı inceleyin.",
        "Defender exclusion added / protection switched off — {host}",
        "A new exclusion (path, extension, process) was added to the Defender "
        "configuration or a 'Disable…' setting was switched on ({n} event(s), {first} – "
        "{last}): {lines}.",
        "Remove the exclusion and scan the excluded files; investigate the account that "
        "made the change."),
    "evt_sysmonoff": (
        "Sysmon sürücüsü kaldırıldı — {host}",
        "Sysmon dosya sistemi filtre sürücüsü (SysmonDrv) {n} kez kaldırıldı ({first} – "
        "{last}): {lines}. Bu süreden sonraki Sysmon kayıtları eksik olabilir.",
        "Sürücüyü yeniden yükleyin; kaldıran süreci ve kayıt boşluğundaki etkinliği başka "
        "kaynaklardan inceleyin.",
        "Sysmon driver unloaded — {host}",
        "The Sysmon file-system filter driver (SysmonDrv) was unloaded {n} time(s) "
        "({first} – {last}): {lines}. Sysmon records after this point may be missing.",
        "Reload the driver; investigate the unloading process and activity during the gap "
        "from other sources."),
    "evt_adcs": (
        "Talep edenin belirlediği adla sertifika / CA izin değişikliği — {host}",
        "Sertifika hizmetleri, talep edenin konu alternatif adını (SAN) kendisinin verdiği "
        "bir istek kaydetti ya da CA güvenlik izinleri değişti ({n} olay, {first} – "
        "{last}): {lines}. Bu, başka bir kullanıcı adına sertifika alma (ESC1 / ESC6 / "
        "ESC7) yöntemleriyle eşleşiyor.",
        "Verilen sertifikayı iptal edin, şablonun 'istekte konu adı sağla' ayarını ve CA "
        "izinlerini gözden geçirin.",
        "Certificate with requester-supplied name / CA permission change — {host}",
        "Certificate services logged a request whose subject alternative name (SAN) was "
        "supplied by the requester, or CA security permissions changed ({n} event(s), "
        "{first} – {last}): {lines}. This matches obtaining a certificate in another "
        "user's name (ESC1 / ESC6 / ESC7).",
        "Revoke the issued certificate and review the template's 'supply in the request' "
        "setting and the CA permissions."),
    "cmd_proxyexec": (
        "İmzalı Windows programı üzerinden dolaylı çalıştırma — {host}",
        "rundll32 (url / ieframe / shdocvw / zipfldr / advpack / pcwutl), pcalua, "
        "explorer /root, vshadow, forfiles, wmic /format, msxsl, desktopimgdownldr ya da "
        "betik motoru seçimiyle dolaylı çalıştırma yapan {n} komut görüldü ({first} – "
        "{last}): {lines}.",
        "Çalıştırılan hedef dosyayı inceleyin ve karantinaya alın; komutu başlatan süreci "
        "araştırın.",
        "Indirect execution through a signed Windows binary — {host}",
        "{n} command(s) running code indirectly through rundll32 (url / ieframe / shdocvw "
        "/ zipfldr / advpack / pcwutl), pcalua, explorer /root, vshadow, forfiles, wmic "
        "/format, msxsl, desktopimgdownldr or a script-engine switch were seen ({first} – "
        "{last}): {lines}.",
        "Inspect and quarantine the executed target; investigate the process that started "
        "the command."),
    "cmd_creddump": (
        "Betik ya da araçla LSASS bellek dökümü — {host}",
        "LSASS için MiniDumpWriteDump, rdrleakdiag /fullmemdmp ya da Out-Minidump kullanan "
        "{n} komut / betik görüldü ({first} – {last}): {lines}.",
        "Döküm dosyasını bulup karantinaya alın; bu sistemde oturum açmış hesapların "
        "parolalarını sıfırlayın ve LSA korumasını açın.",
        "LSASS memory dump from a script or tool — {host}",
        "{n} command(s) / script(s) using MiniDumpWriteDump, rdrleakdiag /fullmemdmp or "
        "Out-Minidump against LSASS were seen ({first} – {last}): {lines}.",
        "Find and quarantine the dump file; reset the passwords of accounts that logged "
        "on to this system and enable LSA protection."),
    "cmd_hide": (
        "Dosya gizli yapıldı (attrib +h) — {host}",
        "Bir dosyayı gizli yapan {n} attrib komutu görüldü ({first} – {last}): {lines}. "
        "Kurulum programları da bunu yapabilir; bağlam için listelenmiştir.",
        "Gizlenen dosyayı inceleyin.",
        "File hidden (attrib +h) — {host}",
        "{n} attrib command(s) hiding a file were seen ({first} – {last}): {lines}. "
        "Installers do this too; listed for context.",
        "Inspect the hidden file."),
    "cmd_sshguess": (
        "OpenSSH sunucusuna art arda başarısız oturum açma — {host}",
        "Kısa bir süre içinde {n} başarısız OpenSSH oturum açma denemesi oldu ({first} – "
        "{last}): {lines}. Parola tahmini için adaydır.",
        "Kaynak adresleri engelleyin, parola ile oturum açmayı kapatmayı değerlendirin ve "
        "başarılı oturum açma olup olmadığını kontrol edin.",
        "Burst of failed OpenSSH logins — {host}",
        "{n} failed OpenSSH login attempts happened within a short time ({first} – "
        "{last}): {lines}. Candidate password guessing.",
        "Block the source addresses, consider disabling password logins and check "
        "whether any login succeeded."),
    # --- behaviour signals (detections/behavior.py) ------------------------
    "bhv_unbacked": (
        "Bellekteki kaynaksız koddan süreç erişimi (kod enjeksiyonu adayı) — {host}",
        "Windows / Program Files dışındaki bir program, çağrı izi hiçbir modüle ait "
        "olmayan bellekten (UNKNOWN) başka bir sürece {n} kez erişti ({first} – {last}): "
        "{lines}. Enjekte edilmiş kodun ya da bellekte çalışan bir aracın izidir.",
        "Kaynak süreci karantinaya alın ve belleğini toplayın; hedef LSASS ise oturum "
        "açmış hesapların parolalarını sıfırlayın.",
        "Process access from unbacked memory (code injection candidate) — {host}",
        "A program outside Windows / Program Files accessed another process {n} time(s) "
        "from memory no module backs (UNKNOWN in the call trace) ({first} – {last}): "
        "{lines}. The trace of injected code or an in-memory tool.",
        "Quarantine the source process and capture its memory; if the target is LSASS, "
        "reset the passwords of logged-on accounts."),
    "bhv_vssexec": (
        "Gölge kopyanın içinden program çalıştırıldı — {host}",
        "Bir birim gölge kopyasının (HarddiskVolumeShadowCopy) içindeki bir program {n} "
        "kez başlatıldı ya da başlatılmak üzere zamanlandı ({first} – {last}): {lines}. "
        "Saldırganlar dosyayı anlık görüntüye gizleyip oradan çalıştırır.",
        "Gölge kopyadaki dosyayı çıkarıp inceleyin, ilgili zamanlanmış görev / WMI "
        "kayıtlarını kaldırın ve gölge kopyaları kimin oluşturduğunu araştırın.",
        "Program run from inside a shadow copy — {host}",
        "A program inside a volume shadow copy (HarddiskVolumeShadowCopy) was started or "
        "scheduled {n} time(s) ({first} – {last}): {lines}. Attackers hide a file in a "
        "snapshot and run it from there.",
        "Extract and examine the file from the shadow copy, remove the related scheduled "
        "task / WMI entries and find out who created the shadow copies."),
    "bhv_cmstp": (
        "cmstp.exe bir INF / INI profiliyle çalıştırıldı — {host}",
        "Bağlantı yöneticisi kurucusu cmstp.exe {n} kez bir profil dosyasıyla çalıştırıldı "
        "({first} – {last}): {lines}. UAC atlatma ve imzalı araçla dolaylı çalıştırma için "
        "bilinen bir yöntemdir.",
        "Profil dosyasını inceleyin; cmstp'nin başlattığı süreçleri ve yetki düzeylerini "
        "kontrol edin.",
        "cmstp.exe run with an INF / INI profile — {host}",
        "The connection-manager installer cmstp.exe was run {n} time(s) with a profile "
        "file ({first} – {last}): {lines}. A known UAC bypass and signed-binary proxy "
        "execution method.",
        "Examine the profile file; check the processes cmstp started and their integrity "
        "level."),
    "bhv_elevcom": (
        "Yetki yükselten COM nesnesinden süreç başlatıldı (UAC atlatma) — {host}",
        "UAC atlatmada kullanılan otomatik yetki yükselten COM sınıfları (CMSTPLUA, "
        "ColorDataProxy) {n} kez bir süreç başlattı ({first} – {last}): {lines}.",
        "Başlatılan süreci ve onu tetikleyen programı inceleyin; yönetici hesaplarında UAC "
        "düzeyini 'Her zaman bildir' yapın.",
        "Process started by an elevating COM object (UAC bypass) — {host}",
        "Auto-elevating COM classes used in UAC bypasses (CMSTPLUA, ColorDataProxy) started "
        "a process {n} time(s) ({first} – {last}): {lines}.",
        "Investigate the started process and the program that triggered it; set UAC to "
        "'Always notify' for administrator accounts."),
    "bhv_rdptun": (
        "Yerel tünel üzerinden RDP bağlantısı — {host}",
        "RDP servisi dışındaki bir program yerel bir adresin 3389 portuna {n} kez "
        "bağlandı ({first} – {last}): {lines}. plink / chisel / ngrok gibi araçlarla RDP'yi "
        "tünelden geçirmenin tipik izidir.",
        "Tünel aracını ve uzak ucunu belirleyin, aracı kaldırın; tünel üzerinden açılan "
        "RDP oturumlarını oturum açma olaylarından bulun.",
        "RDP over a loopback tunnel — {host}",
        "A program other than the RDP service connected to port 3389 of a loopback address "
        "{n} time(s) ({first} – {last}): {lines}. The typical trace of tunnelling RDP "
        "with plink / chisel / ngrok.",
        "Identify the tunnelling tool and its far end and remove it; find the RDP sessions "
        "opened through the tunnel in the logon events."),
    "bhv_shellport": (
        "Komut yorumlayıcısı bilinen bir kabuk portunda — {host}",
        "PowerShell, cmd ya da bir betik yorumlayıcısı ters / bağlı kabukların varsayılan "
        "portlarından (4444, 1337, 9001 …) {n} bağlantı kurdu ({first} – {last}): {lines}.",
        "Bağlantının karşı ucunu ve o sırada çalışan komutları inceleyin; süreci "
        "sonlandırıp sistemi izole etmeyi değerlendirin.",
        "Command interpreter on a known shell port — {host}",
        "PowerShell, cmd or a script host made {n} connection(s) on default reverse / bind "
        "shell ports (4444, 1337, 9001 …) ({first} – {last}): {lines}.",
        "Investigate the far end and the commands run at the time; consider ending the "
        "process and isolating the system."),
    "bhv_wmisub": (
        "Kalıcı WMI aboneliği oluşturuldu (Sysmon) — {host}",
        "Bir WMI filtresi, tüketicisi ya da bağlaması {n} kez oluşturuldu / değiştirildi "
        "({first} – {last}): {lines}. Olay tetiklendiğinde kod çalıştıran kalıcılık "
        "yöntemidir.",
        "root\\subscription altındaki filtre, tüketici ve bağlamaları listeleyip "
        "tanınmayanları kaldırın; tüketicinin çalıştırdığı betiği inceleyin.",
        "Permanent WMI subscription created (Sysmon) — {host}",
        "A WMI filter, consumer or binding was created / changed {n} time(s) ({first} – "
        "{last}): {lines}. A persistence method that runs code when an event fires.",
        "List the filters, consumers and bindings under root\\subscription and remove the "
        "unknown ones; examine the script the consumer runs."),
    "bhv_rpipe": (
        "Başka bir makineden servis / görev denetim kanalı açıldı — {host}",
        "Bu sistemin svcctl (servis yöneticisi) ya da atsvc (görev zamanlayıcı) kanalı "
        "başka bir adresten {n} kez açıldı ({first} – {last}): {lines}. PsExec, smbexec "
        "ve atexec uzaktan kodu böyle başlatır.",
        "Kaynak adresi ve hesabı doğrulayın; aynı zamanda oluşturulan servis ve görevleri "
        "inceleyin. Yönetim aracı değilse hesabın parolasını sıfırlayın.",
        "Service / task control pipe opened from another machine — {host}",
        "The svcctl (service manager) or atsvc (task scheduler) pipe of this system was "
        "opened from another address {n} time(s) ({first} – {last}): {lines}. PsExec, "
        "smbexec and atexec start code remotely this way.",
        "Verify the source address and account; review services and tasks created at the "
        "same time. If it is not a management tool, reset the account's password."),
    "bhv_bulkshare": (
        "Yönetim paylaşımına toplu erişim — {host}",
        "Tek bir adresten 10 dakika içinde C$ / ADMIN$ paylaşımındaki çok sayıda farklı "
        "yola erişildi ({n} olay, {first} – {last}): {lines}. Uzaktan veri toplama ya da "
        "kopyalama için adaydır.",
        "Erişilen klasörleri ve kaynağı inceleyin; dosyaların başka bir yere taşınıp "
        "taşınmadığını kontrol edin.",
        "Bulk access to an admin share — {host}",
        "Many distinct paths on the C$ / ADMIN$ share were accessed from one address "
        "within 10 minutes ({n} event(s), {first} – {last}): {lines}. Candidate remote "
        "collection or copying.",
        "Review the folders accessed and the source; check whether the files were moved "
        "elsewhere."),
    "ad_admenum": (
        "Yerel Yöneticiler grubu ağ üzerinden okundu — {host}",
        "Bu sistemin yerel Administrators grubu {n} kez çağıran bir süreç olmadan, yani "
        "ağ üzerinden (SAMR) sorgulandı ({first} – {last}): {lines}. BloodHound / "
        "SharpHound gibi araçların yönetici haritası çıkarırken bıraktığı izdir; tek "
        "başına bir alarm değil, bağlam için listelenmiştir.",
        "Sorgulayan hesabı ve kaynak sistemi oturum açma olaylarından belirleyin; yetkili "
        "bir envanter aracı değilse hesabı inceleyin.",
        "Local Administrators group read over the network — {host}",
        "This system's local Administrators group was queried {n} time(s) with no calling "
        "process, i.e. over the network (SAMR) ({first} – {last}): {lines}. The trace "
        "BloodHound / SharpHound leave while mapping administrators; listed for context, "
        "not an alarm on its own.",
        "Identify the querying account and the source system from logon events; if it is "
        "not an authorised inventory tool, investigate the account."),
    "ad_quotapc": (
        "Sıradan bir kullanıcı bilgisayar hesabı oluşturdu — {host}",
        "Bir bilgisayar hesabı SeMachineAccountPrivilege ile, yani etki alanının makine "
        "hesabı kotası kullanılarak oluşturuldu ({n} olay, {first} – {last}): {lines}. "
        "Yöneticiler bu ayrıcalığa ihtiyaç duymaz; noPac ve kaynak tabanlı kısıtlı "
        "yetkilendirme saldırılarının ilk adımıdır.",
        "Hesabı oluşturan kullanıcıyı ve bilgisayarın gerçek olup olmadığını doğrulayın; "
        "ms-DS-MachineAccountQuota değerini 0 yapmayı değerlendirin.",
        "Ordinary user created a computer account — {host}",
        "A computer account was created with SeMachineAccountPrivilege, i.e. through the "
        "domain's machine-account quota ({n} event(s), {first} – {last}): {lines}. "
        "Administrators do not need that privilege; it is the first step of noPac and "
        "resource-based constrained delegation attacks.",
        "Confirm who created the account and that the computer is real; consider setting "
        "ms-DS-MachineAccountQuota to 0."),
    "ad_userspn": (
        "Bir kullanıcı bilgisayar hesabına SPN ekledi — {host}",
        "Bir bilgisayar hesabının servicePrincipalName değeri, bilgisayarın kendisi değil "
        "bir kullanıcı tarafından değiştirildi ({n} olay, {first} – {last}): {lines}. "
        "Kerberos aktarma (relay) ya da sahte servis bileti hazırlığında görülür.",
        "Değişikliği yapan kullanıcının bu bilgisayarı yönetip yönetmediğini doğrulayın; "
        "eklenen SPN'lerin gerçek bir servise ait olup olmadığını kontrol edin.",
        "User added an SPN to a computer account — {host}",
        "A computer account's servicePrincipalName was changed by a user rather than by the "
        "computer itself ({n} event(s), {first} – {last}): {lines}. Seen when preparing "
        "Kerberos relay or a ticket for a service that does not exist.",
        "Confirm the user manages this computer; check the added SPNs belong to a real "
        "service."),
    "ad_aclchg": (
        "Etki alanı nesnesinin izinleri değiştirildi — {host}",
        "Bir OU, GPO, kullanıcı, grup ya da bilgisayarın erişim listesi "
        "(nTSecurityDescriptor) yeniden yazıldı ({n} olay, {first} – {last}): {lines}. "
        "Saldırganlar parola sıfırlama ya da ilke düzenleme hakkını bu yolla gizlice "
        "kendilerine verir.",
        "Değişikliği yapan hesabın bu nesneyi yönetme yetkisi olup olmadığını doğrulayın; "
        "eklenen izinleri ve nesnenin sahibini önceki haliyle karşılaştırın.",
        "Domain object permissions changed — {host}",
        "The access list (nTSecurityDescriptor) of an OU, GPO, user, group or computer was "
        "rewritten ({n} event(s), {first} – {last}): {lines}. How attackers quietly give "
        "themselves the right to reset passwords or edit a policy.",
        "Confirm the account that made the change manages this object; compare the added "
        "permissions and the object's owner with the previous version."),
    "ad_extright": (
        "Bir Active Directory hak tanımı düzenlendi — {host}",
        "CN=Extended-Rights altındaki bir hak tanımı değiştirildi ({n} olay, {first} – "
        "{last}): {lines}. Bu nesneler kullanımda değişmez; bir arka kapı hakkını gizlemek "
        "için düzenlenir.",
        "Değişikliği yapan hesabı inceleyin ve hak tanımını varsayılan değerine "
        "döndürün.",
        "An Active Directory right definition was edited — {host}",
        "A right definition under CN=Extended-Rights was changed ({n} event(s), {first} – "
        "{last}): {lines}. These objects do not change in use; they are edited to hide a "
        "backdoor right.",
        "Investigate the account that made the change and restore the right definition "
        "to its default."),
    "ad_samenum": (
        "Etki alanı hesapları ve grupları SAMR üzerinden tek tek tarandı — {host}",
        "Tek bir hesap iki dakika içinde çok sayıda farklı SAM grubu / kullanıcısı açtı "
        "({n} olay, {first} – {last}): {lines}. RID kaba kuvvet taraması ve BloodHound / "
        "CrackMapExec grup ve kullanıcı keşfinin izidir.",
        "Tarayan hesabın hangi sistemden oturum açtığını belirleyin; yetkili bir denetim "
        "aracı değilse hesabı ve kaynak sistemi inceleyin.",
        "Domain accounts and groups walked over SAMR — {host}",
        "One account opened many different SAM groups / users within two minutes "
        "({n} event(s), {first} – {last}): {lines}. The trace of RID brute force and of "
        "BloodHound / CrackMapExec group and user discovery.",
        "Find the system the account logged on from; if it is not an authorised audit "
        "tool, investigate the account and the source system."),
    "ad_adminname": (
        "Hesap yönetici gibi görünen bir adla yeniden adlandırıldı — {host}",
        "Bir hesap, eski adında olmayan 'admin' / 'adm' / 'root' içeren bir ada "
        "çevrildi ({n} olay, {first} – {last}): {lines}. Hesabı yetkili bir hesap gibi "
        "göstermek için kullanılır.",
        "Yeniden adlandırmayı yapan hesabı ve hesabın grup üyeliklerini inceleyin; "
        "onaylı bir değişiklik değilse eski adına döndürün.",
        "Account renamed to an administrator-like name — {host}",
        "An account was renamed to a name containing 'admin' / 'adm' / 'root' that its old "
        "name did not have ({n} event(s), {first} – {last}): {lines}. Used to make an "
        "account pass for a privileged one.",
        "Review the account that renamed it and the account's group memberships; if the "
        "change was not approved, restore the old name."),
    "bhv_rundll": (
        "rundll32 kullanıcı klasöründeki bir DLL / Denetim Masası öğesini yükledi — {host}",
        "rundll32 {n} kez ProgramData, Temp, İndirilenler, Public ya da bir kullanıcı "
        "profilindeki bir DLL veya .cpl dosyasını çalıştırdı ({first} – {last}): {lines}. "
        "Zararlı yazılımların imzalı Windows aracı üzerinden çalışma yöntemidir.",
        "Yüklenen dosyayı karantinaya alıp inceleyin, nereden geldiğini (indirme, e-posta "
        "eki) bulun ve onu çalıştıran süreci araştırın.",
        "rundll32 loaded a DLL / Control Panel item from a user folder — {host}",
        "rundll32 ran a DLL or .cpl file located in ProgramData, Temp, Downloads, Public or "
        "a user profile {n} time(s) ({first} – {last}): {lines}. How malware runs through a "
        "signed Windows binary.",
        "Quarantine and examine the loaded file, find where it came from (download, mail "
        "attachment) and investigate the process that started it."),
    "bhv_dropexec": (
        "Betik ya da Office uygulaması geçici klasördeki bir programı başlattı — {host}",
        "PowerShell, bir betik yorumlayıcısı ya da bir Office uygulaması geçici / kullanıcı "
        "klasöründeki bir programı {n} kez başlattı ({first} – {last}): {lines}. İndir-"
        "çalıştır saldırısının çalıştırma adımıdır.",
        "Başlatılan dosyayı karantinaya alın, hash'ini kontrol edin ve onu indiren betiği "
        "ya da belgeyi bulun.",
        "Script or Office application started a program in a temp folder — {host}",
        "PowerShell, a script host or an Office application started a program in a temp / "
        "user folder {n} time(s) ({first} – {last}): {lines}. The run step of a download-"
        "and-execute attack.",
        "Quarantine the started file, check its hash and find the script or document that "
        "downloaded it."),
    "bhv_evdel": (
        "Kanıt dosyaları silindi (Prefetch / olay günlüğü) — {host}",
        "Değişiklik günlüğüne ($UsnJrnl) göre kısa sürede çok sayıda Prefetch dosyası ya "
        "da winevt\\Logs altındaki bir olay günlüğü dosyası silindi ({n} kayıt, {first} – "
        "{last}): {lines}. Çalıştırılan programların izini silmenin bilinen yoludur.",
        "Silme işlemini yapan süreci ve hesabı bulun (Sysmon 23 / 4663, Prefetch'in kendi "
        "kaydı yoksa Amcache); silinen dosyaların gölge kopyalarda kalıp kalmadığını kontrol "
        "edin.",
        "Evidence files deleted (Prefetch / event log) — {host}",
        "According to the change journal ($UsnJrnl), many Prefetch files or an event log "
        "file under winevt\\Logs were deleted within a short time ({n} record(s), {first} – "
        "{last}): {lines}. A known way to erase the traces of programs that ran.",
        "Find the process and account behind the deletion (Sysmon 23 / 4663, Amcache when "
        "Prefetch itself is gone); check whether the deleted files survive in shadow "
        "copies."),
    "evt_fwrule": (
        "Güvenlik duvarı kuralı PowerShell / netsh ile elle eklendi — {host}",
        "Bir kullanıcı hesabı PowerShell (WMI) ya da netsh üzerinden {n} güvenlik duvarı "
        "kuralı ekledi ({first} – {last}): {lines}. Kurulum programları ve Windows kendi "
        "kurallarını SYSTEM ya da hizmet hesabıyla ekler; elle eklenen bir kural bir port "
        "açabilir ya da bir güvenlik ürününün dışarı giden trafiğini engelleyebilir.",
        "Kuralın amacını yöneticiyle doğrulayın; onaylı değilse kaldırın ve kuralı ekleyen "
        "hesabın oturumunu inceleyin.",
        "Firewall rule added by hand with PowerShell / netsh — {host}",
        "A user account added {n} firewall rule(s) through PowerShell (WMI) or netsh "
        "({first} – {last}): {lines}. Installers and Windows add their rules as SYSTEM or a "
        "service account; a hand-made rule can open a port or block a security product's "
        "outbound traffic.",
        "Confirm the rule's purpose with the administrators; if it was not approved, "
        "remove it and review the session of the account that added it."),
    "evt_dnsdll": (
        "DNS sunucusu eklenti DLL'i yükledi (ServerLevelPluginDll) — {host}",
        "DNS hizmeti bir eklenti DLL'ini yükledi ya da yüklemeye çalıştı ({n} olay, "
        "{first} – {last}): {lines}. Bu DLL, etki alanı denetleyicisinde SYSTEM olarak "
        "çalışır; DnsAdmins üyeleri ayarlayabildiği için etki alanı yöneticiliğine giden "
        "bilinen bir yoldur. Gerçek kurulumlarda neredeyse hiç kullanılmaz.",
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters altındaki "
        "ServerLevelPluginDll değerini silin, DLL'i karantinaya alın ve DnsAdmins üyeliğini "
        "değiştiren hesabı bulun.",
        "DNS server loaded a plugin DLL (ServerLevelPluginDll) — {host}",
        "The DNS service loaded, or tried to load, a plugin DLL ({n} event(s), {first} – "
        "{last}): {lines}. The DLL runs as SYSTEM on a domain controller; since DnsAdmins "
        "members can set it, it is a known path to domain admin. Real deployments almost "
        "never use one.",
        "Delete the ServerLevelPluginDll value under HKLM\\SYSTEM\\CurrentControlSet\\"
        "Services\\DNS\\Parameters, quarantine the DLL and find the account that changed "
        "the DnsAdmins membership."),
    "evt_logsvc": (
        "Olay günlüğü hizmeti çöktü, durduruldu ya da kapatıldı — {host}",
        "Windows Olay Günlüğü hizmeti beklenmedik şekilde sonlandı, durduruldu ya da "
        "devre dışı bırakıldı ({n} olay, {first} – {last}): {lines}. Hizmet kapalıyken "
        "hiçbir olay kaydedilmez; saldırganlar iz bırakmadan çalışmak için hizmeti uzaktan "
        "çökertir ya da durdurur.",
        "Hizmetin kapalı kaldığı süreyi belirleyin ve o aralığı diğer kaynaklarla (Sysmon, "
        "EDR, ağ kayıtları) doldurun; hizmeti durduran ya da çökerten hesabı bulun.",
        "Event log service crashed, stopped or disabled — {host}",
        "The Windows Event Log service terminated unexpectedly, was stopped or was set to "
        "disabled ({n} event(s), {first} – {last}): {lines}. Nothing is recorded while it "
        "is down; intruders crash or stop it remotely to work without leaving traces.",
        "Establish how long the service was down and fill that gap from other sources "
        "(Sysmon, EDR, network logs); find the account that stopped or crashed it."),
    "evt_newshare": (
        "Dosya paylaşımı oluşturuldu ya da izinleri genişletildi — {host}",
        "Bir kullanıcı hesabı dosya paylaşımı oluşturdu ya da bir paylaşıma yazma izni "
        "ekledi ({n} olay, {first} – {last}): {lines}. Paylaşımlar veri toplama noktası ve "
        "yanal hareket araçlarının bırakıldığı yer olarak kullanılır; gizli ($) paylaşım "
        "ya da herkese yazma izni daha şüphelidir.",
        "Paylaşımın amacını doğrulayın, içindeki dosyaları inceleyin; onaylı değilse "
        "paylaşımı kaldırın.",
        "File share created or its permissions widened — {host}",
        "A user account created a file share or gave write access to a share ({n} "
        "event(s), {first} – {last}): {lines}. Shares are used to stage data and to drop "
        "lateral-movement tools; a hidden ($) share or write access for everyone is more "
        "suspicious.",
        "Confirm the share's purpose and inspect its files; if it was not approved, remove "
        "the share."),
    "evt_bits": (
        "Şüpheli BITS işi (komut satırı aracı, betik ya da yerel dosya) — {host}",
        "bitsadmin, PowerShell, bir betik yorumlayıcısı ya da BITS kullanmayan bir "
        "program bir BITS işi oluşturdu, ya da bir iş kaynak olarak yerel bir dosya "
        "kullandı ({n} olay, {first} – {last}): {lines}. BITS dosya indirmek ve iş "
        "bitince komut çalıştırarak kalıcılık sağlamak için kötüye kullanılır.",
        "İndirilen dosyayı bulup inceleyin; 'bitsadmin /list /allusers /verbose' ile "
        "kalan işleri ve bildirim komutlarını kontrol edin.",
        "Suspicious BITS job (command-line tool, script or local file) — {host}",
        "bitsadmin, PowerShell, a script host or a program that does not use BITS created "
        "a BITS job, or a job used a local file as its source ({n} event(s), {first} – "
        "{last}): {lines}. BITS is abused to download files and, by running a command when "
        "the job ends, to persist.",
        "Find and examine the downloaded file; check the remaining jobs and their notify "
        "commands with 'bitsadmin /list /allusers /verbose'."),
    "evt_sshd": (
        "OpenSSH sunucusu kuruldu / başlatıldı — {host}",
        "Windows OpenSSH sunucusu kuruldu, başlatıldı ya da bağlantı dinlemeye başladı "
        "({n} olay, {first} – {last}): {lines}. Yöneticiler de kurar; ancak uzaktan "
        "kalıcı kabuk erişimi için de eklenir.",
        "Kurulumun onaylı olup olmadığını doğrulayın; değilse hizmeti kaldırın ve "
        "authorized_keys dosyalarını kontrol edin.",
        "OpenSSH server installed / started — {host}",
        "The Windows OpenSSH server was installed, started or began listening ({n} "
        "event(s), {first} – {last}): {lines}. Administrators install it too, but it is "
        "also added for lasting remote shell access.",
        "Confirm the installation was approved; if not, remove the service and check the "
        "authorized_keys files."),
    "evt_wsl": (
        "Linux alt sistemi (WSL) etkinleştirildi — {host}",
        "Windows Linux Alt Sistemi açıldı ({n} olay, {first} – {last}): {lines}. Orada "
        "çalışan Linux programları Windows kayıtlarının çoğunun dışında kalır; "
        "geliştiriciler de kullanır, bağlam için listelenmiştir.",
        "WSL'nin bu sistemde gerekli olup olmadığını doğrulayın; kurulu dağıtımları ve "
        "içlerindeki komut geçmişini inceleyin.",
        "Windows Subsystem for Linux (WSL) enabled — {host}",
        "The Windows Subsystem for Linux was switched on ({n} event(s), {first} – {last}): "
        "{lines}. Linux programs run there outside most Windows logging; developers use it "
        "too, listed for context.",
        "Confirm WSL is needed on this system; review the installed distributions and the "
        "command history inside them."),
    "evt_sqlsingle": (
        "SQL Server tek kullanıcı / en az yapılandırma kipinde başlatıldı — {host}",
        "SQL Server -m ya da -f parametresiyle başlatıldı ({n} olay, {first} – {last}): "
        "{lines}. Bu kipte yerel her yönetici sysadmin olarak bağlanabilir; unutulan sa "
        "parolasını kurtarmanın belgelenmiş yolu, aynı zamanda veritabanına sızma yoludur.",
        "Bu kipte yapılan oturum açmaları ve eklenen giriş / rol üyeliklerini SQL Server "
        "kayıtlarından inceleyin.",
        "SQL Server started in single-user / minimal mode — {host}",
        "SQL Server was started with -m or -f ({n} event(s), {first} – {last}): {lines}. "
        "In this mode any local administrator connects as sysadmin: the documented way to "
        "recover a lost sa password, and a way into the database.",
        "Review the logins made in this mode and the logins / role members added, from "
        "the SQL Server logs."),
    "ad_krbspoof": (
        "Bilgisayar adını taşıyan hesaba bilgisayarın kendisi için bilet verildi — {host}",
        "Sonunda '$' olmayan, bir bilgisayarla aynı adı taşıyan bir hesap o bilgisayarın "
        "hizmet biletini aldı ({n} olay, {first} – {last}): {lines}. noPac zinciri "
        "(CVE-2021-42278 / 42287): DC gibi adlandırılmış bir hesabın bileti, DC'nin kendi "
        "hesabının yetkisini verir.",
        "Etki alanı denetleyicilerine KB5008380 / KB5008602 güncellemelerinin kurulu "
        "olduğunu doğrulayın, yeniden adlandırılan bilgisayar hesabını bulun ve "
        "ms-DS-MachineAccountQuota değerini 0 yapın.",
        "Ticket for a computer issued to an account named like it — {host}",
        "An account without a trailing '$', named like a computer, received a service "
        "ticket for that computer ({n} event(s), {first} – {last}): {lines}. The noPac "
        "chain (CVE-2021-42278 / 42287): the ticket of an account named like the DC carries "
        "the DC's own rights.",
        "Make sure KB5008380 / KB5008602 are installed on the domain controllers, find the "
        "renamed computer account and set ms-DS-MachineAccountQuota to 0."),
    "ad_goldtkt": (
        "Sahte Kerberos bileti izi (küçük harfli alan adı) — {host}",
        "Aynı etki alanı denetleyicisi bu alanı diğer biletlerde büyük harfle kaydederken "
        "{n} hizmet bileti isteğinde alan adı küçük harfle geldi ({first} – {last}): "
        "{lines}. Windows istemcileri alan adını her zaman büyük harfle gönderir; çevrim "
        "dışı üretilen bir bilet (golden ticket) alan adını yazıldığı gibi taşır.",
        "Bileti kullanan hesabı ve kaynak adresi inceleyin; golden ticket "
        "doğrulanırsa krbtgt parolasını iki kez sıfırlayın.",
        "Forged Kerberos ticket trace (lower-case domain) — {host}",
        "{n} service ticket request(s) carried the domain in lower case while the same DC "
        "logs it upper case for other tickets ({first} – {last}): {lines}. Windows clients "
        "always send the realm upper case; a ticket forged offline (golden ticket) carries "
        "the domain as typed.",
        "Investigate the account and the source address using the ticket; if a golden "
        "ticket is confirmed, reset the krbtgt password twice."),
    "evt_ssp": (
        "LSA'ya Windows'a ait olmayan bir güvenlik paketi yüklendi — {host}",
        "LSA, Windows'un kendi paketlerinden olmayan ya da System32 dışından bir güvenlik paketi yükledi ({n} olay, {first} – {last}): {lines}. Özel bir SSP (mimilib, memssp) oturum açarken yazılan her parolayı görür ve yeniden başlatmada da yüklenir.",
        "Paketin hangi üreticiye ait olduğunu doğrulayın; tanınmıyorsa HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa altındaki 'Security Packages' değerinden kaldırın, DLL'i karantinaya alın ve bu sistemde oturum açan hesapların parolalarını sıfırlayın.",
        "A security package that is not Windows' own was loaded into LSA — {host}",
        "LSA loaded a security package that is not one of Windows' own, or one from outside System32 ({n} event(s), {first} – {last}): {lines}. A custom SSP (mimilib, memssp) sees every password typed at logon and is loaded again after a reboot.",
        "Confirm which vendor the package belongs to; if unknown, remove it from the 'Security Packages' value under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, quarantine the DLL and reset the passwords of accounts that logged on to this system."),
    "evt_dnswild": (
        'DNS bölgesine joker (*) kayıt eklendi — {host}',
        "Bir DNS bölgesine '*' ile başlayan bir kayıt eklendi ({n} olay, {first} – {last}): {lines}. Joker kayıt bilinmeyen her ada aynı adresi döndürür; etki alanındaki kullanıcıların trafiğini saldırgana yönlendirmek (ADIDNS sahteciliği, NTLM aktarma) için kullanılır.",
        'Kaydı silin, hangi hesabın eklediğini bulun ve kayıttaki adrese giden bağlantıları inceleyin.',
        'Wildcard (*) record added to a DNS zone — {host}',
        "A record starting with '*' was added to a DNS zone ({n} event(s), {first} – {last}): {lines}. A wildcard answers every unknown name with the same address; used to send domain users' traffic to the attacker (ADIDNS spoofing, NTLM relay).",
        'Delete the record, find the account that added it and review connections to the address it points to.'),
    "evt_dnsaxfr": (
        'DNS bölge aktarımı reddedildi — {host}',
        'Bir sistem DNS sunucusundan bölgenin tamamını istedi ve reddedildi ({n} olay, {first} – {last}): {lines}. Ağdaki tüm sistemlerin listesini çıkarmanın bilinen yoludur.',
        'İsteği yapan adresin ikincil DNS sunucusu olup olmadığını doğrulayın; değilse o sistemi inceleyin.',
        'DNS zone transfer refused — {host}',
        'A system asked the DNS server for a whole zone and was refused ({n} event(s), {first} – {last}): {lines}. A known way to list every system on the network.',
        'Check whether the requesting address is a secondary DNS server; if not, investigate that system.'),
    "evt_dnscfg": (
        'DNS sunucusunun günlük / DNSSEC ayarı değiştirildi — {host}',
        'DNS sunucusunun günlük düzeyi ya da DNSSEC ayarı değiştirildi ({n} olay, {first} – {last}): {lines}. Günlüğü kısmak izleri azaltır; değişikliğin onaylı olup olmadığı sorulmalıdır.',
        'Değişikliği yapan hesabı bulun ve ayarı kurum standardına döndürün.',
        'DNS server logging / DNSSEC setting changed — {host}',
        "The DNS server's log level or DNSSEC setting was changed ({n} event(s), {first} – {last}): {lines}. Lowering logging reduces traces; ask whether the change was approved.",
        "Find the account that made the change and restore the setting to the organisation's standard."),
    "evt_proxy": (
        'Kullanıcı için proxy sunucusu ayarlandı — {host}',
        'Kullanıcının web trafiği için bir proxy sunucusu ayarlandı ({n} olay, {first} – {last}): {lines}. Saldırganın denetimindeki bir proxy trafiği dinleyebilir ya da komuta-kontrol için kullanılabilir.',
        "Proxy adresinin kurumun proxy'si olup olmadığını doğrulayın; değilse ayarı kaldırın ve o adrese giden trafiği inceleyin.",
        'Proxy server set for the user — {host}',
        "A proxy server was set for the user's web traffic ({n} event(s), {first} – {last}): {lines}. A proxy the attacker controls can read the traffic or carry command and control.",
        "Check whether the address is the organisation's proxy; if not, remove the setting and review traffic to that address."),
    "evt_shim": (
        'Uygulama uyumluluk düzeltmesi (shim) kod yüklemek için kullanıldı — {host}',
        'Kod yükleyen / yönlendiren bir uyumluluk düzeltmesi ya da bir erişilebilirlik programına (osk, sethc, utilman…) düzeltme uygulandı ({n} olay, {first} – {last}): {lines}. Özel bir shim veritabanı, program her açıldığında saldırganın kodunu çalıştırır.',
        "'sdbinst' ile kurulu özel veritabanlarını (C:\\Windows\\AppPatch\\Custom) ve HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags altını inceleyin; tanınmayan veritabanını kaldırın.",
        'Application compatibility fix (shim) used to load code — {host}',
        "A compatibility fix that loads or redirects code, or a fix on an accessibility program (osk, sethc, utilman…), was applied ({n} event(s), {first} – {last}): {lines}. A custom shim database runs the attacker's code every time the program starts.",
        "Review custom databases installed with 'sdbinst' (C:\\Windows\\AppPatch\\Custom) and HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags; remove any database you do not recognise."),
    "evt_lsp": (
        'Winsock katmanlı hizmet sağlayıcısı (LSP) kuruldu — {host}',
        'Winsock kataloğuna bir katmanlı hizmet sağlayıcısı eklendi ({n} olay, {first} – {last}): {lines}. LSP ağ kullanan her programa yüklenir; bazı VPN / proxy yazılımları da kullanır, kötü amaçlı yazılımlar kalıcılık ve trafik izleme için kullanır.',
        "'netsh winsock show catalog' ile sağlayıcıyı ve DLL'ini doğrulayın; tanınmıyorsa 'netsh winsock reset' ile kaldırın.",
        'Winsock layered service provider (LSP) installed — {host}',
        'A layered service provider was added to the Winsock catalog ({n} event(s), {first} – {last}): {lines}. An LSP is loaded into every networking program; some VPN / proxy software uses one, malware uses it to persist and watch traffic.',
        "Verify the provider and its DLL with 'netsh winsock show catalog'; if unknown, remove it with 'netsh winsock reset'."),
    "evt_pendgpo": (
        "IEAK 'PendingGPOs' kalıcılık kaydı yazıldı — {host}",
        'Kullanıcının IEAK\\GroupPolicy\\PendingGPOs anahtarına değer yazıldı ({n} olay, {first} – {last}): {lines}. Bu anahtar bir sonraki oturum açışta bir INF dosyasını çalıştırır; bilinen bir kalıcılık yöntemidir.',
        'Anahtardaki INF yolunu bulup dosyayı inceleyin ve anahtarı silin.',
        "IEAK 'PendingGPOs' persistence entry written — {host}",
        "Values were written under the user's IEAK\\GroupPolicy\\PendingGPOs key ({n} event(s), {first} – {last}): {lines}. The key runs an INF file at the next logon; a known persistence method.",
        'Find and examine the INF path in the key, then delete the key.'),
    "evt_defsvc": (
        'Defender hizmeti / sürücüsü devre dışı bırakıldı — {host}',
        "Bir Defender hizmetinin ya da sürücüsünün başlangıç türü 'devre dışı' (4) yapıldı ({n} olay, {first} – {last}): {lines}. Windows bu değeri kendisi yazmaz.",
        "Başlangıç türünü geri alın, Defender'ın çalıştığını doğrulayın ve değişikliği yapan süreci inceleyin.",
        'Defender service / driver disabled — {host}',
        "A Defender service's or driver's start type was set to disabled (4) ({n} event(s), {first} – {last}): {lines}. Windows does not write this value itself.",
        'Restore the start type, confirm Defender is running and investigate the process that made the change.'),
    "evt_hosts": (
        'hosts dosyası değiştirildi — {host}',
        'C:\\Windows\\System32\\drivers\\etc\\hosts dosyası yazıldı ({n} olay, {first} – {last}): {lines}. hosts dosyası ad çözümlemesini yönlendirir; güvenlik ürünlerinin güncelleme adreslerini engellemek ya da kullanıcıyı sahte siteye götürmek için değiştirilir.',
        'Dosyanın içeriğini inceleyin ve tanınmayan satırları kaldırın.',
        'hosts file modified — {host}',
        "C:\\Windows\\System32\\drivers\\etc\\hosts was written ({n} event(s), {first} – {last}): {lines}. The hosts file redirects name resolution; it is changed to block security products' update addresses or to send users to a fake site.",
        "Review the file's content and remove lines you do not recognise."),
    "evt_bitlocker": (
        'BitLocker şifrelemesi başlatıldı — {host}',
        'Bir sürücüde BitLocker şifrelemesi başlatıldı ya da koruyucu eklendi ({n} olay, {first} – {last}): {lines}. Kurumsal kurulumlarda olağandır; fidye yazılımları da diski kilitlemek için BitLocker kullanır.',
        'Şifrelemenin kurum politikasıyla başlatılıp başlatılmadığını ve kurtarma anahtarının kurumda kayıtlı olup olmadığını doğrulayın.',
        'BitLocker encryption started — {host}',
        'BitLocker encryption was started on a drive or a protector was added ({n} event(s), {first} – {last}): {lines}. Routine in managed deployments; ransomware also uses BitLocker to lock a disk.',
        'Confirm the encryption was started by policy and that the recovery key is stored by the organisation.'),
    "evt_rdpdenied": (
        'Geçerli parolaya rağmen RDP bağlantısı reddedildi — {host}',
        'Doğru kimlik bilgisiyle gelen bir RDP bağlantısı, hesabın uzak masaüstü izni olmadığı için reddedildi ({n} olay, {first} – {last}): {lines}. Parolası ele geçirilmiş bir hesapla yanal hareket denemesi olabilir.',
        'Hesabın bu sisteme RDP ile bağlanması gerekip gerekmediğini sorun; gerekmiyorsa parolasını sıfırlayın ve kaynak adresi inceleyin.',
        'RDP connection refused despite a valid password — {host}',
        'An RDP connection with valid credentials was refused because the account has no remote desktop right ({n} event(s), {first} – {last}): {lines}. Can be a lateral movement attempt with a stolen password.',
        'Ask whether the account should connect to this system over RDP; if not, reset its password and investigate the source address.'),
    "evt_specialgrp": (
        'İzlenen özel gruptan oturum açıldı / özel grup tablosu değişti — {host}',
        'Yöneticinin izlemek için tanımladığı özel gruplardan bir hesap oturum açtı ya da bu grupların tablosu değiştirildi ({n} olay, {first} – {last}): {lines}. Tablo değişikliği izlemeyi kapatmak için yapılabilir.',
        'Oturum açmanın beklenip beklenmediğini doğrulayın; tablo değiştiyse değişikliği yapan hesabı bulun.',
        'Logon from a monitored special group / special-group table changed — {host}',
        'An account from the special groups the administrator chose to watch logged on, or the table of those groups was changed ({n} event(s), {first} – {last}): {lines}. Changing the table can switch the monitoring off.',
        'Confirm the logon was expected; if the table changed, find the account that changed it.'),
    "evt_domainpol": (
        'Etki alanı parola / kilitleme ilkesi bir kullanıcı tarafından değiştirildi — {host}',
        'Etki alanının parola ya da hesap kilitleme ilkesi bir kullanıcı hesabıyla değiştirildi ({n} olay, {first} – {last}): {lines}. İlkeyi gevşetmek parola tahminini kolaylaştırır.',
        'Değişikliğin onaylı olup olmadığını doğrulayın ve ilkenin yeni değerlerini kontrol edin.',
        'Domain password / lockout policy changed by a user — {host}',
        "The domain's password or account lockout policy was changed by a user account ({n} event(s), {first} – {last}): {lines}. Loosening it makes password guessing easier.",
        "Confirm the change was approved and check the policy's new values."),
    "evt_credbackup": (
        'Kimlik Bilgisi Yöneticisi içeriği yedeklendi — {host}',
        "Kimlik Bilgisi Yöneticisi'ndeki kayıtlı parolalar dışarı yedeklendi ({n} olay, {first} – {last}): {lines}. Bu, saklanan tüm parolaları tek dosyada toplar; kullanıcılar bunu nadiren yapar.",
        'Yedeği hangi sürecin aldığını ve dosyanın nereye yazıldığını bulun; kullanıcının kayıtlı parolalarını değiştirin.',
        'Credential Manager contents backed up — {host}',
        'The passwords stored in Credential Manager were backed up ({n} event(s), {first} – {last}): {lines}. This gathers every stored password into one file; users rarely do it.',
        "Find the process that made the backup and where the file was written; change the user's stored passwords."),
    "cmd_uacinst": (
        'Yetki yükselten Windows aracına geçici klasörden dosya verildi (UAC atlatma) — {host}',
        "Kendiliğinden yönetici yetkisi alan bir Windows aracı (wusa, pkgmgr, dism, mmc, makecab, schtasks /xml) geçici klasördeki bir dosyayla çalıştırıldı ({n} komut, {first} – {last}): {lines}. UACMe ve WinPwnage gibi araçlar DLL'lerini ya da görevlerini korumalı klasörlere bu yolla yerleştirir.",
        'Geçici klasördeki dosyayı ve Windows klasörüne çıkarılan dosyaları inceleyin; aynı oturumda yüksek yetkiyle başlayan süreçleri gözden geçirin.',
        'Auto-elevating Windows tool given a file from a temp folder (UAC bypass) — {host}',
        'A Windows tool that elevates on its own (wusa, pkgmgr, dism, mmc, makecab, schtasks /xml) was run with a file from a temp folder ({n} command(s), {first} – {last}): {lines}. Kits such as UACMe and WinPwnage plant their DLL or task in protected folders this way.',
        'Examine the temp file and anything extracted into the Windows folder; review the processes that started with high integrity in the same session.'),
    "evt_txf": (
        'Windows dışı bir program dosya sistemi işlemi (TxF) kullandı — {host}',
        "Windows ve Program Files klasörleri dışındaki bir program işlemsel dosya sistemi (TxF) kullandı ({n} olay, {first} – {last}): {lines}. TxF'yi neredeyse yalnızca Windows güncellemeleri kullanır; 'process doppelganging' yükünü hiç kaydedilmeyen bir işlem içinde yazar, diske dosya bırakmaz.",
        'Programı ve başlattığı süreçleri inceleyin; bellek görüntüsü alınabiliyorsa alın.',
        'Non-Windows program used a file-system transaction (TxF) — {host}',
        'A program outside the Windows and Program Files folders used a transactional file system operation (TxF) ({n} event(s), {first} – {last}): {lines}. TxF is used almost only by Windows servicing; process doppelganging writes its payload inside a transaction that is never committed, leaving no file on disk.',
        'Examine the program and the processes it started; take a memory image if possible.'),
    "evt_rdptunnel": (
        'RDP oturumu makinenin kendisinden geldi (tünel) — {host}',
        'Uzak masaüstü oturumu döngü adresinden (127.0.0.1 / ::1) açıldı ({n} olay, {first} – {last}): {lines}. Kimse oturduğu bilgisayara RDP ile bağlanmaz; bağlantı gerçek istemciyi gizleyen bir tünelden (SSH port yönlendirme, ters vekil) geldi.',
        'Aynı anda çalışan tünel programını (ağ bağlantıları, Sysmon 1 / 3) ve dışarıdaki uç noktayı belirleyin; oturumu açan hesabın parolasını sıfırlayın.',
        'RDP session came from the machine itself (tunnel) — {host}',
        'A remote desktop session was opened from the loopback address (127.0.0.1 / ::1) ({n} event(s), {first} – {last}): {lines}. Nobody RDPs into the computer they sit at; the connection came through a tunnel (SSH port forward, reverse proxy) that hides the real client.',
        'Identify the tunnelling program running at the same time (network connections, Sysmon 1 / 3) and the outside end point; reset the password of the account that logged on.'),
    "evt_rdpburst": (
        'Tek adresten art arda RDP bağlantısı — {host}',
        'Kısa sürede tek bir adresten çok sayıda RDP bağlantısı geldi ({n} olay, {first} – {last}): {lines}. Tarama ya da kullanıcı adı kaydı bırakmayan parola denemesi olabilir.',
        'Kaynak adresi belirleyin, gerekiyorsa engelleyin ve aynı saatlerde başarılı bir oturum açılıp açılmadığını kontrol edin.',
        'Burst of RDP connections from one address — {host}',
        'Many RDP connections came from one address within a short time ({n} event(s), {first} – {last}): {lines}. Can be a scan or password guessing that leaves no user name.',
        'Identify the source address, block it if needed and check whether a logon succeeded around the same time.'),
    "evt_dcomremote": (
        'Başka bir sistem bu makinede DCOM nesnesi başlatmaya çalıştı — {host}',
        'Uzak bir sistemden gelen COM nesnesi başlatma / etkinleştirme isteği reddedildi ({n} olay, {first} – {last}): {lines}. Temiz sistemlerde bu uyarılar hep yereldir; MMC20, ShellWindows, ShellBrowserWindow ya da Office nesneleri DCOM ile uzaktan komut çalıştırmak için kullanılır.',
        'İsteği yapan adresi ve hesabı inceleyin; aynı saatlerde başka sistemlerde başarılı DCOM çalıştırması olup olmadığını kontrol edin.',
        'Another system tried to start a DCOM object on this host — {host}',
        'A request from a remote system to launch / activate a COM object was refused ({n} event(s), {first} – {last}): {lines}. On clean systems these warnings are all local; MMC20, ShellWindows, ShellBrowserWindow and Office objects are used to run commands remotely over DCOM.',
        'Investigate the requesting address and account; check other systems for a successful DCOM execution around the same time.'),
    "evt_winrm": (
        'Bu sisteme WinRM ile uzaktan bağlanıldı — {host}',
        'Bir kullanıcı WinRM üzerinden bu sistemde kimlik doğruladı ({n} olay, {first} – {last}): {lines}. Uzak PowerShell ya da winrs oturumudur; yöneticiler de kullanır, uzak oturumların gözden kaçmaması için listelenmiştir.',
        'Oturumun beklenip beklenmediğini doğrulayın ve PowerShell kayıtlarından çalıştırılan komutları inceleyin.',
        'Remote WinRM connection to this system — {host}',
        'A user authenticated to this system over WinRM ({n} event(s), {first} – {last}): {lines}. A remote PowerShell or winrs session; administrators use it too, listed so a remote session is not missed.',
        'Confirm the session was expected and review the commands run in the PowerShell logs.'),
    "evt_sqlblocked": (
        'SQL Server kapalı bir bileşen çağrısını reddetti (xp_cmdshell vb.) — {host}',
        'SQL Server, yapılandırmayla kapatılmış bir bileşene (xp_cmdshell, OLE otomasyonu, ad hoc sorgular) yapılan çağrıyı reddetti ({n} olay, {first} – {last}): {lines}. Biri veritabanı üzerinden işletim sistemi komutu çalıştırmayı denedi.',
        'Çağrıyı yapan girişi ve uygulamayı bulun; bileşenin ardından açılıp açılmadığını (15457) kontrol edin.',
        'SQL Server refused a call to a disabled component (xp_cmdshell etc.) — {host}',
        'SQL Server refused a call to a component switched off by configuration (xp_cmdshell, OLE automation, ad hoc queries) ({n} event(s), {first} – {last}): {lines}. Someone tried to run operating-system commands through the database.',
        'Find the login and application that made the call; check whether the component was switched on afterwards (15457).'),
    "evt_localenum": (
        'Yerel hesaplar / gruplar komut satırından listelendi — {host}',
        'Bir komut satırı aracı (net, PowerShell, WMIC) yerel bir kullanıcının gruplarını ya da yerel bir grubun üyelerini sorguladı ({n} olay, {first} – {last}): {lines}. Saldırganın keşif adımıdır; yöneticiler de yapar, bağlam için listelenmiştir.',
        'Sorguyu yapan oturumu ve aynı oturumdaki diğer komutları inceleyin.',
        'Local accounts / groups listed from the command line — {host}',
        "A command-line tool (net, PowerShell, WMIC) queried a local user's groups or a local group's members ({n} event(s), {first} – {last}): {lines}. An intruder's discovery step; administrators do it too, listed for context.",
        'Review the session that made the query and its other commands.'),
    "evt_vulndrv": (
        'Bilinen açığı olan bir sürücü yüklendi — {host}',
        'Çekirdek belleğine okuma / yazma açığı bilinen imzalı bir sürücü yüklendi ({n} olay, {first} – {last}): {lines}. Saldırganlar bu sürücüleri güvenlik ürünlerini kapatmak ya da imzasız kod yüklemek için getirir; donanım araçları da kullanabilir.',
        "Sürücüyü hangi programın kurduğunu bulun; gerekli değilse kaldırın ve Microsoft'un zararlı sürücü engelleme listesini açın.",
        'Driver with a known flaw loaded — {host}',
        'A signed driver with a known kernel read / write flaw was loaded ({n} event(s), {first} – {last}): {lines}. Intruders bring such drivers to switch off security products or load unsigned code; hardware tools may use them too.',
        "Find the program that installed the driver; remove it if not needed and enable Microsoft's vulnerable driver block list."),
    "ad_tgssweep": (
        'Tek hesap kısa sürede çok sayıda bilgisayar için Kerberos bileti istedi — {host}',
        'Bir kullanıcı hesabı on dakika içinde çok sayıda farklı bilgisayar hesabı için hizmet bileti istedi ({n} olay, {first} – {last}): {lines}. BloodHound / SharpHound oturum toplamanın ya da her sisteme bağlanan bir taramanın izidir.',
        'Biletleri isteyen hesabın hangi sistemden çalıştığını belirleyin; yetkili bir envanter aracı değilse o sistemi inceleyin.',
        'One account requested Kerberos tickets for many computers — {host}',
        'A user account requested service tickets for many different computer accounts within ten minutes ({n} event(s), {first} – {last}): {lines}. The trace of BloodHound / SharpHound session collection or a scan that connects to every system.',
        'Identify the system the account worked from; if it is not an authorised inventory tool, investigate that system.'),
    "ad_pwpolicy": (
        'Etki alanı parola ilkesi okundu — {host}',
        'Bir kullanıcı hesabı SAMR üzerinden etki alanının parola / kilitleme ilkesini okudu ({n} olay, {first} – {last}): {lines}. Parola püskürtme saldırısından önce kilitlenme sınırını öğrenmek için yapılır.',
        'Aynı hesaptan ya da aynı kaynaktan gelen başarısız oturum açma denemelerini kontrol edin.',
        'Domain password policy read — {host}',
        "A user account read the domain's password / lockout policy over SAMR ({n} event(s), {first} – {last}): {lines}. Done before password spraying, to learn the lockout threshold.",
        'Check for failed logons from the same account or the same source.'),
    "ad_dsenum": (
        'Dizin nesneleri kısa sürede toplu okundu — {host}',
        'Tek bir kullanıcı hesabı iki dakika içinde çok sayıda farklı dizin nesnesini okudu ({n} olay, {first} – {last}): {lines}. LDAP üzerinden grup / kullanıcı taramasıdır (CrackMapExec, BloodHound, PowerView).',
        'Okumayı yapan hesabın hangi sistemden bağlandığını belirleyin; yetkili bir denetim aracı değilse hesabı ve sistemi inceleyin.',
        'Directory objects read in a burst — {host}',
        'One user account read many different directory objects within two minutes ({n} event(s), {first} – {last}): {lines}. Group / user enumeration over LDAP (CrackMapExec, BloodHound, PowerView).',
        'Identify the system the account connected from; if it is not an authorised audit tool, investigate the account and the system.'),
    "ad_anondomain": (
        'Alan adı belirtilmiş anonim oturum (null session) — {host}',
        "ANONYMOUS LOGON ile açılan ağ oturumunda alan adı NT AUTHORITY yerine gerçek bir etki alanı adıydı ({n} olay, {first} – {last}): {lines}. Windows'un kendi anonim oturumları NT AUTHORITY taşır; alanı dolduran bir araç (DonPAPI, impacket tabanlı tarayıcılar) kullanılmıştır.",
        'Kaynak adresi belirleyin ve aynı adresten gelen diğer oturumları inceleyin.',
        'Anonymous logon naming a domain (null session) — {host}',
        "A network logon as ANONYMOUS LOGON carried a real domain name instead of NT AUTHORITY ({n} event(s), {first} – {last}): {lines}. Windows' own anonymous logons carry NT AUTHORITY; a tool that fills in the domain (DonPAPI, impacket-based scanners) was used.",
        'Identify the source address and review other logons from it.'),
    'lnx_revshell': (
        'Ters kabuk (reverse shell) komutu — {host}',
        'Sistemden dışarıya etkileşimli bir kabuk bağlantısı açan komut çalıştırıldı ({n} komut, {first} – {last}): {lines}. Bu, saldırganın sisteme uzaktan komut yazabildiği anlamına gelir.',
        'Komuttaki adresi engelleyin, açık bağlantıları ve komutu çalıştıran hesabı inceleyin; sistemi ağdan ayırmayı değerlendirin.',
        'Reverse shell command — {host}',
        'A command that opens an interactive shell connection out of the system ran ({n} command(s), {first} – {last}): {lines}. The intruder could type commands on the system remotely.',
        'Block the address in the command, review open connections and the account that ran it; consider isolating the system.',
    ),
    'lnx_dlexec': (
        'İndirip çalıştırma komutu — {host}',
        'İnternetten indirilen içerik doğrudan kabuğa verildi ya da geçici bir klasöre indirilip çalıştırılabilir yapıldı ({n} komut, {first} – {last}): {lines}.',
        'İndirilen adresi ve dosyayı inceleyin (hash, içerik); aynı adresten başka indirme olup olmadığını proxy / güvenlik duvarı kayıtlarında arayın.',
        'Download-and-run command — {host}',
        'Content downloaded from the internet was piped straight into a shell, or downloaded to a temporary folder and made executable ({n} command(s), {first} – {last}): {lines}.',
        'Review the downloaded address and file (hash, content); search the proxy / firewall logs for other downloads from it.',
    ),
    'lnx_decode': (
        'Kodlanmış komut çözülüp çalıştırıldı — {host}',
        'Base64 ile kodlanmış bir içerik çözülüp doğrudan kabuğa verildi ({n} komut, {first} – {last}): {lines}. Komutun gerçek içeriği gizlenmek istenmiştir.',
        'Kodlanmış içeriği çözüp inceleyin; komutu çalıştıran hesabı ve oturumu belirleyin.',
        'Encoded command decoded and run — {host}',
        'Base64-encoded content was decoded and piped straight into a shell ({n} command(s), {first} – {last}): {lines}. The real command was meant to stay hidden.',
        'Decode and review the content; identify the account and session that ran it.',
    ),
    'lnx_histclear': (
        'Kabuk geçmişi silindi / kapatıldı — {host}',
        'Komut geçmişi temizlendi, kaydı kapatıldı ya da geçmiş dosyası silindi ({n} komut, {first} – {last}): {lines}. Yazılan komutlar böylece iz bırakmaz.',
        'Silinen geçmişin yerine auditd, journald ve diğer kayıtlardan komutları yeniden oluşturun; hesabın aynı zamandaki diğer etkinliğini inceleyin.',
        'Shell history cleared / disabled — {host}',
        'The command history was cleared, recording switched off or the history file deleted ({n} command(s), {first} – {last}): {lines}. Typed commands then leave no trace.',
        "Rebuild the commands from auditd, journald and other logs; review the account's other activity at that time.",
    ),
    'lnx_logwipe': (
        'Günlükler silindi / denetim durduruldu — {host}',
        'Kimlik doğrulama, sistem ya da denetim günlükleri boşaltıldı / silindi veya auditd / rsyslog durduruldu ({n} komut, {first} – {last}): {lines}.',
        'Günlüklerin kopyalarını (merkezi syslog, SIEM, yedek) karşılaştırın; silme zamanından önceki ve sonraki etkinliği inceleyin.',
        'Logs wiped / auditing stopped — {host}',
        'Authentication, system or audit logs were emptied / deleted, or auditd / rsyslog was stopped ({n} command(s), {first} – {last}): {lines}.',
        'Compare with copies of the logs (central syslog, SIEM, backups); review activity before and after the deletion.',
    ),
    'lnx_cron': (
        'Cron ile kalıcılık — {host}',
        'Sistem cron dosyalarına komut eklendi ({n} komut, {first} – {last}): {lines}. Eklenen komut zamanlanmış olarak tekrar tekrar çalışır.',
        'Cron dosyalarını ve eklenen komutu inceleyin, yetkisizse kaldırın.',
        'Cron persistence — {host}',
        'A command was appended to the system cron files ({n} command(s), {first} – {last}): {lines}. It then runs again and again on a schedule.',
        'Review the cron files and the added command; remove it if unauthorised.',
    ),
    'lnx_sshkey': (
        'SSH anahtarı eklendi — {host}',
        'Bir authorized_keys dosyasına anahtar eklendi ({n} komut, {first} – {last}): {lines}. Anahtar sahibi parola olmadan oturum açabilir.',
        'authorized_keys dosyalarını gözden geçirin, tanımadığınız anahtarları kaldırın ve bu anahtarlarla açılan SSH oturumlarını inceleyin.',
        'SSH key added — {host}',
        'A key was appended to an authorized_keys file ({n} command(s), {first} – {last}): {lines}. Its owner can log in without a password.',
        'Review the authorized_keys files, remove unknown keys and review SSH sessions made with them.',
    ),
    'lnx_startup': (
        'Başlangıç dosyası değiştirildi — {host}',
        'rc.local, profile ya da kabuk başlangıç dosyasına komut eklendi ({n} komut, {first} – {last}): {lines}. Komut her açılışta ya da oturumda çalışır.',
        'Değiştirilen dosyayı ve eklenen komutu inceleyin, yetkisizse kaldırın.',
        'Start-up file modified — {host}',
        'A command was appended to rc.local, a profile or a shell start-up file ({n} command(s), {first} – {last}): {lines}. It runs at every boot or login.',
        'Review the file and the added command; remove it if unauthorised.',
    ),
    'lnx_preload': (
        'Kütüphane ön yükleme (ld.so.preload) — {host}',
        "/etc/ld.so.preload dosyasına yazıldı ({n} komut, {first} – {last}): {lines}. Buradaki kütüphane her programa yüklenir; rootkit'lerin bilinen yöntemidir.",
        'Dosyadaki kütüphaneyi inceleyin (hash, imza); sistemi güvenilir bir ortamdan inceleyin, çünkü araçların çıktısı değiştirilmiş olabilir.',
        'Library preload (ld.so.preload) — {host}',
        '/etc/ld.so.preload was written ({n} command(s), {first} – {last}): {lines}. The library listed there loads into every program — a known rootkit method.',
        'Review the library (hash, signature); examine the system from trusted media, as tool output may be altered.',
    ),
    'lnx_shadow': (
        'Parola özetleri okundu (/etc/shadow) — {host}',
        '/etc/shadow okundu ya da kopyalandı ({n} komut, {first} – {last}): {lines}. Parola özetleri çevrimdışı kırılabilir.',
        'Sistemdeki hesapların parolalarını değiştirin; aynı parolaların kullanıldığı diğer sistemleri belirleyin.',
        'Password hashes read (/etc/shadow) — {host}',
        '/etc/shadow was read or copied ({n} command(s), {first} – {last}): {lines}. The password hashes can be cracked offline.',
        "Change the passwords of the system's accounts; find other systems where the same passwords are used.",
    ),
    'lnx_suid': (
        'SUID / SGID biti verildi — {host}',
        'Bir dosyaya SUID / SGID izni verildi ({n} komut, {first} – {last}): {lines}. Dosya sahibinin (çoğu zaman root) yetkisiyle çalışır.',
        'Dosyayı inceleyin, gerekmiyorsa izni kaldırın; sistemdeki diğer SUID dosyaları bilinen listeyle karşılaştırın.',
        'SUID / SGID bit set — {host}',
        "A file was given the SUID / SGID permission ({n} command(s), {first} – {last}): {lines}. It runs with its owner's rights (often root).",
        "Review the file and remove the permission if not needed; compare the system's other SUID files with the known list.",
    ),
    'lnx_miner': (
        'Kripto para madencisi — {host}',
        'Bilinen bir madenci programı ya da madencilik havuzu adresi kullanıldı ({n} komut, {first} – {last}): {lines}.',
        'Süreci durdurun, kalıcılık yöntemini (cron, servis) bulup kaldırın ve ilk erişim yolunu araştırın.',
        'Crypto-currency miner — {host}',
        'A known miner program or mining pool address was used ({n} command(s), {first} – {last}): {lines}.',
        'Stop the process, find and remove its persistence (cron, service) and investigate the initial access.',
    ),
    'cmd_phish': (
        'E-posta ekinden / arşivden doğrudan çalıştırılan betik — {host}',
        'Outlook ek önbelleğinden ya da bir arşivin geçici açılma klasöründen betik, kısayol veya program çalıştırıldı ({n} komut, {first} – {last}): {lines}. Kimlik avı ekinin kullanıcı tarafından açılması (ilk erişim) için adaydır.',
        "Eki gönderen e-postayı bulun (gönderen, konu, alıcılar), dosyanın hash'ini alın ve aynı eki alan diğer kullanıcıları belirleyin.",
        'Script run straight from a mail attachment / archive — {host}',
        'A script, shortcut or program ran from the Outlook attachment cache or from the temporary folder an archive is opened into ({n} command(s), {first} – {last}): {lines}. Candidate for a phishing attachment opened by the user (initial access).',
        'Find the e-mail that carried it (sender, subject, recipients), hash the file and identify the other users who received the same attachment.',
    ),
    'cmd_collect': (
        'Veri toplama / hazırlama komutu — {host}',
        'Parolalı arşiv oluşturma, ekran görüntüsü, pano okuma, tuş kaydı ya da posta dosyası (.pst/.ost) kopyalama komutları görüldü ({n} komut, {first} – {last}): {lines}. Sızdırma öncesi veri toplama için adaydır.',
        'Oluşan arşivleri / dosyaları bulun, içeriklerini ve nereye gönderildiklerini (SRUM, proxy, güvenlik duvarı) inceleyin.',
        'Data collection / staging command — {host}',
        'Commands creating password-protected archives, capturing the screen, reading the clipboard, logging keystrokes or copying mailbox files (.pst/.ost) were seen ({n} command(s), {first} – {last}): {lines}. Candidate collection before exfiltration.',
        'Find the archives / files created, review their content and where they were sent (SRUM, proxy, firewall).',
    ),
    'cmd_credhunt': (
        'Dosyalarda parola / anahtar arama — {host}',
        'Dosyaların içinde parola aranan ya da parola kasası / sertifika / anahtar dosyaları (kdbx, pfx, ppk, rdg) listelenen komutlar görüldü ({n} komut, {first} – {last}): {lines}.',
        'Bulunan dosyalardaki parolaları değiştirin ve ilgili hesapların sonraki oturumlarını inceleyin.',
        'Searching files for passwords / keys — {host}',
        'Commands searching file contents for passwords or listing password-vault, certificate or key files (kdbx, pfx, ppk, rdg) were seen ({n} command(s), {first} – {last}): {lines}.',
        "Change the passwords found in those files and review the related accounts' later logons.",
    ),
    'act_dlrisk': (
        'Riskli dosya türü indirildi — {host}',
        'Tarayıcıyla açıldığında kod çalıştıran ya da kimlik avında kullanılan dosya türleri indirildi (betik, kısayol, OneNote, HTA, disk görüntüsü) ({n} indirme, {first} – {last}): {lines}.',
        "İndirilen dosyaların açılıp açılmadığını (Prefetch, 4688 / Sysmon 1, LNK) ve kaynak sayfayı inceleyin; dosyanın hash'ini alın.",
        'Risky file type downloaded — {host}',
        'File types that run code when opened or that phishing uses (scripts, shortcuts, OneNote, HTA, disk images) were downloaded with a browser ({n} download(s), {first} – {last}): {lines}.',
        'Check whether the files were opened (Prefetch, 4688 / Sysmon 1, LNK) and review the source page; hash the files.',
    ),
    'evt_rdpsweep': (
        'Bir hesapla çok sayıda sisteme RDP girişi — {host}',
        'Aynı hesap aynı adresten iki dakika içinde {n} RDP kimlik doğrulaması yaptı ({first} – {last}): {lines}. Bu kadar sistemi bu hızla elle açmak olağan değildir; ele geçirilmiş ya da denenen geçerli bir hesabın bir araçla sistemler üzerinde denendiğini gösterir.',
        "Hesabın parolasını değiştirin, kaynak adresi belirleyin ve hesabın bu sistemlerde açtığı oturumları inceleyin.",
        'One account logging on over RDP to many systems — {host}',
        'The same account, from the same address, authenticated over RDP {n} time(s) within two minutes ({first} – {last}): {lines}. Opening this many systems this fast is not done by hand; a tool tried a stolen or guessed valid account across the systems.',
        "Reset the account's password, identify the source address and review the sessions the account opened on these systems."),
}

for _key, (_tt, _td, _tr, _et, _ed, _er) in _RULE_TEXTS.items():
    MESSAGES["tr"].update({f"{_key}_title": _tt, f"{_key}_desc": _td, f"{_key}_reco": _tr})
    MESSAGES["en"].update({f"{_key}_title": _et, f"{_key}_desc": _ed, f"{_key}_reco": _er})


def messages(lang: str | None) -> dict[str, str]:
    """Return the message set for ``lang`` (falling back to Turkish)."""
    return MESSAGES.get(lang or "tr", MESSAGES["tr"])
