# Tespit oranı ve yanlış alarm — herkese açık EVTX verileri

Ölçüm tarihi: 2026-11-02, güncelleme 2026-11-05 (0.12). Ölçüm betikleri:
`benchmarks/attack_corpus_rate.py` (saldırı kayıtları),
`benchmarks/benign_baseline_rate.py` (temiz sistemler) ve kural bazında
`benchmarks/rule_error_rates.py` — sonuçları [KURAL_HATA_ORANLARI.md](KURAL_HATA_ORANLARI.md).

Bir tespit aracını iki soru ölçer: **saldırıyı yakalıyor mu** ve **saldırı yokken
susuyor mu**. Yalnızca birincisine bakmak yanıltıcıdır; her şeye alarm veren bir
araç %100 yakalar. Bu yüzden ikisi birlikte ölçüldü.

## 1. Saldırıyı yakalama

İki herkese açık korpustaki **571 gerçek saldırı kaydı** (her biri bir ATT&CK
taktiği klasöründe):

| Korpus | Commit | Lisans |
| --- | --- | --- |
| sbousseaden/EVTX-ATTACK-SAMPLES | `4ceed2f` | GPL-3.0 |
| mdecrevoisier/EVTX-to-MITRE-Attack | `4748560` | CC0-1.0 |

Her kayıt araçtan **tek başına** geçirildi (yerleşik kurallar + paketle gelen
Sigma kuralları). İki sayı raporlanır:

- **Tespit:** kayıt için en az bir gerçek (iyi huylu olmayan) bulgu üretildi.
- **Doğru taktik:** bulgulardan biri, kaydın kendi taktiğine eşlendi.

| Taktik | Kayıt | Tespit (ilk) | Tespit (şimdi) | Doğru taktik (ilk) | Doğru taktik (şimdi) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kalıcılık | 104 | %24 | **%87** | %16 | **%68** |
| Savunmadan kaçınma | 91 | %14 | **%84** | %12 | **%73** |
| Kimlik bilgisi erişimi | 86 | %31 | **%78** | %24 | **%59** |
| Yetki yükseltme | 85 | %15 | **%81** | %1 | **%67** |
| Yanal hareket | 65 | %29 | **%77** | %8 | **%42** |
| Yürütme | 53 | %30 | **%83** | %4 | **%28** |
| Keşif | 40 | %28 | **%78** | %0 | **%57** |
| Diğer / sınıflanmamış | 30 | %50 | **%80** | — | — |
| Komuta-kontrol | 8 | %25 | **%100** | %0 | **%75** |
| Etki | 5 | %60 | **%100** | %60 | **%100** |
| İlk erişim | 3 | %0 | **%33** | %0 | %0 |
| Toplama | 1 | %0 | %0 | %0 | %0 |
| **Toplam** | **571** | **%25** | **%81** | **%9** | **%56** |

0.12'de doğru taktik oranındaki artış (%55 → %56; kalıcılık, kimlik bilgisi ve etki)
yeni kurallardan değil, ATT&CK kataloğunda eksik olan 39 tekniğin eklenmesinden
gelir: bu bulgular önceden hiçbir taktiğe eşlenmiyordu. İlk erişimdeki tek
tespit, bir hesabın iki dakikada beş ve daha fazla sisteme RDP ile girmesidir.
Temiz sistemlerdeki yanlış alarm sayısı yeni kurallarla değişmedi (11).

"İlk" = bu ölçümler başlamadan önceki kural seti. "Şimdi" = ölçümün gösterdiği
boşluklar için eklenen kurallarla: `detections/sysmon.py` (LSASS dökümü / erişimi,
WDigest, LSA paketleri, otomatik başlatma, COM ele geçirme, SAM kurcalama,
zayıflatılan güvenlik ayarları, servis yolu), `privesc.py` (UAC atlatma, sistem
sürecinden kabuk, adlandırılmış kanal taklidi, DLL yan yükleme, erişilebilirlik
araçları, yazıcı sürücüsü), `adobjects.py` (hesap bayrakları, SID History,
yetki devri, AdminSDHolder / kök ACL, DCSync, DCShadow, adı `$` ile biten hesap,
Guest, güven ilişkisi, hassas kullanıcı hakları), `commands.py` (güvenlik
araçlarını kapatan komutlar, servis oluşturma, WMI aboneliği, gizlenmiş
PowerShell, Kerberoasting, SQL Server kötüye kullanımı, imzalı Windows araçlarıyla
dolaylı çalıştırma, parola deneme dalgaları, AS-REP roasting) ve `winevents.py`
(LSASS SilentProcessExit, NTDS.dit kopyası, saatin değiştirilmesi, güvenlik
duvarı, Defender istisnası, Sysmon sürücüsü, ADCS). Sonra, hâlâ kaçırılan kayıtlara
bakılarak `behavior.py` (bellekteki kaynaksız koddan süreç erişimi, gölge
kopyadan program çalıştırma, cmstp, yetki yükselten COM nesnesi, yerel tünelden
RDP, kabuk portundaki komut yorumlayıcısı, WMI aboneliği, başka makineden açılan
servis / görev denetim kanalı, yönetim paylaşımına toplu erişim, kullanıcı klasöründen rundll32, betik / Office'in geçici klasörden başlattığı program, kodlanmış betik) ve keşif
komutları için **düşük önemli bağlam** bulguları eklendi (tek başına alarm
değildir; saldırganın keşif adımlarını raporda görünür kılar).

## 2. Saldırı yokken susmak (yanlış alarm)

[NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline)
(v0.8.5, Apache-2.0): yeni kurulmuş, üzerinde yalnızca sıradan yazılım kurulup
kullanılmış **4 temiz Windows sisteminin tam günlükleri** (Sysmon dahil),
**3,2 milyon olay**. Burada saldırı yoktur; araç burada ne bulursa yanlış alarmdır.
Her sistem, bir analistin yükleyeceği gibi tek vaka olarak analiz edildi.
Kullanılan arşivler: `win10-client.tgz`, `win11-client.tgz`, `win2022-ad.tgz`,
`win2022-evtx.tgz`.

| Sistem | Olay | Yanlış alarm (ilk) | Yanlış alarm (şimdi) |
| --- | ---: | ---: | ---: |
| Windows 10 istemci | 784.156 | 9 | 5 |
| Windows 11 istemci | 1.758.047 | 10 | 5 |
| Windows Server 2022 etki alanı denetleyicisi | 451.934 | 4 | 1 |
| Windows Server 2022 | 242.133 | 1 | 0 |
| **Toplam** | **3.236.270** | **24 (8 YÜKSEK)** | **11 (1 YÜKSEK)** |

Sonuç: tespit oranı %25'ten %81'e çıkarken temiz sistemlerdeki yanlış alarm
sayısı **azaldı** (24 → 11) ve YÜKSEK önemdekiler 8'den 1'e indi. Kalan tek
YÜKSEK, temiz sistemi hazırlayan kişinin gerçekten sildiği bir olay günlüğüdür
(1102); bu, analistin görmesi gereken bir eylemdir.

Yeni kurallar ilk hallerinde bu temiz sistemlerde **22 yanlış alarm** daha
üretiyordu (toplam 46). Her biri incelenip kural daraltıldı; daraltmalar saldırı
korpusundaki tespitlerin **hiçbirini** kaybettirmedi.
Daraltılanlar, örnekleriyle:

- Store uygulamalarının paket adıyla açılan güvenlik duvarı kuralları
  ("her program, her port" gibi görünür).
- Windows'un kendisinin kapattığı Defender ağ sensörü ayarı.
- Kurulum programının yazıcı sürücüsünü ara klasöre kopyalaması.
- Office kurulumunun kendi günlük kanallarını kapatması (artık yalnızca
  incelemenin dayandığı kanallar: Sysmon, PowerShell, Görev Zamanlayıcı, RDP…).
- Etki alanı denetleyicisi kurulurken LSASS'ın yaptığı değişiklikler (boş oturum
  kanalları, NTDS uzantısı) ve veritabanının `D:\NTDS` gibi başka bir sürücüde
  durması.
- Kötü amaçlı yazılım temizleme aracının (MRT) motorunu geçici klasöre açması.
- Servis yolunda program değil bir argüman olarak geçen kullanıcı klasörü (Zoom).
- OneDrive'ın ilk kurulumda Temp klasöründen başlattığı programın BITS işi.
- Dropbox kurulumunun netsh ile kendi programı için eklediği güvenlik duvarı
  kuralı.
- Windows Server kapanırken durdurulan olay günlüğü hizmeti.
- Inno Setup kurulumunun (K-Lite Codec Pack) geçici klasöründen zamanlanmış görev
  kaydetmesi.
- Kurulum programlarının yeniden başlatma sonrası kayıtları ("package cache",
  silme komutu).
- Kurulum programının System32'deki bir programı servis olarak kaydetmesi.

Kalan yanlış alarmların çoğu bu çalışmadan önceki kurallardan gelir ve bilinçli
olarak bırakılmıştır, çünkü gerçek bir vakada da incelenmeleri gerekir:

- **Servis kurulumu** (7045): Program Files altındaki programlar, System32\drivers
  sürücüleri, Defender / Sysmon ve `benign_service_patterns` listesindeki servisler
  artık ayrı bir bilgilendirici bulguda toplanır (temiz Windows 10'da 24 servisten
  20'si). Kalanlar (System32'ye kurulan servisler, `svchost -k` grupları, argümanında
  kullanıcı klasörü olan Zoom) bilerek gerçek bulgu bırakıldı: saldırganlar da
  bunları kullanır. Kurum kendi yazılımlarını listeye ekleyerek sıfırlayabilir.
- **İlk kurulumda yönetici grubuna eklenen hesap** (Windows'un ilk açılış hesabı
  `defaultuser0` ile ilk kullanıcı): yeni kurulmuş bir makinede beklenir, vakada
  her zaman sorulması gereken bir sorudur.
- **Mesai dışı oturum açma**, **günlük silme**, **WinSCP / TeamViewer**: araç bunların
  meşru olup olmadığını bilemez; analist karar verir.
- **Kullanıcı klasöründen otomatik başlayan uygulama** (Spotify, `AppData\Roaming`):
  kötü amaçlı yazılımların en sık kullandığı kalıcılık yeriyle aynıdır.
- **İmzalı Windows aracının ağ bağlantısı** (paketle gelen Sigma kuralı): SYSTEM
  hesabıyla Microsoft'a giden bir rundll32 bağlantısı; saldırganın rundll32'si de 443
  portunu kullandığı için susturulmadı. (Denetim ilkesinin bilgisayar hesabınca —
  grup ilkesiyle — değiştirilmesi artık bildirilmiyor.)
- **Etki alanı denetleyicisi kurulurken yönetici grubunun değişmesi.**
- **Etki alanı denetleyicisinde açılan dosya paylaşımı** (`shareme`, DÜŞÜK):
  temiz sistemi hazırlayan kişi gerçekten bir paylaşım açmıştır; paylaşımlar
  veri toplama ve araç bırakma noktası olduğu için analistin görmesi gerekir.
- **Geçici klasörden LSASS okuyan güncelleyici** (Google Omaha tabanlı Dropbox /
  Google güncelleyicileri): artık gerekçesiyle "bilgilendirici" gözlemdir; başka bir
  program ya da daha geniş erişim yetkisi YÜKSEK bulgu olarak kalır.

## Nasıl okunmalı

- Korpuslar tek tek saldırı tekniklerini gösteren kısa kayıtlardır. Gerçek bir
  vakada aynı saldırı birden çok iz bırakır (oturum açma, servis, günlük silme…);
  tek bir kaydı kaçırmak vakayı kaçırmak anlamına gelmez.
- Yanlış alarm ölçümü 4 sistemle sınırlıdır; kurumsal ortamlarda (yönetim
  araçları, EDR, yedekleme yazılımı) kendi gürültüsü olacaktır. Pilot sırasında
  bu tablo kurumun kendi temiz makineleriyle tekrarlanmalıdır.
- Kaçırılan kayıtların kalan kısmı (107 kayıt) çoğunlukla yalnızca tek bir aracın
  komut satırında görünen tekniklerdir. Bu alanda binlerce Sigma kuralı olan
  araçlar (Hayabusa, Chainsaw) daha yüksek yakalar; araç bunların çıktısını içe
  aktarabilir ve uyarılarını bulguya dönüştürür.
- Oran %81'e geldikten sonra korpus için kural yazmayı bıraktık: son turlarda her
  kural yalnızca 1–2 kayıt yakalıyordu ve kalanların bir kısmı günlükte ayırt
  edilebilir iz bırakmıyor. Daha fazlası bu iki korpusa aşırı uyum sağlama ve
  gerçek sistemlerde yanlış alarm riski taşır.
- Mesai dışı oturum açma bu ölçümde UTC çalışma saatleriyle değerlendirilir
  (ölçüm betikleri `timezone_offset` değerini 0'a sabitler); böylece sonuç,
  ölçümün yapıldığı makinenin saat diliminden bağımsızdır. Gerçek kullanımda
  araç bilgisayarın saat dilimini kullanır (`auto`, Türkiye'de UTC+03:00).
- Kurallar bilinçli olarak dar tutulur (ör. iç ağdan RDP işaretlenmez); bu, yanlış
  alarmı düşük tutmanın bedelidir.

## Ölçümü yeniden yapmak

Veriler depoya konmaz (biri GPL-3.0, temiz günlükler 3 GB). İndirip `.evtx`
dosyalarını açın, sonra:

```
pip install evtx
python benchmarks/attack_corpus_rate.py <saldırı evtx klasörü> --out sonuc.json
python benchmarks/benign_baseline_rate.py <temiz sistemler klasörü> --out yanlis.json
```

Temiz sistemler klasöründe her sistem kendi alt klasöründe olmalıdır. Büyük
günlükler (Sysmon 1,6 GB'a kadar) parça parça okunur; bir dalga iki parçanın
sınırına denk gelirse kaçabilir, tek olay kuralları etkilenmez.

Kayıtlar bellekte okunur, diske metin olarak yazılmaz. Saldırı kayıtları
saldırgan komutlarının metnini içerdiğinden, metin kopyaları antivirüs tarafından
karantinaya alınır; bu bir bulaşma değil, beklenen bir yanlış alarmdır.
