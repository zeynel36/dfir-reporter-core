# DFIR Reporter — Kullanım Kılavuzu

Bu kılavuz, aracı ilk kez kullanan bir analistin delili
hazırlamasından final rapora ve mevzuat belgelerine kadar tüm akışı anlatır.

---

## 1. Araç ne yapar?

DFIR Reporter, olay müdahalesinde toplanan delili **tek bir zaman çizelgesinde**
birleştirir, şüpheli etkinlikleri **aday bulgu** olarak çıkarır ve analistin
onayladığı bulgulardan şu belgeleri üretir:

| Belge | Ne zaman | Kime |
| --- | --- | --- |
| Taslak rapor | Her analizden sonra (filigranlı) | Ekip içi inceleme |
| Final rapor | Tüm bulgular triage edildikten sonra | Müşteri, yönetim |
| KVKK bildirim taslağı | İstendiğinde | Veri sorumlusu → Kurul |
| Siber olay bildirim taslağı | İstendiğinde | Kurum SOME'si → USOM / sektörel SOME / düzenleyici |
| Bilirkişi raporu | Tüm bulgular triage edildikten sonra | Mahkeme / merci |

**Delil makinenizden çıkmaz.** Araç internete bağlanmaz, bulut servisi
kullanmaz, hiçbir şey yüklemez.

**Araç karar vermez.** Otomatik bulgular "aday"dır. Final rapora ve bilirkişi
raporuna yalnızca analistin *doğrulandı* veya *muhtemel* dediği bulgular girer.

---

## 2. Kurulum

### Kurulum dosyasıyla (önerilen)

1. `DFIR-Reporter-Setup-<sürüm>.exe` dosyasını çalıştırın. Yönetici yetkisi
   gerekmez; araç yalnızca sizin kullanıcı hesabınıza kurulur.
2. Windows "Bilgisayarınız korundu" uyarısı verirse **Ek bilgi → Yine de
   çalıştır** deyin. Bu sürüm henüz kod imzalı değildir; uyarı bundan
   kaynaklanır.
3. Başlat menüsünden **DFIR Reporter**'ı açın.

Komut satırı sürümü de kurulur: `dfir-reporter-cli.exe` (kurulum klasöründe).

### Python ile (geliştirici / Linux)

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[gui]"
dfir-reporter-gui
```

---

## 3. Delili hazırlama

Araç ham diski veya bellek imajını doğrudan okumaz. **Windows olay günlüklerini
(`.evtx`) doğrudan okur**; diğer kanıtlar için Eric Zimmerman araçlarının ve
benzerlerinin ürettiği **CSV çıktılarını** okur. Dosya türünü **içeriğinden /
sütun başlığından** kendisi tanır; dosya adının önemi yoktur.

### 3.0 En kısa yol: olay günlüklerini doğrudan verin

`C:\Windows\System32\winevt\Logs` klasöründen kopyalanan `.evtx` dosyalarını bir
klasöre koyup o klasörü seçmeniz yeterlidir; EvtxECmd gerekmez. Kanalı ve olay
kimliğini taşıyan her kayıt okunur (Security, System, PowerShell, Sysmon,
Defender …).

- **Bozuk / yarım kopyalanmış günlük**: okunabilen kayıtlar alınır; okunamayan
  kayıtlar ve eksik bölümler sayılır, uyarı olarak gösterilir ve içe aktarma
  özetine (`case_manifest.json`) yazılır. Hiçbir kayıp sessiz değildir.
- **Aynı klasörde EvtxECmd çıktısı da varsa** (KAPE çoğu zaman ikisini birlikte
  bırakır) ham günlükler ikinci kez okunmaz, "tekrar" olarak işaretlenir; böylece
  olaylar iki kez sayılmaz.

### 3.1 Windows uç noktası (Eric Zimmerman araçları)

Araçları <https://ericzimmerman.github.io/> adresinden indirin. Örnek komutlar
(toplanmış delilin bulunduğu klasöre göre yolları değiştirin):

```powershell
EvtxECmd.exe     -d E:\delil\C\Windows\System32\winevt\Logs   --csv E:\cikti
PECmd.exe        -d E:\delil\C\Windows\Prefetch                --csv E:\cikti
AmcacheParser.exe -f E:\delil\C\Windows\appcompat\Programs\Amcache.hve --csv E:\cikti
MFTECmd.exe      -f "E:\delil\C\$MFT"                          --csv E:\cikti
MFTECmd.exe      -f "E:\delil\C\$Extend\$J" -m "E:\delil\C\$MFT" --csv E:\cikti
AppCompatCacheParser.exe -f E:\delil\C\Windows\System32\config\SYSTEM --csv E:\cikti
LECmd.exe        -d E:\delil\C\Users                           --csv E:\cikti
JLECmd.exe       -d E:\delil\C\Users                           --csv E:\cikti
RECmd.exe        -d E:\delil\C --bn BatchExamples\RECmd_Batch_MC.reb --csv E:\cikti
SrumECmd.exe     -d E:\delil\C                                  --csv E:\cikti
SBECmd.exe       -d E:\delil\C\Users                            --csv E:\cikti
RBCmd.exe        -d "E:\delil\C\$Recycle.Bin"                  --csv E:\cikti
WxTCmd.exe       -f E:\delil\C\Users\ali\AppData\Local\ConnectedDevicesPlatform\L.ali\ActivitiesCache.db --csv E:\cikti
```

**PowerShell komut geçmişi:** `C:\Users\<kullanıcı>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` dosyasını klasör yapısıyla birlikte koyun (KAPE `PowerShellConsole` hedefi bunu toplar). Etkileşimli PowerShell penceresine yazılan her komut buradadır; günlük temizlense de kalır. Dosya komut başına zaman **tutmaz**: araç her komuta dosyanın son değiştirilme zamanını verir, bunu bulguda yazar ve bu komutları zamana dayalı saldırı zinciri / kampanya hesabına katmaz. Kullanıcı, yoldaki profil klasöründen alınır.

`$J` (NTFS değişiklik günlüğü) çıktısından dosya oluşturma, silme ve yeniden adlandırma kayıtları alınır: dosya artık yoksa da görünür. Fidye yazılımının dosyaları toplu yeniden adlandırması ve Prefetch / olay günlüğü dosyalarının silinmesi buradan yakalanır. `-m` ile `$MFT` verilirse klasör yolları da çözülür.

ShimCache (AppCompatCacheParser) kayıtlarındaki zaman, dosyanın **son değiştirilme** zamanıdır, çalıştırıldığı zaman değildir; Windows 10 / 11'de bir kayıt yalnızca dosyanın sistemde **bulunduğunu** gösterir, çalıştırıldığını kanıtlamaz. Rapor bunu her kayıtta yazar.

SrumECmd çıktısından `*_NetworkUsages_Output.csv` (program başına gönderilen /
alınan bayt) ve `*_AppResourceUseInfo_Output.csv` (disk kullanımı) okunur.
Windows / Program Files dışından çalışan bir program 24 saat içinde 500 MB'tan
fazla veri gönderdiyse (rclone, WinSCP gibi aktarım araçlarında 50 MB) veri
sızdırma bulgusu üretilir; eşik `srum: exfil_min_mb` ile değiştirilebilir.

Tarayıcı geçmişi için NirSoft BrowsingHistoryView ile CSV alın ("GMT saatini
kullan" seçeneği açık) ya da KAPE `SQLECmd` modülünün çıktısını kullanın.

### 3.2 Hayabusa ile geniş kural kapsamı (önerilir)

[Hayabusa](https://github.com/Yamato-Security/hayabusa) binlerce Sigma
kuralını EVTX üzerinde çalıştırır. Çıktısını aynı klasöre koyun; uyarılar
bulguya dönüşür, yerleşik bir bulguyla aynı kayda düşenler tekrar sayılmaz.

```powershell
hayabusa.exe csv-timeline -d E:\delil\C\Windows\System32\winevt\Logs -o E:\cikti\hayabusa.csv -p verbose
```

### 3.3 Microsoft 365 denetim günlüğü (e-posta hesabı ele geçirme)

Microsoft Purview portalı → **Denetim (Audit)** → tarih aralığını ve kullanıcıları
seçip arayın → **Dışa aktar** → CSV. Alternatif olarak PowerShell:

```powershell
Search-UnifiedAuditLog -StartDate 2026-01-01 -EndDate 2026-01-15 -ResultSize 5000 |
  Export-Csv E:\cikti\m365_ual.csv -NoTypeInformation -Encoding UTF8
```

### 3.4 Microsoft Entra ID oturum açma günlükleri

Entra yönetim merkezi → **İzleme ve sistem durumu → Oturum açma günlükleri** →
tarih aralığı → **İndir → CSV**. "Etkileşimli kullanıcı oturum açmaları"
dosyasını klasöre koyun.

### 3.5 Ham koleksiyon (Velociraptor / KAPE)

Velociraptor çevrimdışı toplayıcının ürettiği `.zip` dosyasını veya KAPE hedef
klasörünü doğrudan verebilirsiniz. Olay günlükleri araç tarafından doğrudan okunur;
Prefetch ve Amcache için EZ araçları (PECmd, AmcacheParser) kullanılır, bunların
bulunduğu klasörü belirtin (GUI'de "EZ araçları klasörü" alanı). EvtxECmd
kuruluysa olay günlükleri için o kullanılır; yoksa araç günlükleri kendisi okur
ve rapordaki "Kullanılan araçlar" satırına bunu yazar.

### 3.6 Güvenlik duvarı, Linux, web, bulut ve EDR

Bu kaynakları **olduğu gibi** klasöre koymanız yeterlidir; araç biçimi içeriğe
bakarak tanır:

| Kaynak | Nasıl alınır |
| --- | --- |
| FortiGate | Log & Report → ilgili log → Download (veya FortiAnalyzer'dan ham log); `key=value` satırları |
| Sophos Firewall | Log viewer / syslog sunucusundaki `key=value` satırları |
| Palo Alto | Monitor → Logs → GlobalProtect → Export to CSV |
| Linux | `/var/log/auth.log` veya `/var/log/secure`; mümkünse `journalctl -o short-iso > auth.log` ya da `journalctl -o json > journal.json` |
| Linux denetim (auditd) | `/var/log/audit/audit.log*` — çalıştırılan her komut satırı (ters kabuk, indirip çalıştırma, geçmiş / günlük silme, cron ve SSH anahtarı kalıcılığı, `/etc/shadow` okuma, SUID, madenci), SSH girişleri, sudo, hesap değişiklikleri |
| macOS | `log show --style ndjson --last 7d > unified.ndjson` (yönetici olarak) — SSH, sudo ve Ekran Paylaşımı (VNC) girişleri |
| Apache / Nginx | `access.log` (combined biçim) |
| AWS | CloudTrail S3 klasöründeki `.json` dosyaları veya Event history → Download (JSON) |
| Azure | Activity log → Download as JSON, ya da Log Analytics'te `AzureActivity` → Export CSV |
| Google Workspace | Reports API / GAM `json` çıktısı (`login`, `token`, `admin` uygulamaları) |
| Defender for Endpoint / CrowdStrike | Uyarı / tespit listesi → Export (CSV) |
| Check Point | Log Exporter (syslog) çıktısı |
| Cisco ASA / FTD | syslog sunucusundaki `%ASA-` satırları |
| Palo Alto (tehdit / sistem) | Monitor → Logs → Threat veya System → Export to CSV |
| IIS | `C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log` |
| SQL Server | `ERRORLOG` dosyası (SQL Server Log klasörü) |
| PostgreSQL / MySQL | sunucunun hata / bağlantı günlüğü |
| Squid proxy | `access.log` (native biçim) |
| Zeek (ağ izleme) | `conn.log`, `dns.log`, `notice.log` — TSV veya JSON |
| OT / SCADA (Zeek) | `modbus.log`, `dnp3.log` |
| Google Workspace (konsol) | Raporlama → Denetim → Oturum açma → CSV indir |

**Kurumsal entegrasyon:** Bulguları SIEM'e aktarmak için `--export-findings
bulgular.leef` (QRadar), `.cef` (ArcSight) veya `.jsonl` (Splunk/Elastic/Sentinel)
kullanın ya da Raporlar sayfasındaki **SIEM'e Aktar** düğmesine basın. Tehdit
istihbaratını `--ioc-file` ile STIX 2.1 veya MISP JSON olarak verebilirsiniz.

Web erişim loglarında sunucu adı bulunmaz; **Host etiketi** alanını doldurun veya
klasör seçeneğini kullanın. Klasik Linux syslog satırlarında yıl ve saat dilimi
yoktur; araç yılı dosya tarihinden alır ve saati UTC kabul eder (raporda
belirtilir). Mümkünse ISO zamanlı journal çıktısı kullanın.

### 3.7 Birden fazla makine

Prefetch, Amcache, $MFT, LNK ve Jump List kayıtları makine adı taşımaz. Her
makinenin çıktısını ayrı alt klasöre koyun:

```
vaka\
├── WS01\   (WS01'in CSV'leri)
├── WS02\
└── bulut\  (m365_ual.csv, entra_signins.csv)
```

ve **"Klasör adlarından host ata"** seçeneğini işaretleyin. Tek makinelik
vakada **Host etiketi** alanına makine adını yazmanız yeterlidir. Bulut
kayıtları her zaman "Microsoft 365" / "Microsoft Entra ID" olarak görünür.

---

## 4. İlk analiz (masaüstü uygulaması)

![Yeni İnceleme](kilavuz/01_yeni_inceleme.png)

1. **Yeni İnceleme** sayfasında delil klasörünü sürükleyin veya **Klasör Seç**
   deyin. Bir `.zip` bırakırsanız ham koleksiyon olarak işaretlenir.
2. **Vaka Kimliği** ve **Çıktı klasörü** zorunludur. Analist ve Kurum, rapor
   kapağına ve delil zincirine yazılır.
3. **Rapor dili**: Türkçe veya İngilizce. KVKK ve bilirkişi belgeleri her zaman
   Türkçedir.
4. **Analizi Başlat**. İlerleme çubuğu içe aktarma → normalleştirme → tespit →
   rapor aşamalarını gösterir; altında o anda okunan dosya ("12/340 dosya —
   Security.evtx") ya da çalışan kural sırası yazar. Bittiğinde taslak rapor çıktı
   klasöründedir ve **Bulgular** sayfası açılır. Bitince okunamayan ya da kısmen
   okunan dosyalar durum satırında sayılır (ayrıntısı raporun Kapsam bölümünde).
5. **İptal** düğmesi analizi bir sonraki dosya / kural sınırında durdurur; rapor
   yazılmaz.

Bu kılavuz uygulamanın içinde de vardır: **Genel Bakış → Kullanım Kılavuzu**
internet olmadan tarayıcıda açar.

---

Bir vaka açıkken **Genel Bakış** sayfası animasyonlu bir **vaka panosu** gösterir:
olay, bulgu, kritik/yüksek bulgu, etkilenen sistem ve saldırı zinciri sayıları;
önem dağılımı halkası; zaman içindeki etkinlik (bulgu kanıtı içeren dilimler
kırmızı) ve görülen ATT&CK saldırı aşamaları. Aynı sayfada:

- **Yönetici brifingi**: raporun ilk sayfasındaki "bir bakışta" bilgileri ve kısa
  özet, yönetime anlatırken kullanılmak üzere.
- **Etkinlik ısı haritası**: haftanın günü × saat (bilgisayarınızın saat diliminde,
  Türkiye için UTC+03:00); mesai dışı etkinlik çerçevenin dışında kalır, bulgu
  kanıtı içeren saatler kırmızı halkalıdır.
- **Kanıt kapsamı**: temel 11 Windows kaynağından (Security, System, PowerShell,
  Sysmon, Defender, Prefetch, Amcache, $MFT, kayıt defteri, kullanıcı izleri, SRUM)
  hangilerinin vakada bulunduğu. Bulunmayanlar raporun **Kör Noktalar** bölümüne
  yazılır: o konudaki "bulgu yok", "görülemedi" demektir.

Çok büyük bir vaka yüklemeden önce araç kanıtın boyutunu boş bellekle karşılaştırır;
belleği zorlayacaksa uyarır ve devam etmek isteyip istemediğinizi sorar.

![Vaka panosu](kilavuz/09_vaka_panosu.png)

---

## 5. Bulgular ve triage

![Bulgular ve Triage](kilavuz/02_bulgular.png)

Her bulgu bir satırdır: önem, başlık, etkilenen sistem, MITRE ATT&CK tekniği,
analist kararı ve güven. Arama kutusu ve filtrelerle daraltabilirsiniz.

Sayfanın üstündeki **triage kartı** ilerlemeyi bir halka ile gösterir ve
kilometre taşlarında rozet açar: *İlk karar*, *Yarı yol*, *Kritikler incelendi*
(tüm kritik/yüksek bulgular), *Hikâye doğrulandı* (saldırı zinciri adımları) ve
*Final'e hazır*. Saldırı zinciri ve kampanya özetleri sayıma girmez; kararlarını
adım bulgularından otomatik alırlar.

![Triage ilerlemesi ve rozetler](kilavuz/08_triage_rozetler.png)

### Zaman Çizelgesi

**Zaman Çizelgesi** sayfası vakadaki tüm olayları listeler (milyonlarca satırda da
akıcıdır). Arama kutusu açıklama, kullanıcı, sistem ve yolda arar; sistem ve
kaynak filtreleri ile **Yalnızca bulgu kanıtları** seçeneği listeyi daraltır.
Üstteki grafik süzülen olayların zamana dağılımını gösterir; bulgu kanıtı içeren
dilimler kırmızıdır. Renkli satırlar bir bulgunun kanıtıdır; çift tıklayınca o
bulgunun karar penceresi açılır.

![Zaman Çizelgesi](kilavuz/10_zaman_cizelgesi.png)

### Saldırı Hikâyesi

**Saldırı Hikâyesi** sayfası bulguları zaman ve saldırı aşaması sırasıyla
canlandırır: üstte saldırının yayıldığı sistemler bir hat üzerinde (geçiş oklarıyla),
altta seçilen sistemin saldırı zinciri adım adım çizilen bir "metro haritası"
olarak görünür. **Yeniden oynat** animasyonu baştan başlatır; bir durağa veya
listedeki satıra tıklamak o bulgunun karar penceresini açar. **Saldırı haritası**
kartı, bulgulardaki dış IP'leri ve etkilenen sistemleri aralarındaki bağlantılarla
gösterir (en çok görülen 10 dış adres; gerisi sayı olarak belirtilir).

![Saldırı Hikâyesi](kilavuz/07_saldiri_hikayesi.png)

Bir satıra tıklayınca karar penceresi açılır:

![Triage kararı](kilavuz/04_triage_karari.png)

| Karar | Anlamı | Final rapora girer mi? |
| --- | --- | --- |
| Doğrulandı | Kanıt incelendi, etkinlik gerçekleşti | Evet ("doğrulandı") |
| Muhtemel | Güçlü gösterge var, kesin değil | Evet ("muhtemel") |
| İnceleme gerekli | Henüz karar verilmedi | Hayır — finali engeller |
| Yanlış pozitif | Etkinlik meşru / tespit hatalı | Hayır, ayrı tabloda açıklanır |
| Hariç tut | Kapsam dışı | Hayır |

*Yanlış pozitif* ve *hariç tut* için gerekçe yazmak zorunludur. Her karar
analist adı ve zamanıyla denetim izine kaydedilir; vaka otomatik olarak
`.dfircase` dosyasına kaydedilir ve **Genel Bakış**'tan yeniden açılabilir.

**Kontrol listesi — bir bulguyu doğrulamadan önce:**

- Kanıt satırındaki kaynak dosyayı ve kayıt numarasını (EventRecordID /
  RecordId) açıp olayı kendiniz okuyun.
- Hesap, IP ve saat bilgisini başka bir kaynakla (kullanıcı, BT kaydı, firewall)
  karşılaştırın.
- Bulgunun açıklamasındaki "olası yanlış pozitifler" notunu değerlendirin.

---

## 6. Final rapor ve mevzuat belgeleri

![Raporlar](kilavuz/03_raporlar.png)

- **Final Rapor**: tüm gerçek bulgulara karar verildiğinde **FINAL Üret**
  etkinleşir. Final, taslağı silmez; ayrı bir `*_final.docx` dosyasıdır. Final
  üretildikten sonra bir kararı değiştirirseniz final "güncel değil" olarak
  işaretlenir ve yeniden üretmeniz istenir.
- **KVKK Bildirim Taslağı**: ihlalin *öğrenildiği* tarih ve saati sorar
  (ör. `2026-03-02 09:00`; saat dilimi yazmazsanız Türkiye saati kabul edilir) ve
  72 saatlik son tarihi hesaplar. İhlalin niteliği, etkilenen sistemler ve
  tedbirler bulgulardan dolar. Kişisel veri kategorileri, etkilenen kişi
  sayısı, VERBİS numarası gibi **yalnızca veri sorumlusunun bilebileceği**
  alanlar `[DOLDURULACAK]` olarak kalır.
- **Siber Olay Bildirimi**: olayın tespit edildiği zamanı sorar. Olay türü
  (fidye yazılımı, veri sızdırma, kimlik bilgisi hırsızlığı …), zaman aralığı,
  etkilenen sistemler, saldırı zinciri / kampanya, tehdit göstergeleri (dış IP,
  alan adı, dosya özeti, araçlar, hesaplar) ve ATT&CK teknikleri bulgulardan
  dolar. Sektör, irtibat kişisi, hizmet kesintisi gibi alanlar `[DOLDURULACAK]`
  kalır. Herhangi bir kurumun resmi formu değildir; USOM'un veya bağlı
  olduğunuz sektörel SOME / düzenleyicinin (BDDK, SPK, EPDK, BTK …) güncel
  formu ve süreleriyle karşılaştırın.
- **Bilirkişi Raporu**: mahkeme, dosya numarası ve soruları sorar. Tüm bulgular
  triage edilmeden üretilmez. Tespitler ve değerlendirme ayrı bölümlerdedir;
  **kanaati araç yazmaz**, her soru için dayanak olabilecek tespitleri listeler.

> Her iki mevzuat belgesi de taslaktır, hukuki danışmanlığın yerini tutmaz.
> KVKK taslağını Kurul'un güncel bildirim formuyla karşılaştırın.

---

## 7. Aynı işlemler komut satırından

```powershell
# Taslak rapor + KVKK taslağı
dfir-reporter-cli.exe analyze -i E:\cikti -o E:\rapor\VAKA-1.docx `
  --case VAKA-1 --analyst "Ad Soyad" --org "Kurum" --host WS01 `
  --kvkk-draft --incident-notification --pdf --breach-detected-at "2026-03-02 09:00"

# Triage dosyasıyla final rapor + bilirkişi raporu
dfir-reporter-cli.exe analyze -i E:\cikti -o E:\rapor\VAKA-1.docx `
  --case VAKA-1 --triage-file triage.txt --final --expert-report `
  --court "Örnek Asliye Ceza Mahkemesi" --court-file-no "2026/1 E. (örnek)" `
  --expert-questions sorular.txt

# Çok makineli KAPE/EZ çıktı klasörü
dfir-reporter-cli.exe import-kape E:\vaka --case-id VAKA-2 -o E:\rapor --host-from-folder
```

**Triage dosyası** her satırda bir karar içerir: `karar,başlıkta geçen ifade,yorum`

```text
confirmed,gelen kutusu kuralı,Kullanıcı kuralı tanımadığını teyit etti
likely,OAuth uygulamasına izin
false_positive,RDP oturumu,BT ekibinin onaylı bakım oturumu
```

Her ifade **tek bir bulguyu** işaret etmelidir. Birden fazla bulgunun başlığında
geçen bir ifade (ör. yalnızca `WS01`) uygulanmaz ve uyarı verir; böylece kısa bir
ifade yanlışlıkla onlarca bulguyu onaylayamaz. Aynı kararı bilerek birden çok
bulguya vermek için ifadenin başına `*` koyun: `false_positive,*zamanlanmış görev`.

Tam örnek: `examples/ornek_vaka/triage.txt`.

**Önceki vakalarda IOC taraması** — yeni bir IP / hash / alan adı "daha önce
görüldü mü?" sorusu için kayıtlı tüm `.dfircase` dosyaları çevrimdışı taranır:

```powershell
dfir-reporter-cli.exe hunt --ioc iocs.txt --cases E:\rapor --out eslesmeler.csv
```

Her (vaka, gösterge) eşleşmesi için olay sayısı, sistemler ve ilk / son görülme
zamanı listelenir; açılamayan vaka dosyaları ayrıca belirtilir. Aynı tarama masaüstü
uygulamasında **Raporlar → Önceki Vakalarda Ara** kartındadır: "Bu Vakanın IOC'leriyle
Ara" açık vakanın dış IP, özet ve alan adlarını son açılan vakalarda (ya da seçilen
klasörde) arar; radar, eşleşme bulunan vakaları kırmızı gösterir.

---

## 8. Raporu okumak

- **TASLAK filigranı**: rapor henüz analist onayından geçmemiştir; dışarıya
  verilmemelidir.
- **Güven**: "Kesin" yalnızca analistin doğruladığı bulgularda kullanılır;
  otomatik eşleşme hiçbir zaman kesin sayılmaz.
- **Kanıt izi**: her bulgu kartında kaynak dosya ve kayıt numaraları vardır.
- **Delil bütünlüğü**: girdi dosyalarının SHA-256 özetleri delil zinciri
  bölümündedir; tespit yapılandırmasının özeti de kayıtlıdır.
- **Saldırı Hikâyesi**: yönetici özetinde, zincir veya kampanya bulunduğunda
  saldırının sistemler arası yayılımı ve aşama aşama zinciri görsel olarak verilir.
- **Kör Noktalar** (Kapsam ve Metodoloji): vakada bulunmayan temel kaynaklar ve
  bunların yokluğunda neyin görülemediği.
- **Göstergeler (IOC)**: delilden çıkarılmıştır, bir tehdit istihbaratıyla
  eşleştirilmemiştir. Windows'un kendi programları (`cmd.exe` …) ve olay
  kayıtlarının XML adresleri gösterge sayılmaz.
- **Bilgilendirici gözlemler**: Program Files'a kurulan sıradan servisler gibi
  otomatik olarak olağan sayılanlar ayrı listelenir; gerekçeleri yazılıdır.
- **Tüm zamanlar UTC'dir.**

### Aracın ne kadar yakaladığı

Tespit kuralları herkese açık iki saldırı kaydı setinde (571 kayıt) ve saldırı
içermeyen 4 temiz Windows sisteminin 3,2 milyon olayında ölçülmüştür: saldırı
kayıtlarının **%81**'inde en az bir bulgu üretilir, temiz sistemlerde ise toplam
11 bulgu (çoğu "doğrulayın" düzeyinde) çıkar. Ayrıntılar ve ölçümü kendi temiz
makinelerinizde tekrarlamak için: `docs/TESPIT_ORANI.md`. Kurumunuzun yönetim /
yedekleme yazılımları kendi gürültüsünü getirecektir; pilot sırasında bu
ölçümü kurumun temiz bir makinesinde tekrarlayın.

---

**Mesai dışı oturum açma bulguları** çalışma saatlerini (varsayılan 08:00–18:00)
bilgisayarınızın saat diliminde değerlendirir; Türkiye'de bu UTC+03:00'tür ve
bulgu metni kullanılan dilimi yazar. İncelenen kurum başka bir dilimdeyse tespit
yapılandırmasında (`--detections-config` ile verilen YAML) `working_hours:
timezone_offset` değerini saat cinsinden verin (`auto` yerine ör. `1`); `start`
ve `end` ile mesai saatlerini de değiştirebilirsiniz.

**Olağan dışı RDP kaynağı bulguları** varsayılan olarak özel ağ aralıkları
(RFC 1918) dışından gelen RDP oturumlarını raporlar. Aynı YAML'da `rdp_logon:
trusted_sources` listesine bilinen atlama sunucularını ve yönetim alt ağlarını
(IP, `10.10.0.0/16` gibi CIDR aralığı ya da makine adı) yazarsanız yalnızca bu
liste olağan sayılır; listede olmayan her RDP kaynağı — iç ağdan gelse bile —
raporlanır.

**Okunamayan kanıt** gizlenmez: açılamayan, tanınmayan, bozuk kayıt içeren ya da
tanındığı hâlde hiç olay üretmeyen dosyalar analiz bittiğinde Yeni İnceleme
sayfasındaki durum satırında sayılır ve raporun *Kapsam* bölümünde "Kanıt Okuma
Notları" başlığı altında tek tek listelenir. Bu dosyaların içeriği için "bulgu
yok" denemez; eksik kaynak için ek toplama yapın. KAPE'nin kendi günlükleri ve EZ
araçlarının yan tabloları (ör. PECmd'nin zaman çizelgesi kopyası, Amcache aygıt /
sürücü tabloları, SrumECmd'nin diğer tabloları) ayrı bir "yan çıktı" notu olarak
sayılır: ana çıktısı okunan araçların zaman çizelgesine girmeyen dosyalarıdır,
okunmamış kanıt değildir.

## 9. Sık karşılaşılan durumlar

| Durum | Çözüm |
| --- | --- |
| "Bilgisayarınız korundu" uyarısı | Ek bilgi → Yine de çalıştır (imzasız sürüm). |
| Rapordaki içindekiler tablosu boş | Word yoksa alanlar açılışta güncellenir; Word'de Ctrl+A, ardından F9. |
| "… satırın hiçbiri olay üretmedi" uyarısı | Dosya tanındı ama içinden olay çıkmadı: büyük olasılıkla beklenen aracın çıktısı değil ya da sütunları farklı. Dosyayı ve hangi araçla üretildiğini kontrol edin. |
| Bir CSV "tanınmadı" | Dosya desteklenen bir aracın çıktısı değil veya sütun başlıkları değiştirilmiş. Desteklenenler bölüm 3'te. |
| "missing Eric Zimmerman tool" | Ham koleksiyondaki Prefetch / Amcache için EZ araçları klasörünü belirtin (olay günlükleri için gerekmez). |
| "N bozuk kayıt okunamadı" uyarısı | Dosya yarım kopyalanmış veya hasarlı; okunabilen kayıtlar alındı. Mümkünse kaynağından yeniden kopyalayın; uyarı rapora ve `case_manifest.json`'a yazılır. |
| Rapor dosyası antivirüs tarafından karantinaya alındı | Rapor saldırganın komut satırlarını alıntılar; antivirüs bunları zararlı sanabilir. Bu bir bulaşma değildir. Kurumunuzun güvenlik ekibiyle rapor klasörü için istisna tanımlayın. |
| Bir servis kurulumu "bilgilendirici" görünüyor | Program Files / System32\drivers altındaki, komut yorumlayıcısı içermeyen servisler olağan sayılır; gerekçe bulgunun içindedir. Kurumun kendi servisleri `benign_indicators: service_patterns` ile eklenebilir. |
| Bulgularda host "belirlenemedi" | Prefetch/Amcache/MFT için Host etiketi girin veya klasör seçeneğini kullanın. |
| KVKK taslağında "SÜRE AŞILDI" | Öğrenme tarihi 72 saatten eski; bildirimde gecikme gerekçesi yazılmalı. |
| Final üretilemiyor | Bulgular sayfasında "İnceleme gerekli" kalan bulguya karar verin. |
| Uygulama hata verdi / beklenmedik davrandı | **Ayarlar → Destek paketi oluştur…** ile günlükleri ve sistem bilgisini bir zip'e toplayın (delil içermez, profil yolunuz gizlenir); açıp okuduktan sonra destek ekibine gönderin. Komut satırında: `dfir-reporter-cli support-bundle -o <klasör>`. |

---

## 10. Örnek vaka

`examples/ornek_vaka/` klasöründe tamamen sentetik bir vaka (Windows + Microsoft
365 + Entra ID + Hayabusa), triage dosyası, mahkeme soruları ve üretilmiş dört
belgenin DOCX ve PDF hâlleri vardır. Aracı denemeden önce çıktıyı görmek için
oradan başlayın.
