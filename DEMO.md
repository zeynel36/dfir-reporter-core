# Canlı Demo Senaryosu (≈10 dk)

> Hazırlık: PowerShell'de venv aktif (`.\.venv\Scripts\Activate.ps1`), Word kapalı,
> `C:\test_ciktilar\ornek_vaka\` klasörü yerinde (anonim EVTX + Prefetch + Amcache
> + `ornek_iocs.txt`). Tüm veriler anonimleştirilmiş; hiçbir veri makineden çıkmaz.

## 1. Hikâye (30 sn)

"Elimizde bir vakanın KAPE çıktıları var: olay günlükleri, Prefetch ve Amcache.
Tek komutla birleşik zaman çizelgesi kuruyor, kural motorunu çalıştırıyor ve
analist onayına hazır, kanıt-izlenebilir bir DOCX rapor üretiyoruz — tamamı yerel, bulut yok."

## 2. Tek komutla uçtan uca (2 dk)

```powershell
dfir-reporter analyze -i C:\test_ciktilar\ornek_vaka -o output\demo.docx `
  --case "Örnek Olay" --analyst "Z. Tutar" --org "ORNEK CSIRT" `
  --case-number "IR-2026-DEMO-001" --sample `
  --host WORKSTATION-01 `
  --ioc-file C:\test_ciktilar\ornek_vaka\ornek_iocs.txt `
  --export-timeline output\demo_timeline.csv
```

> `--host WORKSTATION-01`: Prefetch/Amcache gibi host bilgisi taşımayan
> artefaktlardan gelen olayları bu makineye atfeder, böylece rapor tam atıflı
> olur. Bayrak verilmezse bu bulgular raporda **"Belirlenemedi (artefakt host
> bilgisi içermiyor)"** olarak işaretlenir ve Şekil 2'de "Atanamayan" çubuğu çıkar.

Konsolda gösterilecekler:
- **3 farklı artefakt** otomatik tanındı (header'dan): EVTX + Prefetch + Amcache.
- Bulgular tablosu: brute force, log temizleme, şüpheli PowerShell, Defender,
  **"Şüpheli konumdan program yürütme: SVCHOST_UPDATE.EXE"** (Prefetch korelasyonu),
  **"Bilinen-kötü gösterge eşleşmesi"** (IOC listesindeki SHA-1, Amcache'ten yakalandı),
  **[Sigma]** etiketli bulgular (paketle gelen yerleşik Sigma kuralları).

## 3. Raporu aç (4 dk) — sayfa sırasıyla

1. **Kapak** — kırmızı "ÖRNEK RAPOR" bandı (anonimlik notu).
2. **Delil Zinciri** — SHA-256 hash tablosu (otomatik), toplama tarihi delilden türetilir.
3. **Yönetici Özeti** — "Bir Bakışta" kutusu + veri-güdümlü anlatı + grafikler.
4. **Bulgular** — kart düzeni: Risk Skoru (1-10) + Güven Düzeyi + kanıt kartı figürü.
   Özellikle göster: Prefetch korelasyon bulgusu ("iki bağımsız artefakt örtüşüyor").
5. **MITRE ATT&CK** — taktik/teknik tablosu + kapsama matrisi (Sigma etiketleri de düşer).
6. **Zaman Çizelgesi** — saldırı grafiği + kilometre taşları + **yanal hareket grafiği**
   (WORKSTATION-01 → WORKSTATION-02 ağ, → SERVER-01 RDP okları).
7. **Ek** — metodoloji, risk skorlama açıklaması, çalıştırılan kural envanteri,
   tam olay listesi.

## 4. Sigma anı (2 dk) — "ekosisteme takılıyor"

```powershell
notepad config\sigma\win_security_eventlog_cleared.yml   # gerçek Sigma formatı
```

"SigmaHQ'daki ~3.000 topluluk kuralından herhangi birini bu klasöre atıyorsunuz,
sonraki analizde otomatik değerlendiriliyor. Desteklemediğimiz özellik (ör.
aggregation) varsa kural sessizce yanlış çalışmaz — loglayıp atlarız."

## 5. Timeline Explorer anı (1 dk)

`output\demo_timeline.csv` dosyasını Timeline Explorer/Excel'de aç:
"Rapor teslim edilecek çıktı; bu CSV ise analistin çalışma verisi — alıştığınız
araçlarda filtrelemeye devam edebilirsiniz."

## 6. İngilizce rapor (1 dk)

```powershell
dfir-reporter analyze -i C:\test_ciktilar\ornek_vaka -o output\demo_EN.docx `
  --lang en --sample --case "Sample Incident" --analyst "Z. Tutar" --org "ACME CSIRT" `
  --case-number "IR-2026-DEMO-001"
```

"Aynı vaka, aynı bulgular, aynı risk skorları — yalnızca dil değişir. Skorlama ve
sayımlar dilden bağımsız çekirdekte hesaplanır."

## Sorulara hazır cevaplar

- **"Neden bulut yok?"** — Tasarım garantisi: adli veri hostu terk etmez; bu yüzden
  IOC eşleştirme de yerel liste ile çalışır.
- **"FP oranı?"** — Benign sınıflandırıcı (VBox/Defender servisleri, yerleşik hesaplar)
  + off-hours yalnızca insan hesapları ve korroborasyonla; masquerade koruması var
  (güvenilir isim \Temp\ altındaysa temize çekilmez).
- **"Hangi artefaktlar?"** — EVTX, $MFT, Prefetch, Amcache bugün; RECmd/SRUM yol
  haritasında.
- **"Delil bütünlüğü?"** — SHA-256 otomatik; rapor, üretim anında hash'leri delil
  zinciri tablosuna yazar; analist beyanı ekli.
