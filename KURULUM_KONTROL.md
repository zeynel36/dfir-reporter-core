# Kurulum Ön Kontrol Listesi (Ortak Makinesi)

Amaç: demo/kurulum öncesi 5 dakikada makinenin hazır olduğunu doğrulamak.
Her madde için **doğrulama komutu** ve **beklenen sonuç** verilmiştir; bir madde
beklenen sonucu vermiyorsa alttaki *Sık Hatalar* tablosuna bakın.

## 1. Ön kontrol

| # | Kontrol | Doğrulama komutu (PowerShell) | Beklenen |
|---|---------|-------------------------------|----------|
| 1 | Python 3.11+ | `python --version` | `Python 3.11.x` veya üstü (3.12 önerilir) |
| 2 | pip çalışıyor | `python -m pip --version` | `pip 2x.x ... (python 3.1x)` |
| 3 | pip paket indirebiliyor | `python -m pip download click -d $env:TEMP\piptest --no-deps` | `Saved ...click...whl` (proxy/SSL sorunu yoksa) |
| 4 | PowerShell script çalıştırma izni | `Get-ExecutionPolicy` | `RemoteSigned` / `Bypass` / `Unrestricted` (aksi için tabloya bakın) |
| 5 | Word yüklü mü (opsiyonel*) | `powershell -Command "$w = New-Object -ComObject Word.Application; $w.Quit(); 'Word OK'"` | `Word OK` |
| 6 | Disk alanı | `Get-PSDrive C | Select-Object Free` | ≥ 2 GB serbest (venv + çıktılar) |
| 7 | Demo verisi yerinde | `Get-ChildItem C:\test_ciktilar\ornek_vaka` | `ornek_evtx.csv`, `ornek_prefetch.csv`, `ornek_amcache.csv`, `ornek_iocs.txt`, `sigma_skipdemo\` |

\* **Word zorunlu değildir.** Word yoksa rapor yine eksiksiz üretilir; yalnızca
İçindekiler/şekil numaraları belge ilk açıldığında güncellenir (araç belgeye
"açılışta alanları güncelle" bayrağını koyar; gerekirse Ctrl+A → F9).

> İnternet **yalnızca kurulum** (pip) için gerekir. Analizin kendisi tamamen
> çevrimdışıdır — adli veri makineden çıkmaz.

## 2. Sıfırdan kurulum (sürüm sürprizsiz)

```powershell
cd <proje klasörü>                     # repo kopyası / zip açılmış klasör
python -m venv .venv
.\.venv\Scripts\Activate.ps1           # izin hatası için tabloya bakın
python -m pip install -r requirements-lock.txt   # SABİTLENMİŞ sürümler
python -m pip install -e . --no-deps             # aracın kendisi
```

## 3. Kurulum doğrulama

| Adım | Komut | Beklenen |
|------|-------|----------|
| CLI ayakta | `dfir-reporter --help` | `analyze` komutu ve seçenek listesi |
| Sürüm doğru | `python -c "import dfir_reporter; print(dfir_reporter.__version__)"` | `0.2.0` |
| Test paketi | `pytest -q` | `282 passed` + korpus testleri için `skipped` satırı (fixture'lar bu makinede yok — normal) |
| Uçtan uca mini deneme | `dfir-reporter analyze -i samples\sample_security.csv -o output\kontrol.docx --case KONTROL --analyst Test --org Test` | `Rapor oluşturuldu: output\kontrol.docx` |

## 4. Sık hatalar → çözüm

| Belirti | Neden | Çözüm |
|---------|-------|-------|
| `Activate.ps1 cannot be loaded ... execution policy` | PowerShell script kısıtı | O oturum için: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `'dfir-reporter' is not recognized` | venv aktif değil | `.\.venv\Scripts\Activate.ps1` çalıştırın; satır başında `(.venv)` görünmeli |
| `ModuleNotFoundError: No module named 'pandas'` | Paketler global Python'a değil venv'e kurulmalı / kurulum atlandı | venv aktifken `python -m pip install -r requirements-lock.txt` tekrarlayın |
| `pip ... SSLError / ProxyError` | Kurumsal proxy/SSL araya giriyor | `pip install --proxy http://kullanici:parola@proxy:port ...` veya BT'den PyPI erişimi isteyin; alternatif: paketleri başka makinede `pip download` ile indirip `pip install --no-index --find-links <klasör>` |
| `Python was not found` / Microsoft Store açılıyor | Windows'un sahte `python` kısayolu | Ayarlar → App execution aliases → `python.exe`/`python3.exe` kapatın; gerçek Python'u python.org'dan kurun (PATH işaretli) |
| Konsolda Türkçe karakterler bozuk | Eski cp1252 konsol | Araç çıktıyı kendisi UTF-8'e ayarlar; sorun sürerse Windows Terminal kullanın |
| Rapor açılınca İçindekiler boş/eski | Word yok veya alan güncelleme atlandı | Belgeyi Word'de açın → Ctrl+A → F9 (bir defalık) |
| `COMException ... Word.Application` | Word yok / lisanssız | Sorun değil: rapor üretimi Word'süz tamamlanır (yukarıdaki not) |
| İlk çalıştırma ~30 sn takılıyor | matplotlib font cache kuruyor | Bir defalık; sonraki çalıştırmalar normal |
| Çıktı dosyası `PermissionError` | Rapor Word'de açıkken yeniden üretim | Word'deki kopyayı kapatın veya farklı `-o` yolu verin |
| OneDrive klasöründe tuhaf kilitlenme/gecikme | Senkronizasyon dosyaları kilitliyor | Çıktıları OneDrive dışına yazın (ör. `C:\test_ciktilar\out`) |

## 5. Demo öncesi son kontrol (2 dk)

```powershell
.\.venv\Scripts\Activate.ps1
dfir-reporter analyze -i C:\test_ciktilar\ornek_vaka -o C:\test_ciktilar\out\provaraporu.docx `
  --case "Prova" --analyst "Z. Tutar" --org "ORNEK CSIRT" --sample --host WORKSTATION-01
```

Beklenen: konsolda 3 artefaktın tanınması, bulgular tablosu ve
`Rapor oluşturuldu` satırı; belge Word'de düzgün açılıyor. Ayrıntılı sunum akışı:
[SUNUM_NOTLARI.md](SUNUM_NOTLARI.md), komut referansı: [DEMO.md](DEMO.md).
