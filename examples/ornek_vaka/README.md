# Örnek Vaka — ORNEK-2026-001

Tamamen **sentetik** bir olay: hiçbir gerçek kişi, kurum veya IP adresine ait
değildir (IP'ler belgeleme aralıklarından, alan adları örnek amaçlıdır). Aracın
çıktısını görmek, demo yapmak veya pilot görüşmesinde göstermek için kullanın.

## Senaryo (10.01.2026, Örnek A.Ş.)

| Saat (UTC) | Olay | Kaynak |
| --- | --- | --- |
| 05:30 | ayse İstanbul'dan Teams'e normal giriş yapar | Entra ID |
| 06:00–06:04 | Amsterdam'daki bir IP 5 hesaba parola dener (password spraying) | Entra ID / M365 |
| 06:10 | Saldırgan ayse hesabına IMAP (MFA'sız eski protokol) ile girer | Entra ID |
| 07:00–07:09 | mehmet'e Lagos'tan art arda MFA bildirimi gönderilir; üçünü reddeder, sonra giriş başarılı olur | Entra ID |
| 07:25–07:45 | ayse hesabına MFA yöntemi eklenir, dışarı ileten gizli gelen kutusu kuralı ve posta kutusu yönlendirmesi kurulur, OAuth uygulamasına izin verilir | M365 |
| 09:00–21:12 | WS01'de olay günlüğü temizlenir, servis kurulur, `C:\Users\Public\EVIL.EXE` çalıştırılır (onaylı bir RDP bakım oturumu da vardır — yanlış pozitif); WS02'de Mimikatz uyarısı | EVTX, Prefetch, Amcache, Hayabusa |

## Dosyalar

- `girdi/` — araca verilen CSV'ler (EvtxECmd, PECmd, AmcacheParser, Hayabusa,
  M365 UAL, Entra ID oturum açma dışa aktarımı).
- `triage.txt` — analist kararları (14 bulgu; biri yanlış pozitif: onaylı RDP bakımı).
- `sorular.txt` — bilirkişi raporu için örnek mahkeme soruları.
- `cikti/` — üretilen belgeler (DOCX + PDF):
  - `ORNEK-2026-001_taslak` — analist incelemesi öncesi TASLAK rapor
  - `ORNEK-2026-001_kvkk_taslak` — KVKK veri ihlali bildirim taslağı
  - `ORNEK-2026-001_final` — triage sonrası FİNAL rapor
  - `ORNEK-2026-001_bilirkisi` — bilirkişi raporu iskeleti

## Yeniden üretme

```powershell
powershell -ExecutionPolicy Bypass -File examples\ornek_vaka\olustur.ps1
```

KVKK taslağında "ihlalin öğrenildiği an" çalıştırma anından 6 saat öncesi
olarak verilir; bu yüzden kalan süre her üretimde farklıdır.
