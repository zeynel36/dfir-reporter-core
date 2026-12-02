# Örnek vakanın tüm çıktılarını yeniden üretir (taslak + KVKK taslağı, final +
# bilirkişi raporu) ve Word varsa PDF'lerini de oluşturur.
# Kullanım (depo kökünden):  powershell -ExecutionPolicy Bypass -File examples\ornek_vaka\olustur.ps1
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$py = Join-Path $root ".venv\Scripts\python.exe"
$case = $PSScriptRoot
$out = Join-Path $case "cikti"
New-Item -ItemType Directory -Force -Path $out | Out-Null

# İhlalin "öğrenildiği" an: 6 saat önce (örnek KVKK taslağında kalan süre görünsün).
$detected = (Get-Date).AddHours(-6).ToString("yyyy-MM-ddTHH:mmzzz")
$common = @("-i", "$case\girdi", "--case", "ORNEK-2026-001", "--analyst", "Örnek Analist",
            "--org", "Örnek A.Ş.", "--host", "WS01", "--sample")

& $py -m dfir_reporter.cli analyze @common -o "$out\ORNEK-2026-001_taslak.docx" `
    --kvkk-draft --breach-detected-at $detected
if ($LASTEXITCODE -ne 0) { throw "taslak üretilemedi" }
Move-Item -Force "$out\ORNEK-2026-001_taslak_kvkk_taslak.docx" "$out\ORNEK-2026-001_kvkk_taslak.docx"

& $py -m dfir_reporter.cli analyze @common -o "$out\ORNEK-2026-001_final.docx" `
    --triage-file "$case\triage.txt" --final --expert-report `
    --court "Örnek Asliye Ticaret Mahkemesi" --court-file-no "2026/1 E. (örnek)" `
    --expert-questions "$case\sorular.txt"
if ($LASTEXITCODE -ne 0) { throw "final üretilemedi" }
Move-Item -Force "$out\ORNEK-2026-001_final_bilirkisi.docx" "$out\ORNEK-2026-001_bilirkisi.docx"

try {
    $word = New-Object -ComObject Word.Application
    $word.Visible = $false
    Get-ChildItem $out -Filter *.docx | ForEach-Object {
        $doc = $word.Documents.Open($_.FullName, $false, $true)
        $doc.Fields.Update() | Out-Null
        foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
        $doc.ExportAsFixedFormat([System.IO.Path]::ChangeExtension($_.FullName, ".pdf"), 17)
        $doc.Close($false)
    }
    $word.Quit()
} catch {
    Write-Warning "Word bulunamadı; PDF üretilmedi ($($_.Exception.Message))"
}
Get-ChildItem $out | Select-Object Name, Length
