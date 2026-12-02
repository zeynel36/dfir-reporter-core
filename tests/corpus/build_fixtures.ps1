# Convert cached corpus EVTX -> EvtxECmd CSV fixtures.
# Usage: powershell -File tests\corpus\build_fixtures.ps1 [-Cache DIR] [-EvtxECmd PATH]
param(
  [string]$Cache = "$env:LOCALAPPDATA\dfir_reporter_corpus",
  [string]$EvtxECmd = "",
  [string]$OutDir = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutDir) { $OutDir = Join-Path $here "fixtures" }

# Locate EvtxECmd if not given.
if (-not $EvtxECmd) {
  $cand = @(
    "$env:USERPROFILE\OneDrive\Masaüstü\uygulamalarım\EvtxECmd.exe",
    "$env:USERPROFILE\Tools\EvtxECmd\EvtxECmd.exe"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($cand) { $EvtxECmd = $cand } else { throw "EvtxECmd.exe not found; pass -EvtxECmd PATH" }
}
Write-Output "EvtxECmd: $EvtxECmd"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Version from the binary metadata (do NOT run EvtxECmd with no args — it probes
# the console buffer width and throws when stdout is not an interactive console).
$ver = (Get-Item $EvtxECmd).VersionInfo.FileVersion

# NOTE: EvtxECmd output is intentionally NOT redirected (2>&1 / Out-Null) — a
# redirected stdout makes it call Console.WindowWidth and crash. Let it print.
Get-ChildItem -Path $Cache -Filter *.evtx | ForEach-Object {
  $id = $_.BaseName
  $tmp = Join-Path $env:TEMP "dfir_corpus_$id"
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  Write-Output ("Converting " + $id + " ...")
  & $EvtxECmd -f $_.FullName --csv $tmp --csvf "$id.csv" | Out-Host
  $csv = Join-Path $tmp "$id.csv"
  if (Test-Path $csv) {
    Copy-Item $csv (Join-Path $OutDir "$id.csv") -Force
  } else {
    Write-Warning "No CSV produced for $id"
  }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
# Record the converter that produced these fixtures: test_corpus skips the
# converter-sensitive fixtures when it differs from the frozen baseline.
Set-Content -Path (Join-Path $OutDir "CONVERTER_VERSION") -Value $ver -Encoding ascii
Write-Output ("EvtxECmd version: " + $ver)
Write-Output ("Fixtures written to: " + $OutDir)
