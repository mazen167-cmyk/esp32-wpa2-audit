# Build standalone Windows executable directly into the repository root folder
$ErrorActionPreference = "Stop"

$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $AppDir
$Python = Join-Path $AppDir ".venv\Scripts\python.exe"

$BenchIno = Join-Path $RepoRoot "firmware\WPA2_Benchmark\WPA2_Benchmark.ino"
$CaptIno = Join-Path $RepoRoot "firmware\WPA2_Capture\WPA2_Capture.ino"

Push-Location $AppDir
try {
    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --windowed `
        --onefile `
        --distpath ".." `
        --name "ESP32_WPA2_Audit" `
        --collect-data customtkinter `
        --add-data "$BenchIno;firmware\WPA2_Benchmark" `
        --add-data "$CaptIno;firmware\WPA2_Capture" `
        main.py
} finally {
    Pop-Location
}

Write-Host "Build complete: $(Join-Path $RepoRoot 'ESP32_WPA2_Audit.exe')"
