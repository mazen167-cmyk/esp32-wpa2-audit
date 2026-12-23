@echo off
setlocal
cd /d "%~dp0"
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --windowed --onefile --distpath ".." --name "ESP32_WPA2_Audit" --collect-data customtkinter --add-data "..\firmware\WPA2_Benchmark\WPA2_Benchmark.ino;firmware\WPA2_Benchmark" --add-data "..\firmware\WPA2_Capture\WPA2_Capture.ino;firmware\WPA2_Capture" main.py
if %ERRORLEVEL% NEQ 0 (
    echo Build failed!
    exit /b %ERRORLEVEL%
)
echo Build complete: %~dp0..\ESP32_WPA2_Audit.exe
