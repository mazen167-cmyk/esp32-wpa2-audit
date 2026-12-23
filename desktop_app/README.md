# ESP32 WPA2 Security Audit — Desktop App

Native Windows desktop application for the **ESP32 WPA2 Security Audit** educational toolkit.

> **Authorized Use Only:** Test only Wi-Fi networks you own or have explicit permission to audit. Capture is strictly passive and scoped to one BSSID (zero transmission / zero deauthentication).

## Features
- **Audit Pipeline**: One-click Stage 1 (Live ESP32 serial capture or load `.hex`) -> Stage 2 (`.hc22000` conversion) -> Stage 3 (`hashcat -m 22000` dictionary or mask audit) -> Verdict.
- **ESP32 Firmware**: Configure `TARGET_SSID` or `SSID_SALT` and upload `WPA2_Capture.ino` or `WPA2_Benchmark.ino` directly to your ESP32 via `arduino-cli`, with a clickable passive Wi-Fi scan list.
- **Converter & Inspector**: Pure-Python 802.11 EAPOL M1->M2 matcher and `.hc22000` builder.
- **Benchmark & Math**: Interactive PBKDF2-HMAC-SHA1 keyspace & ESP32-vs-GPU feasibility calculator (auto-updates from live `WPA2_Benchmark` serial readings).
- **Settings**: Auto-detects `arduino-cli`, `hashcat`, and wordlists with persistent configuration.

## Running
- **Standalone Executable:** Double-click `ESP32_WPA2_Audit.exe` in the repository root folder.
- **From Python Source:** `python desktop_app/main.py` (requires `pip install -r desktop_app/requirements.txt`).
- **Rebuild Executable:** Run `desktop_app\build_exe.bat`.
