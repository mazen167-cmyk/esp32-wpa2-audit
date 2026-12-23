# 🔐 ESP32 WPA2 Security Audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/App-Windows%20Desktop-0284c7.svg)]()
[![Hardware: ESP32](https://img.shields.io/badge/Hardware-ESP32-green.svg)]()
[![Manual: PDF](https://img.shields.io/badge/Manual-USER__MANUAL.pdf-orange.svg)](USER_MANUAL.pdf)
[![Report: PDF](https://img.shields.io/badge/Report-REPORT.pdf-purple.svg)](REPORT.pdf)

An educational WPA2-PSK security audit suite — built around a **native Windows desktop app (`ESP32_WPA2_Audit.exe`)** — demonstrating end to end **why brute-forcing a WPA2 password on an ESP32 is infeasible, yet a weak password still falls quickly on a laptop GPU**.

> ⚠️ **Legal & ethical use:** Use these tools **only on Wi-Fi networks you own or are explicitly authorized to audit**, for learning and research. The ESP32 capture firmware is strictly passive and scoped to one BSSID — it never transmits frames or sends deauthentication packets.

![System architecture: the ESP32 captures the handshake; the laptop converts it and audits it offline on the GPU.](figures/fig1-architecture.svg)

---

## 🚀 Quick Start (Desktop App)

### 1. Launch the App
Open this folder and double-click:
```text
ESP32_WPA2_Audit.exe
```
*(Or run from Python source: `pip install -r desktop_app/requirements.txt` then `python desktop_app/main.py`.)*

For a complete visual walkthrough with screenshots of every tab, open **[USER_MANUAL.pdf](USER_MANUAL.pdf)**.

---

## 🧭 How to Use the App

### 1. Flash the ESP32 (`ESP32 Firmware` tab)
- Plug in your ESP32 over USB, select its **COM Port** and **Board**, and pick a sketch:
  - **`WPA2_Capture` (Stage 1 Sniffer):** Leave `TARGET_SSID` blank to run **Scan-Only Mode**, then click **Use SSID** next to your own network in the scan table and flash again to lock to its channel & BSSID.
  - **`WPA2_Benchmark` (Stage 0 Speed):** Measures your ESP32's real PBKDF2-HMAC-SHA1 speed (`guesses/second`) and automatically feeds it into the **Benchmark & Math** tab.

### 2. Run the Full Audit (`Audit Pipeline` tab)
1. Pick **Live ESP32 Serial** (select COM port & timeout) or **Existing Frames (`.hex`)**.
2. Choose **Dictionary (Wordlist)** — the bundled [`wordlists/rockyou.txt.gz`](wordlists/rockyou.txt.gz) (`~14.3M` common passwords) is auto-detected and automatically extracted on first run — or **Brute-Force Mask** (e.g., `?d?d?d?d?d?d?d?d` with live keyspace & GPU time estimation).
3. Click **Run Full Audit Pipeline** (or **Capture & Convert Only**).
4. When it prints `Listening...`, toggle Wi-Fi OFF/ON once on an authorized device for a clean reconnect.
5. Watch the live 4-stage pipeline (`Capture M1→M2` → `Convert .hc22000` → `Offline Audit` → `Verdict`) finish with a clear **STRONG / NOT CRACKED** or **WEAK PASSWORD RECOVERED** result.

### 3. Inspect Handshakes (`Converter (.hc22000)` tab)
- Open any `.hex` capture or paste `FRAME:<hex>` lines to verify matched `M1 → M2` pairs, view SSID, AP/Client MACs, ANonce, and MIC, and copy or save a standard `hashcat -m 22000` hash file.

### 4. Explore Feasibility Math (`Benchmark & Math` tab)
- Compare ESP32 vs. laptop GPU exhaust times across character sets and password lengths (`6–16` chars), or click **Open Technical Report (PDF)** in the sidebar to read the full 23-page **[REPORT.pdf](REPORT.pdf)**.

### 5. Configure Toolchains (`Settings` tab)
- Auto-detects `arduino-cli.exe` (from Arduino IDE 2.x), `hashcat.exe`, and `wordlists/rockyou.txt.gz`, or browse to set custom paths and your `captures/` output directory.

---

## 📦 What's Inside

| Path | Description |
|---|---|
| [`ESP32_WPA2_Audit.exe`](ESP32_WPA2_Audit.exe) | Standalone Windows desktop app (no Python needed) |
| [`USER_MANUAL.pdf`](USER_MANUAL.pdf) | 5-page illustrated user manual with screenshots & troubleshooting |
| [`wordlists/rockyou.txt.gz`](wordlists/rockyou.txt.gz) | Bundled common-passwords wordlist (~51 MB gzipped; auto-extracted by the app) |
| [`REPORT.pdf`](REPORT.pdf) | 23-page illustrated technical report (theory, code walkthrough, results, mitigations) |
| [`desktop_app/`](desktop_app) | Python (CustomTkinter) desktop app source and `.exe` build scripts (`build_exe.bat`) |
| [`firmware/WPA2_Capture/`](firmware/WPA2_Capture) | ESP32 passive single-BSSID 4-way EAPOL handshake sniffer |
| [`firmware/WPA2_Benchmark/`](firmware/WPA2_Benchmark) | ESP32 on-device PBKDF2-HMAC-SHA1 speed benchmark |
| [`tools/`](tools) | Command-line scripts (`auto_audit.py`, `wpa_to_hc22000.py`) |
| [`figures/`](figures) | Six standalone SVG diagrams used in the technical report |

---

## ⚙️ Prerequisites
- **Windows 10 / 11** + an **ESP32** dev board (2.4 GHz Wi-Fi)
- **Arduino IDE 2.x** with the **ESP32** board package (provides `arduino-cli` for direct flashing)
- **[Hashcat](https://hashcat.net/hashcat/) 6.x** + GPU drivers (for Stage 3 offline dictionary/mask audits)

---

<details>
<summary>💻 Prefer the Command Line? Click to expand CLI instructions</summary>

Extract `wordlists/rockyou.txt.gz` to `wordlists/rockyou.txt`, install `pip install -r tools/requirements.txt`, flash `firmware/WPA2_Capture` with `TARGET_SSID` set, and run:

```powershell
# Live capture + convert + dictionary audit
python tools/auto_audit.py --port COM3 --wordlist wordlists/rockyou.txt --hashcat tools/hashcat-6.2.6/hashcat.exe

# Re-run on saved frames with a mask (e.g. 8 digits)
python tools/auto_audit.py --frames captures/handshake.hex --ssid MyWifi --mask "?d?d?d?d?d?d?d?d" --hashcat tools/hashcat-6.2.6/hashcat.exe

# Pure-Python converter only
python tools/wpa_to_hc22000.py captures/handshake.hex "YourSSID" captures/out.hc22000
```

</details>

---

## 🛠️ Rebuilding the `.exe`
```bat
desktop_app\build_exe.bat
```

## 👤 Author & License
Mazen Ibrahim — built as a university course project on Wi-Fi / WPA2-PSK security. Licensed under the [MIT License](LICENSE).
