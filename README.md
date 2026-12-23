# ESP32 WPA2 Security Audit — Capture & Offline Crack

An educational project that demonstrates, end to end, **why brute-forcing a WPA2
password is infeasible but a weak password still falls instantly** — using a
cheap ESP32 as a Wi-Fi handshake sniffer and a laptop GPU as the cracking engine.

It was built as a university assignment to answer the question: *"Can you
brute-force a WPA2 Wi-Fi password with an ESP32?"* The short answer is **no** — and
the full answer, with measurements, diagrams, and working code, is in the
**[technical report (PDF)](REPORT.pdf)** — a 23-page illustrated write-up with a
table of contents and six diagrams.

> ⚠️ **Legal & ethical use.** These tools are for testing **networks you own or
> are explicitly authorized to audit**, for learning and research only.
> Capturing handshakes from, or attempting to access, networks you do not own is
> illegal in most jurisdictions. The authors accept no liability for misuse. See
> the Ethics section of the report.

## What's inside

| Path | What it is |
|---|---|
| [`ESP32_WPA2_Audit.exe`](ESP32_WPA2_Audit.exe) | **Native Windows desktop app** unifying firmware flashing, passive Wi-Fi scanning, live handshake capture, `.hc22000` conversion, offline hashcat auditing, and an interactive PBKDF2 feasibility calculator (source in [`desktop_app/`](desktop_app)). |
| [`USER_MANUAL.pdf`](USER_MANUAL.pdf) | **5-page illustrated user manual** showing how to use every tab of the desktop app, plus mask syntax and troubleshooting. |
| [`wordlists/rockyou.txt.gz`](wordlists/rockyou.txt.gz) | Bundled common-passwords wordlist (`~14.3M` entries, gzipped to ~51 MB). The desktop app auto-detects and extracts it on first run. |
| [`firmware/WPA2_Benchmark/`](firmware/WPA2_Benchmark) | ESP32 sketch that measures the chip's real WPA2 key-derivation speed and prints how long a brute force would take. Proves infeasibility with on-device numbers. |
| [`firmware/WPA2_Capture/`](firmware/WPA2_Capture) | ESP32 sketch that sniffs 802.11 in promiscuous mode, locks to a target network, and captures its beacon + 4-way EAPOL handshake over serial. Capture is scoped to one BSSID; it never transmits or deauthenticates. |
| [`tools/auto_audit.py`](tools/auto_audit.py) | **One-command orchestrator.** Reads the handshake straight off the ESP32's serial port, saves the frames, runs the converter, runs hashcat, and prints the final verdict — no manual copy/paste from the Arduino IDE. |
| [`tools/wpa_to_hc22000.py`](tools/wpa_to_hc22000.py) | Pure-Python converter: raw captured 802.11 frames → a hashcat `-m 22000` hash line. No external tools needed. |
| [`REPORT.pdf`](REPORT.pdf) | The full technical report — theory, method, code walkthrough, results, and mitigations, explained from first principles, with a clickable table of contents and six diagrams. |
| [`figures/`](figures) | The six report diagrams as standalone SVGs (frame format, key derivation, handshake, keyspace, architecture, EAPOL layout). |

## The pipeline

```
Stage 0  Feasibility   ESP32 benchmark  -> brute force = geological timescales
Stage 1  Capture       ESP32 sniffer    -> grab the 4-way handshake (2.4 GHz)
Stage 2  Convert       Python script    -> build a .hc22000 hash file
Stage 3  Crack         hashcat + GPU    -> test a wordlist against the hash
```

The ESP32 does what it's good at (listening on the radio); the GPU does what
*it's* good at (billions of hash operations). Neither could do the other's job.

![System architecture: the ESP32 captures the handshake; the laptop converts it and cracks it on the GPU.](figures/fig1-architecture.svg)

## Quick start

### Requirements
- An **ESP32** dev board (tested on ESP32-D0WD-V3).
- **Arduino IDE** with the **esp32** board package (tested with core 3.3.12), or `arduino-cli`.
- **Python 3.9+** (tested on 3.13) — standard library only.
- **[hashcat](https://hashcat.net/hashcat/)** 6.x and a GPU (tested on an NVIDIA RTX A1000, OpenCL backend).
- **Wordlist included:** [`wordlists/rockyou.txt.gz`](wordlists/rockyou.txt.gz) is bundled in the repo and auto-extracted by the desktop app on first use (for CLI use, extract it to `wordlists/rockyou.txt`).
- For the automated CLI tool only: `pip install -r tools/requirements.txt` (pyserial).

### Desktop App (easiest — Windows)
1. Double-click **`ESP32_WPA2_Audit.exe`** in the repository root folder (see **[USER_MANUAL.pdf](USER_MANUAL.pdf)** for screenshots of every tab).
2. In **ESP32 Firmware**, select your COM port and flash `WPA2_Capture` (blank `TARGET_SSID` to scan nearby networks, or set your authorized network's SSID directly).
3. In **Audit Pipeline**, click **Run Full Audit Pipeline** — the app auto-extracts `wordlists/rockyou.txt.gz` on first use, captures the matched `M1→M2` handshake, converts it to `.hc22000`, runs `hashcat`, and displays the verdict.

### Fully automated CLI (recommended for terminal users)
One command does the whole chain — capture off the serial port → convert → crack →
print the verdict. Steps:

1. **Flash** `firmware/WPA2_Capture` with `TARGET_SSID` set to your own network.
2. **Close** the Arduino IDE Serial Monitor (nothing else may hold the COM port).
3. **Run** (point `--port` at your board, `--hashcat` at your hashcat binary,
   `--wordlist` at your list):

   ```powershell
   python tools/auto_audit.py --port COM3 --wordlist wordlists/rockyou.txt --hashcat tools/hashcat-6.2.6/hashcat.exe
   ```

   Keep it on **one line** — the `\` line-continuation is Linux/bash only; on
   Windows PowerShell it causes a parse error (use a backtick `` ` `` if you must
   split lines). The SSID is read automatically from the ESP32's scan (no
   `--ssid` needed), and if `hashcat` is on your PATH you can drop `--hashcat`.
4. **Trigger the handshake:** when it prints `listening...`, do **one clean
   reconnect** — turn Wi-Fi off on a phone/laptop, wait ~5 s, turn it back on and
   let it fully connect. (Don't rapidly toggle; the tool waits for a *matched*
   M1→M2 from a single exchange.)

It then finishes with a clear result:

```
========================================================
  VERDICT
========================================================
  Network     : MyWifi
  Crack time  : 9.5 s
  Result      : CRACKED
  Password    : 12345678
========================================================
```

(If the password isn't in the wordlist you get `NOT CRACKED (wordlist exhausted)` —
which, for a strong password, is the expected and correct result.)

Already have frames saved? Skip the capture and just convert + crack:

```powershell
python tools/auto_audit.py --frames captures/handshake.hex --ssid MyWifi --wordlist wordlists/rockyou.txt --hashcat tools/hashcat-6.2.6/hashcat.exe
```

#### Brute-force / mask attack
If the dictionary comes up empty but you know the password's *shape* (say it's all
digits), use a hashcat **mask** with `--mask` instead of a wordlist:

```powershell
# 8 digits  (?d = a digit; ?l lower, ?u upper, ?s symbol, ?a all)
python tools/auto_audit.py --frames captures/handshake.hex --ssid MyWifi --mask "?d?d?d?d?d?d?d?d" --hashcat tools/hashcat-6.2.6/hashcat.exe
```

Masks grow fast — every extra `?d` is 10× the work and every `?a` is 95× — so keep
them as tight as what you actually know. A long random passphrase stays out of reach,
which is the whole point.

The manual, stage-by-stage flow below does exactly the same thing, one step at a time.

### 1. (Optional) Benchmark the chip
Flash `firmware/WPA2_Benchmark`, open the Serial Monitor at 115200 baud, and read
the measured guesses/second and the time-to-exhaust table.

### 2. Capture a handshake (your own network)
1. Flash `firmware/WPA2_Capture` with `TARGET_SSID` left empty — it scans and lists
   networks with their channels.
2. Set `TARGET_SSID` to your network, reflash. The board locks to its channel and
   listens.
3. Have an **authorized** client connect to the network; the 4-way handshake is
   captured and printed as `FRAME:<hex>` lines. Save those lines to
   `captures/handshake.hex` (one frame per line).

### 3. Convert to a hashcat hash
```bash
python tools/wpa_to_hc22000.py captures/handshake.hex "YourSSID" captures/out.hc22000
```

### 4. Crack
```bash
hashcat -m 22000 captures/out.hc22000 rockyou.txt
```
If the password is in the list, hashcat prints it. If not, it exhausts the list
and finds nothing — which demonstrates a strong password.

## Results (summary)
Against a test network with a **9-digit all-numeric** password, the full chain
recovered the key in **about one minute** on an entry-level laptop GPU
(~140 kH/s). Against a long random passphrase, the same pipeline finds nothing —
the brute-force math in the report then takes over (effectively uncrackable).
**The weakness is the password, not the protocol.** Full numbers and analysis in
[REPORT.pdf](REPORT.pdf).

## Author
Mazen Ibrahim — built as a university course project on Wi-Fi / WPA2-PSK security.

## License
MIT — see [LICENSE](LICENSE).
