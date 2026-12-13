# Technical Report — WPA2 Password Security: Capture and Offline Recovery with an ESP32 and a GPU

**Course project — Wi-Fi / WPA2-PSK security feasibility study**
**Author:** Mazen Ibrahim
**Date:** December 2026

---

## Abstract

This project investigates a deceptively simple question: *can the password of a
WPA2-protected Wi-Fi network be brute-forced using a low-cost ESP32
microcontroller?* We answer it by first measuring, on the ESP32 itself, how
quickly the chip can perform the cryptographic operation at the heart of WPA2
(PBKDF2-HMAC-SHA1 with 4096 iterations), and showing that an exhaustive search is
computationally hopeless — on the order of millions of years for an 8-character
password. We then build the attack that security professionals actually use: the
ESP32 is used only as a **radio** to capture the WPA2 four-way handshake, and a
laptop **GPU** performs an offline **dictionary attack** against that handshake
using hashcat. On a test network that we own, configured with a weak 9-digit
numeric password, the full pipeline recovered the key in **about one minute**. The
central finding is that WPA2's security rests almost entirely on **password
strength**: the cryptography is sound, but a weak or common password defeats it
instantly, while a long random one remains effectively uncrackable.

> **Note on redaction.** Because this report is published publicly, the specific
> recovered password and the real hardware (MAC/BSSID) addresses of the test
> network have been redacted. They add nothing to the methodology and publishing
> real credentials would be irresponsible. All values needed to *understand or
> reproduce* the method are included; only the live secrets are withheld.

---

## 1. Ethics, scope, and legal notice

This work was carried out **exclusively on a wireless network owned and operated
by the author**, in a controlled setting, for educational purposes.

- **Authorized targets only.** Capturing the handshake of, or attempting to
  recover the password of, a network you do not own or do not have explicit
  written permission to test is **illegal** in most countries (e.g. the U.S.
  Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents
  elsewhere) and is a serious ethical breach.
- **No disruption.** The capture firmware is strictly **passive**: it listens
  only. It does **not** transmit, inject, or send deauthentication frames, so it
  cannot knock devices off a network.
- **Scope guard in code.** The capture firmware only retains handshake frames
  whose BSSID matches the single authorized target; frames from any other network
  are discarded in the packet callback (see §7.2). During development this guard
  caught and dropped a neighbouring network's handshake that drifted onto the same
  channel — a concrete reminder of why the restriction matters.
- **Responsible publication.** The repository excludes all captured material and
  recovered secrets via `.gitignore`.

The purpose of this project is **defensive**: to understand the real-world
strength of WPA2 and to make a concrete, measured case for using strong Wi-Fi
passwords.

---

## 2. Objective

The assignment posed a single challenge: *brute-force the password of my own WPA2
Wi-Fi.* The initial plan was to store "a few million common passwords" on the
ESP32 and, failing that, to try every possible character combination until the
password was found.

The goals of this report are to:

1. Evaluate that plan honestly and quantitatively.
2. Show why on-device brute force cannot work, using measurements from the ESP32.
3. Build and document the attack that *is* feasible (handshake capture + offline
   GPU dictionary attack).
4. Explain **every concept and tool** involved, from the 802.11 frame format to
   the hashcat hash line, so the work is fully reproducible and understandable.

---

## 3. Background theory

To understand the attack you must understand four things: how Wi-Fi frames are
structured, how WPA2 turns a password into keys, how the four-way handshake works,
and why that handshake lets an attacker test guesses *offline*.

### 3.1 802.11 frames (the raw material)

Wi-Fi traffic is carried in **802.11 frames**. Every frame begins with a 2-byte
**Frame Control** field whose bits identify the frame's **type** and **subtype**:

- **Management frames** (type 0) — includes **beacons** (subtype 8), which an
  access point (AP) broadcasts ~10 times per second to advertise its existence.
  A beacon contains the network name (**SSID**).
- **Control frames** (type 1) — low-level acknowledgements, etc.
- **Data frames** (type 2) — carry actual payloads, **including the EAPOL frames
  of the WPA2 handshake**.

After the Frame Control field come duration, three (sometimes four) **MAC
addresses** (receiver, transmitter, and BSSID — the AP's MAC), a sequence number,
and an optional 2-byte **QoS Control** field for "QoS data" subframes. A data
frame then carries an **LLC/SNAP** header (`AA AA 03 00 00 00`) followed by a
2-byte **EtherType**. When that EtherType is **`0x888E`**, the payload is
**EAPOL** — the handshake we are hunting for.

Normally a Wi-Fi chip only hands software the frames addressed to it. In
**promiscuous (monitor) mode**, the ESP32 hands us *every* frame it hears,
letting us observe the handshake between an AP and another device. This is the
single capability that makes the ESP32 useful here, and it is why the attack
cannot be done from an ordinary laptop Wi-Fi card on Windows without special
drivers.

### 3.2 WPA2-PSK: from password to keys

WPA2 in "Personal" / Pre-Shared Key (PSK) mode does **not** send your password
over the air, and does not use it directly. Instead:

1. The passphrase (8–63 characters) is stretched into a **256-bit Pairwise Master
   Key (PMK)** using **PBKDF2-HMAC-SHA1**:

   ```
   PMK = PBKDF2(HMAC-SHA1, passphrase, SSID, 4096, 256 bits)
   ```

   - **PBKDF2** (Password-Based Key Derivation Function 2) deliberately repeats a
     hash **4096 times**. This "key stretching" means every single password guess
     costs thousands of SHA-1 operations — a built-in speed bump against brute
     force.
   - The **SSID is used as the salt**. This is why the network name matters to the
     attack and why hashcat needs it.

2. During a connection, the PMK plus two random numbers and the two MAC addresses
   are combined into a per-session **Pairwise Transient Key (PTK)**. The first 16
   bytes of the PTK are the **Key Confirmation Key (KCK)**, used to sign handshake
   messages.

The crucial consequence: **if you can guess the passphrase, you can recompute the
PMK, then the PTK, then check whether your guess produces the correct
signature.** That is exactly what a cracker does.

### 3.3 The four-way handshake

When a client (station, "STA") joins a WPA2 network, the AP and client exchange
four EAPOL-Key messages to prove they both know the PMK and to establish session
keys:

| Msg | Direction | Carries | Key fact |
|-----|-----------|---------|----------|
| **M1** | AP → client | **ANonce** (AP's random number) | no signature yet |
| **M2** | client → AP | **SNonce** (client's random number) + **MIC** | first signed message |
| **M3** | AP → client | group key + **MIC** | confirms AP |
| **M4** | client → AP | acknowledgement + **MIC** | confirms client |

- A **nonce** is a large random "number used once."
- The **MIC** (Message Integrity Code) is a signature computed over the EAPOL
  message using the KCK (derived from the PMK). It is the value an attacker tries
  to reproduce.

Once an attacker has captured **M1 (for the ANonce)** and **M2 (for the SNonce and
the MIC)**, together with the two MAC addresses and the SSID, they have everything
needed to test password guesses. That combination is a complete, "crackable"
handshake.

### 3.4 Why the handshake enables an *offline* attack

This is the key insight. The handshake contains:

- the two nonces (ANonce, SNonce),
- the AP and client MAC addresses,
- the **MIC** over message M2,
- (via the beacon) the SSID.

An attacker takes a candidate password and computes:

```
PMK  = PBKDF2(HMAC-SHA1, guess, SSID, 4096, 256)
PTK  = PRF(PMK, "Pairwise key expansion", MACs + nonces)      # KCK = first 16 bytes
MIC' = HMAC(KCK, EAPOL-frame-from-M2)                          # recomputed signature
```

If `MIC'` equals the captured MIC, the guess is the password. Because all of this
runs on the attacker's own machine against the saved capture, there is **no need
to talk to the network again** — no rate limiting, no lockouts, nothing to slow it
down except the attacker's own compute. The handshake **never contains the
password itself**; it only contains a one-way signature *derived* from it, which
is why capturing it is not the same as "getting the password."

---

## 4. Feasibility analysis: why on-device brute force fails

### 4.1 The cost of one guess

Every guess requires one PBKDF2 derivation = 4096 iterations of HMAC-SHA1 (and,
for a 256-bit output, two SHA-1 streams per iteration). This is cheap once, but
devastating in bulk — which is the entire point of key stretching.

The accompanying benchmark firmware (`firmware/WPA2_Benchmark`) computes real
PBKDF2-HMAC-SHA1 derivations on the ESP32 using the chip's built-in mbedTLS
library and reports the measured rate. An ESP32 at 240 MHz performs on the order
of **tens of guesses per second** — a tiny fraction of what a GPU does.

### 4.2 The size of the problem

The number of possible passwords ("keyspace") grows exponentially with length and
alphabet size. For a password of length *L* from an alphabet of *N* symbols, the
count is *Nᴸ*:

| Password | Combinations | Time @ ~30 guesses/s (ESP32) |
|---|---|---|
| 8 chars, lowercase (26) | 2.1 × 10¹¹ | ~220 years |
| 8 chars, alphanumeric (62) | 2.2 × 10¹³ | ~23,000 years |
| 8 chars, full printable (95) | 6.6 × 10¹⁵ | ~7 million years |
| 10 chars, full printable (95) | 6.0 × 10¹⁹ | ~60 billion years |

Even moving to a high-end GPU doing ~10⁶ WPA2 guesses/s only reduces the
8-char-printable case to ~200 years. **Blindly trying every combination is not a
viable attack against any non-trivial password**, on any hardware, which is
precisely why WPA2 is considered secure *when the password is strong*.

### 4.3 Why the "store millions of passwords" idea also fails on the ESP32

- A standard cracking wordlist (`rockyou.txt`) holds **~14.3 million** passwords
  and is **~133 MB**. A typical ESP32 has ~4 MB of flash — two orders of
  magnitude too small, and compression cannot close that gap.
- Even with an SD card, testing a wordlist still requires a **captured handshake**
  to test against. You cannot skip straight to "trying passwords."

The conclusion is that the ESP32's value is **not** computation. It is the radio.

---

## 5. System architecture

The design assigns each device the job it is good at:

```
  ┌─────────────┐   serial    ┌──────────────────────────────────────────┐
  │   ESP32     │  (USB)      │                Laptop                      │
  │  2.4 GHz    │ ──────────▶ │  Python converter   →   hashcat (GPU)      │
  │  sniffer    │  FRAME:hex  │  frames → .hc22000      dictionary attack  │
  └─────────────┘             └──────────────────────────────────────────┘
     Stage 1                       Stage 2                 Stage 3
   capture handshake           build hash file         crack the hash
```

- The **ESP32** has a 2.4 GHz radio that supports promiscuous mode; the laptop's
  internal Wi-Fi typically cannot do this on Windows. So the ESP32 captures.
- The **laptop GPU** can perform hundreds of thousands of PBKDF2 derivations per
  second — thousands of times faster than the ESP32. So the laptop cracks.

Neither half can do the other's job efficiently, which is exactly why the split
is the standard real-world methodology.

---

## 6. Hardware and software used

| Component | Detail (as used in this project) |
|---|---|
| Microcontroller | ESP32-D0WD-V3 (rev v3.1), dual-core 240 MHz, 2.4 GHz Wi-Fi |
| ESP32 Arduino core | esp32 **3.3.12** (provides mbedTLS, `esp_wifi` promiscuous API) |
| IDE / builder | Arduino IDE **2.3.11** and its bundled `arduino-cli` |
| Flash tool | esptool **5.3.1** |
| Converter runtime | Python **3.13** (standard library only — `sys`) |
| Cracker | hashcat **6.2.6**, OpenCL backend |
| GPU | NVIDIA **RTX A1000** 6 GB Laptop GPU (CUDA 13.2 runtime, run via OpenCL) |
| Wordlist | `rockyou.txt` — 133.4 MB, **14,344,384** candidates |

> On this machine hashcat could not load the CUDA runtime-compilation library and
> fell back to the **OpenCL** backend. This is fully functional (only marginally
> slower than native CUDA) and required no additional drivers.

---

## 7. Methodology and code walkthrough

### 7.1 Stage 0 — Benchmark (`firmware/WPA2_Benchmark`)

The sketch calls `mbedtls_pkcs5_pbkdf2_hmac_ext()` — the ESP32's own
implementation of the exact WPA2 key-derivation function — in a timed loop, then
prints the measured rate and the time-to-exhaust table from §4.2. It attacks
nothing; it simply quantifies the chip's cracking speed to prove infeasibility
with real on-device numbers.

### 7.2 Stage 1 — Capture (`firmware/WPA2_Capture`)

The sketch has two modes selected by `TARGET_SSID`:

1. **Scan mode** (`TARGET_SSID` empty): `WiFi.scanNetworks()` lists every nearby
   network with its channel, signal strength, BSSID and SSID. This is how the
   operator finds the target's channel.
2. **Capture mode** (`TARGET_SSID` set): the sketch finds the target in the scan,
   records its channel and BSSID, then enters promiscuous mode **locked to that
   channel** (`esp_wifi_set_channel`). A receive callback (`sniffer`) inspects
   every frame:
   - If it is a **beacon** from the target BSSID, one copy is dumped (this
     supplies the SSID to hashcat).
   - If it is a **data frame** carrying **EAPOL** (`0x888E`) **and its BSSID
     matches the target**, it is dumped. The BSSID check is the scope guard: the
     AP's MAC is address 1 for client→AP frames and address 2 for AP→client
     frames, and frames matching neither are ignored. Frames are emitted over
     serial as `FRAME:<hex>` lines.

Two practical lessons were learned here and are worth recording:

- **Channel/band matters.** The ESP32 is 2.4 GHz only. The first capture attempts
  returned nothing because the handshake never occurred on a band/channel the
  chip was listening to. A handshake is only produced when a client **(re)connects**,
  and only visible if that connection happens on the locked 2.4 GHz channel.
- **A client must join.** On a network whose AP is a phone hotspot, toggling the
  AP itself produces no handshake; a **separate client device** must connect to
  the hotspot to generate the four-way exchange. Once an authorized client
  reconnected, the handshake (M1–M3, plus the beacon) was captured immediately.

### 7.3 Stage 2 — Convert (`tools/wpa_to_hc22000.py`)

hashcat's mode **22000** expects a specific one-line format:

```
WPA*02*<MIC>*<AP-MAC>*<client-MAC>*<SSID-hex>*<ANonce>*<EAPOL-from-M2>*<messagepair>
```

The converter, using only the Python standard library:

1. Reads the saved frames.
2. Parses each 802.11 header (accounting for the optional QoS field) and locates
   the EAPOL-Key payload after the LLC/SNAP header.
3. Parses the EAPOL-Key fields (key-info flags, nonce, MIC, key-data length).
4. Identifies **M1** (has the "Ack" flag, no MIC → carries the ANonce) and **M2**
   (has a MIC, no Ack → carries the SNonce and the signature).
5. **Zeroes the 16-byte MIC field inside the M2 EAPOL blob** — because hashcat
   recomputes the MIC over that blob and compares it to the real MIC supplied
   separately.
6. Emits the `WPA*02*...` line.

Doing this in-house (rather than with `hcxtools`) removed an external dependency
and makes the hash format completely transparent — every field can be traced back
to a byte in the capture. See the Appendix for the field-by-field layout of an
EAPOL-Key frame.

### 7.4 Stage 3 — Crack (hashcat)

With the hash file built, the attack is a single command:

```bash
hashcat -m 22000 -w 3 out.hc22000 rockyou.txt
```

- `-m 22000` selects the WPA-PBKDF2-PMKID+EAPOL mode.
- `-w 3` sets a high workload profile for throughput.
- hashcat derives the PMK/PTK for each candidate, recomputes the MIC, and compares
  it to the captured MIC. A match prints the password.

---

## 8. Results

Against the author's own test network, configured with a **weak 9-digit,
all-numeric password** (value redacted):

| Metric | Value |
|---|---|
| Handshake captured by ESP32 | Beacon + M1 + M2 + M3 ✓ |
| Cracking hardware | NVIDIA RTX A1000 (OpenCL) |
| hashcat speed | **~140.8 kH/s** (≈140,800 guesses/second) |
| Wordlist | rockyou.txt (14,344,384 candidates) |
| Candidate found at | ~92 % through the list |
| **Total crack time** | **~61 seconds** |
| Result | Password recovered ✓ (redacted) |

The password was recovered quickly for two compounding reasons: it was **purely
numeric** (only 10 symbols per position) and it was a **common value present in
rockyou**, so the dictionary attack found it long before any exhaustive search
would have been needed.

---

## 9. Analysis and discussion

The two results together tell the whole story:

- **Stage 0** proved that *trying every possibility* is impossible — even the
  smallest realistic keyspace needs longer than a human lifetime on the ESP32,
  and centuries on a GPU.
- **Stage 3** showed that you almost never need to. Real passwords are rarely
  random; they are words, names, dates, and short number strings. A **dictionary
  attack** exploits this directly, and a weak password falls in seconds.

The decisive variable is therefore **password entropy**, not the strength of the
AES/CCMP encryption or the PBKDF2 function, both of which did their job perfectly.
WPA2 was not "broken"; a weak secret was guessed.

A useful way to see this: the same pipeline, pointed at a long random passphrase,
produces **no result at all**. hashcat exhausts rockyou, finds nothing, and the
brute-force mathematics of §4.2 takes over — making the password effectively
unrecoverable. The attacker's success or failure is decided entirely by the
password the defender chose.

---

## 10. Mitigations (defensive takeaways)

1. **Use a long passphrase** — 12+ characters, ideally a 4+ word passphrase such
   as `correct-horse-battery-staple`. Length defeats both dictionaries and brute
   force.
2. **Avoid predictable content** — no names, phone numbers, dates, or plain number
   strings; these are exactly what wordlists and masks target first.
3. **Prefer WPA3 where available.** WPA3-SAE (the "Dragonfly" handshake) is
   resistant to this offline attack: a captured exchange cannot be used to test
   guesses offline.
4. **Treat a captured handshake as a password exposure.** Once captured, it can be
   attacked indefinitely with no further contact; your only defence is a password
   strong enough to survive unlimited offline guessing.

---

## 11. Reproduction

1. Flash `firmware/WPA2_Benchmark`, read the serial output → record the chip's
   guess rate and the time-to-exhaust table.
2. Flash `firmware/WPA2_Capture` with `TARGET_SSID` empty → note your network's
   channel. Set `TARGET_SSID`, reflash, and have an authorized client connect.
3. Save the `FRAME:` lines to `captures/handshake.hex`.
4. `python tools/wpa_to_hc22000.py captures/handshake.hex "YourSSID" captures/out.hc22000`
5. `hashcat -m 22000 captures/out.hc22000 rockyou.txt`

(Steps 3–5 run on a computer; only steps 1–2 use the ESP32.)

---

## 12. Limitations and future work

- **2.4 GHz only.** The ESP32 cannot observe 5 GHz associations; a 5 GHz-capable
  adapter would be needed for those.
- **Passive capture only.** This project deliberately omits deauthentication, so
  capture depends on a client naturally (re)connecting.
- **Dictionary + masks.** Beyond `rockyou`, hashcat supports rule-based mutations
  and mask attacks (e.g. "all 8-digit numbers") that extend coverage
  intelligently without resorting to blind brute force.
- **PMKID attack.** Some APs leak a PMKID in a single frame, enabling a
  clientless capture; this was out of scope here.

---

## 13. Conclusion

The ESP32 cannot brute-force a WPA2 password — the key-stretching in WPA2 makes
exhaustive search astronomically slow, as the on-device benchmark confirms. But
the ESP32 is an excellent **handshake capture device**, and when paired with a GPU
running a dictionary attack, a **weak** password is recovered in about a minute.
The experiment's real lesson is defensive: **WPA2's security is only as strong as
the password behind it.** Choose a long, unpredictable passphrase, and the same
tools that cracked a 9-digit number in 61 seconds will run forever and find
nothing.

---

## Appendix A — EAPOL-Key frame layout

Within a data frame, after the LLC/SNAP header and EtherType `0x888E`:

| Offset (bytes) | Field | Size |
|---|---|---|
| 0 | EAPOL version | 1 |
| 1 | EAPOL type (3 = Key) | 1 |
| 2–3 | Body length | 2 |
| 4 | Descriptor type | 1 |
| 5–6 | **Key Information** (flags: MIC, Ack, Install, …) | 2 |
| 7–8 | Key length | 2 |
| 9–16 | Replay counter | 8 |
| 17–48 | **Key Nonce** (ANonce or SNonce) | 32 |
| 49–64 | Key IV | 16 |
| 65–72 | Key RSC | 8 |
| 73–80 | Key ID | 8 |
| 81–96 | **Key MIC** | 16 |
| 97–98 | Key Data length | 2 |
| 99… | Key Data | variable |

The converter reads the **Key Information** flags to classify M1 vs M2, extracts
the **Key Nonce** and **Key MIC**, and zeroes bytes 81–96 before handing the blob
to hashcat.

## Appendix B — Glossary

- **AP** — Access Point (the router/hotspot).
- **STA** — Station (a client device).
- **SSID** — the network name; also the PBKDF2 salt.
- **BSSID** — the AP's MAC address.
- **PSK** — Pre-Shared Key (the Wi-Fi password).
- **PMK** — Pairwise Master Key, derived from the PSK.
- **PTK / KCK** — Pairwise Transient Key / its first 16 bytes, used to sign.
- **Nonce** — a one-time random number (ANonce from AP, SNonce from client).
- **MIC** — Message Integrity Code; the handshake signature.
- **EAPOL** — Extensible Authentication Protocol over LAN; carries the handshake.
- **PBKDF2** — the key-stretching function that makes each guess expensive.
- **Promiscuous mode** — a radio mode that receives all frames, not just one's own.
