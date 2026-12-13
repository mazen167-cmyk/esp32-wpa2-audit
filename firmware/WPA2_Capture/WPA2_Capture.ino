/*
 * WPA2 Handshake Capture  (ESP32)  -  Stage 1 of the audit pipeline
 * -----------------------------------------------------------------
 * Use ONLY on a network you own or are explicitly authorized to test.
 * This sketch listens to the air and saves the WPA2 4-way handshake so a
 * computer can test password guesses against it offline. It does NOT
 * recover any password by itself, and it does NOT transmit or deauth.
 *
 * TWO MODES, chosen by TARGET_SSID below:
 *   - TARGET_SSID empty  -> SCAN ONLY: list nearby networks + channels.
 *   - TARGET_SSID set     -> lock to that network's channel and capture
 *                            its beacon + EAPOL handshake frames.
 *
 * Captured frames are printed over Serial as "FRAME:<hex>" lines, which
 * tools/wpa_to_hc22000.py turns into a hashcat .hc22000 file.
 */

#include <Arduino.h>
#include <WiFi.h>
#include "esp_wifi.h"

// ===================== CONFIG =====================
// Leave empty ("") to just scan and list networks.
// Put the name of the network you are authorized to test here to capture.
#define TARGET_SSID ""
// =================================================

static int     targetChannel = 0;
static uint8_t targetBSSID[6] = {0};
static bool    capturing      = false;
static bool    beaconDumped   = false;
static uint32_t eapolCount    = 0;

static void printMac(const uint8_t *m) {
  for (int i = 0; i < 6; i++) { Serial.printf("%02X", m[i]); if (i < 5) Serial.print(":"); }
}
static void dumpHex(const uint8_t *buf, int len) {
  for (int i = 0; i < len; i++) Serial.printf("%02X", buf[i]);
  Serial.println();
}

// Called for every frame the ESP32 hears while in promiscuous mode.
static void sniffer(void *buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;
  if (len < 24) return;

  uint8_t ftype    = (p[0] >> 2) & 0x3;   // 0=mgmt 1=ctrl 2=data
  uint8_t fsubtype = (p[0] >> 4) & 0xF;
  const uint8_t *addr3 = p + 16;          // usually the BSSID

  // --- 1) Grab ONE beacon from our target (gives the SSID for hashcat) ---
  if (ftype == 0 && fsubtype == 8 && !beaconDumped &&
      memcmp(addr3, targetBSSID, 6) == 0) {
    beaconDumped = true;
    Serial.println("[BEACON captured - SSID locked in]");
    Serial.print("FRAME:"); dumpHex(p, len);
  }

  // --- 2) Grab EAPOL handshake frames (the prize) ---
  if (ftype == 2) {                        // data frame
    int hdrlen = 24;
    if (fsubtype & 0x08) hdrlen += 2;      // QoS data has 2 extra bytes
    if (len < hdrlen + 8) return;
    const uint8_t *llc = p + hdrlen;       // LLC/SNAP header
    if (llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03) {
      uint16_t ethertype = (llc[6] << 8) | llc[7];
      if (ethertype == 0x888E) {           // 0x888E == EAPOL
        // SCOPE GUARD: only our target network. The AP's MAC (the BSSID)
        // is addr1 (STA->AP frames) or addr2 (AP->STA frames). If neither
        // matches the target, this handshake belongs to someone else -
        // ignore it completely.
        const uint8_t *a1 = p + 4;
        const uint8_t *a2 = p + 10;
        if (memcmp(a1, targetBSSID, 6) != 0 && memcmp(a2, targetBSSID, 6) != 0) return;
        eapolCount++;
        Serial.printf("[EAPOL #%u]  A1=", eapolCount); printMac(p + 4);
        Serial.print(" A2="); printMac(p + 10);
        Serial.print(" A3="); printMac(p + 16); Serial.println();
        Serial.print("FRAME:"); dumpHex(p, len);
      }
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== WPA2 Handshake Capture (Stage 1) ===");

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);

  // Scan so we can list networks and find the target's channel/BSSID.
  Serial.println("Scanning for networks...");
  int n = WiFi.scanNetworks();
  Serial.printf("Found %d networks:\n", n);
  Serial.println("  Ch  RSSI  BSSID              SSID");
  for (int i = 0; i < n; i++) {
    Serial.printf("  %2d  %4d  ", WiFi.channel(i), WiFi.RSSI(i));
    printMac(WiFi.BSSID(i));
    Serial.printf("  %s\n", WiFi.SSID(i).c_str());

    if (String(TARGET_SSID).length() > 0 && WiFi.SSID(i) == TARGET_SSID) {
      targetChannel = WiFi.channel(i);
      memcpy(targetBSSID, WiFi.BSSID(i), 6);
    }
  }

  if (String(TARGET_SSID).length() == 0) {
    Serial.println("\nSCAN-ONLY mode. Set TARGET_SSID to the network you are");
    Serial.println("authorized to test, then reflash to start capturing.");
    return;
  }
  if (targetChannel == 0) {
    Serial.printf("\nTarget '%s' not found in scan. Is it powered on / in range?\n", TARGET_SSID);
    return;
  }

  // Enter promiscuous capture, locked to the target's channel.
  Serial.printf("\nTarget '%s' on channel %d. Listening for the handshake...\n",
                TARGET_SSID, targetChannel);
  Serial.println(">> Have an authorized client (re)connect to trigger the handshake.\n");

  esp_wifi_set_promiscuous(false);
  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&sniffer);
  esp_wifi_set_channel(targetChannel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(true);
  capturing = true;
}

void loop() {
  if (capturing) {
    static uint32_t last = 0;
    if (millis() - last > 5000) {
      last = millis();
      Serial.printf("...listening (EAPOL frames so far: %u)\n", eapolCount);
    }
  }
  delay(50);
}
