/*
 * WPA2-PSK Brute-Force Feasibility Benchmark  (ESP32)
 * ---------------------------------------------------
 * This sketch does NOT attack any network and never touches the air.
 * It measures how fast THIS ESP32 can compute the WPA2 key-derivation
 * function - PBKDF2-HMAC-SHA1 with 4096 iterations, exactly what
 * WPA2-PSK uses to turn a passphrase into the 256-bit PMK - and then
 * prints how long a brute force would take at that measured speed.
 *
 * Purpose: honestly evaluate the "brute force my WPA2 Wi-Fi on an
 * ESP32" idea with real numbers instead of a guess.
 */

#include <Arduino.h>
#include "mbedtls/pkcs5.h"
#include "mbedtls/md.h"
#include <math.h>
#include <string.h>

// WPA2 derives the PMK as:
//   PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 256 bits)
// The SSID is used as the salt. Change this to your own network name so
// the derivation matches what your router actually computes.
static const char*        SSID_SALT = "MyHomeNetwork";
static const unsigned int ITER      = 4096;   // fixed by the WPA2 standard
static const int          PMK_LEN   = 32;     // 256-bit PMK

// One WPA2 passphrase "guess" costs exactly one PBKDF2 derivation.
bool derivePMK(const char* passphrase, uint8_t* out) {
  int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
      MBEDTLS_MD_SHA1,
      (const unsigned char*)passphrase, strlen(passphrase),
      (const unsigned char*)SSID_SALT,  strlen(SSID_SALT),
      ITER, PMK_LEN, out);
  return rc == 0;
}

void printEstimate(const char* label, double keyspace, double rate) {
  double seconds = keyspace / rate;
  double years   = seconds / (60.0 * 60.0 * 24.0 * 365.0);
  Serial.printf("  %-28s %9.2e guesses  ->  %9.2e years\n",
                label, keyspace, years);
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== WPA2-PSK Brute-Force Feasibility Benchmark ===");
  Serial.printf("CPU: %d MHz   KDF: PBKDF2-HMAC-SHA1, %u iterations\n",
                getCpuFrequencyMhz(), ITER);

  uint8_t pmk[PMK_LEN];
  const int N = 200;            // how many passphrases to time
  char candidate[24];

  uint32_t t0 = millis();
  int ok = 0;
  for (int i = 0; i < N; i++) {
    snprintf(candidate, sizeof(candidate), "guess%08d", i);
    if (derivePMK(candidate, pmk)) ok++;
  }
  uint32_t t1 = millis();

  double elapsed = (t1 - t0) / 1000.0;
  double rate    = N / elapsed; // passphrases tested per second

  Serial.printf("\nTested %d passphrases in %.2f s  ->  %.1f guesses/second\n",
                ok, elapsed, rate);

  Serial.println("\nTime to exhaust the ENTIRE keyspace at this measured rate:");
  printEstimate("8 chars, lowercase (26)",  pow(26, 8),  rate);
  printEstimate("8 chars, alphanumeric (62)", pow(62, 8), rate);
  printEstimate("8 chars, printable (95)",  pow(95, 8),  rate);
  printEstimate("10 chars, printable (95)", pow(95, 10), rate);

  Serial.println("\nConclusion: WPA2's 4096-iteration PBKDF2 is a deliberate");
  Serial.println("speed bump. Even the smallest 8-char space takes far longer");
  Serial.println("than a human lifetime on this chip. That is WHY WPA2 is hard");
  Serial.println("to brute force - and why real audits capture a handshake and");
  Serial.println("run a targeted wordlist on a GPU, against a network they own.");
}

void loop() {}
