// Step 9 metrics: pio run -e bench -t upload -t monitor
// Times one full packet (CTR over 8 bytes + CMAC over 22 bytes) with Speck128/128 and with
// mbedTLS AES-128 (ESP32 hardware accelerator), using the identical CTR+CMAC construction.
#include <Arduino.h>
#include "mbedtls/aes.h"
#include "speck.h"
#include "packet.h"

const int RUNS = 2000;
volatile uint8_t sink;

struct AesBlock {
  mutable mbedtls_aes_context ctx;
  void setKey(const uint8_t k[16]) { mbedtls_aes_init(&ctx); mbedtls_aes_setkey_enc(&ctx, k, 128); }
  void enc(const uint8_t in[16], uint8_t out[16]) const { mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out); }
};

// Same algorithm as speckCmac / speckCtr / buildPacket, generic over the block cipher.
template <class C>
static void cmacT(const C& c, const uint8_t* m, size_t len, uint8_t out[16]) {
  uint8_t K1[16] = {0}, K2[16], X[16] = {0}, last[16] = {0};
  c.enc(K1, K1); dbl(K1);
  memcpy(K2, K1, 16); dbl(K2);
  size_t n = (len + 15) / 16; if (n == 0) n = 1;
  bool complete = len > 0 && len % 16 == 0;
  for (size_t i = 0; i + 1 < n; i++) {
    for (int j = 0; j < 16; j++) X[j] ^= m[i * 16 + j];
    c.enc(X, X);
  }
  size_t rem = len - (n - 1) * 16;
  if (rem) memcpy(last, m + (n - 1) * 16, rem);
  if (complete) { for (int j = 0; j < 16; j++) last[j] ^= K1[j]; }
  else { last[rem] = 0x80; for (int j = 0; j < 16; j++) last[j] ^= K2[j]; }
  for (int j = 0; j < 16; j++) X[j] ^= last[j];
  c.enc(X, out);
}

template <class C>
static void packetT(uint8_t* p, const C& encC, const C& macC, uint64_t ctr) {
  p[0] = 1;
  for (int i = 0; i < 4; i++) p[1 + i] = 1 >> (24 - 8 * i);
  p[5] = 1;
  for (int i = 0; i < 8; i++) p[6 + i] = ctr >> (56 - 8 * i);
  uint8_t pt[8] = {0x65, 0x53, 0xf1, 0x00, 0x11, 0xab, 0x09, 0x06};
  uint8_t cb[16] = {0, 0, 0, 1}, ks[16];
  for (int i = 0; i < 8; i++) cb[4 + i] = ctr >> (56 - 8 * i);
  encC.enc(cb, ks);
  for (int j = 0; j < 8; j++) p[14 + j] = pt[j] ^ ks[j];
  uint8_t tag[16];
  cmacT(macC, p, 22, tag);
  memcpy(p + 22, tag, 8);
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  const uint8_t master[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
  uint8_t kEnc[16], kMac[16], pkt[PACKET_LEN];
  Serial.printf("\nCPU %lu MHz, %d runs each\n", (unsigned long)getCpuFrequencyMhz(), RUNS);

  uint32_t t0 = micros();
  for (int i = 0; i < RUNS; i++) { speckDeriveKeys(master, kEnc, kMac); sink ^= kEnc[0]; }
  Serial.printf("Speck key derivation (2 CMACs):        %8.2f us\n", (micros() - t0) / (double)RUNS);

  Speck sE, sM; sE.setKey(kEnc); sM.setKey(kMac);
  t0 = micros();
  for (int i = 0; i < RUNS; i++) { Speck k; k.setKey(kEnc); sink ^= (uint8_t)k.rk[31]; }
  Serial.printf("Speck key schedule:                    %8.2f us\n", (micros() - t0) / (double)RUNS);

  uint8_t blk[16] = {0};
  t0 = micros();
  for (int i = 0; i < RUNS; i++) { sE.enc(blk, blk); }
  sink ^= blk[0];
  Serial.printf("Speck one block:                       %8.2f us\n", (micros() - t0) / (double)RUNS);

  t0 = micros();
  for (int i = 0; i < RUNS; i++) { buildPacket(pkt, sE, sM, 1, 1, 1700000000UL, 4523, 2310, i + 1); sink ^= pkt[29]; }
  Serial.printf("Speck encrypt+MAC per message:         %8.2f us\n", (micros() - t0) / (double)RUNS);

  t0 = micros();
  for (int i = 0; i < RUNS; i++) { packetT(pkt, sE, sM, i + 1); sink ^= pkt[29]; }
  Serial.printf("Speck encrypt+MAC (generic template):  %8.2f us\n", (micros() - t0) / (double)RUNS);

  AesBlock aE, aM; aE.setKey(kEnc); aM.setKey(kMac);
  t0 = micros();
  for (int i = 0; i < RUNS; i++) { aE.enc(blk, blk); }
  sink ^= blk[0];
  Serial.printf("AES-128 (mbedTLS/HW) one block:        %8.2f us\n", (micros() - t0) / (double)RUNS);

  t0 = micros();
  for (int i = 0; i < RUNS; i++) { packetT(pkt, aE, aM, i + 1); sink ^= pkt[29]; }
  Serial.printf("AES-128 encrypt+MAC per message:       %8.2f us\n", (micros() - t0) / (double)RUNS);

  const char* plainJson =
      "{\"device_id\":\"00000000-0000-0000-0000-000000000000\",\"ts\":1700000000,\"humidity\":45.23,\"temperature\":23.10}";
  const char* encJson =
      "{\"device_id\":\"00000000-0000-0000-0000-000000000000\",\"counter\":1,\"key_version\":1,\"payload\":\"0123456789012345678901234567890123456789\"}";
  Serial.printf("\nPacket: %u bytes raw, %u characters base64\n", (unsigned)PACKET_LEN, (unsigned)(4 * ((PACKET_LEN + 2) / 3)));
  Serial.printf("Plaintext JSON row: %u bytes, encrypted JSON row: %u bytes\n",
                (unsigned)strlen(plainJson), (unsigned)strlen(encJson));
  Serial.printf("Free heap: %lu bytes\n", (unsigned long)ESP.getFreeHeap());
}

void loop() { delay(1000); }
