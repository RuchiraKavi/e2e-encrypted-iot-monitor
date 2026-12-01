// Host-side (PC) test program: `pio run -e host_vectors` then `.pio\build\host_vectors\program.exe`
// Checks the Speck paper test vector, then prints CMAC, key-derivation and packet
// vectors that are pasted into core/test/speck_test.dart and src/selftest.cpp.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "speck.h"
#include "packet.h"

static void hex(const char* label, const uint8_t* b, size_t n) {
  printf("%-28s ", label);
  for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
  printf("\n");
}

static bool eq(const uint8_t* a, const uint8_t* b, size_t n) { return memcmp(a, b, n) == 0; }

int main() {
  int failures = 0;

  // ePrint 2013/404 appendix, Speck128/128.
  const uint8_t key[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
  const uint8_t pt[16]  = {0x20,0x6d,0x61,0x64,0x65,0x20,0x69,0x74,0x20,0x65,0x71,0x75,0x69,0x76,0x61,0x6c};
  const uint8_t exp[16] = {0x18,0x0d,0x57,0x5c,0xdf,0xfe,0x60,0x78,0x65,0x32,0x78,0x79,0x51,0x98,0x5d,0xa6};
  Speck s; s.setKey(key);
  uint8_t ct[16];
  s.enc(pt, ct);
  hex("speck_paper_ct", ct, 16);
  if (eq(ct, exp, 16)) printf("PASS speck paper test vector\n");
  else { printf("FAIL speck paper test vector\n"); failures++; }

  // CMAC with the master key 00..0f used directly as the Speck key.
  uint8_t msg[40];
  for (int i = 0; i < 40; i++) msg[i] = (uint8_t)i;
  const size_t lens[] = {0, 4, 15, 16, 22, 32, 40};
  for (size_t L : lens) {
    uint8_t tag[16]; char label[32];
    speckCmac(s, msg, L, tag);
    snprintf(label, sizeof label, "cmac_len_%u", (unsigned)L);
    hex(label, tag, 16);
  }

  uint8_t kEnc[16], kMac[16];
  speckDeriveKeys(key, kEnc, kMac);
  hex("kdf_k_enc", kEnc, 16);
  hex("kdf_k_mac", kMac, 16);

  struct Vec { const char* name; uint8_t master[16]; uint32_t dev; uint8_t kv; uint64_t ctr; uint32_t ts; int16_t hum; int16_t tmp; };
  const Vec vecs[] = {
    {"pkt1", {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, 1, 1, 1ULL, 1700000000UL, 4523, 2310},
    {"pkt2", {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, 1, 1, 101ULL, 1750000000UL, 10000, -1234},
    {"pkt3", {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c},
             7, 3, 0x0123456789abcdefULL, 0xFFFFFFFFUL, 0, -4000},
    {"pkt4", {0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00},
             0xA1B2C3D4UL, 255, 0x8000000000000001ULL, 1234567890UL, 3333, 8000},
  };
  for (const Vec& v : vecs) {
    uint8_t e[16], m[16], pkt[PACKET_LEN];
    speckDeriveKeys(v.master, e, m);
    Speck encC, macC; encC.setKey(e); macC.setKey(m);
    buildPacket(pkt, encC, macC, v.dev, v.kv, v.ts, v.hum, v.tmp, v.ctr);
    hex(v.name, pkt, PACKET_LEN);
  }

  printf(failures ? "SOME TESTS FAILED\n" : "ALL HOST CHECKS PASSED\n");
  return failures ? 1 : 0;
}
