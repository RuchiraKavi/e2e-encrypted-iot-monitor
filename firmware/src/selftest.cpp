// On-device crypto check: pio run -e selftest -t upload -t monitor
// Expected values were produced by host_vectors.cpp and checked against the Dart tests in core/.
#include <Arduino.h>
#include "speck.h"
#include "packet.h"

static int failures = 0;

static void parseHex(const char* s, uint8_t* out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    char b[3] = {s[2 * i], s[2 * i + 1], 0};
    out[i] = (uint8_t)strtoul(b, nullptr, 16);
  }
}

static void check(const char* name, const uint8_t* got, const char* expHex, size_t n) {
  uint8_t exp[32];
  parseHex(expHex, exp, n);
  bool ok = memcmp(got, exp, n) == 0;
  if (!ok) failures++;
  Serial.printf("%s %-12s ", ok ? "PASS" : "FAIL", name);
  for (size_t i = 0; i < n; i++) Serial.printf("%02x", got[i]);
  Serial.println();
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\nSpeck128/128 CTR+CMAC self-test");

  uint8_t key[16], pt[16], out[16];
  parseHex("000102030405060708090a0b0c0d0e0f", key, 16);
  parseHex("206d616465206974206571756976616c", pt, 16);
  Speck s; s.setKey(key);
  s.enc(pt, out);
  check("paper", out, "180d575cdffe60786532787951985da6", 16);

  uint8_t msg[40];
  for (int i = 0; i < 40; i++) msg[i] = (uint8_t)i;
  const struct { size_t len; const char* tag; } cm[] = {
    {0,  "6905cb050f77da189bfb9b982491e022"},
    {4,  "1d04be4084b5b9eb396fdf0ee3d390de"},
    {15, "3a28c46abd6d27ee644c0fc7921268b8"},
    {16, "ff1f06a7bc61f8218ecb5637fc5fdb9c"},
    {22, "15b93a04202e23daafa082adc74b423d"},
    {32, "9694e98ed18bd28d85c4ba0489e08cf5"},
    {40, "2d820fbeff03241648f2db992ea066ee"},
  };
  for (const auto& c : cm) {
    char name[16];
    snprintf(name, sizeof(name), "cmac_%u", (unsigned)c.len);
    speckCmac(s, msg, c.len, out);
    check(name, out, c.tag, 16);
  }

  uint8_t kEnc[16], kMac[16];
  speckDeriveKeys(key, kEnc, kMac);
  check("k_enc", kEnc, "39c0b7a67563020b59441c5d3ff4406c", 16);
  check("k_mac", kMac, "b7076ca470bc7ef735be5c29543c3d50", 16);

  const struct {
    const char* name; const char* master; uint32_t dev; uint8_t kv; uint64_t ctr;
    uint32_t ts; int16_t hum; int16_t tmp; const char* pkt;
  } pv[] = {
    {"pkt1", "000102030405060708090a0b0c0d0e0f", 1, 1, 1ULL, 1700000000UL, 4523, 2310,
     "0100000001010000000000000001843446d5a1f28a01877e7ea6cebb30f2"},
    {"pkt2", "000102030405060708090a0b0c0d0e0f", 1, 1, 101ULL, 1750000000UL, 10000, -1234,
     "01000000010100000000000000651848adeb8cf92c5e4693103f3cbc7920"},
    {"pkt3", "2b7e151628aed2a6abf7158809cf4f3c", 7, 3, 0x0123456789abcdefULL, 0xFFFFFFFFUL, 0, -4000,
     "0100000007030123456789abcdef8e414e46f1bbf9da93ca64da033888dd"},
    {"pkt4", "ffeeddccbbaa99887766554433221100", 0xA1B2C3D4UL, 255, 0x8000000000000001ULL, 1234567890UL, 3333, 8000,
     "01a1b2c3d4ff800000000000000120cdf90c57db174ffdd8bb3b2554d9ab"},
  };
  for (const auto& v : pv) {
    uint8_t m[16], e[16], a[16], pkt[PACKET_LEN];
    parseHex(v.master, m, 16);
    speckDeriveKeys(m, e, a);
    Speck encC, macC; encC.setKey(e); macC.setKey(a);
    buildPacket(pkt, encC, macC, v.dev, v.kv, v.ts, v.hum, v.tmp, v.ctr);
    check(v.name, pkt, v.pkt, PACKET_LEN);
  }

  Serial.println(failures ? "SELFTEST FAILED - do not continue" : "SELFTEST PASSED");
}

void loop() { delay(1000); }
