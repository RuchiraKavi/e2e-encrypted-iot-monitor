#pragma once
#include <stdint.h>
#include <string.h>

static inline uint64_t ror64(uint64_t x, int r) { return (x >> r) | (x << (64 - r)); }
static inline uint64_t rol64(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }

struct Speck {
  uint64_t rk[32];
  void setKey(const uint8_t key[16]) {
    uint64_t c, d;                       // c = k0, d = l0
    memcpy(&c, key, 8); memcpy(&d, key + 8, 8);   // ESP32 is little-endian
    for (uint64_t i = 0; i < 32; i++) {
      rk[i] = c;
      d = (ror64(d, 8) + c) ^ i;
      c = rol64(c, 3) ^ d;
    }
  }
  void enc(const uint8_t in[16], uint8_t out[16]) const {
    uint64_t y, x;
    memcpy(&y, in, 8); memcpy(&x, in + 8, 8);
    for (int i = 0; i < 32; i++) {
      x = (ror64(x, 8) + y) ^ rk[i];
      y = rol64(y, 3) ^ x;
    }
    memcpy(out, &y, 8); memcpy(out + 8, &x, 8);
  }
};

static void dbl(uint8_t b[16]) {
  uint8_t carry = b[0] >> 7;
  for (int i = 0; i < 15; i++) b[i] = (b[i] << 1) | (b[i + 1] >> 7);
  b[15] = (b[15] << 1) ^ (carry ? 0x87 : 0);
}

inline void speckCmac(const Speck& c, const uint8_t* m, size_t len, uint8_t out[16]) {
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

inline void speckCtr(const Speck& c, uint32_t dev, uint64_t ctr,
                     const uint8_t* in, uint8_t* out, size_t len) {
  for (size_t b = 0; b * 16 < len; b++) {
    uint8_t cb[16], ks[16];
    for (int i = 0; i < 4; i++) cb[i] = dev >> (24 - 8 * i);
    for (int i = 0; i < 8; i++) cb[4 + i] = ctr >> (56 - 8 * i);
    for (int i = 0; i < 4; i++) cb[12 + i] = (uint32_t)b >> (24 - 8 * i);
    c.enc(cb, ks);
    for (size_t j = 0; j < 16 && b * 16 + j < len; j++) out[b * 16 + j] = in[b * 16 + j] ^ ks[j];
  }
}

// K_enc = CMAC(master, 0x01 "ENC"), K_mac = CMAC(master, 0x02 "MAC"), each a 16-byte Speck key.
inline void speckDeriveKeys(const uint8_t master[16], uint8_t kEnc[16], uint8_t kMac[16]) {
  Speck m; m.setKey(master);
  const uint8_t a[4] = {0x01, 'E', 'N', 'C'}, b[4] = {0x02, 'M', 'A', 'C'};
  speckCmac(m, a, 4, kEnc);
  speckCmac(m, b, 4, kMac);
}
