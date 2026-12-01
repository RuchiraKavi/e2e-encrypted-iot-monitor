#pragma once
#include <stdint.h>
#include <string.h>
#include "speck.h"

// Packet (30 bytes): ver(1) | device_no(4) | key_ver(1) | counter(8) | ciphertext(8) | tag(8)
// Plaintext (8 bytes): timestamp(4) | humidity x100 (int16) | temperature x100 (int16), big-endian.
// The tag is Speck-CMAC over the first 22 bytes, truncated to 8 bytes.
const uint8_t PACKET_VERSION = 1;
const size_t PACKET_LEN = 30;

inline size_t buildPacket(uint8_t* p, const Speck& encC, const Speck& macC,
                          uint32_t deviceNo, uint8_t keyVer,
                          uint32_t ts, int16_t hum, int16_t tmp, uint64_t ctr) {
  p[0] = PACKET_VERSION;
  for (int i = 0; i < 4; i++) p[1 + i] = deviceNo >> (24 - 8 * i);
  p[5] = keyVer;
  for (int i = 0; i < 8; i++) p[6 + i] = ctr >> (56 - 8 * i);
  uint8_t pt[8] = { (uint8_t)(ts >> 24), (uint8_t)(ts >> 16), (uint8_t)(ts >> 8), (uint8_t)ts,
                    (uint8_t)((uint16_t)hum >> 8), (uint8_t)hum,
                    (uint8_t)((uint16_t)tmp >> 8), (uint8_t)tmp };
  speckCtr(encC, deviceNo, ctr, pt, p + 14, 8);
  uint8_t tag[16];
  speckCmac(macC, p, 22, tag);
  memcpy(p + 22, tag, 8);
  return PACKET_LEN;
}
