import 'dart:typed_data';

int _ror(int x, int r) => (x >>> r) | (x << (64 - r));
int _rol(int x, int r) => (x << r) | (x >>> (64 - r));

class Speck128 {
  final List<int> _rk = List.filled(32, 0);
  Speck128(Uint8List key) {
    final bd = ByteData.sublistView(key);
    int c = bd.getUint64(0, Endian.little);
    int d = bd.getUint64(8, Endian.little);
    for (var i = 0; i < 32; i++) {
      _rk[i] = c;
      d = (_ror(d, 8) + c) ^ i;
      c = _rol(c, 3) ^ d;
    }
  }

  Uint8List enc(Uint8List block) {
    final bd = ByteData.sublistView(Uint8List.fromList(block));
    int y = bd.getUint64(0, Endian.little);
    int x = bd.getUint64(8, Endian.little);
    for (var i = 0; i < 32; i++) {
      x = (_ror(x, 8) + y) ^ _rk[i];
      y = _rol(y, 3) ^ x;
    }
    final out = ByteData(16)
      ..setUint64(0, y, Endian.little)
      ..setUint64(8, x, Endian.little);
    return out.buffer.asUint8List();
  }
}

Uint8List _dbl(Uint8List b) {
  final o = Uint8List(16);
  for (var i = 0; i < 15; i++) o[i] = ((b[i] << 1) | (b[i + 1] >> 7)) & 0xff;
  o[15] = ((b[15] << 1) & 0xff) ^ ((b[0] & 0x80) != 0 ? 0x87 : 0);
  return o;
}

Uint8List cmac(Speck128 c, Uint8List m) {
  final k1 = _dbl(c.enc(Uint8List(16)));
  final k2 = _dbl(k1);
  var n = (m.length + 15) ~/ 16;
  if (n == 0) n = 1;
  final complete = m.isNotEmpty && m.length % 16 == 0;
  var x = Uint8List(16);
  for (var i = 0; i < n - 1; i++) {
    for (var j = 0; j < 16; j++) x[j] ^= m[i * 16 + j];
    x = c.enc(x);
  }
  final rem = m.length - (n - 1) * 16;
  final last = Uint8List(16);
  if (rem > 0) last.setRange(0, rem, m, (n - 1) * 16);
  if (complete) {
    for (var j = 0; j < 16; j++) last[j] ^= k1[j];
  } else {
    last[rem] = 0x80;
    for (var j = 0; j < 16; j++) last[j] ^= k2[j];
  }
  for (var j = 0; j < 16; j++) x[j] ^= last[j];
  return c.enc(x);
}

Uint8List ctr(Speck128 c, int dev, int counter, Uint8List data) {
  final out = Uint8List(data.length);
  for (var b = 0; b * 16 < data.length; b++) {
    final cb = ByteData(16)
      ..setUint32(0, dev)
      ..setUint64(4, counter)
      ..setUint32(12, b);
    final ks = c.enc(cb.buffer.asUint8List());
    for (var j = 0; j < 16 && b * 16 + j < data.length; j++) {
      out[b * 16 + j] = data[b * 16 + j] ^ ks[j];
    }
  }
  return out;
}

/// Verify tag FIRST, then decrypt. Returns null if the tag is invalid.
({int ts, double hum, double temp, int counter})? openPacket(
    Uint8List pkt, Speck128 encC, Speck128 macC) {
  if (pkt.length != 30) return null;
  final tag = cmac(macC, pkt.sublist(0, 22)).sublist(0, 8);
  var diff = 0;
  for (var i = 0; i < 8; i++) diff |= tag[i] ^ pkt[22 + i];   // constant-time compare
  if (diff != 0) return null;
  final bd = ByteData.sublistView(pkt);
  final dev = bd.getUint32(1);
  final counter = bd.getUint64(6);
  final pt = ctr(encC, dev, counter, pkt.sublist(14, 22));
  final p = ByteData.sublistView(pt);
  return (ts: p.getUint32(0), hum: p.getInt16(4) / 100, temp: p.getInt16(6) / 100, counter: counter);
}

// ---------------------------------------------------------------------------
// Key derivation (matches speckDeriveKeys in firmware/src/speck.h)

/// K_enc = CMAC(master, 0x01 "ENC"), K_mac = CMAC(master, 0x02 "MAC").
({Uint8List kEnc, Uint8List kMac}) deriveKeyBytes(Uint8List master) {
  final m = Speck128(master);
  return (
    kEnc: cmac(m, Uint8List.fromList([0x01, 0x45, 0x4e, 0x43])),
    kMac: cmac(m, Uint8List.fromList([0x02, 0x4d, 0x41, 0x43])),
  );
}

({Speck128 enc, Speck128 mac}) deriveKeys(Uint8List master) {
  final k = deriveKeyBytes(master);
  return (enc: Speck128(k.kEnc), mac: Speck128(k.kMac));
}

// ---------------------------------------------------------------------------
// Packet header (bytes 0..13 are authenticated by the tag)

const packetVersion = 1;
const packetLength = 30;

typedef PacketHeader = ({int version, int deviceNo, int keyVersion, int counter});

PacketHeader? parseHeader(Uint8List pkt) {
  if (pkt.length != packetLength) return null;
  final bd = ByteData.sublistView(pkt);
  return (
    version: pkt[0],
    deviceNo: bd.getUint32(1),
    keyVersion: pkt[5],
    counter: bd.getUint64(6),
  );
}

/// Same layout as buildPacket in firmware/src/packet.h. Used by tests and the attack tools.
Uint8List sealPacket({
  required Speck128 encC,
  required Speck128 macC,
  required int deviceNo,
  required int keyVersion,
  required int counter,
  required int ts,
  required int hum100,
  required int temp100,
}) {
  final p = Uint8List(packetLength);
  ByteData.sublistView(p)
    ..setUint8(0, packetVersion)
    ..setUint32(1, deviceNo)
    ..setUint8(5, keyVersion)
    ..setUint64(6, counter);
  final pt = ByteData(8)
    ..setUint32(0, ts)
    ..setInt16(4, hum100)
    ..setInt16(6, temp100);
  p.setRange(14, 22, ctr(encC, deviceNo, counter, pt.buffer.asUint8List()));
  p.setRange(22, 30, cmac(macC, p.sublist(0, 22)).sublist(0, 8));
  return p;
}

// ---------------------------------------------------------------------------
// Hex helpers

String toHex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List fromHex(String s) {
  final h = s.replaceAll(RegExp(r'\s'), '');
  if (h.length.isOdd || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(h)) {
    throw FormatException('invalid hex string');
  }
  return Uint8List.fromList(
      [for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);
}
