import 'dart:typed_data';

import 'package:hummon_core/speck.dart';
import 'package:test/test.dart';

// Expected values come from the C++ code (firmware env host_vectors) and were also checked
// against an independent BigInt implementation whose CMAC passes the RFC 4493 AES vectors.
final master = fromHex('000102030405060708090a0b0c0d0e0f');

void main() {
  test('Speck128/128 paper test vector (ePrint 2013/404)', () {
    final c = Speck128(master);
    final ct = c.enc(fromHex('206d616465206974206571756976616c'));
    expect(toHex(ct), '180d575cdffe60786532787951985da6');
  });

  group('Speck-CMAC (key 00..0f, message 00 01 02 ...)', () {
    final c = Speck128(master);
    final msg = Uint8List.fromList(List.generate(40, (i) => i));
    const expected = {
      0: '6905cb050f77da189bfb9b982491e022', // empty message
      4: '1d04be4084b5b9eb396fdf0ee3d390de',
      15: '3a28c46abd6d27ee644c0fc7921268b8',
      16: 'ff1f06a7bc61f8218ecb5637fc5fdb9c', // one complete block (K1 path)
      22: '15b93a04202e23daafa082adc74b423d', // packet header length
      32: '9694e98ed18bd28d85c4ba0489e08cf5',
      40: '2d820fbeff03241648f2db992ea066ee',
    };
    expected.forEach((len, tag) {
      test('length $len', () => expect(toHex(cmac(c, msg.sublist(0, len))), tag));
    });
  });

  test('key derivation matches C++', () {
    final k = deriveKeyBytes(master);
    expect(toHex(k.kEnc), '39c0b7a67563020b59441c5d3ff4406c');
    expect(toHex(k.kMac), 'b7076ca470bc7ef735be5c29543c3d50');
  });

  group('packets generated in C++ decrypt in Dart', () {
    final vectors = [
      (
        name: 'pkt1',
        master: '000102030405060708090a0b0c0d0e0f',
        dev: 1, kv: 1, ctr: 1, ts: 1700000000, hum: 4523, tmp: 2310,
        hex: '0100000001010000000000000001843446d5a1f28a01877e7ea6cebb30f2',
      ),
      (
        name: 'pkt2 (negative temperature, 100 % RH)',
        master: '000102030405060708090a0b0c0d0e0f',
        dev: 1, kv: 1, ctr: 101, ts: 1750000000, hum: 10000, tmp: -1234,
        hex: '01000000010100000000000000651848adeb8cf92c5e4693103f3cbc7920',
      ),
      (
        name: 'pkt3 (large counter, max timestamp)',
        master: '2b7e151628aed2a6abf7158809cf4f3c',
        dev: 7, kv: 3, ctr: 0x0123456789abcdef, ts: 0xFFFFFFFF, hum: 0, tmp: -4000,
        hex: '0100000007030123456789abcdef8e414e46f1bbf9da93ca64da033888dd',
      ),
      (
        name: 'pkt4 (counter with top bit set, large device_no)',
        master: 'ffeeddccbbaa99887766554433221100',
        dev: 0xA1B2C3D4, kv: 255, ctr: 0x8000000000000001, ts: 1234567890, hum: 3333, tmp: 8000,
        hex: '01a1b2c3d4ff800000000000000120cdf90c57db174ffdd8bb3b2554d9ab',
      ),
    ];

    for (final v in vectors) {
      test(v.name, () {
        final keys = deriveKeys(fromHex(v.master));
        final pkt = fromHex(v.hex);
        final r = openPacket(pkt, keys.enc, keys.mac);
        expect(r, isNotNull);
        expect(r!.counter, v.ctr);
        expect(r.ts, v.ts);
        expect(r.hum, v.hum / 100);
        expect(r.temp, v.tmp / 100);
        final h = parseHeader(pkt)!;
        expect(h.deviceNo, v.dev);
        expect(h.keyVersion, v.kv);

        final sealed = sealPacket(
            encC: keys.enc, macC: keys.mac, deviceNo: v.dev, keyVersion: v.kv,
            counter: v.ctr, ts: v.ts, hum100: v.hum, temp100: v.tmp);
        expect(toHex(sealed), v.hex);
      });
    }
  });

  test('any single bit flip is rejected', () {
    final keys = deriveKeys(master);
    final pkt = fromHex('0100000001010000000000000001843446d5a1f28a01877e7ea6cebb30f2');
    for (var i = 0; i < pkt.length * 8; i++) {
      final t = Uint8List.fromList(pkt);
      t[i ~/ 8] ^= 1 << (i % 8);
      expect(openPacket(t, keys.enc, keys.mac), isNull, reason: 'bit $i');
    }
  });

  test('wrong key and wrong length are rejected', () {
    final pkt = fromHex('0100000001010000000000000001843446d5a1f28a01877e7ea6cebb30f2');
    final other = deriveKeys(fromHex('000102030405060708090a0b0c0d0e0e'));
    expect(openPacket(pkt, other.enc, other.mac), isNull);
    final keys = deriveKeys(master);
    expect(openPacket(pkt.sublist(0, 29), keys.enc, keys.mac), isNull);
  });
}
