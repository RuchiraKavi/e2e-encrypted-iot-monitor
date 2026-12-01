import 'dart:convert';
import 'dart:typed_data';

import 'package:hummon_core/hummon_core.dart';
import 'package:test/test.dart';

const devId = '11111111-1111-1111-1111-111111111111';
const otherDevId = '22222222-2222-2222-2222-222222222222';
final key1 = stageATestKey;
final key2 = fromHex('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf');

var _nextId = 1;

ReadingRow row(int counter, {int kv = 1, Uint8List? key, int? ts, String deviceId = devId, int? counterColumn}) {
  final k = deriveKeys(key ?? (kv == 1 ? key1 : key2));
  final pkt = sealPacket(
      encC: k.enc, macC: k.mac, deviceNo: 1, keyVersion: kv, counter: counter,
      ts: ts ?? 1700000000 + counter * 60, hum100: 4500 + counter, temp100: 2300);
  return ReadingRow(
      id: _nextId++, deviceId: deviceId, counter: counterColumn ?? counter, keyVersion: kv,
      payload: base64.encode(pkt));
}

ReadingVerifier newVerifier({Map<int, int>? keyStart, bool withKey2 = false}) => ReadingVerifier({
      1: DeviceKeys(
        deviceNo: 1,
        deviceId: devId,
        keys: {1: key1, if (withKey2) 2: key2},
        keyStart: keyStart,
      ),
    });

List<ReadingStatus> statuses(List<VerifiedReading> r) => [for (final x in r) x.status];

void main() {
  test('normal sequence verifies and decrypts', () {
    final r = newVerifier().checkAll([row(1), row(2), row(3)]);
    expect(statuses(r), everyElement(ReadingStatus.verified));
    expect(r[1].humidity, 45.02);
    expect(r[1].temperature, 23.0);
  });

  test('tampering: one character of the payload edited', () {
    final good = row(5);
    final chars = good.payload.split('');
    chars[20] = chars[20] == 'A' ? 'B' : 'A';
    final bad = ReadingRow(
        id: good.id, deviceId: devId, counter: 5, keyVersion: 1, payload: chars.join());
    final r = newVerifier().check(bad);
    expect(r.status, ReadingStatus.tampered);
    expect(r.humidity, isNull);
  });

  test('tampering: payload not base64 / wrong length', () {
    final v = newVerifier();
    expect(v.check(ReadingRow(id: 1, deviceId: devId, counter: 1, keyVersion: 1, payload: '@@@')).status,
        ReadingStatus.tampered);
    expect(v.check(ReadingRow(id: 2, deviceId: devId, counter: 1, keyVersion: 1, payload: 'AAAA')).status,
        ReadingStatus.tampered);
  });

  test('replay (exact copy) is flagged', () {
    final a = row(1), b = row(2);
    final copy = ReadingRow(id: 99, deviceId: devId, counter: 1, keyVersion: 1, payload: a.payload);
    expect(statuses(newVerifier().checkAll([a, b, copy])),
        [ReadingStatus.verified, ReadingStatus.verified, ReadingStatus.replayed]);
  });

  test('replay with the counter column edited still uses the authenticated counter', () {
    final a = row(1), b = row(2);
    final copy = ReadingRow(id: 99, deviceId: devId, counter: 5000, keyVersion: 1, payload: a.payload);
    final r = newVerifier().checkAll([a, b, copy]);
    expect(r.last.status, ReadingStatus.replayed);
    expect(r.last.counter, 1);
    expect(r.last.notes.join(), contains('counter column'));
  });

  test('replay with edited header bytes breaks the tag', () {
    final a = row(1);
    final pkt = base64.decode(a.payload);
    pkt[13] ^= 0x07; // counter byte inside the packet
    final r = newVerifier().check(
        ReadingRow(id: 2, deviceId: devId, counter: 6, keyVersion: 1, payload: base64.encode(pkt)));
    expect(r.status, ReadingStatus.tampered);
  });

  test('deletion shows a gap, reorder shows a backwards counter', () {
    expect(statuses(newVerifier().checkAll([row(1), row(2), row(4)])),
        [ReadingStatus.verified, ReadingStatus.verified, ReadingStatus.gap]);
    final gap = newVerifier().checkAll([row(1), row(3)]).last;
    expect(gap.skipped, 1);
    expect(gap.sinceLast, const Duration(minutes: 2));

    expect(statuses(newVerifier().checkAll([row(1), row(3), row(2)])),
        [ReadingStatus.verified, ReadingStatus.gap, ReadingStatus.replayed]);
  });

  test('reboot gap (reserved block skipped) is a warning with data kept', () {
    final r = newVerifier().checkAll([row(1), row(101)]).last;
    expect(r.status, ReadingStatus.gap);
    expect(r.status.trusted, isTrue);
    expect(r.humidity, isNotNull);
  });

  test('rollback of the newest rows is detected', () {
    expect(rolledBackDevices(stored: {1: 10}, seenNow: {1: 7}), [1]);
    expect(rolledBackDevices(stored: {1: 10}, seenNow: {1: 10}), isEmpty);
    expect(rolledBackDevices(stored: {1: 10}, seenNow: {}), [1]);
  });

  test('stale key: old key_version after rotation is rejected, older rows still verify', () {
    // Rotated to key_version 2; the device reported next_counter = 200.
    final v = newVerifier(withKey2: true, keyStart: {2: 200});
    final r = v.checkAll([
      row(150, kv: 1),          // old row from before rotation: fine
      row(200, kv: 2),          // first row with the new key
      row(201, kv: 1),          // attacker / unrotated device still using key 1
      row(202, kv: 2),
    ]);
    expect(statuses(r), [
      ReadingStatus.verified,
      ReadingStatus.gap,
      ReadingStatus.staleKey,
      ReadingStatus.gap,
    ]);
    expect(r[2].humidity, isNotNull);
    expect(r[2].status.trusted, isFalse);
  });

  test('missing key is reported, not shown', () {
    final r = newVerifier().check(row(1, kv: 2));
    expect(r.status, ReadingStatus.noKey);
    final unknownDevice = ReadingVerifier({}).check(row(1));
    expect(unknownDevice.status, ReadingStatus.noKey);
  });

  test('valid packet moved under another device row is flagged', () {
    final r = newVerifier().check(row(1, deviceId: otherDevId));
    expect(r.status, ReadingStatus.tampered);
  });

  test('provisioning payload and key backup round-trip', () {
    final p = ProvisioningPayload(deviceNo: 1, keyVersion: 2, key: key2, ssid: 'home', pass: 'p"w;d');
    final d = ProvisioningPayload.decode(p.encode());
    expect(d.deviceNo, 1);
    expect(d.keyVersion, 2);
    expect(toHex(d.key), toHex(key2));
    expect(d.pass, 'p"w;d');

    final reply = ProvisioningReply.decode('{"ok":true,"dev":1,"kv":2,"next_counter":301}');
    expect(reply.nextCounter, 301);
    expect(() => ProvisioningReply.decode('{"ok":false,"error":"nope"}'), throwsFormatException);

    final keys = DeviceKeys(deviceNo: 1, deviceId: devId, name: 'Lab', keys: {1: key1, 2: key2}, keyStart: {2: 301});
    final back = decodeKeyBackup(encodeKeyBackup(keys));
    expect(back.deviceId, devId);
    expect(back.currentKeyVersion, 2);
    expect(back.keyStart[2], 301);
    expect(toHex(back.keys[1]!), toHex(key1));
  });

  test('generated keys are 16 random bytes', () {
    final a = generateMasterKey(), b = generateMasterKey();
    expect(a.length, 16);
    expect(toHex(a), isNot(toHex(b)));
  });
}
