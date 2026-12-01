import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'speck.dart';
import 'verifier.dart';

/// Stage A test key. Must equal MASTER in firmware/src/config.h.
final stageATestKey = Uint8List.fromList(List.generate(16, (i) => i));
const stageAKeyVersion = 1;

/// Random 16-byte master key from the OS CSPRNG (Stage B).
Uint8List generateMasterKey() {
  final rnd = Random.secure();
  return Uint8List.fromList(List.generate(16, (_) => rnd.nextInt(256)));
}

/// Sent to the ESP32 in setup mode (HTTP POST /provision or pasted on serial) and shown as the
/// Stage C QR code: {"v":1,"dev":1,"kv":2,"key":"<32 hex>","ssid":"...","pass":"..."}
class ProvisioningPayload {
  ProvisioningPayload({
    required this.deviceNo,
    required this.keyVersion,
    required this.key,
    this.ssid = '',
    this.pass = '',
  }) {
    if (key.length != 16) throw ArgumentError('key must be 16 bytes');
    if (keyVersion < 1 || keyVersion > 255) throw ArgumentError('key_version must be 1..255');
  }

  final int deviceNo;
  final int keyVersion;
  final Uint8List key;
  final String ssid;
  final String pass;

  String encode() => jsonEncode({
        'v': 1,
        'dev': deviceNo,
        'kv': keyVersion,
        'key': toHex(key),
        if (ssid.isNotEmpty) 'ssid': ssid,
        if (ssid.isNotEmpty) 'pass': pass,
      });

  factory ProvisioningPayload.decode(String s) {
    final j = jsonDecode(s) as Map<String, dynamic>;
    if (j['v'] != 1) throw const FormatException('unsupported provisioning payload');
    return ProvisioningPayload(
      deviceNo: (j['dev'] as num).toInt(),
      keyVersion: (j['kv'] as num).toInt(),
      key: fromHex(j['key'] as String),
      ssid: (j['ssid'] as String?) ?? '',
      pass: (j['pass'] as String?) ?? '',
    );
  }
}

/// Reply of the ESP32 to a successful /provision.
class ProvisioningReply {
  ProvisioningReply({required this.deviceNo, required this.keyVersion, required this.nextCounter});
  final int deviceNo;
  final int keyVersion;
  final int nextCounter;

  factory ProvisioningReply.decode(String s) {
    final j = jsonDecode(s) as Map<String, dynamic>;
    if (j['ok'] != true) throw FormatException((j['error'] as String?) ?? 'device refused the key');
    return ProvisioningReply(
      deviceNo: (j['dev'] as num).toInt(),
      keyVersion: (j['kv'] as num).toInt(),
      nextCounter: (j['next_counter'] as num).toInt(),
    );
  }
}

/// QR text used to copy all keys of one device to another phone (owner backup).
const keyBackupType = 'hummon-keys';

String encodeKeyBackup(DeviceKeys d) => jsonEncode({'v': 1, 'type': keyBackupType, ...d.toJson()});

DeviceKeys decodeKeyBackup(String s) {
  final j = jsonDecode(s) as Map<String, dynamic>;
  if (j['v'] != 1 || j['type'] != keyBackupType) {
    throw const FormatException('not a HumMon key backup QR code');
  }
  return DeviceKeys.fromJson(j);
}
