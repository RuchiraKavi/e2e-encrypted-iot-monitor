import 'dart:typed_data';

import 'package:hummon_core/hummon_core.dart';

/// A row of the devices table (untrusted, from Supabase).
class DeviceRow {
  DeviceRow({
    required this.id,
    required this.deviceNo,
    required this.name,
    required this.keyVersion,
    required this.revoked,
  });

  final String id;
  final int deviceNo;
  final String name;
  final int keyVersion;
  final bool revoked;

  factory DeviceRow.fromJson(Map<String, dynamic> j) => DeviceRow(
        id: j['id'] as String,
        deviceNo: (j['device_no'] as num).toInt(),
        name: (j['name'] as String?) ?? 'Device ${j['device_no']}',
        keyVersion: (j['key_version'] as num).toInt(),
        revoked: j['revoked'] as bool,
      );
}

/// Short non-secret key identifier for comparing keys between phones and the firmware log.
String keyFingerprint(Uint8List key) =>
    toHex(cmac(Speck128(key), Uint8List.fromList('fingerprint'.codeUnits))).substring(0, 8);

String hhmm(DateTime t) {
  final l = t.toLocal();
  return '${l.hour.toString().padLeft(2, '0')}:${l.minute.toString().padLeft(2, '0')}';
}

String dateTime(DateTime t) {
  final l = t.toLocal();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${l.year}-${two(l.month)}-${two(l.day)} ${two(l.hour)}:${two(l.minute)}:${two(l.second)}';
}
