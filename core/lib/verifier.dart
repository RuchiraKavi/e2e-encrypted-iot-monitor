import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'speck.dart';

enum ReadingStatus {
  /// Tag valid, counter is exactly last + 1 (or the first row checked).
  verified,

  /// Tag valid, but counters were skipped: deleted rows, or a normal reboot (up to 100 skipped).
  gap,

  /// Tag valid, but the counter is <= the last one seen: replay, reorder or rollback.
  replayed,

  /// Tag invalid, packet malformed, or a valid packet filed under another device's row.
  tampered,

  /// Tag valid under an old key_version that had already been replaced (Step 8 "stale key").
  staleKey,

  /// This phone has no key for the packet's device_no / key_version.
  noKey;

  /// Data may be shown and plotted only for these.
  bool get trusted => this == verified || this == gap;
}

/// All keys this phone holds for one device. Stored in secure storage, never in Supabase.
class DeviceKeys {
  DeviceKeys({
    required this.deviceNo,
    this.deviceId,
    this.name = '',
    Map<int, Uint8List>? keys,
    Map<int, int>? keyStart,
  })  : keys = keys ?? {},
        keyStart = keyStart ?? {};

  final int deviceNo;

  /// devices.id this device_no is bound to on this phone (trusted local binding).
  String? deviceId;
  String name;

  /// key_version -> 16-byte master key. Old versions are kept so older rows still verify.
  final Map<int, Uint8List> keys;

  /// key_version -> first counter the device uses with that key (reported by the device during
  /// provisioning). Packets under an older key with counter >= this are stale.
  final Map<int, int> keyStart;

  int get currentKeyVersion => keys.isEmpty ? 0 : keys.keys.reduce(math.max);

  Map<String, dynamic> toJson() => {
        'dev': deviceNo,
        if (deviceId != null) 'id': deviceId,
        'name': name,
        'keys': {for (final e in keys.entries) '${e.key}': toHex(e.value)},
        'start': {for (final e in keyStart.entries) '${e.key}': e.value},
      };

  factory DeviceKeys.fromJson(Map<String, dynamic> j) => DeviceKeys(
        deviceNo: (j['dev'] as num).toInt(),
        deviceId: j['id'] as String?,
        name: (j['name'] as String?) ?? '',
        keys: {
          for (final e in ((j['keys'] as Map?) ?? {}).entries)
            int.parse('${e.key}'): _checkedKey(fromHex(e.value as String)),
        },
        keyStart: {
          for (final e in ((j['start'] as Map?) ?? {}).entries)
            int.parse('${e.key}'): (e.value as num).toInt(),
        },
      );

  static Uint8List _checkedKey(Uint8List k) {
    if (k.length != 16) throw const FormatException('master key must be 16 bytes');
    return k;
  }
}

/// One row of the readings table, exactly as returned by Supabase (all of it untrusted).
class ReadingRow {
  ReadingRow({
    required this.id,
    required this.deviceId,
    required this.counter,
    required this.keyVersion,
    required this.payload,
    this.createdAt,
  });

  final int id;
  final String deviceId;
  final int counter;
  final int keyVersion;
  final String payload;
  final DateTime? createdAt;

  factory ReadingRow.fromJson(Map<String, dynamic> j) => ReadingRow(
        id: (j['id'] as num).toInt(),
        deviceId: j['device_id'] as String,
        counter: (j['counter'] as num).toInt(),
        keyVersion: (j['key_version'] as num).toInt(),
        payload: j['payload'] as String,
        createdAt: j['created_at'] == null ? null : DateTime.tryParse(j['created_at'] as String),
      );
}

class VerifiedReading {
  VerifiedReading({
    required this.row,
    required this.status,
    this.deviceNo,
    this.keyVersion,
    this.counter,
    this.time,
    this.humidity,
    this.temperature,
    this.skipped,
    this.sinceLast,
    List<String>? notes,
  }) : notes = notes ?? [];

  final ReadingRow row;
  final ReadingStatus status;

  /// Values below are from the authenticated packet (null when the tag did not verify).
  final int? deviceNo;
  final int? keyVersion;
  final int? counter;
  final DateTime? time;
  final double? humidity;
  final double? temperature;

  /// For [ReadingStatus.gap]: number of counters skipped and time since the previous reading.
  final int? skipped;
  final Duration? sinceLast;
  final List<String> notes;
}

/// Checks rows in order. Must be fed rows in the order the server returned them (by id), because
/// a backwards counter is how replays and reordering are detected.
class ReadingVerifier {
  ReadingVerifier(this.devices);

  /// device_no -> keys.
  final Map<int, DeviceKeys> devices;

  final _last = <int, ({int counter, int ts})>{};
  final _keyCache = <(int, int), ({Speck128 enc, Speck128 mac})>{};

  /// Highest accepted counter per device_no so far.
  Map<int, int> get lastCounters => {for (final e in _last.entries) e.key: e.value.counter};

  VerifiedReading check(ReadingRow row) {
    VerifiedReading reject(ReadingStatus s, String why) =>
        VerifiedReading(row: row, status: s, notes: [why]);

    final Uint8List pkt;
    try {
      pkt = base64.decode(row.payload.trim());
    } on FormatException {
      return reject(ReadingStatus.tampered, 'payload is not valid base64');
    }
    final h = parseHeader(pkt);
    if (h == null) {
      return reject(ReadingStatus.tampered, 'payload is ${pkt.length} bytes, expected $packetLength');
    }
    final dk = devices[h.deviceNo];
    if (dk == null) {
      return reject(ReadingStatus.noKey, 'no keys on this phone for device_no ${h.deviceNo}');
    }
    final master = dk.keys[h.keyVersion];
    if (master == null) {
      return reject(ReadingStatus.noKey,
          'no key_version ${h.keyVersion} for device_no ${h.deviceNo} on this phone '
          '(header edited, or that key was never imported)');
    }
    final k = _keyCache.putIfAbsent((h.deviceNo, h.keyVersion), () => deriveKeys(master));

    // Verify the tag first; nothing from the packet is used before this succeeds.
    final r = openPacket(pkt, k.enc, k.mac);
    if (r == null) return reject(ReadingStatus.tampered, 'authentication tag check failed');
    if (h.version != packetVersion) {
      return reject(ReadingStatus.tampered, 'unsupported packet version ${h.version}');
    }

    VerifiedReading result(ReadingStatus s, List<String> notes, {int? skipped, Duration? since}) =>
        VerifiedReading(
          row: row,
          status: s,
          deviceNo: h.deviceNo,
          keyVersion: h.keyVersion,
          counter: r.counter,
          time: DateTime.fromMillisecondsSinceEpoch(r.ts * 1000, isUtc: true),
          humidity: r.hum,
          temperature: r.temp,
          skipped: skipped,
          sinceLast: since,
          notes: notes,
        );

    final notes = <String>[];
    if (row.counter != r.counter) {
      notes.add('counter column (${row.counter}) differs from the authenticated counter (${r.counter})');
    }
    if (row.keyVersion != h.keyVersion) {
      notes.add('key_version column (${row.keyVersion}) differs from the authenticated key_ver (${h.keyVersion})');
    }

    if (dk.deviceId != null && dk.deviceId != row.deviceId) {
      return result(ReadingStatus.tampered, [
        'valid packet from device_no ${h.deviceNo} filed under another device row (${row.deviceId})',
        ...notes,
      ]);
    }

    for (final e in dk.keyStart.entries) {
      if (e.key > h.keyVersion && r.counter >= e.value) {
        return result(ReadingStatus.staleKey, [
          'key_version ${h.keyVersion} was replaced by key_version ${e.key} from counter ${e.value}',
          ...notes,
        ]);
      }
    }

    final last = _last[h.deviceNo];
    if (last != null && r.counter <= last.counter) {
      return result(ReadingStatus.replayed, [
        'counter ${r.counter} <= last seen ${last.counter} (replay, reorder or rollback)',
        ...notes,
      ]);
    }

    var status = ReadingStatus.verified;
    int? skipped;
    Duration? since;
    if (last != null) {
      since = Duration(seconds: r.ts - last.ts);
      if (r.counter > last.counter + 1) {
        status = ReadingStatus.gap;
        skipped = r.counter - last.counter - 1;
        notes.insert(
            0,
            '$skipped counter${skipped == 1 ? '' : 's'} skipped, ${_fmt(since)} since previous reading '
            '(${skipped <= 100 ? 'a reboot skips up to 100; ' : ''}check the time to judge)');
      }
      if (r.ts < last.ts) notes.add('timestamp is earlier than the previous reading');
    }
    _last[h.deviceNo] = (counter: r.counter, ts: r.ts);
    return result(status, notes, skipped: skipped, since: since);
  }

  List<VerifiedReading> checkAll(Iterable<ReadingRow> rowsInIdOrder) =>
      [for (final row in rowsInIdOrder) check(row)];
}

/// Rollback/deletion check for the newest rows: device_no values whose highest counter seen now
/// is below the high-water mark stored on the phone earlier.
List<int> rolledBackDevices({required Map<int, int> stored, required Map<int, int> seenNow}) => [
      for (final e in stored.entries)
        if ((seenNow[e.key] ?? 0) < e.value) e.key,
    ];

String _fmt(Duration d) {
  if (d.isNegative) return '-${_fmt(-d)}';
  if (d.inHours >= 1) return '${d.inHours} h ${d.inMinutes % 60} min';
  if (d.inMinutes >= 1) return '${d.inMinutes} min ${d.inSeconds % 60} s';
  return '${d.inSeconds} s';
}
