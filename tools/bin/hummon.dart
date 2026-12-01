// Step 8 attack tests and Step 9 measurements.
// Usage: dart run bin/hummon.dart <command> [options]      (run from the tools folder)
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:hummon_core/hummon_core.dart';
import 'package:hummon_tools/supa.dart';

const usage = '''
Commands (config in config.json, or --config <file>):
  verify                      check every row like the app does and print the status of each
  leak                        Plaintext leak: confirm only base64 ciphertext is stored
  tamper [--keep]             Tampering: edit one character of the newest payload (needs service_role_key)
  replay-exact                Replay (exact copy): re-insert an old payload with its original counter
  replay-counter              Replay (counter edited): old payload with a new counter column, and edited header bytes
  delete                      Deletion: delete one row in the middle (needs service_role_key)
  reorder [--keep]            Reorder: swap the payloads of two rows (needs service_role_key)
  revoked [--keep]            Revoked device: set revoked = true and try to insert (needs service_role_key,
                              or set revoked by hand first)
  stale-key                   Stale key: send with an old key_version after rotation
  nonce-reuse <log>... | --demo   Nonce reuse: XOR of two ciphertexts under a repeated counter
  power-loss <log>... [--db]  Power loss: look for repeated counters across reboots
  metrics [<log>...]          Step 9: sizes, Dart verify time, ESP32 crypto time, sensor-to-database latency
''';

late Config cfg;
var configPath = 'config.json';

Future<void> main(List<String> argv) async {
  final args = [...argv];
  final ci = args.indexOf('--config');
  if (ci >= 0 && ci + 1 < args.length) {
    configPath = args[ci + 1];
    args.removeRange(ci, ci + 2);
  }
  if (args.isEmpty) {
    stdout.write(usage);
    exit(64);
  }
  final cmd = args.removeAt(0);
  final keep = args.remove('--keep');
  final offline = cmd == 'nonce-reuse' || cmd == 'metrics' || (cmd == 'power-loss' && !args.contains('--db'));

  try {
    if (!offline) cfg = loadConfig(configPath);
    final ok = switch (cmd) {
      'verify' => await cmdVerify(),
      'leak' => await cmdLeak(),
      'tamper' => await cmdTamper(keep),
      'replay-exact' => await cmdReplayExact(),
      'replay-counter' => await cmdReplayCounter(),
      'delete' => await cmdDelete(),
      'reorder' => await cmdReorder(keep),
      'revoked' => await cmdRevoked(keep),
      'stale-key' => await cmdStaleKey(),
      'nonce-reuse' => cmdNonceReuse(args.contains('--demo') ? args : expandFiles(args)),
      'power-loss' => await cmdPowerLoss(expandFiles(args.where((a) => a != '--db').toList()) +
          (args.contains('--db') ? ['--db'] : [])),
      'metrics' => await cmdMetrics(expandFiles(args)),
      _ => throw 'unknown command "$cmd"\n$usage',
    };
    exit(ok ? 0 : 1);
  } catch (e) {
    stderr.writeln('ERROR: $e');
    exit(2);
  }
}

Config loadConfig(String path) {
  final c = Config.load(path);
  final backup = c.j['key_backup'];
  if (backup is String && backup.isNotEmpty) {
    final k = decodeKeyBackup(backup);
    c.j['keys'] = {for (final e in k.keys.entries) '${e.key}': toHex(e.value)};
    c.j['key_start'] = {for (final e in k.keyStart.entries) '${e.key}': e.value};
  }
  return c;
}

bool result(bool pass, String what) {
  stdout.writeln('\n${pass ? 'PASS' : 'FAIL'}: $what');
  return pass;
}

// ---------------------------------------------------------------- verification like the app

Future<List<VerifiedReading>> verifyRows({bool print = false}) async {
  final owner = await Supa.owner(cfg);
  final rows = (await owner.readings()).map(ReadingRow.fromJson).toList();
  final results = ReadingVerifier({cfg.deviceNo: cfg.deviceKeys}).checkAll(rows);
  if (print) {
    stdout.writeln('${'row'.padLeft(6)} ${'counter'.padLeft(8)} kv  ${'status'.padRight(9)} '
        '${'hum %'.padLeft(7)} ${'temp C'.padLeft(7)}  time (UTC)            notes');
    for (final r in results) {
      stdout.writeln('${'${r.row.id}'.padLeft(6)} ${'${r.counter ?? '-'}'.padLeft(8)} '
          '${'${r.keyVersion ?? '-'}'.padRight(3)} ${r.status.name.padRight(9)} '
          '${(r.humidity?.toStringAsFixed(2) ?? '-').padLeft(7)} ${(r.temperature?.toStringAsFixed(2) ?? '-').padLeft(7)}  '
          '${r.time?.toIso8601String().substring(0, 19) ?? '-'.padRight(19)}   ${r.notes.join('; ')}');
    }
  }
  return results;
}

Map<ReadingStatus, int> countStatuses(List<VerifiedReading> r) {
  final m = <ReadingStatus, int>{};
  for (final x in r) {
    m[x.status] = (m[x.status] ?? 0) + 1;
  }
  return m;
}

VerifiedReading? byId(List<VerifiedReading> r, int id) => r.where((x) => x.row.id == id).firstOrNull;

List<VerifiedReading> trustedOf(List<VerifiedReading> r) => r.where((x) => x.status.trusted).toList();

Future<bool> cmdVerify() async {
  final r = await verifyRows(print: true);
  stdout.writeln('\n${r.length} rows: ${countStatuses(r).entries.map((e) => '${e.key.name} ${e.value}').join(', ')}');
  return true;
}

// ---------------------------------------------------------------- Step 8 tests

Future<bool> cmdLeak() async {
  final reader = cfg.serviceRole.isNotEmpty ? Supa.attacker(cfg) : await Supa.owner(cfg);
  final rows = await reader.readings();
  if (rows.isEmpty) throw 'no rows yet; let the device send some readings first';
  const allowed = {'id', 'device_id', 'counter', 'key_version', 'payload', 'created_at'};
  final columns = rows.first.keys.toSet();
  var bad = 0;
  for (final row in rows) {
    final p = row['payload'] as String;
    Uint8List? raw;
    try {
      raw = base64.decode(p);
    } on FormatException {
      raw = null;
    }
    if (raw == null || raw.length != packetLength || p.length != 40) bad++;
  }
  stdout.writeln('Viewed as ${reader.who}. Columns: ${columns.join(', ')}');
  stdout.writeln('Sample rows:');
  for (final row in rows.reversed.take(3)) {
    stdout.writeln('  ${jsonEncode(row)}');
  }
  stdout.writeln('${rows.length} rows; payloads that are not a 40-character base64 of 30 bytes: $bad');
  return result(bad == 0 && columns.difference(allowed).isEmpty,
      'only base64 ciphertext and non-secret metadata are stored (no humidity, temperature or time columns)');
}

Future<bool> cmdTamper(bool keep) async {
  final attacker = Supa.attacker(cfg);
  final rows = await attacker.readings();
  if (rows.isEmpty) throw 'no rows yet';
  final target = rows.last;
  final id = (target['id'] as num).toInt();
  final original = target['payload'] as String;
  final chars = original.split('');
  chars[20] = chars[20] == 'A' ? 'B' : 'A';
  final edited = chars.join();
  stdout.writeln('Row $id payload\n  before $original\n  after  $edited');
  final up = await attacker.updateReading(id, {'payload': edited});
  if (!up.ok) throw 'update failed: $up';
  final r = byId(await verifyRows(), id);
  stdout.writeln('App verdict for row $id: ${r?.status.name} (${r?.notes.join('; ')})');
  if (!keep) {
    await attacker.updateReading(id, {'payload': original});
    stdout.writeln('Original payload restored (use --keep to leave it for the app screenshot).');
  }
  return result(r?.status == ReadingStatus.tampered && r?.humidity == null, 'tag check fails and the row is marked tampered');
}

Future<bool> cmdReplayExact() async {
  final before = trustedOf(await verifyRows());
  if (before.length < 2) throw 'need at least 2 verified rows';
  final old = before.first;
  final device = await Supa.device(cfg);
  stdout.writeln('Re-inserting row ${old.row.id} (counter ${old.counter}) unchanged, as the device account...');
  final ins = await device.insertReading(counter: old.row.counter, keyVersion: old.row.keyVersion, payload: old.row.payload);
  stdout.writeln('Insert: $ins');
  if (ins.status == 409) {
    stdout.writeln('The unique(device_id, counter) constraint stopped it on the server. The threat model assumes a '
        'malicious server, so run block A of supabase/04_attack_sim.sql (drop the constraint) and run this again.');
    return result(true, 'server-side constraint rejected the exact replay (re-run without it to test the app)');
  }
  if (!ins.ok) throw 'insert failed: $ins';
  final after = await verifyRows();
  final newest = after.last;
  stdout.writeln('App verdict for new row ${newest.row.id}: ${newest.status.name} (${newest.notes.join('; ')})');
  return result(newest.status == ReadingStatus.replayed, 'app flags counter <= last seen (replay)');
}

Future<bool> cmdReplayCounter() async {
  final before = await verifyRows();
  final trusted = trustedOf(before);
  if (trusted.length < 2) throw 'need at least 2 verified rows';
  final old = trusted.first;
  final maxColumn = before.map((r) => r.row.counter).reduce(max);
  final device = await Supa.device(cfg);

  final newColumn = maxColumn + 1000000;
  stdout.writeln('1) Old payload of row ${old.row.id} (packet counter ${old.counter}) with counter column $newColumn');
  final a = await device.insertReading(counter: newColumn, keyVersion: old.row.keyVersion, payload: old.row.payload);
  if (!a.ok) throw 'insert failed: $a';
  var after = await verifyRows();
  final r1 = after.last;
  stdout.writeln('   App verdict for row ${r1.row.id}: ${r1.status.name} (${r1.notes.join('; ')})');

  final pkt = base64.decode(old.row.payload);
  final maxPacketCounter = trusted.map((r) => r.counter!).reduce(max);
  ByteData.sublistView(pkt).setUint64(6, maxPacketCounter + 1);
  stdout.writeln('2) Same payload with the counter bytes inside the packet changed to ${maxPacketCounter + 1}');
  final b = await device.insertReading(counter: newColumn + 1, keyVersion: old.row.keyVersion, payload: base64.encode(pkt));
  if (!b.ok) throw 'insert failed: $b';
  after = await verifyRows();
  final r2 = after.last;
  stdout.writeln('   App verdict for row ${r2.row.id}: ${r2.status.name} (${r2.notes.join('; ')})');

  final p1 = result(r1.status == ReadingStatus.replayed, 'app uses the authenticated counter, not the table column (replay)');
  final p2 = result(r2.status == ReadingStatus.tampered, 'edited header bytes break the tag');
  return p1 && p2;
}

Future<bool> cmdDelete() async {
  final attacker = Supa.attacker(cfg);
  final before = trustedOf(await verifyRows());
  if (before.length < 3) throw 'need at least 3 verified rows';
  final victim = before[before.length ~/ 2];
  stdout.writeln('Deleting row ${victim.row.id} (counter ${victim.counter}). Backup of the row:\n  '
      '${jsonEncode({'device_id': victim.row.deviceId, 'counter': victim.row.counter, 'key_version': victim.row.keyVersion, 'payload': victim.row.payload})}');
  final d = await attacker.deleteReading(victim.row.id);
  if (!d.ok) throw 'delete failed: $d';
  final after = await verifyRows();
  final next = after.where((r) => r.row.id > victim.row.id && r.deviceNo == cfg.deviceNo).firstOrNull;
  stdout.writeln('App verdict for the following row ${next?.row.id}: ${next?.status.name} (${next?.notes.join('; ')})');
  return result(next?.status == ReadingStatus.gap && (next?.skipped ?? 0) >= 1, 'deletion is flagged as a gap');
}

Future<bool> cmdReorder(bool keep) async {
  final attacker = Supa.attacker(cfg);
  final before = await verifyRows();
  final trusted = trustedOf(before);
  if (trusted.length < 4) throw 'need at least 4 verified rows';
  final i = trusted.length ~/ 2;
  final a = trusted[i - 1], b = trusted[i];
  stdout.writeln('Swapping payloads of rows ${a.row.id} (counter ${a.counter}) and ${b.row.id} (counter ${b.counter})');
  final u1 = await attacker.updateReading(a.row.id, {'payload': b.row.payload});
  final u2 = await attacker.updateReading(b.row.id, {'payload': a.row.payload});
  if (!u1.ok || !u2.ok) throw 'update failed: $u1 / $u2';
  final after = await verifyRows();
  final ra = byId(after, a.row.id), rb = byId(after, b.row.id);
  stdout.writeln('App verdict: row ${a.row.id} ${ra?.status.name}, row ${b.row.id} ${rb?.status.name} (${rb?.notes.join('; ')})');
  if (!keep) {
    await attacker.updateReading(a.row.id, {'payload': a.row.payload});
    await attacker.updateReading(b.row.id, {'payload': b.row.payload});
    stdout.writeln('Original order restored (use --keep to leave it).');
  }
  return result(rb?.status == ReadingStatus.replayed, 'reordered rows show a backwards counter');
}

Future<bool> cmdRevoked(bool keep) async {
  final attacker = cfg.serviceRole.isNotEmpty ? Supa.attacker(cfg) : null;
  if (attacker != null) {
    final r = await attacker.setRevoked(true);
    if (!r.ok) throw 'could not set revoked: $r';
    stdout.writeln('devices.revoked = true');
  } else {
    stdout.writeln('No service_role_key: assuming you already set revoked = true in the dashboard.');
  }
  final device = await Supa.device(cfg);
  // Random bytes and an out-of-range counter: RLS decides before anything looks at the payload,
  // and this never touches the device's real counter sequence.
  final rnd = Random.secure();
  final junk = base64.encode(List.generate(packetLength, (_) => rnd.nextInt(256)));
  final counter = 9000000000000000000 + rnd.nextInt(1 << 30);
  final ins = await device.insertReading(counter: counter, keyVersion: 1, payload: junk);
  stdout.writeln('Insert as revoked device: $ins');
  final rejected = ins.status == 401 || ins.status == 403 || ins.body.contains('row-level security');
  if (!rejected && ins.ok && attacker != null) {
    final rows = await attacker.readings();
    for (final row in rows.where((r) => r['counter'] == counter)) {
      await attacker.deleteReading((row['id'] as num).toInt());
    }
  }
  if (attacker != null && !keep) {
    await attacker.setRevoked(false);
    stdout.writeln('devices.revoked = false again (use --keep to leave it revoked).');
  }
  return result(rejected, 'RLS rejects inserts from a revoked device');
}

Future<bool> cmdStaleKey() async {
  final keys = cfg.deviceKeys;
  final versions = keys.keys.keys.toList()..sort();
  if (versions.length < 2) {
    throw 'rotate the key first (app: Keys -> Stage D) and put both keys in config.json '
        '(easiest: paste the app\'s "Copy backup text" into "key_backup")';
  }
  final newest = versions.last, old = versions[versions.length - 2];
  final start = keys.keyStart[newest];
  if (start == null) throw 'key_start for key_version $newest is unknown; use the app backup text in "key_backup"';
  final trusted = trustedOf(await verifyRows());
  final used = trusted.where((r) => r.keyVersion == newest).map((r) => r.counter!).fold<int>(start, max);
  final k = deriveKeys(keys.keys[old]!);
  // Counter already used by the device under the NEW key, so the old key never sees it twice.
  final pkt = sealPacket(
      encC: k.enc, macC: k.mac, deviceNo: cfg.deviceNo, keyVersion: old, counter: used,
      ts: DateTime.now().millisecondsSinceEpoch ~/ 1000, hum100: 5000, temp100: 2000);
  final device = await Supa.device(cfg);
  final column = 9000000000000000000 + Random.secure().nextInt(1 << 30);
  stdout.writeln('Inserting a valid packet under old key v$old with counter $used (key v$newest starts at $start)');
  final ins = await device.insertReading(counter: column, keyVersion: old, payload: base64.encode(pkt));
  if (!ins.ok) throw 'insert failed: $ins';
  final r = (await verifyRows()).last;
  stdout.writeln('App verdict for row ${r.row.id}: ${r.status.name} (${r.notes.join('; ')})');
  return result(r.status == ReadingStatus.staleKey && !r.status.trusted, 'packet under a replaced key is rejected cleanly');
}

// ---------------------------------------------------------------- serial-log based tests

final pktLine = RegExp(r'PKT ctr=(\d+) kv=(\d+) ts=(\d+) hum=(-?\d+) tmp=(-?\d+).*?b64=([A-Za-z0-9+/=]+)');
final bootLine = RegExp(r'BOOT reserved=(\d+)-(\d+)');

typedef LoggedPacket = ({int ctr, int kv, int ts, int hum, int tmp, Uint8List pkt, String file, int line});

/// Expands `*` / `?` in file names (PowerShell passes wildcards to programs unexpanded).
List<String> expandFiles(List<String> patterns) {
  final out = <String>[];
  for (final p in patterns) {
    if (!p.contains('*') && !p.contains('?')) {
      out.add(p);
      continue;
    }
    final cut = p.lastIndexOf(RegExp(r'[\\/]'));
    final dir = Directory(cut < 0 ? '.' : p.substring(0, cut));
    final name = p.substring(cut + 1);
    String baseName(String path) => path.substring(path.lastIndexOf(RegExp(r'[\\/]')) + 1);
    final re = RegExp('^${RegExp.escape(name).replaceAll(r'\*', '.*').replaceAll(r'\?', '.')}\$', caseSensitive: false);
    final matches = dir.existsSync()
        ? (dir.listSync().whereType<File>().where((f) => re.hasMatch(baseName(f.path))).map((f) => f.path).toList()..sort())
        : <String>[];
    if (matches.isEmpty) throw 'no files match $p';
    out.addAll(matches);
  }
  return out;
}

/// Serial logs may be UTF-8 (pio device monitor) or UTF-16 (PowerShell redirection).
List<String> readLines(String path) {
  final b = File(path).readAsBytesSync();
  String text;
  if (b.length >= 2 && b[0] == 0xFF && b[1] == 0xFE) {
    text = String.fromCharCodes([for (var i = 2; i + 1 < b.length; i += 2) b[i] | (b[i + 1] << 8)]);
  } else if (b.length >= 2 && b[0] == 0xFE && b[1] == 0xFF) {
    text = String.fromCharCodes([for (var i = 2; i + 1 < b.length; i += 2) (b[i] << 8) | b[i + 1]]);
  } else {
    text = utf8.decode(b, allowMalformed: true);
  }
  return const LineSplitter().convert(text);
}

List<LoggedPacket> readLogs(List<String> files) {
  final out = <LoggedPacket>[];
  for (final f in files) {
    final lines = readLines(f);
    for (var i = 0; i < lines.length; i++) {
      final m = pktLine.firstMatch(lines[i]);
      if (m == null) continue;
      out.add((
        ctr: int.parse(m[1]!), kv: int.parse(m[2]!), ts: int.parse(m[3]!),
        hum: int.parse(m[4]!), tmp: int.parse(m[5]!), pkt: base64.decode(m[6]!), file: f, line: i + 1,
      ));
    }
  }
  return out;
}

Uint8List plaintextOf(LoggedPacket p) => (ByteData(8)
      ..setUint32(0, p.ts)
      ..setInt16(4, p.hum)
      ..setInt16(6, p.tmp))
    .buffer
    .asUint8List();

Uint8List xor8(Uint8List a, Uint8List b) => Uint8List.fromList([for (var i = 0; i < 8; i++) a[i] ^ b[i]]);

bool cmdNonceReuse(List<String> args) {
  if (args.contains('--demo') || args.isEmpty) {
    stdout.writeln('Offline demo with the Stage A key: two readings encrypted with the SAME counter.');
    final k = deriveKeys(stageATestKey);
    final p1 = sealPacket(encC: k.enc, macC: k.mac, deviceNo: 1, keyVersion: 1, counter: 1, ts: 1700000000, hum100: 4523, temp100: 2310);
    final p2 = sealPacket(encC: k.enc, macC: k.mac, deviceNo: 1, keyVersion: 1, counter: 1, ts: 1700000060, hum100: 6100, temp100: 2295);
    final p3 = sealPacket(encC: k.enc, macC: k.mac, deviceNo: 1, keyVersion: 1, counter: 2, ts: 1700000060, hum100: 6100, temp100: 2295);
    Uint8List pt(int ts, int h, int t) => (ByteData(8)..setUint32(0, ts)..setInt16(4, h)..setInt16(6, t)).buffer.asUint8List();
    final c1 = p1.sublist(14, 22), c2 = p2.sublist(14, 22), c3 = p3.sublist(14, 22);
    final known = pt(1700000000, 4523, 2310);
    final recovered = xor8(xor8(c1, c2), known);
    final bd = ByteData.sublistView(recovered);
    stdout.writeln('  C1 xor C2 = ${toHex(xor8(c1, c2))}');
    stdout.writeln('  P1 xor P2 = ${toHex(xor8(known, pt(1700000060, 6100, 2295)))}  (identical: the keystream cancels)');
    stdout.writeln('  Knowing P1, the attacker recovers P2: ts=${bd.getUint32(0)} hum=${bd.getInt16(4) / 100} temp=${bd.getInt16(6) / 100}');
    stdout.writeln('  With distinct counters (the fix): C1 xor C3 = ${toHex(xor8(c1, c3))}, unrelated to P1 xor P3.');
    if (args.isEmpty) stdout.writeln('\nPass serial logs to analyse real devices: nonce-reuse <log>...');
    return true;
  }
  final pkts = readLogs(args);
  stdout.writeln('${pkts.length} packets in ${args.length} log file(s)');
  final groups = <(int, int), List<LoggedPacket>>{};
  for (final p in pkts) {
    groups.putIfAbsent((p.kv, p.ctr), () => []).add(p);
  }
  var reused = 0;
  for (final e in groups.entries) {
    final distinct = <String, LoggedPacket>{for (final p in e.value) toHex(p.pkt): p}.values.toList();
    if (distinct.length < 2) continue;
    reused++;
    final a = distinct[0], b = distinct[1];
    final cx = xor8(a.pkt.sublist(14, 22), b.pkt.sublist(14, 22));
    final px = xor8(plaintextOf(a), plaintextOf(b));
    if (reused <= 5) {
      stdout.writeln('counter ${e.key.$2} (key v${e.key.$1}) used ${distinct.length} times:');
      stdout.writeln('  C1 xor C2 = ${toHex(cx)}\n  P1 xor P2 = ${toHex(px)}  ${toHex(cx) == toHex(px) ? '<- equal: plaintext relationship leaked' : ''}');
      final rec = ByteData.sublistView(xor8(cx, plaintextOf(a)));
      stdout.writeln('  knowing reading 1, reading 2 = hum ${rec.getInt16(4) / 100} %, temp ${rec.getInt16(6) / 100} C '
          '(logged: ${b.hum / 100} %, ${b.tmp / 100} C)');
    }
  }
  stdout.writeln('\nCounters used more than once: $reused');
  stdout.writeln(reused > 0
      ? 'Expected for the nonce_reuse_test build. Flash the normal build and repeat to show 0.'
      : 'No reuse (expected for the normal build with reserved counter blocks).');
  return true;
}

Future<bool> cmdPowerLoss(List<String> args) async {
  final useDb = args.remove('--db');
  var repeats = 0;
  if (args.isNotEmpty) {
    var boots = 0;
    for (final f in args) {
      boots += readLines(f).where((l) => bootLine.hasMatch(l)).length;
    }
    final pkts = readLogs(args);
    final seen = <(int, int), String>{};
    for (final p in pkts) {
      final prev = seen[(p.kv, p.ctr)];
      if (prev != null && prev != toHex(p.pkt)) {
        repeats++;
        stdout.writeln('REPEATED counter ${p.ctr} at ${p.file}:${p.line}');
      }
      seen[(p.kv, p.ctr)] = toHex(p.pkt);
    }
    stdout.writeln('Serial logs: $boots boots, ${pkts.length} packets, ${seen.length} distinct counters, $repeats repeated');
  }
  if (useDb) {
    final owner = await Supa.owner(cfg);
    final rows = await owner.readings();
    final byCounter = <int, Set<String>>{};
    var bad = 0;
    for (final row in rows) {
      final Uint8List pkt;
      try {
        pkt = base64.decode(row['payload'] as String);
      } on FormatException {
        bad++;
        continue;
      }
      final h = parseHeader(pkt);
      if (h == null) {
        bad++;
        continue;
      }
      byCounter.putIfAbsent(h.counter, () => {}).add(row['payload'] as String);
    }
    final dbRepeats = byCounter.values.where((s) => s.length > 1).length;
    stdout.writeln('Database: ${rows.length} rows, ${byCounter.length} distinct packet counters, '
        '$dbRepeats counters with different payloads, $bad unreadable rows');
    repeats += dbRepeats;
  }
  if (args.isEmpty && !useDb) throw 'give serial log files and/or --db';
  return result(repeats == 0, 'zero repeated counters across power cuts');
}

// ---------------------------------------------------------------- Step 9

Future<bool> cmdMetrics(List<String> logs) async {
  final k = deriveKeys(stageATestKey);
  final pkt = sealPacket(encC: k.enc, macC: k.mac, deviceNo: 1, keyVersion: 1, counter: 1, ts: 1700000000, hum100: 4523, temp100: 2310);
  final b64 = base64.encode(pkt);
  final encRow = jsonEncode({'device_id': '00000000-0000-0000-0000-000000000000', 'counter': 1, 'key_version': 1, 'payload': b64});
  final plainRow = jsonEncode({'device_id': '00000000-0000-0000-0000-000000000000', 'ts': 1700000000, 'humidity': 45.23, 'temperature': 23.10});
  stdout.writeln('Packet size: ${pkt.length} bytes raw, ${b64.length} characters base64');
  stdout.writeln('JSON row: encrypted ${encRow.length} bytes vs plaintext ${plainRow.length} bytes');

  const n = 20000;
  final sw = Stopwatch()..start();
  for (var i = 0; i < n; i++) {
    openPacket(pkt, k.enc, k.mac);
  }
  stdout.writeln('Dart verify+decrypt on this PC: ${(sw.elapsedMicroseconds / n).toStringAsFixed(2)} us per packet');

  if (logs.isNotEmpty) {
    final us = <int>[];
    for (final f in logs) {
      for (final l in readLines(f)) {
        final m = RegExp(r'crypto_us=(\d+)').firstMatch(l);
        if (m != null) us.add(int.parse(m[1]!));
      }
    }
    if (us.isNotEmpty) {
      us.sort();
      stdout.writeln('ESP32 encrypt+MAC per message (from log): mean ${(us.reduce((a, b) => a + b) / us.length).toStringAsFixed(1)} us, '
          'median ${us[us.length ~/ 2]} us, n=${us.length}');
    }
  }

  if (File(configPath).existsSync()) {
    try {
      cfg = loadConfig(configPath);
      final trusted = trustedOf(await verifyRows());
      final lat = [
        for (final r in trusted)
          if (r.row.createdAt != null) r.row.createdAt!.difference(r.time!).inMilliseconds / 1000.0,
      ]..sort();
      if (lat.isNotEmpty) {
        stdout.writeln('Sensor-to-database latency (created_at - packet time): median ${lat[lat.length ~/ 2].toStringAsFixed(1)} s, '
            'max ${lat.last.toStringAsFixed(1)} s, n=${lat.length} (end-to-end to the app is shown in the app)');
      }
    } catch (e) {
      stdout.writeln('(skipping database metrics: $e)');
    }
  }
  return true;
}
