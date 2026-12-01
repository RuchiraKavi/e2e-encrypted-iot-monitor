import 'dart:convert';
import 'dart:io';

import 'package:hummon_core/hummon_core.dart';
import 'package:http/http.dart' as http;

class Config {
  Config(this.j);
  final Map<String, dynamic> j;

  String get url => (j['supabase_url'] as String).replaceAll(RegExp(r'/+$'), '');
  String get anon => j['anon_key'] as String;
  String get serviceRole => (j['service_role_key'] as String?) ?? '';
  String get deviceId => j['device_id'] as String;
  int get deviceNo => (j['device_no'] as num).toInt();

  DeviceKeys get deviceKeys => DeviceKeys(
        deviceNo: deviceNo,
        deviceId: deviceId,
        keys: {
          for (final e in (j['keys'] as Map<String, dynamic>).entries) int.parse(e.key): fromHex(e.value as String),
        },
        keyStart: {
          for (final e in ((j['key_start'] as Map<String, dynamic>?) ?? {}).entries)
            int.parse(e.key): (e.value as num).toInt(),
        },
      );

  static Config load(String path) {
    final f = File(path);
    if (!f.existsSync()) throw 'config file not found: $path';
    final c = Config(jsonDecode(f.readAsStringSync()) as Map<String, dynamic>);
    if (c.url.contains('YOURPROJECT')) throw 'fill in $path first';
    return c;
  }
}

class HttpResult {
  HttpResult(this.status, this.body);
  final int status;
  final String body;
  bool get ok => status >= 200 && status < 300;
  dynamic get json => body.isEmpty ? null : jsonDecode(body);
  @override
  String toString() => 'HTTP $status ${body.length > 300 ? '${body.substring(0, 300)}...' : body}';
}

/// Minimal Supabase REST client: one instance per identity (owner, device, or service role).
class Supa {
  Supa._(this.cfg, this._headers, this.who);

  final Config cfg;
  final Map<String, String> _headers;
  final String who;

  static Future<Supa> login(Config cfg, String email, String password, String who) async {
    final r = await http.post(
      Uri.parse('${cfg.url}/auth/v1/token?grant_type=password'),
      headers: {'apikey': cfg.anon, 'Content-Type': 'application/json'},
      body: jsonEncode({'email': email, 'password': password}),
    );
    if (r.statusCode != 200) throw '$who login failed: HTTP ${r.statusCode} ${r.body}';
    final token = (jsonDecode(r.body) as Map<String, dynamic>)['access_token'] as String;
    return Supa._(cfg, {'apikey': cfg.anon, 'Authorization': 'Bearer $token'}, who);
  }

  static Future<Supa> owner(Config c) =>
      login(c, c.j['owner_email'] as String, c.j['owner_password'] as String, 'owner');
  static Future<Supa> device(Config c) =>
      login(c, c.j['device_email'] as String, c.j['device_password'] as String, 'device');

  /// The attacker who controls the database. PC only; never on the ESP32 or in the app.
  static Supa attacker(Config c) {
    if (c.serviceRole.isEmpty) {
      throw 'this test edits the database as the attacker: put service_role_key in config.json, '
          'or do the step by hand in the Supabase Table Editor and then run "verify"';
    }
    return Supa._(c, {
      'apikey': c.serviceRole,
      if (c.serviceRole.startsWith('eyJ')) 'Authorization': 'Bearer ${c.serviceRole}',
    }, 'attacker');
  }

  Future<HttpResult> _send(String method, String path, {Object? body, Map<String, String>? extra}) async {
    final req = http.Request(method, Uri.parse('${cfg.url}/rest/v1/$path'))
      ..headers.addAll(_headers)
      ..headers['Content-Type'] = 'application/json'
      ..headers.addAll(extra ?? {});
    if (body != null) req.body = jsonEncode(body);
    final res = await http.Response.fromStream(await req.send());
    return HttpResult(res.statusCode, res.body);
  }

  Future<List<Map<String, dynamic>>> readings({int limit = 5000}) async {
    final r = await _send('GET',
        'readings?select=id,device_id,counter,key_version,payload,created_at&device_id=eq.${cfg.deviceId}&order=id.asc&limit=$limit');
    if (!r.ok) throw '$who could not read readings: $r';
    return (r.json as List).cast<Map<String, dynamic>>();
  }

  Future<HttpResult> insertReading({required int counter, required int keyVersion, required String payload}) =>
      _send('POST', 'readings',
          body: [
            {'device_id': cfg.deviceId, 'counter': counter, 'key_version': keyVersion, 'payload': payload}
          ],
          extra: {'Prefer': 'return=minimal'});

  Future<HttpResult> updateReading(int id, Map<String, dynamic> values) =>
      _send('PATCH', 'readings?id=eq.$id', body: values, extra: {'Prefer': 'return=minimal'});

  Future<HttpResult> deleteReading(int id) =>
      _send('DELETE', 'readings?id=eq.$id', extra: {'Prefer': 'return=minimal'});

  Future<HttpResult> setRevoked(bool revoked) => _send('PATCH', 'devices?id=eq.${cfg.deviceId}',
      body: {'revoked': revoked}, extra: {'Prefer': 'return=minimal'});
}
