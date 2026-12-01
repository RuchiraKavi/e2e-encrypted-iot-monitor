import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:hummon_core/hummon_core.dart';

/// Master keys, device bindings and replay high-water marks. Only in secure storage (Android
/// Keystore / iOS Keychain), never in Supabase or plain preferences.
class KeyStore {
  KeyStore._();
  static final instance = KeyStore._();

  static const _storage = FlutterSecureStorage();
  static const _devicesKey = 'hummon.devices';
  static const _highWaterKey = 'hummon.highwater';

  Future<void> _lock = Future.value();

  /// Runs [fn] after all earlier store operations, so read-modify-write cycles never interleave.
  Future<T> _serial<T>(Future<T> Function() fn) {
    final result = _lock.then((_) => fn());
    _lock = result.then((_) {}, onError: (_) {});
    return result;
  }

  Future<Map<int, DeviceKeys>> _readDevices() async {
    final s = await _storage.read(key: _devicesKey);
    if (s == null) return {};
    return {
      for (final j in (jsonDecode(s) as List).cast<Map<String, dynamic>>())
        (j['dev'] as num).toInt(): DeviceKeys.fromJson(j),
    };
  }

  Future<Map<int, int>> _readHighWater() async {
    final s = await _storage.read(key: _highWaterKey);
    if (s == null) return {};
    return {
      for (final e in (jsonDecode(s) as Map<String, dynamic>).entries)
        int.parse(e.key): (e.value as num).toInt(),
    };
  }

  Future<Map<int, DeviceKeys>> devices() => _serial(_readDevices);

  /// Changes the stored devices atomically; [change] may throw to abort without saving.
  Future<Map<int, DeviceKeys>> updateDevices(void Function(Map<int, DeviceKeys> devices) change) =>
      _serial(() async {
        final d = await _readDevices();
        change(d);
        await _storage.write(
            key: _devicesKey, value: jsonEncode([for (final x in d.values) x.toJson()]));
        return d;
      });

  Future<Map<int, int>> highWater() => _serial(_readHighWater);

  Future<void> updateHighWater(void Function(Map<int, int> hw) change) => _serial(() async {
        final hw = await _readHighWater();
        change(hw);
        await _storage.write(
            key: _highWaterKey, value: jsonEncode({for (final e in hw.entries) '${e.key}': e.value}));
      });
}
