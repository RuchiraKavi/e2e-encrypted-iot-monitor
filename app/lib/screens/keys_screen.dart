import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:hummon_core/hummon_core.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../config.dart';
import '../key_store.dart';
import '../models.dart';
import 'scan_screen.dart';

/// Step 7 key lifecycle for one device.
class KeysScreen extends StatefulWidget {
  const KeysScreen({super.key, required this.device});

  final DeviceRow device;

  @override
  State<KeysScreen> createState() => _KeysScreenState();
}

class _KeysScreenState extends State<KeysScreen> {
  DeviceKeys? _local;
  int? _highWater;
  bool _busy = false;

  DeviceRow get device => widget.device;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final devices = await KeyStore.instance.devices();
    final hw = await KeyStore.instance.highWater();
    if (!mounted) return;
    setState(() {
      _local = devices[device.deviceNo];
      _highWater = hw[device.deviceNo];
    });
  }

  /// Binds device_no to this devices.id on the phone (trusted local mapping).
  DeviceKeys _entry(Map<int, DeviceKeys> m) {
    final d = m.putIfAbsent(device.deviceNo, () => DeviceKeys(deviceNo: device.deviceNo));
    if (d.deviceId != null && d.deviceId != device.id) {
      throw StateError('device_no ${device.deviceNo} is already bound to device row ${d.deviceId} on this phone');
    }
    d.deviceId = device.id;
    d.name = device.name;
    return d;
  }

  int _nextKeyVersion() {
    final local = _local;
    if (local == null || local.keys.isEmpty) return math.max(1, device.keyVersion);
    return local.currentKeyVersion + 1;
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _busy = true);
    try {
      await action();
    } catch (e) {
      _snack('$e');
    } finally {
      await _load();
      if (mounted) setState(() => _busy = false);
    }
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg), duration: const Duration(seconds: 6)));
  }

  // ---------------------------------------------------------------- Stage A

  Future<void> _useStageAKey() => _run(() async {
        await KeyStore.instance.updateDevices((m) {
          final d = _entry(m);
          final existing = d.keys[stageAKeyVersion];
          if (existing != null && toHex(existing) != toHex(stageATestKey)) {
            throw StateError('key_version $stageAKeyVersion already holds a different key');
          }
          d.keys[stageAKeyVersion] = stageATestKey;
        });
        _snack('Stage A test key stored as key_version $stageAKeyVersion (testing only).');
      });

  // ---------------------------------------------------------------- Stage B / D

  Future<({String ssid, String pass})?> _askWifi({required bool optional}) async {
    final ssid = TextEditingController(), pass = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Wi-Fi for the device'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          Text(optional
              ? 'Leave empty to keep the Wi-Fi the device already uses.'
              : 'The network the ESP32 should join (2.4 GHz).'),
          TextField(controller: ssid, decoration: const InputDecoration(labelText: 'SSID')),
          TextField(controller: pass, decoration: const InputDecoration(labelText: 'Password'), obscureText: true),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Continue')),
        ],
      ),
    );
    if (ok != true) return null;
    return (ssid: ssid.text.trim(), pass: pass.text);
  }

  /// Generates key_version N, stores it on the phone first, then sends it to the ESP32 SoftAP.
  Future<void> _provisionOverWifi() async {
    final rotating = (_local?.keys.isNotEmpty ?? false);
    final wifi = await _askWifi(optional: rotating);
    if (wifi == null) return;
    final ready = await _confirm(
      'Put the device in setup mode',
      '1. Reset the ESP32 and hold BOOT within 3 s (or it starts in setup mode by itself when it has no key).\n'
          '2. In the phone Wi-Fi settings join "HumMon-Setup-${device.deviceNo}" (password = SETUP_AP_PASS in config.h). '
          'If Android says the network has no internet, choose to stay connected, and turn mobile data off.\n'
          '3. Come back and tap Send.',
      'Send',
    );
    if (!ready) return;

    await _run(() async {
      final kv = _nextKeyVersion();
      final key = generateMasterKey();
      final payload = ProvisioningPayload(
          deviceNo: device.deviceNo, keyVersion: kv, key: key, ssid: wifi.ssid, pass: wifi.pass);
      await KeyStore.instance.updateDevices((m) => _entry(m).keys[kv] = key);

      final ProvisioningReply reply;
      try {
        reply = await _send(payload);
      } on FormatException catch (e) {
        // The device answered and refused: the key was never installed, so forget it.
        await KeyStore.instance.updateDevices((m) => m[device.deviceNo]?.keys.remove(kv));
        throw 'Device refused the key: ${e.message}';
      } catch (e) {
        throw 'No answer from the device ($e). The new key v$kv is kept on this phone in case the device '
            'received it; check the serial monitor for "PROVISIONED".';
      }
      if (reply.deviceNo != device.deviceNo || reply.keyVersion != kv) {
        throw 'Unexpected reply: device_no ${reply.deviceNo}, kv ${reply.keyVersion}';
      }
      await KeyStore.instance.updateDevices((m) => m[device.deviceNo]!.keyStart[kv] = reply.nextCounter);
      await _afterNewKey(kv, reply.nextCounter);
    });
  }

  Future<ProvisioningReply> _send(ProvisioningPayload p) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 8);
    try {
      final req = await client.postUrl(Uri.parse(deviceSetupUrl));
      req.headers.contentType = ContentType.json;
      req.write(p.encode());
      final res = await req.close().timeout(const Duration(seconds: 10));
      final body = await res.transform(utf8.decoder).join();
      return ProvisioningReply.decode(body);
    } finally {
      client.close(force: true);
    }
  }

  Future<void> _afterNewKey(int kv, int? nextCounter) async {
    if (!mounted) return;
    final behind = nextCounter != null && _highWater != null && nextCounter <= _highWater!;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Key v$kv installed'),
        content: Text([
          'Reconnect the phone to your normal Wi-Fi / mobile data.',
          if (device.keyVersion != kv)
            'In Supabase set devices.key_version = $kv for device_no ${device.deviceNo} '
                '(supabase/03_key_lifecycle.sql). The phone keeps the old keys so older rows still verify.',
          if (nextCounter != null) 'Packets under older keys with counter >= $nextCounter are now rejected as stale.',
          if (behind)
            'Warning: the device counter ($nextCounter) is not above the last counter this phone saw ($_highWater). '
                'If you erased the device flash, use "Reset replay state".',
        ].join('\n\n')),
        actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('OK'))],
      ),
    );
  }

  // ---------------------------------------------------------------- Stage C

  Future<void> _showProvisioningQr() async {
    final rotating = (_local?.keys.isNotEmpty ?? false);
    final wifi = await _askWifi(optional: rotating);
    if (wifi == null) return;
    final kv = _nextKeyVersion();
    final key = generateMasterKey();
    final payload = ProvisioningPayload(
        deviceNo: device.deviceNo, keyVersion: kv, key: key, ssid: wifi.ssid, pass: wifi.pass);
    try {
      await KeyStore.instance.updateDevices((m) => _entry(m).keys[kv] = key);
    } catch (e) {
      _snack('$e');
      return;
    }
    await _load();
    if (!mounted) return;
    final text = payload.encode();
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Provisioning QR (key v$kv)'),
        content: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            SizedBox(width: 240, height: 240, child: QrImageView(data: text, backgroundColor: Colors.white)),
            const SizedBox(height: 8),
            const Text('Contains the secret key and Wi-Fi password. The device setup mode consumes this text: '
                'scan it and paste it into the serial monitor while the ESP32 is in setup mode, then press Enter. '
                'Do not photograph or share it.'),
          ]),
        ),
        actions: [
          TextButton(
            onPressed: () => Clipboard.setData(ClipboardData(text: text)),
            child: const Text('Copy text'),
          ),
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Done')),
        ],
      ),
    );
    await _afterNewKey(kv, null);
  }

  // ---------------------------------------------------------------- backup / import

  Future<void> _exportKeys() async {
    final local = _local;
    if (local == null || local.keys.isEmpty) return;
    final ok = await _confirm('Show all keys as a QR code?',
        'Anyone who scans it can decrypt every reading of this device. Use it only to copy the keys to your own second phone.',
        'Show');
    if (!ok || !mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Key backup'),
        content: SizedBox(
          width: 260,
          height: 260,
          child: QrImageView(data: encodeKeyBackup(local), backgroundColor: Colors.white),
        ),
        actions: [
          TextButton(
            onPressed: () => Clipboard.setData(ClipboardData(text: encodeKeyBackup(local))),
            child: const Text('Copy backup text'),
          ),
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Done')),
        ],
      ),
    );
  }

  Future<void> _importKeys() async {
    final text = await Navigator.push<String>(context, MaterialPageRoute(builder: (_) => const ScanScreen()));
    if (text == null) return;
    await _run(() async {
      final DeviceKeys imported;
      try {
        imported = decodeKeyBackup(text);
      } on FormatException catch (e) {
        throw 'Not a key backup QR: ${e.message}';
      }
      if (imported.deviceNo != device.deviceNo) {
        throw 'This backup is for device_no ${imported.deviceNo}, not ${device.deviceNo}';
      }
      if (imported.deviceId != null && imported.deviceId != device.id) {
        throw 'This backup belongs to another device row (${imported.deviceId})';
      }
      await KeyStore.instance.updateDevices((m) {
        final d = _entry(m);
        for (final e in imported.keys.entries) {
          final have = d.keys[e.key];
          if (have != null && toHex(have) != toHex(e.value)) {
            throw StateError('key_version ${e.key} differs from the key already on this phone');
          }
          d.keys[e.key] = Uint8List.fromList(e.value);
        }
        for (final e in imported.keyStart.entries) {
          d.keyStart[e.key] = math.min(d.keyStart[e.key] ?? e.value, e.value);
        }
      });
      _snack('Imported ${imported.keys.length} key(s).');
    });
  }

  Future<void> _resetReplayState() async {
    final ok = await _confirm('Reset replay state?',
        'Only after erasing the device flash or deleting rows yourself. Otherwise a rollback warning is real.',
        'Reset');
    if (!ok) return;
    await _run(() => KeyStore.instance.updateHighWater((m) => m.remove(device.deviceNo)));
  }

  Future<bool> _confirm(String title, String body, String action) async =>
      await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(title),
          content: Text(body),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(action)),
          ],
        ),
      ) ??
      false;

  // ---------------------------------------------------------------- UI

  @override
  Widget build(BuildContext context) {
    final local = _local;
    final boundElsewhere = local?.deviceId != null && local!.deviceId != device.id;
    final versions = (local?.keys.keys.toList() ?? <int>[])..sort();
    return Scaffold(
      appBar: AppBar(title: Text('Keys: ${device.name}')),
      body: AbsorbPointer(
        absorbing: _busy,
        child: ListView(padding: const EdgeInsets.all(12), children: [
          if (_busy) const LinearProgressIndicator(),
          Card(
            child: ListTile(
              title: Text('device_no ${device.deviceNo}'),
              subtitle: Text('Server: key_version ${device.keyVersion}${device.revoked ? ', REVOKED' : ''}\n'
                  'Phone: ${versions.isEmpty ? 'no keys' : 'current key v${local!.currentKeyVersion}'}'
                  '${_highWater != null ? '\nLast counter seen: $_highWater' : ''}'),
              isThreeLine: true,
            ),
          ),
          if (boundElsewhere)
            Card(
              color: Colors.red.withValues(alpha: 0.1),
              child: ListTile(
                title: Text('device_no ${device.deviceNo} is bound to another device row on this phone (${local.deviceId}).'),
              ),
            ),
          for (final v in versions)
            ListTile(
              leading: const Icon(Icons.vpn_key),
              title: Text('key v$v  fingerprint ${keyFingerprint(local!.keys[v]!)}'),
              subtitle: Text(local.keyStart[v] != null
                  ? 'used from counter ${local.keyStart[v]}'
                  : (v == stageAKeyVersion && toHex(local.keys[v]!) == toHex(stageATestKey) ? 'Stage A test key' : 'start counter not known yet')),
            ),
          const Divider(),
          _action(Icons.science, 'Stage A: use the hard-coded test key', 'Matches MASTER in firmware config.h. Testing only.',
              boundElsewhere ? null : _useStageAKey),
          _action(Icons.wifi_tethering, versions.isEmpty ? 'Stage B: generate key and send to device' : 'Stage D: rotate key (send new key to device)',
              'Random 16-byte key, delivered over the ESP32 setup Wi-Fi.', boundElsewhere ? null : _provisionOverWifi),
          _action(Icons.qr_code_2, 'Stage C: show provisioning QR', 'device_no + key + Wi-Fi, consumed by the device setup mode.',
              boundElsewhere ? null : _showProvisioningQr),
          _action(Icons.qr_code, 'Export keys to another phone', 'Shows a QR with all keys of this device.',
              versions.isEmpty ? null : _exportKeys),
          _action(Icons.qr_code_scanner, 'Import keys (scan QR)', 'Scan the export QR from your other phone.',
              boundElsewhere ? null : _importKeys),
          _action(Icons.restart_alt, 'Reset replay state', 'Forget the last counter seen for this device.',
              _highWater == null ? null : _resetReplayState),
          const Divider(),
          const ListTile(
            leading: Icon(Icons.block),
            title: Text('Stage E: revoke'),
            subtitle: Text('Set revoked = true in Supabase (03_key_lifecycle.sql); RLS then blocks inserts. '
                'Then rotate the key here before un-revoking.'),
          ),
        ]),
      ),
    );
  }

  Widget _action(IconData icon, String title, String subtitle, VoidCallback? onTap) => ListTile(
        leading: Icon(icon),
        title: Text(title),
        subtitle: Text(subtitle),
        enabled: onTap != null,
        onTap: onTap,
      );
}
