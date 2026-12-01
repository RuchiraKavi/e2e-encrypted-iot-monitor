import 'package:flutter/material.dart';
import 'package:hummon_core/hummon_core.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../key_store.dart';
import '../models.dart';
import 'device_screen.dart';
import 'keys_screen.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  List<DeviceRow>? _devices;
  Map<int, DeviceKeys> _keys = {};
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final rows = await Supabase.instance.client
          .from('devices')
          .select('id, device_no, name, key_version, revoked')
          .order('device_no');
      final keys = await KeyStore.instance.devices();
      setState(() {
        _devices = rows.map(DeviceRow.fromJson).toList();
        _keys = keys;
        _error = null;
      });
    } catch (e) {
      setState(() => _error = '$e');
    }
  }

  Future<void> _open(Widget screen) async {
    await Navigator.push(context, MaterialPageRoute(builder: (_) => screen));
    _load();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Humidity monitors'),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), onPressed: _load),
          IconButton(
            icon: const Icon(Icons.logout),
            tooltip: 'Sign out',
            onPressed: () => Supabase.instance.client.auth.signOut(),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(children: [
          if (_error != null) ListTile(title: Text('Could not load devices'), subtitle: Text(_error!)),
          if (_devices == null && _error == null) const LinearProgressIndicator(),
          if (_devices != null && _devices!.isEmpty)
            const ListTile(
              title: Text('No devices'),
              subtitle: Text('Insert a row into the devices table with owner_id = your user (supabase/02_add_device.sql).'),
            ),
          for (final d in _devices ?? <DeviceRow>[]) _tile(d),
        ]),
      ),
    );
  }

  Widget _tile(DeviceRow d) {
    final local = _keys[d.deviceNo];
    final bound = local != null && local.deviceId == d.id;
    final keyInfo = local == null || local.keys.isEmpty
        ? 'no keys on this phone'
        : !bound
            ? 'device_no ${d.deviceNo} is bound to another device row on this phone'
            : 'keys: v${(local.keys.keys.toList()..sort()).join(', v')}';
    final mismatch = bound && local.currentKeyVersion != d.keyVersion
        ? ' | server key_version ${d.keyVersion} != phone v${local.currentKeyVersion}'
        : '';
    return ListTile(
      leading: Icon(Icons.water_drop, color: d.revoked ? Colors.grey : Colors.teal),
      title: Text('${d.name}${d.revoked ? '  (revoked)' : ''}'),
      subtitle: Text('device_no ${d.deviceNo} | $keyInfo$mismatch'),
      onTap: () => _open(DeviceScreen(device: d)),
      trailing: IconButton(
        icon: const Icon(Icons.key),
        tooltip: 'Keys',
        onPressed: () => _open(KeysScreen(device: d)),
      ),
    );
  }
}
