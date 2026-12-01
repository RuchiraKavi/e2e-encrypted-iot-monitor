import 'dart:async';
import 'dart:math' as math;

import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import 'package:hummon_core/hummon_core.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../config.dart';
import '../key_store.dart';
import '../models.dart';
import '../widgets/status_badge.dart';
import 'keys_screen.dart';

class DeviceScreen extends StatefulWidget {
  const DeviceScreen({super.key, required this.device});

  final DeviceRow device;

  @override
  State<DeviceScreen> createState() => _DeviceScreenState();
}

class _DeviceScreenState extends State<DeviceScreen> {
  static const _ink = Color(0xFF1A3330);
  static const _muted = Color(0xFF4A6B66);
  static const _teal = Color(0xFF1F7A6E);
  static const _tealDeep = Color(0xFF145A52);
  static const _panelBg = Color(0xFFF7FBFA);
  static const _temp = Color(0xFFC45C26);

  final _client = Supabase.instance.client;
  RealtimeChannel? _channel;
  Timer? _debounce;

  List<VerifiedReading> _results = [];
  DeviceKeys? _local;
  bool _loading = true;
  bool _showHumidity = true;
  String? _error;

  /// High-water mark stored on the phone that the newest rows no longer reach.
  int? _rolledBackFrom;
  int? _seenNow;

  /// Row id -> when it arrived over Realtime (Step 9 end-to-end latency).
  final _arrivals = <int, DateTime>{};

  @override
  void initState() {
    super.initState();
    _reload();
    _channel = _client
        .channel('readings-${widget.device.id}')
        .onPostgresChanges(
          event: PostgresChangeEvent.all,
          schema: 'public',
          table: 'readings',
          callback: (p) {
            if (p.eventType == PostgresChangeEvent.insert && p.newRecord['id'] is num) {
              _arrivals[(p.newRecord['id'] as num).toInt()] = DateTime.now();
            }
            // Any insert, edit or delete: re-check the whole window in order.
            _debounce?.cancel();
            _debounce = Timer(const Duration(milliseconds: 400), _reload);
          },
        )
        .subscribe();
  }

  @override
  void dispose() {
    _debounce?.cancel();
    if (_channel != null) _client.removeChannel(_channel!);
    super.dispose();
  }

  Future<void> _reload() async {
    try {
      final data = await _client
          .from('readings')
          .select('id, device_id, counter, key_version, payload, created_at')
          .eq('device_id', widget.device.id)
          .order('id', ascending: false)
          .limit(readingWindow);
      final rows = data.map(ReadingRow.fromJson).toList().reversed.toList();

      final devices = await KeyStore.instance.devices();
      final local = devices.values.where((d) => d.deviceId == widget.device.id).firstOrNull;
      final verifier = ReadingVerifier(devices);
      final results = verifier.checkAll(rows);

      int? rolledBackFrom, seen;
      if (local != null) {
        final no = local.deviceNo;
        seen = verifier.lastCounters[no];
        final hw = await KeyStore.instance.highWater();
        final stored = hw[no];
        if (stored != null && rolledBackDevices(stored: {no: stored}, seenNow: {no: ?seen}).isNotEmpty) {
          rolledBackFrom = stored;
        } else if (seen != null && (stored == null || seen > stored)) {
          final s = seen;
          await KeyStore.instance.updateHighWater((m) => m[no] = math.max(m[no] ?? 0, s));
        }
        await _learnKeyStarts(no, results);
      }

      if (!mounted) return;
      setState(() {
        _results = results;
        _local = local;
        _rolledBackFrom = rolledBackFrom;
        _seenNow = seen;
        _loading = false;
        _error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = '$e';
      });
    }
  }

  /// First authenticated counter per key_version, for keys delivered by QR where the device's
  /// next_counter reply was not seen. Never raises an existing value.
  Future<void> _learnKeyStarts(int deviceNo, List<VerifiedReading> results) async {
    final firstSeen = <int, int>{};
    for (final r in results) {
      if (!r.status.trusted || r.deviceNo != deviceNo) continue;
      firstSeen[r.keyVersion!] = math.min(firstSeen[r.keyVersion!] ?? r.counter!, r.counter!);
    }
    final local = (await KeyStore.instance.devices())[deviceNo];
    if (local == null) return;
    final learn = {
      for (final e in firstSeen.entries)
        if (e.key > 1 && (local.keyStart[e.key] == null || e.value < local.keyStart[e.key]!)) e.key: e.value,
    };
    if (learn.isEmpty) return;
    await KeyStore.instance.updateDevices((m) => m[deviceNo]?.keyStart.addAll(learn));
  }

  Future<void> _resetReplayState() async {
    final no = _local?.deviceNo;
    if (no == null) return;
    await KeyStore.instance.updateHighWater((m) => m.remove(no));
    _reload();
  }

  @override
  Widget build(BuildContext context) {
    final trusted = _results.where((r) => r.status.trusted).toList();
    final latest = trusted.isEmpty ? null : trusted.last;
    final counts = <ReadingStatus, int>{};
    for (final r in _results) {
      counts[r.status] = (counts[r.status] ?? 0) + 1;
    }
    final latencies = [
      for (final r in trusted)
        if (_arrivals[r.row.id] != null) _arrivals[r.row.id]!.difference(r.time!),
    ];

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.device.name),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), onPressed: _reload),
          IconButton(
            icon: const Icon(Icons.key),
            onPressed: () async {
              await Navigator.push(
                  context, MaterialPageRoute(builder: (_) => KeysScreen(device: widget.device)));
              _reload();
            },
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _reload,
        child: ListView(padding: const EdgeInsets.all(12), children: [
          if (_loading) const LinearProgressIndicator(),
          if (_error != null) _banner(Colors.red, 'Could not load readings: $_error'),
          if (widget.device.revoked) _banner(Colors.grey, 'This device is revoked: the server rejects its inserts.'),
          if (!_loading && _local == null)
            _banner(Colors.orange, 'No keys for this device on this phone. Tap the key icon to set up keys.'),
          if (_rolledBackFrom != null)
            _banner(
              Colors.red,
              'Rollback or deletion: this phone already saw counter $_rolledBackFrom, but the newest '
              'verified reading on the server has counter ${_seenNow ?? 'none'}. Reset only if you '
              'erased the device flash or deleted rows yourself.',
              action: TextButton(onPressed: _resetReplayState, child: const Text('Reset')),
            ),
          _summary(latest, counts, latencies),
          const SizedBox(height: 12),
          _chart(trusted),
          const SizedBox(height: 12),
          for (final r in _results.reversed) _readingTile(r),
        ]),
      ),
    );
  }

  Widget _banner(Color color, String text, {Widget? action}) => Card(
        color: color.withValues(alpha: 0.12),
        child: ListTile(title: Text(text), trailing: action),
      );

  Widget _summary(VerifiedReading? latest, Map<ReadingStatus, int> counts, List<Duration> latencies) {
    final avgLatency = latencies.isEmpty
        ? null
        : Duration(milliseconds: latencies.map((d) => d.inMilliseconds).reduce((a, b) => a + b) ~/ latencies.length);
    return _panel(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        if (latest == null)
          Text(
            'No verified readings yet.',
            style: GoogleFonts.dmSans(fontSize: 15, color: _muted),
          )
        else ...[
          Row(children: [
            Expanded(
              child: _metricTile(
                value: '${latest.humidity!.toStringAsFixed(1)}%',
                label: 'Humidity',
                accent: _teal,
                icon: Icons.water_drop_outlined,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _metricTile(
                value: '${latest.temperature!.toStringAsFixed(1)}°C',
                label: 'Temperature',
                accent: _temp,
                icon: Icons.thermostat_outlined,
              ),
            ),
          ]),
          const SizedBox(height: 12),
          Text(
            'Measured ${dateTime(latest.time!)} · from encrypted packet',
            style: GoogleFonts.dmSans(fontSize: 12.5, color: _muted),
          ),
        ],
        const SizedBox(height: 12),
        Wrap(spacing: 8, runSpacing: 8, children: [
          for (final s in ReadingStatus.values)
            if ((counts[s] ?? 0) > 0)
              Row(mainAxisSize: MainAxisSize.min, children: [
                StatusBadge(s),
                const SizedBox(width: 4),
                Text('${counts[s]}', style: GoogleFonts.dmSans(fontSize: 12, color: _muted)),
              ]),
        ]),
        if (avgLatency != null) ...[
          const SizedBox(height: 10),
          Text(
            'Sensor → app: ${(avgLatency.inMilliseconds / 1000).toStringAsFixed(1)} s avg '
            '(${latencies.length} live)',
            style: GoogleFonts.dmSans(fontSize: 12.5, color: _muted),
          ),
        ],
      ]),
    );
  }

  Widget _metricTile({
    required String value,
    required String label,
    required Color accent,
    required IconData icon,
  }) {
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 12, 12, 10),
      decoration: BoxDecoration(
        color: accent.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: accent.withValues(alpha: 0.16)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Icon(icon, size: 18, color: accent),
        const SizedBox(height: 8),
        Text(
          value,
          style: GoogleFonts.fraunces(
            fontSize: 28,
            height: 1.05,
            fontWeight: FontWeight.w600,
            color: _ink,
          ),
        ),
        const SizedBox(height: 2),
        Text(label, style: GoogleFonts.dmSans(fontSize: 12.5, color: _muted)),
      ]),
    );
  }

  Widget _panel({required Widget child}) {
    return Material(
      color: _panelBg,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(color: _teal.withValues(alpha: 0.12)),
      ),
      child: Padding(padding: const EdgeInsets.all(16), child: child),
    );
  }

  Widget _chart(List<VerifiedReading> trusted) {
    if (trusted.length < 2) {
      return _panel(
        child: Row(children: [
          Icon(Icons.show_chart_rounded, color: _teal.withValues(alpha: 0.7)),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              trusted.isEmpty
                  ? 'Chart appears after two verified readings arrive.'
                  : 'Need one more verified reading to draw the chart.',
              style: GoogleFonts.dmSans(fontSize: 13.5, height: 1.35, color: _muted),
            ),
          ),
        ]),
      );
    }

    final pts = [...trusted]..sort((a, b) => a.time!.compareTo(b.time!));
    final t0 = pts.first.time!.millisecondsSinceEpoch;
    final accent = _showHumidity ? _teal : _temp;
    final unit = _showHumidity ? '%' : '°C';
    final spots = [
      for (final r in pts)
        FlSpot(
          (r.time!.millisecondsSinceEpoch - t0) / 60000.0,
          _showHumidity ? r.humidity! : r.temperature!,
        ),
    ];
    final maxX = spots.last.x <= 0 ? 1.0 : spots.last.x;
    final ys = spots.map((s) => s.y).toList();
    final minY = ys.reduce(math.min);
    final maxY = ys.reduce(math.max);
    final pad = math.max(1.0, (maxY - minY) * 0.18);
    final chartMinY = minY - pad;
    final chartMaxY = maxY + pad;
    final xInterval = maxX / 4 <= 0 ? 1.0 : maxX / 4;
    final yInterval = math.max(1.0, (chartMaxY - chartMinY) / 4);

    return _panel(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(
                  _showHumidity ? 'Humidity trend' : 'Temperature trend',
                  style: GoogleFonts.fraunces(
                    fontSize: 20,
                    fontWeight: FontWeight.w600,
                    color: _ink,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  '${pts.length} verified · ${minY.toStringAsFixed(1)}$unit – ${maxY.toStringAsFixed(1)}$unit',
                  style: GoogleFonts.dmSans(fontSize: 12.5, color: _muted),
                ),
              ]),
            ),
            _metricToggle(),
          ],
        ),
        const SizedBox(height: 16),
        SizedBox(
          height: 240,
          child: LineChart(
            LineChartData(
              minX: 0,
              maxX: maxX,
              minY: chartMinY,
              maxY: chartMaxY,
              clipData: const FlClipData.all(),
              gridData: FlGridData(
                show: true,
                drawVerticalLine: false,
                horizontalInterval: yInterval,
                getDrawingHorizontalLine: (v) => FlLine(
                  color: _teal.withValues(alpha: 0.08),
                  strokeWidth: 1,
                ),
              ),
              borderData: FlBorderData(show: false),
              lineTouchData: LineTouchData(
                handleBuiltInTouches: true,
                touchTooltipData: LineTouchTooltipData(
                  getTooltipColor: (_) => _ink.withValues(alpha: 0.92),
                  tooltipBorderRadius: BorderRadius.circular(10),
                  tooltipPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                  getTooltipItems: (touched) => [
                    for (final t in touched)
                      LineTooltipItem(
                        '${t.y.toStringAsFixed(1)}$unit\n${hhmm(DateTime.fromMillisecondsSinceEpoch(t0 + (t.x * 60000).round()))}',
                        GoogleFonts.dmSans(
                          color: Colors.white,
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                          height: 1.35,
                        ),
                      ),
                  ],
                ),
                getTouchedSpotIndicator: (bar, indexes) => [
                  for (final _ in indexes)
                    TouchedSpotIndicatorData(
                      FlLine(color: accent.withValues(alpha: 0.35), strokeWidth: 1.2),
                      FlDotData(
                        show: true,
                        getDotPainter: (spot, percent, barData, index) => FlDotCirclePainter(
                          radius: 5,
                          color: Colors.white,
                          strokeWidth: 2.5,
                          strokeColor: accent,
                        ),
                      ),
                    ),
                ],
              ),
              titlesData: FlTitlesData(
                topTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                rightTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                leftTitles: AxisTitles(
                  sideTitles: SideTitles(
                    showTitles: true,
                    reservedSize: 40,
                    interval: yInterval,
                    getTitlesWidget: (v, meta) {
                      if (v == meta.min || v == meta.max) return const SizedBox.shrink();
                      return Padding(
                        padding: const EdgeInsets.only(right: 6),
                        child: Text(
                          v.toStringAsFixed(v.abs() >= 10 ? 0 : 1),
                          style: GoogleFonts.dmSans(fontSize: 10.5, color: _muted),
                          textAlign: TextAlign.right,
                        ),
                      );
                    },
                  ),
                ),
                bottomTitles: AxisTitles(
                  sideTitles: SideTitles(
                    showTitles: true,
                    reservedSize: 28,
                    interval: xInterval,
                    getTitlesWidget: (v, meta) {
                      if (v < 0 || v > maxX + 0.01) return const SizedBox.shrink();
                      return Padding(
                        padding: const EdgeInsets.only(top: 8),
                        child: Text(
                          hhmm(DateTime.fromMillisecondsSinceEpoch(t0 + (v * 60000).round())),
                          style: GoogleFonts.dmSans(fontSize: 10.5, color: _muted),
                        ),
                      );
                    },
                  ),
                ),
              ),
              lineBarsData: [
                LineChartBarData(
                  spots: spots,
                  isCurved: true,
                  curveSmoothness: 0.18,
                  barWidth: 2.6,
                  color: accent,
                  isStrokeCapRound: true,
                  dotData: FlDotData(
                    show: spots.length <= 40,
                    getDotPainter: (spot, percent, barData, index) => FlDotCirclePainter(
                      radius: 3.2,
                      color: accent,
                      strokeWidth: 1.5,
                      strokeColor: Colors.white,
                    ),
                  ),
                  belowBarData: BarAreaData(
                    show: true,
                    gradient: LinearGradient(
                      begin: Alignment.topCenter,
                      end: Alignment.bottomCenter,
                      colors: [
                        accent.withValues(alpha: 0.28),
                        accent.withValues(alpha: 0.02),
                      ],
                    ),
                  ),
                ),
              ],
            ),
            duration: const Duration(milliseconds: 450),
            curve: Curves.easeOutCubic,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          'Tap the line for exact values · verified readings only',
          style: GoogleFonts.dmSans(fontSize: 11.5, color: _muted.withValues(alpha: 0.9)),
        ),
      ]),
    );
  }

  Widget _metricToggle() {
    Widget chip(String label, bool selected, VoidCallback onTap) {
      return GestureDetector(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 200),
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
          decoration: BoxDecoration(
            color: selected ? _tealDeep : Colors.white,
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: selected ? _tealDeep : _teal.withValues(alpha: 0.2)),
          ),
          child: Text(
            label,
            style: GoogleFonts.dmSans(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: selected ? Colors.white : _muted,
            ),
          ),
        ),
      );
    }

    return Row(mainAxisSize: MainAxisSize.min, children: [
      chip('%', _showHumidity, () {
        if (!_showHumidity) setState(() => _showHumidity = true);
      }),
      const SizedBox(width: 6),
      chip('°C', !_showHumidity, () {
        if (_showHumidity) setState(() => _showHumidity = false);
      }),
    ]);
  }

  Widget _readingTile(VerifiedReading r) {
    final showData = r.humidity != null && r.status != ReadingStatus.tampered;
    final dim = !r.status.trusted;
    final latency = r.status.trusted && _arrivals[r.row.id] != null ? _arrivals[r.row.id]!.difference(r.time!) : null;
    return Card(
      child: ListTile(
        title: Row(children: [
          StatusBadge(r.status),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              showData
                  ? '${r.humidity!.toStringAsFixed(2)} %  ${r.temperature!.toStringAsFixed(2)} °C'
                  : 'data hidden',
              style: TextStyle(
                color: dim ? Colors.grey : null,
                decoration: dim && showData ? TextDecoration.lineThrough : null,
              ),
            ),
          ),
        ]),
        subtitle: Text([
          if (r.time != null) dateTime(r.time!),
          'row ${r.row.id}${r.counter != null ? ' | counter ${r.counter} | key v${r.keyVersion}' : ''}',
          if (latency != null) 'latency ${(latency.inMilliseconds / 1000).toStringAsFixed(1)} s',
          ...r.notes,
        ].join('\n')),
        isThreeLine: true,
      ),
    );
  }
}
