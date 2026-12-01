import 'package:flutter/material.dart';
import 'package:hummon_core/hummon_core.dart';

class StatusBadge extends StatelessWidget {
  const StatusBadge(this.status, {super.key});

  final ReadingStatus status;

  static (String, Color, IconData) describe(ReadingStatus s) => switch (s) {
        ReadingStatus.verified => ('verified', Colors.green.shade700, Icons.verified),
        ReadingStatus.gap => ('gap', Colors.orange.shade800, Icons.warning_amber),
        ReadingStatus.replayed => ('replayed', Colors.purple.shade700, Icons.replay),
        ReadingStatus.tampered => ('tampered', Colors.red.shade700, Icons.gpp_bad),
        ReadingStatus.staleKey => ('stale key', Colors.deepOrange.shade700, Icons.key_off),
        ReadingStatus.noKey => ('no key', Colors.grey.shade700, Icons.help_outline),
      };

  @override
  Widget build(BuildContext context) {
    final (label, color, icon) = describe(status);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        border: Border.all(color: color),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(icon, size: 14, color: color),
        const SizedBox(width: 4),
        Text(label, style: TextStyle(color: color, fontWeight: FontWeight.w600, fontSize: 12)),
      ]),
    );
  }
}
