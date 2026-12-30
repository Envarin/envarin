import 'dart:math' as math;
import 'package:flutter/material.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';
import 'workspace.dart';

const ink = Color(0xff16233c),
    muted = Color(0xff63728b),
    line = Color(0xffdfe5ef),
    blue = Color(0xff285de6),
    sky = Color(0xfff5f8fc);
const navy = Color(0xff0e1930),
    steel = Color(0xffa4b4ce),
    green = Color(0xff087c62);
const mono = TextStyle(
  fontFamily: 'PlexMono',
  fontSize: 13,
  fontWeight: FontWeight.w500,
);
const label = TextStyle(fontSize: 13, fontWeight: FontWeight.w600);
const small = TextStyle(fontSize: 12, color: muted);

ThemeData theme() {
  final colors = ColorScheme.fromSeed(seedColor: blue).copyWith(
    primary: blue,
    onPrimary: Colors.white,
    surface: Colors.white,
    onSurface: ink,
    onSurfaceVariant: muted,
    outline: line,
  );
  final border = RoundedRectangleBorder(borderRadius: BorderRadius.circular(9));
  final style = TextButton.styleFrom(
    shape: border,
    textStyle: label.copyWith(fontFamily: 'Inter'),
    minimumSize: const Size(0, 40),
    padding: const EdgeInsets.symmetric(horizontal: 15),
  );
  final outline = OutlineInputBorder(
    borderRadius: BorderRadius.circular(8),
    borderSide: const BorderSide(color: line),
  );
  return ThemeData(
    fontFamily: 'Inter',
    useMaterial3: true,
    colorScheme: colors,
    scaffoldBackgroundColor: sky,
    splashFactory: NoSplash.splashFactory,
    dividerColor: line,
    materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
    textTheme: ThemeData.light().textTheme.apply(
      fontFamily: 'Inter',
      bodyColor: ink,
      displayColor: ink,
    ),
    iconTheme: const IconThemeData(size: 18, color: muted),
    inputDecorationTheme: InputDecorationTheme(
      isDense: true,
      filled: true,
      fillColor: Colors.white,
      hintStyle: const TextStyle(fontSize: 13, color: Color(0xff828fa4)),
      contentPadding: const EdgeInsets.symmetric(horizontal: 13, vertical: 13),
      border: outline,
      enabledBorder: outline,
      focusedBorder: outline.copyWith(
        borderSide: const BorderSide(color: blue, width: 1.5),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: style.copyWith(
        foregroundColor: const WidgetStatePropertyAll(Colors.white),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: style.copyWith(
        backgroundColor: const WidgetStatePropertyAll(Colors.white),
        foregroundColor: const WidgetStatePropertyAll(ink),
        side: const WidgetStatePropertyAll(
          BorderSide(color: Color(0xffd5deeb)),
        ),
      ),
    ),
    snackBarTheme: const SnackBarThemeData(
      backgroundColor: navy,
      behavior: SnackBarBehavior.floating,
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: Colors.white,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: Colors.white,
      surfaceTintColor: Colors.transparent,
      elevation: 6,
      shadowColor: Colors.black26,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(11),
        side: const BorderSide(color: line),
      ),
    ),
  );
}

Color tint(Environment env) => const [
  Color(0xff38dfaf),
  Color(0xffffb95b),
  Color(0xff84afff),
  Color(0xffc6a9ff),
][env.index];

Widget action(
  IconData icon,
  String name,
  VoidCallback? onTap, {
  bool primary = false,
}) {
  final row = Row(
    mainAxisSize: MainAxisSize.min,
    children: [Icon(icon, size: 16), const SizedBox(width: 8), Text(name)],
  );
  return primary
      ? FilledButton(onPressed: onTap, child: row)
      : OutlinedButton(onPressed: onTap, child: row);
}

Widget tool(
  IconData icon,
  String tip,
  VoidCallback onTap, {
  Color color = muted,
  double size = 17,
}) => IconButton(
  onPressed: onTap,
  tooltip: tip,
  icon: Icon(icon, color: color, size: size),
  padding: EdgeInsets.zero,
  constraints: const BoxConstraints.tightFor(width: 34, height: 34),
);

Widget panel(Widget child) => Container(
  clipBehavior: Clip.antiAlias,
  decoration: BoxDecoration(
    color: Colors.white,
    borderRadius: BorderRadius.circular(13),
    border: Border.all(color: line),
    boxShadow: const [
      BoxShadow(color: Color(0x050c2547), blurRadius: 6, offset: Offset(0, 2)),
    ],
  ),
  child: Material(type: MaterialType.transparency, child: child),
);

Widget pill(String name, Color color, Color bg, {IconData? icon}) => Container(
  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
  decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(6)),
  child: Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      if (icon != null) ...[
        Icon(icon, color: color, size: 13),
        const SizedBox(width: 5),
      ],
      Flexible(
        child: Text(
          name,
          style: TextStyle(
            color: color,
            fontSize: 12,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    ],
  ),
);

Widget kind(bool secret) => secret
    ? pill(
        'Secret',
        const Color(0xff7146c7),
        const Color(0xfff3eeff),
        icon: LucideIcons.lockKeyhole,
      )
    : pill(
        'Variable',
        const Color(0xff2e62b8),
        const Color(0xffedf4ff),
        icon: LucideIcons.braces,
      );

String age(DateTime time) {
  final delta = DateTime.now().difference(time);
  if (delta.inMinutes < 1) return 'Just now';
  if (delta.inHours < 1) return '${delta.inMinutes} min ago';
  if (delta.inDays < 1) return '${delta.inHours}h ago';
  return '${delta.inDays}d ago';
}

class Brand extends CustomPainter {
  const Brand();
  @override
  void paint(Canvas canvas, Size size) {
    canvas.scale(size.width / 36, size.height / 36);
    for (int n = 2; n >= 0; n--) {
      final y = 2.0 + 9 * n;
      final path = Path()
        ..moveTo(1, 7 + y)
        ..lineTo(17, y)
        ..quadraticBezierTo(18, y - .4, 19, y)
        ..lineTo(35, 7 + y)
        ..lineTo(19, 14 + y)
        ..quadraticBezierTo(18, y + 14.4, 17, y + 14)
        ..close();
      canvas.drawPath(
        path,
        Paint()
          ..color = const [
            Color(0xff73e0fc),
            Color(0xff489bff),
            Color(0xff4164ff),
          ][n],
      );
      if (n == 0)
        canvas.drawPath(
          Path()
            ..moveTo(18, 6)
            ..lineTo(25, 9)
            ..lineTo(18, 12)
            ..lineTo(11, 9)
            ..close(),
          Paint()..color = navy,
        );
    }
  }

  @override
  bool shouldRepaint(Brand old) => false;
}

// Perspective mesh for the environment header. All points stay local.
class Terrain extends CustomPainter {
  const Terrain();
  @override
  void paint(Canvas c, Size s) {
    final w = s.width, h = s.height;
    Offset point(double u, double v) {
      final x = u + .065 * v;
      final height =
          (1 - .55 * v) *
              (.64 * math.exp(-math.pow((u - .69) / .155, 2)) +
                  .73 * math.exp(-math.pow((u - 1.02) / .13, 2))) +
          .12 * math.sin(13 * u + v * 3.4);
      return Offset(w * x, h * (.78 + .49 * v - height));
    }

    final colors = const [
      Color(0x004285ff),
      Color(0x704986ff),
      Color(0xbb4f9bff),
      Color(0xff64dbff),
    ];
    final shader = LinearGradient(
      colors: colors,
      stops: const [.08, .44, .7, 1],
    ).createShader(Offset.zero & s);
    final pen = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = .74
      ..shader = shader;
    for (int i = 0; i < 32; i++) {
      final path = Path();
      for (var j = 0; j <= 140; j++) {
        final p = point(j / 140, i / 31);
        if (j == 0) {
          path.moveTo(p.dx, p.dy);
        } else {
          path.lineTo(p.dx, p.dy);
        }
      }
      c.drawPath(path, pen);
    }
    final cross = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = .5
      ..shader = shader
      ..color = const Color(0x7affffff);
    for (var i = 0; i <= 85; i++) {
      final path = Path();
      for (var j = 0; j <= 31; j++) {
        final p = point(i / 85, j / 31);
        if (j == 0) {
          path.moveTo(p.dx, p.dy);
        } else {
          path.lineTo(p.dx, p.dy);
        }
      }
      c.drawPath(path, cross);
    }
    for (final pos in [
      (42, 5),
      (51, 11),
      (58, 2),
      (64, 15),
      (72, 4),
      (77, 9),
      (80, 1),
      (57, 21),
      (33, 1),
    ]) {
      final p = point(pos.$1 / 85, pos.$2 / 31);
      c.drawCircle(
        p,
        10,
        Paint()
          ..shader = const RadialGradient(
            colors: [Color(0xb24aaaff), Color(0x001d7bff)],
          ).createShader(Rect.fromCircle(center: p, radius: 10)),
      );
      c.drawCircle(p, 1.9, Paint()..color = const Color(0xffaff7ff));
    }
  }

  @override
  bool shouldRepaint(Terrain old) => false;
}
