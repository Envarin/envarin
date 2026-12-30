import 'dart:io';
import 'dart:ui';
import 'package:flutter_test/flutter_test.dart';
import 'package:envarin_lab/style.dart';

void main() {
  test('Render the Envarin app mark from the workspace painter', () async {
    for (final px in [16, 32, 64, 128, 256, 512, 1024]) {
      final rec = PictureRecorder();
      final canvas = Canvas(rec)..scale(px / 100);
      final bounds = const Rect.fromLTWH(6, 6, 88, 88);
      canvas.drawRRect(
        RRect.fromRectAndRadius(bounds, const Radius.circular(20)),
        Paint()
          ..shader = Gradient.linear(bounds.topLeft, bounds.bottomRight, [
            const Color(0xff183c70),
            navy,
          ]),
      );
      canvas.translate(19, 19);
      const Brand().paint(canvas, const Size.square(62));
      final picture = rec.endRecording();
      final image = await picture.toImage(px, px);
      final data = await image.toByteData(format: ImageByteFormat.png);
      final bytes = data!.buffer.asUint8List();
      await File(
        'macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_$px.png',
      ).writeAsBytes(bytes);
      if (px == 64) await File('web/favicon.png').writeAsBytes(bytes);
      image.dispose();
      picture.dispose();
    }
  });
}
