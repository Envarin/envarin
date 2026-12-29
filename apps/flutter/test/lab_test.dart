import 'dart:ui' show Size;
import 'package:envarin_lab/main.dart';
import 'package:envarin_crypto/envarin_crypto.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('closing a peer invalidates its handle and is idempotent', () async {
    final peer = await Experiment.create();
    final enrollment = peer.enroll();
    peer.close();
    peer.close();
    expect(peer.enroll, throwsStateError);
    final replacement = await Experiment.create();
    addTearDown(replacement.close);
    expect(replacement.enroll()['pin'], isNot(enrollment['pin']));
  });
  testWidgets('runs the synthetic grant twice on a narrow screen', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(const Lab());
    expect(find.text('Ready to test'), findsOneWidget);
    for (final button in ['Run experiment', 'Run with new keys']) {
      await tester.ensureVisible(find.text(button));
      await tester.pumpAndSettle();
      await tester.tap(find.text(button));
      await tester.pumpAndSettle();
      expect(find.text('Grant verified'), findsOneWidget);
      expect(find.textContaining('Values are different'), findsOneWidget);
      expect(find.textContaining('DEMO_'), findsNothing);
    }
  });
}
