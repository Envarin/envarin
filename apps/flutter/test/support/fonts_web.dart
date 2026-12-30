import 'dart:ui_web' show TestEnvironment;
import 'package:flutter_test/flutter_test.dart';

// The web tester otherwise replaces every loaded family with a square font.
void enableAppFonts() {
  final saved = TestEnvironment.instance;
  TestEnvironment.setUp(
    TestEnvironment(
      ignorePlatformMessages: saved.ignorePlatformMessages,
      forceTestFonts: false,
      disableFontFallbacks: saved.disableFontFallbacks,
      keepSemanticsDisabledOnUpdate: saved.keepSemanticsDisabledOnUpdate,
      defaultToTestUrlStrategy: saved.defaultToTestUrlStrategy,
    ),
  );
  addTearDown(() => TestEnvironment.setUp(saved));
}
