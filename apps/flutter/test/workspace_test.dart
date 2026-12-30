import 'support/fonts_native.dart'
    if (dart.library.js_interop) 'support/fonts_web.dart';
import 'package:http/http.dart' as http;
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:envarin_lab/style.dart';
import 'package:flutter/services.dart';
import 'package:envarin_lab/dashboard.dart';
import 'package:envarin_lab/workspace.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async {
    enableAppFonts();
    for (final font in ['Inter', 'PlexMono']) {
      final bytes = kIsWeb
          ? ByteData.sublistView(
              await http.readBytes(
                Uri.parse(
                  const String.fromEnvironment('ENVARIN_MODULE'),
                ).resolve('$font.ttf'),
              ),
            )
          : await rootBundle.load('assets/fonts/$font.ttf');
      await (FontLoader(font)..addFont(Future.value(bytes))).load();
    }
  });
  test('scope, masked comparison and local access rules', () async {
    final ws = await Workspace.demo();
    addTearDown(ws.close);
    ws.save('TEST_KEY', 'fixture-value', secret: true);
    final item = ws.entries().last;
    expect(item.value, isNull);
    expect(ws.compare(Environment.local)['TEST_KEY'], Difference.onlyHere);
    expect(
      ws.export('dotenv', includeSecrets: false),
      isNot(contains('TEST_KEY')),
    );
    for (final format in [
      'dotenv',
      'docker',
      'shell',
      'json',
      'ansible',
      'pod',
    ]) {
      expect(
        ws.export(format, includeSecrets: true),
        contains('fixture-value'),
      );
    }
    expect(ws.validate('123', 'x'), isNotNull);
    expect(ws.validate('TEST_KEY', 'x'), isNotNull);
    ws.select(environment: Environment.staging);
    expect(() => ws.access(item.id), throwsStateError);
    ws.save('TEST_KEY', 'fixture-value', secret: true);
    expect(ws.compare(Environment.production)['TEST_KEY'], Difference.equal);
    ws.save('TEST_KEY', 'replacement', id: ws.entries().last.id, secret: true);
    ws.select(identity: Actor.developer);
    expect(ws.compare(Environment.production)['TEST_KEY'], Difference.changed);
    expect(() => ws.access(ws.entries().last.id), throwsStateError);
    expect(() => ws.export('json', includeSecrets: true), throwsStateError);
    expect(
      () => ws.save('TEST_KEY', 'x', secret: false, id: ws.entries().last.id),
      throwsStateError,
    );
    expect(() => ws.remove(ws.entries().last.id), throwsStateError);
    ws.save('STAGING_PORT', '14', secret: false);
    ws.select(environment: Environment.production);
    expect(() => ws.save('PROD', 'xyz', secret: false), throwsStateError);
    ws.select(identity: Actor.owner);
    expect(ws.access(item.id), 'fixture-value');
    expect(ws.events.toString(), isNot(contains('fixture-value')));
    ws.remove(item.id);
    expect(() => ws.access(item.id), throwsStateError);
    ws.close();
    expect(() => ws.entries(), throwsStateError);
  });

  Future<void> start(WidgetTester t) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(1360, 960);
    addTearDown(t.view.resetPhysicalSize);
    addTearDown(t.view.resetDevicePixelRatio);
    final ws = await t.runAsync(Workspace.demo);
    addTearDown(ws!.close);
    await t.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Dashboard(ws, end: () {}),
      ),
    );
    await t.pumpAndSettle();
  }

  testWidgets('hide on timeout, identity switch and environment change', (
    t,
  ) async {
    await start(t);
    final reveal = find.byTooltip('Reveal for 15 seconds');
    expect(find.textContaining('demo_'), findsNothing);
    await t.tap(reveal.first);
    await t.pump();
    expect(find.textContaining('demo_'), findsOneWidget);
    await t.pump(const Duration(seconds: 16));
    expect(find.textContaining('demo_'), findsNothing);
    await t.tap(reveal.first);
    await t.pumpAndSettle();
    await t.tap(find.text('Production'));
    await t.pumpAndSettle();
    await t.tap(find.text('Staging').last);
    await t.pumpAndSettle();
    expect(find.textContaining('demo_'), findsNothing);
    expect(find.text('debug'), findsOneWidget);
    await t.tap(reveal.first);
    await t.pumpAndSettle();
    await t.tap(find.text('Maya Chen'));
    await t.pumpAndSettle();
    await t.tap(find.byType(CheckedPopupMenuItem<Actor>).last);
    await t.pumpAndSettle();
    expect(find.textContaining('demo_'), findsNothing);
    expect(find.text('Export'), findsNothing);
    expect(reveal, findsNothing);
    await t.tap(find.text('Compare').first);
    await t.pumpAndSettle();
    expect(find.text('Different'), findsWidgets);
    expect(find.textContaining('demo_'), findsNothing);
  });

  testWidgets('create, search, update, delete and switch projects', (t) async {
    await start(t);
    Future<void> tap(String text) async {
      await t.tap(find.text(text).first);
      await t.pumpAndSettle();
    }

    await tap('Add entry');
    await t.enterText(find.byType(TextField).at(1), 'ABC_VERSION');
    await t.enterText(find.byType(TextField).last, 'v2');
    await tap('Save entry');
    expect(find.text('v2'), findsOneWidget);
    await tap('ABC_VERSION');
    await tap('Edit');
    await t.enterText(find.byType(TextField).last, 'v3');
    await tap('Save entry');
    expect(find.text('v3'), findsOneWidget);
    await t.enterText(find.byType(TextField).first, 'abc_version');
    await t.pumpAndSettle();
    expect(find.text('LOG_LEVEL'), findsNothing);
    await t.tap(find.byTooltip('Entry options').first);
    await t.pumpAndSettle();
    await tap('Delete');
    await tap('Delete');
    expect(find.text('ABC_VERSION'), findsNothing);
    await tap('Core API');
    await t.tap(find.byType(CheckedPopupMenuItem<String>).last);
    await t.pumpAndSettle();
    expect(find.text('AUTH_CLIENT_ID'), findsOneWidget);
  });

  testWidgets('responsive layout at desktop, tablet and phone sizes', (
    t,
  ) async {
    await start(t);
    for (final w in [
      1440,
      1120,
      990,
      989,
      800,
      728,
      680,
      621,
      550,
      450,
      390,
      350,
      320,
    ]) {
      t.view.physicalSize = Size(w.toDouble(), 780);
      await t.pumpAndSettle();
      expect(t.takeException(), isNull, reason: 'Width $w');
    }
    await t.tap(find.byTooltip('Open navigation'));
    await t.pumpAndSettle();
    await t.tap(find.text('Environments'));
    await t.pumpAndSettle();
    await t.tap(find.text('Local'));
    await t.pumpAndSettle();
    expect(find.text('http://localhost:8080'), findsOneWidget);
  });
}
