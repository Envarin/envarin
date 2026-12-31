import 'package:envarin_crypto/lease_profile.dart';
import 'dart:convert';
import 'package:envarin_formats/envarin_formats.dart';
import 'package:envarin_lab/connected/import_preview.dart';
import 'package:envarin_crypto/rotation_channel.dart';
import 'dart:typed_data';
import 'package:envarin_formats/schema.dart';
import 'package:file_selector/file_selector.dart';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:envarin_lab/connected/auth.dart';
import 'package:envarin_lab/connected/forms.dart';
import 'package:envarin_lab/connected/workspace.dart';
import 'package:crypto/crypto.dart';
import 'package:envarin_lab/connected/screen.dart';
import 'package:envarin_lab/style.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

void main() {
  test(
    'setup validates labels, reserved base, title size and exact initial selection',
    () {
      for (final invalid in <List<String>>[
        [],
        ['Base'],
        ['BASE CONFIGURATION'],
        ['Test', 'TEST'],
        ['Test', ' Test'],
        ['Test', 'Bad/name'],
        [for (var i = 0; i < 13; i++) 'Target $i'],
      ]) {
        expect(
          () => FirstProjectPlan(
            'Product',
            'App',
            invalid,
            invalid.firstOrNull ?? '',
          ),
          throwsFormatException,
        );
      }
      expect(
        () => FirstProjectPlan('Product', 'App', ['Stage'], 'Test'),
        throwsFormatException,
      );
      expect(
        () => FirstProjectPlan('Product', 'ü' * 65, ['Stage'], 'Stage'),
        throwsFormatException,
      );
      final labels = ['Test', 'Lab'];
      final plan = FirstProjectPlan(' Product ', ' App ', labels, 'Lab');
      labels.clear();
      expect(plan.environments, ['Test', 'Lab']);
      expect(plan.title, 'App');
      expect(plan.project, 'Product');
    },
  );

  testWidgets('guided setup keeps changes local until final confirmation', (
    tester,
  ) async {
    FirstProjectPlan? created;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: ListView(
            children: [
              FirstProjectGuide('Example Team', onCreate: (p) => created = p),
            ],
          ),
        ),
      ),
    );
    Future<void> tap(String text) async {
      final label = find.text(text).first;
      await tester.ensureVisible(label);
      await tester.pumpAndSettle();
      await tester.tap(label);
      await tester.pumpAndSettle();
    }

    await tester.enterText(find.byType(TextFormField).first, 'Store');
    await tester.enterText(find.byType(TextFormField).at(1), 'Gateway');
    await tester.enterText(find.byType(TextField).at(2), 'test');
    await tap('Add');
    expect(find.textContaining('already listed'), findsOneWidget);
    await tester.enterText(find.byType(TextField).at(2), 'Lab');
    await tap('Review setup');
    expect(find.textContaining('clear its name'), findsOneWidget);
    await tap('Add');
    await tap('Staging');
    await tap('Review setup');
    expect(find.textContaining('Open Test first'), findsOneWidget);
    expect(find.text('Gateway'), findsOneWidget);
    expect(created, isNull);
    await tap('Back');
    await tap('Review setup');
    await tap('Create project');
    expect(created!.project, 'Store');
    expect(created!.start, 'Test');
    expect(created!.environments, ['Test', 'Staging', 'Production', 'Lab']);
  });

  testWidgets(
    'narrow setup requires deliberate choice after removing the initial environment',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(360, 780));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: ListView(
              padding: const EdgeInsets.all(16),
              children: [
                FirstProjectGuide(
                  'Example Team',
                  onCreate: (_) => fail('Unexpected submission'),
                ),
              ],
            ),
          ),
        ),
      );
      await tester.enterText(find.byType(TextFormField).first, 'Store');
      await tester.tap(find.widgetWithText(FilterChip, 'Test'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Review setup'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Review setup'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Choose which environment'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'environment quorum excludes revoked approvals and flags a stale exercise',
    (tester) async {
      final state = <String, dynamic>{
        'capsule': {
          'transfer': {
            'previous': 'owner',
            'successor': 'new',
            'updates': {'one': {}, 'two': {}},
          },
          'plan': {
            'policy': {
              'rules': {
                'dev': [
                  1,
                  ['a', 'b'],
                ],
                'prod': [
                  2,
                  ['a', 'b'],
                ],
              },
            },
          },
        },
        'eligible': ['a'],
        'schedule': {'days': 30, 'due': 1},
        'exercise': {'successor': 'old', 'at': '2026-01-01'},
        'challenge': {
          'nonce': 'request',
          'kind': 'exercise',
          'expires': '4000000000',
          'votes': {'a': {}, 'b': {}},
        },
      };
      final health = QuorumStatus.from(state);
      expect(health['prod']!.approved, 1);
      expect(health['dev']!.health, 'At risk');
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: RecoveryStatusPanel(state, const {
                'dev': 'Test',
                'prod': 'Production',
              }),
            ),
          ),
        ),
      );
      expect(find.textContaining('Insufficient quorum'), findsOneWidget);
      expect(find.textContaining('Every 30 days'), findsOneWidget);
      expect(find.textContaining('Due since'), findsOneWidget);
      expect(find.textContaining('Coverage changed'), findsOneWidget);
      expect(find.textContaining('2 sets covered'), findsOneWidget);
      state['challenge']['expires'] = '1';
      expect(QuorumStatus.from(state)['prod']!.approved, 0);
    },
  );

  const supplier = {
    'project': 'API',
    'environment': 'Production',
    'outgoing': true,
    'recipient_name': 'Operator',
    'organization_id': 'org',
    'organization_name': 'Supplier',
  };
  testWidgets(
    'recovery requires distinct confirmed passwords and masks every field',
    (tester) async {
      Json? data;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  data = await form(
                    ctx,
                    'Protect replacement',
                    Task.prepareKit,
                  );
                },
                child: const Text('Start'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Start'));
      await tester.pumpAndSettle();
      final fields = find.byType(TextFormField);
      expect(fields, findsNWidgets(3));
      for (final input in tester.widgetList<TextField>(
        find.byType(TextField),
      )) {
        expect(input.obscureText, isTrue);
        expect(input.enableSuggestions, isFalse);
      }
      await tester.enterText(fields.first, 'a' * 20);
      await tester.enterText(fields.at(1), 'b' * 20);
      await tester.enterText(fields.last, 'a' * 20);
      await tester.tap(find.text('Choose file'));
      await tester.pumpAndSettle();
      expect(data, isNull);
      expect(find.text('Passwords do not match.'), findsOneWidget);
      expect(
        find.text('Choose a different password for each key.'),
        findsOneWidget,
      );
      await tester.enterText(fields.at(1), 'a' * 20);
      await tester.enterText(fields.last, 'c' * 20);
      await tester.tap(find.text('Choose file'));
      await tester.pumpAndSettle();
      expect(data?['device'], 'a' * 20);
      expect(data?['root'], 'c' * 20);
    },
  );

  testWidgets(
    'write-only proposal needs a valid ID and masks the replacement',
    (tester) async {
      ({String entry, String value})? draft;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  draft = await showDialog<({String entry, String value})>(
                    context: ctx,
                    builder: (_) => const ReplacementDialog(supplier, {
                      'revision': 4,
                      'set_id': 'test',
                    }, 'secret'),
                  );
                },
                child: const Text('Start'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Start'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(find.byType(TextField).last).obscureText,
        isTrue,
      );
      await tester.enterText(find.byType(TextFormField).last, 'synthetic');
      await tester.enterText(find.byType(TextFormField).first, 'not-an-id');
      await tester.tap(find.text('Send proposal'));
      await tester.pumpAndSettle();
      expect(find.textContaining('32-character'), findsOneWidget);
      expect(draft, isNull);
      await tester.enterText(find.byType(TextFormField).first, 'a' * 32);
      await tester.tap(find.text('Send proposal'));
      await tester.pumpAndSettle();
      expect(draft, (entry: 'a' * 32, value: 'synthetic'));
    },
  );

  testWidgets(
    'owner preview shows variable differences and suppresses secret values even when blocked',
    (tester) async {
      Widget dialog(String kind, bool ready) => MaterialApp(
        home: Scaffold(
          body: ProposalDialog(
            const {'id': 'id', 'revision': 4},
            supplier,
            {
              'name': 'TEST',
              'origin': 'base',
              'kind': kind,
              'changed': true,
              'current': 'before-marker',
              'proposed': 'after-marker',
            },
            const [],
            'set',
            const {},
            ready,
          ),
        ),
      );
      await tester.pumpWidget(dialog('secret', false));
      expect(find.textContaining('marker'), findsNothing);
      expect(find.textContaining('Secret value changes'), findsOneWidget);
      expect(find.text('Approve proposal'), findsNothing);
      expect(find.text('Reject'), findsOneWidget);
      await tester.pumpWidget(dialog('config', true));
      expect(find.textContaining('before-marker'), findsOneWidget);
      expect(find.textContaining('after-marker'), findsOneWidget);
      expect(find.text('Approve proposal'), findsOneWidget);
    },
  );

  const noticeScope = 'b84d620d-7a8a-4138-a9af-40a4232a8cdf';
  final reminder = {
    'notice': 'a' * 64,
    'kind': 'proposal',
    'topic': 'proposals',
    'ref': noticeScope,
    'project_id': noticeScope,
    'env': noticeScope,
    'project': 'Shop',
    'environment': 'Production',
    'seen': false,
    'recorded': 100,
    'value': 'never-render',
    'revision': 7,
  };
  final notices = {
    'membership': noticeScope,
    'device': noticeScope,
    'settings': {
      'topics': ['proposals'],
      'days': 7,
      'email': noticeScope,
    },
    'routes': {'email': 'c84d620d-7a8a-4138-a9af-40a4232a8cdf'},
    'items': [reminder],
  };
  test(
    'notification state is scoped, snoozes expire, and replacement routes need fresh consent',
    () {
      final box = NotificationInbox.parse(notices, noticeScope, noticeScope);
      final now = DateTime.fromMillisecondsSinceEpoch(100000);
      expect(box.unread(now), 1);
      expect(box.enabled, isEmpty);
      expect(
        () => NotificationInbox.parse(notices, noticeScope, 'other'),
        throwsA(isA<Failure>()),
      );
      expect(
        () => NotificationInbox.parse(
          {
            ...notices,
            'items': [reminder, reminder],
          },
          noticeScope,
          noticeScope,
        ),
        throwsFormatException,
      );
      final snoozed = InboxNotice({...reminder, 'wake': 101});
      expect(snoozed.unread(now), isFalse);
      expect(snoozed.unread(now.add(const Duration(seconds: 1))), isTrue);
      expect(InboxNotice({...reminder, 'seen': true}).unread(now), isFalse);
    },
  );
  testWidgets(
    'notification actions avoid content and allow snoozing without review',
    (tester) async {
      String? action;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SizedBox(
              width: 330,
              child: NotificationCard(
                InboxNotice(reminder),
                DateTime.now(),
                open: () => action = 'open',
                change: (v) => action = v,
              ),
            ),
          ),
        ),
      );
      expect(find.textContaining('Shop'), findsOneWidget);
      expect(find.textContaining('never-render'), findsNothing);
      await tester.tap(find.text('Snooze'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Remind me in 1 hour'));
      await tester.pumpAndSettle();
      expect(action, 'hour');
      await tester.tap(find.text('Mark read'));
      expect(action, 'read');
    },
  );
  testWidgets('notification settings only enable provisioned channels', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: NotificationSettings(
            NotificationInbox.parse(notices, noticeScope, noticeScope),
          ),
        ),
      ),
    );
    final toggles = tester
        .widgetList<SwitchListTile>(find.byType(SwitchListTile))
        .toList();
    expect(toggles.first.value, isFalse);
    expect(toggles.first.onChanged, isNotNull);
    expect(toggles.last.onChanged, isNull);
    expect(find.text('Save preferences'), findsOneWidget);
  });

  test('write scopes and local IDs are independent of read access', () {
    expect(writableKinds({'rights': 'config.read,secret.write'}), ['secret']);
    expect(writableKinds({'rights': 'config.write,secret.write'}), [
      'config',
      'secret',
    ]);
    expect(writableKinds({'rights': 'config.read,secret.read'}), isEmpty);
    expect(localEntryId('a' * 32), isTrue);
    expect(localEntryId('source/${"a" * 32}'), isFalse);
    expect(localEntryId('secret'), isFalse);
  });

  test(
    'literal import preserves values and rejects ambiguous lines without echoing',
    () {
      final fixture = {
        'A': '',
        'B': "one\\two'\n#comment",
        'C': '  = #  ',
        'D': '☃',
      };
      expect(parseEnvironment(renderExport(fixture, 'dotenv')), fixture);
      expect(
        parseEnvironment('# heading\r\nA="test"\r\nB= #two ', docker: true),
        {'A': '"test"', 'B': ' #two '},
      );
      for (final value in [
        'A=x\nA=y',
        'bad-name=0',
        'A="unterminated',
        'A=${r"$"}{X}',
        'A=\x00',
        'A=x # comment',
        'A=${"x" * maxImportBytes}',
        '${"X" * 129}=1',
      ]) {
        expect(() => parseEnvironment(value), throwsA(isA<ImportProblem>()));
      }
    },
  );

  testWidgets(
    'bulk preview defaults to secrets, skips replacement and blocks references',
    (tester) async {
      final rows = previewImport(
        {'NEW': 'do-not-show', 'OLD': '', 'LINKED': 'do-not-show'},
        [
          {'name': 'OLD', 'kind': 'config', 'origin': 'base', 'id': 'old'},
          {'name': 'LINKED', 'kind': 'secret', 'reference': 'link'},
        ],
      );
      expect(importChange('env', rows)['entries'].single['kind'], 'secret');
      await tester.pumpWidget(
        MaterialApp(home: Scaffold(body: ImportDialog('Test', rows))),
      );
      expect(find.textContaining('do-not-show'), findsNothing);
      expect(find.textContaining('Empty value'), findsOneWidget);
      await tester.tap(find.text('OLD'));
      await tester.pumpAndSettle();
      expect(find.text('Review 2 changes'), findsOneWidget);
      final batch = importChange('env', rows);
      expect(batch['entries'].last, {
        'entry': 'old',
        'value': '',
        'name': 'OLD',
        'kind': 'config',
      });
      expect(jsonEncode(batch), isNot(contains('LINKED')));
    },
  );

  testWidgets(
    'shared comparison distinguishes empty, unknown and changed without showing secret data',
    (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: SharedComparison(
              {'environment': 'Production'},
              {'environment': 'Staging'},
              8,
              [
                {
                  'name': 'TOKEN',
                  'status': 'changed',
                  'before': {'kind': 'secret', 'origin': 'override'},
                  'left': 'sensitive',
                },
                {
                  'name': 'URL',
                  'status': 'unknown',
                  'after': {'kind': 'config', 'origin': 'base'},
                  'right': '',
                },
              ],
            ),
          ),
        ),
      );
      expect(find.textContaining('sensitive'), findsNothing);
      expect(find.textContaining('Empty'), findsOneWidget);
      expect(find.text('Value changed'), findsOneWidget);
      await tester.enterText(find.byType(TextField), 'token');
      await tester.pump();
      expect(find.text('URL'), findsNothing);
      await tester.tap(find.byTooltip('Clear search'));
      await tester.pump();
      expect(find.text('URL'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    },
  );

  test('deployment confirmation requires a current complete export grant', () {
    const rights = {
      'config.read',
      'secret.read',
      'export',
      'deployment.confirm',
    };
    expect(validRights(rights), isTrue);
    for (final flag in ['config.read', 'secret.read', 'export']) {
      expect(validRights({...rights}..remove(flag)), isFalse);
    }
    final g = {
      'rights': rights.join(','),
      'stale': false,
      'pending': false,
      'historical': false,
    };
    expect(confirmableGrant(g), isTrue);
    for (final flag in ['stale', 'pending', 'historical']) {
      expect(confirmableGrant({...g, flag: true}), isFalse);
    }
    expect(
      confirmableGrant({...g, 'rights': 'config.read,secret.read,export'}),
      isFalse,
    );
  });

  testWidgets(
    'supplier distinguishes votes from publication and never renders payloads',
    (tester) async {
      Future<void> show(Json changes) => tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SupplierProposal({
              'id': '12345678',
              'revision': 8,
              'kind': 'secret',
              'status': 'review',
              'required': 2,
              'approved': 2,
              'internal_required': 1,
              'internal_approved': 0,
              'value': 'private-content',
              ...changes,
            }),
          ),
        ),
      );
      await show({});
      expect(find.text('Awaiting approvals'), findsOneWidget);
      expect(find.textContaining('0/1 internal'), findsOneWidget);
      expect(find.textContaining('private-content'), findsNothing);
      await show({'internal_approved': 1});
      expect(find.textContaining('Awaiting publication'), findsOneWidget);
      expect(find.textContaining('Published'), findsNothing);
      await show({'status': 'applied', 'published_revision': 9});
      expect(find.text('Published r9'), findsOneWidget);
      await show({'status': 'stale'});
      expect(find.text('Outdated'), findsOneWidget);
    },
  );

  test(
    'delivery activity requires an explicit current read grant and exact scope',
    () {
      expect(validRights({'delivery.read'}), isFalse);
      expect(validRights({'delivery.read', 'config.read'}), isTrue);
      final grant = {
        'rights': 'config.read,delivery.read',
        'stale': false,
        'historical': false,
        'pending': false,
      };
      expect(sharesActivity(grant), isTrue);
      for (final key in ['pending', 'stale', 'historical']) {
        expect(sharesActivity({...grant, key: true}), isFalse);
      }
      const invite = {'outgoing': false, 'usable': true, 'state': 'active'};
      expect(activeIncoming(invite), isTrue);
      expect(activeIncoming({...invite, 'membership_limit': 1}), isFalse);
      expect(activeIncoming({...invite, 'outgoing': true}), isFalse);
      expect(activeIncoming({...invite, 'usable': false}), isFalse);
      const pub = {'kind': 'published', 'recorded': 100, 'revision': 9};
      const data = {
        'project': 'p',
        'set': 's',
        'environment': 'e',
        'revision': 9,
        'source': 'g',
        'events': [pub],
      };
      DeliveryActivity parse(Json row) =>
          DeliveryActivity.parse(row, 'p', 's', 'e', 9, 'g');
      expect(parse(data).events.keys, ['published']);
      for (final field in [
        'project',
        'set',
        'environment',
        'revision',
        'source',
      ]) {
        expect(() => parse({...data, field: 'other'}), throwsFormatException);
      }
      for (final events in [
        [],
        [pub, pub],
        [
          pub,
          {...pub, 'kind': 'export', 'format': 'txt'},
        ],
        [
          pub,
          {...pub, 'kind': 'environment', 'revision': 10},
        ],
        [
          pub,
          {...pub, 'kind': 'deployed'},
        ],
        [
          {...pub, 'revision': 8},
        ],
      ]) {
        expect(() => parse({...data, 'events': events}), throwsFormatException);
      }
    },
  );

  testWidgets(
    'a delivery receipt or a reported check never implies a deployed revision',
    (tester) async {
      final activity = DeliveryActivity.parse(
        {
          'project': 'p',
          'set': 's',
          'environment': 'e',
          'revision': 9,
          'source': 'g',
          'events': [
            for (final name in ['published', 'release', 'exit', 'environment'])
              {'kind': name, 'recorded': 100, 'revision': 9},
            {'kind': 'export', 'revision': 7, 'format': 'json', 'recorded': 90},
          ],
        },
        'p',
        's',
        'e',
        9,
        'g',
      );
      Future<void> show(DeliveryPanel panel) => tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(body: SingleChildScrollView(child: panel)),
        ),
      );
      await show(DeliveryPanel(revision: 9, activity: activity));
      expect(find.text('Revision 9'), findsOneWidget);
      expect(find.textContaining('Earlier'), findsOneWidget);
      expect(find.text('Unknown'), findsOneWidget);
      expect(find.textContaining('Result unverified'), findsOneWidget);
      expect(find.textContaining('Job report received'), findsOneWidget);
      final reported = DeliveryActivity.parse(
        {
          'project': 'p',
          'set': 's',
          'environment': 'e',
          'revision': 9,
          'source': 'g',
          'events': [
            {'kind': 'published', 'revision': 9, 'recorded': 100},
            {'kind': 'supplier', 'revision': 8, 'recorded': 90},
          ],
        },
        'p',
        's',
        'e',
        9,
        'g',
      );
      await show(DeliveryPanel(revision: 9, activity: reported));
      expect(
        find.textContaining('Supplier reported r8  ·  Earlier'),
        findsOneWidget,
      );
      expect(find.textContaining('Runtime unverified'), findsOneWidget);
      await show(const DeliveryPanel(revision: 9, restricted: true));
      expect(find.text('Activity not shared'), findsWidgets);
      expect(find.textContaining('Earlier'), findsNothing);
      await show(const DeliveryPanel(revision: 9));
      expect(find.text('Activity unavailable'), findsWidgets);
    },
  );

  test(
    'dashboard expires access at the exact deadline and excludes past access',
    () {
      final now = DateTime.fromMillisecondsSinceEpoch(1000000, isUtc: true);
      expect(expiresSoon(1000, now, 7), isFalse);
      expect(expiresSoon(999, now, 7), isFalse);
      expect(expiresSoon(1001, now, 7), isTrue);
      expect(expiresSoon(1000 + 86400 * 7, now, 7), isTrue);
      expect(expiresSoon(1001 + 86400 * 7, now, 7), isFalse);
      expect(expiresSoon(1001 + 86400 * 7, now, 14), isTrue);
    },
  );

  test(
    'dashboard separates signed runtime observations by instance and freshness',
    () {
      final now = DateTime.fromMillisecondsSinceEpoch(1000000);
      Json report(
        String instance,
        int at,
        bool ok, {
        String mode = 'environment',
      }) => {
        'instance': instance,
        'observed': '$at',
        'success': ok,
        'mode': mode,
      };
      final rows = [
        report('A', 990, true),
        report('A', 980, false),
        report('A', 999, false, mode: 'exit'),
        report('B', 999, false),
        report('C', 699, false),
        report('D', 1006, true),
        report('E', 700, false),
        report('E', 700, true),
      ];
      expect(latestChecks(rows, now), (matches: 1, mismatches: 2, stale: 2));
      expect(latestChecks(rows.reversed.toList(), now), (
        matches: 1,
        mismatches: 2,
        stale: 2,
      ));
      expect(latestChecks(rows, now.add(const Duration(minutes: 6))), (
        matches: 0,
        mismatches: 0,
        stale: 5,
      ));
      expect(latestChecks([report('A', 990, false, mode: 'exit')], now), (
        matches: 0,
        mismatches: 0,
        stale: 0,
      ));
    },
  );

  testWidgets(
    'owner tasks identify the exact service and environment at narrow widths',
    (tester) async {
      const scope = (
        project: 'p',
        environment: 'e',
        set: 's',
        title: 'Payments API',
        revision: 7,
      );
      var opened = false;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SizedBox(
              width: 310,
              child: OwnerTask(
                const OwnerItem(
                  scope,
                  OwnerKind.outdated,
                  OwnerLink.deployment,
                  '12345678',
                  'Supplier reported r6',
                  'Approved r7  ·  Supplier report only',
                ),
                project: 'Customer',
                environment: 'Production',
                open: () => opened = true,
              ),
            ),
          ),
        ),
      );
      expect(
        find.textContaining('Payments API  /  Production'),
        findsOneWidget,
      );
      expect(find.text('Supplier reported r6'), findsOneWidget);
      expect(find.textContaining('Configuration drift'), findsNothing);
      await tester.tap(find.text('Deployments'));
      expect(opened, isTrue);
    },
  );

  test(
    'verified checks distinguish partial results from stale reports and job exits',
    () {
      final now = DateTime.fromMillisecondsSinceEpoch(1000000);
      final good = {'observed': '1000', 'mode': 'environment', 'success': true};
      final mixed = [
        good,
        {...good, 'success': false},
        {...good, 'mode': 'exit'},
      ];
      expect(
        verifiedRuntimeSummary(mixed, true, now),
        contains('1 matching  ·  1 differing'),
      );
      expect(
        verifiedRuntimeSummary([mixed.last], true, now),
        contains('unknown'),
      );
      expect(verifiedRuntimeSummary(mixed, false, now), contains('unknown'));
      expect(
        verifiedRuntimeSummary(
          mixed,
          true,
          now.add(const Duration(minutes: 6)),
        ),
        contains('unknown'),
      );
    },
  );

  testWidgets(
    'investigation puts source and value differences first, filters and masks reclassified values',
    (tester) async {
      const meta = {'kind': 'config', 'origin': 'base'};
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SharedComparison(
              const {'environment': 'Staging'},
              const {'environment': 'Production'},
              7,
              [
                for (var i = 0; i < 20; i++)
                  {
                    'name': 'UNCHANGED_$i',
                    'status': 'same',
                    'before': meta,
                    'after': meta,
                    'left': '1',
                    'right': '1',
                  },
                {
                  'name': 'TIMEOUT',
                  'status': 'changed',
                  'before': meta,
                  'after': meta,
                  'left': '30',
                  'right': '60',
                },
                {
                  'name': 'TOKEN',
                  'status': 'type',
                  'before': meta,
                  'after': {'kind': 'secret', 'origin': 'override'},
                  'left': 'sensitive',
                },
                {
                  'name': 'REGION',
                  'status': 'source',
                  'before': meta,
                  'after': meta,
                  'left': 'eu',
                  'right': 'eu',
                },
                {
                  'name': 'HIDDEN',
                  'status': 'unknown',
                  'before': meta,
                  'left': '?',
                },
              ],
            ),
          ),
        ),
      );
      expect(find.text('TIMEOUT').hitTestable(), findsOneWidget);
      expect(find.textContaining('sensitive'), findsNothing);
      await tester.tap(find.text('Differences  3'));
      await tester.pumpAndSettle();
      expect(find.text('Source changed'), findsOneWidget);
      expect(find.text('UNCHANGED_0'), findsNothing);
      await tester.tap(find.text('Unknown  1'));
      await tester.pumpAndSettle();
      expect(find.text('HIDDEN'), findsOneWidget);
      expect(find.text('TIMEOUT'), findsNothing);
      await tester.binding.setSurfaceSize(const Size(340, 540));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
      await tester.binding.setSurfaceSize(null);
    },
  );

  const sharedRoute = {'project_id': 'project', 'environment_id': 'prod'};
  const share = {
    'set_id': 'api',
    'revision': 40,
    'id': 'grant',
    'rights': 'config.read,delivery.read,history.read,secret.name',
    'pending': false,
    'historical': false,
    'stale': false,
  };
  const marker = {'kind': 'config', 'history': 6};
  Json historyData({int count = 3}) => {
    'project': 'project',
    'environment': 'prod',
    'set': 'api',
    'grant': 'grant',
    'revision': 40,
    'revisions': [
      for (int i = 0; i < count; i++)
        <String, dynamic>{
          'revision': 40 - i,
          'publisher': 'Pat',
          'published': 1796000000 - i * 3600,
          'approvers': i == 1 ? ['Rae'] : [],
          if (i == 1) ...{
            'required': 1,
            'format': 'docker',
            'exported': 1795996800,
          },
        },
    ],
  };
  ValueHistory parseHistory(Json data, {Json entry = marker}) =>
      ValueHistory.parse(data, sharedRoute, share, entry);

  test(
    'history needs an unbroken current grant and signed marker within the returned range',
    () {
      expect(validRights({'config.read', 'history.read'}), isFalse);
      expect(
        validRights({'config.read', 'delivery.read', 'history.read'}),
        isTrue,
      );
      expect(canInspectHistory(share, {'kind': 'secret'}), isFalse);
      expect(
        canInspectHistory(
          {...share, 'rights': '${share["rights"]},secret.compare'},
          {'kind': 'secret'},
        ),
        isTrue,
      );
      for (final flag in ['pending', 'stale', 'historical']) {
        expect(canInspectHistory({...share, flag: true}, marker), isFalse);
      }
      for (final field in [
        'project',
        'environment',
        'set',
        'grant',
        'revision',
      ]) {
        expect(
          () => parseHistory({...historyData(), field: 'other'}),
          throwsFormatException,
        );
      }
      for (final bad in [null, 0, -1, 0x100000000, 8]) {
        expect(
          () => parseHistory(historyData(), entry: {...marker, 'history': bad}),
          throwsFormatException,
        );
      }
      for (final corrupt in [
        {'revision': 38},
        {'approvers': []},
        {'required': -1},
        {'format': 'invalid'},
        {'exported': null},
      ]) {
        final data = historyData();
        (data['revisions'][1] as Json).addAll(corrupt);
        expect(() => parseHistory(data), throwsFormatException);
      }
      final full = parseHistory(
        historyData(count: 32),
        entry: {...marker, 'history': 0xc0000001},
      );
      expect(full.revisions.length, 32);
      expect(full.revisions.last.event, ValueEvent.baseline);
      expect(full.revisions[30].event, ValueEvent.changed);
      expect(full.revisions.first.event, ValueEvent.changed);
      expect(full.revisions[1].event, ValueEvent.unchanged);
      expect(
        parseHistory(
          historyData(),
          entry: {...marker, 'history': 1},
        ).revisions.single.event,
        ValueEvent.baseline,
      );
    },
  );
  testWidgets(
    'value history separates publication, approval and the matching file handoff',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: ValueHistoryDialog(
              name: 'TIMEOUT',
              scope: 'API / Production',
              secret: false,
              history: parseHistory(historyData()),
            ),
          ),
        ),
      );
      expect(find.text('Last changed in revision 39'), findsOneWidget);
      expect(find.text('Published by Pat'), findsWidgets);
      expect(find.textContaining('Approved by Rae'), findsOneWidget);
      expect(find.textContaining('Docker env file'), findsOneWidget);
      expect(find.textContaining('Value unchanged'), findsNothing);
      await tester.tap(find.text('Show unchanged (1)'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Revision 40  ·  Value unchanged'),
        findsOneWidget,
      );
      expect(find.text('No export reported'), findsWidgets);
      await tester.binding.setSurfaceSize(const Size(340, 540));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
      await tester.binding.setSurfaceSize(null);
    },
  );

  const subject = '00000000-0000-4000-8000-000000000007';
  String bytes(int n) => base64.encode(List.filled(n, 3));
  final signing = {'ed25519': bytes(32), 'ml_dsa_65': bytes(1952)};
  final key = jsonEncode({'signing': signing, 'encryption': bytes(1216)});
  final pin = base64.encode(
    sha256.convert(utf8.encode(jsonEncode([signing, bytes(1216)]))).bytes,
  );
  const testSet = '5a3f0590-ba32-4251-95ba-f21890ba1334';
  final instant =
      DateTime.utc(2026, 12, 30, 17, 40).millisecondsSinceEpoch ~/ 1000;
  final sample = <String, dynamic>{
    'phase': 'retiring',
    'next_run': instant + 15,
    'failures': 1,
    'control': true,
    'emergency': true,
    'instances': 2,
    'inspected': instant - 45,
    'timing': {
      'due': instant - 900,
      'expires': instant - 180,
      'escalate': instant - 60,
    },
  };
  final report = RotationStatus(sample, instant, instant + 86400);
  final row = <String, dynamic>{
    'monitor': report,
    'expires': instant + 86400,
    'client': 'payments-rotator',
    'rotation_name': 'PAYMENTS_TOKEN',
    'rotation': subject,
    'eligible': true,
  };
  final healthy = <String, dynamic>{
    ...sample,
    'phase': 'verified',
    'failures': 0,
    'timing': {
      'due': instant + 86400,
      'expires': instant + 172800,
      'escalate': instant + 176400,
    },
  };
  Widget rotationView(List<Map<String, dynamic>> rows) => MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: theme(),
    home: Scaffold(
      body: Builder(
        builder: (context) => ListView(
          padding: const EdgeInsets.all(24),
          children: [
            RotationBoard(
              agents: rows,
              now: instant,
              operate: (a, op) => showDialog<void>(
                context: context,
                builder: (_) => RotationDialog(
                  agent: a,
                  operation: op,
                  scope: 'DoctorBox / Payments / Production',
                ),
              ),
              setup: (_) {},
            ),
          ],
        ),
      ),
    ),
  );

  test('Rotation windows and signed controls are independent', () {
    RotationStatus active([Json overrides = const {}]) =>
        RotationStatus({...healthy, ...overrides}, instant, instant + 86400);
    expect(report.expiration(instant), 'Overdue');
    expect(report.expiration(instant - 100), 'Expired');
    expect(report.expiration(instant - 200), 'Due');
    expect(active().expiration(instant), 'Current');
    expect(active().expiration(instant + 301), 'Stale');
    expect(active().allows('schedule', instant), isTrue);
    expect(active({'early': instant + 100}).allows('cancel', instant), isTrue);
    expect(active({'emergency': false}).allows('schedule', instant), isFalse);
    expect(report.allows('recover', instant), isTrue);
    for (final op in rotationOperations.keys) {
      expect(active({'control': false}).allows(op, instant), isFalse);
      expect(active().allows(op, instant + 301), isFalse);
      expect(
        RotationStatus(sample, instant, instant).allows(op, instant),
        isFalse,
      );
      expect(
        RotationStatus(
          sample,
          instant,
          instant + 86400,
          pendingSince: instant,
          pendingId: subject,
        ).allows(op, instant),
        isFalse,
      );
    }
  });

  testWidgets(
    'Recovery requires consent and conflicting reports limit actions',
    (tester) async {
      await tester.pumpWidget(rotationView([row]));
      expect(find.text('Effective expiry  ·  Overdue'), findsOneWidget);
      expect(find.text('Schedule early rotation'), findsNothing);
      await tester.tap(find.text('Recover cycle'));
      await tester.pumpAndSettle();
      FilledButton sign() => tester.widget<FilledButton>(
        find.widgetWithText(FilledButton, 'Sign request'),
      );
      expect(sign().onPressed, isNull);
      await tester.ensureVisible(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      expect(sign().onPressed, isNotNull);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      tester.view.physicalSize = const Size(360, 820);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        rotationView([
          {
            ...row,
            'monitor': RotationStatus(
              {
                ...sample,
                'reconciliation': {'at': instant, 'status': 'conflict'},
              },
              instant,
              instant + 86400,
            ),
          },
        ]),
      );
      await tester.pumpAndSettle();
      expect(find.text('Provider conflict'), findsOneWidget);
      expect(find.text('Check provider'), findsOneWidget);
      expect(find.text('Rotate now'), findsNothing);
      expect(find.text('Recover cycle'), findsNothing);
      await tester.pumpWidget(
        rotationView([
          {...row, 'eligible': false},
        ]),
      );
      expect(find.text('Blocked'), findsOneWidget);
      expect(find.text('Check provider'), findsNothing);
    },
  );
  const module = String.fromEnvironment('ENVARIN_MODULE');
  if (module.isNotEmpty)
    test(
      'Browser pairs with a native rotation host and refuses replays',
      () async {
        final code = await http.read(Uri.parse(module).resolve('pair'));
        final channel = RotationChannel.pair(code);
        addTearDown(channel.close);
        final request = await channel.seal({
          'op': 'describe',
          'owner': bytes(32),
          'project': subject,
          'environment': subject,
        }, 0);
        Future<http.Response> send() => http.post(
          Uri.http('127.0.0.1:${channel.port}', '/rotation'),
          headers: {'Content-Type': 'application/octet-stream'},
          body: ascii.encode(request),
        );
        final response = await send();
        expect(response.statusCode, 200);
        final decoded = await channel.open(
          ascii.decode(response.bodyBytes),
          0,
          replyTo: RotationChannel.responseTo(request),
        );
        expect(decoded['result']['secrets'].single['binding'], subject);
        expect(jsonEncode(decoded), isNot(contains('/unused')));
        expect((await send()).statusCode, 403);
      },
    );
  test(
    'Rotation channel rejects swapped directions, sequence and pairing keys',
    () async {
      final host = await RotationChannel.create(32341);
      final client = RotationChannel.pair(await host.code());
      final other = await RotationChannel.create(32341);
      final packet = await host.seal({'value': 'fixture-private'}, 2);
      expect(packet, isNot(contains('fixture-private')));
      expect((await client.open(packet, 2))['value'], 'fixture-private');
      await expectLater(client.open(packet, 1), throwsA(anything));
      await expectLater(other.open(packet, 2), throwsA(anything));
      await expectLater(
        client.open(packet, 2, replyTo: 'response'),
        throwsA(anything),
      );
      host.close();
      client.close();
      other.close();
    },
  );
  final directItem = <String, dynamic>{
    'binding': subject,
    'max_age_seconds': 2592000,
    'renew_before_seconds': 604800,
    'targets': [
      for (final target in ['payments', 'gateway'])
        {
          'set': target,
          'client': 'deployment',
          'pin': pin,
          'instances': [subject],
          'id': target,
          'rollout': true,
        },
    ],
  };
  final directResult = <String, dynamic>{
    'phase': 'deploying',
    'cycle': testSet,
    'status': 'ready-to-retire',
    'releases': {
      for (final target in ['payments', 'gateway'])
        target: {
          'revision': 4,
          'dispatched': true,
          'receipt': pin,
          'release': subject,
        },
    },
  };
  final gate = DirectSnapshot(
    directItem,
    directResult,
    pin,
    instant,
    observations: {
      for (final target in ['payments', 'gateway']) target: {subject: 'match'},
    },
  );
  testWidgets(
    'Stored secrets require explicit retirement and surface mismatches',
    (tester) async {
      Widget board(DirectSnapshot snapshot) => MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: Builder(
            builder: (context) => ListView(
              children: [
                DirectRotationCard(
                  item: directItem,
                  name: 'PRIVATE_API_KEY',
                  labels: const {'payments': 'Payments', 'gateway': 'Gateway'},
                  snapshot: snapshot,
                  changes: () {},
                  operate: (s) => showDialog<bool>(
                    context: context,
                    builder: (_) => DirectDecision(
                      shown: s!,
                      scope: 'Payments / Production',
                      name: 'PRIVATE_API_KEY',
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
      await tester.pumpWidget(board(gate));
      expect(find.textContaining('1/1 matched'), findsNWidgets(2));
      await tester.tap(find.text('Retire previous'));
      await tester.pumpAndSettle();
      FilledButton confirm() => tester.widget<FilledButton>(
        find.widgetWithText(FilledButton, 'Confirm retirement'),
      );
      expect(confirm().onPressed, isNull);
      await tester.ensureVisible(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      expect(confirm().onPressed, isNotNull);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      tester.view.physicalSize = const Size(360, 820);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        board(
          DirectSnapshot(
            directItem,
            {...directResult, 'status': 'awaiting-adoption'},
            pin,
            instant,
            observations: {
              'gateway': {subject: 'mismatch'},
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Retire previous'), findsNothing);
      expect(find.textContaining('mismatch'), findsOneWidget);
      expect(find.text('Check deployments'), findsOneWidget);
    },
  );

  final sampleLease = LeaseProfile.create({
    'origin': 'https://vault.example.invalid:8200',
    'auth_mount': 'kubernetes',
    'auth_role': 'payments',
    'database_mount': 'database',
    'database_role': 'reader',
    'max_ttl_seconds': 300,
    'token_file': '/run/envarin/identity/vault.jwt',
  });
  final cluster = FederatedClient(
    'kubernetes',
    'prod-cluster',
    'payments-deployer',
    'system:serviceaccount:payments:worker',
    issuer: 'https://cluster.example.invalid',
    jwks: 'https://cluster.example.invalid/openid/v1/jwks',
  );
  final ciMapping = FederatedClient(
    'github',
    'github-actions',
    'schema-ci',
    'repo:DoctorBox/payments:environment:Production',
  );
  final plan = FederationPlan(
    'https://login.example.invalid/realms/doctorbox',
    [cluster, ciMapping],
  );

  test(
    'Vault binds exact profile bytes and rejects credentials or unsafe routing',
    () {
      final duplicate = sampleLease.file.replaceFirst(
        '{',
        '{"origin":"https://other.invalid",',
      );
      expect(
        () => LeaseProfile.parse(utf8.encode(duplicate)),
        throwsA(anything),
      );
      final bytes = utf8.encode(sampleLease.file);
      expect(
        LeaseProfile.parse(bytes).binding,
        'sha256:${sha256.convert(bytes)}',
      );
      expect(
        LeaseProfile.parse([...bytes, 32]).binding,
        isNot(sampleLease.binding),
      );
      for (final change in [
        {'token': 'secret'},
        {'origin': 'http://vault.example.invalid'},
        {'origin': 'https://u@vault.example.invalid'},
        {'max_ttl_seconds': 29},
        {'max_ttl_seconds': 3601},
        {'max_ttl_seconds': '90'},
        {'token_file': 'relative'},
        {'token_file': '/x/../y'},
        {'token_file': '/run/envarin/identity/keycloak.jwt'},
        {'ca_file': sampleLease.data['token_file']},
        {'database_role': 'a/b'},
      ]) {
        expect(
          () => LeaseProfile.create({...sampleLease.data, ...change}),
          throwsA(anything),
        );
      }
      expect(leaseReady(null), isFalse);
      expect(leaseReady({'present': false, 'conflict': true}), isTrue);
      expect(
        leaseReady({'present': true, 'valid': false, 'conflict': false}),
        isFalse,
      );
      expect(
        leaseReady({'present': true, 'valid': true, 'conflict': true}),
        isFalse,
      );
    },
  );
  test(
    'exact subjects and scoped clients survive a federation plan round trip',
    () {
      final saved = prettyIdentity(plan.export());
      expect(FederationPlan.parse(saved).export(), equals(plan.export()));
      for (final other in [
        saved.replaceFirst('Production', '*'),
        saved.replaceFirst(
          '"schema-ci":',
          '"schema-ci":"repo:other/app:environment:Prod","schema-ci":',
        ),
        saved.replaceFirst('environment:Production', 'pull_request'),
        saved.replaceFirst('https:', 'http:'),
        saved.replaceFirst('schema-ci', cluster.client),
        saved.replaceFirst('payments:worker', 'payments:Worker'),
        saved.replaceFirst(
          '"github",',
          '"github", "jwks":"https://example.invalid",',
        ),
        saved.replaceFirst('"providers":', '"token":"a","providers":'),
      ]) {
        expect(() => FederationPlan.parse(other), throwsA(isA<Failure>()));
      }
      expect(
        () => FederationPlan(plan.audience, [
          cluster,
          FederatedClient(
            'kubernetes',
            'different',
            'other',
            cluster.subject,
            issuer: cluster.issuer,
            jwks: cluster.jwks,
          ),
        ]),
        throwsA(isA<Failure>()),
      );
      final branch = FederatedClient(
        'github',
        'actions',
        'main',
        'repo:example/app:ref:refs/heads/main',
      );
      expect(branch.source, 'https://token.actions.githubusercontent.com');
    },
  );
  test(
    'pod tokens are separate and runner jobs use a pinned action without a client secret',
    () {
      final kube = cluster.projection(plan.audience);
      expect(jsonEncode(kube), isNot(contains('vault.jwt')));
      final spec = cluster.projection(plan.audience, vault: true)['spec'];
      expect(spec['automountServiceAccountToken'], false);
      expect(spec['serviceAccountName'], 'worker');
      final tokens = spec['volumes'][0]['projected']['sources'] as List;
      expect(tokens.map((t) => t['serviceAccountToken']['audience']), [
        plan.audience,
        'vault',
      ]);
      expect(tokens.map((t) => t['serviceAccountToken']['path']), [
        'keycloak.jwt',
        'vault.jwt',
      ]);
      final runner = ciMapping.runner(
        audience: plan.audience,
        api: 'https://api.example.invalid',
        set: testSet,
        environment: subject,
        owner: pin,
        directory: '/etc/ci',
        label: 'runner',
        deviceProfile: '/etc/device.json',
      );
      expect(runner['client'], ciMapping.client);
      expect(runner['owner_pin'], pin);
      expect(jsonEncode(runner), isNot(contains('secret')));
      expect(
        () => ciMapping.actionStep('main', 7, protected: true),
        throwsA(isA<Failure>()),
      );
      final action = ciMapping.actionStep('a' * 40, 7, protected: true);
      expect(action, contains('submit-oidc'));
      expect(action, contains('id-token: write'));
      expect(action, isNot(contains('PASSWORD')));
      expect(
        ciMapping.actionStep('a' * 40, 7, protected: false),
        contains('secrets.ENVARIN_CI_PASSWORD'),
      );
    },
  );
  testWidgets(
    'lease status gates binding and preserves historical cleanup evidence',
    (tester) async {
      tester.view.physicalSize = const Size(360, 1200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      String? op;
      Future<void> render(bool conflict) => tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SingleChildScrollView(
              child: Column(
                children: [
                  LeasePanel(
                    profile: sampleLease,
                    status: {
                      'local': true,
                      'present': false,
                      'conflict': conflict,
                    },
                    onAction: (v) => op = v,
                  ),
                  ObservationRow(
                    report: {
                      'observed': '$instant',
                      'mode': 'exit',
                      'instance': subject,
                      'success': true,
                      'lease': {'cleanup': true, 'renewed': true},
                    },
                    current: false,
                    now: DateTime.utc(2026, 12, 30),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
      await render(true);
      expect(find.text('Static credentials'), findsOneWidget);
      expect(find.text('Bind profile'), findsNothing);
      expect(find.text('Stale'), findsOneWidget);
      expect(find.textContaining('Renewed and released'), findsOneWidget);
      await render(false);
      await tester.ensureVisible(find.text('Bind profile'));
      await tester.tap(find.text('Bind profile'));
      expect(op, 'bind');
    },
  );
  testWidgets(
    'federation setup shows only selected mappings and exports a combined plan',
    (tester) async {
      tester.view.physicalSize = const Size(360, 1200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      for (final row in plan.clients) {
        String? op;
        await tester.pumpWidget(
          MaterialApp(
            theme: theme(),
            home: Scaffold(
              body: SingleChildScrollView(
                child: FederationPanel(
                  kind: row.kind,
                  plan: plan,
                  clients: {row.client},
                  onAction: (v, r) => op = v,
                ),
              ),
            ),
          ),
        );
        expect(find.text('Client ID found locally'), findsOneWidget);
        expect(find.text(row.client), findsOneWidget);
        expect(
          find.text(plan.clients.firstWhere((r) => r != row).client),
          findsNothing,
        );
        await tester.tap(find.text('Export plan'));
        expect(op, 'export');
        final button = find.text(
          row == cluster ? 'Pod template' : 'Runner setup',
        );
        await tester.ensureVisible(button);
        await tester.tap(button);
        expect(op, row == cluster ? 'pod' : 'runner');
      }
    },
  );
  testWidgets(
    'owner forms reject ambiguous subjects and preserve exact runner scope',
    (tester) async {
      tester.view.physicalSize = const Size(1024, 1100);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      Future<T?> present<T>(Widget editor) {
        return showDialog<T>(
          context: tester.element(find.byType(Scaffold)),
          builder: (_) => editor,
        );
      }

      Future<void> submit(String button) async {
        await tester.tap(find.text(button));
        await tester.pumpAndSettle();
      }

      await tester.pumpWidget(
        MaterialApp(theme: theme(), home: const Scaffold()),
      );
      final lease = present<LeaseProfile>(LeaseEditor(profile: sampleLease));
      await tester.pumpAndSettle();
      await submit('Review profile');
      expect((await lease)?.binding, sampleLease.binding);
      final edited = present<FederationPlan>(
        FederationEditor(
          kind: 'github',
          issuer: plan.audience,
          plan: plan,
          current: ciMapping,
          clients: {ciMapping.client},
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byType(TextFormField).last,
        'repo:DoctorBox/payments:ref:refs/heads/*',
      );
      await submit('Save mapping');
      expect(find.textContaining('Check the HTTPS audience'), findsOneWidget);
      await tester.enterText(
        find.byType(TextFormField).last,
        ciMapping.subject,
      );
      await submit('Save mapping');
      expect((await edited)?.export(), plan.export());
      final output = present<Map<String, String>>(
        RunnerEditor(
          audience: plan.audience,
          api: 'https://api.example.invalid',
          env: subject,
          owner: pin,
          doc: {'set': testSet, 'revision': 7},
          row: ciMapping,
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextFormField).last, 'c' * 40);
      await submit('Preview files');
      final files = (await output)!;
      final ci = jsonDecode(files['ci-profile.json']!);
      expect(ci['set'], testSet);
      expect(ci['environment'], subject);
      expect(ci['owner_pin'], pin);
      expect(files['submit-oidc.yml'], contains("revision: '7'"));
    },
  );

  final trustedHost = Settings(
    plan.audience,
    'https://api.example.invalid',
    'https://web.example.invalid',
  );
  const tpm = {
    'type': 'tpm2',
    'parent': '0x81000001',
    'pcrs': [0, 2, 7],
  };
  const hsm = {
    'type': 'pkcs11',
    'module': '/opt/vendor/libpkcs11.so',
    'token': 'worker-hsm',
    'key_id': '01',
    'login': 'protected',
  };
  const aws = {
    'type': 'aws-kms',
    'key_arn':
        'arn:aws:kms:eu-central-1:123456789012:key/12345678-0000-4000-8000-0123456789ab',
    'role_arn': 'arn:aws:iam::123456789012:role/envarin-worker',
    'token_file': '/run/envarin/identity/provider.jwt',
  };
  const azure = {
    'type': 'azure-key-vault',
    'tenant': '11111111-2222-4333-8444-555555555555',
    'client': '11111111-2222-4333-8444-666666666666',
    'key_id':
        'https://example-worker.vault.azure.net/keys/device/0123456789abcdef0123456789abcdef',
    'token_file': '/run/envarin/identity/provider.jwt',
  };
  const google = {
    'type': 'google-kms',
    'audience':
        '//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/jobs/providers/kubernetes',
    'key_version':
        'projects/example-worker/locations/europe-west3/keyRings/worker/cryptoKeys/device/cryptoKeyVersions/1',
    'token_file': '/run/envarin/identity/provider.jwt',
  };
  DevicePlan machine(Json provider, {Json changes = const {}}) =>
      DevicePlan.create({
        'purpose': 'workload',
        'client': cluster.client,
        'label': 'worker',
        'directory': '/var/lib/envarin/worker',
        'python': '/opt/envarin/venv/bin/python',
        'helper': '/opt/envarin/protection/protect.py',
        'provider': provider,
        ...changes,
      }, trustedHost);
  test(
    'device plans preserve pinned profile bytes and isolate replacement directories',
    () {
      for (final cfg in [tpm, hsm, aws, azure, google]) {
        final original = machine(cfg);
        final raw = utf8.encode('${original.file} ');
        final copy = DevicePlan.parse(raw, trustedHost);
        expect(copy.digest, sha256.convert(raw).toString());
        expect(copy.digest, isNot(original.digest));
        expect(
          copy.bootstrap,
          contains('ENVARIN_DEVICE_PROFILE_SHA256=${copy.digest}'),
        );
        expect(copy.bootstrap, contains('</dev/null'));
        expect(copy.bootstrap, isNot(contains('PASSWORD')));
        expect(copy.files['worker.json'], utf8.decode(raw));
        expect(copy.provider, cfg);
        expect(
          () => DevicePlan.parse(
            raw,
            Settings(
              'https://other.invalid/realm',
              'https://api.example.invalid',
              'https://web.example.invalid',
            ),
          ),
          throwsA(isA<Failure>()),
        );
      }
      final drafts = IdentitySetup()..remember(machine(tpm));
      expect(
        () => drafts.remember(
          machine(hsm, changes: {'client': 'other', 'label': 'ci'}),
        ),
        throwsA(isA<Failure>()),
      );
      expect(drafts.devices.length, 1);
      expect(
        () => DevicePlan.parse(
          utf8.encode(
            machine(tpm).file.replaceFirst('{', '{"label":"hidden",'),
          ),
          trustedHost,
        ),
        throwsA(isA<Failure>()),
      );
    },
  );

  test(
    'rejects inline secrets, invalid key policies, shared projections and unsafe executable paths',
    () {
      for (final provider in <Json>[
        {
          ...tpm,
          'pcrs': [7, 7],
        },
        {
          ...tpm,
          'pcrs': [24],
        },
        {
          ...tpm,
          'pcrs': [2, 1],
        },
        {...tpm, 'parent': '0x80000000'},
        {...hsm, 'pin': 'hidden'},
        {...hsm, 'login': 'pin_file'},
        {...hsm, 'key_id': 'a'},
        {...hsm, 'module': 'libpkcs11.so'},
        {...aws, 'key_arn': 'alias/mykey'},
        {...aws, 'token_file': '/run/envarin/identity/keycloak.jwt'},
        {...google, 'token_file': '/run/envarin/identity/vault.jwt'},
        {...google, 'key_version': 'projects/invalid'},
        {...azure, 'key_id': 'https://other.invalid/keys/device'},
        {...azure, 'secret': 'hidden'},
      ]) {
        expect(() => machine(provider), throwsA(isA<Failure>()));
      }
      for (final changes in <Json>[
        {'purpose': 'user'},
        {'label': 'a b'},
        {'directory': "/var/worker'run"},
        {'helper': '/var/lib/envarin/worker/helper'},
        {'python': '/opt/../bin/python'},
        {'password': 'hidden'},
        {'helper': '/bin/python\nother'},
      ]) {
        expect(() => machine(tpm, changes: changes), throwsA(isA<Failure>()));
      }
    },
  );

  test(
    'protected pod binds client, audience, pinned device and isolated token projections',
    () {
      final device = machine(aws);
      final spec = cluster.projection(
        plan.audience,
        device: device,
        vault: true,
        cloudAudience: 'sts.amazonaws.com',
      )['spec'];
      final sources = spec['volumes'][0]['projected']['sources'] as List;
      expect(sources.map((r) => r['serviceAccountToken']['path']), [
        'keycloak.jwt',
        'vault.jwt',
        'provider.jwt',
      ]);
      expect(sources.map((r) => r['serviceAccountToken']['audience']), [
        plan.audience,
        'vault',
        'sts.amazonaws.com',
      ]);
      final env = spec['containers'][0]['env'] as List;
      expect(env.last['value'], device.digest);
      expect(env[1]['value'], device.path);
      expect(
        () => cluster.projection(
          plan.audience,
          device: device,
          cloudAudience: 'vault',
        ),
        throwsA(isA<Failure>()),
      );
      expect(
        () => cluster.projection('https://other.invalid', device: device),
        throwsA(isA<Failure>()),
      );
      expect(
        () => device.verifyMapping(ciMapping, plan.audience),
        throwsA(isA<Failure>()),
      );
      expect(
        () => cluster.projection(
          plan.audience,
          device: machine(tpm, changes: {'purpose': 'agent'}),
          vault: true,
        ),
        throwsA(isA<Failure>()),
      );
    },
  );

  testWidgets(
    'device setup warns about provider PIN files and exposes no secret input',
    (tester) async {
      tester.view.physicalSize = const Size(360, 1200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final device = machine({
        ...hsm,
        'login': 'pin_file',
        'pin_file': '/run/credentials/hsm-pin',
      });
      String? op;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SingleChildScrollView(
              child: DevicePanel(
                setup: IdentitySetup()
                  ..plan = plan
                  ..remember(device),
                onAction: (v, d) => op = v,
              ),
            ),
          ),
        ),
      );
      expect(find.textContaining('PIN file required'), findsOneWidget);
      expect(find.textContaining('mapping found locally'), findsOneWidget);
      expect(find.byType(TextFormField), findsNothing);
      await tester.ensureVisible(find.text('Provisioning files'));
      await tester.tap(find.text('Provisioning files'));
      expect(op, 'files');
      await tester.tap(find.text('Enroll public key'));
      expect(op, 'enroll');
    },
  );

  testWidgets(
    'device editor validates PCR policy and CI runner uses the matching protected profile',
    (tester) async {
      tester.view.physicalSize = const Size(1050, 1200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        MaterialApp(theme: theme(), home: const Scaffold()),
      );
      final context = tester.element(find.byType(Scaffold));
      final result = showDialog<DevicePlan>(
        context: context,
        builder: (_) =>
            DeviceEditor(settings: trustedHost, clients: {cluster.client}),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('tpm2.parent')),
        '0x81000001',
      );
      await tester.enterText(find.byKey(const ValueKey('tpm2.pcrs')), '7,7');
      await tester.tap(find.text('Review profile'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Check the client'), findsOneWidget);
      await tester.enterText(
        find.byKey(const ValueKey('tpm2.pcrs')),
        '0, 2, 7',
      );
      await tester.tap(find.text('Review profile'));
      await tester.pumpAndSettle();
      expect((await result)!.provider, tpm);
      final ciDevice = machine(
        azure,
        changes: {'client': ciMapping.client, 'purpose': 'ci'},
      );
      final files = showDialog<Map<String, String>>(
        context: tester.element(find.byType(Scaffold)),
        builder: (_) => RunnerEditor(
          audience: plan.audience,
          api: trustedHost.api.toString(),
          env: subject,
          owner: pin,
          doc: {'set': testSet, 'revision': 8},
          row: ciMapping,
          device: ciDevice,
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextFormField), 'b' * 40);
      await tester.tap(find.text('Preview files'));
      await tester.pumpAndSettle();
      final output = (await files)!;
      final profile = jsonDecode(output['ci-profile.json']!);
      expect(profile['device_profile_sha256'], ciDevice.digest);
      expect(profile['device_profile'], ciDevice.path);
      expect(profile['directory'], ciDevice.directory);
      expect(output['submit-oidc.yml'], isNot(contains('PASSWORD')));
    },
  );

  const testAk =
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAny0pGHcFJ+91QTNA7mVxFt/zJ4A8sbz7qMyK376dL3MUyWgCOangnT9ssgRLeyjtY+ShKLuKPBwHkoc04AudF6B4agq6jpZVkGugaG7MxSCe/4EdKUp9mEQ9+83JRAFk5i1OIoYxAXt4YLP4eAXW6hbDwMUGai2JBxNGiJ+ZRAus+v7gqmp7F93CGh6gMYkFc85zoEXtCyZzpSsa+/VadiCwwifyPzRKwoPOlM4OpgnKypbsYrnR6KpCIRCINKfV04adoqs0HCsPSMOzIB0DoHu+rQEoJMBGl5TVsM6MG4abEVg37wzqDwdoyFPT+oP1MbGLSb/PpXnAB+QXFrSNewIDAQAB';
  BootPolicy boot({
    String pcrs = '0,7',
    String? verifier,
    String purpose = 'workload',
    int seconds = 45,
    int silence = 300,
    String? measurement,
    String? devicePin,
  }) => BootPolicy(
    purpose: purpose,
    client: 'payments-deployer',
    subject: subject,
    pin: devicePin ?? pin,
    ak: testAk,
    pcrs: pcrs,
    digest: measurement ?? sha256.convert(List.filled(64, 0)).toString(),
    seconds: seconds,
    silence: silence,
    verifier: verifier,
  );

  test(
    'measured boot requires ordered PCRs, bounded TTL and separate verifier settings',
    () {
      for (final selection in ['0, 7', '7,0', '7,7', '-1', '24', '01', '']) {
        expect(() => boot(pcrs: selection), throwsFormatException);
      }
      for (final ttl in [14, 121]) {
        expect(() => boot(seconds: ttl), throwsFormatException);
      }
      for (final timeout in [-1, 1, 29, 604801]) {
        expect(() => boot(silence: timeout), throwsFormatException);
      }
      expect(() => boot(measurement: 'A' * 64), throwsFormatException);
      expect(() => boot(verifier: pin), throwsFormatException);
      expect(() => boot(devicePin: 'not a pin'), throwsFormatException);
      final public = base64.encode([
        ...base64.decode('MCowBQYDK2VwAyEA'),
        ...List.filled(32, 2),
      ]);
      final policy = boot(silence: 0, verifier: public);
      expect(
        () => policy.runtime('0x81000011', '/opt/quote', null),
        throwsFormatException,
      );
      expect(
        () => policy.runtime('0x81000011', 'relative', '/opt/verifier'),
        throwsFormatException,
      );
      expect(
        policy.runtime(
          '0x81000011',
          '/opt/quote',
          '/opt/verifier',
        )['ENVARIN_PCRS'],
        '0,7',
      );
      final fields = policy.fields(
        testSet,
        subject,
        subject,
        testSet,
        'initial',
      );
      expect(fields.sublist(12), ['workload', '0', public]);
      expect(BootPolicy.read(fields.take(12).toList()).silence, 0);
    },
  );

  testWidgets(
    'monitor authenticates verifier snapshots and binds both TLS peers',
    (tester) async {
      const env = 'f34b7761-c62b-4acd-8000-000000000001';
      const project = 'f34b7761-c62b-4acd-8000-000000000002';
      const set = 'f34b7761-c62b-4acd-8000-000000000003';
      // Synthetic verifier output. The private key is not part of this fixture.
      const signer =
          'MCowBQYDK2VwAyEA9CDobK081+E1xlMPOZm2pzbMjJC+8QJkjLIVoTKDOBk=';
      const report = {
        "fields": [
          "envarin.poc/verifier-health-v1",
          "5a3f0590-ba32-4251-95ba-f21890ba1334",
          "11e221bd1b7fc99544f3f765b0c39dd2786e636c3422d6bec026d1ed03884cac",
          "1798652380",
          "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
          "b3eacd33433b31b5252351032c9b3e7a2e7aa7738d5decdf0dd6c62680853c06",
          "1806428400",
          "682fbae20f3428bcec4c117c57bea18d438c4758d972909b41dbe22884e0d6b8",
          "1802972400",
          "5e930b1b2b6c65de47679df72b3a7316a54a84f4b0d1e2159f483657fba3be43",
          "1830274800",
          "1798911600",
        ],
        "signature":
            "RnrEf8HwsvAyjIvBXGHmoMmAtJ2P4qpxC/siDrSUVltyDGvgcAoVmhLGYwqe2oRwfn+5cOxk8wDeYEkKqaWfBA==",
      };
      late TrustRecord row;
      await tester.runAsync(() async {
        final account = await Account.open();
        try {
          const password = 'test device password',
              root = 'test relationship password';
          final file = account.create(password, root);
          account.prove(
            file['bundle'],
            file['pin'],
            env,
            bytes(32),
            password,
            rootPassword: root,
          );
          final packet = account.config({
            'type': 'new',
            'project': project,
            'set': set,
            'title': 'Monitor fixture',
          });
          final head = {
            'packet': packet,
            'revision': 1,
            'project': project,
            'set': set,
          };
          final fields = boot(
            verifier: signer,
          ).fields(project, env, subject, testSet, 'initial');
          Json sign(List<String> policy) => account.config({
            'type': 'deploy',
            'request': {
              'action': 'sign_baseline',
              'head': head,
              'environment': env,
              'fields': policy,
            },
          });
          final sample = {
            ...sign(fields),
            'id': testSet,
            'target_id': subject,
            'state': 'active',
            'ordinal': 41,
            'checked': instant,
            'seen': instant - 20,
            'deadline': instant + 280,
            'digest': fields[10],
            'health': report,
            'history': [
              {'at': instant - 10, 'policy': testSet, 'result': 'unconfirmed'},
              {'at': instant - 20, 'policy': testSet, 'result': 'monitored'},
            ],
          };
          TrustRecord read(Json changes) =>
              TrustRecord.verify(account, head, env, {...sample, ...changes});
          row = read({});
          expect(read({'health': null}).health, isNull);
          final altered = [...report['fields'] as List]..[6] = '1999999999';
          for (final changes in <Json>[
            {
              'health': {...report, 'fields': altered},
            },
            {
              'health': {...report, 'signature': bytes(64)},
            },
            sign([...fields]..[14] = '-'),
            {
              ...sign([...fields]..[3] = subject),
              'id': subject,
            },
            {
              'history': [
                {'at': instant, 'policy': subject, 'result': 'unrecognized'},
              ],
            },
          ]) {
            expect(() => read(changes), throwsA(isA<Failure>()));
          }
        } finally {
          account.close();
        }
      });
      final health = row.health!;
      expect(health.status(instant), 'Within validity');
      expect(health.status(instant + 86400), 'Stale report');
      expect(health.status(instant + 86400 * 3), 'Expired');
      expect(health.status(instant - 600), 'Check clock');
      final settings = {
        'owner': row.ownerContactPin,
        'id': testSet,
        'host': 'verify.example.internal',
        'bind': '10.9.0.2',
        'port': '9443',
        'server': 'b' * 64,
        'client': 'c' * 64,
        'chain': 'yes',
      };
      final files = row.profiles(settings, instant);
      expect(
        jsonDecode(files['server.json']!)['peer_sha256'],
        settings['client'],
      );
      expect(
        jsonDecode(files['relay.json']!)['peer_sha256'],
        settings['server'],
      );
      expect(jsonDecode(files['signed.json']!)['fields'][14], signer);
      for (final changes in [
        {'id': subject},
        {'owner': bytes(32)},
        {'server': 'c' * 64},
        {'bind': '300.0.1.1'},
        {'host': 'https://example.test'},
        {'port': '70000'},
      ]) {
        expect(
          () => row.profiles({...settings, ...changes}, instant),
          throwsFormatException,
        );
      }
      expect(
        () => row.profiles(settings, instant + 300),
        throwsFormatException,
      );
      tester.view.physicalSize = const Size(540, 1150);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      String? op;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: ListView(
              children: [
                VerifierCard(
                  record: row,
                  now: instant,
                  onAction: (v) => op = v,
                ),
              ],
            ),
          ),
        ),
      );
      expect(find.text('Within validity'), findsOneWidget);
      expect(find.text('Last check failed'), findsOneWidget);
      await tester.tap(find.text('Verification history  ·  2'));
      await tester.pumpAndSettle();
      expect(find.text(verificationLabels['unconfirmed']!), findsOneWidget);
      await tester.tap(find.text('Configure verifier'));
      expect(op, 'verifier');
    },
  );

  testWidgets(
    'witness policies require explicit project impact and key verification',
    (tester) async {
      tester.view.physicalSize = const Size(920, 1200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: TrustConfirmation(
              policy: boot(purpose: 'witness'),
              target: testSet,
              scope: 'DoctorBox / Production',
            ),
          ),
        ),
      );
      expect(
        find.textContaining('all audit witnesses across this project'),
        findsOneWidget,
      );
      FilledButton button() =>
          tester.widget<FilledButton>(find.byType(FilledButton));
      expect(button().onPressed, isNull);
      await tester.tap(find.byType(CheckboxListTile).first);
      await tester.pumpAndSettle();
      expect(button().onPressed, isNull);
      await tester.tap(find.byType(CheckboxListTile).last);
      await tester.pumpAndSettle();
      expect(button().onPressed, isNotNull);
    },
  );
  Json reviewRow(
    String category,
    String target,
    String status,
    String name, {
    String mode = 'enforced',
    int? due,
    List<Json> bindings = const [],
  }) {
    final scope = <String, dynamic>{
      'category': category,
      'target': target,
      'mode': mode,
      'period_seconds': 2592000,
      'grace_seconds': 86400,
    };
    final raw = jsonEncode({
      ...scope,
      'environment': testSet,
      'policy': subject,
      'decision': null,
      'due_us': target == '-' ? null : due ?? 1798679400000000,
      'bindings': bindings,
    });
    return {
      ...scope,
      'snapshot': raw,
      'stamp': sha256.convert(utf8.encode(raw)).toString(),
      'status': status,
      'display_name': name,
    };
  }

  final policies = [
    for (final category in reviewCategories.keys)
      reviewRow(
        category,
        '-',
        'policy',
        '',
        mode: category == 'user' ? 'mandatory' : 'enforced',
      ),
  ];
  final supplierRow = reviewRow(
    'organization',
    subject,
    'due',
    'Deployment partner',
    bindings: [
      for (final kind in ['invite', 'grant'])
        <String, dynamic>{
          'environment_id': testSet,
          'category': 'organization',
          'target': subject,
          'id': kind == 'invite' ? testSet : subject,
          'subject': subject,
          'relationship': subject,
          'kind': kind,
          'rights': kind == 'invite' ? 'active' : 'config.read',
          'expires': 1801411200,
          'commitment': 'a' * 64,
          'envelope': (kind == 'invite' ? 'b' : 'c') * 64,
        },
    ],
  );
  final userRow = reviewRow(
    'user',
    '4' * 64,
    'current',
    'Alex Fischer',
    mode: 'mandatory',
    due: 1799710200000000,
  );

  test(
    'review queue checks scope, stamp, policy and suspension boundaries',
    () {
      final queue = ReviewQueue(testSet, [...policies, userRow, supplierRow]);
      expect(queue.targets.first.title, 'Deployment partner');
      expect(queue.targets.first.envelopes, 2);
      expect(queue.targets.first.grants, 1);
      expect(queue.targets.first.permits('suspend'), isTrue);
      expect(queue.targets.first.permits('reinstate'), isFalse);
      for (final invalid in [
        {...supplierRow, 'stamp': '0' * 64},
        {...supplierRow, 'target': testSet},
        {...supplierRow, 'snapshot': ' ${supplierRow["snapshot"]}'},
        reviewRow('organization', subject, 'due', 'Vendor', mode: 'mandatory'),
      ]) {
        expect(
          () => ReviewQueue(testSet, [...policies, invalid]),
          throwsA(isA<Failure>()),
        );
      }
      expect(
        () => ReviewQueue(subject, [...policies, supplierRow]),
        throwsA(isA<Failure>()),
      );
      expect(
        () => ReviewQueue(testSet, [...policies, userRow, userRow]),
        throwsA(isA<Failure>()),
      );
      final late = AccessReview.parse(testSet, {
        ...supplierRow,
        'status': 'overdue',
      });
      expect(late.canDecide, isFalse);
      final suspended = AccessReview.parse(
        testSet,
        reviewRow('organization', subject, 'suspended', 'Vendor'),
      );
      expect(suspended.permits('reinstate'), isTrue);
      expect(suspended.permits('confirm'), isFalse);
    },
  );

  testWidgets('review filters, inventory and explicit suspension consent', (
    tester,
  ) async {
    final queue = ReviewQueue(testSet, [...policies, userRow, supplierRow]);
    ReviewDecision? decision;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: Builder(
            builder: (context) => ListView(
              children: [
                AccessReviewPanel(
                  queue: queue,
                  records: const [],
                  checked: DateTime.utc(2026, 12, 30),
                  open: (item) async {
                    decision = await showDialog<ReviewDecision>(
                      context: context,
                      builder: (_) => AccessDecisionDialog(
                        item: item,
                        scope: 'DoctorBox / Production',
                      ),
                    );
                  },
                  process: () {},
                ),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Due & overdue'));
    await tester.pumpAndSettle();
    expect(find.text('Alex Fischer'), findsNothing);
    await tester.tap(find.text('Review'));
    await tester.pumpAndSettle();
    expect(find.textContaining('1 grant'), findsOneWidget);
    expect(find.textContaining('config.read'), findsOneWidget);
    await tester.tap(find.text('Suspend'));
    await tester.pumpAndSettle();
    final sign = find.widgetWithText(FilledButton, 'Sign suspension');
    expect(tester.widget<FilledButton>(sign).onPressed, isNull);
    await tester.enterText(
      find.descendant(
        of: find.byType(AccessDecisionDialog),
        matching: find.byType(TextFormField),
      ),
      testSet,
    );
    final accept = find.byType(Checkbox);
    await tester.ensureVisible(accept);
    await tester.pumpAndSettle();
    await tester.tap(accept);
    await tester.pumpAndSettle();
    await tester.tap(sign);
    await tester.pumpAndSettle();
    expect(decision?.action, 'suspend');
    expect(decision?.reason, testSet);
    await tester.tap(find.text('Schedules'));
    await tester.pumpAndSettle();
    expect(find.text('External organizations'), findsOneWidget);
    await tester.tap(find.text('Decision history'));
    await tester.pumpAndSettle();
    expect(find.text('No decisions recorded'), findsOneWidget);
  });

  testWidgets(
    'narrow review history identifies scheduler retirement and reason scope',
    (tester) async {
      tester.view.physicalSize = const Size(360, 810);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final queue = ReviewQueue(testSet, [...policies, supplierRow]);
      final record = <String, dynamic>{
        'ordinal': 93,
        'id': testSet,
        'action': 'automatic',
        'mode': 'enforced',
        'category': 'organization',
        'target': subject,
        'recorded_us': 1798679400000000,
        'period_seconds': 2592000,
        'grace_seconds': 86400,
        'bindings': 2,
        'grants': 1,
        'envelopes': 2,
      };
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: ListView(
              padding: const EdgeInsets.all(16),
              children: [
                AccessReviewPanel(
                  queue: queue,
                  records: [record],
                  checked: DateTime.utc(2026, 12, 30),
                  open: (_) {},
                  process: () {},
                ),
              ],
            ),
          ),
        ),
      );
      await tester.tap(find.text('Decision history'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Scheduler'), findsOneWidget);
      await tester.tap(
        find.textContaining('Automatically suspended  ·  Deployment partner'),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('Distinct envelopes 2'), findsOneWidget);
      expect(find.text('Owner device'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('schedules validate intervals and require a decision record', (
    tester,
  ) async {
    final policy = ReviewQueue(testSet, policies).policies['user']!;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: AccessDecisionDialog(
            item: policy,
            scope: 'DoctorBox / Staging',
          ),
        ),
      ),
    );
    await tester.enterText(find.byType(TextFormField).first, '0');
    await tester.tap(find.text('Sign schedule'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Enter 1–'), findsOneWidget);
    expect(find.text('Enter a valid decision record UUID.'), findsOneWidget);
  });
  testWidgets(
    'audit separates reader status, expired fields and witness coverage',
    (tester) async {
      final now = DateTime.fromMillisecondsSinceEpoch(1700000000000);
      expect(witnessAge(1699999700, now), 'Recent checkpoint');
      expect(witnessAge(1699999699, now), 'Stale checkpoint');
      expect(witnessAge(1700000001, now), 'Clock mismatch');
      final events = [
        for (int i = 1; i <= 12; i++)
          AuditEvent(i, [
            'expired',
            subject,
            '$i',
            'abc',
            '1699999000000000',
            testSet,
            'def',
            subject,
          ]),
        AuditEvent(13, [
          subject,
          '13',
          'abc',
          '1700000000000000',
          'abc',
          'witness-pulse',
          subject,
          '-',
          '-',
          '0',
          '-',
          '-',
          'def',
          testSet,
        ]),
      ];
      expect(events.first.details.containsKey('Actor commitment'), isFalse);
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: ListView(
              children: [
                AuditDashboard(
                  project: 'DoctorBox',
                  events: events,
                  readers: [
                    {
                      'client_id': 'observer',
                      'id': subject,
                      'expires': '2025-01-01T00:00:00Z',
                    },
                  ],
                  environments: const {testSet: 'Staging'},
                  report: {
                    'project': subject,
                    'owner': pin,
                    'head': {'root': 'abc'},
                    'observed': 1700000000,
                    'expired': 12,
                    'policies': {
                      testSet: {'days': 60, 'holds': 2},
                    },
                  },
                  now: now,
                  witness: () {},
                  verify: () {},
                  save: () {},
                ),
              ],
            ),
          ),
        ),
      );
      expect(find.text('No witness evidence'), findsOneWidget);
      expect(find.text('0 of 13 events witnessed'), findsOneWidget);
      expect(find.text('Witness pulse'), findsOneWidget);
      await tester.enterText(find.byType(TextFormField), 'staging');
      await tester.pumpAndSettle();
      expect(find.text('Witness pulse'), findsNothing);
      expect(find.text('Expired event'), findsWidgets);
      await tester.tap(find.text('Witnesses'));
      await tester.pumpAndSettle();
      expect(find.text('Authorized'), findsOneWidget);
      expect(find.text('No archive checked in this session'), findsOneWidget);
      await tester.tap(find.text('Retention'));
      await tester.pumpAndSettle();
      expect(find.text('60 days  ·  2 holds'), findsOneWidget);
    },
  );

  test(
    'workload observations distinguish drift, age, withdrawal and job exits',
    () {
      final now = DateTime.fromMillisecondsSinceEpoch(1700000000000);
      const report = {
        'mode': 'environment',
        'observed': '1700000000',
        'success': true,
      };
      expect(observationStatus(report, true, now), 'Match');
      expect(
        observationStatus({...report, 'success': false}, true, now),
        'Mismatch',
      );
      expect(
        observationStatus({...report, 'mode': 'exit'}, true, now),
        'Job succeeded',
      );
      expect(observationStatus(report, false, now), 'Stale');
      expect(
        observationStatus(report, true, now.add(const Duration(seconds: 301))),
        'Stale',
      );
      expect(
        observationStatus(
          report,
          true,
          now.subtract(const Duration(seconds: 6)),
        ),
        'Stale',
      );
      expect(validReceipt(pin), isTrue);
      expect(validReceipt('incorrect'), isFalse);
    },
  );
  testWidgets('inactive evidence stays readable with no export action', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: EvidenceDialog(
            scope: 'API / Production',
            data: {
              'id': testSet,
              'receipt': pin,
              'pin': pin,
              'target': subject,
              'subject': subject,
              'revision': '4',
              'client': 'lab-deployer',
              'current': false,
              'expires': '2033-01-01 11:00:00+00',
              'observations': [
                {
                  'mode': 'environment',
                  'observed': '1700000000',
                  'success': true,
                  'instance': subject,
                },
              ],
            },
          ),
        ),
      ),
    );
    expect(find.text('Stale'), findsOneWidget);
    expect(find.text('Match'), findsNothing);
    expect(find.text('Export encrypted bundle'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets('workload enrollment requires an independently matching pin', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(900, 1100);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    Json? result;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: Builder(
            builder: (ctx) => TextButton(
              onPressed: () async {
                result = await showDialog<Json>(
                  context: ctx,
                  builder: (_) => WorkloadDialog(
                    scope: 'API / Production',
                    pick: () async => XFile.fromData(
                      Uint8List.fromList(utf8.encode(key)),
                      name: 'runner.public',
                    ),
                  ),
                );
              },
              child: const Text('Open workload'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open workload'));
    await tester.pumpAndSettle();
    final fields = find.byType(TextFormField);
    await tester.enterText(fields.at(0), 'Worker');
    await tester.enterText(fields.at(2), 'lab-deployer');
    await tester.enterText(fields.at(3), subject);
    await tester.enterText(fields.at(4), bytes(32));
    await tester.tap(find.text('Workload public key'));
    await tester.pump();
    for (
      var i = 0;
      i < 50 && find.text('runner.public').evaluate().isEmpty;
      i++
    ) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 10)),
      );
      await tester.pump();
    }
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enroll'));
    await tester.pumpAndSettle();
    expect(result, isNull);
    expect(find.textContaining('do not match'), findsOneWidget);
    await tester.enterText(fields.at(4), pin);
    await tester.tap(find.text('Enroll'));
    await tester.pumpAndSettle();
    expect(result?['principal']['expected'], pin);
    expect(id(result?['target']), isNotEmpty);
  });
  const pool = <String, dynamic>{
    'name': 'POOL',
    'type': 'integer',
    'minimum': '1',
    'maximum': '50',
    'origin': 'override',
    'secret': false,
    'required': true,
    'hasDefault': false,
    'nonBlank': false,
    'minLength': 0,
    'minUtf16Length': 0,
    'sources': {'type': 'repository', 'maximum': 'environment'},
  };
  final schema = <String, dynamic>{
    'title': 'API',
    'application': 'payments-api',
    'strict': false,
    'status': 'blocked',
    'rules': [
      pool,
      {...pool, 'name': 'TIMEOUT', 'origin': 'default'},
    ],
    'issues': [
      {'rule': 1, 'code': 'maximum', 'layer': 'environment'},
    ],
    'contracts': {},
    'layers': {},
  };
  test(
    'schema parsing rejects duplicate keys, aliases and unbounded input',
    () {
      for (final value in [
        'SECRET: a\nSECRET: b',
        'SECRET: &a [*a]',
        'SECRET: [',
        'a' * 32769,
      ]) {
        expect(
          () => parseSchema(value),
          throwsA(
            isA<FormatException>().having(
              (e) => e.toString(),
              'diagnostics',
              isNot(contains('SECRET')),
            ),
          ),
        );
      }
      expect(
        parseSchema(
          'variables: {A: {minimum: -1}}',
        )['variables']['A']['minimum'],
        '-1',
      );
    },
  );
  testWidgets(
    'readiness shows the responsible layer and filters to failing rules',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SingleChildScrollView(
              child: SizedBox(
                width: 360,
                child: ReadinessPanel(report: schema),
              ),
            ),
          ),
        ),
      );
      expect(find.text('Blocked'), findsOneWidget);
      expect(find.textContaining('Environment · Rule 1'), findsOneWidget);
      expect(find.text('TIMEOUT'), findsOneWidget);
      await tester.tap(find.text('Failed only'));
      await tester.pumpAndSettle();
      expect(find.text('POOL'), findsOneWidget);
      expect(find.text('TIMEOUT'), findsNothing);
    },
  );
  testWidgets('schema file preview refuses unrelated input without echoing it', (
    tester,
  ) async {
    String content = 'PRIVATE_KEY: wrong-file';
    Json? candidate;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: SchemaEditor(
            layer: 'repository',
            remove: false,
            active: schema,
            environment: subject,
            environments: const {subject: 'Production'},
            pick: () async => XFile.fromData(
              Uint8List.fromList(utf8.encode(content)),
              name: 'fixture.yaml',
            ),
            prepare: (contract) async {
              candidate = contract;
              throw const Failure(467);
            },
          ),
        ),
      ),
    );
    Future<void> tap(String title) async {
      await tester.tap(find.text(title));
      // Blob reads in Chrome finish outside the test binding's fake clock.
      await tester.pump();
      for (
        var i = 0;
        i < 50 && find.byType(LinearProgressIndicator).evaluate().isNotEmpty;
        i++
      ) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      await tester.pumpAndSettle();
    }

    await tap('Load file');
    expect(find.textContaining('wrong-file'), findsNothing);
    expect(find.textContaining('32 KiB'), findsOneWidget);
    content =
        'schemaVersion: 1\napplication: fixture\nvariables: {PORT: {type: port}}';
    await tap('Load file');
    await tap('Preview readiness');
    expect(candidate?['variables']['PORT']['type'], 'port');
    expect(find.text('Submit change'), findsNothing);
  });
  testWidgets(
    'constraint editor applies a bound and strict flag before preview',
    (tester) async {
      tester.view.physicalSize = const Size(920, 1050);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      Json? candidate;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: SchemaEditor(
              layer: 'environment',
              remove: false,
              active: schema,
              environment: subject,
              environments: const {subject: 'Production'},
              prepare: (contract) async {
                candidate = contract;
                throw const Failure(422, {
                  'environment': subject,
                  'issues': [
                    {'rule': 1, 'code': 'empty-range', 'layer': 'environment'},
                  ],
                });
              },
            ),
          ),
        ),
      );
      Future<void> tap(String title) async {
        await tester.tap(find.text(title).last);
        await tester.pumpAndSettle();
      }

      await tap('Adjust rule');
      await tester.enterText(
        find.widgetWithText(TextFormField, 'Maximum'),
        '40',
      );
      await tap('Apply to draft');
      await tap('Strict validation');
      await tap('Preview readiness');
      expect(candidate?['strict'], true);
      expect(candidate?['variables']['POOL']['maximum'], '40');
      expect(
        find.textContaining('numeric ranges do not overlap'),
        findsOneWidget,
      );
      expect(find.text('Submit change'), findsNothing);
    },
  );
  testWidgets('graph separates live paths, pins and disconnected sets', (
    tester,
  ) async {
    const frozen = 'c6065034-088a-49e7-9c2a-0e09613ae8b6';
    const other = '4dd15f26-82bc-40d1-9877-469f14512bdd';
    const nodes = <String, Json>{
      subject: {'title': 'Shared', 'revision': 4, 'references': []},
      testSet: {
        'title': 'API',
        'revision': 3,
        'references': [
          {'source': subject, 'effective': 'live'},
        ],
      },
      frozen: {
        'title': 'Worker',
        'revision': 2,
        'references': [
          {'source': testSet, 'effective': 'pinned'},
        ],
      },
      other: {'title': 'Unrelated', 'revision': 1, 'references': []},
    };
    expect(
      () => dependencyLevels({
        ...nodes,
        subject: {
          ...nodes[subject]!,
          'references': [
            {'source': frozen, 'effective': 'pinned'},
          ],
        },
      }, nodes.keys),
      throwsA(isA<Failure>()),
    );
    expect(downstream(nodes, subject), {testSet, frozen});
    expect(downstream(nodes, subject, liveOnly: true), {testSet});
    String? selected;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: DependencyGraph(
            nodes: nodes,
            selected: subject,
            onSelect: (v) => selected = v,
          ),
        ),
      ),
    );
    await tester.tap(find.text('API'));
    expect(selected, testSet);
    expect(find.text('Unrelated'), findsNothing);
    await tester.tap(find.text('All sets'));
    await tester.pumpAndSettle();
    expect(find.text('Unrelated'), findsOneWidget);
  });
  testWidgets(
    'secrets require opt-in and selection resets on historical pins',
    (tester) async {
      tester.view.physicalSize = const Size(920, 1100);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      const secret = {'id': subject, 'kind': 'secret', 'name': 'TOKEN'};
      ReferenceChoice? choice;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  choice = await showDialog<ReferenceChoice>(
                    context: ctx,
                    builder: (_) => ReferenceDialog(
                      scope: 'API / Production',
                      defaultMode: 'pinned',
                      sources: const [testSet],
                      nodes: const {
                        testSet: {
                          'title': 'Shared',
                          'revision': 2,
                          'entries': [secret],
                        },
                      },
                      load: (s, v) async {
                        expect(s, testSet);
                        expect(v, 1);
                        return [secret];
                      },
                    ),
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );
      Future<void> tap(String title) async {
        await tester.tap(find.text(title).last);
        await tester.pumpAndSettle();
      }

      await tap('Open');
      await tap('Preview impact');
      expect(choice!.change['selection']['secrets'], isEmpty);
      await tap('Open');
      await tap('TOKEN');
      await tap('Preview impact');
      expect(choice!.change['selection']['secrets'], [subject]);
      await tap('Open');
      await tap('TOKEN');
      await tap('Environment default · Pinned');
      await tap('Pinned');
      await tap('Revision 2 · Current');
      await tap('Revision 1');
      await tap('Preview impact');
      expect(choice!.version, 1);
      expect(choice!.change['selection']['secrets'], isEmpty);
      await tap('Open');
      await tap('Whole set');
      await tap('Single entry');
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Preview impact'),
            )
            .onPressed,
        isNull,
      );
      await tap('Source entry');
      await tap('Secret  ·  TOKEN');
      await tester.enterText(find.byType(TextFormField), 'WORKER_TOKEN');
      await tap('Preview impact');
      expect(choice!.change['selection'], {
        'type': 'entry',
        'entry': subject,
        'kind': 'secret',
        'alias': 'WORKER_TOKEN',
      });
    },
  );
  const origin = {'kind': 'secret', 'origin': 'override'};
  const difference = {
    'name': 'PRIVATE_TOKEN',
    'before': origin,
    'after': origin,
    'status': 'changed',
  };
  const metadata = {'declarations': true};
  testWidgets(
    'comparison filters matches and reports where changes came from',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: const Scaffold(
            body: ComparisonView(
              showMetadata: true,
              result: {
                'metadata': metadata,
                'rows': [
                  difference,
                  {
                    'name': 'SAME',
                    'before': origin,
                    'after': origin,
                    'status': 'same',
                  },
                ],
              },
            ),
          ),
        ),
      );
      expect(find.text('Value changed'), findsOneWidget);
      expect(find.text('PRIVATE_TOKEN'), findsOneWidget);
      expect(find.text('SAME'), findsNothing);
      await tester.tap(find.text('Differences only'));
      await tester.pumpAndSettle();
      expect(find.text('SAME'), findsOneWidget);
    },
  );
  testWidgets(
    'rollback previews dependents and requires explicit confirmation',
    (tester) async {
      tester.view.physicalSize = const Size(380, 780);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      String? submitted;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  submitted = await showDialog<String>(
                    context: ctx,
                    builder: (_) => const RollbackDialog(
                      source: 2,
                      active: 5,
                      target: testSet,
                      environments: {subject: 'Production'},
                      impact: [
                        {
                          'title': 'Payments',
                          'set': testSet,
                          'revision': 6,
                          'metadata': metadata,
                          'impact': {
                            subject: [difference],
                          },
                        },
                        {
                          'title': 'Dependent',
                          'set': subject,
                          'revision': 9,
                          'metadata': metadata,
                          'impact': <String, dynamic>{},
                        },
                      ],
                    ),
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();
      expect(find.text('Dependent  ·  Revision 9'), findsOneWidget);
      expect(find.text('Restore revision 2 as revision 6'), findsOneWidget);
      final submit = find.widgetWithText(FilledButton, 'Submit rollback');
      expect(tester.widget<FilledButton>(submit).onPressed, isNull);
      await tester.ensureVisible(find.byType(TextFormField));
      await tester.enterText(
        find.byType(TextFormField),
        'Restore prior settings',
      );
      await tester.ensureVisible(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(submit);
      await tester.pumpAndSettle();
      expect(submitted, 'Restore prior settings');
    },
  );
  const signedNote = <String, dynamic>{
    'change': subject,
    'set': testSet,
    'scope': subject,
    'receipt': 'receipt',
    'batch': 'batch',
    'message': 'Reviewed update',
    'revisions': {testSet: '7'},
    'requirements': {
      subject: {'approvals': 2, 'internal': 1},
    },
  };
  ChangeSummary summary({
    int internal = 1,
    bool voted = false,
    String state = 'pending',
    Json? overrides,
  }) => ChangeSummary.checked(
    subject,
    {'id': subject, 'target': testSet},
    signedNote,
    {
      'state': state,
      'revisions': signedNote['revisions'],
      'requirements': signedNote['requirements'],
      'votes': [
        {
          'environment_id': subject,
          'decision': 'approve',
          'total': 2,
          'internal': internal,
        },
      ],
      'voted': voted,
      'delegated': false,
      ...?overrides,
    },
  );

  test('signed revision and approval rules must agree with the server', () {
    expect(summary().canPublish, isTrue);
    expect(summary(internal: 0).canPublish, isFalse);
    for (final state in ['stale', 'cancelled', 'rejected', 'published']) {
      expect(summary(state: state).canPublish, isFalse);
    }
    for (final wrong in <Json>[
      {
        'revisions': {testSet: '8'},
      },
      {
        'requirements': {
          subject: {'approvals': 1, 'internal': 0},
        },
      },
      {'requirements': <String, dynamic>{}},
      {
        'votes': [
          {
            'environment_id': subject,
            'decision': 'reject',
            'total': 1,
            'internal': 0,
          },
        ],
        'state': 'invalid',
      },
    ]) {
      expect(() => summary(overrides: wrong), throwsA(isA<Failure>()));
    }
  });

  testWidgets('review decisions require confirmation and the original role', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(380, 780);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    const recipient = <String, dynamic>{
      'environment': 'Production',
      'project': 'Payments',
      'id': subject,
      'environment_id': subject,
    };
    String? decision;
    Future<void> tap(String text) async {
      await tester.tap(find.text(text).last);
      await tester.pumpAndSettle();
    }

    Future<void> open(ChangeSummary change, {bool owner = false}) async {
      decision = null;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  decision = await showDialog<String>(
                    context: ctx,
                    builder: (_) => ChangeDialog(
                      relationship: 'Partner',
                      detail: change,
                      reviewer: owner ? null : recipient,
                      environments: const {subject: 'Production'},
                      sets: const {testSet: 'Payments'},
                    ),
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );
      await tap('Open');
    }

    await open(summary(internal: 0));
    expect(find.text('Publish'), findsNothing);
    expect(find.text('Signature verified'), findsOneWidget);
    await tap('Reject');
    await tap('Cancel');
    expect(decision, isNull);
    await tap('Approve');
    await tap('Sign approval');
    expect(decision, 'approve');
    await open(summary(voted: true));
    expect(find.text('Approve'), findsNothing);
    expect(find.text('Reject'), findsNothing);
    await tap('Close');
    await open(summary(internal: 0), owner: true);
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Publish'))
          .onPressed,
      isNull,
    );
    await tap('Close');
    await open(summary(), owner: true);
    await tap('Publish');
    await tap('Publish now');
    expect(decision, 'publish');
    await open(summary(state: 'stale'), owner: true);
    expect(find.text('Publish'), findsNothing);
    expect(find.text('Cancel change'), findsNothing);
    await tap('Close');
  });

  testWidgets('per-set policy edits respect the internal approval bound', (
    tester,
  ) async {
    Json? result;
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: Scaffold(
          body: Builder(
            builder: (ctx) => TextButton(
              onPressed: () async {
                result = await showDialog<Json>(
                  context: ctx,
                  builder: (_) => const ChangePolicyDialog(
                    environment: 'Production',
                    set: 'Payments',
                    rule: {
                      'mode': 'approval',
                      'approvals': 3,
                      'internal_min': 2,
                    },
                  ),
                );
              },
              child: const Text('Open'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save rules'))
          .onPressed,
      isNull,
    );
    await tester.tap(find.text('3'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('1').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save rules'));
    await tester.pumpAndSettle();
    expect(result, {'mode': 'approval', 'approvals': 1, 'internal': 1});
  });

  test('public file, pin and rotation scope are checked before enrollment', () {
    expect(agentPrincipal('worker', subject, pin, key)['expected'], pin);
    expect(
      () => agentPrincipal('worker', subject, bytes(32), key),
      throwsA(isA<Failure>()),
    );
    expect(
      () => agentPrincipal(
        'worker',
        subject,
        pin,
        jsonEncode({...jsonDecode(key) as Json, 'root': 'private'}),
      ),
      throwsFormatException,
    );
    final manifest = jsonEncode({
      'project': subject,
      'set': subject,
      'environment': subject,
      'binding': subject,
      'entry': 'a' * 32,
      'provider': ['/provider'],
      'rollout': ['/rollout'],
      'instances': [subject],
      'max_age_seconds': 60,
      'emergency': true,
    });
    final scope = rotationScope(manifest, subject, subject, subject);
    expect(scope.keys, unorderedEquals(['policy', 'entry', 'binding']));
    expect(
      scope['policy'],
      base64.encode(sha256.convert(utf8.encode(manifest)).bytes),
    );
    expect(
      () => rotationScope(manifest, subject, subject, 'other'),
      throwsFormatException,
    );
  });

  test('health requires eligibility and a recent verified check-in', () {
    final now = DateTime.fromMillisecondsSinceEpoch(1000000);
    final row = <String, dynamic>{'eligible': true, 'expires': 1100};
    expect(agentSignal(row, now), 'Awaiting check-in');
    row['seen'] = 880;
    expect(agentSignal(row, now), 'Checked in');
    row['seen'] = 879;
    expect(agentSignal(row, now), 'Overdue');
    expect(agentSignal({...row, 'eligible': false}, now), 'Blocked');
    expect(agentSignal({...row, 'expires': 1000}, now), 'Expired');
    expect(agentSignal({...row, 'invalid': true}, now), 'Unverified');
  });

  testWidgets(
    'Agent panel handles narrow widths and revocation without changing the share',
    (tester) async {
      tester.view.physicalSize = const Size(360, 780);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final row = <String, dynamic>{
        'id': subject,
        'client': 'delivery-worker',
        'mode': 'redistribute',
        'eligible': true,
        'expires': 2100000000,
        'shares': [
          {'active': true, 'stale': true},
          {'pending': true},
        ],
      };
      String? decision;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => SingleChildScrollView(
                child: AgentCard(
                  agent: row,
                  now: DateTime(2026),
                  onDelegate: () {},
                  onSetup: () {},
                  onRemove: () async {
                    decision = await showDialog<String>(
                      context: ctx,
                      builder: (_) =>
                          RevokeAgentDialog(row, 'API / Production'),
                    );
                  },
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('2 total  ·  1 queued'), findsOneWidget);
      expect(find.text('Delegate access'), findsOneWidget);
      await tester.tap(find.text('Revoke'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(decision, isNull);
      await tester.tap(find.text('Revoke'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextFormField), 'Retire worker');
      await tester.tap(find.text('Revoke binding'));
      await tester.pumpAndSettle();
      expect(decision, 'Retire worker');
    },
  );

  testWidgets(
    'enrollment requires the matching independent pin and a public file',
    (tester) async {
      tester.view.physicalSize = const Size(900, 1180);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      Json? result;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => TextButton(
                onPressed: () async {
                  result = await showDialog<Json>(
                    context: ctx,
                    builder: (_) => EnrollmentDialog(
                      project: subject,
                      set: subject,
                      environment: subject,
                      scope: 'API / Production',
                      pick: () async => XFile.fromData(
                        Uint8List.fromList(utf8.encode(key)),
                        name: 'agent.public',
                        path: 'agent.public',
                      ),
                    ),
                  );
                },
                child: const Text('Enroll'),
              ),
            ),
          ),
        ),
      );
      Future<void> tap(String caption) async {
        await tester.ensureVisible(find.text(caption).last);
        await tester.tap(find.text(caption).last);
        await tester.pumpAndSettle();
      }

      await tap('Enroll');
      await tap('Validation');
      await tap('CI authorization');
      expect(find.text('CI public key'), findsOneWidget);
      await tap('CI authorization');
      await tap('Grant redistribution');
      expect(find.text('CI public key'), findsNothing);
      final fields = find.byType(TextFormField);
      await tester.enterText(fields.at(0), 'worker');
      await tester.enterText(fields.at(1), subject);
      await tester.enterText(fields.at(2), bytes(32));
      await tap('Agent public key');
      // Chrome reads the selected Blob outside Flutter's fake frame clock.
      for (
        var i = 0;
        i < 30 && find.text('agent.public').evaluate().isEmpty;
        i++
      ) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pumpAndSettle();
      }
      expect(find.text('agent.public'), findsOneWidget);
      await tap('Submit enrollment');
      expect(result, isNull);
      expect(find.textContaining('does not match'), findsOneWidget);
      await tester.enterText(fields.at(2), pin);
      await tap('Submit enrollment');
      expect(result?['mode'], 'redistribute');
      expect(result?['instance']['expected'], pin);
      expect(result!.containsKey('pipeline'), isFalse);
    },
  );
  final settings = Settings(
    'https://id.example/realms/test',
    'https://api.example',
    'https://web.example',
  );
  test('a different grant receipt cannot populate the owner review', () async {
    const set = '00000000-0000-4000-8000-000000000001';
    const grant = '00000000-0000-4000-8000-000000000002';
    final distribution = Distribution(
      (method, path, [data]) async => <String, dynamic>{
        'context': [
          'project',
          set,
          '2',
          'invite',
          'code',
          'secret.read',
          'other-grant',
        ],
      },
      (_) => fail('Unexpected decryption'),
    );
    await expectLater(
      distribution.pending({'set': set}, grant),
      throwsFormatException,
    );
  });
  test('only trusted origins and single-use issuer-bound callbacks', () {
    for (final bad in [
      'http://id.example',
      'https://x@api.example',
      'https://api.example/v1',
      'https://api.example?q=test',
      'https://api.example#x',
    ]) {
      expect(
        () => Settings(settings.issuer.toString(), bad, 'https://web.example'),
        throwsFormatException,
      );
    }
    final start = Login(settings, '${settings.web}/');
    expect(start.url.queryParameters['code_challenge_method'], 'S256');
    expect(start.url.queryParameters['response_mode'], 'fragment');
    expect(start.url.toString(), isNot(contains(start.verifier)));
    final ok = {
      'iss': [settings.issuer.toString()],
      'state': [start.state],
      'code': ['sample'],
    };
    final flow = Login.resume(settings, start.save());
    for (final invalid in [
      {
        ...ok,
        'iss': ['https://other.example'],
      },
      {
        ...ok,
        'state': ['bad'],
      },
      {
        ...ok,
        'code': ['a', 'b'],
      },
      {
        ...ok,
        'error': ['denied'],
      },
    ]) {
      expect(() => flow.validate(invalid), throwsFormatException);
    }
    expect(flow.validate(ok), 'sample');
    expect(() => flow.validate(ok), throwsFormatException);
    expect(
      () =>
          Login.resume(settings, {...start.save(), 'created': 0}).validate(ok),
      throwsFormatException,
    );
  });
  test('no client secret, redirects or requests after logout', () async {
    final login = Login(settings, 'http://127.0.0.1:8081/callback');
    final transport = MockClient((request) async {
      expect(request.followRedirects, isFalse);
      if (request.url.host == 'id.example') {
        expect(request.headers.containsKey('Authorization'), isFalse);
        expect(request.bodyFields.containsKey('client_secret'), isFalse);
        expect(request.bodyFields['code_verifier'], login.verifier);
        return http.Response(
          '{"access_token":"sample","expires_in":60,"token_type":"Bearer"}',
          200,
        );
      }
      expect(request.url.toString(), 'https://api.example/v1/me');
      expect(request.headers['Authorization'], 'Bearer sample');
      return http.Response('[]', 200);
    });
    final api = await login.exchange('example', transport: transport);
    expect(await api.request('GET', '/v1/me'), isEmpty);
    await expectLater(
      api.request(
        'GET',
        '/v1/sets/${'a' * 36}/grants/${'b' * 36}/secret.write/../read',
      ),
      throwsFormatException,
    );
    await expectLater(
      api.request('GET', '/v1/../other'),
      throwsFormatException,
    );
    api.close();
    await expectLater(api.request('GET', '/v1/me'), throwsA(isA<Failure>()));
  });
  test(
    'contact details include only routing labels and reject extra fields',
    () {
      const sub = 'f34b7761-c62b-4acd-8000-000000000001';
      final card = contactCard({
        'organizationId': '',
        'organization': '',
        'name': 'Alex',
        'rootPin': 'not a contact field',
      }, sub);
      expect(card, isNot(contains('rootPin')));
      final data = parseContact(card);
      expect(data['organization_id'], isNull);
      expect(data['subject'], sub);
      expect(
        () => parseContact(jsonEncode({...data, 'organization_id': sub})),
        throwsFormatException,
      );
      expect(
        () => parseContact(jsonEncode({...data, 'device_name': 'test'})),
        throwsFormatException,
      );
      expect(
        () => parseContact(
          jsonEncode({...data, 'recipient_name': 'Alex\nTrusted'}),
        ),
        throwsFormatException,
      );
    },
  );
  testWidgets('known names and aliases select exactly one relationship', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: theme(),
        home: const ContactPicker([
          {
            'subject': 'one',
            'recipient_name': 'Alex',
            'organization_id': 'a',
            'organization_name': 'Northwind',
            'organization_alias': 'Partner',
          },
          {
            'subject': 'two',
            'recipient_name': 'Alex',
            'organization_id': 'b',
            'organization_name': 'Other',
          },
        ], 'Portal / Production'),
      ),
    );
    expect(find.textContaining('Alex'), findsNWidgets(2));
    await tester.enterText(find.byType(TextField), 'partner');
    await tester.pumpAndSettle();
    expect(find.textContaining('Alex'), findsOneWidget);
    expect(find.textContaining('Northwind'), findsOneWidget);
    expect(find.textContaining('two'), findsNothing);
  });
  testWidgets(
    'independent rotation and addition rules, recipient overrides and reset',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 1400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final rules = <String, dynamic>{
        'environment': <String, dynamic>{},
        'sets': <String, dynamic>{},
        'recipients': <String, dynamic>{},
        'entries': <String, dynamic>{},
      };
      await tester.pumpWidget(
        MaterialApp(
          theme: theme(),
          home: PolicyDialog(
            rules: rules,
            environment: 'Production',
            set: 'my-set',
            title: 'API',
            recipient: const {
              'id': 'invite',
              'recipient_name': 'Alex',
              'subject': 'person',
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      Future<void> choose(int i, String choice) async {
        await tester.tap(find.byType(DropdownButtonFormField<String>).at(i));
        await tester.pumpAndSettle();
        await tester.tap(find.text(choice).last);
        await tester.pumpAndSettle();
      }

      await choose(3, 'Review');
      await choose(4, 'Automatic');
      expect(rules['recipients']['my-set/invite'], {
        'secret_updates': false,
        'new_secrets': true,
      });
      await choose(3, 'Inherit · Automatic');
      expect(rules['recipients']['my-set/invite'], {'new_secrets': true});
      await choose(0, 'Environment default');
      await choose(3, 'Review');
      expect(rules['environment'], {'secret_updates': false});
      expect(rules['sets'], isEmpty);
    },
  );
  testWidgets('sharing requires explicit rights and a complete device code', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1440, 1600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    ({String code, Set<String> rights, bool pinned, String? binding})? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (ctx) => Scaffold(
            body: TextButton(
              onPressed: () async {
                result =
                    await showDialog<
                      ({
                        String code,
                        Set<String> rights,
                        bool pinned,
                        String? binding,
                      })
                    >(
                      context: ctx,
                      builder: (_) => GrantDialog(
                        {
                          'project': 'Service',
                          'environment': 'Test',
                          'subject': 'person',
                        },
                        {'binding': List.filled(14, 'id')},
                        {
                          'title': 'Shared',
                          'agents': [
                            {'id': 'binding', 'client': 'lab-agent'},
                          ],
                          'revision': 2,
                          'grant': {'rights': 'config.read,secret.read,export'},
                        },
                        null,
                      ),
                    );
              },
              child: const Text('Share'),
            ),
          ),
        ),
      ),
    );
    Future<void> tap(String caption) async {
      final item = find.text(caption);
      await tester.ensureVisible(item);
      await tester.tap(item);
      await tester.pumpAndSettle();
    }

    await tap('Share');
    CheckboxListTile option(String caption) => tester.widget<CheckboxListTile>(
      find.widgetWithText(CheckboxListTile, caption),
    );
    expect(
      tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
      isNull,
    );
    expect(option('Export configuration').onChanged, isNull);
    await tap('Compare secrets without reading values');
    expect(option('See secret names').value, isTrue);
    await tap('See secret names');
    expect(option('Compare secrets without reading values').value, isFalse);
    await tap('Delegate updates to lab-agent');
    await tap('Pin this revision');
    expect(find.text('Delegate updates to lab-agent'), findsNothing);
    await tap('Pin this revision');
    expect(option('Delegate updates to lab-agent').value, isFalse);
    await tap('Delegate updates to lab-agent');
    await tap('See secret names');
    await tap('Read secret names and values');
    expect(option('See secret names').value, isFalse);
    await tap('Read variables');
    await tap('Export configuration');
    expect(option('Export configuration').value, isTrue);
    await tap('Read variables');
    expect(option('Export configuration').value, isFalse);
    await tap('Encrypt and share');
    expect(find.text('Enter the complete 44-character code.'), findsOneWidget);
    final code = base64.encode(List.filled(32, 1));
    await tester.enterText(find.byType(TextFormField), code);
    await tap('Encrypt and share');
    expect(result!.code, code);
    expect(result!.pinned, isFalse);
    expect(result!.binding, 'binding');
    expect(result!.rights, {'secret.read'});
  });
  test('device file round trip, encrypted edits and redacted reads', () async {
    const relation = 'f34b7761-c62b-4acd-8000-000000000001';
    const project = 'f34b7761-c62b-4acd-8000-000000000002';
    const set = 'f34b7761-c62b-4acd-8000-000000000003';
    const password = 'test device password';
    const root = 'test relationship password';
    final engine = await Account.open();
    addTearDown(engine.close);
    expect(() => engine.create(root, root), throwsStateError);
    final file = engine.create(password, root);
    final bundle = file['bundle'] as String;
    expect(bundle, isNot(contains(password)));
    expect(bundle, isNot(contains(root)));
    final nonce = base64.encode(List.filled(32, 8));
    expect(
      () => engine.prove(bundle, 'wrong pin', relation, nonce, password),
      throwsStateError,
    );
    final proof = engine.prove(
      bundle,
      file['pin'],
      relation,
      nonce,
      password,
      rootPassword: root,
    );
    expect(proof['proof']['certificate'], isNotNull);
    final seed = engine.project({
      'op': 'seed',
      'scope': [project, set, proof['fingerprint']],
    });
    expect(seed.keys, containsAll(['payload', 'envelope', 'signature']));
    expect(() => engine.project({'op': 'config'}), throwsStateError);
    final packet = engine.config({
      'type': 'new',
      'project': project,
      'set': set,
      'title': 'UI fixture',
    });
    engine.close();
    final fields = jsonDecode(bundle);
    XFile part(String name, dynamic value) => XFile.fromData(
      Uint8List.fromList(utf8.encode(jsonEncode(value))),
      name: name,
      path: name,
    );
    final imported = await loadFiles([
      part('device-flutter.vault', fields['device']),
      part('devices.json', fields['directory']),
    ]);
    final reopened = await Account.open();
    addTearDown(reopened.close);
    expect(
      reopened.prove(
        imported!,
        file['pin'],
        relation,
        nonce,
        password,
      )['proof']['certificate'],
      isNull,
    );
    final reviewRequest = <String, dynamic>{
      'env': project,
      'category': 'organization',
      'target': subject,
      'action': 'suspend',
      'stamp': 'a' * 64,
      'mode': '-',
      'period': '-',
      'grace': '-',
      'reason': testSet,
      'id': relation,
    };
    final decision = reopened.accessReview(reviewRequest);
    expect(decision['fields'].take(6), [
      'envarin.poc/access-review-v1',
      project,
      'organization',
      subject,
      'suspend',
      'a' * 64,
    ]);
    expect(decision['signature'].keys, containsAll(['ed25519', 'ml_dsa_65']));
    expect(
      () => reopened.accessReview({...reviewRequest, 'action': 'automatic'}),
      throwsStateError,
    );
    // The portable verifier uses the same canonical stream as the Agent.
    final frame = [
      project,
      '1',
      'initial',
      '1700000000000000',
      'a' * 64,
      'project-created',
      project,
      '-',
      '-',
      '0',
      '-',
      '-',
      'b' * 64,
      '-',
    ];
    final frames = '${jsonEncode(frame)}\n';
    final auditHead = {
      'height': 1,
      'root': sha256
          .convert(utf8.encode('envarin.poc/audit-v1|${frame.join("|")}'))
          .toString(),
    };
    final auditRequest = <String, dynamic>{
      'op': 'inspect',
      'project': project,
      'head': auditHead,
      'export': true,
    };
    final signedHeader = reopened.audit(frames, auditRequest)['header'];
    final evidence = '$signedHeader\n$frames';
    final openEvidence = <String, dynamic>{'op': 'open', 'project': project};
    expect(reopened.audit(evidence, openEvidence)['head'], auditHead);
    expect(
      () => reopened.audit(
        evidence.replaceFirst('project-created', 'project-renamed'),
        openEvidence,
      ),
      throwsStateError,
    );
    expect(
      () => reopened.audit(evidence, {...openEvidence, 'project': subject}),
      throwsStateError,
    );
    expect(
      () => reopened.audit(frames, {
        ...auditRequest,
        'previous': {'height': 2, 'root': 'f' * 64},
      }),
      throwsStateError,
    );
    expect(
      () => reopened.audit(frames, {
        ...auditRequest,
        'previous': {'height': 1, 'root': 'e' * 64},
      }),
      throwsStateError,
    );
    Json head(dynamic packet, int rev) => {
      'packet': packet,
      'revision': rev,
      'project': project,
      'set': set,
    };
    // Exercise the same signed job creation on native and WebAssembly.
    final enrolled = reopened.config({
      'type': 'agent',
      'request': {
        'action': 'enroll',
        'head': head(packet, 1),
        'peers': [],
        'environment': relation,
        'id': subject,
        'instance': agentPrincipal('delivery', subject, pin, key),
        'redistribute': true,
      },
    });
    final bound = head(enrolled['updates'][set], 2);
    const recoveryPassword = 'replacement device key';
    final kit = reopened.prepareRecovery(
      {
        'membership': relation,
        'project': project,
        'device': subject,
        'heads': [bound],
        'policies': {relation: null},
      },
      bundle,
      root,
      recoveryPassword,
      2,
      3,
    );
    final archive = kit['archive'] as Json;
    final shares = (kit['parts'] as List).cast<Json>();
    expect(jsonEncode(kit), isNot(contains('UI fixture')));
    expect(
      () => reopened.openRecovery(archive, [shares[0], shares[0]]),
      throwsStateError,
    );
    final replacement = await Account.open();
    addTearDown(replacement.close);
    final decoded = replacement.openRecovery(archive, [shares[2], shares[1]]);
    final successor = replacement.prove(
      decoded['bundle'],
      file['pin'],
      relation,
      nonce,
      recoveryPassword,
      rootPassword: root,
    );
    expect(successor['fingerprint'], isNot(proof['fingerprint']));
    expect(successor['fingerprint'], decoded['transfer']['successor']);
    final recovered = head(decoded['transfer']['updates'][set], 3);
    Json delegates(Account a, Json doc) => a.config({
      'type': 'distribution',
      'request': {
        'action': 'distributors',
        'head': doc,
        'environment': relation,
      },
    });
    expect(delegates(reopened, bound)['agents'], hasLength(1));
    expect(delegates(replacement, recovered)['agents'], isEmpty);
    expect(() => delegates(reopened, recovered), throwsStateError);
    expect(() => delegates(replacement, bound), throwsStateError);
    {
      final credential = successor['proof'];
      final custodian = successor['fingerprint'] as String;
      final snapshot = {
        'membership': relation,
        'project': project,
        'device': subject,
        'heads': [bound],
        'policies': {relation: null},
      };
      final initial = reopened.continuity({
        'op': 'setup',
        'snapshot': snapshot,
        'password': recoveryPassword,
        'relationship': root,
        'root': fields['root'],
        'rules': {
          relation: [
            1,
            [custodian],
          ],
        },
        'members': {
          custodian: {
            'signing': credential['signing'],
            'encryption': credential['encryption'],
          },
        },
      });
      final updated = reopened.continuity({
        'op': 'cover',
        'snapshot': snapshot,
        'plan': initial['capsule']['plan'],
      });
      expect(
        updated['transfer']['successor'],
        isNot(initial['capsule']['transfer']['successor']),
      );
      final request = {
        'kind': 'exercise',
        'nonce': set,
        'expires': (DateTime.now().millisecondsSinceEpoch ~/ 1000 + 600)
            .toString(),
        'votes': {},
      };
      final contribution = replacement.continuity({
        'op': 'vote',
        'capsule': updated,
        'challenge': request,
        'expected': proof['fingerprint'],
      });
      final complete = {
        ...request,
        'votes': {custodian: contribution},
      };
      Json exercise(Json challenge) => replacement.continuity({
        'op': 'finish',
        'challenge': challenge,
        'capsule': updated,
        'card': initial['card'],
        'password': recoveryPassword,
        'relationship': root,
      });
      expect(() => exercise(request), throwsStateError);
      expect(
        () => exercise({...complete, 'kind': 'restore'}),
        throwsStateError,
      );
      expect(() => exercise({...complete, 'expires': '1'}), throwsStateError);
      final receipt = exercise(complete);
      expect(receipt.keys, unorderedEquals(['proof', 'pin']));
      final evidence = {
        'successor': updated['transfer']['successor'],
        'nonce': set,
        'expires': request['expires'],
        'proof': receipt['proof'],
      };
      Json inspect(Json record) => reopened.continuity({
        'op': 'inspect',
        'capsule': updated,
        'exercise': record,
      });
      expect(inspect(evidence)['plan'], initial['card']['plan']);
      expect(() => inspect({...evidence, 'nonce': project}), throwsStateError);
    }
    Json governance(Json operation) =>
        reopened.config({'type': 'governance', 'request': operation});
    final control = governance({
      'action': 'write',
      'id': subject,
      'project': project,
      'set': set,
      'scope': relation,
      'digest': enrolled['digest'],
      'stamp': pin,
      'revisions': {set: '2'},
      'requirements': {
        relation: {'approvals': 0, 'internal': 0},
      },
      'message': 'Private approval fixture',
      'reviewers': [],
      'organization': relation,
    });
    expect(jsonEncode(control), isNot(contains('Private approval fixture')));
    final note = control['notes']['owner'];
    final inspected = governance({
      'action': 'inspect',
      'id': subject,
      'packet': note,
    });
    expect(inspected['message'], 'Private approval fixture');
    expect(inspected['batch'], enrolled['digest']);
    expect(
      governance({
        'action': 'publish',
        'id': subject,
        'set': set,
        'packet': note,
      })['signature'],
      isNotNull,
    );
    expect(
      () => governance({
        'action': 'publish',
        'id': subject,
        'set': 'different',
        'packet': note,
      }),
      throwsStateError,
    );
    expect(
      () => governance({
        'action': 'inspect',
        'id': subject,
        'packet': note,
        'expected': inspected['receipt'],
        'decision': 'approve',
      }),
      throwsStateError,
    );
    final listing = reopened.config({
      'type': 'agent',
      'request': {'action': 'list', 'head': bound},
    });
    expect(listing['agents'].single['mode'], 'redistribute');
    final removed = reopened.config({
      'type': 'agent',
      'request': {
        'action': 'remove',
        'head': bound,
        'peers': [],
        'id': subject,
      },
    });
    final empty = reopened.config({
      'type': 'agent',
      'request': {'action': 'list', 'head': head(removed['updates'][set], 3)},
    });
    expect(empty['agents'], isEmpty);
    final batch = reopened.config({
      'type': 'edit',
      'head': head(packet, 1),
      'peers': [],
      'change': {
        'action': 'add',
        'kind': 'secret',
        'name': 'TEST_MARKER',
        'value': 'synthetic-value',
        'environment': 'base',
      },
    });
    expect(jsonEncode(batch), isNot(contains('TEST_MARKER')));
    expect(jsonEncode(batch), isNot(contains('synthetic-value')));
    final rev2 = head(batch['updates'][set], 2);
    final compare = reopened.config({
      'type': 'compare',
      'left': head(packet, 1),
      'right': rev2,
      'from': 'base',
      'to': 'base',
    });
    expect(compare['rows'].single['status'], 'added');
    expect(jsonEncode(compare), isNot(contains('synthetic-value')));
    final info = reopened.config({'type': 'revision_info', 'head': rev2});
    expect(info['parent'], batch['previous'][set]);
    final restore = reopened.config({
      'type': 'restore',
      'head': rev2,
      'peers': [],
      'snapshot': head(packet, 1),
    });
    expect(restore['scope'], 'all');
    final prospective = head(restore['updates'][set], 3);
    final impact = reopened.config({
      'type': 'compare',
      'left': rev2,
      'right': prospective,
      'from': 'all',
      'to': 'all',
    });
    expect(impact['impact']['base'].single['status'], 'removed');
    expect(jsonEncode(impact), isNot(contains('synthetic-value')));
    expect(
      () => reopened.config({
        'type': 'restore',
        'head': rev2,
        'peers': [],
        'snapshot': rev2,
      }),
      throwsStateError,
    );
    expect(
      () => reopened.config({
        'type': 'compare',
        'left': rev2,
        'right': prospective,
        'from': 'base',
        'to': 'base',
      }, revealEntry: 'unexpected'),
      throwsStateError,
    );
    final show = {
      'type': 'show',
      'head': head(batch['updates'][set], 2),
      'environment': 'base',
      'reveal': false,
    };
    final rules = reopened.config({
      'type': 'distribution',
      'request': {
        'action': 'save',
        'project': project,
        'environment': relation,
        'version': 1,
        'policy': {
          'environment': {'secret_updates': false, 'new_secrets': true},
        },
      },
    });
    expect(jsonEncode(rules), isNot(contains('new_secrets')));
    dynamic loadPolicy(String environment) => reopened.config({
      'type': 'distribution',
      'request': {
        'action': 'load',
        'project': project,
        'environment': environment,
        'policy': rules,
      },
    });
    expect(loadPolicy(relation)['rules']['environment'], {
      'secret_updates': false,
      'new_secrets': true,
    });
    expect(() => loadPolicy(set), throwsStateError);
    final row = reopened.config(show)['entries'].single;
    final inherit = reopened.config({
      'type': 'edit',
      'head': rev2,
      'peers': [],
      'change': {
        'action': 'inherit',
        'entry': row['id'],
        'environment': relation,
      },
    });
    final source = head(inherit['updates'][set], 3);
    final consumer = reopened.config({
      'type': 'new',
      'project': project,
      'set': testSet,
      'title': 'Consumer',
    });
    final link = reopened.config({
      'type': 'reference',
      'head': {...head(consumer, 1), 'set': testSet},
      'peers': [source],
      'change': {
        'action': 'link',
        'source': set,
        'environment': relation,
        'mode': 'live',
        'selection': {
          'type': 'set',
          'secrets': [row['id']],
          'prefix': 'UP_',
        },
      },
    });
    final linked = {...head(link['updates'][testSet], 2), 'set': testSet};
    Json deployment(String action, Json body) => reopened.config({
      'type': 'deploy',
      'request': {'action': action, ...body},
    });
    final scope = {'project': project, 'set': set, 'environment': relation};
    final profile = deployment('enroll', {
      ...scope,
      'profile': {
        'name': 'Private runner',
        'target': subject,
        ...agentPrincipal('fixture', subject, pin, key),
      },
    });
    expect(jsonEncode(profile), isNot(contains('Private runner')));
    expect(
      deployment('open_profile', {...scope, ...profile})['name'],
      'Private runner',
    );
    expect(
      () => deployment('open_profile', {
        ...scope,
        ...profile,
        'environment': subject,
      }),
      throwsStateError,
    );
    final input = {'head': source, 'environment': relation};

    final policyFields = boot().fields(
      project,
      relation,
      subject,
      testSet,
      'initial',
    );
    final signedPolicy = deployment('sign_baseline', {
      ...input,
      'fields': policyFields,
    });
    final inventory = {
      ...signedPolicy,
      'target_id': subject,
      'id': testSet,
      'state': 'active',
      'digest': policyFields[10],
      'checked': instant,
      'ordinal': 42,
      'deadline': instant + 300,
    };
    TrustRecord readPolicy(Json row) =>
        TrustRecord.verify(reopened, source, relation, row);
    final enrolledPolicy = readPolicy(inventory);
    expect(enrolledPolicy.status(instant), 'Awaiting proof');
    expect(enrolledPolicy.status(instant + 300), 'Deadline passed');
    expect(enrolledPolicy.baseline['owner'], isNotNull);
    expect(
      readPolicy({...inventory, 'seen': instant}).status(instant),
      'Proof recorded',
    );
    final suspended = readPolicy({
      ...inventory,
      'id': set,
      'state': 'suspended',
      'reason': 'measurement',
    });
    expect(suspended.status(instant), 'Suspended');
    expect(
      () => boot(devicePin: bytes(32)).checkReplacement(suspended),
      throwsA(isA<Failure>()),
    );
    for (final changes in <Json>[
      {'target_id': relation},
      {'digest': 'a' * 64},
      {'state': 'suspended'},
      {
        'fields': [...policyFields]..[10] = 'b' * 64,
      },
      {
        'proof': {...signedPolicy['proof'], 'ml_dsa_65': bytes(3309)},
      },
      {
        'proof': {...signedPolicy['proof'], 'ed25519': bytes(64)},
      },
    ]) {
      expect(
        () => readPolicy({...inventory, ...changes}),
        throwsA(isA<Failure>()),
      );
    }
    expect(
      () => deployment('sign_baseline', {
        ...input,
        'environment': subject,
        'fields': policyFields,
      }),
      throwsStateError,
    );
    expect(
      () => deployment('trust', {'fields': policyFields}),
      throwsStateError,
    );
    expect(() => deployment('attest', {}), throwsStateError);
    final overview = deployment('overview', input);
    expect(
      overview.keys,
      unorderedEquals(['ready', 'status', 'title', 'lease']),
    );
    expect(overview['lease'], {
      'present': false,
      'conflict': false,
      'valid': true,
      'local': true,
      'entry': null,
      'binding': null,
    });
    expect(() => deployment('snapshot', input), throwsStateError);
    expect(() => deployment('key', {}), throwsStateError);
    final typed = reopened.config({
      'type': 'schema',
      'head': linked,
      'peers': [source],
      'layer': 'repository',
      'contract': {
        'schemaVersion': 1,
        'application': 'worker',
        'variables': {
          'LOG': {'type': 'string', 'default': 'private-fallback'},
          'UP_TEST_MARKER': {
            'type': 'string',
            'secret': true,
            'required': true,
            'minLength': 30,
          },
        },
      },
    });
    final snapshot = {...head(typed['updates'][testSet], 3), 'set': testSet};
    final query = {
      'type': 'schema_view',
      'head': snapshot,
      'environment': relation,
    };
    final validation = reopened.config(query);
    expect(validation['rules'].first['origin'], 'default');
    expect(validation['rules'].last['origin'], 'reference');
    expect(validation['issues'].single['code'], 'minLength');
    expect(validation['issues'].single['rule'], 2);
    expect(jsonEncode(validation), isNot(contains('synthetic-value')));
    expect(jsonEncode(validation), isNot(contains('private-fallback')));
    expect(
      () => reopened.config(query, revealEntry: subject),
      throwsStateError,
    );
    final publicReport = reopened.config({...query, 'type': 'readiness'});
    expect(jsonEncode(publicReport), isNot(contains('UP_TEST_MARKER')));
    expect(publicReport['ready'], false);
    final inspect = {
      'type': 'reference_graph',
      'head': linked,
      'peers': [source],
      'environment': relation,
    };
    final graph = reopened.config(inspect);
    expect(
      graph['sets'][testSet]['references'].single['inputs'].single['name'],
      'UP_TEST_MARKER',
    );
    expect(jsonEncode(graph), isNot(contains('synthetic-value')));
    expect(
      () => reopened.config(inspect, revealEntry: row['id']),
      throwsStateError,
    );
    expect(
      () => reopened.config({
        'type': 'reference',
        'head': source,
        'peers': [linked],
        'change': {
          'action': 'link',
          'source': testSet,
          'environment': relation,
          'mode': 'pinned',
          'selection': {'type': 'set', 'secrets': [], 'prefix': ''},
        },
      }),
      throwsStateError,
    );
    expect(row['redacted'], isTrue);
    expect(row['value'], isNull);
    expect(reopened.config({...show, 'reveal': true}, revealEntry: row['id']), {
      'value': 'synthetic-value',
    });
    expect(() => reopened.config({...show, 'reveal': true}), throwsStateError);
    expect(
      () => reopened.config({...show, 'head': head(packet, 2)}),
      throwsStateError,
    );
  });
  testWidgets(
    'connected start never displays demo data and separate passwords are required',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(theme: theme(), home: ConnectedScreen(settings)),
      );
      await tester.pumpAndSettle();
      expect(find.text('Continue with Keycloak'), findsOneWidget);
      expect(find.text('Orbit Labs'), findsNothing);
      final context = tester.element(find.byType(Scaffold));
      final dialog = form(context, 'New organization', Task.create);
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextFormField).first, 'Example');
      for (final index in [1, 2, 3, 4]) {
        await tester.enterText(
          find.byType(TextFormField).at(index),
          'identical test password',
        );
      }
      await tester.tap(find.text('Save device file'));
      await tester.pumpAndSettle();
      expect(find.textContaining('different password'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(await dialog, isNull);
    },
  );
}
