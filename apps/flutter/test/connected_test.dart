import 'dart:convert';
import 'dart:typed_data';
import 'package:file_selector/file_selector.dart';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:envarin_lab/connected/auth.dart';
import 'package:envarin_lab/connected/forms.dart';
import 'package:envarin_lab/connected/screen.dart';
import 'package:envarin_lab/style.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

void main() {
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
    await tap('Delegate updates to lab-agent');
    await tap('Pin this revision');
    expect(find.text('Delegate updates to lab-agent'), findsNothing);
    await tap('Pin this revision');
    expect(option('Delegate updates to lab-agent').value, isFalse);
    await tap('Delegate updates to lab-agent');
    await tap('See secret names only');
    await tap('Read secret names and values');
    expect(option('See secret names only').value, isFalse);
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
    Json head(dynamic packet, int rev) => {
      'packet': packet,
      'revision': rev,
      'project': project,
      'set': set,
    };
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
