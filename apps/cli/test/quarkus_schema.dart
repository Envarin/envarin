import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:envarin_cli/schema.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart';

void check(bool valid, String step) {
  if (!valid) throw StateError(step);
}

/// Consume the actual Quarkus build output through the CLI parser and an
/// isolated owner device, then start the synthetic application with its snapshot.
Future<void> main(List<String> args) async {
  final target = Directory(args.single).absolute;
  final contract = await readSchema(File('${target.path}/envarin-schema.json'));
  check(
    contract['application'] == 'example-api' &&
        contract['variables'].length == 7,
    'Generated contract',
  );
  final temp = await Directory.systemTemp.createTemp('envarin-quarkus-');
  final vault = Directory('${temp.path}/owner');
  final random = Random.secure();
  String password() =>
      base64Url.encode(List.generate(32, (_) => random.nextInt(256)));
  final root = password(), device = password();
  const project = '00000000-0000-4000-8000-000000000001';
  const set = '00000000-0000-4000-8000-000000000002';
  const env = '00000000-0000-4000-8000-000000000003';
  Future<Json> invoke(
    String action,
    List<String> unlock, [
    Json? operation,
  ]) async {
    final peer = await Participant.vault(
      LabRole.member,
      action,
      vault,
      'laptop',
      unlock,
    );
    try {
      return (operation == null
              ? await peer.request('info')
              : await peer.request('config', {'operation': operation}))
          as Json;
    } finally {
      await peer.close();
    }
  }

  Future<Json> local(Json operation) => invoke('project', [device], operation);
  try {
    await invoke('init', [root]);
    await invoke('add', [root, device]);
    final head = <String, dynamic>{
      'project': project,
      'set': set,
      'revision': 1,
      'packet': await local({
        'type': 'new',
        'project': project,
        'set': set,
        'title': 'Generated contract test',
      }),
    };
    Future<void> change(Json change) async {
      final result = await local({...change, 'head': head, 'peers': []});
      check(result.containsKey('updates'), 'Encrypted change');
      head['packet'] = result['updates'][set];
      head['revision']++;
    }

    Future<Json> readiness() =>
        local({'type': 'readiness', 'head': head, 'environment': env});
    Future<void> entry(String name, String value, [String kind = 'secret']) =>
        change({
          'type': 'edit',
          'change': {
            'action': 'add',
            'kind': kind,
            'name': name,
            'environment': env,
            'value': value,
          },
        });
    await change({
      'type': 'schema',
      'layer': 'repository',
      'contract': contract,
    });
    final missing = await readiness();
    check(
      !missing['ready'] &&
          missing['issues'].length == 2 &&
          !jsonEncode(missing).contains('SERVICE_'),
      'Missing secrets',
    );
    await entry('SERVICE_DB_PASSWORD', '😀' * 10);
    await entry('WORKER_TOKEN', 'fixtureOnly');
    check(
      (await readiness())['status'] == 'validated',
      'Generated rules including UTF-16 length',
    );
    final snapshot = await local({
      'type': 'deploy',
      'request': {'action': 'snapshot', 'head': head, 'environment': env},
    });
    final values = snapshot['values'];
    check(
      values.length == 5 &&
          values['SERVICE_DB_POOL_SIZE'] == '10' &&
          values['SERVICE_LOG_LEVEL'] == 'INFO' &&
          values['WORKER_ENABLED'] == 'true',
      'Defaults and optionals',
    );
    await entry('SERVICE_DB_POOL_SIZE', '42', 'config');
    final deployment = await local({
      'type': 'deploy',
      'request': {'action': 'snapshot', 'head': head, 'environment': env},
    });
    final run = await Process.run(
      'java',
      ['-jar', '${target.path}/quarkus-app/quarkus-run.jar'],
      workingDirectory: temp.path,
      includeParentEnvironment: false,
      environment: (deployment['values'] as Map).cast<String, String>(),
      stdoutEncoding: null,
      stderrEncoding: null,
    );
    check(run.exitCode == 0, 'Quarkus startup and injected values');
    await change({
      'type': 'schema',
      'layer': env,
      'contract': {
        'schemaVersion': 1,
        'application': 'example-api',
        'variables': {
          'SERVICE_DB_PASSWORD': {'minLength': 11},
        },
      },
    });
    final tightened = await readiness();
    check(
      !tightened['ready'] &&
          tightened['issues'].single['layer'] == 'environment',
      'Administrative scalar constraint',
    );
    stdout.writeln(
      'PASS  Quarkus build output, CLI import, Rust validation, Quarkus startup and stricter policy',
    );
  } finally {
    await temp.delete(recursive: true);
  }
}
