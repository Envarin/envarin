import 'dart:convert';
import 'package:envarin_agent/rotation.dart';
import 'package:envarin_cli/connect.dart' show newIdentifier;
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;
import 'rotation.dart' show Journal, expect;

Future<void> main() async {
  final old = newIdentifier(),
      replacement = newIdentifier(),
      cycle = newIdentifier();
  final ids = [newIdentifier(), newIdentifier()];
  final policy = AgentRotationPolicy({
    'project': newIdentifier(),
    'set': newIdentifier(),
    'environment': newIdentifier(),
    'entry': 'a' * 32,
    'binding': newIdentifier(),
    'emergency': false,
    'instances': ids,
    'max_age_seconds': 100,
    'provider': ['/provider'],
    'rollout': ['/rollout'],
  });
  final journal = Journal();
  journal.data = {
    'phase': 'retiring',
    'cycle': cycle,
    'version': replacement,
    'previous': old,
    'next_run': 500,
    'failures': 1,
    'incidents': [],
  };
  final effects = <String>[];
  final installed = {ids.first};
  var current = newIdentifier(), previous = 'active';
  Future<Json> adapter(dynamic _, Json request) async {
    expect(request['cycle'] == cycle);
    switch (request['op']) {
      case 'inspect':
        return {
          ...request,
          'overlap': true,
          'version': current,
          'status': 'active',
          'activated': 90,
        };
      case 'verify':
        return {...request, 'status': 'active', 'previous_status': previous};
      case 'observe':
        return {
          ...request,
          'healthy': true,
          'adopted': installed.contains(request['instance']),
        };
      case 'deploy':
        effects.add('deploy');
        installed.add(request['instance']);
        return {...request, 'accepted': true};
      case 'retire':
        expect(installed.length == 2);
        effects.add('retire');
        current = replacement;
        previous = 'draining';
        return {...request, 'accepted': true};
      default:
        throw StateError('Unexpected operation');
    }
  }

  RotationWorker worker() => RotationWorker(
    policy,
    journal,
    jsonDecode(jsonEncode(journal.data)),
    () => 100,
    adapter: adapter,
  );
  final original = jsonEncode(journal.data);
  expect((await worker().reconcile())['status'] == 'conflict');
  try {
    await worker().recover();
    throw StateError('Foreign provider generation accepted');
  } on Rejected {
    expect(effects.isEmpty);
  }
  current = old;
  expect((await worker().reconcile())['status'] == 'rollout-incomplete');
  expect(effects.isEmpty && original == jsonEncode(journal.data));
  expect((await worker().recover())['status'] == 'retry');
  expect((await worker().reconcile())['status'] == 'draining');
  previous = 'revoked';
  expect((await worker().recover())['status'] == 'verified');
  expect((await worker().reconcile())['status'] == 'consistent');
  installed.clear();
  expect((await worker().reconcile())['status'] == 'rollout-incomplete');
  expect(
    effects.join(',') == 'deploy,deploy,retire' &&
        journal.data['cycle'] == cycle,
  );
  print(
    'PASS  Read-only reconciliation, foreign generation, partial deployment, session drain and forward recovery',
  );
}
