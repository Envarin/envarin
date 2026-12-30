import 'dart:convert';
import 'package:envarin_agent/rotation.dart';
import 'package:envarin_cli/connect.dart' show newIdentifier;
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void expect(bool condition) {
  if (!condition) throw StateError('Rotation invariant failed');
}

class Journal implements RotationJournal {
  Json data = {};
  bool live = true;
  @override
  Future<void> check() async {
    if (!live) throw const JournalFailure();
  }

  @override
  Future<void> append(Json state) async {
    await check();
    data = jsonDecode(jsonEncode(state)) as Json;
  }
}

Future<void> main() async {
  final ids = [newIdentifier(), newIdentifier()];
  final doc = <String, dynamic>{
    'project': newIdentifier(),
    'set': newIdentifier(),
    'environment': newIdentifier(),
    'entry': 'a' * 32,
    'binding': newIdentifier(),
    'emergency': true,
    'instances': ids,
    'max_age_seconds': 100,
    'renew_before_seconds': 10,
    'provider': ['/provider'],
    'rollout': ['/rollout'],
  };
  final policy = AgentRotationPolicy(doc);
  final journal = Journal();
  var clock = 100;
  final old = newIdentifier(), candidate = newIdentifier();
  var stale = true,
      retired = false,
      attempts = 0,
      retireCalls = 0,
      externalCalls = 0;
  final cycles = <String>{};
  Future<Json> adapter(dynamic command, Json req) async {
    externalCalls++;
    switch (req['op']) {
      case 'inspect':
        return {
          ...req,
          'status': 'active',
          'overlap': true,
          'version': retired ? candidate : old,
          'activated': retired ? clock : 100,
          if (!retired) 'expires': 150,
        };
      case 'prepare':
        cycles.add(req['cycle']);
        if (attempts++ == 0) throw const Rejected();
        return {
          ...req,
          'version': candidate,
          'previous_status': 'active',
          'status': 'active',
        };
      case 'deploy':
        return {...req, 'accepted': true};
      case 'observe':
        return {
          ...req,
          'adopted': true,
          'healthy': true,
          if (stale && req['instance'] == ids.last)
            'challenge': newIdentifier(),
        };
      case 'retire':
        retireCalls++;
        retired = true;
        throw const Rejected(); // Lost response after committed retirement.
      case 'verify':
        return {
          ...req,
          'status': 'active',
          'previous_status': retired ? 'revoked' : 'active',
        };
      default:
        throw StateError('Unknown operation');
    }
  }

  Future<Json> run([String? event]) => RotationWorker(
    policy,
    journal,
    jsonDecode(jsonEncode(journal.data)),
    () => clock,
    adapter: adapter,
  ).tick(event);
  expect((await run())['next_run'] == 140);
  clock = 139;
  expect((await run())['status'] == 'waiting' && externalCalls == 1);
  clock = 140;
  expect((await run())['next_run'] == 145 && attempts == 1);
  expect((await run())['status'] == 'retry' && attempts == 1);
  clock = 145;
  expect((await run())['next_run'] == 155 && cycles.length == 1 && !retired);
  expect(journal.data['phase'] == 'deploying');
  stale = false;
  final event = newIdentifier();
  expect((await run(event))['phase'] == 'retiring' && retireCalls == 1);
  expect((await run(event))['status'] == 'duplicate');
  final before = externalCalls;
  journal.live = false;
  clock = 165;
  try {
    await run();
    throw StateError('Withdrawn authority accepted');
  } on JournalFailure {
    expect(before == externalCalls);
  }
  journal.live = true;
  expect(
    (await run())['status'] == 'verified' && retireCalls == 1 && attempts == 2,
  );
  expect((await run(event))['status'] == 'duplicate');
  final disabled = AgentRotationPolicy({...doc, 'emergency': false});
  RotationWorker restart(AgentRotationPolicy activePolicy) => RotationWorker(
    activePolicy,
    journal,
    jsonDecode(jsonEncode(journal.data)),
    () => clock,
    adapter: adapter,
  );
  final schedule = <String, dynamic>{
    'operation': 'schedule',
    'id': newIdentifier(),
    'at': clock + 30,
  };
  expect((await restart(disabled).managed(schedule))['status'] == 'rejected');
  expect(journal.data['early'] == null);
  expect((await restart(policy).managed(schedule))['status'] == 'scheduled');
  clock += 29;
  expect((await restart(policy).managed(null))['status'] == 'waiting');
  final snapshot = restart(policy).observation(false);
  expect(snapshot['control'] == false && snapshot['early'] == clock + 1);
  expect(
    !jsonEncode(snapshot).contains(candidate) &&
        !jsonEncode(snapshot).contains(old),
  );
  clock++;
  // The fake adapter returns the same version. The scheduled job must run
  // once and retry that cycle instead of minting another incident.
  expect((await restart(policy).managed(null))['status'] == 'retry');
  expect(
    journal.data['early'] == null &&
        journal.data['incidents'].last == schedule['id'],
  );
  expect(journal.data['control']['status'] == 'retry' && attempts == 3);
  expect(
    (await restart(policy).managed(null))['status'] == 'retry' && attempts == 3,
  );
  journal.data['reconciliation'] = {
    'at': clock,
    'phase': journal.data['phase'],
    'cycle': journal.data['cycle'],
    'status': 'conflict',
  };
  final calls = externalCalls;
  expect(
    (await restart(
          policy,
        ).managed({'operation': 'recover', 'id': newIdentifier()}))['status'] ==
        'rejected',
  );
  expect(externalCalls == calls);
  try {
    await RotationWorker(
      disabled,
      journal,
      {},
      () => clock,
      adapter: adapter,
    ).tick(newIdentifier());
    throw StateError('Emergency opt-out ignored');
  } on Rejected {
    expect(retireCalls == 1);
  }
  // Recreate the worker after every failure to exercise durable backoff.
  final unavailable = Journal();
  for (final delay in [5, 10, 20, 40, 80, 160, 320, 640, 900, 900]) {
    final result = await RotationWorker(
      policy,
      unavailable,
      jsonDecode(jsonEncode(unavailable.data)),
      () => clock,
      adapter: (_, request) async => throw const Rejected(),
    ).tick();
    expect(result['status'] == 'retry' && result['next_run'] == clock + delay);
    clock += delay;
  }
  final unknown = Journal();
  final changes = <String>[];
  final report = await RotationWorker(
    policy,
    unknown,
    {},
    () => clock,
    adapter: (_, request) async {
      changes.add(request['op']);
      return {
        ...request,
        'overlap': true,
        'version': newIdentifier(),
        'status': 'active',
        'activated': 100,
        'value': 'unwanted material',
      };
    },
  ).tick();
  expect(report['status'] == 'retry' && changes.single == 'inspect');
  expect(!jsonEncode(unknown.data).contains('unwanted material'));
  try {
    AgentRotationPolicy({
      ...doc,
      'instances': [ids.first, ids.first],
    });
    throw StateError('Duplicate target accepted');
  } on Rejected {
    /* expected */
  }
  print(
    'PASS  Expiry, durable retry, fresh observations, emergency replay, withdrawal and lost retirement response',
  );
}
