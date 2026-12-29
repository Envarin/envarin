import 'dart:math';
import 'package:envarin_cli/connect.dart' show newIdentifier;
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;

/// The transport checks the current assignment and journal head before every
/// external call. A failed checkpoint must abort, never trigger another write.
abstract interface class RotationJournal {
  Future<void> check();
  Future<void> append(Json state);
}

typedef Adapter = Future<Json> Function(dynamic command, Json message);

class RotationWorker {
  final AgentRotationPolicy policy;
  final RotationJournal journal;
  final Adapter adapter;
  final int Function() now;
  final Json state;
  RotationWorker(
    this.policy,
    this.journal,
    this.state,
    this.now, {
    this.adapter = rotationAdapter,
  });

  String get phase => state['phase'];
  Json get doc => policy.doc;
  bool get idle => phase == 'scheduled' || phase == 'verified';

  Future<void> save(String next) async {
    state['phase'] = next;
    try {
      await journal.append(state);
    } catch (_) {
      throw const JournalFailure();
    }
  }

  Json report(String status) => {
    'status': status,
    'phase': phase,
    'next_run': state['next_run'],
    'failures': state['failures'],
    if (state['timing'] != null) 'schedule': state['timing'],
  };

  Future<Json> call(String op, [String? instance]) async {
    try {
      await journal.check();
    } catch (_) {
      throw const JournalFailure();
    }
    final request = <String, dynamic>{
      'op': op,
      'binding': doc['binding'],
      'cycle': state['cycle'],
      'metadata_only': true,
      if (op != 'inspect') 'previous': state['previous'],
      if (op != 'inspect' && op != 'prepare') 'version': state['version'],
      if (instance != null) ...{
        'instance': instance,
        'challenge': newIdentifier(),
      },
    };
    final reply = await adapter(
      doc[instance == null ? 'provider' : 'rollout'],
      request,
    );
    requireRotation(
      !reply.containsKey('value') &&
          request.keys
              .where((k) => k != 'metadata_only')
              .every((k) => reply[k] == request[k]),
    );
    return reply;
  }

  Future<Json> inspect() async {
    final active = await call('inspect');
    requireRotation(
      active['overlap'] == true &&
          active['status'] == 'active' &&
          rotationId(active['version']),
    );
    state['timing'] = policy.schedule.timing(
      now(),
      active['activated'],
      active['expires'],
    );
    return active;
  }

  Future<Json> tick([String? incident]) async {
    if (incident != null)
      requireRotation(rotationId(incident) && doc['emergency'] == true);
    if (state.isEmpty) {
      state.addAll({
        'cycle': newIdentifier(),
        'next_run': 0,
        'failures': 0,
        'incidents': <String>[],
      });
      await save('scheduled');
    }
    final incidents = state['incidents'] as List;
    if (incident != null && incidents.contains(incident))
      return report('duplicate');
    if (incident != null) {
      requireRotation(incidents.length < 256);
      incidents.add(incident);
      // Expedite the existing overlap rather than creating a second candidate.
      state['urgent'] = true;
      state['next_run'] = 0;
      await save(phase);
    }
    if (now() < state['next_run'])
      return report(state['failures'] == 0 ? 'waiting' : 'retry');
    try {
      if (idle) {
        final active = await inspect();
        requireRotation(
          state['version'] == null || active['version'] == state['version'],
        );
        state['version'] = active['version'];
        final due = state['timing']['due'] as int;
        if (now() < due && state['urgent'] != true) {
          state['failures'] = 0;
          state['next_run'] = min(due, now() + 300);
          await save(phase);
          return report('current');
        }
        state['previous'] = state.remove('version');
        state['cycle'] = newIdentifier();
        state['urgent'] = false;
        await save('preparing');
      }
      if (phase == 'preparing') {
        final candidate = await call('prepare');
        requireRotation(
          candidate['status'] == 'active' &&
              candidate['previous_status'] == 'active' &&
              rotationId(candidate['version']) &&
              candidate['version'] != state['previous'],
        );
        state['version'] = candidate['version'];
        await save('deploying');
      }
      if (phase == 'deploying') {
        for (final instance in policy.instances) {
          requireRotation((await call('deploy', instance))['accepted'] == true);
        }
        await observe();
        await save('retiring');
      }
      requireRotation(phase == 'retiring');
      var pair = await call('verify');
      if (!revocationVerified(pair, state['previous'], state['version'])) {
        requireRotation(
          pair['previous_status'] == 'active' && pair['status'] == 'active',
        );
        await observe();
        requireRotation((await call('retire'))['accepted'] == true);
        pair = await call('verify');
      }
      requireRotation(
        revocationVerified(pair, state['previous'], state['version']),
      );
      final current = await inspect();
      requireRotation(current['version'] == state['version']);
      state['failures'] = 0;
      state['urgent'] = false;
      state['verified_at'] = now();
      state['next_run'] = min(state['timing']['due'] as int, now() + 300);
      await save('verified');
      return report('verified');
    } on JournalFailure {
      rethrow;
    } catch (_) {
      final count = (state['failures'] as int) + 1;
      state['failures'] = count;
      state['next_run'] = now() + min(900, 5 << min(count - 1, 8));
      await save(phase);
      return report('retry');
    }
  }

  Future<void> observe() async {
    for (final instance in policy.instances) {
      final observation = await call('observe', instance);
      requireRotation(
        observation['healthy'] == true && observation['adopted'] == true,
      );
    }
  }
}

class JournalFailure implements Exception {
  const JournalFailure();
}
