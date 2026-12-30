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
    state['inspected_at'] = now();
    return active;
  }

  // Observe without advancing the cycle or writing any provider state.
  Future<Json> reconcile() async {
    if (state.isEmpty) return {'status': 'uninitialized'};
    final active = await call('inspect');
    if (active['status'] != 'active' ||
        !rotationId(active['version']) ||
        active['overlap'] != true) {
      return report('conflict');
    }
    if (idle) {
      if (state['version'] == null) return report('uninitialized');
      if (active['version'] != state['version'] || active['pending'] == true)
        return report('conflict');
      if (phase == 'verified') {
        final pair = await call('verify');
        if (!revocationVerified(pair, state['previous'], state['version']))
          return report('conflict');
        if (!await adopted()) return report('rollout-incomplete');
      }
      final timing = policy.schedule.timing(
        now(),
        active['activated'],
        active['expires'],
      );
      return {
        ...report(
          state['urgent'] == true || state['failures'] != 0
              ? 'retry'
              : timing['status'] == 'current'
              ? (phase == 'verified' ? 'consistent' : 'awaiting-first-rotation')
              : timing['status'],
        ),
        'schedule': timing,
      };
    }
    if (phase == 'preparing') {
      return report(
        active['version'] == state['previous']
            ? 'resume-preparation'
            : 'conflict',
      );
    }
    final pair = await call('verify');
    if (pair['status'] != 'active') return report('conflict');
    if (pair['previous_status'] == 'active' &&
        active['version'] == state['previous']) {
      return report(
        await adopted() ? 'awaiting-retirement' : 'rollout-incomplete',
      );
    }
    if (phase == 'retiring' && active['version'] == state['version']) {
      if (pair['previous_status'] == 'draining') return report('draining');
      if (revocationVerified(pair, state['previous'], state['version']))
        return report('awaiting-confirmation');
    }
    return report('conflict');
  }

  /// A local operator can resume a failed cycle immediately. Never adopt a
  /// foreign version, start a new cycle, or reactivate a retired login.
  Future<Json> recover() async {
    requireRotation(state.isNotEmpty && !idle);
    final active = await call('inspect');
    requireRotation(active['status'] == 'active' && active['overlap'] == true);
    if (phase == 'preparing') {
      requireRotation(active['version'] == state['previous']);
    } else {
      final pair = await call('verify');
      requireRotation(pair['status'] == 'active');
      if (pair['previous_status'] == 'active') {
        requireRotation(active['version'] == state['previous']);
        if (phase == 'retiring') {
          // Retry delivery under the original signed retirement intent.
          await save(phase);
          await deploy();
        }
      } else {
        requireRotation(
          phase == 'retiring' &&
              active['version'] == state['version'] &&
              ['draining', 'revoked'].contains(pair['previous_status']),
        );
      }
    }
    state['next_run'] = 0;
    await save(phase);
    return tick();
  }

  Future<void> deploy() async {
    for (final instance in policy.instances) {
      requireRotation((await call('deploy', instance))['accepted'] == true);
    }
  }

  // Accept exactly one signed request against a journal head. Advance the
  // encrypted journal before making any adapter call so a replay cannot run it.
  Future<Json> managed(Json? request) async {
    final early = state['early'];
    final earlyDue =
        early != null && now() >= early['at'] && doc['emergency'] == true;
    if (request == null || state.isEmpty) {
      if (earlyDue) {
        final result = await tick(early['id']);
        if (state['control']?['id'] == early['id']) {
          state['control']['status'] = result['status'];
          await save(phase);
        }
        return result;
      }
      return tick();
    }
    final id = request['id'] as String, op = request['operation'] as String;
    requireRotation(rotationId(id));
    final ack = <String, dynamic>{
      'id': id,
      'operation': op,
      'status': 'accepted',
      'at': now(),
    };
    state['control'] = ack;
    await save(phase);
    Json result;
    try {
      if (currentCheck?['status'] == 'conflict') {
        requireRotation(op == 'reconcile' || op == 'cancel');
      }
      switch (op) {
        case 'reconcile':
          result = await reconcile();
          state['reconciliation'] = {
            'at': now(),
            'status': result['status'],
            'cycle': state['cycle'],
            'phase': phase,
          };
          if (result['schedule'] != null &&
              idle &&
              ![
                'conflict',
                'uninitialized',
                'rollout-incomplete',
              ].contains(result['status'])) {
            state['timing'] = result['schedule'];
            state['inspected_at'] = now();
          }
        case 'recover':
          requireRotation(!idle);
          result = await recover();
        case 'emergency':
          result = await tick(id);
        case 'schedule':
          final at = request['at'] as int;
          requireRotation(
            idle &&
                state['failures'] == 0 &&
                doc['emergency'] == true &&
                state['early'] == null &&
                at > now() &&
                at < state['timing']['due'] &&
                (state['incidents'] as List).length < 256,
          );
          state['early'] = {'at': at, 'id': id};
          result = report('scheduled');
        case 'cancel':
          requireRotation(state.remove('early') != null);
          result = report('cancelled');
        default:
          throw const JournalFailure();
      }
      ack['status'] = result['status'];
    } on JournalFailure {
      rethrow;
    } catch (_) {
      ack['status'] = 'rejected';
      result = report('rejected');
    }
    await save(phase);
    // Repeated inspections must not postpone scheduled renewals or retries.
    if (op == 'reconcile' && (earlyDue || now() >= state['next_run'])) {
      return managed(null);
    }
    return result;
  }

  Json? get currentCheck {
    final prior = state['reconciliation'];
    return prior != null &&
            prior['phase'] == phase &&
            prior['cycle'] == state['cycle']
        ? prior
        : null;
  }

  /// Explicit allowlist for the owner. Never copy provider responses, adapter
  /// paths, entry names, version identifiers or credential material here.
  Json observation(bool enabled) {
    final prior = currentCheck;
    return {
      'phase': phase,
      'next_run': state['next_run'],
      'failures': state['failures'],
      'control': enabled,
      'emergency': doc['emergency'],
      'instances': policy.instances.length,
      'inspected': state['inspected_at'],
      'verified': state['verified_at'],
      'timing': state['timing'],
      'early': state['early']?['at'],
      'last': state['control'],
      if (prior != null)
        'reconciliation': {'at': prior['at'], 'status': prior['status']},
    };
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
      state.remove('early');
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
        requireRotation(active['pending'] != true);
        state['version'] = active['version'];
        final due = state['timing']['due'] as int;
        if (now() < due && state['urgent'] != true) {
          state['failures'] = 0;
          state['next_run'] = min(due, now() + 300);
          await save(phase);
          return report('current');
        }
        state.remove('early');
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
        await deploy();
        requireRotation(await adopted());
        await save('retiring');
      }
      requireRotation(phase == 'retiring');
      var pair = await call('verify');
      if (!revocationVerified(pair, state['previous'], state['version'])) {
        requireRotation(
          pair['previous_status'] == 'active' && pair['status'] == 'active',
        );
        requireRotation(await adopted());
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

  Future<bool> adopted() async {
    for (final instance in policy.instances) {
      final observation = await call('observe', instance);
      if (observation['healthy'] != true || observation['adopted'] != true)
        return false;
    }
    return true;
  }
}

class JournalFailure implements Exception {
  const JournalFailure();
}
