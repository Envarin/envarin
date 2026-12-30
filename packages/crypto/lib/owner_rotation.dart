import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'envarin_crypto.dart' show Json;
import 'rejected.dart';

void requireRotation(bool condition) {
  if (!condition) throw const Rejected();
}

bool rotationId(Object? value) =>
    value is String &&
    RegExp(r'^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$').hasMatch(value);

const rotationTiming = {
  'max_age_seconds',
  'renew_before_seconds',
  'grace_seconds',
};

class RotationSchedule {
  final int age, lead, grace;
  RotationSchedule(Json data, [RotationSchedule? parent])
    : age = data['max_age_seconds'] ?? parent?.age,
      lead = data['renew_before_seconds'] ?? parent?.lead ?? 0,
      grace = data['grace_seconds'] ?? parent?.grace ?? 0 {
    requireRotation(
      age > 0 &&
          age <= 315360000 &&
          lead >= 0 &&
          lead < age &&
          grace >= 0 &&
          grace <= 315360000,
    );
    if (parent != null) {
      requireRotation(
        age <= parent.age && lead >= parent.lead && grace <= parent.grace,
      );
    }
  }

  Json timing(int now, int activated, int? expires) {
    requireRotation(
      activated > 0 &&
          activated <= now + 5 &&
          (expires == null || expires > activated),
    );
    final deadline = min(activated + age, expires ?? activated + age);
    return {
      'due': deadline - lead,
      'expires': deadline,
      'escalate': deadline + grace,
      'status': now >= deadline + grace
          ? 'overdue'
          : now >= deadline
          ? 'expired'
          : now >= deadline - lead
          ? 'due'
          : 'current',
    };
  }
}

String rotationDigest(Object value) =>
    base64.encode(sha256.convert(utf8.encode(jsonEncode(value))).bytes);

// Never turn absence, an exit-code report or an older successful observation
// into an adoption decision. Reports arrive in server receipt order.
List<List<String>>? adoption(
  Json evidence,
  Json target,
  String env,
  Json head,
) {
  requireRotation(
    evidence['environment'] == env &&
        evidence['target'] == target['id'] &&
        evidence['pin'] == target['pin'] &&
        evidence['client'] == target['client'] &&
        evidence['subject'] == target['subject'] &&
        evidence['revision'] == head['revision'].toString() &&
        evidence['digest'] == head['digest'],
  );
  if (evidence['current'] != true) return null;
  final instances = (target['instances'] as List).cast<String>();
  final latest = <String, Json>{};
  for (final row in (evidence['observations'] as List).cast<Json>()) {
    if (row['mode'] != 'environment') continue;
    if (!instances.contains(row['instance'])) return null;
    latest.putIfAbsent(row['instance'], () => row);
  }
  if (!instances.every(
    (i) =>
        latest[i]?['status'] == 'match' && rotationId(latest[i]?['challenge']),
  ))
    return null;
  return [
    for (final id in instances) [id, latest[id]!['challenge'] as String],
  ];
}

bool revocationVerified(Json report, String old, String replacement) =>
    old != replacement &&
    report['previous'] == old &&
    report['version'] == replacement &&
    report['previous_status'] == 'revoked' &&
    report['status'] == 'active';

class RotationConflict implements Exception {
  const RotationConflict();
}

String rotationPlanId(
  String project,
  String env,
  String fingerprint,
  Json item,
  RotationSchedule defaults,
) => rotationDigest([
  [project, item['set'], env, fingerprint, item['binding']],
  item,
  defaults.age,
  defaults.lead,
  defaults.grace,
]);

/// One owner-controlled cycle. Journal writes precede provider side effects.
/// A retry always consults both the encrypted owner state and the provider.
abstract class OwnerRotation {
  final String project, env, fingerprint;
  final Json item;
  final RotationSchedule schedule;
  final String planId;
  OwnerRotation(
    this.project,
    this.env,
    this.fingerprint,
    this.item,
    this.schedule,
    this.planId,
  );

  Future<dynamic> api(String verb, String path, [Json? data]);
  Future<Json> vault(String action, Json request);
  Future<Json> adapter(Json request, [Json? target]);
  Future<List> changes();
  Future<void> publishChange();
  Future<Json> replace(int revision, String value, Json graph);
  Future<Json> publish(Json target, int revision);
  Future<Json> evidence(Json target, Json release);
  Future<Json> validation(String set);
  String newCycle();

  String get source => item['set'];
  String get binding => item['binding'];
  String get path => 'rotations/$source/$env/$binding';
  List<Json> get targets => (item['targets'] as List).cast<Json>();
  List<String> get scope => [project, source, env, fingerprint, binding];
  int get now => DateTime.now().millisecondsSinceEpoch ~/ 1000;
  Json state = {}, timing = {};
  String phase = 'initial', parent = 'initial', cycle = '-';
  int sequence = 0;

  Json result(String status) => {
    'binding': binding,
    'phase': phase,
    'status': status,
    if (cycle != '-') 'cycle': cycle,
    if (phase == 'approval') 'change': cycle,
    if (timing.isNotEmpty) 'schedule': timing,
    if (phase == 'deploying') 'releases': state['issued'],
    if (phase == 'verified') 'verified_at': state['verified_at'],
    if (phase == 'verified') 'verification': state['verification'],
  };

  Future<void> read() async {
    final stored = await api('GET', path) as Json;
    if (stored.isEmpty) return;
    final opened = await vault('open', stored);
    final c = (opened['context'] as List).cast<String>();
    requireRotation(jsonEncode(c.take(5).toList()) == jsonEncode(scope));
    sequence = int.parse(c[5]);
    parent = stored['receipt'];
    phase = c[7];
    cycle = c[8];
    state = opened['state'];
    requireRotation(phase == 'verified' || state['policy'] == planId);
  }

  Future<void> save(String next, [List gate = const []]) async {
    final context = [
      ...scope,
      (sequence + 1).toString(),
      parent,
      next,
      cycle,
      gate.isEmpty ? '-' : rotationDigest(gate),
    ];
    final sealed = await vault('seal', {'context': context, 'state': state});
    final saved = await api('POST', path, {
      'packet': sealed['packet'],
      'gate': gate,
    });
    requireRotation(saved['receipt'] == sealed['receipt']);
    sequence++;
    parent = saved['receipt'];
    phase = next;
  }

  Future<Json> provider(String op) => adapter({
    'op': op,
    'binding': binding,
    'cycle': cycle,
    if (op != 'inspect') 'previous': state['previous'],
    if (op == 'verify' || op == 'retire') 'version': state['version'],
  });

  Future<Json> plan(String current, [String? candidate]) async {
    final head = await api('GET', 'sets/$source');
    requireRotation(head['project'] == project && head['set'] == source);
    final data = await vault('plan', {
      'head': head,
      'peers': await api('GET', 'sets/$source/peers'),
      'entry': item['entry'],
      'environment': env,
      'current': current,
      if (candidate != null) 'candidate': candidate,
    });
    final affected = (data['heads'] as Json).keys.toSet();
    final planned = targets.map((t) => t['set']).toSet();
    requireRotation(
      affected.length == planned.length && affected.containsAll(planned),
    );
    return data;
  }

  bool get activeCycle => phase != 'initial' && phase != 'verified';

  Future<Json> tick(
    bool checkOnly, {
    bool startEarly = false,
    bool allowRetirement = true,
  }) async {
    if (phase == 'retiring') {
      final observation = await provider('verify');
      if (revocationVerified(
        observation,
        state['previous'],
        state['version'],
      )) {
        return checkOnly ? result('revocation-observed') : finish();
      }
      if (!overlap(observation)) return result('revocation-unconfirmed');
    }
    final active = await provider('inspect');
    requireRotation(
      active['overlap'] == true &&
          active['status'] == 'active' &&
          rotationId(active['version']),
    );
    final current = active['value'] as String;
    requireRotation(!current.startsWith('envarin-provider:'));
    timing = schedule.timing(now, active['activated'], active['expires']);
    final idle = phase == 'initial' || phase == 'verified';
    if (idle) {
      if (phase == 'verified')
        requireRotation(active['version'] == state['version']);
      final initial = await plan(current);
      if (checkOnly || !startEarly && timing['status'] == 'current')
        return result(timing['status']);
      cycle = newCycle();
      state = {
        'policy': planId,
        'previous': active['version'],
        'initial': initial['heads'],
        'schedule': timing,
        'issued': <String, dynamic>{},
      };
      await save('preparing', [
        rotationDigest(initial['graph']),
        [
          for (final t in targets)
            [t['set'], t['id'], t['client'], t['subject'], t['instances']],
        ],
      ]);
    }
    requireRotation(active['version'] == state['previous']);
    if (checkOnly) return result('in-progress');
    // prepare is a compare-and-set operation keyed by the saved cycle UUID.
    final candidate = await provider('prepare');
    requireRotation(
      candidate['previous'] == state['previous'] &&
          candidate['status'] == 'active' &&
          candidate['previous_status'] == 'active' &&
          rotationId(candidate['version']) &&
          candidate['version'] != state['previous'] &&
          (state['version'] == null ||
              candidate['version'] == state['version']),
    );
    final replacement = candidate['value'] as String;
    requireRotation(
      replacement.isNotEmpty &&
          replacement != current &&
          !replacement.contains('\u0000'),
    );
    state['version'] = candidate['version'];
    var observed = await plan(current, replacement);
    if (!observed['replaced']) {
      requireRotation(phase == 'preparing' || phase == 'approval');
      final heads = observed['heads'] as Json;
      requireRotation(
        rotationDigest(heads) == rotationDigest(state['initial']),
      );
      final items = await changes();
      final change = items.where((row) => row['id'] == cycle).firstOrNull;
      if (change != null) {
        requireRotation(change['state'] == 'pending');
        if (phase == 'preparing') await save('approval');
        try {
          await publishChange();
        } on RotationConflict {
          return result('awaiting-approval');
        }
      } else {
        requireRotation(phase == 'preparing');
        final edit = await replace(
          heads[source]['revision'],
          replacement,
          observed['graph'],
        );
        if (edit['status'] == 'blocked') return result('validation-blocked');
        if (edit['status'] == 'pending') {
          requireRotation(edit['change'] == cycle);
          await save('approval');
          return result('awaiting-approval');
        }
      }
      observed = await plan(current, replacement);
      requireRotation(observed['replaced'] == true);
    }
    final heads = observed['heads'] as Json;
    if (phase == 'preparing' || phase == 'approval') {
      state['heads'] = heads;
      await save('deploying');
    }
    if (rotationDigest(heads) != rotationDigest(state['heads']))
      return result('revision-drift');
    final gate = <List>[];
    final issued = state['issued'] as Json;
    var waiting = false;
    for (final target in targets) {
      final String id = target['id'], set = target['set'];
      final head = heads[set] as Json;
      if (!issued.containsKey(id)) {
        requireRotation(phase == 'deploying');
        try {
          issued[id] = await publish(target, head['revision']);
        } on RotationConflict {
          return result('publication-blocked');
        }
        await save('deploying');
      }
      final release = issued[id] as Json;
      if (target['rollout'] != null && release['dispatched'] != true) {
        final response = await adapter({
          'op': 'deploy',
          'cycle': cycle,
          'binding': binding,
          'set': set,
          'target': id,
          'environment': env,
          'instances': target['instances'],
          'release': release['release'],
          'receipt': release['receipt'],
        }, target);
        requireRotation(
          response['accepted'] == true &&
              response['release'] == release['release'],
        );
        release['dispatched'] = true;
        await save('deploying');
      }
      final data = await evidence(target, release);
      final reports = adoption(data, target, env, head);
      if (reports == null) {
        waiting = true;
      } else {
        gate.add([
          set,
          head['revision'].toString(),
          head['digest'],
          id,
          release['release'],
          release['receipt'],
          reports,
        ]);
      }
    }
    if (waiting) return result('awaiting-adoption');
    if (!overlap(await provider('verify')))
      return result('overlap-unconfirmed');
    for (final set in heads.keys) {
      final status = await validation(set);
      if (status['required'] == true && status['ready'] != true)
        return result('validation-blocked');
    }
    if (!allowRetirement) return result('ready-to-retire');
    state['evidence'] = gate;
    await save('retiring', [rotationDigest(observed['graph']), gate]);
    // A provider ACK alone never completes a cycle. On timeout, re-observe
    // both generations before deciding whether another attempt is safe.
    try {
      await provider('retire');
    } on Rejected {
      // The write may already have reached the provider.
    }
    final verified = await provider('verify');
    if (!revocationVerified(verified, state['previous'], state['version'])) {
      return result('revocation-unconfirmed');
    }
    return finish();
  }

  bool overlap(Json report) =>
      report['previous'] == state['previous'] &&
      report['version'] == state['version'] &&
      report['previous_status'] == 'active' &&
      report['status'] == 'active';

  Future<Json> finish() async {
    state['verified_at'] = now;
    state['verification'] = {'previous_status': 'revoked', 'status': 'active'};
    await save('verified');
    return result('verified');
  }
}
