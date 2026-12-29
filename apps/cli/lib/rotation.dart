part of 'connect.dart';

/// One owner-controlled cycle. Journal writes precede provider side effects.
/// A retry always consults both the encrypted owner state and the provider.
class _Rotation {
  final Administration admin;
  final RotationPolicy policy;
  final Json item;
  final String unlock;
  _Rotation(this.admin, this.policy, this.item, this.unlock);

  String get source => item['set'];
  String get binding => item['binding'];
  String get env => policy.environment;
  String get path => 'rotations/$source/$env/$binding';
  List<Json> get targets => (item['targets'] as List).cast<Json>();
  List<String> get scope => [
    policy.project,
    source,
    env,
    admin._fingerprint!,
    binding,
  ];
  String get planId => rotationDigest([
    scope,
    item,
    policy.defaults.age,
    policy.defaults.lead,
    policy.defaults.grace,
  ]);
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

  Future<Json> vault(String action, Json request) => admin._vault(
    admin._directory!,
    admin._label!,
    'project',
    unlock,
    'config',
    {
      'operation': {
        'type': 'rotation',
        'request': {'action': action, ...request},
      },
    },
  );

  Future<void> read() async {
    final stored = await admin.api('GET', path) as Json;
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
    final saved = await admin.api('POST', path, {
      'packet': sealed['packet'],
      'gate': gate,
    });
    requireRotation(saved['receipt'] == sealed['receipt']);
    sequence++;
    parent = saved['receipt'];
    phase = next;
  }

  Future<Json> provider(String op) => rotationAdapter(item['provider'], {
    'op': op,
    'binding': binding,
    'cycle': cycle,
    if (op != 'inspect') 'previous': state['previous'],
    if (op == 'verify' || op == 'retire') 'version': state['version'],
  });

  Future<Json> plan(String current, [String? candidate]) async {
    final head = await admin.api('GET', 'sets/$source');
    requireRotation(head['project'] == policy.project && head['set'] == source);
    final data = await vault('plan', {
      'head': head,
      'peers': await admin.api('GET', 'sets/$source/peers'),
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

  Future<dynamic> command(List<String> words, {String? value, Json? graph}) =>
      admin.configuration(
        words,
        (prompt) => switch (prompt) {
          'Device password: ' => unlock,
          'New value: ' => value!,
          'Commit message: ' => 'Rotate credential $cycle',
          _ => throw const Rejected(),
        },
        rotation: value == null ? null : cycle,
        expectedGraph: graph,
      );

  bool get activeCycle => phase != 'initial' && phase != 'verified';

  Future<Json> tick(bool checkOnly) async {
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
    final schedule = RotationSchedule(item, policy.defaults);
    timing = schedule.timing(now, active['activated'], active['expires']);
    final idle = phase == 'initial' || phase == 'verified';
    if (idle) {
      if (phase == 'verified')
        requireRotation(active['version'] == state['version']);
      final initial = await plan(current);
      if (checkOnly || timing['status'] == 'current')
        return result(timing['status']);
      cycle = newIdentifier();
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
      final changes = await command(['changes', source]) as List;
      final change = changes.where((row) => row['id'] == cycle).firstOrNull;
      if (change != null) {
        requireRotation(change['state'] == 'pending');
        if (phase == 'preparing') await save('approval');
        try {
          await command(['publish-change', source, cycle]);
        } on ApiError catch (e) {
          if (e.status != 409) rethrow;
          return result('awaiting-approval');
        }
      } else {
        requireRotation(phase == 'preparing');
        final edit = await command(
          [
            'override',
            source,
            heads[source]['revision'].toString(),
            item['entry'],
            env,
          ],
          value: replacement,
          graph: observed['graph'],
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
          issued[id] = await command([
            'publish',
            set,
            head['revision'].toString(),
            env,
            id,
            target['client'],
            target['subject'],
            target['pin'],
            target['public_key'],
          ]);
        } on ApiError catch (e) {
          if (e.status != 409) rethrow;
          return result('publication-blocked');
        }
        await save('deploying');
      }
      final release = issued[id] as Json;
      if (target['rollout'] != null && release['dispatched'] != true) {
        final response = await rotationAdapter(target['rollout'], {
          'op': 'deploy',
          'cycle': cycle,
          'binding': binding,
          'set': set,
          'target': id,
          'environment': env,
          'instances': target['instances'],
          'release': release['release'],
          'receipt': release['receipt'],
        });
        requireRotation(
          response['accepted'] == true &&
              response['release'] == release['release'],
        );
        release['dispatched'] = true;
        await save('deploying');
      }
      final evidence =
          await command([
                'reports',
                set,
                release['release'],
                release['receipt'],
              ])
              as Json;
      final reports = adoption(evidence, target, env, head);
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
      final status = await command(['agent-status', set, env]);
      if (status['required'] == true && status['ready'] != true)
        return result('validation-blocked');
    }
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
