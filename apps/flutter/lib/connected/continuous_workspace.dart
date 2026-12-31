part of 'workspace.dart';

typedef RecoveryRule = ({int required, List<String> pins});

class CoverageDraft {
  final Json card, _payload;
  CoverageDraft._(this.card, this._payload);
}

class QuorumStatus {
  final int required, available, approved, total;
  const QuorumStatus(this.required, this.available, this.approved, this.total);
  String get health => available < required
      ? 'Insufficient quorum'
      : available < total || available == required
      ? 'At risk'
      : 'Healthy';
  static Map<String, QuorumStatus> from(Json state) {
    final rules = state['capsule']['plan']['policy']['rules'] as Json;
    final ch = state['challenge'] as Json;
    final eligible = (state['eligible'] as List).cast<String>().toSet();
    final approvals = liveChallenge(ch)
        ? (ch['votes'] as Json).keys.toSet()
        : <String>{};
    return rules.map((env, rule) {
      final pins = (rule[1] as List).cast<String>().toSet();
      final active = pins.intersection(eligible);
      return MapEntry(
        env,
        QuorumStatus(
          rule[0],
          active.length,
          active.intersection(approvals).length,
          pins.length,
        ),
      );
    });
  }
}

bool liveChallenge(Json challenge) =>
    challenge.isNotEmpty &&
    int.parse(challenge['expires']) >
        DateTime.now().millisecondsSinceEpoch ~/ 1000;

extension ContinuousRecovery on ConnectedWorkspace {
  Json protectedEnvironment(String name) => {'name': name, 'id': _identifier()};
  Future<Json> _snapshot(
    String project, {
    Json updates = const {},
    Json? policy,
    String? add,
  }) async {
    final account = _keys!;
    final snapshot = await coverageSnapshot(
      _request,
      project,
      relationship,
      device!,
      updates: updates,
      policy: policy,
      add: add,
    );
    if (account != _keys) throw const Failure(403);
    return snapshot;
  }

  Future<Json> scheduleExercises(
    String project,
    int days, {
    bool startNow = false,
  }) async =>
      await _request('PUT', 'continuity/${id(project)}/schedule', {
            'days': days,
            'startNow': startNow,
          })
          as Json;

  Future<Json> continuityStatus(String project, Json member) async {
    final result =
        await api.request(
              'GET',
              '/v1/continuity/${id(project)}',
              relationship: id(member['id']),
            )
            as Json;
    if (result.isEmpty) return result;
    final c = result['capsule'] as Json;
    final t = c['transfer'] as Json;
    if (t['project'] != project || t['membership'] != member['id'])
      throw const Failure(489);
    final engine = await Account.open();
    try {
      result['planDigest'] = engine.continuity({
        'op': 'inspect',
        'capsule': c,
        'exercise': result['exercise'],
      })['plan'];
    } on StateError {
      throw const Failure(489);
    } finally {
      engine.close();
    }
    if (device == t['device']) await checkKit(RecoveredDevice._('', t));
    return result;
  }

  Future<List<Json>> custodianDevices(String project) =>
      _list('continuity/${id(project)}/devices');
  Future<CoverageDraft> prepareCoverage(
    String project,
    Map<String, RecoveryRule> rules,
    String file,
    String root,
    String password, {
    Json? environment,
  }) async {
    final account = _keys!;
    final roster = await custodianDevices(project);
    final members = <String, Json>{};
    final people = <String>{};
    for (final pin in rules.values.expand((r) => r.pins).toSet()) {
      final person = roster.singleWhere((r) => r['fingerprint'] == pin);
      if (!people.add(person['subject'])) throw const Failure(412);
      members[pin] = person['contact'];
    }
    final snapshot = await _snapshot(project, add: environment?['id']);
    if (account != _keys) throw const Failure(403);
    final result = account.continuity({
      'op': 'setup',
      'snapshot': snapshot,
      'members': members,
      'rules': rules.map((env, r) => MapEntry(id(env), [r.required, r.pins])),
      'root': jsonDecode(file)['root'],
      'password': password,
      'relationship': root,
    });
    return CoverageDraft._(result['card'], {
      'capsule': result['capsule'],
      if (environment != null) 'environment': environment,
    });
  }

  Future<void> activateCoverage(CoverageDraft draft) => _request(
    'PUT',
    'sets/recovery/${id(draft.card["project"])}/continuous',
    draft._payload,
  );

  Future<Json?> _cover(
    String project, {
    Json updates = const {},
    Json? policy,
  }) async {
    final account = _keys!;
    final plan =
        await _request('GET', 'continuity/${id(project)}/plan') as Json;
    if (account != _keys) throw const Failure(403);
    if (plan.isEmpty) return null;
    final snapshot = await _snapshot(project, updates: updates, policy: policy);
    if (account != _keys) throw const Failure(403);
    try {
      return account.continuity({
        'op': 'cover',
        'snapshot': snapshot,
        'plan': plan,
      });
    } on StateError {
      throw const Failure(412);
    }
  }

  Future<Json> requestQuorum(String project, Json member, String kind) async {
    if (!{'restore', 'exercise', 'replace'}.contains(kind))
      throw const FormatException();
    return await api.request(
          'POST',
          '/v1/continuity/${id(project)}/request/$kind',
          relationship: id(member['id']),
        )
        as Json;
  }

  Future<List<Json>> pendingRecovery() => _list('continuity/pending');
  Future<Json> contribution(
    String project,
    Json request,
    String ownerPin,
  ) async {
    final data =
        await _request('GET', 'continuity/${id(project)}/vote') as Json;
    final ch = data['challenge'];
    if (request['nonce'] != ch['nonce'] ||
        request['kind'] != ch['kind'] ||
        !liveChallenge(ch))
      throw const Failure(412);
    try {
      return _keys!.continuity({
        'op': 'vote',
        'capsule': data['capsule'],
        'challenge': ch,
        'expected': ownerPin,
      });
    } on StateError {
      throw const Failure(489);
    }
  }

  Future<void> submitContribution(String project, Json vote) =>
      _request('POST', 'continuity/${id(project)}/vote', vote);

  /// Exercise never calls select, enrolls a device or returns a vault.
  Future<RecoveredDevice?> finishQuorum(
    Json member,
    Json card,
    String password,
    String relationshipPassword,
    String kind,
  ) async {
    final project = id(card['project']);
    if (card['membership'] != member['id'] || member['owner'] != true)
      throw const Failure(403);
    final state = await continuityStatus(project, member);
    if (state.isEmpty ||
        state['challenge']['kind'] != kind ||
        !{'restore', 'exercise'}.contains(kind) ||
        QuorumStatus.from(state).values.any((q) => q.approved < q.required))
      throw const Failure(412);
    final account = await Account.open();
    try {
      final result = account.continuity({
        'op': 'finish',
        'card': card,
        'capsule': state['capsule'],
        'challenge': state['challenge'],
        'password': password,
        'relationship': relationshipPassword,
      });
      if (result['pin'] != member['rootPin']) throw const Failure(403);
      if (kind == 'exercise') {
        await api.request(
          'POST',
          '/v1/continuity/$project/exercise',
          relationship: member['id'],
          data: result['proof'],
        );
        return null;
      }
      return RecoveredDevice._(result['bundle'], result['transfer']);
    } on StateError {
      throw const Failure(489);
    } finally {
      account.close();
    }
  }
}
