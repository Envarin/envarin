part of 'workspace.dart';

const grantLabels = {
  'config.read': 'Read variables',
  'secret.name': 'See secret names only',
  'secret.read': 'Read secret names and values',
  'config.write': 'Propose variable changes',
  'secret.write': 'Propose secret changes',
  'export': 'Export configuration',
};

bool validRights(Set<String> rights) =>
    rights.isNotEmpty &&
    rights.every(grantLabels.containsKey) &&
    (!rights.contains('export') ||
        rights.containsAll(['config.read', 'secret.read']));

extension Access on ConnectedWorkspace {
  Future<List<Json>> accessList() => _list('access');

  Future<String> inviteRecipient(
    String project,
    String environment,
    String subject, {
    String? organizationId,
  }) async {
    final env = id(environment);
    final recipient = id(subject);
    final org = organizationId == null ? null : id(organizationId);
    final target = (await environments(
      project,
    )).singleWhere((r) => r['id'] == env);
    if (target['initialized'] == false) {
      final seed = _keys!.project({
        'op': 'seed',
        'scope': [project, env, _fingerprint!],
      });
      await _request('PUT', 'access/environments/$env', seed);
    }
    final result = await _request(
      'POST',
      'admin/environments/$env/invitations',
      {'subject': recipient, 'organization': org},
    );
    return id(result['id']);
  }

  Future<void> acceptAccess(Json row) =>
      _request('POST', 'access/${id(row["id"])}/accept');
  Future<void> revokeAccess(Json row) async {
    final invite = id(row['id']);
    await _request('DELETE', 'access/$invite');
    _verified.remove(invite);
  }

  // Match every signed routing field to the invitation the user selected.
  Future<Json> evidence(Json row) async {
    final invite = id(row['id']);
    final record = await _request('GET', 'access/$invite') as Json;
    final b = record['binding'] as List;
    if (b.length != 14 ||
        b[0] != row['project_id'] ||
        b[1] != row['environment_id'] ||
        b[3] != invite ||
        b[5] != row['subject'] ||
        b[6] != (row['organization_id'] ?? 'direct') ||
        (row['outgoing'] == true
            ? b[2] != _fingerprint
            : b[7] != relationship ||
                  b[8] != membership!['rootPin'] ||
                  b[9] != device ||
                  b[10] != _fingerprint)) {
      throw const Failure(403);
    }
    return record;
  }

  String? verifiedCode(Json row) => _verified[id(row['id'])];
  String review(Json record) =>
      _keys!.project({'op': 'review', 'record': record})['code'];

  Future<void> transition(Json row, String step, String code) async {
    const expected = {
      'verify': 'accepted',
      'approve': 'verified',
      'provision': 'approved',
      'receive': 'provisioned',
    };
    if (!expected.containsKey(step) ||
        row['state'] != expected[step] ||
        row['outgoing'] != (step != 'receive'))
      throw const Failure(409);
    final invite = id(row['id']);
    final record = await evidence(row);
    final signed = _sign(
      () => _keys!.project({'op': step, 'record': record, 'expected': code}),
    );
    await _request(
      'POST',
      'access/$invite/${step == "receive" ? "ack" : step}',
      signed,
    );
    _verified[invite] = code;
  }

  Json _sign(Json Function() operation) {
    try {
      return operation();
    } on StateError {
      throw const Failure(460);
    }
  }

  Future<List<Json>> grants(String set) => _list('sets/${id(set)}/grants');
  Future<List<Json>> received(Json row) =>
      _list('sets/received/${id(row["id"])}');
  Future<void> unshare(String set, Json row) =>
      _request('DELETE', 'sets/${id(set)}/grants/${id(row["id"])}');

  Future<void> share(
    Json row,
    String set,
    int revision,
    Set<String> rights,
    String code,
  ) async {
    if (!validRights(rights) ||
        row['state'] != 'active' ||
        row['outgoing'] != true)
      throw const Failure(409);
    final invite = id(row['id']);
    final doc = await head(row['project_id'], set, revision: revision);
    final record = await evidence(row);
    final scope = (rights.toList()..sort()).join(',');
    final grant = _identifier();
    final packet = _sign(
      () => _keys!.config({
        'type': 'share',
        'head': doc,
        'access': {'record': record, 'expected': code},
        'rights': scope,
        'grant': grant,
      }),
    );
    final result = await _request('PUT', 'sets/$set/grants/$invite', packet);
    if (result['grant'] != grant ||
        result['revision'] != revision ||
        result['rights'] != scope)
      throw const Failure(409);
    _verified[invite] = code;
  }

  Future<Json> readShared(
    Json row,
    Json grant, {
    String? revealEntry,
    String? expectedCode,
  }) async {
    if (grant['stale'] != false ||
        row['state'] != 'active' ||
        row['outgoing'] != false)
      throw const Failure(409);
    final set = id(grant['set_id']), invite = id(row['id']);
    final record = await evidence(row);
    final code = _verified[invite] ?? expectedCode;
    if (code == null || code != review(record)) throw const Failure(460);
    final packet =
        await _request('GET', 'sets/$set/grants/$invite/read') as Json;
    final c = packet['context'] as List;
    if (c.length != 7 ||
        c[2] != grant['revision'].toString() ||
        c[5] != grant['rights'] ||
        c[6] != id(grant['id']))
      throw const Failure(409);
    final result = _sign(
      () => _keys!.config({
        'type': 'read',
        'set': set,
        'access': {'record': record, 'expected': code},
        'view': packet,
        'reveal': revealEntry != null,
      }, revealEntry: revealEntry),
    );
    _verified[invite] = code;
    return result;
  }
}
