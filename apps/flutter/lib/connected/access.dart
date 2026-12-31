part of 'workspace.dart';

const grantLabels = {
  'config.read': 'Read variables',
  'delivery.read': 'See export, release and report activity',
  'history.read': 'See value change history and authorizer names',
  'secret.name': 'See secret names',
  'secret.compare': 'Compare secrets without reading values',
  'secret.read': 'Read secret names and values',
  'config.write': 'Propose variable changes',
  'secret.write': 'Propose secret changes',
  'export': 'Export configuration',
  'deployment.confirm': 'Confirm deployment of an exported revision',
};

bool validRights(Set<String> rights) =>
    rights.isNotEmpty &&
    rights.every(grantLabels.containsKey) &&
    (!rights.contains('history.read') || rights.contains('delivery.read')) &&
    (!rights.contains('delivery.read') || rights.contains('config.read')) &&
    (!rights.contains('secret.compare') ||
        (rights.contains('secret.name') && !rights.contains('secret.read'))) &&
    (!rights.contains('deployment.confirm') || rights.contains('export')) &&
    (!rights.contains('export') ||
        rights.containsAll(['config.read', 'secret.read']));

extension Access on ConnectedWorkspace {
  Future<List<Json>> accessList() => _list('access');

  Future<String> inviteRecipient(
    String project,
    String environment,
    String subject, {
    String? organizationId,
    String? replaceSupplier,
    int acceptHours = 24,
    int accessDays = 30,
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
    final result =
        await _request('POST', 'admin/environments/$env/invitations', {
          'subject': recipient,
          'organization': org,
          if (replaceSupplier != null) 'replaceSupplier': id(replaceSupplier),
          'acceptHours': acceptHours,
          'accessDays': accessDays,
        });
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
    String code, {
    bool pinned = false,
    String? binding,
  }) async {
    if (!validRights(rights) ||
        (binding != null && rights.contains('secret.compare')) ||
        row['state'] != 'active' ||
        row['outgoing'] != true)
      throw const Failure(409);
    final invite = id(row['id']);
    final doc = await head(row['project_id'], set, revision: revision);
    final record = await evidence(row);
    final scope = (rights.toList()..sort()).join(',');
    await distribution.share(
      doc,
      {'record': record, 'expected': code},
      scope,
      pinned: pinned,
      binding: binding,
    );
    _verified[invite] = code;
  }

  Future<Json> _verifiedAccess(
    Json row,
    Json grant,
    String? expectedCode,
  ) async {
    if (grant['stale'] != false ||
        row['state'] != 'active' ||
        row['outgoing'] != false)
      throw const Failure(409);
    final invite = id(row['id']);
    final record = await evidence(row);
    final code = _verified[invite] ?? expectedCode;
    if (code == null || code != review(record)) throw const Failure(460);
    return {'record': record, 'expected': code};
  }

  Json _side(Json grant, Json access, Json packet) {
    final c = packet['context'] as List;
    if (c.length != (packet['authority'] == null ? 7 : 8) ||
        c[2] != grant['revision'].toString() ||
        c[5] != grant['rights'] ||
        c[6] != id(grant['id']))
      throw const Failure(409);
    return {'access': access, 'view': packet};
  }

  Future<Json> readShared(
    Json row,
    Json grant, {
    String? revealEntry,
    String? expectedCode,
  }) async {
    final set = id(grant['set_id']), invite = id(row['id']);
    final access = await _verifiedAccess(row, grant, expectedCode);
    final packet =
        await _request('GET', 'sets/$set/grants/$invite/read') as Json;
    final result = _sign(
      () => _keys!.config({
        'type': 'read',
        'set': set,
        ..._side(grant, access, packet),
        'reveal': revealEntry != null,
      }, revealEntry: revealEntry),
    );
    _verified[invite] = access['expected'];
    return result;
  }
}
