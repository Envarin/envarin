part of 'workspace.dart';

const fileFormats = {
  'dotenv': 'Python dotenv',
  'docker': 'Docker env file',
  'pod': 'Kubernetes env file (kubectl)',
  'shell': 'POSIX shell exports',
  'ansible': 'Ansible variables (JSON)',
  'json': 'JSON object',
};

bool currentGrant(Json grant) =>
    grant['stale'] == false &&
    grant['historical'] == false &&
    grant['pending'] == false;

bool exportableGrant(Json grant) =>
    currentGrant(grant) &&
    (grant['rights'] as String).split(',').toSet().containsAll([
      'config.read',
      'secret.read',
      'export',
    ]);

int? accessCutoff(Json row) {
  final expires = row['expires'] as int?,
      limit = row['membership_limit'] as int?;
  return expires == null
      ? limit
      : limit == null
      ? expires
      : min(expires, limit);
}

bool endedAccess(Json row) =>
    row['expired'] == true ||
    row['state'] == 'revoked' ||
    (accessCutoff(row) ?? 99999999999) <=
        DateTime.now().millisecondsSinceEpoch ~/ 1000;

extension Exchange on ConnectedWorkspace {
  Future<List<(Json, Json)>> comparisonTargets(Json row, Json grant) async {
    final matches = <(Json, Json)>[];
    for (final other in await accessList()) {
      if (other['outgoing'] != false ||
          other['usable'] != true ||
          other['state'] != 'active' ||
          endedAccess(other) ||
          other['project_id'] != row['project_id'] ||
          other['environment_id'] == row['environment_id'])
        continue;
      for (final g in await received(other)) {
        if (g['set_id'] == grant['set_id'] &&
            g['revision'] == grant['revision'] &&
            currentGrant(g) &&
            (g['rights'] as String)
                .split(',')
                .any((r) => r.endsWith('.read') || r == 'secret.name')) {
          matches.add((other, g));
        }
      }
    }
    return matches;
  }

  Future<Json> compareShared(
    Json row,
    Json grant,
    Json other,
    Json second, {
    String? expectedCode,
  }) async {
    final keys = _keys!;
    final set = id(grant['set_id']), a = id(row['id']), b = id(other['id']);
    if (!currentGrant(grant) ||
        !currentGrant(second) ||
        other['project_id'] != row['project_id'] ||
        other['environment_id'] == row['environment_id'] ||
        set != second['set_id'] ||
        grant['revision'] != second['revision'])
      throw const Failure(409);
    final firstAccess = await _verifiedAccess(row, grant, null);
    final secondAccess = await _verifiedAccess(other, second, expectedCode);
    final packets = await _request('GET', 'sets/$set/compare/$a/$b') as List;
    if (keys != _keys || packets.length != 2) throw const Failure(409);
    final result = _sign(
      () => keys.config({
        'type': 'compare_shared',
        'set': set,
        'left': _side(grant, firstAccess, packets.first),
        'right': _side(second, secondAccess, packets.last),
      }),
    );
    _verified[b] = secondAccess['expected'];
    return result;
  }

  // The destination is chosen before this call. Recheck authority and the
  // selected revision immediately before releasing plaintext to the writer.
  Future<bool> exportConfiguration({
    required Json selection,
    required String environment,
    required String format,
    required Future<void> Function(String) write,
    Json? recipient,
  }) async {
    final keys = _keys!;
    final env = id(environment);
    final set = id(selection[recipient == null ? 'set' : 'set_id']);
    final version = selection['revision'] as int;
    if (!fileFormats.containsKey(format)) throw const Failure(485);
    String source = 'owner';
    final Json request;
    if (recipient == null) {
      final project = id(selection['project']);
      if (!(await environments(project)).any((r) => r['id'] == env))
        throw const Failure(409);
      final fresh = await head(project, set, revision: version);
      request = {'type': 'owner_export', 'head': fresh, 'environment': env};
    } else {
      if (!exportableGrant(selection) || recipient['environment_id'] != env)
        throw const Failure(409);
      source = id(recipient['id']);
      final access = await _verifiedAccess(recipient, selection, null);
      final packet = await _request('GET', 'sets/$set/grants/$source/export');
      request = {
        'type': 'export',
        'set': set,
        'revision': version,
        ..._side(selection, access, packet),
      };
    }
    if (keys != _keys) throw const Failure(409);
    final String output;
    try {
      final result = keys.config(request);
      output = renderExport(
        (result['values'] as Json).cast<String, String>(),
        format,
      );
    } on FormatException {
      throw const Failure(485);
    } on StateError {
      throw const Failure(485);
    }
    try {
      await write(output);
    } catch (_) {
      throw const Failure(486);
    }
    if (keys != _keys) return false;
    try {
      await _request('POST', 'sets/$set/exports/$version/$env/$format/$source');
      return true;
    } catch (_) {
      // A receipt failure cannot undo a successful local file handoff.
      return false;
    }
  }
}
