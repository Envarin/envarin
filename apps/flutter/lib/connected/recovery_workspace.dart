part of 'workspace.dart';

/// Offline material. Only [RecoveryPlan] can submit replacement packets.
class RecoveredDevice {
  final String file;
  final Json _transfer;
  String get project => id(_transfer['project']);
  String get previous => id(_transfer['device']);
  RecoveredDevice._(this.file, this._transfer);

  static Future<RecoveredDevice> open(
    Json member,
    Json archive,
    List<Json> parts,
  ) async {
    final account = await Account.open();
    try {
      final result = account.openRecovery(archive, parts);
      final transfer = result['transfer'] as Json;
      if (result['pin'] != member['rootPin'] ||
          transfer['membership'] != id(member['id']) ||
          member['owner'] != true)
        throw const Failure(403);
      return RecoveredDevice._(result['bundle'], transfer);
    } finally {
      account.close();
    }
  }
}

class RecoveryPlan {
  final Account _account;
  final Json _request;
  final Json summary;
  String get project => _request['project'];
  RecoveryPlan._(this._account, this._request, this.summary);
}

extension CustomerRecovery on ConnectedWorkspace {
  Future<Json> recoveryKit(
    String project,
    String file,
    String rootPassword,
    String password,
    int threshold,
    int count,
  ) async {
    final account = _keys!;
    final heads = <Json>[];
    for (final item in await sets(project)) {
      heads.add(await head(project, id(item['id']), revision: item['head']));
    }
    final policies = <String, Json?>{};
    for (final item in await environments(project)) {
      final env = id(item['id']);
      final policy = await _request('GET', 'sets/distribution/$env') as Json;
      policies[env] = policy.isEmpty ? null : policy;
    }
    if (account != _keys || heads.isEmpty) throw const Failure(484);
    final kit = account.prepareRecovery(
      {
        'membership': relationship,
        'device': device,
        'project': project,
        'heads': heads,
        'policies': policies,
      },
      file,
      rootPassword,
      password,
      threshold,
      count,
    );
    final probe = await RecoveredDevice.open(
      membership!,
      kit['archive'],
      (kit['parts'] as List).take(threshold).cast<Json>().toList(),
    );
    await checkKit(probe);
    return kit;
  }

  /// Detect stale offline copies before the current device is lost.
  Future<void> checkKit(RecoveredDevice kit) async {
    final transfer = kit._transfer;
    final project = kit.project;
    if (device != kit.previous ||
        relationship != transfer['membership'] ||
        _fingerprint != transfer['previous'])
      throw const Failure(484);
    final updates = transfer['updates'] as Json,
        policies = transfer['policies'] as Json;
    final inventory = await _request('GET', 'sets/recovery/$project/inventory');
    final heads = (inventory['heads'] as List).cast<Json>();
    final versions = inventory['versions'] as Json;
    if (heads.isEmpty ||
        heads.length != updates.length ||
        versions.length != policies.length)
      throw const Failure(484);
    for (final row in heads) {
      final c = updates[row['id']]?['context'];
      if (c == null ||
          c[4] != row['digest'] ||
          c[2] != (row['head'] + 1).toString())
        throw const Failure(484);
    }
    for (final env in versions.keys) {
      final version = versions[env] as int;
      if (!policies.containsKey(env) ||
          (version == 0
              ? policies[env] != null
              : policies[env]?['context']?[3] != (version + 1).toString()))
        throw const Failure(484);
    }
  }

  Future<RecoveryPlan> planRecovery(
    Json member,
    RecoveredDevice kit,
    String password,
    String rootPassword,
  ) async {
    final transfer = kit._transfer;
    if (transfer['membership'] != id(member['id']) || member['owner'] != true)
      throw const Failure(403);
    try {
      // Retry an interrupted restore using the same enrolled device.
      try {
        await select(member, kit.file, password);
      } on Failure catch (e) {
        if (e.status != 403) rethrow;
        await select(member, kit.file, password, rootPassword: rootPassword);
      }
      final account = _keys!;
      if (_fingerprint != transfer['successor']) throw const Failure(403);
      final updates = transfer['updates'] as Json,
          policies = transfer['policies'] as Json;
      for (final entry in updates.entries) {
        final packet = entry.value as Json;
        final revision = int.parse(packet['context'][2]);
        view({
          'project': kit.project,
          'set': id(entry.key),
          'revision': revision,
          'packet': packet,
        }, 'base');
      }
      for (final entry in policies.entries) {
        if (entry.value != null)
          _signLocal(account, {
            'action': 'load',
            'project': kit.project,
            'environment': id(entry.key),
            'policy': entry.value,
          });
      }
      final signature = transfer['signature'] as Json;
      final request = <String, dynamic>{
        'membership': relationship,
        'project': kit.project,
        'device': kit.previous,
        'previous': transfer['previous'] as String,
        'successor': _fingerprint,
        'updates': updates,
        'policies': policies,
        'signature': {
          'ed25519': signature['ed25519'] as String,
          'ml_dsa_65': signature['ml_dsa_65'] as String,
        },
      };
      final summary =
          await _request('POST', 'sets/recovery/${kit.project}/check', request)
              as Json;
      if (summary['project'] != kit.project ||
          summary['sets'] != updates.length ||
          summary['environments'] != policies.length ||
          account != _keys)
        throw const Failure(484);
      return RecoveryPlan._(account, request, summary);
    } catch (_) {
      lock();
      rethrow;
    }
  }

  Future<Json> restoreProject(RecoveryPlan plan) async {
    if (_keys != plan._account) throw const Failure(403);
    final result =
        await _request(
              'POST',
              'sets/recovery/${plan.project}/restore',
              plan._request,
            )
            as Json;
    _verified.clear();
    if (result['project'] != plan.project) throw const Failure(409);
    return result;
  }
}
