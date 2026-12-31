import 'dart:async' show TimeoutException;
import 'dart:math';
import 'package:envarin_formats/envarin_formats.dart';
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:envarin_crypto/rotation_manifest.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:envarin_crypto/coverage.dart';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_crypto/owner_rotation.dart';
import 'package:envarin_crypto/rotation_channel.dart';
import 'package:envarin_crypto/rejected.dart';
import 'package:http/http.dart' as http;
import 'package:envarin_crypto/lease_profile.dart';
import 'auth.dart';

part 'access.dart';
part 'onboarding_workspace.dart';
part 'investigation_workspace.dart';
part 'value_history_workspace.dart';
part 'recovery_workspace.dart';
part 'continuous_workspace.dart';
part 'supplier_workspace.dart';
part 'proposal_workspace.dart';
part 'exchange_workspace.dart';
part 'review_workspace.dart';
part 'audit_workspace.dart';
part 'agent_workspace.dart';
part 'rotation_workspace.dart';
part 'direct_workspace.dart';
part 'change_workspace.dart';
part 'history_workspace.dart';
part 'reference_workspace.dart';
part 'schema_workspace.dart';
part 'deployment_workspace.dart';
part 'dashboard_workspace.dart';
part 'notification_workspace.dart';
part 'workload_workspace.dart';
part 'device_plan.dart';
part 'trust_workspace.dart';
part 'verifier_workspace.dart';

String _identifier() {
  final random = Random.secure();
  final bytes = List.generate(16, (_) => random.nextInt(256));
  bytes[6] = bytes[6] & 15 | 64;
  bytes[8] = bytes[8] & 63 | 128;
  return [
    for (var i = 0; i < 16; i++)
      '${[4, 6, 8, 10].contains(i) ? "-" : ""}${bytes[i].toRadixString(16).padLeft(2, "0")}',
  ].join();
}

String id(dynamic value) {
  if (value is! String ||
      !RegExp(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$').hasMatch(value))
    throw const FormatException();
  return value;
}

class ConnectedWorkspace {
  final Api api;
  Account? _keys;
  Json? membership;
  String? device, _fingerprint;
  final _verified = <String, String>{};
  ConnectedWorkspace(this.api);

  final _workloads = <(String, String), Map<String, WorkloadProfile>>{};
  final _receipts = <String, String>{};
  final _checkpoints = <String, ({Json head, Json? witness})>{};
  DirectRotationSession? _direct;
  final _identityPlans = <(String, String, String), IdentitySetup>{};
  void lock() {
    _identityPlans.clear();
    disconnectRotation();
    _checkpoints.clear();
    _workloads.clear();
    _receipts.clear();
    _keys?.close();
    _keys = null;
    membership = null;
    device = null;
    _fingerprint = null;
    _verified.clear();
  }

  void close() {
    lock();
    api.close();
  }

  Future<List<Json>> _list(String path, {bool selected = true}) async =>
      (await api.request(
                'GET',
                '/v1/$path',
                relationship: selected ? relationship : null,
              )
              as List)
          .cast<Json>();
  String get relationship => id(membership!['id']);
  String get organization => id(membership!['organizationId']);
  Future<List<Json>> memberships() => _list('me', selected: false);
  Future<List<Json>> invitations() => _list('admin/joins', selected: false);
  Future<Json> who() async =>
      await api.request('GET', '/v1/admin/account') as Json;
  Future<Json> register(
    String name,
    String pin, {
    String? invitation,
    bool personal = false,
  }) async {
    if (personal && invitation != null) throw const FormatException();
    final path = personal
        ? 'personal'
        : invitation == null
        ? 'organizations'
        : 'joins/${id(invitation)}';
    return await api.request(
          'POST',
          '/v1/admin/$path',
          data: {'name': name, 'rootPin': pin},
        )
        as Json;
  }

  Future<void> select(
    Json member,
    String file,
    String password, {
    String? rootPassword,
  }) async {
    lock();
    final rel = id(member['id']);
    final keys = await Account.open();
    try {
      final purpose = rootPassword == null ? 'activate' : 'enroll';
      final challenge = await api.request(
        'POST',
        '/v1/me/$rel/challenges/$purpose',
      );
      final signed = keys.prove(
        file,
        member['rootPin'],
        rel,
        challenge['nonce'],
        password,
        rootPassword: rootPassword,
      );
      final selection = await api.request(
        'POST',
        '/v1/me/$rel/select',
        data: signed['proof'],
      );
      if (selection['relationship'] != rel ||
          selection['fingerprint'] != signed['fingerprint'])
        throw const Failure(403);
      device = id(selection['device']);
      _fingerprint = signed['fingerprint'];
      membership = member;
      _keys = keys;
    } catch (_) {
      keys.close();
      rethrow;
    }
  }

  Future<dynamic> _request(String verb, String path, [Json? data]) =>
      api.request(verb, '/v1/$path', relationship: relationship, data: data);
  Distribution get distribution {
    final keys = _keys!;
    final selected = relationship;
    return Distribution((method, path, [data]) async {
      if (_keys != keys || membership?['id'] != selected)
        throw const Failure(403);
      if (method == 'PUT' &&
          path.startsWith('sets/distribution/') &&
          data != null) {
        final capsule = await _cover(id(data['context'][0]), policy: data);
        if (capsule != null) data = {'payload': data, 'coverage': capsule};
      }
      return _request(method, path, data);
    }, (request) => _signLocal(keys, request));
  }

  Json _signLocal(Account keys, Json request) {
    if (_keys != keys) throw const Failure(403);
    try {
      return keys.config({'type': 'distribution', 'request': request});
    } on StateError {
      throw const Failure(460);
    }
  }

  Future<void> nameDevice(String name) =>
      _request('PUT', 'admin/device-name', {'name': name});
  Future<void> alias(String invite, String name) =>
      _request('PUT', 'admin/aliases/${id(invite)}', {'name': name});
  Future<List<Json>> contacts() => _list('admin/contacts');
  Future<List<Json>> projects() => _list('admin/projects');
  Future<List<Json>> devices() =>
      _list('me/$relationship/devices', selected: false);
  Future<void> revoke(String target) async {
    await api.request('DELETE', '/v1/me/$relationship/devices/${id(target)}');
    if (device == target) lock();
  }

  Future<List<Json>> members() =>
      _list('admin/organizations/$organization/members');
  Future<void> invite(String subject) => _request(
    'POST',
    'admin/organizations/$organization/invitations',
    {'subject': id(subject)},
  );
  Future<void> suspend(String member) => _request(
    'DELETE',
    'admin/organizations/$organization/members/${id(member)}',
  );
  Future<String> createProject(String name) async => id(
    (await _request('POST', 'admin/organizations/$organization/projects', {
      'name': name,
    }))['id'],
  );
  Future<List<Json>> environments(String project) =>
      _list('admin/projects/${id(project)}/environments');
  Future<String> createEnvironment(String project, String name) async => id(
    (await _request('POST', 'admin/projects/${id(project)}/environments', {
      'name': name,
    }))['id'],
  );
  Future<List<Json>> sets(String project) =>
      _list('sets/projects/${id(project)}');
  Future<String> createSet(String project, String title) async {
    final set = _identifier();
    final packet = _keys!.config({
      'type': 'new',
      'project': id(project),
      'set': set,
      'title': title,
    });
    final coverage = await _cover(project, updates: {set: packet});
    final result = await _request(
      'POST',
      'sets/projects/$project/$set',
      coverage == null ? packet : {'payload': packet, 'coverage': coverage},
    );
    if (result['set'] != set || result['revision'] != 1)
      throw const Failure(409);
    return set;
  }

  Future<List<Json>> peers(String set) => _list('sets/${id(set)}/peers');
  Future<Json> head(String project, String set, {int? revision}) async {
    final doc = await _request('GET', 'sets/${id(set)}') as Json;
    if (doc['set'] != set ||
        doc['project'] != project ||
        revision != null && doc['revision'] != revision)
      throw const Failure(409);
    return doc;
  }

  Json _show(Json doc, String env, {String? entry}) => _keys!.config({
    'type': 'show',
    'head': doc,
    'environment': env == 'base' ? env : id(env),
    'reveal': entry != null,
  }, revealEntry: entry);
  Json view(Json doc, String env) => _show(doc, env);
  Future<String> reveal(Json doc, String env, String entry) async {
    final fresh = await head(
      doc['project'],
      doc['set'],
      revision: doc['revision'],
    );
    return _show(fresh, env, entry: entry)['value'];
  }

  Future<Json> edit(Json doc, Json change, String message) async =>
      submitPrepared(await prepareEdit(doc, change), message);

  Future<Json> _publishBatch(
    String set,
    String project,
    Json batch,
    String message, {
    String? changeId,
    String? proposalId,
  }) async {
    // Validation diagnostics can contain local fields. Only signed batches go on the wire.
    if (batch['status'] == 'blocked' ||
        batch['updates'] is! Map ||
        batch['signature'] == null)
      throw const Failure(422);
    final delivery = distribution;
    final coverage = await _cover(project, updates: batch['updates']);
    if (coverage != null) batch = {...batch, 'coverage': coverage};
    final path = proposalId == null
        ? 'sets/$set'
        : 'sets/$set/proposals/${id(proposalId)}';
    try {
      return await delivery.published(
        await _request('PUT', path, batch) as Json,
      );
    } on Failure catch (error) {
      if (error.status != 428 || error.policy == null) rethrow;
      final policy = error.policy!;
      final immediate = (policy['requirements'] as Map).isEmpty;
      if (!immediate && message.trim().isEmpty) throw const Failure(428);
      final reviewers = <Json>[];
      for (final row in policy['reviewers']) {
        final invitation = id(row['invitation']);
        final record = await _request('GET', 'access/$invitation');
        if (record['binding'][3] != invitation) throw const Failure(409);
        reviewers.add({
          'access': {'record': record, 'expected': row['code']},
          'mandate': row['mandate'],
        });
      }
      final notes = _keys!.config({
        'type': 'governance',
        'request': {
          'action': 'write',
          'id': changeId ?? _identifier(),
          'project': project,
          'set': set,
          'scope': batch['scope'],
          'digest': batch['digest'],
          'stamp': policy['stamp'],
          'revisions': {
            for (final update in (batch['updates'] as Json).entries)
              update.key: update.value['context'][2],
          },
          'requirements': policy['requirements'],
          'message': immediate ? '' : message,
          'reviewers': reviewers,
          if (batch.containsKey('agents'))
            'organization': policy['organization'],
        },
      });
      return delivery.published(
        await _request('PUT', path, {...batch, 'governance': notes}) as Json,
      );
    }
  }
}
