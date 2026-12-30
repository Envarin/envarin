part of 'workspace.dart';

const agentModes = {
  'validate': 'Validation',
  'redistribute': 'Grant redistribution',
  'refresh': 'CI authorization',
  'rotate': 'Secret rotation',
};

String _digest(Object data) =>
    base64.encode(sha256.convert(utf8.encode(jsonEncode(data))).bytes);

/// Validate the public contact format before it goes to Rust. Rust independently
/// verifies the expected pin against the actual key when sealing the revision.
Json agentPrincipal(String client, String subject, String pin, String raw) {
  if (!RegExp(r'^[a-zA-Z0-9._-]{1,100}$').hasMatch(client) || raw.length > 8192)
    throw const FormatException();
  final key = jsonDecode(raw) as Json;
  final signing = key['signing'] as Json;
  String binary(dynamic field, int length) {
    if (field is! String ||
        base64.decode(field).length != length ||
        base64.encode(base64.decode(field)) != field)
      throw const FormatException();
    return field;
  }

  if (key.length != 2 || signing.length != 2) throw const FormatException();
  final ordered = {
    'ed25519': binary(signing['ed25519'], 32),
    'ml_dsa_65': binary(signing['ml_dsa_65'], 1952),
  };
  if (_digest([ordered, binary(key['encryption'], 1216)]) != pin)
    throw const Failure(461);
  return {
    'client': client,
    'subject': id(subject),
    'expected': pin,
    'key': key,
  };
}

Json rotationScope(String raw, String project, String set, String environment) {
  if (utf8.encode(raw).length > 32768) throw const FormatException();
  final doc = jsonDecode(raw) as Json;
  if (!validRotationManifest(doc) ||
      doc['project'] != project ||
      doc['set'] != set ||
      doc['environment'] != environment)
    throw const FormatException();
  return {
    'entry': doc['entry'],
    'binding': doc['binding'],
    'policy': _digest(doc),
  };
}

extension AgentWorkspace on ConnectedWorkspace {
  Json _agent(String action, Json args) => _keys!.config({
    'type': 'agent',
    'request': {'action': action, ...args},
  });

  Future<Json> enrollAgent(
    Json doc,
    String environment,
    String mode,
    Json principal,
    String message, {
    Json? pipeline,
    Json? rotation,
  }) async {
    if (!agentModes.containsKey(mode) ||
        (mode == 'refresh') != (pipeline != null) ||
        (mode == 'rotate') != (rotation != null))
      throw const FormatException();
    return _agentChange(doc, {
      'action': 'enroll',
      'environment': id(environment),
      'id': _identifier(),
      'instance': principal,
      if (pipeline != null) 'pipeline': pipeline,
      if (rotation != null) 'rotation': rotation,
      if (mode == 'redistribute') 'redistribute': true,
    }, message);
  }

  Future<Json> removeAgent(Json doc, String binding, String message) =>
      _agentChange(doc, {'action': 'remove', 'id': id(binding)}, message);

  Future<Json> _agentChange(Json doc, Json operation, String message) async {
    final set = id(doc['set']), project = id(doc['project']);
    final fresh = await head(project, set, revision: doc['revision']);
    final related = await peers(set);
    final Json batch;
    try {
      batch = _keys!.config({
        'type': 'agent',
        'request': {...operation, 'head': fresh, 'peers': related},
      });
    } on StateError {
      throw const Failure(462);
    }
    final result = await _publishBatch(set, project, batch, message);
    return {...result, 'binding': operation['id']};
  }

  Future<Json> agentOverview(Json doc, String environment) async {
    final set = id(doc['set']), env = id(environment);
    final roster = _agent('list', {'head': doc});
    final agents = (roster['agents'] as List)
        .cast<Json>()
        .where((a) => a['environment'] == env)
        .toList();
    final path = 'agents/sets/$set/environments/$env';
    final health = await _request('GET', '$path/health') as Json;
    if (health['revision'] != doc['revision']) throw const Failure(409);
    final reports = await _request('GET', path) as Json;
    final shares = agents.any((a) => a['mode'] == 'redistribute')
        ? await grants(set)
        : <Json>[];
    for (final a in agents) {
      final binding = id(a['id']);
      final job = health['jobs'][binding];
      a['eligible'] = job?['eligible'] == true;
      a['rotation_state'] = job?['rotation'];
      a['shares'] = shares
          .where((g) => g['binding'] == binding && g['environment_id'] == env)
          .toList();
      try {
        if (a['mode'] == 'rotate' && job?['rotation_report'] != null) {
          a['monitor'] = readRotation(doc, env, a, job);
        }
        if (job?['heartbeat'] != null) {
          a['seen'] = _agent('heartbeat', {
            'head': doc,
            'environment': env,
            'id': binding,
            'input': job['input'],
            'packet': job['heartbeat'],
          })['issued'];
        }
        if (reports[binding] != null) {
          final report = _agent('inspect', {
            'head': doc,
            'environment': env,
            'reports': {binding: reports[binding]},
          })['agents'][binding];
          a['validation'] = report['status'];
          a['ready'] = report['ready'] == true;
        }
      } catch (_) {
        // A bad signal must not prevent the owner from revoking the binding.
        a['invalid'] = true;
      }
    }
    await head(doc['project'], set, revision: doc['revision']);
    return {...roster, 'agents': agents};
  }
}
