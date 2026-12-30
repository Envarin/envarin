part of 'workspace.dart';

class WorkloadProfile {
  final String name, target, client, subject, pin;
  final String file;
  WorkloadProfile._(Json profile, this.file)
    : name = profile['name'],
      target = id(profile['target']),
      client = profile['client'],
      subject = id(profile['subject']),
      pin = profile['expected'];
}

class IssuedRelease {
  final String id, receipt, bundle, readiness;
  IssuedRelease._(this.id, this.receipt, Json packet)
    : readiness = packet['context'][11],
      bundle = jsonEncode(packet);
}

/// The service can withhold observations. Never treat missing evidence, an
/// expired timestamp or a successful job exit as a verified environment.
String observationStatus(Json report, bool current, DateTime now) {
  final age =
      now.millisecondsSinceEpoch ~/ 1000 - int.parse(report['observed']);
  if (!current || age > 300 || age < -5) return 'Stale';
  return switch ((report['mode'], report['success'])) {
    ('exit', true) => 'Job succeeded',
    ('exit', false) => 'Job failed',
    ('environment', true) => 'Match',
    ('environment', false) => 'Mismatch',
    _ => 'Unavailable',
  };
}

bool validReceipt(String value) {
  try {
    return value.length == 44 &&
        base64.decode(value).length == 32 &&
        base64.encode(base64.decode(value)) == value;
  } on FormatException {
    return false;
  }
}

extension DeploymentWorkspace on ConnectedWorkspace {
  Iterable<WorkloadProfile> workloads(String set, String env) =>
      _workloads[(set, env)]?.values ?? const <WorkloadProfile>[];
  String? savedReceipt(String release) => _receipts[release];

  Json _deployment(String action, Json args) {
    try {
      return _keys!.config({
        'type': 'deploy',
        'request': {'action': action, ...args},
      });
    } on StateError {
      throw Failure(action == 'publish' ? 469 : 468);
    }
  }

  Json _scope(Json doc, String environment) => {
    'project': id(doc['project']),
    'set': id(doc['set']),
    'environment': id(environment),
  };

  WorkloadProfile enrollWorkload(
    Json doc,
    String environment,
    String name,
    String target,
    Json principal, {
    bool remember = true,
  }) {
    final sealed = _deployment('enroll', {
      ..._scope(doc, environment),
      'profile': {'name': name.trim(), 'target': id(target), ...principal},
    });
    return openWorkload(
      doc,
      environment,
      jsonEncode(sealed['packet']),
      remember: remember,
    );
  }

  WorkloadProfile openWorkload(
    Json doc,
    String environment,
    String file, {
    bool remember = true,
  }) {
    if (utf8.encode(file).length > 32768) throw const Failure(468);
    final scope = _scope(doc, environment);
    try {
      final profile = _deployment('open_profile', {
        ...scope,
        'packet': jsonDecode(file),
      });
      agentPrincipal(
        profile['client'],
        profile['subject'],
        profile['expected'],
        jsonEncode(profile['key']),
      );
      final restored = WorkloadProfile._(profile, file);
      if (remember)
        (_workloads[(id(doc['set']), environment)] ??= {})[restored.target] =
            restored;
      return restored;
    } catch (_) {
      throw const Failure(468);
    }
  }

  Json deploymentOverview(Json doc, String environment) =>
      _deployment('overview', {'head': doc, 'environment': id(environment)});
  Future<List<Json>> releases(String set, String environment) async {
    final entries = await _list('releases/sets/${id(set)}');
    return entries.where((r) => r['environment_id'] == environment).toList();
  }

  Future<IssuedRelease> publishRelease(
    Json doc,
    String environment,
    WorkloadProfile profile,
  ) async {
    final account = _keys!;
    final scope = _scope(doc, environment);
    final set = scope['set'];
    final identity = _deployment('open_profile', {
      ...scope,
      'packet': jsonDecode(profile.file),
    });
    final fresh = await head(scope['project'], set, revision: doc['revision']);
    if (!leaseReady(deploymentOverview(fresh, environment)['lease']))
      throw const Failure(479);
    final reports = await _request(
      'GET',
      'agents/sets/$set/environments/$environment',
    );
    if (_keys != account) throw const Failure(409);
    final release = _identifier();
    final sealed = _deployment('publish', {
      'reports': reports,
      'head': fresh,
      'environment': environment,
      'id': release,
      'target': identity['target'],
      'client': identity['client'],
      'subject': identity['subject'],
      'workload': identity['key'],
      'expected': identity['expected'],
    });
    final result = await _request('POST', 'releases/sets/$set', {
      'workload': identity['key'],
      'packet': sealed['packet'],
    });
    if (_keys != account ||
        result['release'] != release ||
        result['receipt'] != sealed['receipt'])
      throw const Failure(470);
    _receipts[release] = sealed['receipt'];
    return IssuedRelease._(release, sealed['receipt'], sealed['packet']);
  }

  Future<void> withdrawRelease(String set, String release) async {
    await _request('DELETE', 'releases/sets/${id(set)}/${id(release)}');
  }

  Future<Json> inspectRelease(
    Json doc,
    String environment,
    Json row,
    String receipt,
  ) async {
    if (!validReceipt(receipt)) throw const Failure(470);
    final set = id(doc['set']), release = id(row['id']), account = _keys!;
    final data = await _request('GET', 'releases/sets/$set/$release') as Json;
    if (_keys != account) throw const Failure(409);
    final result = _deployment('evidence', {
      'id': release,
      'set': set,
      'receipt': receipt,
      'release': data['release'],
      'reports': data['reports'],
    });
    final packet = data['release']['packet'];
    if (packet['context'][0] != doc['project'] ||
        result['environment'] != environment ||
        result['target'] != row['target_id'] ||
        result['client'] != row['client_id'] ||
        result['revision'] != row['revision'].toString() ||
        result['readiness'] != row['readiness'] ||
        (row['subject'] != null && result['subject'] != row['subject']) ||
        (row['pin'] != null && result['pin'] != row['pin']))
      throw const Failure(470);
    for (final item in result['observations']) {
      id(item['instance']);
      id(item['challenge']);
      if (!RegExp(r'^[0-9]{10}$').hasMatch(item['observed']))
        throw const Failure(470);
    }
    final current =
        data['current'] == true &&
        row['current'] == true &&
        row['revision'] == doc['revision'];
    if (current &&
        result['digest'] !=
            _revisionOp({'type': 'revision_info', 'head': doc})['digest']) {
      throw const Failure(470);
    }
    _receipts[release] = receipt;
    return {
      ...result,
      'current': current,
      'id': release,
      'receipt': receipt,
      if (current) 'bundle': jsonEncode(packet),
    };
  }
}

String newWorkloadTarget() => _identifier();
