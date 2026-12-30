part of 'workspace.dart';

bool _measurement(String s) => RegExp(r'^[0-9a-f]{64}$').hasMatch(s);
bool _spki(String s, {bool verifier = false}) {
  final bytes = base64.decode(s);
  return base64.encode(bytes) == s &&
      (verifier
          ? bytes.length == 44 && s.startsWith('MCowBQYDK2VwAyEA')
          : bytes.length >= 280 && bytes.length <= 768 && bytes.first == 48);
}

/// The service checks the actual RSA and verifier key encodings. Locally
/// reject ambiguous settings before sending the reviewed public fields.
class BootPolicy {
  final String purpose, client, subject, pin, ak, pcrs, digest;
  final int seconds, silence;
  final String? verifier;
  BootPolicy({
    required this.purpose,
    required this.client,
    required this.subject,
    required this.pin,
    required this.ak,
    required this.pcrs,
    required this.digest,
    required this.seconds,
    required this.silence,
    this.verifier,
  }) {
    id(subject);
    var last = -1;
    for (final part in pcrs.split(',')) {
      final i = int.parse(part);
      if (i.toString() != part || i <= last || i > 23)
        throw const FormatException();
      last = i;
    }
    if (!devicePurposes.containsKey(purpose) ||
        !RegExp(r'^[a-zA-Z0-9._-]{1,100}$').hasMatch(client) ||
        !validReceipt(pin) ||
        !_spki(ak) ||
        !_measurement(digest) ||
        seconds < 15 ||
        seconds > 120 ||
        silence != 0 && (silence < 30 || silence > 604800) ||
        verifier != null && !_spki(verifier!, verifier: true))
      throw const FormatException();
  }

  String get akFingerprint => sha256.convert(base64.decode(ak)).toString();
  String? get verifierFingerprint => verifier == null
      ? null
      : sha256.convert(base64.decode(verifier!)).toString();

  List<String> fields(
    String project,
    String env,
    String target,
    String enrollment,
    String predecessor,
  ) => [
    id(project),
    id(env),
    id(target),
    id(enrollment),
    predecessor == 'initial' ? predecessor : id(predecessor),
    client,
    subject,
    pin,
    ak,
    pcrs,
    digest,
    seconds.toString(),
    purpose,
    silence.toString(),
    verifier ?? '-',
  ];

  factory BootPolicy.read(List<String> f) => BootPolicy(
    client: f[5],
    subject: f[6],
    pin: f[7],
    ak: f[8],
    pcrs: f[9],
    digest: f[10],
    seconds: int.parse(f[11]),
    purpose: f.length == 12 ? 'workload' : f[12],
    silence: f.length == 12 ? 0 : int.parse(f[13]),
    verifier: f.length == 12 || f[14] == '-' ? null : f[14],
  );

  void checkReplacement(TrustRecord? previous) {
    if (previous == null) return;
    final old = previous.policy;
    if (old.purpose != purpose || old.pin == pin || old.ak == ak)
      throw const Failure(481);
  }

  Map<String, String> runtime(String handle, String helper, String? relay) {
    bool executable(String path) =>
        LeaseProfile.absolute(path) &&
        path.startsWith('/') &&
        RegExp(r'^/[a-zA-Z0-9._/+-]+$').hasMatch(path);
    if (!RegExp(r'^0x81[0-9a-f]{6}$').hasMatch(handle) ||
        !executable(helper) ||
        (verifier != null) != (relay != null) ||
        relay != null && !executable(relay))
      throw const FormatException();
    return {
      'ENVARIN_QUOTE_HELPER': helper,
      'ENVARIN_AK': handle,
      'ENVARIN_PCRS': pcrs,
      if (relay != null) 'ENVARIN_VERIFIER_HELPER': relay,
    };
  }
}

/// The owner signs the baseline. State changes, deadline and observations
/// are claims of the service and must be corroborated through audit history.
class TrustRecord {
  final String target, stateId, state, effective;
  final String? reason;
  final int ordinal, checked;
  final int? seen, deadline;
  final BootPolicy policy;
  final Json baseline;
  final CertificateReport? health;
  final List<VerificationEvent> history;
  String get signedId => baseline['fields'][3];
  String? get candidate =>
      baseline['fields'].length == 18 ? baseline['fields'][15] : null;
  bool get suspended => state == 'suspended';
  bool expired(int now) => deadline != null && deadline! <= max(now, checked);
  String status(int now) => suspended
      ? 'Suspended'
      : expired(now)
      ? 'Deadline passed'
      : seen == null
      ? 'Awaiting proof'
      : 'Proof recorded';

  factory TrustRecord.verify(Account account, Json doc, String env, Json row) {
    try {
      final fields = (row['fields'] as List).cast<String>();
      final verified = account.config({
        'type': 'deploy',
        'request': {
          'action': 'verify_baseline',
          'project': id(doc['project']),
          'environment': id(env),
          'fields': fields,
          'proof': row['proof'],
          if (row['health'] != null) 'health': row['health'],
        },
      });
      if (row['health'] != null && verified['health_verified'] != true)
        throw const Failure(482);
      return TrustRecord._(row, fields, verified['owner']);
    } catch (_) {
      throw const Failure(482);
    }
  }

  TrustRecord._(Json row, List<String> fields, Json owner)
    : target = id(row['target_id']),
      stateId = id(row['id']),
      state = row['state'],
      ordinal = row['ordinal'],
      reason = row['reason'],
      effective = row['digest'],
      seen = row['seen'],
      deadline = row['deadline'],
      checked = row['checked'],
      history = VerificationEvent.read(row),
      health = row['health'] == null
          ? null
          : CertificateReport._(
              (row['health']['fields'] as List).cast<String>(),
              row,
            ),
      policy = BootPolicy.read(fields),
      baseline = {'fields': fields, 'proof': row['proof'], 'owner': owner} {
    id(fields[3]);
    if (fields[4] != 'initial') id(fields[4]);
    if (target != fields[2] ||
        ordinal < 1 ||
        checked <= 0 ||
        !{'active', 'suspended'}.contains(state) ||
        (effective != policy.digest && effective != candidate) ||
        (reason == 'stage' &&
            (candidate == null || effective != policy.digest)) ||
        (reason == 'promote' && effective != candidate) ||
        (reason == null && candidate != null) ||
        (seen != null && (seen! <= 0 || seen! > checked + 5)) ||
        (policy.silence != 0 && deadline == null) ||
        (suspended
            ? !{'silence', 'measurement', 'update-expired'}.contains(reason)
            : !{null, 'stage', 'promote'}.contains(reason)) ||
        (signedId == stateId) != (state == 'active' && reason != 'promote'))
      throw const Failure(482);
  }
}

extension TrustWorkspace on ConnectedWorkspace {
  String _trustPath(Json doc, String env) =>
      'releases/sets/${id(doc["set"])}/trust/${id(env)}';

  Future<List<TrustRecord>> trustInventory(Json doc, String env) async {
    final account = _keys;
    final rows =
        await _request('GET', '${_trustPath(doc, env)}/inventory') as List;
    if (account == null || account != _keys) throw const Failure(403);
    final targets = <String>{};
    final result = <TrustRecord>[];
    for (final row in rows) {
      final record = TrustRecord.verify(account, doc, env, row);
      if (!targets.add(record.target)) throw const Failure(482);
      result.add(record);
    }
    return result;
  }

  Future<TrustRecord> authorizeDevice(
    Json doc,
    String env,
    String target,
    BootPolicy policy, {
    TrustRecord? previous,
  }) async {
    final account = _keys;
    policy.checkReplacement(previous);
    if (previous != null && previous.target != target) throw const Failure(481);
    final fresh = await head(
      doc['project'],
      doc['set'],
      revision: doc['revision'],
    );
    final inventory = await trustInventory(fresh, env);
    final current = inventory.where((r) => r.target == target).singleOrNull;
    if (account != _keys || current?.stateId != previous?.stateId)
      throw const Failure(409);
    if (inventory.any(
      (r) => r.policy.pin == policy.pin || r.policy.ak == policy.ak,
    ))
      throw const Failure(481);
    final enrollment = _identifier();
    final fields = policy.fields(
      doc['project'],
      env,
      target,
      enrollment,
      previous?.stateId ?? 'initial',
    );
    final signed = _deployment('sign_baseline', {
      'head': fresh,
      'environment': env,
      'fields': fields,
    });
    if (jsonEncode(signed['fields']) != jsonEncode(fields))
      throw const Failure(482);
    final result = await _request('POST', _trustPath(doc, env), signed);
    if (account != _keys || result['id'] != enrollment)
      throw const Failure(483);
    final after = (await trustInventory(
      doc,
      env,
    )).where((r) => r.target == target).singleOrNull;
    if (after == null ||
        after.stateId != enrollment ||
        after.signedId != enrollment ||
        jsonEncode(after.baseline['fields']) != jsonEncode(fields))
      throw const Failure(483);
    return after;
  }
}
