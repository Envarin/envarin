part of 'workspace.dart';

const changeModes = {
  'immediate': 'Immediate publication',
  'commit': 'Commit message',
  'approval': 'Independent approvals',
};

/// Counts are server observations. The signed note determines the thresholds.
/// Publication always rechecks eligibility and signatures in the transaction.
class ApprovalProgress {
  final String environment;
  final int required, internalRequired, approved, internal, rejected;
  const ApprovalProgress(
    this.environment,
    this.required,
    this.internalRequired,
    this.approved,
    this.internal,
    this.rejected,
  );
  bool get complete =>
      rejected == 0 && approved >= required && internal >= internalRequired;
}

class ChangeSummary {
  final String project, change, target, scope, state, message, receipt, batch;
  final Map<String, String> revisions;
  final List<ApprovalProgress> requirements;
  final bool voted, delegated;

  const ChangeSummary({
    required this.project,
    required this.change,
    required this.target,
    required this.scope,
    required this.state,
    required this.message,
    required this.receipt,
    required this.batch,
    required this.revisions,
    required this.requirements,
    required this.voted,
    required this.delegated,
  });
  bool get pending => state == 'pending';
  bool get canPublish =>
      pending &&
      requirements.any((r) => r.required > 0) &&
      requirements.every((r) => r.complete);

  // Called only after Rust has verified the owner signature and note commitment.
  factory ChangeSummary.checked(
    String project,
    Json item,
    Json signed,
    Json data,
  ) {
    final revisions = Map<String, String>.from(signed['revisions']);
    final rules = signed['requirements'] as Json;
    final votes = (data['votes'] as List).cast<Json>();
    final state = data['state'];
    if (signed['change'] != id(item['id']) ||
        signed['set'] != id(item['target']) ||
        !revisions.containsKey(signed['set']) ||
        revisions.length != data['revisions'].length ||
        revisions.entries.any((e) => data['revisions'][id(e.key)] != e.value) ||
        rules.isEmpty ||
        rules.length != data['requirements'].length ||
        !const [
          'pending',
          'cancelled',
          'published',
          'rejected',
          'stale',
        ].contains(state) ||
        data['voted'] is! bool ||
        data['delegated'] is! bool ||
        votes.any(
          (row) =>
              !rules.containsKey(row['environment_id']) ||
              !const ['approve', 'reject'].contains(row['decision']) ||
              row['total'] is! int ||
              row['internal'] is! int ||
              row['total'] < 1 ||
              row['internal'] < 0 ||
              row['internal'] > row['total'],
        ))
      throw const Failure(463);
    final requirements = <ApprovalProgress>[];
    for (final entry in rules.entries) {
      final env = id(entry.key), rule = entry.value;
      final server = data['requirements'][env];
      final total = rule['approvals'] as int, minimum = rule['internal'] as int;
      if (server == null ||
          server['approvals'] != total ||
          server['internal'] != minimum ||
          minimum < 0 ||
          minimum > total ||
          total > 12 ||
          (signed['scope'] != 'all' && signed['scope'] != env))
        throw const Failure(463);
      final counts = votes.where((row) => row['environment_id'] == env);
      if (counts.map((r) => r['decision']).toSet().length != counts.length)
        throw const Failure(463);
      final yes = counts
          .where((row) => row['decision'] == 'approve')
          .singleOrNull;
      final no = counts
          .where((row) => row['decision'] == 'reject')
          .singleOrNull;
      requirements.add(
        ApprovalProgress(
          env,
          total,
          minimum,
          yes?['total'] ?? 0,
          yes?['internal'] ?? 0,
          no?['total'] ?? 0,
        ),
      );
    }
    return ChangeSummary(
      project: id(project),
      change: signed['change'],
      target: signed['set'],
      scope: signed['scope'],
      state: state,
      message: signed['message'],
      receipt: signed['receipt'],
      batch: signed['batch'],
      revisions: Map.unmodifiable(revisions),
      requirements: List.unmodifiable(requirements),
      voted: data['voted'],
      delegated: data['delegated'],
    );
  }
}

extension ChangeWorkspace on ConnectedWorkspace {
  Json _govern(String action, Json request) => _sign(
    () => _keys!.config({
      'type': 'governance',
      'request': {'action': action, ...request},
    }),
  );

  Future<List<Json>> changes(String set) => _list('changes/sets/${id(set)}');
  Future<List<Json>> reviews(Json invite) =>
      _list('changes/reviews/${id(invite["id"])}');
  Future<Json> changePolicy(String env) async =>
      await _request('GET', 'changes/policy/${id(env)}') as Json;

  Future<void> configureChanges(
    String env,
    String mode, {
    String? set,
    int approvals = 0,
    int internal = 0,
  }) async {
    if (!changeModes.containsKey(mode) ||
        (mode == 'approval') != (approvals > 0) ||
        approvals > 12 ||
        internal < 0 ||
        internal > approvals)
      throw const FormatException();
    await _request('PUT', 'changes/policy/${id(env)}', {
      'mode': mode,
      'approvals': approvals,
      'internal': internal,
      'set': set == null ? null : id(set),
    });
  }

  Future<void> nominate(Json row, String code) async {
    final invite = id(row['id']);
    if (row['outgoing'] != true || row['state'] != 'active')
      throw const Failure(409);
    final proof = _govern('nominate', {
      'access': {'record': await evidence(row), 'expected': code},
    });
    await _request('PUT', 'changes/reviewers/$invite', proof);
    _verified[invite] = code;
  }

  Future<void> removeReviewer(String invite) =>
      _request('DELETE', 'changes/reviewers/${id(invite)}');

  Future<({ChangeSummary summary, Json packet, Json? access})> _inspectChange(
    String project,
    Json item, {
    Json? reviewer,
    String? code,
  }) async {
    final change = id(item['id']), target = id(item['target']);
    final invite = reviewer == null ? null : id(reviewer['id']);
    final path = invite == null
        ? 'changes/sets/$target'
        : 'changes/reviews/$invite';
    final data = await _request('GET', '$path/$change') as Json;
    final packet = data['packet'] as Json;
    if (packet['context'][1] != id(project)) throw const Failure(463);
    Json? access;
    if (reviewer != null) {
      if (reviewer['outgoing'] != false ||
          reviewer['project_id'] != project ||
          code == null)
        throw const Failure(460);
      access = {'record': await evidence(reviewer), 'expected': code};
    }
    final signed = _govern('inspect', {
      'id': change,
      'packet': packet,
      if (access != null) 'access': access,
    });
    final summary = ChangeSummary.checked(project, item, signed, data);
    if (reviewer != null) {
      if (!summary.requirements.any(
        (r) => r.environment == reviewer['environment_id'] && r.required > 0,
      ))
        throw const Failure(463);
      _verified[invite!] = code!;
    }
    return (summary: summary, packet: packet, access: access);
  }

  Future<ChangeSummary> inspectChange(
    String project,
    Json item, {
    Json? reviewer,
    String? code,
  }) async => (await _inspectChange(
    project,
    item,
    reviewer: reviewer,
    code: code,
  )).summary;

  // Reopen the current encrypted packet before signing. Never substitute a
  // newly fetched receipt for the receipt the user actually reviewed.
  Future<Json> decideChange(
    ChangeSummary shown,
    String action, {
    Json? reviewer,
  }) async {
    final vote = reviewer != null;
    if (!shown.pending ||
        !(vote ? const ['approve', 'reject'] : const ['publish', 'cancel'])
            .contains(action))
      throw const Failure(409);
    final fresh = await _inspectChange(
      shown.project,
      {'id': shown.change, 'target': shown.target},
      reviewer: reviewer,
      code: reviewer == null ? null : verifiedCode(reviewer),
    );
    if (!fresh.summary.pending ||
        fresh.summary.receipt != shown.receipt ||
        fresh.summary.delegated != shown.delegated)
      throw const Failure(409);
    final target = shown.target, change = shown.change;
    if (reviewer != null) {
      if (shown.voted || fresh.summary.voted) throw const Failure(409);
      final proof = _govern('inspect', {
        'id': change,
        'packet': fresh.packet,
        'access': fresh.access,
        'expected': shown.receipt,
        'decision': action,
      });
      return await _request(
            'POST',
            'changes/reviews/${id(reviewer["id"])}/$change/$action',
            proof,
          )
          as Json;
    }
    if (action == 'cancel') {
      await _request('DELETE', 'changes/sets/$target/$change');
      return {'status': 'cancelled'};
    }
    if (!shown.canPublish || !fresh.summary.canPublish)
      throw const Failure(409);
    final release = shown.delegated
        ? _govern('publish', {
            'id': change,
            'set': target,
            'packet': fresh.packet,
          })
        : null;
    return distribution.published(
      await _request('POST', 'sets/$target/changes/$change/publish', release)
          as Json,
    );
  }
}
