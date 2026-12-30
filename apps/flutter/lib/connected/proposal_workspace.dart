part of 'workspace.dart';

bool localEntryId(Object? value) =>
    value is String && RegExp(r'^[0-9a-f]{32}$').hasMatch(value);

List<String> writableKinds(Json grant) {
  final rights = (grant['rights'] as String).split(',');
  return [
    for (final kind in ['config', 'secret'])
      if (rights.contains('$kind.write')) kind,
  ];
}

/// The preview and signed batch are built from the same verified packet.
/// The supplier never supplies a replacement name, scope or publication route.
class ProposalReview {
  final String proposal, set, project;
  final Account _account;
  final Json preview;
  final List<Json> impact;
  final Json? _batch;
  bool get ready => _batch != null;
  ProposalReview._(
    this.proposal,
    this.set,
    this.project,
    this._account,
    this.preview,
    this.impact,
    this._batch,
  );
}

extension ProposalWorkspace on ConnectedWorkspace {
  Future<List<Json>> sentProposals(Json row) =>
      _list('sets/sent/${id(row["id"])}');

  Future<List<Json>> pendingProposals(String set) =>
      _list('sets/${id(set)}/proposals');

  Future<String> proposeReplacement(
    Json row,
    Json grant, {
    required String kind,
    required String entry,
    required String value,
    String? expectedCode,
  }) async {
    final keys = _keys!;
    if (!currentGrant(grant) ||
        !writableKinds(grant).contains(kind) ||
        !localEntryId(entry) ||
        value.contains('\x00') ||
        utf8.encode(value).length > 48 * 1024) {
      throw const Failure(487);
    }
    final set = id(grant['set_id']), invite = id(row['id']);
    final access = await _verifiedAccess(row, grant, expectedCode);
    final path = 'sets/$set/grants/$invite';
    final packet = await _request('GET', '$path/$kind.write');
    if (_keys != keys) throw const Failure(409);
    final proposal = _identifier();
    final Json sealed;
    try {
      sealed = keys.config({
        'type': 'propose',
        'set': set,
        ..._side(grant, access, packet),
        'kind': kind,
        'entry': entry,
        'value': value,
        'proposal': proposal,
      });
    } on StateError {
      throw const Failure(487);
    }
    final result = await _request('POST', '$path/proposals', sealed);
    if (_keys != keys ||
        result['proposal'] != proposal ||
        result['status'] != 'pending')
      throw const Failure(409);
    _verified[invite] = access['expected'];
    return proposal;
  }

  Future<ProposalReview> inspectProposal(
    Json doc,
    Json item,
    Json row, {
    String? expectedCode,
  }) async {
    final keys = _keys!;
    final set = id(doc['set']),
        project = id(doc['project']),
        pid = id(item['id']);
    final invitation = id(row['id']);
    if (row['outgoing'] != true ||
        row['state'] != 'active' ||
        row['usable'] != true ||
        row['project_id'] != project ||
        row['environment_id'] != item['environment_id'] ||
        item['invitation'] != invitation ||
        item['stale'] != false ||
        item['change_id'] != null ||
        item['revision'] != doc['revision'])
      throw const Failure(409);
    final record = await evidence(row);
    final code = verifiedCode(row) ?? expectedCode;
    // The owner verifies the supplied code and signatures inside the Rust
    // review command. Deriving a display code is a recipient-only operation.
    if (code == null) throw const Failure(460);
    final active = await head(project, set, revision: doc['revision']);
    final evidencePacket = await _request('GET', 'sets/$set/proposals/$pid');
    final context = evidencePacket['proposal']['context'] as List;
    if (keys != _keys ||
        evidencePacket['invitation'] != invitation ||
        context.length != 9 ||
        context[6] != item['grant_id'] ||
        context[7] != item['kind'] ||
        context[8] != pid) {
      throw const Failure(409);
    }
    Json inspect(bool apply, List<Json> related) {
      if (keys != _keys) throw const Failure(409);
      try {
        return keys.config({
          'type': 'review',
          'head': active,
          'access': {'record': record, 'expected': code},
          'view': evidencePacket['view'],
          'proposal': evidencePacket['proposal'],
          'id': pid,
          'apply': apply,
          'reveal': false,
          'peers': related,
        });
      } on StateError {
        throw const Failure(488);
      }
    }

    final preview = inspect(false, []);
    if (preview['environment'] != row['environment_id'] ||
        preview['kind'] != item['kind'] ||
        !localEntryId(preview['entry']) ||
        preview['kind'] == 'secret' &&
            (preview.containsKey('proposed') || preview.containsKey('current')))
      throw const Failure(488);
    _verified[invitation] = code;
    final related = await peers(set);
    final batch = inspect(true, related);
    if (batch['status'] == 'blocked')
      return ProposalReview._(pid, set, project, keys, preview, [], null);
    if (batch['scope'] != row['environment_id'] ||
        batch['updates']?[set] == null ||
        batch['signature'] == null)
      throw const Failure(488);
    return ProposalReview._(
      pid,
      set,
      project,
      keys,
      preview,
      _batchImpact(active, related, batch),
      batch,
    );
  }

  Future<Json> approveProposal(ProposalReview review, String message) async {
    if (review._account != _keys || !review.ready) throw const Failure(409);
    return _publishBatch(
      review.set,
      review.project,
      review._batch!,
      message,
      proposalId: review.proposal,
    );
  }

  Future<void> rejectProposal(String set, String proposal) =>
      _request('DELETE', 'sets/${id(set)}/proposals/${id(proposal)}');
}
