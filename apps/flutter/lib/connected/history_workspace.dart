part of 'workspace.dart';

typedef RevisionSide = ({int revision, String environment});

/// Metadata is only an index. Check each signed parent from the active
/// revision down to a selection before displaying or restoring that selection.
class RevisionHistory {
  final String project, set;
  final int active;
  final List<Json> entries;
  final Account _account;
  int _verifiedThrough;
  int get firstReadable {
    for (final row in entries) {
      if ((row['source'] as String).split(':').first == 'recovery')
        return row['revision'] as int;
    }
    return 1;
  }

  int get verifiedThrough => _verifiedThrough;
  RevisionHistory._(
    this.project,
    this.set,
    this.active,
    List<Json> index,
    this._account,
  ) : entries = List.unmodifiable(
        index.map((row) => Map<String, dynamic>.unmodifiable(row)),
      ),
      _verifiedThrough = active;

  Json at(int version) {
    if (version < 1 || version > active) throw const Failure(409);
    return entries[active - version];
  }
}

class RollbackPlan {
  final RevisionHistory history;
  final int source;
  final List<Json> impact;
  final Json _batch;
  RollbackPlan._(this.history, this.source, this.impact, this._batch);
}

extension HistoryWorkspace on ConnectedWorkspace {
  Json _revisionOp(Json operation) {
    try {
      return _keys!.config(operation);
    } on StateError {
      throw const Failure(464);
    }
  }

  void _verifyRevision(RevisionHistory history, Json head, int revision) {
    if (_keys != history._account ||
        head['set'] != history.set ||
        head['project'] != history.project ||
        head['revision'] != revision)
      throw const Failure(464);
    final indexed = history.at(revision);
    final info = _revisionOp({'type': 'revision_info', 'head': head});
    if ([
      'digest',
      'source',
      'parent',
    ].any((field) => info[field] != indexed[field]))
      throw const Failure(464);
  }

  Future<RevisionHistory> history(Json head) async {
    final set = id(head['set']), project = id(head['project']);
    final version = head['revision'] as int;
    final account = _keys!;
    final entries = await _list('sets/$set/history');
    if (entries.length != version || version < 1) throw const Failure(409);
    final result = RevisionHistory._(project, set, version, entries, account);
    for (int v = version; v >= 1; v--) {
      final item = result.at(v);
      if (item['revision'] != v ||
          item['digest'] is! String ||
          item['source'] is! String ||
          item['parent'] != (v == 1 ? 'initial' : result.at(v - 1)['digest']))
        throw const Failure(464);
    }
    _verifyRevision(result, head, version);
    return result;
  }

  Future<Json> _current(RevisionHistory history) async {
    if (_keys != history._account) throw const Failure(409);
    final active = await head(
      history.project,
      history.set,
      revision: history.active,
    );
    _verifyRevision(history, active, history.active);
    return active;
  }

  // Keep the two requested packets only. Revisited packets must still match
  // the immutable digest index even when their ancestry was checked earlier.
  Future<Map<int, Json>> _snapshots(
    RevisionHistory history,
    Set<int> versions,
  ) async {
    for (final v in versions) {
      history.at(v);
    }
    final packets = <int, Json>{history.active: await _current(history)};
    Future<void> read(int v) async {
      if (_keys != history._account) throw const Failure(409);
      final packet =
          await _request('GET', 'sets/${history.set}/revisions/$v') as Json;
      _verifyRevision(history, packet, v);
      if (versions.contains(v)) packets[v] = packet;
    }

    final oldest = versions.reduce(min);
    while (history._verifiedThrough > oldest) {
      final v = history._verifiedThrough - 1;
      await read(v);
      history._verifiedThrough = v;
    }
    for (final v in versions) {
      if (!packets.containsKey(v)) await read(v);
    }
    return packets;
  }

  Future<Json> compareRevisions(
    RevisionHistory history,
    RevisionSide left,
    RevisionSide right,
  ) async {
    String scope(String env) => env == 'base' ? env : id(env);
    final a = scope(left.environment), b = scope(right.environment);
    final packets = await _snapshots(history, {left.revision, right.revision});
    return _revisionOp({
      'type': 'compare',
      'left': packets[left.revision],
      'right': packets[right.revision],
      'from': a,
      'to': b,
    });
  }

  Future<RollbackPlan> prepareRollback(
    RevisionHistory history,
    int older,
  ) async {
    if (older < 1 || older >= history.active) throw const Failure(409);
    final packets = await _snapshots(history, {older});
    final active = packets[history.active]!;
    final related = await peers(history.set);
    if (_keys != history._account) throw const Failure(409);
    final Json batch;
    try {
      batch = _keys!.config({
        'type': 'restore',
        'head': active,
        'snapshot': packets[older],
        'peers': related,
      });
    } on StateError {
      throw const Failure(465);
    }
    if (batch['status'] == 'blocked') throw const Failure(422);
    if (batch['scope'] != 'all' ||
        batch['previous'][history.set] !=
            history.at(history.active)['digest'] ||
        batch['updates'][history.set] == null ||
        batch['signature'] == null)
      throw const Failure(464);
    return RollbackPlan._(
      history,
      older,
      _batchImpact(active, related, batch),
      batch,
    );
  }

  List<Json> _batchImpact(Json active, List<Json> related, Json batch) {
    final heads = {
      for (final h in [active, ...related]) h['set']: h,
    };
    final impact = <Json>[];
    for (final update in (batch['updates'] as Json).entries) {
      final original = heads[update.key]!;
      final next = <String, dynamic>{
        ...original,
        'revision': original['revision'] + 1,
        'packet': update.value,
      };
      final result = _revisionOp({
        'type': 'compare',
        'left': original,
        'right': next,
        'from': 'all',
        'to': 'all',
      });
      impact.add({...result, 'set': update.key, 'revision': next['revision']});
    }
    return impact;
  }

  Future<Json> submitRollback(RollbackPlan plan, String message) async {
    // Submit precisely the encrypted graph that was previewed. The server
    // compares all parent digests again while holding the graph lock.
    await _current(plan.history);
    return _publishBatch(
      plan.history.set,
      plan.history.project,
      plan._batch,
      message,
    );
  }
}
