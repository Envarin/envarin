part of 'workspace.dart';

const referenceModes = {
  'inherit': 'Environment default',
  'live': 'Live',
  'pinned': 'Pinned',
};

/// A local projection of a single authenticated project graph. Nodes expose
/// entry names and identifiers, never values or signed packets to the widgets.
class ReferenceGraph {
  final String target, environment, defaultMode;
  final Map<String, Json> nodes;
  final Map<String, Json> _heads;
  final Account _account;
  ReferenceGraph._(
    this.target,
    this.environment,
    this.defaultMode,
    this.nodes,
    this._heads,
    this._account,
  );

  List<Json> links(String set) =>
      (nodes[set]!['references'] as List).cast<Json>();
  List<Json> entries(String set) =>
      (nodes[set]!['entries'] as List).cast<Json>();
  String title(String set) => nodes[set]!['title'];
  int revision(String set) => nodes[set]!['revision'];
  Set<String> consumers({bool liveOnly = false}) =>
      downstream(nodes, target, liveOnly: liveOnly);
  List<String> get sources {
    final unavailable = {target, ...consumers()};
    return nodes.keys.where((s) => !unavailable.contains(s)).toList()
      ..sort((a, b) => title(a).compareTo(title(b)));
  }
}

Set<String> downstream(
  Map<String, Json> nodes,
  String start, {
  bool liveOnly = false,
}) {
  final seen = {start}, queue = [start];
  while (queue.isNotEmpty) {
    final source = queue.removeLast();
    for (final n in nodes.entries) {
      if (seen.contains(n.key)) continue;
      if ((n.value['references'] as List).any(
        (r) => r['source'] == source && (!liveOnly || r['effective'] == 'live'),
      )) {
        seen.add(n.key);
        queue.add(n.key);
      }
    }
  }
  return seen..remove(start);
}

/// Reject an inconsistent set of heads before building the graph. Frozen
/// edges participate in cycle checks just like live edges.
List<List<String>> dependencyLevels(
  Map<String, Json> sets,
  Iterable<String> visible,
) {
  final pending = visible.toSet();
  final levels = <List<String>>[];
  while (pending.isNotEmpty) {
    final layer =
        pending
            .where(
              (id) => (sets[id]!['references'] as List).every(
                (r) => !pending.contains(r['source']),
              ),
            )
            .toList()
          ..sort(
            (a, b) =>
                (sets[a]!['title'] as String).compareTo(sets[b]!['title']),
          );
    if (layer.isEmpty) throw const Failure(466);
    levels.add(layer);
    pending.removeAll(layer);
  }
  return levels;
}

class PreparedUpdate {
  final String project, target;
  final Account _account;
  final Json _batch;
  final List<Json> impact;
  PreparedUpdate._(
    this.project,
    this.target,
    this._account,
    this._batch,
    this.impact,
  );
}

extension ReferenceWorkspace on ConnectedWorkspace {
  ReferenceGraph referenceGraph(
    Json head,
    List<Json> related,
    String environment,
  ) {
    final env = id(environment);
    final data = _revisionOp({
      'type': 'reference_graph',
      'head': head,
      'peers': related,
      'environment': env,
    });
    final nodes = Map<String, Json>.from(data['sets']);
    dependencyLevels(nodes, nodes.keys);
    return ReferenceGraph._(id(head['set']), env, data['default'], nodes, {
      for (final h in [head, ...related]) id(h['set']): h,
    }, _keys!);
  }

  Future<Json> _sourceSnapshot(
    ReferenceGraph graph,
    String source,
    int version,
  ) async {
    if (_keys != graph._account ||
        !graph.nodes.containsKey(source) ||
        version < 1 ||
        version > graph.revision(source))
      throw const Failure(409);
    final current = graph._heads[source]!;
    if (version == graph.revision(source)) return current;
    final index = await history(current);
    return (await _snapshots(index, {version}))[version]!;
  }

  Future<List<Json>> referenceEntries(
    ReferenceGraph graph,
    String source,
    int version,
  ) async {
    final sourceHead = await _sourceSnapshot(graph, source, version);
    final result = _revisionOp({
      'type': 'reference_entries',
      'environment': graph.environment,
      'head': sourceHead,
    });
    return (result['entries'] as List).cast<Json>();
  }

  Future<PreparedUpdate> prepareReference(
    ReferenceGraph graph,
    Json operation, {
    int? version,
  }) async {
    if (_keys != graph._account || operation.containsKey('snapshot'))
      throw const Failure(409);
    final target = graph.target, env = graph.environment;
    final change = <String, dynamic>{...operation};
    final action = change['action'];
    if (action == 'link' || action == 'default') {
      change['environment'] = env;
      if (action == 'link' && !graph.sources.contains(change['source']))
        throw const Failure(466);
    } else if (!graph
        .links(target)
        .any((r) => r['id'] == change['reference'])) {
      throw const Failure(409);
    }
    if (version != null) {
      final String source;
      if (action == 'link' && change['mode'] == 'pinned') {
        source = change['source'];
      } else if (action == 'pin') {
        source = graph
            .links(target)
            .singleWhere((r) => r['id'] == change['reference'])['source'];
      } else {
        throw const FormatException();
      }
      change['snapshot'] = await _sourceSnapshot(graph, source, version);
    }
    if (_keys != graph._account) throw const Failure(409);
    return _prepareUpdate('reference', graph._heads[target]!, [
      for (final entry in graph._heads.entries)
        if (entry.key != target) entry.value,
    ], change);
  }

  Future<PreparedUpdate> prepareEdit(Json doc, Json change) async {
    final account = _keys!;
    final set = id(doc['set']);
    final fresh = await head(
      id(doc['project']),
      set,
      revision: doc['revision'],
    );
    final related = await peers(set);
    if (_keys != account) throw const Failure(409);
    return _prepareUpdate('edit', fresh, related, change);
  }

  PreparedUpdate _prepareUpdate(
    String type,
    Json active,
    List<Json> related,
    Json change,
  ) {
    final Json batch;
    try {
      batch = _keys!.config({
        'type': type,
        'head': active,
        'peers': related,
        'change': change,
      });
    } on StateError {
      throw const Failure(466);
    }
    if (batch['status'] == 'blocked' ||
        batch['updates'] is! Map ||
        batch['signature'] == null)
      throw Failure(422, batch);
    return PreparedUpdate._(
      active['project'],
      active['set'],
      _keys!,
      batch,
      _batchImpact(active, related, batch),
    );
  }

  Future<Json> submitPrepared(PreparedUpdate update, String message) async {
    if (_keys != update._account) throw const Failure(409);
    // The signed manifest binds every project head. The server checks them
    // under the graph lock, including sources that received no new revision.
    return _publishBatch(update.target, update.project, update._batch, message);
  }
}
