part of 'workspace.dart';

const schemaLayers = {
  'repository': 'Repository',
  'project': 'Project',
  'environment': 'Environment',
};

class SchemaPlan {
  final PreparedUpdate update;
  final Json report;
  final Map<String, String> statuses;
  SchemaPlan._(this.update, this.report, this.statuses);
}

extension SchemaWorkspace on ConnectedWorkspace {
  Json schemaView(Json head, String environment) => _revisionOp({
    'type': 'schema_view',
    'head': head,
    'environment': id(environment),
  });

  Future<Json> historicalSchema(
    RevisionHistory history,
    int revision,
    String environment,
  ) async {
    final packets = await _snapshots(history, {revision});
    return schemaView(packets[revision]!, environment);
  }

  Json inspectSchemaPlan(SchemaPlan plan, String environment) {
    final update = plan.update;
    if (_keys != update._account || !plan.statuses.containsKey(environment))
      throw const Failure(409);
    final target = update.target;
    return schemaView({
      'project': update.project,
      'set': target,
      'revision': update.impact.singleWhere(
        (s) => s['set'] == target,
      )['revision'],
      'packet': update._batch['updates'][target],
    }, environment);
  }

  /// null removes the selected layer. Only the encrypted update is submitted.
  Future<SchemaPlan> prepareSchema(
    Json doc,
    String environment,
    String layer,
    Json? contract,
    Iterable<String> environments,
  ) async {
    final env = id(environment);
    if (!schemaLayers.containsKey(layer) || !environments.contains(env))
      throw const FormatException();
    if (contract != null && utf8.encode(jsonEncode(contract)).length > 32768)
      throw const Failure(467);
    final target = id(doc['set']), account = _keys!;
    final related = await peers(target);
    if (account != _keys) throw const Failure(409);
    final Json batch;
    try {
      batch = account.config({
        'type': 'schema',
        'head': doc,
        'peers': related,
        'layer': layer == 'environment' ? env : layer,
        'contract': contract,
      });
    } on StateError {
      throw const Failure(467);
    }
    if (batch['status'] == 'blocked') throw Failure(422, batch);
    if (batch['signature'] == null ||
        batch['updates']?[target] == null ||
        batch['scope'] != (layer == 'environment' ? env : 'all'))
      throw const Failure(464);
    final update = PreparedUpdate._(
      doc['project'],
      target,
      account,
      batch,
      _batchImpact(doc, related, batch),
    );
    final next = <String, dynamic>{
      ...doc,
      'revision': doc['revision'] + 1,
      'packet': batch['updates'][target],
    };
    final report = schemaView(next, env);
    final statuses = <String, String>{env: report['status']};
    if (layer != 'environment') {
      for (final other in environments.where((e) => e != env)) {
        statuses[other] = _revisionOp({
          'type': 'readiness',
          'head': next,
          'environment': id(other),
        })['status'];
      }
    }
    return SchemaPlan._(update, report, statuses);
  }
}
