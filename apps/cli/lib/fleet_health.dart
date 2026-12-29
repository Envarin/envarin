part of 'connect.dart';

/// Aggregate separately authorized reads. Do not mistake partial visibility
/// for an empty or healthy project, or suppress connectivity failures.
Future<Json> fleetProjectHealth(
  String project,
  List environments,
  Future<Json> Function(String) read,
) async {
  final ids = <String>{};
  final reports = <Json>[];
  final counts = <String, int>{};
  final alerts = <Json>[];
  var restricted = 0;
  for (final item in environments) {
    final id = item['id'] as String;
    if (!RegExp(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$').hasMatch(id) ||
        !ids.add(id)) {
      throw const Rejected();
    }
    final Json report;
    try {
      report = await read(id);
    } on ApiError catch (error) {
      if (error.status != 403) rethrow;
      restricted++;
      continue;
    }
    if (report['environment'] != id) throw const Rejected();
    for (final device in report['devices'] as List) {
      final status = device['health'] as String;
      counts[status] = (counts[status] ?? 0) + 1;
    }
    for (final rollout in report['rollouts'] as List) {
      if (rollout['action'] == 'pause') {
        alerts.add({
          'environment': id,
          'rollout': rollout['rollout'],
          'head': rollout['head'],
          'reason': rollout['reason'],
        });
      }
    }
    reports.add(report);
  }
  return {
    'project': project,
    'complete': restricted == 0,
    'restricted': restricted,
    'counts': counts,
    'paused': alerts,
    'environments': reports,
  };
}
