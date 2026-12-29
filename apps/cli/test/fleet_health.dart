import 'package:envarin_cli/connect.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

Future<void> main() async {
  final ids = List.generate(3, (_) => newIdentifier());
  final scopes = [
    for (final id in ids) {'id': id},
  ];
  Future<Json> load(String id) async {
    if (id == ids.last) throw ApiError(403);
    return {
      'environment': id,
      'devices': [
        {'health': 'verified'},
        if (id == ids.first) {'health': 'overdue'},
      ],
      'rollouts': [
        if (id == ids.first)
          {
            'action': 'pause',
            'reason': 'unhealthy',
            'rollout': 'plan',
            'head': 'event',
          },
      ],
    };
  }

  final report = await fleetProjectHealth('project', scopes, load);
  if (report['complete'] ||
      report['restricted'] != 1 ||
      report['counts']['verified'] != 2 ||
      report['counts']['overdue'] != 1 ||
      report['paused'].single['environment'] != ids.first ||
      report['environments'].length != 2)
    throw StateError('Incorrect project health');
  try {
    await fleetProjectHealth('project', scopes, (id) => load(ids[1]));
    throw StateError('Accepted misbound response');
  } on Rejected {}
  try {
    await fleetProjectHealth(
      'project',
      scopes,
      (id) async => throw ApiError(503),
    );
    throw StateError('Suppressed API failure');
  } on ApiError catch (error) {
    if (error.status != 503) rethrow;
  }
  print(
    'PASS  Scoped project counts, paused rollouts, restricted environments and failed reads',
  );
}
