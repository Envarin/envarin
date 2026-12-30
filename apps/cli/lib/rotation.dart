part of 'connect.dart';

class _Rotation extends OwnerRotation {
  final Administration admin;
  final String unlock;
  _Rotation(this.admin, RotationPolicy policy, Json item, this.unlock)
    : super(
        policy.project,
        policy.environment,
        admin._fingerprint!,
        item,
        RotationSchedule(item, policy.defaults),
        rotationPlanId(
          policy.project,
          policy.environment,
          admin._fingerprint!,
          item,
          policy.defaults,
        ),
      );

  @override
  String newCycle() => newIdentifier();
  @override
  Future<dynamic> api(String verb, String path, [Json? data]) =>
      admin.api(verb, path, data);
  @override
  Future<Json> adapter(Json request, [Json? target]) => rotationAdapter(
    target == null ? item['provider'] : target['rollout'],
    request,
  );
  @override
  Future<Json> vault(String action, Json request) => admin._vault(
    admin._directory!,
    admin._label!,
    'project',
    unlock,
    'config',
    {
      'operation': {
        'type': 'rotation',
        'request': {'action': action, ...request},
      },
    },
  );

  Future<dynamic> command(List<String> words, {String? value, Json? graph}) =>
      admin.configuration(
        words,
        (prompt) => switch (prompt) {
          'Device password: ' => unlock,
          'New value: ' => value!,
          'Commit message: ' => 'Rotate credential $cycle',
          _ => throw const Rejected(),
        },
        rotation: value == null ? null : cycle,
        expectedGraph: graph,
      );

  Future<T> _execute<T>(List<String> words) async {
    try {
      return await command(words) as T;
    } on ApiError catch (e) {
      if (e.status == 409) throw const RotationConflict();
      rethrow;
    }
  }

  @override
  Future<List> changes() => _execute(['changes', source]);
  @override
  Future<void> publishChange() async {
    await _execute<dynamic>(['publish-change', source, cycle]);
  }

  @override
  Future<Json> replace(int revision, String value, Json graph) async =>
      await command(
            ['override', source, revision.toString(), item['entry'], env],
            value: value,
            graph: graph,
          )
          as Json;
  @override
  Future<Json> publish(Json target, int revision) => _execute([
    'publish',
    target['set'],
    revision.toString(),
    env,
    target['id'],
    target['client'],
    target['subject'],
    target['pin'],
    target['public_key'],
  ]);
  @override
  Future<Json> evidence(Json target, Json release) => _execute([
    'reports',
    target['set'],
    release['release'],
    release['receipt'],
  ]);
  @override
  Future<Json> validation(String set) => _execute(['agent-status', set, env]);
}
