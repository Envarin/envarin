part of 'connect.dart';

/// The build service has its own identity and a projection of the repository
/// contract. It never requests a configuration head or a workload release.
Future<void> ciCommand(List<String> args) async {
  const usage =
      '''ci diff BASE_SCHEMA CANDIDATE_SCHEMA (offline, exit 3 for incompatible changes)
ci submit|submit-oidc DIR LABEL ISSUER API CLIENT SET ENV OWNER_PIN BUILD_SHA SCHEMA [--revision REV]
Pass the device password (omit for ENVARIN_DEVICE_PROFILE) and client secret (submit) or assertion (submit-oidc) on separate lines via private stdin. Omit the client secret for projected Kubernetes tokens.
Exit 0 ready, 2 pending owner action, 3 incompatible, 4 blocked, 1 unavailable.''';
  if (args.length == 1 && args.first == '--help') {
    stdout.writeln(usage);
    return;
  }
  if (args case ['diff', final base, final candidate]) {
    try {
      final reference = await readSchema(File(base));
      final next = await readSchema(File(candidate));
      final peer = await Participant.schema();
      try {
        final report =
            await peer.request('diff', {'base': reference, 'candidate': next})
                as Json;
        exitCode = switch (report['compatibility']) {
          'identical' || 'compatible' => 0,
          'incompatible' => 3,
          _ => throw const Rejected(),
        };
        stdout.writeln(jsonEncode(report));
      } finally {
        await peer.close();
      }
    } catch (_) {
      exitCode = 1;
      stderr.writeln('Schema comparison unavailable. Check both contracts.');
    }
    return;
  }
  final pinned =
      args.length == 13 &&
      args[11] == '--revision' &&
      RegExp(r'^[1-9][0-9]*$').hasMatch(args.last);
  final federated = args.isNotEmpty && args.first == 'submit-oidc';
  if ((!pinned && args.length != 11) ||
      (!federated && args.first != 'submit')) {
    stderr.writeln(usage);
    exitCode = 64;
    return;
  }
  try {
    final [_, dir, label, issuer, api, client, set, env, owner, build, file] =
        args.sublist(0, 11);
    final uuid = RegExp(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$');
    if (!uuid.hasMatch(set) ||
        !uuid.hasMatch(env) ||
        !RegExp(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$').hasMatch(build)) {
      throw const Rejected();
    }
    final contract = await readSchema(File(file));
    String credential(String prompt) => stdin.hasTerminal
        ? readLabPassword(prompt)
        : stdin.readLineSync(encoding: utf8)!;
    final password = await MachineProtection.unlock(
      args,
      'ci',
      () => credential('Device password: '),
    );
    final session = await Workload.login(
      Uri.parse(issuer),
      Uri.parse(api),
      client,
      federated ? '' : Workload.serviceSecret(credential),
      assertion: federated ? credential('Client assertion: ') : null,
    );
    try {
      final path = '/v1/ci/sets/$set/environments/$env';
      Workload(Directory(dir), label, password).protect(session, path);
      final grant = await session.request('GET', path);
      final id = _identifier();
      final peer = await Participant.vault(
        LabRole.member,
        'project',
        Directory(dir),
        label,
        [password],
      );
      final Json sealed;
      try {
        sealed =
            await peer.request('config', {
                  'operation': {
                    'type': 'ci',
                    'request': {
                      'action': 'submit',
                      'grant': grant,
                      'set': set,
                      'environment': env,
                      'expected': owner,
                      'client': client,
                      'id': id,
                      'build': build,
                      'contract': contract,
                    },
                  },
                })
                as Json;
      } finally {
        await peer.close();
      }
      final report = sealed['report'] as Json;
      if (pinned && report['revision'] != args.last) throw const Rejected();
      // The server rechecks the current revision and authorization under lock.
      // Use only locally verified data for the gate and its machine-readable log.
      final response = await session.request(
        'POST',
        path,
        data: sealed.containsKey('candidate')
            ? {'packet': sealed['packet'], 'candidate': sealed['candidate']}
            : sealed['packet'],
      );
      if (response['submission'] != id ||
          response['receipt'] != sealed['receipt'])
        throw const Rejected();
      exitCode = switch (report['status']) {
        'ready' => 0,
        'pending' => 2,
        'incompatible' => 3,
        'blocked' => 4,
        _ => throw const Rejected(),
      };
      stdout.writeln(
        jsonEncode({
          ...report,
          'submission': id,
          'receipt': sealed['receipt'],
          'build': build,
        }),
      );
    } finally {
      session.close();
    }
  } catch (_) {
    exitCode = 1;
    stderr.writeln(
      'CI gate unavailable. Check the schema, credentials, owner pin and current grant.',
    );
  }
}
