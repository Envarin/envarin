part of 'envarin_agent.dart';

class _AgentJournal implements RotationJournal {
  final List<String> args;
  final String password, path;
  final Connection connection;
  final Json job;
  _AgentJournal(this.args, this.password, this.path, this.connection, this.job);

  int sequence = 0;
  String parent = 'initial';
  List<String> get scope => [
    job['project'],
    args[6],
    args[7],
    job['pin'],
    args[8],
  ];
  String get floor => '${args[1]}/rotation-${args[8]}.head';
  int now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  Future<Json> vault(String action, Json body) async {
    final peer = await Participant.vault(
      LabRole.member,
      'project',
      Directory(args[1]),
      args[2],
      [password],
    );
    try {
      return await peer.request('config', {
            'operation': {
              'type': 'rotation',
              'request': {'action': action, 'delegated': true, ...body},
            },
          })
          as Json;
    } finally {
      await peer.close();
    }
  }

  Future<Json> latest() async {
    final response = await connection.request('GET', path) as Json;
    requireRotation(
      response['input'] == job['input'] && now() < int.parse(job['expires']),
    );
    return response['head'] as Json;
  }

  Future<void> remember(Json packet) async {
    final temp = File('$floor.${newIdentifier()}');
    await savePrivate(temp.path, jsonEncode(packet));
    await temp.rename(floor);
  }

  Future<Json> open(Json stored) async {
    final opened = await vault('open', stored);
    final c = opened['context'] as List;
    requireRotation(
      jsonEncode(c.take(5).toList()) == jsonEncode(scope) &&
          c[7] == opened['state']['phase'] &&
          c[8] == opened['state']['cycle'],
    );
    return opened;
  }

  Future<Json> load(String policy) async {
    final remote = await latest();
    final saved = File(floor);
    if (await saved.exists()) {
      final pinned = jsonDecode(await saved.readAsString()) as Json;
      final prior = await open(pinned);
      parent = pinned['receipt'];
      sequence = int.parse(prior['context'][5]);
      if (remote['receipt'] == parent) {
        requireRotation(prior['state']['policy'] == policy);
        return prior['state'] as Json;
      }
    }
    if (remote.isEmpty && sequence == 0) return {};
    // Exactly one acknowledged write can be ahead after a crash.
    final opened = await open(remote);
    final c = opened['context'];
    requireRotation(
      c[6] == parent &&
          c[5] == '${sequence + 1}' &&
          opened['state']['policy'] == policy,
    );
    await remember(remote);
    parent = remote['receipt'];
    sequence++;
    return opened['state'] as Json;
  }

  @override
  Future<void> check() async {
    try {
      requireRotation((await latest())['receipt'] == parent);
    } catch (_) {
      throw const JournalFailure();
    }
  }

  @override
  Future<void> append(Json state) async {
    try {
      final sealed = await vault('seal', {
        'context': [
          ...scope,
          '${sequence + 1}',
          parent,
          state['phase'],
          state['cycle'],
          job['input'],
        ],
        'state': {...state, 'policy': job['rotation']['policy']},
      });
      final response = await connection.request(
        'POST',
        path,
        data: sealed['packet'],
      );
      requireRotation(response['receipt'] == sealed['receipt']);
      await remember(sealed);
      sequence++;
      parent = sealed['receipt'];
    } catch (_) {
      throw const JournalFailure();
    }
  }
}

Future<(bool, int)> rotate(
  List<String> args,
  String password,
  Connection connection,
  String path,
  Json job,
) async {
  final policy = await AgentRotationPolicy.read(args[11]);
  final scope = policy.scope(job['project'], args[6], args[7]);
  requireRotation(
    scope.entries.every((e) => job['rotation'][e.key] == e.value),
  );
  final journal = _AgentJournal(
    args,
    password,
    '$path/rotation',
    connection,
    job,
  );
  final lock = await File('${journal.floor}.lock').open(mode: FileMode.append);
  try {
    await lock.lock();
    final state = await journal.load(scope['policy']);
    final worker = RotationWorker(policy, journal, state, journal.now);
    if (args.first == 'attest') {
      final result = await worker.reconcile();
      if (result['status'] != 'consistent') {
        stdout.writeln(jsonEncode({'status': result['status']}));
        return (false, 30);
      }
      await journal.check();
      final issued = journal.now();
      final expiry = [
        issued + 60,
        int.parse(job['expires']),
        result['schedule']['due'] as int,
      ].reduce((a, b) => a < b ? a : b);
      requireRotation(expiry > issued);
      final body = [
        'consistent',
        args[8],
        job['revision'],
        args[12],
        args[13],
        issued,
        expiry,
      ];
      final signer = await Participant.vault(
        LabRole.member,
        'project',
        Directory(args[1]),
        args[2],
        [password],
      );
      try {
        final proof = await signer.request('incident_sign', {
          'purpose': 'rotation-gate-v1',
          'pin': job['pin'],
          'digest': incidentHash(body),
        });
        stdout.writeln(jsonEncode({'body': body, 'proof': proof}));
      } finally {
        await signer.close();
      }
      return (true, 30);
    }
    if (args.first == 'reconcile') {
      final result = await worker.reconcile();
      stdout.writeln(jsonEncode(result));
      return (result['status'] == 'consistent', 30);
    }
    final result = args.first == 'recover'
        ? await worker.recover()
        : await worker.tick(args.first == 'emergency' ? args[12] : null);
    stdout.writeln(jsonEncode(result));
    final delay = ((result['next_run'] as int) - journal.now()).clamp(1, 30);
    return (result['status'] != 'retry' && result['failures'] == 0, delay);
  } finally {
    await lock.close();
  }
}
