part of 'envarin_agent.dart';

const incidentUsage =
    '''envarin-agent incident-init|incident-once|incident-watch CONFIG VAULT LABEL
envarin-agent incident-list|incident-history|incident-verify CONFIG [PRIOR_CHECKPOINT]
envarin-agent incident-ack|incident-resolve CONFIG INCIDENT PIN VAULT LABEL
envarin-agent incident-remediate CONFIG INCIDENT PIN VAULT LABEL EVIDENCE_UUID''';

Future<String> _read(File file, [int limit = 1024 * 1024]) async {
  requireIncident(
    await FileSystemEntity.type(file.path, followLinks: false) ==
            FileSystemEntityType.file &&
        await file.length() <= limit,
  );
  final data = await file
      .openRead(0, limit + 1)
      .fold<List<int>>([], (bytes, next) => bytes..addAll(next));
  requireIncident(data.isNotEmpty && data.length <= limit);
  return utf8.decode(data);
}

Future<Json> _sign(List<String> credentials, Json body) async {
  final signer = await Participant.vault(
    LabRole.member,
    'project',
    Directory(credentials[0]),
    credentials[1],
    [credentials[2]],
  );
  try {
    return await signer.request('incident_sign', {
          'pin': body['actor'],
          'purpose': 'record',
          'digest': incidentHash(body),
        })
        as Json;
  } finally {
    await signer.close();
  }
}

Future<void> _verify(
  Participant verifier,
  String purpose,
  String pin,
  Json packet,
) async {
  requireIncident(
    packet.length == 2 &&
        await verifier.request('verify', {
              'purpose': purpose,
              'pin': pin,
              'digest': incidentHash(packet['body'] as Json),
              'proof': packet['proof'],
            }) ==
            true,
  );
}

Future<void> _send(Json route, Json message) async {
  final encoded = jsonEncode(message);
  if (route.containsKey('directory')) {
    final file = File("${route['directory']}/${message['id']}.json");
    if (await file.exists()) {
      requireIncident(await _read(file) == encoded);
    } else {
      await savePrivate(file.path, encoded);
    }
    return;
  }
  final token = (await _read(File(route['token_file']), 4096)).trim();
  await postNotification(Uri.parse(route['url']), token, message);
}

class _Journal {
  final Json config;
  final Directory dir;
  final File checkpoint;
  final IncidentPolicy policy;
  final IncidentState state;
  final Participant verifier;
  final List<String>? credentials;
  _Journal(this.config, this.policy, this.verifier, this.credentials)
    : state = IncidentState(policy),
      dir = Directory(config['journal']),
      checkpoint = File(config['checkpoint']) {
    requireIncident(
      dir.isAbsolute &&
          checkpoint.isAbsolute &&
          File(config['feed']).isAbsolute &&
          config.keys.every(
            {
              'journal',
              'checkpoint',
              'feed',
              'monitor',
              'source',
              'responders',
              'ack_seconds',
              'remedy_seconds',
              'max_age_seconds',
              'thresholds',
              'independent_review',
              'primary',
              'escalation',
              'poll_seconds',
            }.contains,
          ),
    );
    for (final name in ['primary', 'escalation']) {
      final route = config[name] as Json;
      if (route.containsKey('directory')) {
        requireIncident(
          route.length == 1 && Directory(route['directory']).isAbsolute,
        );
      } else {
        requireIncident(
          route.length == 2 && File(route['token_file']).isAbsolute,
        );
        validateEndpoint(Uri.parse(route['url']));
      }
    }
  }

  File _entry(int number) =>
      File('${dir.path}/${number.toString().padLeft(12, "0")}.event');

  Future<void> load(bool init, String? prior) async {
    final files = await dir
        .list(followLinks: false)
        .where((f) => f.path.endsWith('.event'))
        .length;
    if (init) {
      requireIncident(files == 0 && !await checkpoint.exists());
      return;
    }
    requireIncident(files > 0);
    final trusted = await _read(checkpoint, 128);
    bool anchored = false, matched = prior == null;
    for (int i = 1; i <= files; i++) {
      final raw = await _read(_entry(i));
      final packet = jsonDecode(raw) as Json;
      requireIncident(jsonEncode(packet) == raw);
      final body = packet['body'] as Json;
      await _verify(verifier, 'record', body['actor'], packet);
      if (body['action'] == 'sample' && !policy.backup) {
        final source = await observation(body['source']);
        requireIncident(
          source['observed_at'] == body['observed_at'] &&
              incidentHash(findings(source, false)) ==
                  incidentHash(body['findings']),
        );
      }
      state.apply(body);
      if (state.checkpoint == trusted) anchored = true;
      if (state.checkpoint == prior) matched = true;
    }
    // A crash between publishing a signed entry and updating the checkpoint
    // can leave a valid longer chain. A shorter or divergent chain is refused.
    requireIncident(anchored && matched);
  }

  Future<void> append(
    String action,
    int now,
    Json details, {
    String? actor,
  }) async {
    final body = <String, dynamic>{
      'binding': policy.binding,
      'parent': state.root,
      'sequence': state.height + 1,
      'time': now,
      'action': action,
      'actor': actor ?? policy.monitor,
      ...details,
    };
    state.apply(body);
    final packet = {'body': body, 'proof': await _sign(credentials!, body)};
    await _verify(verifier, 'record', body['actor'], packet);
    await savePrivate(_entry(state.height).path, jsonEncode(packet));
    final temp = File('${checkpoint.path}.${newIdentifier()}');
    await savePrivate(temp.path, state.checkpoint);
    await temp.rename(checkpoint.path);
  }

  Future<Json> observation(Json record) async {
    final Json data;
    if (policy.backup) {
      data = record;
      requireIncident(
        data['profile'] == 'envarin.poc/backup-observation-v1' &&
            data['deployment'] == policy.source['deployment'],
      );
    } else {
      await _verify(verifier, 'observation', policy.source['owner'], record);
      data = record['body'] as Json;
      requireIncident(
        data['profile'] == 'envarin.poc/incident-observation-v1' &&
            data['project'] == policy.source['project'] &&
            data['environment'] == policy.source['environment'],
      );
    }
    requireIncident(data.length == (policy.backup ? 7 : 8));
    return data;
  }

  Future<Json?> sample(int now) async {
    final record = jsonDecode(await _read(File(config['feed']))) as Json;
    final data = await observation(record);
    final stamp = data['observed_at'] as int;
    requireIncident(
      stamp >= state.observed && stamp <= now && now - stamp <= policy.maxAge,
    );
    final codes = findings(data, policy.backup);
    if (stamp == state.observed) {
      requireIncident(incidentHash(codes) == state.sampleHash && !state.gap);
      return null;
    }
    return {
      'observed_at': stamp,
      'findings': codes,
      if (!policy.backup) 'source': record,
    };
  }

  Future<bool> poll(int now) async {
    requireIncident(now >= state.lastAt);
    final before = state.height;
    Json? data;
    var gap = false;
    try {
      data = await sample(now);
    } catch (_) {
      gap = true;
    }
    if (gap && !state.gap) {
      await append('gap', now, {});
    } else if (data != null) {
      await append('sample', now, data);
    } else if (state.due(now)) {
      await append('tick', now, {});
    }
    // Queue creation is durable before dispatch. A crash before bookkeeping
    // can repeat the same idempotency key, never create a second incident.
    if (state.height == before &&
        state.outbox.values.any((j) => j['next'] <= now)) {
      // Authenticate the monitor even when retrying a previous batch.
      await append('tick', now, {});
    }
    final results = <String, dynamic>{};
    for (final job
        in state.outbox.entries.where((e) => e.value['next'] <= now).take(32)) {
      try {
        await _send(config[job.value['destination']], job.value['message']);
        results[job.key] = true;
      } catch (_) {
        results[job.key] = false;
      }
    }
    if (results.isNotEmpty) await append('delivery', now, {'results': results});
    return !gap && state.outbox.isEmpty;
  }
}

Future<void> incidentCommand(List<String> args) async {
  final action = args.first.substring('incident-'.length);
  final readOnly = ['list', 'history', 'verify'].contains(action);
  final responder = ['ack', 'remediate', 'resolve'].contains(action);
  final watch = action == 'watch';
  requireIncident(
    readOnly
        ? [2, 3].contains(args.length)
        : responder
        ? args.length == (action == 'remediate' ? 7 : 6)
        : ['init', 'once', 'watch'].contains(action) && args.length == 4,
  );
  final config = jsonDecode(await _read(File(args[1]), 65536)) as Json;
  final policy = IncidentPolicy(config);
  final interval = (config['poll_seconds'] ?? 30) as int;
  requireIncident(interval > 0 && interval <= policy.maxAge);
  final credentials = readOnly
      ? null
      : <String>[
          args[responder ? 4 : 2],
          args[responder ? 5 : 3],
          stdin.hasTerminal
              ? readLabPassword('Device password: ')
              : stdin.readLineSync()!,
        ];
  do {
    final verifier = await Participant.incidentVerifier();
    try {
      final journal = _Journal(config, policy, verifier, credentials);
      final lock = await File(
        '${journal.dir.path}/.lock',
      ).open(mode: FileMode.append);
      try {
        await lock.lock(FileLock.blockingExclusive);
        await journal.load(
          action == 'init',
          readOnly && args.length == 3 ? args[2] : null,
        );
        final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        final state = journal.state;
        if (action == 'init') {
          await journal.append('init', now, {'journal': newIdentifier()});
        } else if (responder) {
          if (action == 'resolve')
            requireIncident(await journal.sample(now) == null);
          await journal.append(action, now, {
            'incident': args[2],
            if (action == 'remediate') 'evidence': args[6],
          }, actor: args[3]);
        } else if (!readOnly) {
          if (!await journal.poll(now) && !watch) exitCode = 2;
        }
        stdout.writeln(
          jsonEncode({
            'checkpoint': state.checkpoint,
            'active': state.active.length,
            'pending': state.outbox.length,
            'monitor_gap': state.gap,
            'observed_at': state.observed,
            if (action == 'list') 'incidents': state.cases.values.toList(),
            if (action == 'history') 'history': state.history,
          }),
        );
      } finally {
        await lock.close();
      }
    } finally {
      await verifier.close();
    }
    if (watch) await Future<void>.delayed(Duration(seconds: interval));
  } while (watch);
}
