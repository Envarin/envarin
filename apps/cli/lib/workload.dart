part of 'connect.dart';

/// The vault is a standalone keypair, never the owner's membership vault.
/// Only the Keycloak service account authenticates to the HTTP API.
class Workload {
  final Directory directory;
  final String label;
  final String _password;
  Workload(this.directory, this.label, this._password);

  Future<Json> _operation(String action, Json data) async {
    final peer = await Participant.vault(
      LabRole.member,
      'project',
      directory,
      label,
      [_password],
    );
    try {
      return await peer.request('config', {
            'operation': {
              'type': 'deploy',
              'request': {'action': action, ...data},
            },
          })
          as Json;
    } finally {
      await peer.close();
    }
  }

  Future<String> publicKey(String path) async {
    final key = await _operation('key', {});
    await savePrivate(path, jsonEncode(key['contact']));
    return key['pin'];
  }

  static String? get projection =>
      Platform.environment['ENVARIN_KUBERNETES_TOKEN_FILE'];

  static String serviceSecret(String Function(String) prompt) {
    if (projection != null) return '';
    if (MachineProtection.path != null) throw const Rejected();
    return prompt('Keycloak client secret: ');
  }

  static Future<Connection> login(
    Uri issuer,
    Uri api,
    String client,
    String secret, {
    String? assertion,
  }) async {
    _trusted(issuer);
    _trusted(api);
    if (api.path.isNotEmpty && api.path != '/') throw const Rejected();
    final file = projection;
    if (file != null) {
      if (assertion != null || secret.isNotEmpty) throw const Rejected();
      assertion = await projectedToken(file);
    }
    if ((assertion == null) == secret.isEmpty) throw const Rejected();
    final http = HttpClient()..findProxy = (_) => 'DIRECT';
    try {
      final request = await http.postUrl(
        Uri.parse('$issuer/protocol/openid-connect/token'),
      );
      request.followRedirects = false;
      request.headers.contentType = ContentType(
        'application',
        'x-www-form-urlencoded',
      );
      request.write(
        Uri(
          queryParameters: {
            'client_id': client,
            if (assertion == null)
              'client_secret': secret
            else ...{
              'client_assertion_type':
                  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
              'client_assertion': assertionToken(assertion),
            },
            'grant_type': 'client_credentials',
          },
        ).query,
      );
      final response = await request.close().timeout(
        const Duration(seconds: 15),
      );
      final body = await utf8.decoder.bind(response).join();
      if (response.statusCode != 200) throw const Rejected();
      return Connection._(
        api,
        http,
        jsonDecode(body)['access_token'] as String,
      );
    } catch (_) {
      http.close(force: true);
      rethrow;
    }
  }

  /// Fetches a signed snapshot. Child output is drained locally to avoid
  /// copying application diagnostics or secrets into a pipeline log.
  Future<String> perform(
    Connection session,
    String id,
    String receipt,
    String instance,
    String action, {
    List<String> command = const [],
    String? leaseFile,
    String? bundle,
    Future<Connection> Function()? refresh,
  }) async {
    final base = '/v1/releases/$id';
    Json? packet;
    if (bundle != null) {
      final file = File(bundle);
      const limit = 128 * 1024;
      if (await FileSystemEntity.type(bundle) != FileSystemEntityType.file ||
          await file.length() > limit)
        throw const Rejected();
      final raw = await file
          .openRead(0, limit + 1)
          .transform(utf8.decoder)
          .join();
      if (utf8.encode(raw).length > limit) throw const Rejected();
      packet = jsonDecode(raw) as Json;
      if (packet['context'][9] != id) throw const Rejected();
    }
    final material =
        await session.request(
              'GET',
              packet == null ? base : '$base/contacts',
              ticket: await ticket(session, id, receipt, 'fetch'),
            )
            as Json;
    if (packet != null && material['receipt'] != receipt)
      throw const Rejected();
    final release = packet == null
        ? material
        : <String, dynamic>{
            'packet': packet,
            'owner': material['owner'],
            'workload': material['workload'],
          };
    if (release['packet']['context'][9] != id) throw const Rejected();
    final evidence = {'release': release, 'receipt': receipt};
    final snapshot = await _operation('fetch', evidence);
    final values = (snapshot['values'] as Map).cast<String, String>();
    if (action == 'fetch') return 'retrieved';
    final check = action == 'check';
    final leased = action == 'run-leased';
    if (leased != values.containsKey(LeaseProfile.marker))
      throw const Rejected();
    if (leased && (leaseFile == null || refresh == null))
      throw const Rejected();
    if (!check &&
        ((!leased && action != 'run') ||
            command.isEmpty ||
            !File(command.first).isAbsolute))
      throw const Rejected();
    final mode = check ? 'environment' : 'exit';
    var challenge = await session.request(
      'POST',
      '$base/challenges/$instance/$mode',
      ticket: await ticket(session, id, receipt, 'challenge'),
    );
    Future<void> renew() async {
      if (refresh == null) throw const Rejected();
      session = await refresh();
      challenge = await session.request(
        'POST',
        '$base/challenges/$instance/$mode',
        ticket: await ticket(session, id, receipt, 'challenge'),
      );
    }

    final bool success;
    bool? leaseRenewed;
    if (leased) {
      final childValues = Map<String, String>.of(values);
      final lease = await DatabaseLease.open(
        leaseFile!,
        childValues.remove(LeaseProfile.marker),
      );
      success = await lease.supervise(command, childValues, renew);
      // supervise only returns after both cleanup calls have succeeded.
      leaseRenewed = lease.renewedDatabase;
    } else if (check) {
      final host = Platform.environment;
      var matches = true;
      for (final entry in values.entries) {
        if (!host.containsKey(entry.key) || host[entry.key] != entry.value)
          matches = false;
      }
      success = matches;
    } else {
      final child = await Process.start(
        command.first,
        command.sublist(1),
        environment: values,
        includeParentEnvironment: false,
      );
      final drains = Future.wait([
        child.stdout.drain<void>(),
        child.stderr.drain<void>(),
      ]);
      try {
        await child.stdin.close();
        final status = Attestation.configured
            ? await ProcessWatch(child.exitCode).supervise(renew)
            : await child.exitCode;
        success = status == 0;
      } catch (_) {
        child.kill(ProcessSignal.sigkill);
        rethrow;
      }
      await drains;
    }
    final report = await _operation('report', {
      ...evidence,
      'instance': instance,
      'mode': mode,
      'challenge': challenge['nonce'],
      'observed': (DateTime.now().millisecondsSinceEpoch ~/ 1000).toString(),
      'success': success,
      if (leaseRenewed != null) 'lease_renewed': leaseRenewed,
    });
    await session.request(
      'POST',
      '$base/reports',
      data: report,
      ticket: await ticket(session, id, receipt, 'report'),
    );
    return check
        ? (success ? 'match' : 'mismatch')
        : (success ? 'succeeded' : 'failed');
  }
}

Future<void> workloadCommand(List<String> args) async {
  if (args.length == 1 && args.first == '--help') {
    stdout.writeln(
      'workload provision DIR LABEL (requires ENVARIN_DEVICE_PROFILE)\nworkload key DIR LABEL PUBLIC_FILE\nworkload fetch|check|run DIR LABEL ISSUER API CLIENT RELEASE RECEIPT INSTANCE [--bundle FILE] [-- /absolute/program args...]\nworkload run-leased DIR LABEL ISSUER API CLIENT RELEASE RECEIPT INSTANCE PROFILE -- /absolute/program args...\nProtected workloads use ENVARIN_DEVICE_PROFILE with ENVARIN_KUBERNETES_TOKEN_FILE and no stdin. Legacy mode reads the device password and then the client secret. Omit the client secret for key or projected tokens.',
    );
    return;
  }
  try {
    if (args case ['provision', final directory, final label]) {
      stdout.writeln(await MachineProtection.provision(directory, label));
      return;
    }
    if (args.length < 4) throw const Rejected();
    String credential(String prompt) => stdin.hasTerminal
        ? readLabPassword(prompt)
        : stdin.readLineSync(encoding: utf8)!;
    final worker = Workload(
      Directory(args[1]),
      args[2],
      await MachineProtection.unlock(
        args,
        'workload',
        () => credential('Device password: '),
      ),
    );
    if (args.first == 'key' && args.length == 4) {
      stdout.writeln(await worker.publicKey(args[3]));
      return;
    }
    String? bundle;
    if (args.length >= 11 &&
        args[9] == '--bundle' &&
        ['fetch', 'run', 'check'].contains(args.first)) {
      bundle = args[10];
      args = [...args.take(9), ...args.skip(11)];
    }
    if (!((args.length == 9 && ['fetch', 'check'].contains(args.first)) ||
        (args.length >= 11 && args.first == 'run' && args[9] == '--') ||
        (args.length >= 12 && args.first == 'run-leased' && args[10] == '--')))
      throw const Rejected();
    final secret = Workload.serviceSecret(credential);
    Future<Connection> login() =>
        Workload.login(Uri.parse(args[3]), Uri.parse(args[4]), args[5], secret);
    var session = await login();
    final leased = args.first == 'run-leased';
    try {
      final result = await worker.perform(
        session,
        args[6],
        args[7],
        args[8],
        args.first,
        command: args.skip(leased ? 11 : 10).toList(),
        leaseFile: leased ? args[9] : null,
        bundle: bundle,
        refresh: () async {
          session.close();
          return session = await login();
        },
      );
      stdout.writeln(result);
      if (result == 'mismatch' || result == 'failed') exitCode = 2;
    } finally {
      session.close();
    }
  } catch (_) {
    stderr.writeln(
      'Workload operation unavailable. Check the release, credentials, command and report status.',
    );
    exitCode = 1;
  }
}
