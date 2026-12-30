part of 'envarin_agent.dart';

const witnessUsage =
    '''envarin-agent witness-init DIR LABEL ISSUER API CLIENT PROJECT HEIGHT ROOT [OWNER_PIN]
envarin-agent witness-once|witness-watch DIR LABEL ISSUER API CLIENT PROJECT [OWNER_PIN]
envarin-agent audit-package PROJECT PACKAGE OWNER_PIN [WITNESS_PIN]
envarin-agent audit-verify PROJECT ARCHIVE PIN MAX_AGE_SECONDS [PRIOR_ARCHIVE PRIOR_PIN [EXPIRATION_ID]]''';

Future<Json> witness(List<String> args, String password, String? secret) async {
  final dir = Directory(args[1]);
  final project = args[6];
  final pulse = newIdentifier();
  final temp = File('${dir.path}/.feed-$pulse');
  var created = false;
  try {
    final Json head;
    if (secret == null) {
      head = {'height': int.parse(args[7]), 'root': args[8]};
    } else {
      final connection = await Workload.login(
        Uri.parse(args[3]),
        Uri.parse(args[4]),
        args[5],
        secret,
      );
      try {
        final base = '/v1/audit/$project';
        Workload(
          Directory(args[1]),
          args[2],
          password,
        ).protect(connection, base);
        head = await connection.request('POST', '$base/pulse/$pulse') as Json;
        final height = head['height'] as int;
        if (height < 1 || height > 200000) throw const Rejected();
        await temp.create(exclusive: true);
        created = true;
        final writer = temp.openWrite();
        try {
          var offset = 0;
          var size = 0;
          while (offset < height) {
            final page =
                await connection.request('GET', '$base/events/$offset/$height')
                    as Json;
            final events = page['events'] as List;
            if (events.isEmpty ||
                events.length > 128 ||
                events.length + offset > height)
              throw const Rejected();
            for (final row in events) {
              final line = jsonEncode(row);
              size += line.length + 1;
              if (line.length > 16384 || size > 64 * 1024 * 1024)
                throw const Rejected();
              writer.writeln(line);
            }
            await writer.flush();
            offset += events.length;
          }
        } finally {
          await writer.close();
        }
      } finally {
        connection.close();
      }
    }
    final peer = await Participant.vault(
      LabRole.member,
      'project',
      dir,
      args[2],
      [password],
    );
    try {
      return await peer
              .request(secret == null ? 'witness_init' : 'witness_scan', {
                'issuer': args[3],
                'api': args[4],
                'client': args[5],
                'project': project,
                'head': head,
                if (args.length == (secret == null ? 10 : 8))
                  'authority': args.last,
                if (secret != null) 'pulse': pulse,
              })
          as Json;
    } finally {
      await peer.close();
    }
  } finally {
    if (created) await temp.delete();
  }
}

Future<void> witnessCommand(List<String> args) async {
  final package = args.first == 'audit-package';
  if (package || args.first == 'audit-verify') {
    if (!(package ? [4, 5] : [5, 7, 8]).contains(args.length)) {
      stderr.writeln(witnessUsage);
      exitCode = 64;
      return;
    }
    final device = Platform.environment['ENVARIN_POC_DEVICE'];
    if (device == null || !File(device).isAbsolute) throw const Rejected();
    final result = await Process.run(
      device,
      args,
      includeParentEnvironment: false,
    );
    stdout.write(result.stdout);
    exitCode = result.exitCode;
    return;
  }
  final init = args.first == 'witness-init',
      watch = args.first == 'witness-watch';
  if ((!init && !watch && args.first != 'witness-once') ||
      !(init ? [9, 10] : [7, 8]).contains(args.length) ||
      !RegExp(
        r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$',
      ).hasMatch(args[6])) {
    stderr.writeln(witnessUsage);
    exitCode = 64;
    return;
  }
  String read(String prompt) => stdin.hasTerminal
      ? readLabPassword(prompt)
      : stdin.readLineSync(encoding: utf8)!;
  final plain = MachineProtection.path == null
      ? read('Witness device password: ')
      : null;
  final secret = init ? null : Workload.serviceSecret(read);
  do {
    try {
      final result = await witness(
        args,
        await MachineProtection.unlock(args, 'witness', () => plain!),
        secret,
      );
      stdout.writeln(jsonEncode(result));
    } on Rejected {
      stderr.writeln(
        'Audit evidence rejected. Check local trust, archived history and the current stream.',
      );
      if (!watch) exitCode = 2;
    } catch (_) {
      stderr.writeln('Audit witness unavailable. Check access and storage.');
      if (!watch) exitCode = 1;
    }
    if (watch) {
      await Future<void>.delayed(
        Duration(seconds: Attestation.configured ? 15 : 60),
      );
    }
  } while (watch);
}
