import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/connect.dart';
import 'package:envarin_cli/identity.dart' show readLabPassword;
import 'package:envarin_crypto/scenario.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;

const usage =
    '''envarin-agent once|watch DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN validate|refresh
Supply device password and then Keycloak client secret via private stdin.
once returns 0 for validated, 2 for blocked or unconfigured, 1 for unavailable.''';

/// All execution parameters are local. A response can supply authenticated
/// material for this binding, never an action, destination, command or path.
Future<bool> check(List<String> args, String password, String secret) async {
  final [
    _,
    dir,
    label,
    issuer,
    api,
    client,
    set,
    environment,
    id,
    owner,
    mode,
  ] = args;
  final connection = await Workload.login(
    Uri.parse(issuer),
    Uri.parse(api),
    client,
    secret,
  );
  try {
    final path = '/v1/agents/sets/$set/$id';
    final task = await connection.request('GET', path) as Json;
    if (task.length != 3 ||
        !task.containsKey('candidate') ||
        !task.containsKey('job') ||
        !task.containsKey('previous'))
      throw const Rejected();
    final device = await Participant.vault(
      LabRole.member,
      'project',
      Directory(dir),
      label,
      [password],
    );
    final Json outcome;
    try {
      outcome =
          await device.request('config', {
                'operation': {
                  'type': 'agent',
                  'request': {
                    'action': 'run',
                    'set': set,
                    'environment': environment,
                    'id': id,
                    'expected': owner,
                    'mode': mode,
                    'client': client,
                    'grant': newIdentifier(),
                    'job': task['job'],
                    'previous': task['previous'],
                    'candidate': task['candidate'],
                  },
                },
              })
              as Json;
    } finally {
      await device.close();
    }
    if (outcome.containsKey('preview')) {
      final result = await connection.request(
        'POST',
        '$path/preview',
        data: outcome['preview'],
      );
      if (result['receipt'] != outcome['preview_receipt'])
        throw const Rejected();
    } else if (outcome['current'] != true) {
      final result = await connection.request(
        'POST',
        path,
        data: outcome['response'],
      );
      if (result['receipt'] != outcome['receipt']) throw const Rejected();
    }
    stdout.writeln(
      jsonEncode({
        'status': outcome['status'],
        'revision': outcome['revision'],
        'operation': outcome.containsKey('preview')
            ? 'preview'
            : outcome['current'] == true
            ? 'unchanged'
            : mode,
      }),
    );
    return outcome['status'] == 'validated';
  } finally {
    connection.close();
  }
}

Future<void> main(List<String> args) async {
  if (args.length == 1 && args.first == '--help') {
    stdout.writeln(usage);
    return;
  }
  final uuid = RegExp(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$');
  if (args.length != 11 ||
      !['once', 'watch'].contains(args.first) ||
      !['validate', 'refresh'].contains(args.last) ||
      !args.sublist(6, 9).every(uuid.hasMatch)) {
    stderr.writeln(usage);
    exitCode = 64;
    return;
  }
  String credential(String prompt) => stdin.hasTerminal
      ? readLabPassword(prompt)
      : stdin.readLineSync(encoding: utf8)!;
  try {
    final password = credential('Agent device password: ');
    final secret = credential('Agent client secret: ');
    if (password.isEmpty || secret.isEmpty) throw const Rejected();
    final watch = args.first == 'watch';
    var seconds = 30;
    do {
      try {
        final ready = await check(args, password, secret);
        if (!watch) {
          exitCode = ready ? 0 : 2;
          return;
        }
        seconds = 30;
      } catch (_) {
        if (!watch) rethrow;
        stderr.writeln('Agent unavailable. Retrying the current binding.');
        seconds = (seconds * 2).clamp(30, 300);
      }
      await Future<void>.delayed(Duration(seconds: seconds));
    } while (watch);
  } catch (_) {
    stderr.writeln(
      'Agent unavailable. Check the scoped credentials, owner pin and current assignment.',
    );
    exitCode = 1;
  }
}
