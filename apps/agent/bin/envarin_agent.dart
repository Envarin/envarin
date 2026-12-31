import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/connect.dart';
import 'package:envarin_cli/exports.dart' show savePrivate;
import 'package:envarin_agent/incidents.dart';
import 'package:envarin_agent/rotation.dart';
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_agent/notification.dart';
import 'package:envarin_cli/identity.dart' show readLabPassword;
import 'package:envarin_crypto/scenario.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;

part 'witness.dart';
part 'rotation_commands.dart';
part 'incident_commands.dart';

const usage =
    '''envarin-agent init DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN validate|refresh|redistribute|rotate REV ANCHOR MIN_APPROVALS MIN_INTERNAL [OWNER_ORG] [--witness|--recovery-witness ARCHIVE PIN MAX_AGE_SECONDS]
envarin-agent once|watch DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN validate|refresh|redistribute
envarin-agent once|watch|reconcile|recover DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN rotate POLICY_FILE
envarin-agent attest DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN rotate POLICY_FILE BUILD_SHA RUN_ID-ATTEMPT
envarin-agent emergency DIR LABEL ISSUER API CLIENT SET ENV BINDING OWNER_PIN rotate POLICY_FILE INCIDENT_UUID
Supply device password via private stdin unless ENVARIN_DEVICE_PROFILE is set. For all commands except init supply the Keycloak client secret next unless ENVARIN_KUBERNETES_TOKEN_FILE is set.
Exit codes are 0 for success or waiting, 2 for blocked, unconfigured or retry pending, and 1 for unavailable.
$witnessUsage
$incidentUsage''';

Future<Json> local(
  List<String> args,
  String password, {
  Json? task,
  bool history = false,
}) async {
  final device = await Participant.vault(
    LabRole.member,
    'project',
    Directory(args[1]),
    args[2],
    [password],
  );
  try {
    return await device.request(task == null ? 'agent_init' : 'agent_check', {
          'assignment': {
            'issuer': args[3],
            'api': args[4],
            'client': args[5],
            'set': args[6],
            'environment': args[7],
            'id': args[8],
            'expected': args[9],
            'mode': args[10],
          },
          if (task == null) ...{
            'revision': int.parse(args[11]),
            'head': args[12],
            'floor': [int.parse(args[13]), int.parse(args[14])],
            if ([16, 20].contains(args.length)) 'organization': args[15],
            if (args.length >= 19)
              'witness': {
                'archive': File(args[args.length - 3]).absolute.path,
                'pin': args[args.length - 2],
                'max_age': int.parse(args.last),
                if (args[args.length - 4] == '--recovery-witness')
                  'require_recovery': true,
              },
          } else ...{
            'history': history,
            'task': task,
          },
        })
        as Json;
  } finally {
    await device.close();
  }
}

/// Operations and destinations come from the local invocation. An untrusted
/// response can only provide evidence for this binding.
Future<(bool, int)> check(
  List<String> args,
  String password,
  String secret,
) async {
  final mode = args[10];
  final connection = await Workload.login(
    Uri.parse(args[3]),
    Uri.parse(args[4]),
    args[5],
    secret,
  );
  try {
    final path = '/v1/agents/sets/${args[6]}/${args[8]}';
    Workload(Directory(args[1]), args[2], password).protect(connection, path);
    final task = await connection.request('GET', path) as Json;
    if (task.length != 4 ||
        !task.containsKey('candidate') ||
        !task.containsKey('job') ||
        !task.containsKey('authorization') ||
        !task.containsKey('previous'))
      throw const Rejected();
    var outcome = await local(args, password, task: task);
    // Catch up in bounded groups. Only the live head can produce a grant.
    for (var count = 0; outcome.containsKey('missing'); count++) {
      if (count >= 32) throw const Rejected();
      final rev = outcome['missing'] as int;
      final evidence =
          await connection.request('GET', '$path/history/$rev') as Json;
      final progress = await local(
        args,
        password,
        task: evidence,
        history: true,
      );
      if (progress['advanced'] != rev) throw const Rejected();
      outcome = await local(args, password, task: task);
    }
    // Reporting liveness is independent of CI, rotation and grant delivery.
    // A telemetry interruption must not stop scheduled work.
    try {
      final ack = await connection.request(
        'POST',
        '$path/heartbeat',
        data: outcome.remove('heartbeat'),
      );
      if (ack['receipt'] != outcome.remove('heartbeat_digest'))
        throw const Rejected();
    } catch (_) {
      stderr.writeln('Agent check-in unavailable. Continuing assigned work.');
    }
    if (mode == 'redistribute') {
      final queue =
          await connection.request('GET', '$path/redistribution') as List;
      var refreshed = 0, review = 0, failed = 0;
      for (final parent in queue.toSet()) {
        if (parent is! String ||
            !RegExp(
              r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$',
            ).hasMatch(parent))
          throw const Rejected();
        try {
          final route = '$path/redistribution/$parent';
          final request = await connection.request('GET', route) as Json;
          if (request.remove('input') != outcome['input'] ||
              request['parent'] != parent)
            throw const Rejected();
          final result = await local(
            args,
            password,
            task: {...task, 'delivery': request},
          );
          if (result['delivery'] is! Json || result['digest'] is! String)
            throw const Rejected();
          final ack = await connection.request(
            'POST',
            route,
            data: result['delivery'],
          );
          if (ack['receipt'] != result['digest']) throw const Rejected();
          refreshed++;
          if (result['review'] == true) review++;
        } catch (_) {
          // A concurrent withdrawal or policy change only blocks this grant.
          failed++;
        }
      }
      stdout.writeln(
        jsonEncode({
          'operation': 'redistribute',
          'revision': outcome['revision'],
          'refreshed': refreshed,
          'review': review,
          'failed': failed,
        }),
      );
      return (failed == 0 && review == 0, 30);
    }
    if (mode == 'rotate')
      return await rotate(args, password, connection, path, outcome);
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
    return (outcome['status'] == 'validated', 30);
  } finally {
    connection.close();
  }
}

Future<void> main(List<String> args) async {
  if (args.length == 1 && args.first == '--help') {
    stdout.writeln(usage);
    return;
  }
  if (args.isNotEmpty && args.first.startsWith('incident-')) {
    try {
      await incidentCommand(args);
    } catch (_) {
      stderr.writeln(
        'Incident command rejected. Check policy, device, observation and journal integrity.',
      );
      exitCode = 1;
    }
    return;
  }
  if (args.isNotEmpty &&
      (args.first.startsWith('witness-') ||
          args.first == 'audit-verify' ||
          args.first == 'audit-package')) {
    try {
      await witnessCommand(args);
    } catch (_) {
      stderr.writeln('Audit command unavailable.');
      exitCode = 1;
    }
    return;
  }
  final uuid = RegExp(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$');
  final init = args.isNotEmpty && args.first == 'init';
  final rotation = args.length > 10 && args[10] == 'rotate';
  final emergency = args.isNotEmpty && args.first == 'emergency';
  final attest = args.isNotEmpty && args.first == 'attest';
  if ((init
          ? ![15, 16, 19, 20].contains(args.length)
          : args.length !=
                (rotation
                    ? (attest
                          ? 14
                          : emergency
                          ? 13
                          : 12)
                    : 11)) ||
      (attest &&
          (!rotation ||
              !RegExp(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$').hasMatch(args[12]) ||
              !RegExp(
                r'^[1-9][0-9]{0,19}-[1-9][0-9]{0,9}$',
              ).hasMatch(args[13]))) ||
      (emergency && (!rotation || !uuid.hasMatch(args.last))) ||
      ([16, 20].contains(args.length) && !uuid.hasMatch(args[15])) ||
      (args.length >= 19 &&
          !{
            '--witness',
            '--recovery-witness',
          }.contains(args[args.length - 4])) ||
      ![
        'init',
        'once',
        'watch',
        if (rotation) ...['emergency', 'reconcile', 'recover', 'attest'],
      ].contains(args.first) ||
      !['validate', 'refresh', 'rotate', 'redistribute'].contains(args[10]) ||
      !args.sublist(6, 9).every(uuid.hasMatch)) {
    stderr.writeln(usage);
    exitCode = 64;
    return;
  }
  String credential(String prompt) => stdin.hasTerminal
      ? readLabPassword(prompt)
      : stdin.readLineSync(encoding: utf8)!;
  try {
    final plain = MachineProtection.path == null
        ? credential('Agent device password: ')
        : null;
    Future<String> unlock() =>
        MachineProtection.unlock(args, 'agent', () => plain!);
    if (init) {
      stdout.writeln(jsonEncode(await local(args, await unlock())));
      return;
    }
    final secret = Workload.serviceSecret(credential);
    if (plain?.isEmpty == true ||
        (secret.isEmpty && Workload.projection == null))
      throw const Rejected();
    final watch = args.first == 'watch';
    var seconds = 30;
    do {
      try {
        final (ready, delay) = await check(args, await unlock(), secret);
        if (!watch) {
          exitCode = ready ? 0 : 2;
          return;
        }
        seconds = Attestation.configured ? delay.clamp(1, 15) : delay;
      } catch (_) {
        if (!watch) rethrow;
        stderr.writeln('Agent unavailable. Retrying the current binding.');
        seconds = (seconds * 2).clamp(30, 300);
      }
      await Future<void>.delayed(Duration(seconds: seconds));
    } while (watch);
  } catch (_) {
    stderr.writeln(
      'Agent unavailable. Check the checkpoint, approval evidence, credentials and current assignment.',
    );
    exitCode = 1;
  }
}
