import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/scenario.dart';

const _help = '''
Synthetic identities only. Use fresh lab passwords of at least 16 bytes.
Usage: identity <operation> <role> <directory> [device-label]
  init     Create a relationship in a new directory
  add      Register a new device with a separate unlock password
  list     Verify the signed directory and show device fingerprints
  check    Unlock an active device and verify its registered keys
  revoke   Revoke a device locally and retain its history
Roles: owner, writer, approver, deployment, recovery, member
Use a device label for add, check and revoke. Temporary sessions cannot persist.
''';

String readLabPassword(String prompt, {bool confirm = false}) {
  String input(String title) {
    if (!stdin.hasTerminal) throw StateError('Interactive terminal required');
    final old = stdin.echoMode;
    try {
      stdin.echoMode = false;
      stderr.write(title);
      return stdin.readLineSync(encoding: utf8) ??
          (throw StateError('Input cancelled'));
    } finally {
      stdin.echoMode = old;
      stderr.writeln();
    }
  }

  final text = input(prompt);
  if (confirm && text != input('Repeat password: '))
    throw StateError('Mismatch');
  return text;
}

Future<void> manageIdentity(List<String> args) async {
  if (args.isEmpty || args.first == '--help') {
    stdout.write(_help);
    return;
  }
  final action = args.first;
  final labeled = ['add', 'check', 'revoke'].contains(action);
  if ((!labeled && !['init', 'list'].contains(action)) ||
      args.length != (labeled ? 4 : 3) ||
      !LabRole.values.any((r) => r.name == args[1] && r != LabRole.developer)) {
    stderr.write(_help);
    exitCode = 64;
    return;
  }
  try {
    final role = LabRole.values.byName(args[1]);
    final secrets = [
      readLabPassword(
        action == 'check' ? 'Device password: ' : 'Relationship password: ',
        confirm: action == 'init',
      ),
      if (action == 'add')
        readLabPassword('New device password: ', confirm: true),
    ];
    final peer = await Participant.vault(
      role,
      action,
      Directory(args[2]),
      labeled ? args.last : 'root',
      secrets,
    );
    try {
      final report = await peer.request('info');
      stdout.writeln(const JsonEncoder.withIndent('  ').convert(report));
    } finally {
      await peer.close();
    }
  } on Object {
    stderr.writeln(
      'Identity operation rejected. Check the directory, permissions, role, device status and passwords. Use separate lab passwords of 16–1024 bytes.',
    );
    exitCode = 1;
  }
}
