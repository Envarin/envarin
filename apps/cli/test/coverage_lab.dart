// Disposable PKCE lab only. Import the encrypted device without its root.
import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/connect.dart';

Future<void> main(List<String> args) async {
  final session = await Connection.login(
    Uri.parse(args[0]),
    Uri.parse(args[1]),
    browser: (uri) async => stdout.writeln(uri),
  );
  final dir = await Directory.systemTemp.createTemp('envarin-coverage-');
  try {
    final data = jsonDecode(stdin.readLineSync()!);
    final device = data['bundle'];
    final label = device['label'] as String;
    if (label != 'flutter') throw StateError('Unexpected label');
    for (final entry in {
      'devices.json': device['directory'],
      'device-$label.vault': device['device'],
    }.entries) {
      final file = File('${dir.path}/${entry.key}');
      await file.create(exclusive: true);
      if ((await Process.run('chmod', ['600', file.path])).exitCode != 0)
        throw StateError('Permissions');
      await file.writeAsString(jsonEncode(entry.value));
    }
    final member = data['membership'] as String;
    final password = data['password'] as String;
    final project = data['project'] as String;
    final proof = await session.prove(member, dir, label, password);
    final admin = Administration(session)
      ..bind(await session.select(member, proof), dir, label);
    String prompt(String label) =>
        label == 'Set title: ' ? 'Secondary' : password;
    if (data['nonce'] == null) {
      final created = await admin.run(['set-new', project], prompt);
      await admin.run(['rekey', created['set'], '1'], prompt);
      await admin.run(['recovery-schedule', project, '7'], prompt);
    } else {
      final pending = await admin.run(['recovery-pending'], prompt) as List;
      if (!pending.any((r) => r['nonce'] == data['nonce']))
        throw StateError('Missing request');
      await admin.run([
        'recovery-approve',
        project,
        data['nonce'],
        'exercise',
        data['owner'],
      ], prompt);
    }
  } finally {
    session.close();
    await dir.delete(recursive: true);
  }
}
