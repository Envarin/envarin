import 'dart:async';
import 'package:envarin_crypto/rotation_manifest.dart';
import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/owner_rotation.dart';
export 'package:envarin_crypto/owner_rotation.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

class RotationPolicy {
  final String project, environment;
  final RotationSchedule defaults;
  final List<Json> secrets;
  RotationPolicy(Json doc)
    : project = doc['project'],
      environment = doc['environment'],
      defaults = RotationSchedule(doc),
      secrets = (doc['secrets'] as List).cast<Json>() {
    requireRotation(
      doc.keys.every(
            {...rotationTiming, 'project', 'environment', 'secrets'}.contains,
          ) &&
          rotationId(project) &&
          rotationId(environment) &&
          secrets.isNotEmpty &&
          secrets.length <= 64,
    );
    final bindings = <String>{}, entries = <String>{};
    for (final item in secrets) {
      requireRotation(
        item.keys.every(
              {
                ...rotationTiming,
                'binding',
                'set',
                'entry',
                'provider',
                'targets',
              }.contains,
            ) &&
            rotationId(item['binding']) &&
            bindings.add(item['binding']) &&
            rotationId(item['set']) &&
            RegExp(r'^[0-9a-f]{32}$').hasMatch(item['entry']) &&
            entries.add("${item['set']}/${item['entry']}"),
      );
      RotationSchedule(item, defaults);
      _command(item['provider']);
      final targets = (item['targets'] as List).cast<Json>();
      final ids = <String>{};
      requireRotation(targets.isNotEmpty && targets.length <= 32);
      var count = 0;
      for (final t in targets) {
        final instances = (t['instances'] as List).cast<String>();
        count += instances.length;
        requireRotation(count <= 128);
        final pin = t['pin'] as String;
        requireRotation(
          t.keys.every(
                {
                  'id',
                  'set',
                  'client',
                  'subject',
                  'pin',
                  'public_key',
                  'instances',
                  'rollout',
                }.contains,
              ) &&
              [t['id'], t['set'], t['subject']].every(rotationId) &&
              ids.add(t['id']) &&
              RegExp(r'^[a-zA-Z0-9._-]{1,100}$').hasMatch(t['client']) &&
              File(t['public_key']).isAbsolute &&
              pin.length == 44 &&
              base64.decode(pin).length == 32 &&
              instances.isNotEmpty &&
              instances.length <= 20 &&
              instances.every(rotationId) &&
              instances.toSet().length == instances.length,
        );
        if (t.containsKey('rollout')) _command(t['rollout']);
      }
    }
  }
}

List<String> _command(dynamic spec) {
  final command = (spec as List).cast<String>();
  requireRotation(
    command.isNotEmpty &&
        File(command.first).isAbsolute &&
        command.length <= 16 &&
        command.every((arg) => arg.isNotEmpty && !arg.contains('\u0000')),
  );
  return command;
}

// Commands come only from the customer's local policy. No shell, inherited
// environment, provider output in logs, or automatic fallback on failure.
Future<Json> rotationAdapter(dynamic spec, Json request) async {
  final command = _command(spec);
  final child = await Process.start(
    command.first,
    command.sublist(1),
    includeParentEnvironment: false,
  );
  Future<Json> exchange() async {
    final bytes = <int>[];
    final output = child.stdout.forEach((chunk) {
      if (bytes.length + chunk.length > 65536) throw const Rejected();
      bytes.addAll(chunk);
    });
    final drains = Future.wait<void>([
      output,
      child.stderr.drain<void>(),
      () async {
        child.stdin.add(utf8.encode(jsonEncode(request)));
        await child.stdin.close();
      }(),
    ], eagerError: true);
    await drains;
    requireRotation(await child.exitCode == 0);
    final reply = jsonDecode(utf8.decode(bytes)) as Json;
    for (final field in ['op', 'binding', 'cycle']) {
      requireRotation(reply[field] == request[field]);
    }
    return reply;
  }

  try {
    return await exchange().timeout(const Duration(seconds: 30));
  } on Object {
    child.kill(ProcessSignal.sigkill);
    throw const Rejected();
  }
}

/// Only this digest and two opaque IDs enter the signed, encrypted job.
/// Executables always come from the operator's own copy.
class AgentRotationPolicy {
  final Json doc;
  final RotationSchedule schedule;
  final List<String> instances;
  AgentRotationPolicy(this.doc)
    : schedule = RotationSchedule(doc),
      instances = (doc['instances'] as List).cast<String>() {
    requireRotation(validRotationManifest(doc));
    _command(doc['provider']);
    _command(doc['rollout']);
  }

  static Future<AgentRotationPolicy> read(String path) async {
    final file = File(path);
    requireRotation(await file.length() <= 32768);
    return AgentRotationPolicy(jsonDecode(await file.readAsString()) as Json);
  }

  Json scope(String project, String set, String environment) {
    requireRotation(
      doc['project'] == project &&
          doc['set'] == set &&
          doc['environment'] == environment,
    );
    return {
      'entry': doc['entry'],
      'binding': doc['binding'],
      'policy': rotationDigest(doc),
    };
  }
}
