import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void requireRotation(bool condition) {
  if (!condition) throw const Rejected();
}

bool rotationId(Object? value) =>
    value is String &&
    RegExp(r'^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$').hasMatch(value);

const _timing = {'max_age_seconds', 'renew_before_seconds', 'grace_seconds'};

class RotationSchedule {
  final int age, lead, grace;
  RotationSchedule(Json data, [RotationSchedule? parent])
    : age = data['max_age_seconds'] ?? parent?.age,
      lead = data['renew_before_seconds'] ?? parent?.lead ?? 0,
      grace = data['grace_seconds'] ?? parent?.grace ?? 0 {
    requireRotation(
      age > 0 &&
          age <= 315360000 &&
          lead >= 0 &&
          lead < age &&
          grace >= 0 &&
          grace <= 315360000,
    );
    if (parent != null) {
      requireRotation(
        age <= parent.age && lead >= parent.lead && grace <= parent.grace,
      );
    }
  }

  Json timing(int now, int activated, int? expires) {
    requireRotation(
      activated > 0 &&
          activated <= now + 5 &&
          (expires == null || expires > activated),
    );
    final deadline = min(activated + age, expires ?? activated + age);
    return {
      'due': deadline - lead,
      'expires': deadline,
      'escalate': deadline + grace,
      'status': now >= deadline + grace
          ? 'overdue'
          : now >= deadline
          ? 'expired'
          : now >= deadline - lead
          ? 'due'
          : 'current',
    };
  }
}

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
            {..._timing, 'project', 'environment', 'secrets'}.contains,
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
                ..._timing,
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

String rotationDigest(Object value) =>
    base64.encode(sha256.convert(utf8.encode(jsonEncode(value))).bytes);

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

// Never turn absence, an exit-code report or an older successful observation
// into an adoption decision. Reports arrive in server receipt order.
List<List<String>>? adoption(
  Json evidence,
  Json target,
  String env,
  Json head,
) {
  requireRotation(
    evidence['environment'] == env &&
        evidence['target'] == target['id'] &&
        evidence['pin'] == target['pin'] &&
        evidence['client'] == target['client'] &&
        evidence['subject'] == target['subject'] &&
        evidence['revision'] == head['revision'].toString() &&
        evidence['digest'] == head['digest'],
  );
  if (evidence['current'] != true) return null;
  final instances = (target['instances'] as List).cast<String>();
  final latest = <String, Json>{};
  for (final row in (evidence['observations'] as List).cast<Json>()) {
    if (row['mode'] != 'environment') continue;
    if (!instances.contains(row['instance'])) return null;
    latest.putIfAbsent(row['instance'], () => row);
  }
  if (!instances.every(
    (i) =>
        latest[i]?['status'] == 'match' && rotationId(latest[i]?['challenge']),
  ))
    return null;
  return [
    for (final id in instances) [id, latest[id]!['challenge'] as String],
  ];
}

bool revocationVerified(Json report, String old, String replacement) =>
    old != replacement &&
    report['previous'] == old &&
    report['version'] == replacement &&
    report['previous_status'] == 'revoked' &&
    report['status'] == 'active';

/// Only this digest and two opaque IDs enter the signed, encrypted job.
/// Executables always come from the operator's own copy.
class AgentRotationPolicy {
  final Json doc;
  final RotationSchedule schedule;
  final List<String> instances;
  AgentRotationPolicy(this.doc)
    : schedule = RotationSchedule(doc),
      instances = (doc['instances'] as List).cast<String>() {
    requireRotation(
      doc.keys.every(
            {
              ..._timing,
              'project',
              'set',
              'environment',
              'entry',
              'binding',
              'provider',
              'rollout',
              'instances',
              'emergency',
            }.contains,
          ) &&
          [
            'project',
            'set',
            'environment',
            'binding',
          ].every((key) => rotationId(doc[key])) &&
          RegExp(r'^[0-9a-f]{32}$').hasMatch(doc['entry']) &&
          doc['emergency'] is bool &&
          instances.isNotEmpty &&
          instances.length <= 32 &&
          instances.every(rotationId) &&
          instances.toSet().length == instances.length,
    );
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
