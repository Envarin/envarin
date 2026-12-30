// Trusted owner-side adapter host. The UI can select a binding, never a path,
// argument, executable or environment. No Keycloak or owner vault access.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/rotation_channel.dart';

Future<void> main(List<String> args) async {
  try {
    requireRotation(args.length == 2);
    final origin = args.last;
    if (origin != 'desktop') {
      final uri = Uri.parse(origin);
      requireRotation(
        uri.origin == origin &&
            (uri.scheme == 'https' ||
                uri.scheme == 'http' &&
                    ['127.0.0.1', 'localhost'].contains(uri.host)),
      );
    }
    final file = File(args.first);
    requireRotation(await file.length() <= 256 * 1024);
    final policy = RotationPolicy(jsonDecode(await file.readAsString()));
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final channel = await RotationChannel.create(server.port);
    final host = AdapterHost(policy, origin, channel);
    final timer = Timer(
      const Duration(minutes: 15),
      () => server.close(force: true),
    );
    try {
      stderr.writeln(
        'Private owner adapter for $origin. Pair once within 15 minutes. Keep this code private. Stop with Ctrl+C.',
      );
      stdout.writeln(await channel.code());
      await for (final request in server) {
        unawaited(host.serve(request));
      }
    } finally {
      timer.cancel();
      channel.close();
    }
  } catch (_) {
    stderr.writeln(
      'Cannot start adapter. Usage: rotation_host POLICY_FILE desktop|WEB_ORIGIN',
    );
    exitCode = 1;
  }
}

class AdapterHost {
  final RotationPolicy policy;
  final String origin;
  final RotationChannel channel;
  int sequence = 0;
  bool busy = false;
  AdapterHost(this.policy, this.origin, this.channel);

  Future<void> serve(HttpRequest req) async {
    final res = req.response;
    var acquired = false;
    try {
      res.headers.set('Cache-Control', 'no-store');
      requireRotation(
        req.headers.host == '127.0.0.1' &&
            req.headers.port == channel.port &&
            req.uri.toString() == '/rotation' &&
            req.headers.value('Origin') ==
                (origin == 'desktop' ? null : origin),
      );
      if (origin != 'desktop') {
        res.headers
          ..set('Access-Control-Allow-Origin', origin)
          ..set('Access-Control-Allow-Headers', 'Content-Type')
          ..set('Access-Control-Allow-Methods', 'POST')
          ..set('Access-Control-Allow-Private-Network', 'true');
        if (req.method == 'OPTIONS') {
          res.statusCode = 204;
          return;
        }
      }
      requireRotation(
        req.method == 'POST' &&
            req.headers.contentType?.mimeType == 'application/octet-stream' &&
            req.contentLength > 0 &&
            req.contentLength <= 32768,
      );
      final packet = await ascii.decoder
          .bind(req)
          .join()
          .timeout(const Duration(seconds: 5));
      final n = sequence;
      final request = await channel.open(packet, n);
      requireRotation(n == sequence && !busy);
      acquired = busy = true;
      sequence++;
      Json response;
      try {
        response = {'result': await invoke(request, n)};
      } catch (_) {
        response = {'rejected': true};
      }
      res.headers.contentType = ContentType.binary;
      res.add(
        ascii.encode(
          await channel.seal(
            response,
            n,
            replyTo: RotationChannel.responseTo(packet),
          ),
        ),
      );
    } catch (_) {
      res.statusCode = 403;
    } finally {
      if (acquired) busy = false;
      try {
        await res.close();
      } catch (_) {}
    }
  }

  Future<Json> invoke(Json request, int n) async {
    final op = request['op'];
    if (n == 0) {
      requireRotation(
        op == 'describe' &&
            request['project'] == policy.project &&
            request['environment'] == policy.environment,
      );
      final pin = request['owner'] as String;
      requireRotation(base64.decode(pin).length == 32);
      return {
        'project': policy.project,
        'environment': policy.environment,
        'secrets': [for (final item in policy.secrets) describe(item, pin)],
      };
    }
    final item = policy.secrets.singleWhere(
      (s) => s['binding'] == request['binding'],
    );
    if (op == 'deploy' || op == 'public') {
      final target = (item['targets'] as List).cast<Json>().singleWhere(
        (t) => t['id'] == request['target'],
      );
      if (op == 'public') {
        final file = File(target['public_key']);
        requireRotation(await file.length() <= 8192);
        return jsonDecode(await file.readAsString()) as Json;
      }
      requireRotation(
        request['environment'] == policy.environment &&
            request['set'] == target['set'] &&
            jsonEncode(request['instances']) ==
                jsonEncode(target['instances']) &&
            rotationId(request['cycle']) &&
            rotationId(request['release']) &&
            base64.decode(request['receipt']).length == 32,
      );
      return rotationAdapter(target['rollout'], {
        for (final k in [
          'op',
          'binding',
          'target',
          'environment',
          'set',
          'instances',
          'cycle',
          'release',
          'receipt',
        ])
          k: request[k],
      });
    }
    requireRotation(
      ['inspect', 'prepare', 'verify', 'retire'].contains(op) &&
          (rotationId(request['cycle']) ||
              op == 'inspect' && request['cycle'] == '-'),
    );
    if (op != 'inspect') requireRotation(rotationId(request['previous']));
    if (op == 'verify' || op == 'retire')
      requireRotation(
        rotationId(request['version']) &&
            request['previous'] != request['version'],
      );
    final response = await rotationAdapter(item['provider'], {
      for (final k in ['op', 'binding', 'cycle']) k: request[k],
      if (op != 'inspect') 'previous': request['previous'],
      if (op == 'verify' || op == 'retire') 'version': request['version'],
    });
    return {
      for (final k in [
        'op',
        'binding',
        'cycle',
        'activated',
        'expires',
        'previous',
        'version',
        'status',
        'previous_status',
        'overlap',
        if (op == 'inspect' || op == 'prepare') 'value',
      ])
        if (response.containsKey(k)) k: response[k],
    };
  }

  Json describe(Json item, String owner) {
    final timing = RotationSchedule(item, policy.defaults);
    return {
      'set': item['set'],
      'entry': item['entry'],
      'binding': item['binding'],
      'plan': rotationPlanId(
        policy.project,
        policy.environment,
        owner,
        item,
        policy.defaults,
      ),
      'max_age_seconds': timing.age,
      'renew_before_seconds': timing.lead,
      'grace_seconds': timing.grace,
      'targets': [
        for (final t in item['targets'])
          {
            for (final key in [
              'set',
              'id',
              'client',
              'subject',
              'pin',
              'instances',
            ])
              key: t[key],
            if (t['rollout'] != null) 'rollout': true,
          },
      ],
    };
  }
}
