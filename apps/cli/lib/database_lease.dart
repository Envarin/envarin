import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;
import 'federation.dart';
import 'process_watch.dart';

void _require(bool ok) {
  if (!ok) throw const Rejected();
}

/// A separate, short-lived Vault service token owns one workload's lease.
/// Neither the Vault token nor the lease ID enters the child environment.
class DatabaseLease {
  final Json profile;
  final Uri origin;
  final HttpClient http;
  final Stopwatch clock = Stopwatch()..start();
  String? token;
  String? lease;
  late int authDeadline, dbDeadline;
  late bool authRenewable, dbRenewable;
  int get limit => profile['max_ttl_seconds'];
  int get now => clock.elapsedMilliseconds;
  int get remaining => min(authDeadline, dbDeadline) - now;

  DatabaseLease._(this.profile, this.origin, this.http);

  static Future<DatabaseLease> open(String file, String? binding) async {
    final path = File(file);
    _require(path.isAbsolute && await path.length() <= 16384);
    final raw = await path.readAsBytes();
    _require(binding == 'sha256:${sha256.convert(raw)}');
    final p = jsonDecode(utf8.decode(raw)) as Json;
    const names = [
      'auth_mount',
      'auth_role',
      'database_mount',
      'database_role',
    ];
    _require(
      p.keys.every(
            {
              ...names,
              'origin',
              'token_file',
              'ca_file',
              'max_ttl_seconds',
            }.contains,
          ) &&
          names.every(
            (k) => RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}$').hasMatch(p[k]),
          ) &&
          p['max_ttl_seconds'] is int &&
          p['max_ttl_seconds'] >= 30 &&
          p['max_ttl_seconds'] <= 3600 &&
          File(p['token_file']).isAbsolute &&
          p['token_file'] !=
              Platform.environment['ENVARIN_KUBERNETES_TOKEN_FILE'],
    );
    final origin = Uri.parse(p['origin']);
    _require(
      origin.scheme == 'https' &&
          origin.host.isNotEmpty &&
          origin.userInfo.isEmpty &&
          origin.path.isEmpty &&
          !origin.hasQuery &&
          !origin.hasFragment,
    );
    SecurityContext? tls;
    if (p.containsKey('ca_file')) {
      _require(File(p['ca_file']).isAbsolute);
      tls = SecurityContext()..setTrustedCertificates(p['ca_file']);
    }
    final http = HttpClient(context: tls)
      ..connectionTimeout = const Duration(seconds: 5)
      ..findProxy = (_) => 'DIRECT';
    return DatabaseLease._(p, origin, http);
  }

  Future<Json> _request(String path, [Json? body]) async {
    Future<Json> send() async {
      final req = await http.openUrl(
        body == null ? 'GET' : 'POST',
        origin.replace(path: '/v1/$path'),
      );
      req.followRedirects = false;
      req.persistentConnection = false;
      if (token != null) req.headers.set('X-Vault-Token', token!);
      if (body != null) {
        req.headers.contentType = ContentType.json;
        req.write(jsonEncode(body));
      }
      final response = await req.close();
      if (response.statusCode == 204 &&
          (path == 'auth/token/revoke-self' ||
              path.startsWith('sys/leases/revoke/')))
        return {};
      _require(response.statusCode == 200);
      final bytes = <int>[];
      await for (final chunk in response) {
        _require(bytes.length + chunk.length <= 65536);
        bytes.addAll(chunk);
      }
      return jsonDecode(utf8.decode(bytes)) as Json;
    }

    return send().timeout(const Duration(seconds: 5));
  }

  int _deadline(int start, Json response) {
    final ttl = response['lease_duration'] as int;
    _require(ttl > 0 && ttl <= limit && start + ttl * 1000 - now >= 15000);
    return start + ttl * 1000;
  }

  Future<Map<String, String>> _issue() async {
    final jwt = await projectedToken(profile['token_file']);
    final start = now;
    final login = await _request("auth/${profile['auth_mount']}/login", {
      'role': profile['auth_role'],
      'jwt': jwt,
    });
    final auth = login['auth'] as Json;
    token = auth['client_token'] as String;
    _require(token!.isNotEmpty && auth['token_type'] == 'service');
    authDeadline = _deadline(start, auth);
    authRenewable = auth['renewable'] == true;
    final path =
        "${profile['database_mount']}/creds/${profile['database_role']}";
    final issued = now;
    final grant = await _request(path);
    final id = grant['lease_id'] as String;
    _require(
      id.startsWith('$path/') &&
          RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(id.substring(path.length + 1)),
    );
    lease = id;
    dbDeadline = _deadline(issued, grant);
    dbRenewable = grant['renewable'] == true;
    final data = grant['data'] as Json;
    final user = data['username'] as String, pass = data['password'] as String;
    _require(user.isNotEmpty && pass.isNotEmpty && remaining >= 15000);
    return {'DB_USERNAME': user, 'DB_PASSWORD': pass};
  }

  Future<void> _renew() async {
    if (authDeadline - now <= limit * 500 && authRenewable) {
      final start = now;
      final auth =
          (await _request('auth/token/renew-self', {
                'increment': limit,
              }))['auth']
              as Json;
      _require(auth['client_token'] == token);
      authDeadline = _deadline(start, auth);
      authRenewable = auth['renewable'] == true;
    }
    if (dbDeadline - now <= limit * 500 && dbRenewable) {
      final start = now;
      final renewed = await _request('sys/leases/renew/$lease', {
        'increment': limit,
      });
      _require(renewed['lease_id'] == lease);
      dbDeadline = _deadline(start, renewed);
      dbRenewable = renewed['renewable'] == true;
    }
    _require(remaining >= 15000);
  }

  Future<bool> supervise(
    List<String> command,
    Map<String, String> values,
    Future<void> Function() authorize,
  ) async {
    Process? child;
    final signals = <StreamSubscription<ProcessSignal>>[];
    var stopping = false;
    try {
      _require(
        !values.containsKey('DB_USERNAME') &&
            !values.containsKey('DB_PASSWORD') &&
            command.isNotEmpty &&
            File(command.first).isAbsolute,
      );
      for (final signal in [ProcessSignal.sigint, ProcessSignal.sigterm]) {
        signals.add(
          signal.watch().listen((_) {
            stopping = true;
            child?.kill(ProcessSignal.sigkill);
          }),
        );
      }
      final credentials = await _issue();
      _require(!stopping);
      final process = await Process.start(
        command.first,
        command.sublist(1),
        environment: {...values, ...credentials},
        includeParentEnvironment: false,
      );
      child = process;
      final drains = Future.wait([
        process.stdout.drain<void>(),
        process.stderr.drain<void>(),
      ]);
      await process.stdin.close();
      final monitored = Platform.environment.containsKey(
        'ENVARIN_QUOTE_HELPER',
      );
      final watch = ProcessWatch(process.exitCode);
      while (!stopping) {
        final delay = min(monitored ? 15000 : 60000, remaining ~/ 2);
        _require(delay > 0);
        final status = await watch.poll(Duration(milliseconds: delay));
        if (status != null) {
          child = null;
          await drains.timeout(const Duration(seconds: 2));
          return !stopping && status == 0 && remaining > 0;
        }
        // Never allow a stalled authorization or renewal to outlive a lease.
        final timeout = remaining - 3000;
        _require(timeout > 0);
        await (() async {
          if (monitored) {
            await authorize().timeout(const Duration(seconds: 15));
          } else {
            await authorize();
          }
          _require(!stopping && remaining > 3000);
          await _renew();
        })().timeout(Duration(milliseconds: timeout));
      }
      return false;
    } finally {
      child?.kill(ProcessSignal.sigkill);
      try {
        try {
          if (lease != null)
            await _request('sys/leases/revoke/$lease', {'sync': true});
        } finally {
          if (token != null) await _request('auth/token/revoke-self', {});
        }
      } finally {
        http.close(force: true);
        for (final signal in signals) {
          await signal.cancel();
        }
      }
    }
  }
}
