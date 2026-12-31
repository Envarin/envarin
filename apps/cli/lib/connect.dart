import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:envarin_crypto/coverage.dart';

import 'identity.dart';
import 'federation.dart';
import 'database_lease.dart';
import 'package:envarin_crypto/lease_profile.dart';
import 'process_watch.dart';
import 'crypto_health.dart';
import 'exports.dart';
import 'schema.dart';
import 'rotation_policy.dart';

part 'admin.dart';
part 'configuration.dart';
part 'fleet_health.dart';
part 'ci.dart';
part 'workload.dart';
part 'attestation.dart';
part 'protection.dart';
part 'rotation.dart';

const _client = 'envarin-cli';
String _encode(List<int> data) => base64UrlEncode(data).replaceAll('=', '');
String _random() {
  final random = Random.secure();
  return _encode(List.generate(32, (_) => random.nextInt(256)));
}

Future<void> openBrowser(Uri link) async {
  final result = await Process.run(Platform.isMacOS ? 'open' : 'xdg-open', [
    link.toString(),
  ]);
  if (result.exitCode != 0) throw StateError('Browser unavailable');
}

void _trusted(Uri uri) {
  if (!uri.isAbsolute ||
      uri.hasQuery ||
      uri.hasFragment ||
      uri.userInfo.isNotEmpty ||
      uri.host.isEmpty ||
      (uri.scheme != 'https' &&
          !(uri.scheme == 'http' && uri.host == '127.0.0.1'))) {
    throw ArgumentError('Expected HTTPS or the IPv4 loopback lab');
  }
}

class ApiError implements Exception {
  final int status;
  final Json? details;
  ApiError(this.status, [this.details]);
}

/// Native public client. The API validates the access token. No ID token is
/// requested, and no token is persisted or passed to the crypto process.
class Connection {
  final Uri api;
  final HttpClient _http;
  final String _bearer;
  Connection._(this.api, this._http, this._bearer);

  static Future<Connection> login(
    Uri issuer,
    Uri api, {
    Future<void> Function(Uri) browser = openBrowser,
  }) async {
    _trusted(issuer);
    _trusted(api);
    if (api.path.isNotEmpty && api.path != '/')
      throw ArgumentError('Use API origin');
    final callback = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final redirect = Uri.parse('http://127.0.0.1:${callback.port}/callback');
    final state = _random();
    final verifier = _random();
    final base = '$issuer/protocol/openid-connect';
    final url = Uri.parse('$base/auth').replace(
      queryParameters: {
        'response_type': 'code',
        'client_id': _client,
        'scope': 'envarin.interactive',
        'redirect_uri': redirect.toString(),
        'state': state,
        'code_challenge': _encode(sha256.convert(ascii.encode(verifier)).bytes),
        'code_challenge_method': 'S256',
      },
    );
    final http = HttpClient()..findProxy = (_) => 'DIRECT';
    final received = Completer<String>();
    callback.listen((request) async {
      final query = request.uri.queryParametersAll;
      String? single(String name) =>
          query[name]?.length == 1 ? query[name]!.single : null;
      final valid =
          !received.isCompleted &&
          request.method == 'GET' &&
          request.headers.host == '127.0.0.1' &&
          request.headers.port == callback.port &&
          request.uri.path == redirect.path &&
          single('state') == state &&
          single('iss') == issuer.toString() &&
          !query.containsKey('error') &&
          (single('code')?.isNotEmpty ?? false);
      request.response.headers.set('Cache-Control', 'no-store');
      request.response.headers.set('Referrer-Policy', 'no-referrer');
      request.response.headers.contentType = ContentType.text;
      request.response.statusCode = valid ? 200 : 400;
      request.response.write(
        valid
            ? 'Return to the Envarin CLI. You can close this tab.'
            : 'Invalid callback.',
      );
      if (valid) received.complete(single('code')!);
      await request.response.close();
    });
    try {
      await browser(url);
      final code = await received.future.timeout(const Duration(minutes: 3));
      final req = await http.postUrl(Uri.parse('$base/token'));
      req.followRedirects = false;
      req.headers.contentType = ContentType(
        'application',
        'x-www-form-urlencoded',
      );
      req.write(
        Uri(
          queryParameters: {
            'grant_type': 'authorization_code',
            'client_id': _client,
            'code': code,
            'redirect_uri': redirect.toString(),
            'code_verifier': verifier,
          },
        ).query,
      );
      final res = await req.close().timeout(const Duration(seconds: 15));
      final text = await utf8.decoder.bind(res).join();
      if (res.statusCode != 200) throw ApiError(res.statusCode);
      final token = jsonDecode(text)['access_token'] as String;
      return Connection._(api, http, token);
    } catch (_) {
      http.close(force: true);
      rethrow;
    } finally {
      await callback.close(force: true);
    }
  }

  Future<String?> Function(String, String)? _proof;
  Future<dynamic> request(
    String method,
    String path, {
    Json? data,
    String? relationship,
    String? ticket,
  }) async {
    if (_proof != null) {
      if (ticket != null || relationship != null) throw const Rejected();
      ticket = await _proof!(method, path);
      if (ticket == null) throw const Rejected();
    }
    return _send(
      method,
      path,
      data: data,
      relationship: relationship,
      ticket: ticket,
    );
  }

  Future<dynamic> _send(
    String method,
    String path, {
    Json? data,
    String? relationship,
    String? ticket,
  }) async {
    if (!path.startsWith('/v1/') || path.contains('..'))
      throw ArgumentError('API path');
    final req = await _http.openUrl(method, api.replace(path: path));
    // Terminal reads may block between commands while the server restarts.
    // Avoid reusing a stale connection or retrying a state-changing operation.
    req.persistentConnection = false;
    req.followRedirects = false;
    req.headers.set('Authorization', 'Bearer $_bearer');
    if (ticket != null) req.headers.set('X-Envarin-Ticket', ticket);
    if (relationship != null)
      req.headers.set('X-Envarin-Relationship', relationship);
    if (data != null) {
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(data));
    }
    final res = await req.close().timeout(const Duration(seconds: 15));
    final text = await utf8.decoder.bind(res).join();
    if (res.statusCode == 428) throw ApiError(428, jsonDecode(text) as Json);
    if (res.statusCode ~/ 100 != 2) throw ApiError(res.statusCode);
    return text.isEmpty ? null : jsonDecode(text);
  }

  Future<List<Json>> memberships() async =>
      (await request('GET', '/v1/me') as List).cast<Json>();

  Future<Json> prove(
    String relationship,
    Directory directory,
    String label,
    String password, {
    String? rootPassword,
  }) async {
    final purpose = rootPassword == null ? 'activate' : 'enroll';
    final peer = await Participant.vault(
      LabRole.member,
      purpose,
      directory,
      label,
      [password, if (rootPassword != null) rootPassword],
    );
    try {
      final challenge = await request(
        'POST',
        '/v1/me/$relationship/challenges/$purpose',
      );
      return await peer.request('select', {
            'relationship': relationship,
            'nonce': challenge['nonce'],
          })
          as Json;
    } finally {
      await peer.close();
    }
  }

  Future<Json> select(String relationship, Json proof) async =>
      await request('POST', '/v1/me/$relationship/select', data: proof) as Json;

  void close() => _http.close(force: true);
}

Future<void> connect(List<String> args) async {
  if (args.length != 2 || !stdin.hasTerminal) {
    stderr.writeln(
      'Usage: connect <Keycloak realm URL> <API origin> (interactive terminal)',
    );
    exitCode = 64;
    return;
  }
  Connection? session;
  try {
    stdout.writeln('Sign in using the system browser.');
    final connection = session = await Connection.login(
      Uri.parse(args.first),
      Uri.parse(args.last),
    );
    const format = JsonEncoder.withIndent('  ');
    final admin = Administration(connection);
    final choices = <String>[];
    String? current;
    Future<void> list() async {
      final rows = await connection.memberships();
      choices.clear();
      current = null;
      for (final row in rows) {
        choices.add(row['id'] as String);
        if (row['active'] == true) current = choices.last;
        stdout.writeln('${choices.length}  ${jsonEncode(row)}');
      }
    }

    await list();
    stdout.writeln('Enter help for administration and configuration commands.');
    stdout.writeln(
      'Commands: list | enroll <number> <directory> <device> | switch <number> <directory> <device> | devices | revoke <device UUID> | quit',
    );
    while (true) {
      stdout.write('envarin [${current ?? "choose identity"}]> ');
      final line = stdin.readLineSync();
      if (line == null || line.trim() == 'quit') break;
      final words = line.trim().split(RegExp(r'\s+'));
      try {
        if (words.first == 'list') {
          await list();
        } else if ((words.first == 'enroll' || words.first == 'switch') &&
            words.length == 4) {
          final id = choices[int.parse(words[1]) - 1];
          final password = readLabPassword('Device password: ');
          final root = words.first == 'enroll'
              ? readLabPassword('Relationship password: ')
              : null;
          final proof = await connection.prove(
            id,
            Directory(words[2]),
            words[3],
            password,
            rootPassword: root,
          );
          final result = await connection.select(id, proof);
          admin.bind(result, Directory(words[2]), words[3]);
          current = id;
          stdout.writeln(format.convert(result));
        } else if (current != null && words.first == 'devices') {
          stdout.writeln(
            format.convert(
              await connection.request('GET', '/v1/me/$current/devices'),
            ),
          );
        } else if (current != null &&
            words.first == 'revoke' &&
            words.length == 2 &&
            RegExp(r'^[a-f0-9-]{36}$').hasMatch(words[1])) {
          await connection.request(
            'DELETE',
            '/v1/me/$current/devices/${words[1]}',
          );
          stdout.writeln(
            'Device revoked on the server. Check local copies separately.',
          );
          await list();
        } else {
          final result = await admin.run(
            words,
            (prompt) => readLabPassword(prompt),
          );
          stdout.writeln(
            result == null
                ? 'Done'
                : result is String
                ? result
                : format.convert(result),
          );
          if (['organization', 'personal', 'join'].contains(words.first))
            await list();
        }
      } on ApiError catch (e) {
        if (e.status == 401) rethrow;
        stderr.writeln(
          e.status == 409
              ? 'Conflict. Check the current revision, grant or workflow state.'
              : 'Server declined request (HTTP ${e.status}).',
        );
      } on Object {
        stderr.writeln(
          'Check the relationship, local vault, command and passwords.',
        );
      }
    }
  } on Object {
    stderr.writeln(
      'Sign-in failed or expired. Check the realm and API, then sign in again.',
    );
    exitCode = 1;
  } finally {
    session?.close();
  }
}
