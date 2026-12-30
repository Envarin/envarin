import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

typedef Json = Map<String, dynamic>;

class Settings {
  final Uri issuer, api, web;
  Settings(String realm, String server, String origin)
    : issuer = _safe(realm, realm: true),
      api = _safe(server),
      web = _safe(origin);

  static Settings? configured() {
    const realm = String.fromEnvironment('ENVARIN_ISSUER');
    const api = String.fromEnvironment('ENVARIN_API_URL');
    const origin = String.fromEnvironment('ENVARIN_WEB_ORIGIN');
    if ([realm, api, origin].every((v) => v.isEmpty)) return null;
    return Settings(realm, api, origin);
  }

  static Uri _safe(String value, {bool realm = false}) {
    final u = Uri.parse(value);
    if (u.host.isEmpty ||
        u.userInfo.isNotEmpty ||
        u.hasQuery ||
        u.hasFragment ||
        !(u.scheme == 'https' ||
            (u.scheme == 'http' && u.host == '127.0.0.1')) ||
        (realm
            ? !u.path.startsWith('/') || u.path.endsWith('/')
            : value != u.origin) ||
        u.toString() != value)
      throw const FormatException('Invalid workspace URL');
    return u;
  }
}

String _b64(List<int> data) => base64Url.encode(data).replaceAll('=', '');
String _random() {
  final rng = Random.secure();
  return _b64(List.generate(32, (_) => rng.nextInt(256)));
}

class Login {
  final Settings settings;
  final String state, verifier, redirect;
  final int created;
  bool _used = false;
  String get client =>
      redirect == '${settings.web}/' ? 'envarin-web' : 'envarin-cli';
  Login(this.settings, this.redirect)
    : state = _random(),
      verifier = _random(),
      created = DateTime.now().millisecondsSinceEpoch;
  Login.resume(this.settings, Json saved)
    : state = saved['state'],
      verifier = saved['verifier'],
      created = saved['created'],
      redirect = '${settings.web}/' {
    if (saved['realm'] != settings.issuer.toString() ||
        saved['api'] != settings.api.toString() ||
        saved['redirect'] != redirect)
      throw const FormatException();
  }
  Json save() => {
    'realm': settings.issuer.toString(),
    'api': settings.api.toString(),
    'state': state,
    'verifier': verifier,
    'redirect': redirect,
    'created': created,
  };
  Uri _endpoint(String action) =>
      Uri.parse('${settings.issuer}/protocol/openid-connect/$action');
  Uri get url => _endpoint('auth').replace(
    queryParameters: {
      'response_type': 'code',
      'client_id': client,
      'scope': 'envarin.interactive',
      'response_mode': client == 'envarin-web' ? 'fragment' : 'query',
      'redirect_uri': redirect,
      'state': state,
      'code_challenge': _b64(sha256.convert(ascii.encode(verifier)).bytes),
      'code_challenge_method': 'S256',
    },
  );
  String validate(Map<String, List<String>> fields) {
    String? one(String name) =>
        fields[name]?.length == 1 ? fields[name]!.single : null;
    final age = DateTime.now().millisecondsSinceEpoch - created;
    final code = one('code');
    if (_used ||
        age < 0 ||
        age > 180000 ||
        fields.containsKey('error') ||
        one('state') != state ||
        one('iss') != settings.issuer.toString() ||
        code == null ||
        code.isEmpty)
      throw const FormatException();
    _used = true;
    return code;
  }

  Future<Api> exchange(String code, {http.Client? transport}) async {
    final httpClient = transport ?? http.Client();
    try {
      final req = http.Request('POST', _endpoint('token'))
        ..followRedirects = false
        ..bodyFields = {
          'grant_type': 'authorization_code',
          'client_id': client,
          'code': code,
          'redirect_uri': redirect,
          'code_verifier': verifier,
        };
      final res = await _send(httpClient, req);
      if (res.statusCode != 200) throw Failure(res.statusCode);
      final data = jsonDecode(utf8.decode(res.bodyBytes));
      final seconds = data['expires_in'] as int;
      final token = data['access_token'] as String;
      if (seconds <= 0 ||
          token.isEmpty ||
          data['token_type'].toString().toLowerCase() != 'bearer')
        throw const FormatException();
      return Api._(
        settings.api,
        httpClient,
        token,
        DateTime.now().add(Duration(seconds: seconds)),
      );
    } catch (_) {
      httpClient.close();
      rethrow;
    }
  }
}

class Failure implements Exception {
  final int status;
  final Json? policy;
  const Failure(this.status, [this.policy]);
}

Future<http.Response> _send(http.Client client, http.Request req) async {
  final stream = await client.send(req).timeout(const Duration(seconds: 20));
  return http.Response.fromStream(stream).timeout(const Duration(seconds: 20));
}

class Api {
  final Uri origin;
  final http.Client _client;
  String? _bearer;
  final DateTime expires;
  Api._(this.origin, this._client, this._bearer, this.expires);
  void close() {
    _bearer = null;
    _client.close();
  }

  Future<dynamic> request(
    String method,
    String path, {
    String? relationship,
    Json? data,
  }) async {
    if (_bearer == null || !DateTime.now().isBefore(expires))
      throw const Failure(401);
    if (!RegExp(r'^/v1/[a-zA-Z0-9_/-]+$').hasMatch(path) &&
        !(method == 'GET' &&
            RegExp(
              r'^/v1/sets/[0-9a-f-]{36}/grants/[0-9a-f-]{36}/(config|secret)\.write$',
            ).hasMatch(path)))
      throw const FormatException();
    final req = http.Request(method, origin.replace(path: path))
      ..followRedirects = false;
    req.headers['Authorization'] = 'Bearer $_bearer';
    if (relationship != null)
      req.headers['X-Envarin-Relationship'] = relationship;
    if (data != null) {
      req.headers['Content-Type'] = 'application/json';
      req.bodyBytes = utf8.encode(jsonEncode(data));
    }
    final res = await _send(_client, req);
    if (_bearer == null || !DateTime.now().isBefore(expires))
      throw const Failure(401);
    if (res.statusCode == 428)
      throw Failure(428, jsonDecode(utf8.decode(res.bodyBytes)) as Json);
    if (res.statusCode ~/ 100 != 2) throw Failure(res.statusCode);
    return res.bodyBytes.isEmpty
        ? null
        : jsonDecode(utf8.decode(res.bodyBytes));
  }
}
