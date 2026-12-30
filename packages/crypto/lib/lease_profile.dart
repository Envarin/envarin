import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'envarin_crypto.dart' show Json;
import 'rejected.dart';

/// After JSON validation, count object fields outside quoted strings. A
/// duplicate key (including an escaped alias) disappears on serialization.
/// Do this on both web and native before trusting imported operator files.
Json parseOperatorFile(String text) {
  int fields(String data) {
    var count = 0, quoted = false;
    for (var i = 0; i < data.length; i++) {
      final unit = data.codeUnitAt(i);
      if (quoted && unit == 92) {
        i++;
      } else if (unit == 34) {
        quoted = !quoted;
      } else if (!quoted && unit == 58) {
        count++;
      }
    }
    return count;
  }

  final map = jsonDecode(text) as Json;
  if (fields(text) != fields(jsonEncode(map))) throw const Rejected();
  return map;
}

/// The signed configuration commits to the original bytes, including whitespace.
/// Profiles carry only paths and routing metadata, never token contents.
final class LeaseProfile {
  static const marker = 'ENVARIN_DATABASE_LEASE';
  static const maxBytes = 16384;
  final Json data;
  final String file, binding;
  LeaseProfile._(this.data, this.file, this.binding);

  factory LeaseProfile.parse(List<int> raw) {
    try {
      if (raw.isEmpty || raw.length > maxBytes) throw const Rejected();
      final file = utf8.decode(raw);
      if (utf8.encode(file).length != raw.length) throw const Rejected();
      final p = parseOperatorFile(file);
      const names = [
        'auth_mount',
        'auth_role',
        'database_mount',
        'database_role',
      ];
      final origin = Uri.parse(p['origin']);
      final ttl = p['max_ttl_seconds'];
      if (!p.keys.every(
            {
              ...names,
              'origin',
              'token_file',
              'ca_file',
              'max_ttl_seconds',
            }.contains,
          ) ||
          !names.every(
            (k) => RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}$').hasMatch(p[k]),
          ) ||
          ttl is! int ||
          !RegExp(r'"max_ttl_seconds"\s*:\s*[0-9]+\s*[,}]').hasMatch(file) ||
          ttl < 30 ||
          ttl > 3600 ||
          origin.scheme != 'https' ||
          origin.host.isEmpty ||
          origin.userInfo.isNotEmpty ||
          origin.path.isNotEmpty ||
          origin.hasQuery ||
          origin.hasFragment ||
          RegExp(r'[\s@\\]').hasMatch(p['origin']) ||
          !absolute(p['token_file']) ||
          p['token_file'] == '/run/envarin/identity/keycloak.jwt' ||
          (p.containsKey('ca_file') &&
              (!absolute(p['ca_file']) || p['ca_file'] == p['token_file'])))
        throw const Rejected();
      return LeaseProfile._(
        Map.unmodifiable(p),
        file,
        'sha256:${sha256.convert(raw)}',
      );
    } catch (_) {
      throw const Rejected();
    }
  }
  static bool absolute(String path) =>
      path.length <= 4096 &&
      !path.endsWith('/') &&
      !path.endsWith('\\') &&
      !path.contains('//') &&
      RegExp(r'^(?:/|[A-Za-z]:[\\/]|\\\\)').hasMatch(path) &&
      !RegExp(r'[\x00-\x1f\x7f]').hasMatch(path) &&
      !path.split(RegExp(r'[/\\]')).any((v) => v == '.' || v == '..');
  factory LeaseProfile.create(Json p) => LeaseProfile.parse(
    utf8.encode('${const JsonEncoder.withIndent("  ").convert(p)}\n'),
  );
}
