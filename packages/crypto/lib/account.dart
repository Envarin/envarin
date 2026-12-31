import 'dart:convert';
import 'envarin_crypto.dart' show Json;
import 'src/native.dart' if (dart.library.js_interop) 'src/web.dart';

/// One local device. Only encrypted files and protocol messages leave Rust.
/// The caller keeps displayed plaintext and passwords out of HTTP requests.
final class Account {
  final Engine _engine;
  Account._(this._engine);
  static Future<Account> open() async => Account._(await Engine.load());
  void close() => _engine.close();
  Json _call(Json input) =>
      jsonDecode(_engine.call(jsonEncode({'op': 'account', 'input': input})))
          as Json;
  Json create(String password, String rootPassword) => _call({
    'action': 'create',
    'password': password,
    'root_password': rootPassword,
  });
  Json continuity(Json request) =>
      _call({'action': 'continuity', 'request': request});
  Json prepareRecovery(
    Json snapshot,
    String file,
    String rootPassword,
    String password,
    int threshold,
    int count,
  ) => _call({
    'action': 'prepare_recovery',
    'snapshot': snapshot,
    'root': jsonDecode(file)['root'],
    'root_password': rootPassword,
    'password': password,
    'threshold': threshold,
    'count': count,
  });
  Json openRecovery(Json archive, List<Json> parts) =>
      _call({'action': 'open_recovery', 'archive': archive, 'parts': parts});

  Json prove(
    String file,
    String pin,
    String relationship,
    String nonce,
    String password, {
    String? rootPassword,
  }) => _call({
    'action': 'select',
    'bundle': file,
    'pin': pin,
    'relationship': relationship,
    'nonce': nonce,
    'password': password,
    'root_password': rootPassword,
  });
  // Large audit streams cross the same bounded bridge in smaller chunks.
  Json audit(String data, Json request) {
    if (data.isEmpty || data.length > 64 * 1024 * 1024) {
      throw const FormatException();
    }
    Json send(Json part) => _call({'action': 'audit', 'request': part});
    const size = 65536;
    for (var start = 0; start < data.length; start += size) {
      send({
        'op': 'append',
        'reset': start == 0,
        'chunk': data.substring(
          start,
          start + size > data.length ? null : start + size,
        ),
      });
    }
    return send(request);
  }

  Json accessReview(Json request) => _call({
    'action': 'access_review',
    'request': {...request, 'op': 'access_review'},
  });

  Json project(Json request) =>
      _call({'action': 'project', 'request': request});
  Json config(Json operation, {String? revealEntry}) => _call({
    'action': 'config',
    'operation': operation,
    'reveal_entry': revealEntry,
  });
}
