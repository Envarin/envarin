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
  Json project(Json request) =>
      _call({'action': 'project', 'request': request});
  Json config(Json operation, {String? revealEntry}) => _call({
    'action': 'config',
    'operation': operation,
    'reveal_entry': revealEntry,
  });
}
