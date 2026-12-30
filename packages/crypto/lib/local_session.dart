/// Ephemeral synthetic workspace. Closing the engine drops all session keys.
/// This local capability has no server identity or access-grant semantics.
library;

import 'dart:convert';
import 'src/native.dart' if (dart.library.js_interop) 'src/web.dart';

final class LocalSession {
  Engine? _engine;
  LocalSession._(this._engine);
  static Future<LocalSession> create() async =>
      LocalSession._(await Engine.load());

  Map<String, dynamic> _call(Map<String, Object> input) {
    final engine = _engine;
    if (engine == null) throw StateError('Session ended');
    return jsonDecode(
          engine.call(jsonEncode({'op': 'session', 'input': input})),
        )
        as Map<String, dynamic>;
  }

  void put(int id, String name, String value, {required bool secret}) => _call({
    'action': 'put',
    'id': id,
    'name': name,
    'value': value,
    'secret': secret,
  });
  ({String name, String? value, bool secret}) read(
    int id, {
    bool reveal = false,
  }) {
    final row = _call({'action': 'get', 'id': id, 'reveal': reveal});
    return (
      name: row['name'] as String,
      value: row['value'] as String?,
      secret: row['secret'] as bool,
    );
  }

  bool same(int left, int right) =>
      _call({'action': 'same', 'left': left, 'right': right})['equal'] as bool;
  void remove(int id) => _call({'action': 'remove', 'id': id});
  void close() {
    _engine?.close();
    _engine = null;
  }
}
