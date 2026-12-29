import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;
import 'package:yaml/yaml.dart';

/// Parse one small local YAML/JSON contract. Do not propagate parser diagnostics
/// (they can contain the file path, variable names and entire source lines).
Future<Json> readSchema(File file) async {
  const limit = 32768;
  try {
    if (await FileSystemEntity.type(file.path) != FileSystemEntityType.file ||
        await file.length() > limit)
      throw const Rejected();
    final source = await file
        .openRead(0, limit + 1)
        .transform(utf8.decoder)
        .join();
    if (utf8.encode(source).length > limit) throw const Rejected();
    final seen = Set<Object>.identity();
    var budget = limit;
    Object convert(dynamic item, int depth) {
      if (depth > 5 || --budget < 0) throw const Rejected();
      if (item is String) {
        budget -= item.length;
        if (budget < 0) throw const Rejected();
        return item;
      }
      if (item is bool) return item;
      if (item is int) return item < 0 ? item.toString() : item;
      if (item is! Object || !seen.add(item)) throw const Rejected();
      if (item is List) return [for (final v in item) convert(v, depth + 1)];
      if (item is Map) {
        final map = <String, Object>{};
        for (final key in item.keys) {
          if (key is! String) throw const Rejected();
          budget -= key.length;
          map[key] = convert(item[key], depth + 1);
        }
        return map;
      }
      throw const Rejected();
    }

    // The parser can print source spans for unknown directives. Keep this
    // synchronous override local to parsing and restore it even on rejection.
    final previous = yamlWarningCallback;
    final Object result;
    try {
      yamlWarningCallback = (message, [span]) => throw const Rejected();
      result = convert(loadYaml(source), 0);
    } finally {
      yamlWarningCallback = previous;
    }
    if (result is! Json || jsonEncode(result).length > limit)
      throw const Rejected();
    return result;
  } catch (_) {
    throw const Rejected();
  }
}
