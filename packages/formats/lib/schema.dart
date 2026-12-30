import 'dart:convert';

import 'package:yaml/yaml.dart';

/// Parse one bounded schema without emitting parser warnings or source excerpts.
Map<String, dynamic> parseSchema(String source) {
  const limit = 32768;
  try {
    if (utf8.encode(source).length > limit) throw const FormatException();
    final seen = Set<Object>.identity();
    var budget = limit;
    Object convert(dynamic item, int depth) {
      if (depth > 5 || --budget < 0) throw const FormatException();
      if (item is String) {
        budget -= item.length;
        if (budget < 0) throw const FormatException();
        return item;
      }
      if (item is bool) return item;
      if (item is int) {
        // JavaScript must not silently round a signed 64-bit bound.
        if (identical(1, 1.0) && item.abs() > 9007199254740991)
          throw const FormatException();
        return item < 0 ? item.toString() : item;
      }
      if (item is! Object || !seen.add(item)) throw const FormatException();
      if (item is List) return [for (final v in item) convert(v, depth + 1)];
      if (item is Map) {
        final map = <String, Object>{};
        for (final key in item.keys) {
          if (key is! String) throw const FormatException();
          budget -= key.length;
          map[key] = convert(item[key], depth + 1);
        }
        return map;
      }
      throw const FormatException();
    }

    // The parser can print source spans for unknown directives. Keep this
    // synchronous override local to parsing and restore it even on rejection.
    final previous = yamlWarningCallback;
    final Object result;
    try {
      yamlWarningCallback = (message, [span]) => throw const FormatException();
      result = convert(loadYaml(source), 0);
    } finally {
      yamlWarningCallback = previous;
    }
    if (result is! Map<String, dynamic> ||
        utf8.encode(jsonEncode(result)).length > limit)
      throw const FormatException();
    return result;
  } catch (_) {
    throw const FormatException('Invalid schema file');
  }
}
