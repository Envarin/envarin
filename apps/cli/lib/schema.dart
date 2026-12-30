import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;
import 'package:envarin_formats/schema.dart';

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
    return parseSchema(source);
  } catch (_) {
    throw const Rejected();
  }
}
