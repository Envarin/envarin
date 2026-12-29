import 'dart:convert';
import 'dart:io';
import 'dart:collection';

/// Render completely before starting any I/O. Use a fixed parser profile
/// for each format and reject input that could silently change meaning.
String renderExport(Map<String, String> values, String format) {
  final sorted = SplayTreeMap<String, String>.of(values);
  for (final entry in sorted.entries) {
    final value = entry.value;
    if (!RegExp(r'^[A-Za-z_][A-Za-z_0-9]*$').hasMatch(entry.key) ||
        value.contains('\x00') ||
        (['docker', 'pod'].contains(format) &&
            (value.contains('\n') || value.contains('\r'))) ||
        (format == 'dotenv' &&
            (value.contains(r'${') || value.contains('\r'))) ||
        (format == 'ansible' && RegExp(r'\{[\{%#]').hasMatch(value))) {
      throw const FormatException('Unrepresentable environment');
    }
  }
  if (format == 'ansible' || format == 'json') return '${jsonEncode(sorted)}\n';
  if (!['shell', 'dotenv', 'docker', 'pod'].contains(format))
    throw const FormatException('Unknown export format');
  final text = StringBuffer();
  for (final entry in sorted.entries) {
    final key = entry.key;
    final value = entry.value;
    switch (format) {
      case 'shell':
        final quoted = value.replaceAll("'", r"'\''");
        text.writeln("export $key='$quoted'");
      case 'dotenv':
        final quoted = value.replaceAll('\\', '\\\\').replaceAll("'", r"\'");
        text.writeln("$key='$quoted'");
      default:
        text.writeln('$key=$value');
    }
  }
  return text.toString();
}

Future<void> savePrivate(String path, String content) async {
  final binary = Platform.environment['ENVARIN_POC_DEVICE'];
  if (binary == null || !File(binary).isAbsolute)
    throw StateError('Missing participant executable');
  final writer = await Process.start(binary, [
    'save-export',
    File(path).absolute.path,
  ], includeParentEnvironment: false);
  final drains = Future.wait([
    writer.stdout.drain<void>(),
    writer.stderr.drain<void>(),
  ]);
  writer.stdin.add(utf8.encode(jsonEncode(content)));
  await writer.stdin.close();
  await drains;
  if (await writer.exitCode != 0)
    throw StateError('Could not create private file');
}

Future<bool> matchesFile(String path, String content) async {
  final expected = utf8.encode(content);
  final file = File(path);
  if (await FileSystemEntity.type(path, followLinks: false) !=
          FileSystemEntityType.file ||
      await file.length() != expected.length)
    return false;
  final actual = await file
      .openRead(0, expected.length + 1)
      .fold<List<int>>([], (bytes, chunk) => bytes..addAll(chunk));
  if (actual.length != expected.length) return false;
  var difference = 0;
  for (var i = 0; i < actual.length; i++) {
    difference |= actual[i] ^ expected[i];
  }
  return difference == 0;
}
