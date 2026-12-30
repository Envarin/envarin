import 'dart:convert';
import 'dart:io';
export 'package:envarin_formats/envarin_formats.dart';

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
