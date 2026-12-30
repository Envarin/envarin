import 'package:envarin_crypto/native_export.dart';
import 'package:file_selector/file_selector.dart';

const handoff = 'File saved';
Future<Future<void> Function(String)?> destination(String name) async {
  final location = await getSaveLocation(suggestedName: name);
  if (location == null) return null;
  return (content) async => saveNewFile(location.path, content);
}
