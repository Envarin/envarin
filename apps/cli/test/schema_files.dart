import 'dart:io';
import 'package:envarin_cli/schema.dart';
import 'package:envarin_crypto/scenario.dart' show Rejected;

Future<void> main() async {
  final dir = await Directory.systemTemp.createTemp('schema-test-');
  final file = File('${dir.path}/fixture.yaml');
  try {
    for (final source in [
      'schemaVersion: 1\nvariables: {A: {type: integer, minimum: -5}}',
      '{"schemaVersion":1,"variables":{"A":{"type":"integer","minimum":-5}}}',
    ]) {
      file.writeAsStringSync(source);
      final result = await readSchema(file);
      if (result['variables']['A']['minimum'] != '-5')
        throw StateError('Signed bound lost');
    }
    for (final invalid in [
      'PRIVATE: yes\nPRIVATE: no',
      'PRIVATE: [',
      '%PRIVATE text\n---\nkey: test',
      'PRIVATE: &a [*a]',
      'PRIVATE: &a [1]\nNEXT: *a',
      'PRIVATE: null',
      'PRIVATE: 1.5',
      '1: test',
      'PRIVATE: [[[[[[1]]]]]]',
      'PRIVATE: 1\n---\nPRIVATE: 2',
      'PRIVATE: ${"x" * 32768}',
    ]) {
      file.writeAsStringSync(invalid);
      try {
        await readSchema(file);
        throw StateError('Expected rejection on case ${invalid.length}');
      } on Rejected {
        continue;
      }
    }
    stdout.writeln(
      'PASS  YAML and JSON schema decoding and invalid input rejection',
    );
  } finally {
    await dir.delete(recursive: true);
  }
}
