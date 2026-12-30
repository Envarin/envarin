import 'dart:convert';

const maxImportBytes = 48 * 1024;

class ImportProblem implements Exception {
  final String message;
  const ImportProblem(this.message);
}

/// Strict literal subset. Never evaluate shell syntax, interpolate variables,
/// or include the input line or its value in an error.
Map<String, String> parseEnvironment(String text, {bool docker = false}) {
  if (utf8.encode(text).length > maxImportBytes || text.contains('\x00')) {
    throw const ImportProblem(
      'Choose a UTF-8 file up to 48 KiB without NUL characters.',
    );
  }
  final result = <String, String>{};
  final lines = text.replaceAll('\r\n', '\n').split('\n');
  for (int i = 0; i < lines.length; i++) {
    final line = lines[i];
    final n = i + 1;
    Never invalid() => throw ImportProblem(
      'Invalid assignment on line $n. Use NAME=value without interpolation.',
    );
    if (line.contains('\r')) invalid();
    if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
    final eq = line.indexOf('=');
    if (eq < 1) invalid();
    final name = line.substring(0, eq);
    if (name.length > 128 ||
        !RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$').hasMatch(name))
      invalid();
    if (result.containsKey(name))
      throw ImportProblem(
        'Duplicate key on line $n. Resolve duplicates before importing.',
      );
    var value = line.substring(eq + 1);
    if (!docker) {
      if (value.startsWith("'") || value.startsWith('"')) {
        final quote = value[0];
        final out = StringBuffer();
        int j = 1;
        while (true) {
          if (j == value.length) {
            if (++i == lines.length) invalid();
            out.write('\n');
            value = lines[i];
            j = 0;
            continue;
          }
          final c = value[j++];
          if (c == quote) {
            final rest = value.substring(j).trim();
            if (rest.isNotEmpty && !rest.startsWith('#')) invalid();
            break;
          }
          if (c == '\\' && j < value.length) {
            final next = value[j];
            if (next == quote || next == '\\') {
              out.write(next);
              j++;
              continue;
            }
            if (quote == '"') invalid();
          }
          out.write(c);
        }
        value = out.toString();
      } else if (value != value.trim() || RegExp(r'\s#').hasMatch(value)) {
        invalid();
      }
      if (value.contains(r'${') || value.contains('\r')) invalid();
    }
    result[name] = value;
    if (result.length > 256)
      throw const ImportProblem('Choose at most 256 entries.');
  }
  if (result.isEmpty) throw const ImportProblem('No assignments found.');
  return result;
}

class ImportRow {
  final String name, value;
  final Map<String, dynamic>? existing;
  final bool conflict;
  bool selected, secret;
  ImportRow(this.name, this.value, this.existing, this.conflict)
    : selected = existing == null && !conflict,
      secret = existing == null || existing['kind'] == 'secret';
}

List<ImportRow> previewImport(
  Map<String, String> values,
  List entries, {
  Set<String> references = const {},
}) => [
  for (final e in values.entries)
    ImportRow(
      e.key,
      e.value,
      entries
          .where((r) => r['name'] == e.key && r['reference'] == null)
          .firstOrNull,
      references.contains(e.key) ||
          entries.any((r) => r['name'] == e.key && r['reference'] != null),
    ),
];

Map<String, dynamic> importChange(String env, List<ImportRow> rows) => {
  'action': 'import',
  'environment': env,
  'entries': [
    for (final r in rows)
      if (r.selected && !r.conflict)
        {
          'name': r.name,
          'value': r.value,
          'kind': r.secret ? 'secret' : 'config',
          if (r.existing != null) 'entry': r.existing!['id'],
        },
  ],
};
