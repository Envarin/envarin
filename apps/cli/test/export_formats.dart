import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/exports.dart';

void main() {
  const values = {
    'LAB_EMPTY': '',
    'LAB_TEXT':
        '  Grüße 🌦 "quote" \\ backslash = # \$HOME \'stop\' \$(false)  ',
    'LAB_MORE': r'\n,\t,\$,\\',
    'LAB_STRING': 'true',
    'LAB_NUMBER': '001',
  };
  final multiline = {...values, 'LAB_LINES': 'first\nsecond\n'};
  for (final test in [
    ('docker', 'A', 'a\nb'),
    ('pod', 'B', 'a\rb'),
    ('dotenv', 'A', r'${PATH}'),
    ('ansible', 'A', '{{ value }}'),
    ('shell', 'BAD-NAME', 'x'),
    ('shell', 'A', 'a\x00b'),
    ('unknown', 'X', 'abc'),
  ]) {
    try {
      renderExport({'ANOTHER': 'first', test.$2: test.$3}, test.$1);
      throw StateError('Expected format rejection');
    } on FormatException {
      continue;
    }
  }
  stdout.write(
    jsonEncode({
      'raw': values,
      'multiline': multiline,
      for (final format in ['shell', 'dotenv', 'ansible', 'json'])
        format: renderExport(multiline, format),
      for (final format in ['docker', 'pod'])
        format: renderExport(values, format),
    }),
  );
}
