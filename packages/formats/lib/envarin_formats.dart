import 'dart:convert';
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
