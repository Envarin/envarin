import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/scenario.dart' show Rejected;

/// The issuer (Keycloak or Vault) verifies claims and signatures. These
/// checks only bound the transport. Kubelet rotates the projected symlink.
String assertionToken(String value) {
  if (value.length > 32768 ||
      !RegExp(
        r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
      ).hasMatch(value)) {
    throw const Rejected();
  }
  return value;
}

Future<String> projectedToken(String path) async {
  final file = File(path);
  if (!file.isAbsolute ||
      await FileSystemEntity.type(path) != FileSystemEntityType.file ||
      await file.length() > 32768)
    throw const Rejected();
  final bytes = await file
      .openRead(0, 32769)
      .fold<List<int>>([], (a, b) => a..addAll(b));
  if (bytes.length > 32768) throw const Rejected();
  return assertionToken(ascii.decode(bytes).trim());
}
