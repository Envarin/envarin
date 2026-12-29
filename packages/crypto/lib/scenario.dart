/// Native test transport. Each process owns one relationship root or device.
/// Vault unlock secrets use a private stdin preamble. Local configuration
/// responses can include plaintext. Never log the request or response stream.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'envarin_crypto.dart' show Json;

enum LabRole {
  owner,
  writer,
  approver,
  developer,
  deployment,
  recovery,
  member,
}

final class Rejected implements Exception {
  const Rejected();
}

final class Participant {
  final Process _process;
  final StreamIterator<String> _lines;
  bool _closed = false;
  bool _pending = false;

  Participant._(this._process)
    : _lines = StreamIterator(
        _process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      ) {
    // Don't forward child diagnostics or serialized requests.
    _process.stderr.drain<void>();
  }

  static Future<Participant> start(LabRole role, {bool identity = false}) =>
      _launch(identity ? 'identity' : 'device', role.name);

  static Future<Participant> incidentVerifier() =>
      _launch('incident-verify', 'v1');
  static Future<Participant> schema() => _launch('schema', 'diff');
  static Future<Participant> storage() => _launch('storage', 'fixture');
  static Future<Participant> standby(String slot) => _launch('standby', slot);
  static Future<Participant> quorum(String slot) => _launch('quorum', slot);

  static Future<Participant> vault(
    LabRole role,
    String operation,
    Directory directory,
    String label,
    List<String> unlock,
  ) async {
    if (unlock.length !=
            (operation == 'add' || operation == 'enroll' ? 2 : 1) ||
        unlock.any(
          (s) =>
              s.contains('\n') ||
              s.contains('\r') ||
              utf8.encode(s).length < 16 ||
              utf8.encode(s).length > 1024,
        )) {
      throw ArgumentError('Expected 16 to 1024 bytes per unlock secret.');
    }
    final peer = await _launch('vault', role.name, [
      operation,
      directory.absolute.path,
      label,
    ]);
    for (final secret in unlock) {
      peer._process.stdin.writeln(secret);
    }
    return peer;
  }

  static Future<Participant> _launch(
    String kind,
    String slot, [
    List<String> extra = const [],
  ]) async {
    final path = Platform.environment['ENVARIN_POC_DEVICE'];
    if (path == null || !File(path).isAbsolute)
      throw StateError('Missing participant executable');
    final process = await Process.start(path, [
      kind,
      slot,
      ...extra,
    ], includeParentEnvironment: false);
    return Participant._(process);
  }

  Future<dynamic> request(String op, [Json input = const {}]) async {
    if (_closed || _pending || input.containsKey('op'))
      throw StateError('Invalid request state');
    _pending = true;
    try {
      _process.stdin.writeln(jsonEncode({'op': op, ...input}));
      await _process.stdin.flush();
      if (!await _lines.moveNext().timeout(const Duration(seconds: 15)))
        throw StateError('Participant exited');
      final reply = jsonDecode(_lines.current) as Json;
      if (reply['rejected'] == true) throw const Rejected();
      if (!reply.containsKey('ok'))
        throw StateError('Invalid participant reply');
      return reply['ok'];
    } on TimeoutException {
      _process.kill();
      rethrow;
    } finally {
      _pending = false;
    }
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      await _process.stdin.close();
      final code = await _process.exitCode.timeout(const Duration(seconds: 5));
      if (code != 0) throw StateError('Participant failed');
    } finally {
      _process.kill();
      await _lines.cancel();
    }
  }
}
