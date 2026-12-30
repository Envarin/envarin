part of 'connect.dart';

/// Trusted operator profile + provider-sealed random unlock key. Only the
/// existing native vault creates or interprets Envarin device key material.
class MachineProtection {
  static const variable = 'ENVARIN_DEVICE_PROFILE';
  static String? get path {
    final value = Platform.environment[variable];
    if (value == null && expectedDigest != null) throw const Rejected();
    return value;
  }

  static String? get expectedDigest =>
      Platform.environment['ENVARIN_DEVICE_PROFILE_SHA256'];
  final Json profile;
  final String digest;
  final Directory directory;
  final String label;
  MachineProtection._(this.profile, this.digest, this.directory, this.label);
  File get envelope => File('${directory.path}/protection.json');

  static Future<List<int>> _read(File file) async {
    final info = await file.stat();
    if (!file.isAbsolute ||
        info.type != FileSystemEntityType.file ||
        info.mode & 0x12 != 0 ||
        info.size > 16384 ||
        await FileSystemEntity.isLink(file.path))
      throw const Rejected();
    final data = await file
        .openRead(0, 16385)
        .fold<List<int>>([], (a, b) => a..addAll(b));
    if (data.length > 16384) throw const Rejected();
    return data;
  }

  static Future<MachineProtection> _load(String dir, String label) async {
    final raw = await _read(File(path!));
    // The pinned profile selects executable code. Validate the same bytes
    // we parse, before invoking the helper or creating any vault files.
    final digest = sha256.convert(raw).toString();
    if (expectedDigest != null && digest != expectedDigest)
      throw const Rejected();
    final p = parseOperatorFile(utf8.decode(raw));
    const fields = {
      'directory',
      'label',
      'purpose',
      'issuer',
      'api',
      'client',
      'python',
      'helper',
      'provider',
    };
    if (p.length != fields.length ||
        !p.keys.every(fields.contains) ||
        p['directory'] != dir ||
        !Directory(dir).isAbsolute ||
        p['label'] != label ||
        !RegExp(r'^[A-Za-z0-9_-]{1,48}$').hasMatch(label) ||
        !{'workload', 'ci', 'agent', 'witness'}.contains(p['purpose']) ||
        !File(p['python']).isAbsolute ||
        !File(p['helper']).isAbsolute ||
        p['client'] is! String ||
        (p['client'] as String).isEmpty ||
        p['provider'] is! Json)
      throw const Rejected();
    _trusted(Uri.parse(p['issuer']));
    _trusted(Uri.parse(p['api']));
    final provider = p['provider'] as Json;
    if ({
          'aws-kms',
          'azure-key-vault',
          'google-kms',
        }.contains(provider['type']) &&
        provider['token_file'] == Workload.projection) {
      throw const Rejected();
    }
    return MachineProtection._(p, digest, Directory(dir), label);
  }

  Future<Json> _call(Json operation) async {
    final process = await Process.start(profile['python'], [
      '-I',
      profile['helper'],
    ], includeParentEnvironment: false);
    final timer = Timer(
      const Duration(seconds: 25),
      () => process.kill(ProcessSignal.sigkill),
    );
    try {
      final result = process.stdout.fold<List<int>>([], (a, data) {
        if (a.length + data.length > 16384) {
          process.kill(ProcessSignal.sigkill);
          throw const Rejected();
        }
        return a..addAll(data);
      });
      final errors = process.stderr.drain<void>();
      process.stdin.add(
        utf8.encode(
          jsonEncode({
            'provider': profile['provider'],
            'profile': digest,
            ...operation,
          }),
        ),
      );
      await process.stdin.close();
      final bytes = await result;
      await errors;
      if (await process.exitCode != 0) throw const Rejected();
      return jsonDecode(utf8.decode(bytes)) as Json;
    } finally {
      timer.cancel();
      process.kill();
    }
  }

  Future<String> _open(Json wrapped) async {
    if (wrapped.length != 1 || !wrapped.containsKey('blob'))
      throw const Rejected();
    final result = await _call(wrapped);
    final secret = result['unlock'] as String;
    if (result.length != 1 ||
        !RegExp(r'^[a-zA-Z0-9+/]{43}=$').hasMatch(secret) ||
        base64Decode(secret).length != 32)
      throw const Rejected();
    return secret;
  }

  Future<String> _unlock() async =>
      _open(jsonDecode(utf8.decode(await _read(envelope))) as Json);

  /// No password fallback. Reopen on each Agent/witness poll.
  static Future<String> unlock(
    List<String> args,
    String purpose,
    String Function() password,
  ) async {
    if (path == null) {
      if (await FileSystemEntity.type(
            '${args[1]}/protection.json',
            followLinks: false,
          ) !=
          FileSystemEntityType.notFound)
        throw const Rejected();
      return password();
    }
    final machine = await _load(args[1], args[2]);
    final p = machine.profile;
    if (args.first != 'key' &&
        (p['purpose'] != purpose ||
            p['issuer'] != args[3] ||
            p['api'] != args[4] ||
            p['client'] != args[5]))
      throw const Rejected();
    return machine._unlock();
  }

  static Future<String> provision(String dir, String label) async {
    final machine = await _load(dir, label);
    final directory = machine.directory;
    final String password;
    if (await FileSystemEntity.type(dir, followLinks: false) ==
        FileSystemEntityType.notFound) {
      final wrapped = await machine._call({'create': true});
      password = await machine._open(wrapped);
      // The native init operation exclusively creates the directory. Discard
      // the independent root unlock after adding exactly one machine device.
      final root = _random();
      for (final operation in ['init', 'add']) {
        final peer = await Participant.vault(
          LabRole.member,
          operation,
          directory,
          label,
          [root, if (operation == 'add') password],
        );
        try {
          await peer.request('info');
        } finally {
          await peer.close();
        }
      }
      await savePrivate(machine.envelope.path, jsonEncode(wrapped));
    } else {
      password = await machine._unlock();
    }
    final key = await Workload(
      directory,
      label,
      password,
    )._operation('key', {});
    final contact = File('$dir/device.public');
    final content = jsonEncode(key['contact']);
    if (!await matchesFile(contact.path, content)) {
      await savePrivate(contact.path, content);
    }
    return key['pin'] as String;
  }
}
