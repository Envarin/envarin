part of 'connect.dart';

/// Both adapters are installed by the operator. They receive no login token,
/// device password, application payload or inherited environment.
Future<Json> _evidence(String helper, List<String> args, String input) async {
  if (!File(helper).isAbsolute) throw const Rejected();
  final process = await Process.start(
    helper,
    args,
    includeParentEnvironment: false,
  );
  final timer = Timer(
    const Duration(seconds: 10),
    () => process.kill(ProcessSignal.sigkill),
  );
  try {
    final errors = process.stderr.drain<void>();
    final output = process.stdout.fold<List<int>>([], (bytes, chunk) {
      if (bytes.length + chunk.length > 4096) {
        process.kill(ProcessSignal.sigkill);
        throw const Rejected();
      }
      return bytes..addAll(chunk);
    });
    process.stdin.write(input);
    await process.stdin.close();
    final bytes = await output;
    await errors;
    if (await process.exitCode != 0) throw const Rejected();
    return jsonDecode(utf8.decode(bytes)) as Json;
  } finally {
    timer.cancel();
    process.kill();
  }
}

extension Attestation on Workload {
  static bool get configured => const [
    'ENVARIN_QUOTE_HELPER',
    'ENVARIN_AK',
    'ENVARIN_PCRS',
    'ENVARIN_VERIFIER_HELPER',
  ].any(Platform.environment.containsKey);

  Future<String?> ticket(
    Connection session,
    String release,
    String receipt,
    String operation,
  ) => _attest(session, '/v1/releases/$release/attest', operation, receipt);

  void protect(Connection session, String base) {
    if (!configured) return;
    session._proof = (method, path) {
      if (path != base && !path.startsWith('$base/')) throw const Rejected();
      return _attest(session, '$base/attest', '$method $path', null);
    };
  }

  Future<String?> _attest(
    Connection session,
    String base,
    String operation,
    String? expected,
  ) async {
    if (!configured) return null;
    final helper = Platform.environment['ENVARIN_QUOTE_HELPER'];
    final ak = Platform.environment['ENVARIN_AK'];
    final pcrs = Platform.environment['ENVARIN_PCRS'];
    final independent = Platform.environment['ENVARIN_VERIFIER_HELPER'];
    if (helper == null ||
        ak == null ||
        pcrs == null ||
        !RegExp(r'^0x81[0-9a-f]{6}$').hasMatch(ak) ||
        !RegExp(r'^[0-9,]{1,61}$').hasMatch(pcrs))
      throw const Rejected();
    final challenge = expected == null
        ? await session._send(
            'POST',
            '$base/start',
            data: {'operation': operation},
          )
        : await session._send('POST', '$base/$operation');
    final nonce = challenge['nonce'] as String;
    final receipt = challenge['receipt'] as String;
    if ((expected != null && receipt != expected) ||
        challenge['pcrs'] != pcrs ||
        !RegExp(r'^[a-f0-9]{64}$').hasMatch(nonce) ||
        (challenge['independent'] == true) != (independent != null))
      throw const Rejected();
    final result = await _evidence(helper, [ak, pcrs], nonce);
    final identity = await _operation('key', {});
    final signature = await _operation('attest', {
      'receipt': receipt,
      'nonce': nonce,
      'quote': base64Encode(
        sha256.convert(base64Decode(result['quote'])).bytes,
      ),
    });
    final packet = <String, dynamic>{
      'nonce': nonce,
      'quote': result['quote'],
      'signature': result['signature'],
      'proof': signature['proof'],
      if (expected == null) 'contact': identity['contact'],
    };
    if (independent != null) {
      // A verifier denial still lets the coordinator inspect authentic drift.
      final answer = await _evidence(
        independent,
        [],
        jsonEncode({
          'nonce': nonce,
          'quote': result['quote'],
          'signature': result['signature'],
          'receipt': receipt,
          'pin': identity['pin'],
          'pcrs': pcrs,
        }),
      );
      if (answer['verdict'] is String) {
        packet['verdict'] = answer['verdict'];
        if (challenge['health'] == true && answer['health'] is Json)
          packet['health'] = answer['health'];
      }
    }
    final grant = await session._send('POST', base, data: packet);
    final ticket = grant['ticket'] as String;
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(ticket)) throw const Rejected();
    return ticket;
  }
}
