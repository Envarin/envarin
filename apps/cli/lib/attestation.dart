part of 'connect.dart';

/// The helper, AK and PCR selection belong to the operator. No remote command
/// or bank choice is passed to the helper.
extension Attestation on Workload {
  Future<String?> ticket(
    Connection session,
    String release,
    String receipt,
    String operation,
  ) async {
    final helper = Platform.environment['ENVARIN_QUOTE_HELPER'];
    final ak = Platform.environment['ENVARIN_AK'];
    final pcrs = Platform.environment['ENVARIN_PCRS'];
    if (helper == null && ak == null && pcrs == null) return null;
    if (helper == null ||
        !File(helper).isAbsolute ||
        ak == null ||
        pcrs == null ||
        !RegExp(r'^0x81[0-9a-f]{6}$').hasMatch(ak) ||
        !RegExp(r'^[0-9,]{1,61}$').hasMatch(pcrs))
      throw const Rejected();
    final base = '/v1/releases/$release/attest';
    final challenge = await session.request('POST', '$base/$operation');
    final nonce = challenge['nonce'] as String;
    if (challenge['receipt'] != receipt ||
        challenge['pcrs'] != pcrs ||
        !RegExp(r'^[a-f0-9]{64}$').hasMatch(nonce))
      throw const Rejected();
    final process = await Process.start(helper, [
      ak,
      pcrs,
    ], includeParentEnvironment: false);
    final timer = Timer(
      const Duration(seconds: 10),
      () => process.kill(ProcessSignal.sigkill),
    );
    final Json result;
    try {
      final stderr = process.stderr.drain<void>();
      final stdout = process.stdout.fold<List<int>>([], (bytes, chunk) {
        if (bytes.length + chunk.length > 4096) {
          process.kill(ProcessSignal.sigkill);
          throw const Rejected();
        }
        return bytes..addAll(chunk);
      });
      process.stdin.write(nonce);
      await process.stdin.close();
      final raw = await stdout;
      await stderr;
      if (await process.exitCode != 0) throw const Rejected();
      result = jsonDecode(utf8.decode(raw)) as Json;
    } finally {
      timer.cancel();
      process.kill();
    }
    final signature = await _operation('attest', {
      'receipt': receipt,
      'nonce': nonce,
      'quote': base64Encode(
        sha256.convert(base64Decode(result['quote'])).bytes,
      ),
    });
    final grant = await session.request(
      'POST',
      base,
      data: {
        'nonce': nonce,
        'quote': result['quote'],
        'signature': result['signature'],
        'proof': signature['proof'],
      },
    );
    final ticket = grant['ticket'] as String;
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(ticket)) throw const Rejected();
    return ticket;
  }
}
