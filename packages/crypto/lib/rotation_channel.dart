import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'envarin_crypto.dart' show Json;
import 'rejected.dart';

/// One short-lived pairing. A request may be consumed only once. The nonce
/// of that request also binds its reply, even after a client restart.
class RotationChannel {
  static final _cipher = AesGcm.with256bits();
  final SecretKey _key;
  final int port;
  RotationChannel._(this.port, this._key);
  static Future<RotationChannel> create(int port) async =>
      RotationChannel._(port, await _cipher.newSecretKey());
  static RotationChannel pair(String code) {
    final parts = code.split('.');
    if (parts.length != 3 ||
        parts.first != 'evr1' ||
        !RegExp(r'^\d{4,5}$').hasMatch(parts[1]) ||
        parts.last.length != 44)
      throw const Rejected();
    final port = int.parse(parts[1]);
    final key = base64Url.decode(parts.last);
    if (port < 1024 ||
        port > 65535 ||
        key.length != 32 ||
        base64Url.encode(key) != parts.last)
      throw const Rejected();
    return RotationChannel._(port, SecretKeyData(key));
  }

  Future<String> code() async =>
      'evr1.$port.${base64Url.encode(await _key.extractBytes())}';
  void close() => _key.destroy();
  List<int> _label(int sequence, String direction) =>
      utf8.encode('envarin/rotation-host/v1/$port/$sequence/$direction');
  Future<String> seal(
    Json data,
    int sequence, {
    String replyTo = 'request',
  }) async {
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(data)),
      secretKey: _key,
      aad: _label(sequence, replyTo),
    );
    return base64.encode(box.concatenation());
  }

  Future<Json> open(
    String text,
    int sequence, {
    String replyTo = 'request',
  }) async {
    final box = SecretBox.fromConcatenation(
      base64.decode(text),
      nonceLength: 12,
      macLength: 16,
    );
    final raw = await _cipher.decrypt(
      box,
      secretKey: _key,
      aad: _label(sequence, replyTo),
    );
    return jsonDecode(utf8.decode(raw)) as Json;
  }

  static String responseTo(String packet) =>
      'response/${packet.substring(0, 16)}';
}
