import 'dart:convert';
import 'dart:io';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'incidents.dart';

void validateEndpoint(Uri url) {
  requireIncident(
    url.scheme == 'https' &&
        url.host.isNotEmpty &&
        url.userInfo.isEmpty &&
        !url.hasFragment,
  );
}

Future<void> postNotification(Uri endpoint, String token, Json message) async {
  validateEndpoint(endpoint);
  final encoded = jsonEncode(message);
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    requireIncident(token.isNotEmpty && !token.contains(RegExp(r'\s')));
    final request = await client.postUrl(endpoint);
    request.followRedirects = false;
    request.headers.set('Authorization', 'Bearer $token');
    request.headers.set('Idempotency-Key', message['id']);
    request.headers.contentType = ContentType.json;
    request.add(utf8.encode(encoded));
    final response = await request.close().timeout(const Duration(seconds: 10));
    requireIncident(response.statusCode >= 200 && response.statusCode < 300);
  } finally {
    client.close(force: true);
  }
}
