import 'dart:convert';
import 'dart:io';
import 'package:envarin_agent/notification.dart';
import 'package:envarin_crypto/scenario.dart' show Rejected;

void check(bool valid) {
  if (!valid) throw StateError('Notification check failed');
}

// A one-use certificate trusted only in this test process.
Future<void> main() async {
  final temp = await Directory.systemTemp.createTemp('notification-');
  try {
    final cert = '${temp.path}/cert.pem', key = '${temp.path}/key.pem';
    Future<void> generate(List<String> args) async {
      final result = await Process.run(
        'openssl',
        args,
        workingDirectory: temp.path,
      );
      check(result.exitCode == 0);
    }

    await generate([
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      'ca.key',
      '-out',
      'ca.pem',
      '-days',
      '1',
      '-subj',
      '/CN=Envarin test',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
    ]);
    await generate([
      'req',
      '-new',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      key,
      '-out',
      'server.csr',
      '-subj',
      '/CN=localhost',
    ]);
    await File('${temp.path}/ext').writeAsString(
      'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n',
    );
    await generate([
      'x509',
      '-req',
      '-in',
      'server.csr',
      '-CA',
      'ca.pem',
      '-CAkey',
      'ca.key',
      '-CAcreateserial',
      '-out',
      cert,
      '-days',
      '1',
      '-extfile',
      'ext',
    ]);
    final testTrust = SecurityContext()
      ..setTrustedCertificates('${temp.path}/ca.pem');
    final testClient = TestClient(testTrust);
    await HttpOverrides.runWithHttpOverrides(() async {
      final server = await HttpServer.bindSecure(
        InternetAddress.loopbackIPv4,
        0,
        SecurityContext()
          ..useCertificateChain(cert)
          ..usePrivateKey(key),
      );
      try {
        final endpoint = Uri.parse('https://127.0.0.1:${server.port}/notify');
        const message = {'id': 'synthetic-id', 'code': 'quorum-unavailable'};
        final received = <String>[];
        server.listen((request) async {
          final body = await utf8.decoder.bind(request).join();
          check(
            request.method == 'POST' &&
                request.headers.value('idempotency-key') == message['id'],
          );
          check(
            request.headers.value('authorization') == 'Bearer local-test' &&
                body == jsonEncode(message),
          );
          received.add(request.uri.path);
          if (received.length == 1) {
            request.response.statusCode = 307;
            request.response.headers.set(
              'location',
              endpoint.resolve('/redirect').toString(),
            );
          } else {
            request.response.statusCode = 204;
          }
          await request.response.close();
        });
        for (final url in [endpoint.replace(scheme: 'http'), endpoint]) {
          try {
            await postNotification(url, 'local-test', message);
            throw StateError('Unexpected delivery');
          } on Rejected {
            /* insecure URL or redirect */
          }
        }
        await postNotification(endpoint, 'local-test', message);
        check(received.join(',') == '/notify,/notify');
        print(
          'PASS  Local HTTPS webhook, authorization, idempotency and redirect refusal',
        );
      } finally {
        await server.close(force: true);
      }
    }, testClient);
  } finally {
    await temp.delete(recursive: true);
  }
}

class TestClient extends HttpOverrides {
  final SecurityContext trust;
  TestClient(this.trust);
  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      super.createHttpClient(trust);
}
