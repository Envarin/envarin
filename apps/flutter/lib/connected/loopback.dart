import 'dart:async';
import 'dart:io';
import 'auth.dart';

Future<Api> loopback(
  Settings settings,
  Future<void> Function(Uri) launch,
) async {
  final listener = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final flow = Login(settings, 'http://127.0.0.1:${listener.port}/callback');
  final result = Completer<String>();
  listener.listen((req) async {
    String? code;
    if (!result.isCompleted &&
        req.method == 'GET' &&
        req.headers.host == '127.0.0.1' &&
        req.headers.port == listener.port &&
        req.uri.path == '/callback') {
      try {
        code = flow.validate(req.uri.queryParametersAll);
      } on FormatException {
        code = null;
      }
    }
    req.response.headers
      ..set('Cache-Control', 'no-store')
      ..set('Referrer-Policy', 'no-referrer')
      ..contentType = ContentType.text;
    req.response.statusCode = code == null ? 400 : 200;
    req.response.write(
      code == null
          ? 'Invalid callback.'
          : 'Return to Envarin. You can close this tab.',
    );
    if (code != null) result.complete(code);
    await req.response.close();
  });
  try {
    await launch(flow.url);
    return await flow.exchange(
      await result.future.timeout(const Duration(minutes: 3)),
    );
  } finally {
    await listener.close(force: true);
  }
}
