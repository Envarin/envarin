import 'package:url_launcher/url_launcher.dart';
import 'loopback.dart';
import 'auth.dart';

Future<Api?> resume(Settings settings) async => null;

Future<Api> signIn(Settings settings) => loopback(settings, (url) async {
  if (!await launchUrl(url, mode: LaunchMode.externalApplication))
    throw const Failure(0);
});

void captureCallback() {}
