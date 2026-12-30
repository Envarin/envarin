import 'dart:convert';
import 'package:web/web.dart' as web;
import 'auth.dart';

Uri? _callback;

// Remove the response before Flutter routing or any widget sees the URL.
void captureCallback() {
  final uri = Uri.base;
  if (uri.hasFragment || uri.hasQuery) {
    web.window.history.replaceState(null, '', uri.path);
    _callback = uri;
  }
}

const _key = 'envarin.login.v1';
void _check(Settings settings) {
  if (Uri.base.origin != settings.web.origin || Uri.base.path != '/')
    throw const Failure(0);
}

Future<Api?> resume(Settings settings) async {
  _check(settings);
  final uri = _callback;
  _callback = null;
  final storage = web.window.sessionStorage;
  final saved = storage.getItem(_key);
  storage.removeItem(_key);
  if (uri == null) return null;
  if (saved == null || uri.hasQuery) throw const FormatException();
  final login = Login.resume(settings, jsonDecode(saved) as Json);
  final params = Uri.parse('?${uri.fragment}').queryParametersAll;
  return login.exchange(login.validate(params));
}

Future<Api?> signIn(Settings settings) async {
  _check(settings);
  final flow = Login(settings, '${settings.web}/');
  web.window.sessionStorage.setItem(_key, jsonEncode(flow.save()));
  web.window.location.assign(flow.url.toString());
  return null;
}
