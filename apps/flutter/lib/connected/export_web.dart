import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'package:web/web.dart' as web;

const handoff = 'Download requested. Check your browser for completion';
Future<Future<void> Function(String)?> destination(
  String name,
) async => (content) async {
  final blob = web.Blob(
    [utf8.encode(content).toJS].toJS,
    web.BlobPropertyBag(type: 'application/octet-stream'),
  );
  final url = web.URL.createObjectURL(blob);
  try {
    final link = web.HTMLAnchorElement()
      ..href = url
      ..download = name;
    link.click();
  } finally {
    // Allow the browser to start the download, then release the plaintext URL.
    Timer(const Duration(seconds: 30), () => web.URL.revokeObjectURL(url));
  }
};
