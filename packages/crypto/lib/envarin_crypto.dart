import 'dart:convert';
import 'src/native.dart' if (dart.library.js_interop) 'src/web.dart';

typedef Json = Map<String, dynamic>;

/// An ephemeral test peer. Only public enrollment, ciphertext, receipts and
/// redacted checks cross the boundary. Never supply real configuration.
final class Experiment {
  Engine? _engine;
  Experiment._(this._engine);

  static Future<Experiment> create() async => Experiment._(await Engine.load());

  Json _request(Json input) {
    final engine = _engine;
    if (engine == null) throw StateError('Experiment is closed');
    return jsonDecode(engine.call(jsonEncode(input))) as Json;
  }

  Json enroll() => _request({'op': 'enroll'});

  Json publish(Json target, {required String expectedPin}) =>
      _request({'op': 'publish', 'target': target, 'pin': expectedPin});

  /// Reuse the current signed revision and provision a separate grant.
  Json invite(
    Json target, {
    required String expectedPin,
    required String initialReceipt,
  }) => _request({
    'op': 'invite',
    'target': target,
    'pin': expectedPin,
    'initial_receipt': initialReceipt,
  });

  Json consume(
    Json source,
    Json store, {
    required String expectedPin,
    required String currentReceipt,
  }) => _request({
    'op': 'consume',
    'source': source,
    'pin': expectedPin,
    'store': store,
    'receipt': currentReceipt,
  });

  void close() {
    _engine?.close();
    _engine = null;
  }
}

/// Direct in-memory handoff simulates the trusted pin and receipt channels.
Future<Json> runDemo({void Function(Json)? onStore}) async {
  final sender = await Experiment.create();
  try {
    final receiver = await Experiment.create();
    try {
      final origin = sender.enroll();
      final destination = receiver.enroll();
      final initial = sender.publish(
        origin['enrollment'],
        expectedPin: origin['pin'],
      );
      final publication = sender.invite(
        destination['enrollment'],
        expectedPin: destination['pin'],
        initialReceipt: initial['receipt'],
      );
      final store = publication['store'] as Json;
      onStore?.call(store);
      return receiver.consume(
        origin['enrollment'],
        store,
        expectedPin: origin['pin'],
        currentReceipt: publication['receipt'],
      );
    } finally {
      receiver.close();
    }
  } finally {
    sender.close();
  }
}
