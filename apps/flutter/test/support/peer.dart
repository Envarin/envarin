// Three independent processes. The test broker transports no private keys.
import 'dart:convert';
import 'package:envarin_crypto/envarin_crypto.dart';
import 'package:http/http.dart' as http;

const _peers = ['cli', 'desktop', 'web'];

void expectRejection(Json Function() request) {
  try {
    request();
  } on StateError catch (error) {
    if (error.message == 'Request rejected') return;
    rethrow;
  }
  throw StateError('Invalid exchange accepted');
}

Future<void> exchange(String me, String endpoint) async {
  final client = http.Client();
  final engine = await Experiment.create();
  Uri path(String key) => Uri.parse('$endpoint/$key');

  Future<void> put(String key, Json data) async {
    final response = await client.post(path(key), body: jsonEncode(data));
    if (response.statusCode != 201)
      throw StateError('Exchange failed for $key');
  }

  Future<Json> get(String key) async {
    final response = await client
        .get(path(key))
        .timeout(const Duration(seconds: 100));
    if (response.statusCode != 200) throw StateError('Missing $key');
    return jsonDecode(response.body) as Json;
  }

  try {
    final identity = engine.enroll();
    await put('enroll/$me', identity);
    Json publish() =>
        engine.publish(identity['enrollment'], expectedPin: identity['pin']);
    Json grant(Json peer, String receipt) => engine.invite(
      peer['enrollment'],
      expectedPin: peer['pin'],
      initialReceipt: receipt,
    );
    final old = publish();
    final previous = <String, Json>{};
    for (final peer in _peers) {
      previous[peer] = grant(await get('enroll/$peer'), old['receipt']);
    }
    final initial = publish();
    for (final peer in _peers) {
      final target = await get('enroll/$peer');
      final wrong = await get(
        'enroll/${_peers.firstWhere((id) => id != peer)}',
      );
      expectRejection(
        () => grant({...target, 'pin': wrong['pin']}, initial['receipt']),
      );
      expectRejection(() => grant(target, old['receipt']));
      final prior = previous[peer]!;
      final publication = grant(target, initial['receipt']);
      for (final field in ['revision', 'authored', 'approved']) {
        if (jsonEncode(publication['store'][field]) !=
            jsonEncode(initial['store'][field])) {
          throw StateError('Invitation changed approved data');
        }
      }
      await put('prior/$me/$peer', prior['store']);
      await put('store/$me/$peer', publication['store']);
      await put('receipt/$me/$peer', {'digest': publication['receipt']});
    }
    for (final peer in _peers) {
      final origin = await get('enroll/$peer');
      final store = await get('store/$peer/$me');
      final receipt = await get('receipt/$peer/$me');
      final prior = await get('prior/$peer/$me');
      expectRejection(
        () => engine.consume(
          origin['enrollment'],
          prior,
          expectedPin: origin['pin'],
          currentReceipt: receipt['digest'],
        ),
      );
      final altered = {...store, 'approved': store['authored']};
      expectRejection(
        () => engine.consume(
          origin['enrollment'],
          altered,
          expectedPin: origin['pin'],
          currentReceipt: receipt['digest'],
        ),
      );
      final result = engine.consume(
        origin['enrollment'],
        store,
        expectedPin: origin['pin'],
        currentReceipt: receipt['digest'],
      );
      if (result['comparison'] != 'different' ||
          result['deployment_match'] != true ||
          result['excluded_fields_denied'] != true ||
          result['developer_decryption_denied'] != true) {
        throw StateError('Unexpected grant for $peer to $me');
      }
      await put('result/$peer/$me', {
        'scope': result['scope'],
        'store_bytes': result['store_bytes'],
      });
    }
  } finally {
    engine.close();
    client.close();
  }
}

Future<void> main(List<String> args) => exchange('cli', args.single);
