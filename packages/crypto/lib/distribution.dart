import 'dart:async';
import 'envarin_crypto.dart' show Json;

const distributionLabels = {
  'variable_updates': 'Changes to existing variables',
  'new_variables': 'New variables',
  'secret_updates': 'Changes to existing secrets',
  'new_secrets': 'New secrets',
};

const distributionDefaults = {
  'variable_updates': true,
  'new_variables': true,
  'secret_updates': true,
  'new_secrets': false,
};

/// Shared by the connected workspace and CLI. Never send decrypted rules,
/// pending names or comparison state to the server.
class Distribution {
  final Future<dynamic> Function(String, String, [Json?]) api;
  final FutureOr<Json> Function(Json) local;
  Distribution(this.api, this.local);

  String _id(dynamic text) {
    if (text is! String ||
        !RegExp(
          r'^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$',
        ).hasMatch(text)) {
      throw const FormatException();
    }
    return text;
  }

  Future<Json> _packet(String env) async =>
      await api('GET', 'sets/distribution/${_id(env)}') as Json;

  Future<Json> settings(String project, String env) async {
    final packet = await _packet(env);
    if (packet.isEmpty)
      return {
        'version': 0,
        'rules': <String, dynamic>{
          for (final key in ['environment', 'sets', 'recipients', 'entries'])
            key: <String, dynamic>{},
        },
      };
    return await local({
      'action': 'load',
      'project': project,
      'environment': env,
      'policy': packet,
    });
  }

  Future<Json> save(String project, String env, Json settings) async {
    final packet = await local({
      'action': 'save',
      'project': project,
      'environment': env,
      'version': (settings['version'] as int) + 1,
      'policy': settings['rules'],
    });
    await api('PUT', 'sets/distribution/${_id(env)}', packet);
    return packet;
  }

  Future<List<Json>> distributors(Json head, String env) async {
    final result = await local({
      'action': 'distributors',
      'head': head,
      'environment': _id(env),
    });
    return (result['agents'] as List).cast<Json>();
  }

  Future<Json> share(
    Json head,
    Json access,
    String rights, {
    bool pinned = false,
    String? binding,
  }) async {
    final b = access['record']['binding'];
    final env = _id(b[1]);
    var policy = await _packet(env);
    if (policy.isEmpty) {
      policy = await save(head['project'], env, {
        'version': 0,
        'rules': <String, dynamic>{},
      });
    }
    final sealed = await local({
      'action': 'issue',
      'head': head,
      'access': access,
      'rights': rights,
      'policy': policy,
      'pinned': pinned,
      if (binding != null) 'binding': _id(binding),
    });
    return _publish(head, b[3], sealed);
  }

  Future<Json> _publish(Json head, String invite, Json packet) async {
    final result =
        await api(
              'PUT',
              'sets/${_id(head["set"])}/grants/${_id(invite)}',
              packet,
            )
            as Json;
    final context = packet['view']['context'];
    if (result['grant'] != context[6] ||
        result['revision'] != head['revision'] ||
        result['rights'] != context[5])
      throw const FormatException();
    return result;
  }

  Future<Json> receipt(String set, String grant) async {
    final packet =
        await api('GET', 'sets/${_id(set)}/continuations/${_id(grant)}')
            as Json;
    // A valid receipt for another invitation must not populate this review.
    final scope = packet['context'];
    if (scope is! List ||
        scope.length < 7 ||
        scope[1] != set ||
        scope[6] != grant) {
      throw const FormatException();
    }
    return packet;
  }

  Future<List<String>> pending(Json head, String grant) async {
    final packet = await receipt(head['set'], grant);
    final data = await local({
      'action': 'pending',
      'head': head,
      'receipt': packet,
    });
    return (data['names'] as List).cast<String>();
  }

  /// Each new signed projection is computed from its immediate predecessor.
  /// The server also checks the parent grant, policy and current revision
  /// under lock. A raced withdrawal cannot be undone by this request.
  Future<bool> renew(Json head, Json grant) async {
    final set = _id(head['set']), invite = _id(grant['invitation']);
    final packet = await receipt(set, grant['id']);
    final record = await api('GET', 'access/$invite') as Json;
    if (record['binding'][3] != invite || packet['context'][3] != invite)
      throw const FormatException();
    final sealed = await local({
      'action': 'renew',
      'head': head,
      'record': record,
      'policy': await _packet(record['binding'][1]),
      'receipt': packet,
    });
    await _publish(head, invite, sealed);
    return sealed['receipt']['context'][12] == 'review';
  }

  /// Only a published batch has updated heads. Distribution is retryable
  /// independently, so a partial failure never asks the user to repeat an edit.
  Future<Json> published(Json result) async {
    final updates = result['updated'];
    if (updates is! Map) return result;
    var refreshed = 0, review = 0, failed = 0;
    for (final item in updates.entries) {
      try {
        final set = _id(item.key);
        final grants = await api('GET', 'sets/$set/grants') as List;
        Json? head;
        for (final g in grants) {
          if (g['mode'] != 'follow' ||
              g['active'] != true ||
              g['stale'] != true)
            continue;
          try {
            head ??= await api('GET', 'sets/$set') as Json;
            if (head['set'] != set || head['revision'] != item.value)
              throw const FormatException();
            if (await renew(head, g)) review++;
            refreshed++;
          } catch (_) {
            failed++;
          }
        }
      } catch (_) {
        failed++;
      }
    }
    if (refreshed + failed > 0)
      return {
        ...result,
        'distribution': {
          'refreshed': refreshed,
          'review': review,
          'failed': failed,
        },
      };
    return result;
  }
}
