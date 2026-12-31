import 'envarin_crypto.dart' show Json;

/// Collect only encrypted heads and distribution policies. The device checks
/// their signatures and the server locks and compares the resulting snapshot
/// again at publication, including after governed review.
Future<Json> coverageSnapshot(
  Future<dynamic> Function(String, String, [Json?]) api,
  String project,
  String membership,
  String device, {
  Json updates = const {},
  Json? policy,
  String? add,
}) async {
  String id(dynamic value) {
    if (value is! String ||
        !RegExp(
          r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
        ).hasMatch(value)) {
      throw const FormatException();
    }
    return value;
  }

  final heads = <String, Json>{};
  for (final item in await api('GET', 'sets/projects/${id(project)}') as List) {
    final set = id(item['id']);
    if (updates.containsKey(set)) continue;
    final doc = await api('GET', 'sets/$set') as Json;
    if (doc['set'] != set ||
        doc['project'] != project ||
        doc['revision'] != item['head']) {
      throw StateError('Stale configuration');
    }
    heads[set] = doc;
  }
  for (final update in updates.entries) {
    heads[id(update.key)] = {
      'project': project,
      'set': update.key,
      'revision': int.parse(update.value['context'][2]),
      'packet': update.value,
    };
  }
  final rules = <String, Json?>{};
  for (final item
      in await api('GET', 'admin/projects/$project/environments') as List) {
    final env = id(item['id']);
    final packet = policy != null && policy['context'][1] == env
        ? policy
        : await api('GET', 'sets/distribution/$env') as Json;
    rules[env] = packet.isEmpty ? null : packet;
  }
  if (add != null) rules[id(add)] = null;
  if (heads.isEmpty) throw StateError('No configuration');
  return {
    'membership': membership,
    'device': device,
    'project': project,
    'heads': heads.values.toList(),
    'policies': rules,
  };
}
