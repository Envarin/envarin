part of 'connect.dart';

const _configurationHelp = '''
set-new PROJECT | sets PROJECT | history SET
entry SET REV config|secret base|ENV | override SET REV ENTRY base|ENV
inherit SET REV ENTRY ENV | exclude SET REV ENTRY ENV
rename SET REV ENTRY | delete-entry SET REV ENTRY
view SET base|ENV [REV] [--reveal]
share SET REV INVITE CODE RIGHTS | grants SET | unshare SET INVITE
read-set SET INVITE CODE [--reveal]
propose SET INVITE CODE config|secret ENTRY
pending SET | inspect SET PROPOSAL CODE [--reveal]
apply SET REV PROPOSAL CODE | reject SET PROPOSAL
RIGHTS is a comma-separated selection of config.read,config.write,secret.name,secret.read,secret.write.
Use the UUID of an environment or the literal base. Refresh shares after each edit.
''';

String _identifier() {
  final rng = Random.secure();
  final bytes = List.generate(16, (_) => rng.nextInt(256));
  bytes[6] = bytes[6] & 15 | 64;
  bytes[8] = bytes[8] & 63 | 128;
  return [
    for (var i = 0; i < 16; i++)
      '${[4, 6, 8, 10].contains(i) ? "-" : ""}${bytes[i].toRadixString(16).padLeft(2, "0")}',
  ].join();
}

extension Configuration on Administration {
  Future<dynamic> configuration(
    List<String> input,
    String Function(String) prompt,
  ) async {
    final reveal = input.last == '--reveal';
    final words = reveal ? input.sublist(0, input.length - 1) : input;
    if (words.isEmpty ||
        reveal && !['view', 'read-set', 'inspect'].contains(words.first))
      return _configurationHelp;
    Future<Json> local(String type, Json data) async {
      if (_identity == null) throw StateError('Choose a device first');
      return _vault(
        _directory!,
        _label!,
        'project',
        prompt('Device password: '),
        'config',
        {
          'operation': {'type': type, ...data},
        },
      );
    }

    Future<Json> head(
      String set, {
      String? expected,
      String? historical,
    }) async {
      final result =
          await api(
                'GET',
                'sets/$set${historical == null ? "" : "/revisions/$historical"}',
              )
              as Json;
      if (result['set'] != set ||
          (expected ?? historical ?? result['revision'].toString()) !=
              result['revision'].toString()) {
        throw ApiError(409);
      }
      return result;
    }

    Future<void> environment(Json doc, String env) async {
      if (env == 'base') return;
      final rows =
          await api('GET', "admin/projects/${doc['project']}/environments")
              as List;
      if (!rows.any((e) => e['id'] == env)) throw ApiError(403);
    }

    Future<Json> access(String invite, String code) async {
      final record = await api('GET', 'access/$invite') as Json;
      if (record['binding'][3] != invite) throw StateError('Wrong invitation');
      return {'record': record, 'expected': code};
    }

    Future<dynamic> edit(String set, String revision, Json change) async {
      final doc = await head(set, expected: revision);
      if (change['environment'] != null)
        await environment(doc, change['environment']);
      if (['add', 'rename'].contains(change['action']))
        change['name'] = prompt('Entry name: ');
      if (['add', 'replace'].contains(change['action']))
        change['value'] = prompt('New value: ');
      final packet = await local('edit', {'head': doc, 'change': change});
      return api('PUT', 'sets/$set', packet);
    }

    switch (words) {
      case ['set-new', final project]:
        final set = _identifier();
        final packet = await local('new', {
          'project': project,
          'set': set,
          'title': prompt('Set title: '),
        });
        return api('POST', 'sets/projects/$project/$set', packet);
      case ['sets', final project]:
        return api('GET', 'sets/projects/$project');
      case ['history', final set]:
        return api('GET', 'sets/$set/history');
      case ['entry', final set, final rev, final kind, final env]:
        return edit(set, rev, {
          'action': 'add',
          'kind': kind,
          'environment': env,
        });
      case [final action, final set, final rev, final entry, final env]
          when ['override', 'inherit', 'exclude'].contains(action):
        return edit(set, rev, {
          'action': action == 'override' ? 'replace' : action,
          'entry': entry,
          'environment': env,
        });
      case [final action, final set, final rev, final entry]
          when ['rename', 'delete-entry'].contains(action):
        return edit(set, rev, {
          'action': action == 'rename' ? 'rename' : 'delete',
          'entry': entry,
        });
      case ['view', final set, final env, ...final extra]
          when extra.length <= 1:
        final doc = await head(set, historical: extra.firstOrNull);
        await environment(doc, env);
        final data = await local('show', {
          'head': doc,
          'environment': env,
          'reveal': reveal,
        });
        return {'revision': doc['revision'], 'environment': env, ...data};
      case [
        'share',
        final set,
        final rev,
        final invite,
        final code,
        final rights,
      ]:
        final packet = await local('share', {
          'head': await head(set, expected: rev),
          'access': await access(invite, code),
          'rights': (rights.split(',')..sort()).join(','),
          'grant': _identifier(),
        });
        return api('PUT', 'sets/$set/grants/$invite', packet);
      case ['unshare', final set, final invite]:
        return api('DELETE', 'sets/$set/grants/$invite');
      case ['grants', final set]:
        return api('GET', 'sets/$set/grants');
      case ['read-set', final set, final invite, final code]:
        final packet =
            await api('GET', 'sets/$set/grants/$invite/read') as Json;
        final material = await access(invite, code);
        final data = await local('read', {
          'set': set,
          'access': material,
          'view': packet,
          'reveal': reveal,
        });
        return {
          'revision': int.parse(packet['context'][2]),
          'environment': material['record']['binding'][1],
          ...data,
        };
      case [
            'propose',
            final set,
            final invite,
            final code,
            final kind,
            final entry,
          ]
          when ['config', 'secret'].contains(kind):
        final view = await api('GET', 'sets/$set/grants/$invite/$kind.write');
        final packet = await local('propose', {
          'set': set,
          'access': await access(invite, code),
          'view': view,
          'kind': kind,
          'proposal': _identifier(),
          'entry': entry,
          'value': prompt('New value: '),
        });
        return api('POST', 'sets/$set/grants/$invite/proposals', packet);
      case ['pending', final set]:
        return api('GET', 'sets/$set/proposals');
      case ['reject', final set, final id]:
        return api('DELETE', 'sets/$set/proposals/$id');
      case [final action, final set, ...final args]
          when (action == 'inspect' && args.length == 2) ||
              (action == 'apply' && args.length == 3):
        final apply = action == 'apply';
        final id = args[args.length - 2];
        final doc = await head(set, expected: apply ? args.first : null);
        final path = 'sets/$set/proposals/$id';
        final evidence = await api('GET', path);
        final result = await local('review', {
          'access': await access(evidence['invitation'], args.last),
          'head': doc,
          'view': evidence['view'],
          'proposal': evidence['proposal'],
          'id': id,
          'apply': apply,
          'reveal': reveal,
        });
        if (!apply) return result;
        return api('PUT', path, result);
      default:
        return '$_help\n$_configurationHelp';
    }
  }
}
