part of 'connect.dart';

const _configurationHelp = '''
set-new PROJECT | sets PROJECT | history SET
crypto-health PROJECT [LOCAL_POLICY_FILE]
crypto-feed PROJECT ENV FILE [LOCAL_POLICY_FILE]
crypto-watch PROJECT ENV FILE SECONDS [LOCAL_POLICY_FILE]
entry SET REV config|secret base|ENV | override SET REV ENTRY base|ENV
inherit SET REV ENTRY ENV | exclude SET REV ENTRY ENV
rename SET REV ENTRY | delete-entry SET REV ENTRY
view SET base|ENV [REV] [--reveal]
schema-import SET REV repository|project|ENV FILE
schema-remove SET REV repository|project|ENV
schema-check SET ENV FILE (preview a repository schema)
readiness SET ENV [REV]
agent-add SET REV ENV CLIENT SUBJECT AGENT_PIN PUBLIC_FILE [CI_CLIENT CI_SUBJECT CI_PIN CI_PUBLIC_FILE]
agent-redistribute SET REV ENV CLIENT SUBJECT AGENT_PIN PUBLIC_FILE
agent-rotate SET REV ENV CLIENT SUBJECT AGENT_PIN PUBLIC_FILE POLICY_FILE
agents SET | agent-status SET ENV | agent-remove SET REV BINDING
ci-authorize SET REV ENV CLIENT SUBJECT MACHINE_PIN PUBLIC_FILE
ci-grants SET | ci-revoke SET GRANT | ci-submissions SET
ci-review SET SUBMISSION RECEIPT
ci-apply SET REV SUBMISSION RECEIPT [--accept-breaking]
references SET ENV | ref-default SET REV ENV live|pinned
include SET REV ENV SOURCE MODE [SECRET_IDS_OR_-] [--prefix]
reference SET REV ENV SOURCE MODE config|secret ENTRY [--alias]
ref-mode SET REV REF MODE | ref-pin SET REV REF SOURCE SOURCE_REV | unlink SET REV REF
Prefix a reference change with preview to list affected sets without saving.
MODE is live, pinned or inherit. Secret IDs are comma-separated. Prefix and alias use hidden prompts.
policy ENV | policy ENV immediate|commit [SET] | policy ENV approval COUNT [INTERNAL_MIN] [SET]
reviewer-add INVITE CODE | reviewer-remove INVITE
changes SET | change SET CHANGE | publish-change SET CHANGE | cancel-change SET CHANGE
reviews INVITE | review-change INVITE CODE CHANGE
vote-change INVITE CODE CHANGE RECEIPT approve|reject
rollback SET REV OLDER_REV
rekey SET REV [chacha20]
share SET REV INVITE CODE RIGHTS [pinned|agent:BINDING] | grants SET | unshare SET INVITE
read-set SET INVITE CODE [--reveal]
propose SET INVITE CODE config|secret ENTRY
pending SET | inspect SET PROPOSAL CODE [--reveal]
apply SET REV PROPOSAL CODE | reject SET PROPOSAL
RIGHTS is a comma-separated selection of config.read,config.write,delivery.read,deployment.confirm,export,history.read,secret.compare,secret.name,secret.read,secret.write.
Use delivery.read with config.read for delivery activity metadata.
Use deployment.confirm with both reads and export to sign supplier deployment reports in Flutter.
Use history.read with config.read and delivery.read for recent value changes and authorizer names.
Use secret.compare with secret.name and owner delivery. It is separate from secret.read.
export SET REV ENV FORMAT FILE | verify-file SET REV ENV FORMAT FILE | exports SET
export-grant SET REV INVITE CODE FORMAT FILE | verify-grant SET REV INVITE CODE FORMAT FILE
Formats: shell dotenv docker pod ansible json. Plaintext exports require a new file.
A recipient needs config.read,export,secret.read to export or verify a file.
publish SET REV ENV TARGET CLIENT SUBJECT PIN PUBLIC_FILE
releases SET | withdraw SET RELEASE | reports SET RELEASE RECEIPT
trust-list SET ENV | trust-device SET ENV TARGET initial|PREVIOUS_ID FILE [SIGNED_FILE]
fleet-baseline SET ENV LABEL PCRS FROM_DIGEST TO_DIGEST
fleet-group SET ENV LABEL TARGET[,TARGET...]
fleet-rollout SET ENV GROUP BASELINE CANARIES BATCH SOAK_SECONDS TIMEOUT_SECONDS START_EPOCH RETIRE_EPOCH [POLICY_FILE]
fleet-request SET ENV ROLLOUT FILE | fleet-authorize SET ENV ROLLOUT PERMIT_FILE
fleet-health SET ENV|all | fleet-export SET ENV ROLLOUT TARGET SIGNED_FILE
fleet-control SET ENV pause|resume|cancel ROLLOUT HEAD
Use the UUID of an environment or the literal base. New shares follow the environment distribution policy. Explicit sharing approves all current entries within the chosen rights.
''';

String _identifier() => newIdentifier();

String newIdentifier() {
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
    String Function(String) prompt, {
    String? rotation,
    Json? expectedGraph,
  }) async {
    final reveal = input.last == '--reveal';
    final preview = input.first == 'preview';
    if (preview &&
        (input.length < 2 ||
            ![
              'include',
              'reference',
              'ref-mode',
              'ref-pin',
              'ref-default',
              'unlink',
            ].contains(input[1])))
      return _configurationHelp;
    final words = input.sublist(
      preview ? 1 : 0,
      input.length - (reveal ? 1 : 0),
    );
    if (words.isEmpty ||
        reveal && !['view', 'read-set', 'inspect'].contains(words.first))
      return _configurationHelp;
    String? commandPassword;
    Future<Json> local(String type, Json data, [String? unlock]) async {
      if (_identity == null) throw StateError('Choose a device first');
      return _vault(
        _directory!,
        _label!,
        'project',
        commandPassword = unlock ?? prompt('Device password: '),
        'config',
        {
          'operation': {'type': type, ...data},
        },
      );
    }

    Future<Json?> cover(
      String project, {
      Json updates = const {},
      Json? policy,
    }) async {
      final plan = await api('GET', 'continuity/$project/plan') as Json;
      if (plan.isEmpty) return null;
      final scope = plan['policy'] as Json;
      if (scope['project'] != project || scope['membership'] != _identity)
        throw ApiError(403);
      final snapshot = await coverageSnapshot(
        api,
        project,
        _identity!,
        scope['device'],
        updates: updates,
        policy: policy,
      );
      return _vault(
        _directory!,
        _label!,
        'project',
        commandPassword ?? prompt('Device password: '),
        'continuity',
        {
          'request': {'op': 'cover', 'snapshot': snapshot, 'plan': plan},
        },
      );
    }

    final distribution = Distribution(
      (method, path, [data]) async {
        if (method == 'PUT' &&
            path.startsWith('sets/distribution/') &&
            data != null) {
          final coverage = await cover(data['context'][0], policy: data);
          if (coverage != null) data = {'payload': data, 'coverage': coverage};
        }
        return api(method, path, data);
      },
      (request) => local('distribution', {'request': request}, commandPassword),
    );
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

    Future<Json> governance(String action, Json data) => local('governance', {
      'request': {'action': action, ...data},
    });

    Future<dynamic> submit(String path, Json head, Json batch) async {
      // Validation diagnostics must never be submitted as a change.
      if (batch['status'] == 'blocked') return batch;
      final coverage = await cover(head['project'], updates: batch['updates']);
      if (coverage != null) batch = {...batch, 'coverage': coverage};
      try {
        return await distribution.published(
          await api('PUT', path, batch) as Json,
        );
      } on ApiError catch (e) {
        if (e.status != 428 || e.details == null) rethrow;
        final policy = e.details!;
        final reviewers = <Json>[];
        for (final row in policy['reviewers']) {
          reviewers.add({
            'access': await access(row['invitation'], row['code']),
            'mandate': row['mandate'],
          });
        }
        final immediate = (policy['requirements'] as Map).isEmpty;
        if (!immediate)
          stderr.writeln(
            'The owner and any assigned reviewers can read this message (${reviewers.length} reviewer devices). Omit variable names and values.',
          );
        final notes = await governance('write', {
          'id': rotation ?? _identifier(),
          'project': head['project'],
          'set': head['set'],
          'scope': batch['scope'],
          'digest': batch['digest'],
          'stamp': policy['stamp'],
          'revisions': {
            for (final entry in (batch['updates'] as Json).entries)
              entry.key: entry.value['context'][2],
          },
          'requirements': policy['requirements'],
          'message': immediate ? '' : prompt('Commit message: '),
          if (batch.containsKey('agents'))
            'organization': policy['organization'],
          'reviewers': reviewers,
        });
        return distribution.published(
          await api('PUT', path, {...batch, 'governance': notes}) as Json,
        );
      }
    }

    Future<List> peers(String set) async =>
        await api('GET', 'sets/$set/peers') as List;

    Future<dynamic> reference(String set, String rev, Json change) async {
      final doc = await head(set, expected: rev);
      if (change['environment'] != null)
        await environment(doc, change['environment']);
      final batch = await local('reference', {
        'head': doc,
        'peers': await peers(set),
        'change': change,
      });
      if (batch['status'] == 'blocked') return batch;
      if (preview)
        return {
          'preview': true,
          'affected': (batch['updates'] as Map).keys.toList(),
        };
      return submit('sets/$set', doc, batch);
    }

    Future<dynamic> edit(String set, String revision, Json change) async {
      final doc = await head(set, expected: revision);
      if (change['environment'] != null)
        await environment(doc, change['environment']);
      if (['add', 'rename'].contains(change['action']))
        change['name'] = prompt('Entry name: ');
      if (['add', 'replace'].contains(change['action']))
        change['value'] = prompt('New value: ');
      final packet = await local('edit', {
        'head': doc,
        'peers': await peers(set),
        'change': change,
      });
      if (expectedGraph != null && packet['status'] != 'blocked') {
        final parents = packet['previous'] as Json;
        requireRotation(
          parents.length == expectedGraph.length &&
              parents.keys.every((k) => parents[k] == expectedGraph[k]),
        );
      }
      return submit('sets/$set', doc, packet);
    }

    Future<Json> deploy(String action, Json request) => local('deploy', {
      'request': {'action': action, ...request},
    });

    Future<Json> pipeline(String action, Json request) => local('ci', {
      'request': {'action': action, ...request},
    });

    Future<Json> agent(String action, Json request) => local('agent', {
      'request': {'action': action, ...request},
    });
    Future<Json> principal(List<String> args) async {
      final [client, subject, pin, file] = args;
      final key = File(file);
      if (await key.length() > 8192) throw const Rejected();
      return {
        'client': client,
        'subject': subject,
        'expected': pin,
        'key': jsonDecode(await key.readAsString()),
      };
    }

    Future<dynamic> reports(String set, String env) =>
        api('GET', 'agents/sets/$set/environments/$env');
    switch (words) {
      case [
            'agent-redistribute',
            final set,
            final rev,
            final env,
            ...final args,
          ]
          when args.length == 4:
      case ['agent-rotate', final set, final rev, final env, ...final args]
          when args.length == 5:
      case ['agent-add', final set, final rev, final env, ...final args]
          when args.length == 4 || args.length == 8:
        if (env == 'base') throw const Rejected();
        final doc = await head(set, expected: rev);
        await environment(doc, env);
        final policy = words.first == 'agent-rotate'
            ? await AgentRotationPolicy.read(args.last)
            : null;
        stderr.writeln(
          policy != null
              ? 'Delegate this provider binding and rollout policy for up to 30 days. Emergency rotation enabled: ${policy.doc["emergency"]}.'
              : words.first == 'agent-redistribute'
              ? 'For up to 30 days this Agent can decrypt the set title, all effective values and secrets, defaults and delegated sharing rules for this environment. Only explicitly delegated shares will be renewed.'
              : 'This Agent can decrypt effective names, values, secrets and applicable rules for this environment for up to 30 days.',
        );
        final id = _identifier();
        final batch = await agent('enroll', {
          'head': doc,
          'peers': await peers(set),
          'environment': env,
          'id': id,
          'instance': await principal(args.sublist(0, 4)),
          if (words.first == 'agent-redistribute') 'redistribute': true,
          if (policy != null)
            'rotation': policy.scope(doc['project'], set, env),
          if (args.length == 8) 'pipeline': await principal(args.sublist(4)),
        });
        final response = await submit('sets/$set', doc, batch) as Json;
        return response['status'] == 'blocked'
            ? response
            : {...response, 'binding': id, 'owner': _fingerprint};
      case ['agents', final set]:
        return agent('list', {'head': await head(set)});
      case ['agent-status', final set, final env]:
        final doc = await head(set);
        await environment(doc, env);
        return agent('inspect', {
          'head': doc,
          'environment': env,
          'reports': await reports(set, env),
        });
      case ['agent-remove', final set, final rev, final id]:
        final doc = await head(set, expected: rev);
        final batch = await agent('remove', {
          'head': doc,
          'peers': await peers(set),
          'id': id,
        });
        return submit('sets/$set', doc, batch);

      case [
        'ci-authorize',
        final set,
        final rev,
        final env,
        final client,
        final subject,
        final pin,
        final file,
      ]:
        if (env == 'base') throw const Rejected();
        final doc = await head(set, expected: rev);
        await environment(doc, env);
        final publicFile = File(file);
        if (await publicFile.length() > 8192) throw const Rejected();
        final key = jsonDecode(await publicFile.readAsString()) as Json;
        final id = _identifier();
        stderr.writeln(
          'The pipeline can read the installed repository contract, including names and defaults, and the aggregate readiness result.',
        );
        final sealed = await pipeline('authorize', {
          'head': doc,
          'environment': env,
          'client': client,
          'subject': subject,
          'expected': pin,
          'machine': key,
          'id': id,
        });
        final response = await api('POST', 'ci/sets/$set/grants', {
          'machine': key,
          'packet': sealed['packet'],
        });
        if (response['receipt'] != sealed['receipt'] || response['grant'] != id)
          throw const Rejected();
        return {'grant': id, 'owner': sealed['owner'], 'revision': rev};
      case ['ci-grants', final set]:
        return api('GET', 'ci/sets/$set/grants');
      case ['ci-revoke', final set, final grant]:
        return api('DELETE', 'ci/sets/$set/grants/$grant');
      case ['ci-submissions', final set]:
        return api('GET', 'ci/sets/$set/submissions');
      case [final action, final set, ...final args]
          when (action == 'ci-review' && args.length == 2) ||
              (action == 'ci-apply' &&
                  (args.length == 3 ||
                      args.length == 4 && args.last == '--accept-breaking')):
        final apply = action == 'ci-apply';
        final id = args[apply ? 1 : 0];
        final doc = await head(set, expected: apply ? args.first : null);
        final record = await api('GET', 'ci/sets/$set/submissions/$id');
        final result = await pipeline('review', {
          'head': doc,
          'peers': apply ? await peers(set) : [],
          'grant': record['grant'],
          'packet': record['packet'],
          'preview': record['preview'],
          'id': id,
          'receipt': args[apply ? 2 : 1],
          'apply': apply,
          'accept_breaking': apply && args.length == 4,
        });
        if (!apply) return result;
        return submit('sets/$set', doc, result);
      case [final action, final set, final env, ...final args]
          when (action == 'readiness' && args.length <= 1) ||
              (action == 'schema-check' && args.length == 1):
        if (env == 'base') throw const Rejected();
        final previewSchema = action == 'schema-check';
        final doc = await head(
          set,
          historical: previewSchema ? null : args.firstOrNull,
        );
        await environment(doc, env);
        return local('readiness', {
          'head': doc,
          'environment': env,
          if (previewSchema) 'candidate': await readSchema(File(args.single)),
        });
      case [final action, final set, final rev, final layer, ...final args]
          when (action == 'schema-import' && args.length == 1) ||
              (action == 'schema-remove' && args.isEmpty):
        final doc = await head(set, expected: rev);
        if (!['repository', 'project'].contains(layer)) {
          if (layer == 'base') throw const Rejected();
          await environment(doc, layer);
        }
        final batch = await local('schema', {
          'head': doc,
          'peers': await peers(set),
          'layer': layer,
          if (action == 'schema-import')
            'contract': await readSchema(File(args.single)),
        });
        return submit('sets/$set', doc, batch);
      case ['policy', final env]:
        return api('GET', 'changes/policy/$env');
      case ['policy', final env, final mode, ...final options]:
        final args = options.toList();
        final count = mode == 'approval' ? int.parse(args.removeAt(0)) : 0;
        final minimum =
            mode == 'approval' &&
                args.isNotEmpty &&
                int.tryParse(args.first) != null
            ? int.parse(args.removeAt(0))
            : 0;
        if (args.length > 1) return _configurationHelp;
        return api('PUT', 'changes/policy/$env', {
          'mode': mode,
          'approvals': count,
          'internal': minimum,
          'set': args.firstOrNull,
        });
      case ['reviewer-add', final invite, final code]:
        final proof = await governance('nominate', {
          'access': await access(invite, code),
        });
        return api('PUT', 'changes/reviewers/$invite', proof);
      case ['reviewer-remove', final invite]:
        return api('DELETE', 'changes/reviewers/$invite');
      case ['changes', final set]:
        return api('GET', 'changes/sets/$set');
      case ['reviews', final invite]:
        return api('GET', 'changes/reviews/$invite');
      case ['publish-change', final set, final id]:
        final data = await api('GET', 'changes/sets/$set/$id') as Json;
        final release = data['delegated'] == true
            ? await governance('publish', {
                'id': id,
                'set': set,
                'packet': data['packet'],
              })
            : null;
        return distribution.published(
          await api('POST', 'sets/$set/changes/$id/publish', release) as Json,
        );
      case ['cancel-change', final set, final id]:
        return api('DELETE', 'changes/sets/$set/$id');
      case ['change', final set, final id]:
        final data = await api('GET', 'changes/sets/$set/$id') as Json;
        final info = await governance('inspect', {
          'id': id,
          'packet': data.remove('packet'),
        });
        return {...data, ...info};
      case [final action, final invite, final code, final id, ...final options]
          when (action == 'review-change' && options.isEmpty) ||
              (action == 'vote-change' && options.length == 2):
        final path = 'changes/reviews/$invite/$id';
        final data = await api('GET', path) as Json;
        final proof = await governance('inspect', {
          'id': id,
          'packet': data.remove('packet'),
          'access': await access(invite, code),
          'expected': options.firstOrNull,
          'decision': options.lastOrNull,
        });
        if (options.isEmpty) return {...data, ...proof};
        return api('POST', '$path/${options.last}', proof);
      case ['rollback', final set, final rev, final older]:
        final doc = await head(set, expected: rev);
        final batch = await local('restore', {
          'head': doc,
          'peers': await peers(set),
          'snapshot': await head(set, historical: older),
        });
        return submit('sets/$set', doc, batch);
      case ['references', final set, final env]:
        final doc = await head(set);
        await environment(doc, env);
        return local('references', {
          'head': doc,
          'peers': await peers(set),
          'environment': env,
        });
      case ['ref-default', final set, final rev, final env, final mode]:
        return reference(set, rev, {
          'action': 'default',
          'environment': env,
          'mode': mode,
        });
      case [
            'include',
            final set,
            final rev,
            final env,
            final source,
            final mode,
            ...final options,
          ]
          when options.length <= 1 ||
              (options.length == 2 && options.last == '--prefix'):
        final prefix = options.lastOrNull == '--prefix';
        final ids = options.firstOrNull;
        return reference(set, rev, {
          'action': 'link',
          'environment': env,
          'source': source,
          'mode': mode,
          'selection': {
            'type': 'set',
            'prefix': prefix ? prompt('Name prefix: ') : '',
            'secrets': ids == null || ids == '-' || ids == '--prefix'
                ? []
                : ids.split(','),
          },
        });
      case [
            'reference',
            final set,
            final rev,
            final env,
            final source,
            final mode,
            final kind,
            final entry,
            ...final options,
          ]
          when options.isEmpty ||
              (options.length == 1 && options.first == '--alias'):
        return reference(set, rev, {
          'action': 'link',
          'environment': env,
          'source': source,
          'mode': mode,
          'selection': {
            'type': 'entry',
            'entry': entry,
            'kind': kind,
            'alias': options.isEmpty ? null : prompt('Entry alias: '),
          },
        });
      case ['ref-mode', final set, final rev, final id, final mode]:
        return reference(set, rev, {
          'action': 'mode',
          'reference': id,
          'mode': mode,
        });
      case [
        'ref-pin',
        final set,
        final rev,
        final id,
        final source,
        final version,
      ]:
        return reference(set, rev, {
          'action': 'pin',
          'reference': id,
          'snapshot': await head(source, historical: version),
        });
      case ['unlink', final set, final rev, final id]:
        return reference(set, rev, {'action': 'remove', 'reference': id});
      case [final action, final set, final rev, ...final args]
          when (['export', 'verify-file'].contains(action) &&
                  args.length == 3) ||
              (['export-grant', 'verify-grant'].contains(action) &&
                  args.length == 4):
        final verify = action.startsWith('verify');
        if (!verify)
          stderr.writeln(
            'Warning: exported plaintext leaves Envarin protection. Use a private directory.',
          );
        final Json snapshot;
        final String env;
        final String source;
        if (args.length == 3) {
          final doc = await head(set, expected: rev);
          await environment(doc, args.first);
          env = args.first;
          source = 'owner';
          snapshot = await deploy('snapshot', {
            'head': doc,
            'environment': args.first,
          });
        } else {
          final invite = args.first;
          final view = await api('GET', 'sets/$set/grants/$invite/export');
          final binding = await access(invite, args[1]);
          env = binding['record']['binding'][1];
          source = invite;
          snapshot = await local('export', {
            'set': set,
            'revision': int.parse(rev),
            'access': binding,
            'view': view,
          });
        }
        final format = args[args.length - 2];
        final content = renderExport(
          (snapshot['values'] as Map).cast<String, String>(),
          format,
        );
        if (verify)
          return {
            'revision': rev,
            'measurement': 'file',
            'result': await matchesFile(args.last, content)
                ? 'match'
                : 'mismatch',
          };
        await savePrivate(args.last, content);
        // The local file already exists even if the audit acknowledgment is lost.
        var acknowledged = false;
        try {
          await api('POST', 'sets/$set/exports/$rev/$env/$format/$source');
          acknowledged = true;
        } on Object {
          stderr.writeln('File created. Export acknowledgment unavailable.');
        }
        return {
          'revision': rev,
          'exported': format,
          'acknowledged': acknowledged,
        };
      case ['exports', final set]:
        return api('GET', 'sets/$set/exports');
      case [
        'publish',
        final set,
        final rev,
        final env,
        final target,
        final client,
        final subject,
        final pin,
        final file,
      ]:
        final doc = await head(set, expected: rev);
        await environment(doc, env);
        final publicFile = File(file);
        if (await publicFile.length() > 8192) throw const Rejected();
        final key = jsonDecode(await publicFile.readAsString()) as Json;
        final id = _identifier();
        final sealed = await deploy('publish', {
          'reports': await reports(set, env),
          'head': doc,
          'environment': env,
          'target': target,
          'client': client,
          'subject': subject,
          'id': id,
          'expected': pin,
          'workload': key,
        });
        final response = await api('POST', 'releases/sets/$set', {
          'workload': key,
          'packet': sealed['packet'],
        });
        if (response['receipt'] != sealed['receipt'] ||
            response['release'] != id)
          throw const Rejected();
        return {
          'release': id,
          'readiness': sealed['packet']['context'][11],
          'receipt': sealed['receipt'],
          'revision': rev,
          'target': target,
          'environment': env,
        };
      case [final command, final set, final env, final plan, final file]
          when command == 'fleet-request' || command == 'fleet-authorize':
        final route =
            'fleet/sets/$set/environments/$env/rollouts/$plan/governance';
        if (command == 'fleet-request') {
          final request = await api('GET', route);
          await savePrivate(file, jsonEncode(request));
          return {
            'id': plan,
            'head': request['head'],
            'released': request['released'],
          };
        }
        final permit = File(file);
        if (await permit.length() > 65536) throw const Rejected();
        return api(
          'POST',
          route,
          jsonDecode(await permit.readAsString()) as Json,
        );
      case ['fleet-health', final set, 'all']:
        final project = (await head(set))['project'] as String;
        final environments =
            await api('GET', 'admin/projects/$project/environments') as List;
        return fleetProjectHealth(
          project,
          environments,
          (id) async =>
              await api('GET', 'fleet/sets/$set/environments/$id') as Json,
        );
      case ['fleet-health', final set, final env]:
        return api('GET', 'fleet/sets/$set/environments/$env');
      case [
        'fleet-export',
        final set,
        final env,
        final plan,
        final target,
        final file,
      ]:
        final doc = await head(set);
        final stage = await api(
          'GET',
          'fleet/sets/$set/environments/$env/rollouts/$plan/stages/$target',
        );
        final packet = await deploy('fleet_export', {
          'project': doc['project'],
          'environment': env,
          'target': target,
          'stage': stage,
        });
        await savePrivate(file, jsonEncode(packet));
        return {'id': packet['fields'][3], 'target': target};
      case [final command, final set, final env, ...final args]
          when const [
            'fleet-group',
            'fleet-baseline',
            'fleet-rollout',
            'fleet-control',
          ].contains(command):
        final doc = await head(set);
        await environment(doc, env);
        final path = 'fleet/sets/$set/environments/$env';
        final List<String> action;
        Json? inputs;
        switch ((command, args)) {
          case ('fleet-group', [final label, final targets]):
            action = ['group', label, ...targets.split(',')];
          case (
            'fleet-baseline',
            [final label, final pcrs, final from, final to],
          ):
            action = ['baseline', label, pcrs, from, to];
          case (
                'fleet-rollout',
                [
                  final group,
                  final baseline,
                  final canaries,
                  final batch,
                  final soak,
                  final timeout,
                  final start,
                  final retire,
                  ...final policy,
                ],
              )
              when policy.length <= 1:
            action = [
              'rollout',
              group,
              baseline,
              canaries,
              batch,
              soak,
              timeout,
              start,
              retire,
            ];
            inputs = await api('GET', '$path/prepare/$group/$baseline') as Json;
            if (inputs.remove('governance') != null) throw const Rejected();
            if (policy.isNotEmpty) {
              final file = File(policy.single);
              if (await file.length() > 8192) throw const Rejected();
              inputs['governance'] =
                  jsonDecode(await file.readAsString()) as List;
            }
          case ('fleet-control', [final op, final plan, final previous])
              when const ['pause', 'resume', 'cancel'].contains(op):
            action = [op, plan, previous];
          default:
            throw const Rejected();
        }
        final id = _identifier();
        final packet = await deploy('fleet', {
          'fields': [doc['project'], env, id, ...action],
          if (inputs != null) 'inputs': inputs,
        });
        final reply = await api('POST', path, packet);
        if (reply['id'] != id) throw const Rejected();
        return reply;
      case ['trust-list', final set, final env]:
        return api('GET', 'releases/sets/$set/trust/$env');
      case [
            'trust-device',
            final set,
            final env,
            final target,
            final predecessor,
            final path,
            ...final output,
          ]
          when output.length <= 1:
        final doc = await head(set);
        await environment(doc, env);
        final file = File(path);
        if (await file.length() > 8192) throw const Rejected();
        final policy = jsonDecode(await file.readAsString()) as Json;
        final id = _identifier();
        const keys = [
          'client',
          'subject',
          'pin',
          'ak',
          'pcrs',
          'digest',
          'seconds',
        ];
        final extended = policy.length != keys.length;
        if (!keys.every(policy.containsKey) ||
            !policy.keys.every(
              {...keys, 'purpose', 'silence', 'verifier', 'update'}.contains,
            ) ||
            policy['seconds'] is! int ||
            (extended &&
                (policy['purpose'] is! String ||
                    policy['silence'] is! int ||
                    (policy.containsKey('verifier') &&
                        policy['verifier'] is! String))))
          throw const Rejected();
        final update = policy['update'];
        if (policy.containsKey('update') &&
            (output.isEmpty ||
                predecessor == 'initial' ||
                policy['verifier'] == null ||
                policy['verifier'] == '-' ||
                update is! Json ||
                update.length != 3 ||
                update['digest'] is! String ||
                update['start'] is! int ||
                update['retire'] is! int))
          throw const Rejected();
        final packet = await deploy('trust', {
          'fields': [
            doc['project'],
            env,
            target,
            id,
            predecessor,
            for (final key in keys)
              key == 'seconds' ? policy[key].toString() : policy[key] as String,
            if (extended) ...[
              policy['purpose'],
              policy['silence'].toString(),
              policy['verifier'] ?? '-',
              if (update != null) ...[
                update['digest'],
                update['start'].toString(),
                update['retire'].toString(),
              ],
            ],
          ],
        });
        // Save before submitting so an interrupted POST cannot lose the
        // signed artifact. Install only after confirming the ID with the owner.
        if (output.isNotEmpty) {
          final owner = await deploy('key', {});
          await savePrivate(
            output.single,
            jsonEncode({...packet, 'owner': owner['contact']}),
          );
        }
        final reply = await api(
          'POST',
          'releases/sets/$set/trust/$env',
          packet,
        );
        if (reply['id'] != id) throw const Rejected();
        return reply;
      case ['releases', final set]:
        return api('GET', 'releases/sets/$set');
      case ['withdraw', final set, final id]:
        return api('DELETE', 'releases/sets/$set/$id');
      case ['reports', final set, final id, final receipt]:
        final record = await api('GET', 'releases/sets/$set/$id');
        final data = await deploy('evidence', {
          'id': id,
          'set': set,
          'receipt': receipt,
          'release': record['release'],
          'reports': record['reports'],
        });
        final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        for (final row in data['observations']) {
          final age = now - int.parse(row['observed']);
          final success = row.remove('success') as bool;
          row['status'] = record['current'] != true || age > 300 || age < -5
              ? 'stale'
              : row['mode'] == 'exit'
              ? (success ? 'succeeded' : 'failed')
              : (success ? 'match' : 'mismatch');
        }
        return {
          ...data,
          'current': record['current'],
          'evidence': data['observations'].isEmpty ? 'unavailable' : 'reported',
        };

      case [
            'crypto-watch',
            final project,
            final environment,
            final path,
            final seconds,
            ...final extra,
          ]
          when extra.length <= 1:
        final interval = int.parse(seconds);
        if (interval < 1 || interval > 86400) throw const Rejected();
        final unlock = prompt('Device password: ');
        while (true) {
          final result = await configuration([
            'crypto-feed',
            project,
            environment,
            path,
            ...extra,
          ], (_) => unlock);
          stdout.writeln(jsonEncode(result));
          await Future<void>.delayed(Duration(seconds: interval));
        }
      case ['crypto-health', final project, ...final files]
          when files.length <= 1:
      case ['crypto-feed', final project, ...final files]
          when files.length == 2 || files.length == 3:
        final feed = words.first == 'crypto-feed';
        final policy = files.length == (feed ? 2 : 0)
            ? <String, dynamic>{}
            : await readSchema(File(files.last));
        final snapshot =
            await api('GET', 'sets/projects/$project/inventory') as Json;
        final unlock = prompt('Device password: ');
        final verified = await local('inventory', {
          'project': project,
          'environments': snapshot['environments'],
          'heads': snapshot['heads'],
        }, unlock);
        final report = cryptoHealth(
          project,
          _fingerprint!,
          snapshot,
          verified,
          policy,
          DateTime.now().millisecondsSinceEpoch ~/ 1000,
        );
        if (!feed) return report;
        final observation = incidentObservation(report, files.first);
        final digest = sha256
            .convert(utf8.encode(jsonEncode(observation)))
            .toString();
        final proof = await _vault(
          _directory!,
          _label!,
          'project',
          unlock,
          'incident_sign',
          {'purpose': 'observation', 'pin': _fingerprint, 'digest': digest},
        );
        final destination = File(files[1]);
        if (await destination.exists()) {
          final previous = jsonDecode(await destination.readAsString()) as Json;
          final last = previous['body'];
          if (last['profile'] != observation['profile'] ||
              last['project'] != project ||
              last['environment'] != files.first ||
              last['observed_at'] >= observation['observed_at']) {
            throw const Rejected();
          }
        }
        final temp = File('${files[1]}.${newIdentifier()}');
        await savePrivate(
          temp.path,
          jsonEncode({'body': observation, 'proof': proof}),
        );
        try {
          await temp.rename(files[1]);
        } finally {
          if (await temp.exists()) await temp.delete();
        }
        return {
          'observed_at': observation['observed_at'],
          'status': observation['status'],
        };
      case ['set-new', final project]:
        final set = _identifier();
        final packet = await local('new', {
          'project': project,
          'set': set,
          'title': prompt('Set title: '),
        });
        final coverage = await cover(project, updates: {set: packet});
        return api(
          'POST',
          'sets/projects/$project/$set',
          coverage == null ? packet : {'payload': packet, 'coverage': coverage},
        );
      case ['sets', final project]:
        return api('GET', 'sets/projects/$project');
      case ['history', final set]:
        return api('GET', 'sets/$set/history');
      case ['rekey', final set, final rev]:
        return edit(set, rev, {'action': 'rekey', 'migrate': false});
      case ['rekey', final set, final rev, 'chacha20']:
        return edit(set, rev, {'action': 'rekey', 'migrate': true});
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
            ...final options,
          ]
          when options.isEmpty ||
              (options.length == 1 &&
                  (options.single == 'pinned' ||
                      options.single.startsWith('agent:'))):
        return distribution.share(
          await head(set, expected: rev),
          await access(invite, code),
          (rights.split(',')..sort()).join(','),
          pinned: options.firstOrNull == 'pinned',
          binding: options.firstOrNull?.startsWith('agent:') == true
              ? options.single.substring(6)
              : null,
        );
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
          'peers': apply ? await peers(set) : [],
          'id': id,
          'apply': apply,
          'reveal': reveal,
        });
        if (!apply) return result;
        return submit(path, doc, result);
      default:
        return '$_help\n$_configurationHelp';
    }
  }
}
