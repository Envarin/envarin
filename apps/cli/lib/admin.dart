part of 'connect.dart';

const _help = '''
account | organization NAME DIRECTORY | personal NAME DIRECTORY
invite-member ORG SUBJECT | joins | join INVITE NAME DIRECTORY
members ORG | suspend ORG MEMBERSHIP | cancel-join ORG INVITE
recovery-pending | recovery-approve PROJECT NONCE exercise|restore|replace OWNER_PIN
recovery-schedule PROJECT DAYS [now] (0 disables future requests)
audit-head PROJECT | witness-add PROJECT CLIENT SUBJECT | witness-revoke PROJECT READER
audit-retention PROJECT ENV [DAYS] | audit-hold PROJECT ENV | audit-release PROJECT ENV HOLD_ID
audit-expire PROJECT ENV ARCHIVE WITNESS_PIN
rotation-check FILE | rotation-tick FILE | rotation-watch FILE SECONDS
access-reviews ENV | review-history ENV [AFTER_ORDINAL] | review-sweep ENV
review-schedule ENV CATEGORY MODE INTERVAL_SECONDS GRACE_SECONDS REASON_UUID
recertify ENV CATEGORY TARGET confirm|suspend|reinstate STAMP REASON_UUID
Categories are user, organization and service. Modes are advisory, mandatory and enforced.
projects | project ORG NAME | environments PROJECT | environment PROJECT NAME
archive PROJECT | seed PROJECT ENVIRONMENT
invite ENVIRONMENT SUBJECT ORG_OR_direct | invitations | accept INVITE
review INVITE | verify INVITE CODE | approve INVITE CODE
provision INVITE CODE | receive INVITE CODE | revoke-invite INVITE
Use the full code independently supplied by the recipient. Use single-word names.
''';

class Administration {
  final Connection connection;
  String? _identity;
  String? _fingerprint;
  Directory? _directory;
  String? _label;
  Administration(this.connection);

  void bind(Json selection, Directory directory, String label) {
    _identity = selection['relationship'];
    _fingerprint = selection['fingerprint'];
    _directory = directory;
    _label = label;
  }

  Future<dynamic> api(String method, String path, [Json? data]) => connection
      .request(method, '/v1/$path', relationship: _identity, data: data);

  Future<Json> _vault(
    Directory directory,
    String label,
    String action,
    String password,
    String operation,
    Json data,
  ) async {
    final peer = await Participant.vault(
      LabRole.member,
      action,
      directory,
      label,
      [password],
    );
    try {
      return await peer.request(operation, data) as Json;
    } finally {
      await peer.close();
    }
  }

  Future<dynamic> run(
    List<String> words,
    String Function(String) password,
  ) async {
    Future<Json> proof(String op, Json data) async {
      if (_identity == null) throw StateError('Select a device first');
      return _vault(
        _directory!,
        _label!,
        'project',
        password('Device password: '),
        op,
        data,
      );
    }

    Future<Json> root(String name, String directory) async {
      final result = await _vault(
        Directory(directory),
        'root',
        'list',
        password('Relationship password: '),
        'info',
        {},
      );
      return {'name': name, 'rootPin': result['identity']};
    }

    Future<dynamic> decide(
      String project,
      String env,
      String action, {
      String arg = '-',
      String? archive,
      String? pin,
    }) async {
      final path = 'audit/$project/retention/$env';
      final state = await api('GET', path) as Json;
      final id = newIdentifier();
      final signed = await proof('audit_decide', {
        'project': project,
        'env': env,
        'previous': state['previous'],
        'id': id,
        'action': action,
        'arg': arg,
        if (archive != null) 'archive': File(archive).absolute.path,
        if (pin != null) 'pin': pin,
      });
      final result = await api('POST', path, signed) as Json;
      if (result['previous'] != id) throw const Rejected();
      return {
        ...result,
        if (action == 'expire') 'archive': 'retained-$id.jsonl',
      };
    }

    Future<List<Json>> reviewQueue(String env) async {
      final rows = (await api('GET', 'access-reviews/$env') as List)
          .cast<Json>();
      for (final row in rows) {
        final raw = row['snapshot'] as String;
        if (sha256.convert(utf8.encode(raw)).toString() != row['stamp']) {
          throw const Rejected();
        }
        final snapshot = jsonDecode(raw) as Json;
        for (final field in [
          'category',
          'target',
          'mode',
          'period_seconds',
          'grace_seconds',
        ]) {
          if (snapshot[field] != row[field]) throw const Rejected();
        }
        if (snapshot['environment'] != env) throw const Rejected();
        row['snapshot'] = snapshot;
      }
      return rows;
    }

    Future<dynamic> review(
      String env,
      String category,
      String target,
      String action,
      String stamp,
      String reason, {
      String mode = '-',
      String period = '-',
      String grace = '-',
    }) async {
      final id = newIdentifier();
      final signed = await proof('access_review', {
        'env': env,
        'category': category,
        'target': target,
        'action': action,
        'stamp': stamp,
        'reason': reason,
        'id': id,
        'mode': mode,
        'period': period,
        'grace': grace,
      });
      final result = await api('POST', 'access-reviews/$env', signed) as Json;
      if (result['id'] != id) throw const Rejected();
      return result;
    }

    switch (words) {
      case ['recovery-pending']:
        return api('GET', 'continuity/pending');
      case ['recovery-schedule', final project, final days, ...final options]
          when options.isEmpty || options.length == 1 && options.first == 'now':
        return api('PUT', 'continuity/$project/schedule', {
          'days': int.parse(days),
          'startNow': options.isNotEmpty,
        });
      case [
            'recovery-approve',
            final project,
            final nonce,
            final kind,
            final owner,
          ]
          when {'exercise', 'restore', 'replace'}.contains(kind):
        final path = 'continuity/$project/vote';
        final data = await api('GET', path) as Json;
        final challenge = data['challenge'];
        if (challenge['nonce'] != nonce ||
            challenge['kind'] != kind ||
            data['capsule']['plan']['policy']['project'] != project)
          throw ApiError(412);
        final contribution = await proof('continuity', {
          'request': {
            'op': 'vote',
            'capsule': data['capsule'],
            'challenge': challenge,
            'expected': owner,
          },
        });
        await api('POST', path, contribution);
        return {'approved': nonce, 'purpose': kind};
      case ['rotation-check' || 'rotation-tick', final file]:
      case ['rotation-watch', final file, _]:
        if (_identity == null) throw const Rejected();
        final interval = words.length == 3 ? int.parse(words.last) : null;
        if (interval != null && (interval < 1 || interval > 86400))
          throw const Rejected();
        final input = File(file);
        if (await input.length() > 256 * 1024) throw const Rejected();
        final policy = RotationPolicy(
          jsonDecode(await input.readAsString()) as Json,
        );
        final unlock = password('Device password: ');
        while (true) {
          // Publishing any edit can invalidate a pending approval elsewhere
          // in the project. Give in-flight cycles priority over new work.
          final jobs = [
            for (final item in policy.secrets)
              _Rotation(this, policy, item, unlock),
          ];
          for (final job in jobs) {
            await job.read();
          }
          final results = <Json>[];
          var busy = jobs.any((job) => job.activeCycle);
          for (final job in jobs) {
            final queued =
                busy && !job.activeCycle && words.first != 'rotation-check';
            try {
              final result = await job.tick(
                queued || words.first == 'rotation-check',
              );
              if (queued && result['status'] != 'current')
                result['status'] = 'queued';
              results.add(result);
            } on ApiError catch (e) {
              if (e.status == 401) rethrow;
              results.add(job.result('blocked'));
            } on Object {
              results.add(job.result('blocked'));
            }
            busy = busy || job.activeCycle;
          }
          if (interval == null) return results;
          stdout.writeln(jsonEncode(results));
          await Future<void>.delayed(Duration(seconds: interval));
        }
      case ['access-reviews', final env]:
        return reviewQueue(env);
      case ['review-history', final env, ...final args] when args.length <= 1:
        final after = args.isEmpty ? 0 : int.parse(args.single);
        return api('GET', 'access-reviews/$env/history/$after');
      case ['review-sweep', final env]:
        return api('POST', 'access-reviews/$env/sweep');
      case [
        'review-schedule',
        final env,
        final category,
        final mode,
        final period,
        final grace,
        final reason,
      ]:
        final queue = await reviewQueue(env);
        final policy = queue.singleWhere(
          (r) => r['category'] == category && r['target'] == '-',
        );
        return review(
          env,
          category,
          '-',
          'schedule',
          policy['stamp'],
          reason,
          mode: mode,
          period: period,
          grace: grace,
        );
      case [
        'recertify',
        final env,
        final category,
        final target,
        final action,
        final stamp,
        final reason,
      ]:
        return review(env, category, target, action, stamp, reason);
      case ['audit-retention', final project, final env]:
        return api('GET', 'audit/$project/retention/$env');
      case ['audit-retention', final project, final env, final days]:
        return decide(project, env, 'policy', arg: days);
      case ['audit-hold', final project, final env]:
        return decide(project, env, 'hold');
      case ['audit-release', final project, final env, final id]:
        return decide(project, env, 'release', arg: id);
      case ['audit-expire', final project, final env, final archive, final pin]:
        return decide(project, env, 'expire', archive: archive, pin: pin);
      case ['audit-head', final project]:
        return api('GET', 'audit/$project/head');
      case ['witness-add', final project, final client, final subject]:
        return api('POST', 'audit/$project/readers', {
          'client': client,
          'subject': subject,
        });
      case ['witness-revoke', final project, final reader]:
        return api('DELETE', 'audit/$project/readers/$reader');
      case ['account']:
        return api('GET', 'admin/account');
      case ['organization', final name, final directory]:
        return api('POST', 'admin/organizations', await root(name, directory));
      case ['personal', final name, final directory]:
        return api('POST', 'admin/personal', await root(name, directory));
      case ['members', final org]:
        return api('GET', 'admin/organizations/$org/members');
      case ['invite-member', final org, final subject]:
        return api('POST', 'admin/organizations/$org/invitations', {
          'subject': subject,
        });
      case ['joins']:
        return api('GET', 'admin/joins');
      case ['join', final invite, final name, final directory]:
        return api('POST', 'admin/joins/$invite', await root(name, directory));
      case ['suspend', final org, final id]:
        return api('DELETE', 'admin/organizations/$org/members/$id');
      case ['cancel-join', final org, final id]:
        return api('DELETE', 'admin/organizations/$org/invitations/$id');
      case ['projects']:
        return api('GET', 'admin/projects');
      case ['project', final org, final name]:
        return api('POST', 'admin/organizations/$org/projects', {'name': name});
      case ['archive', final project]:
        return api('DELETE', 'admin/projects/$project');
      case ['environments', final project]:
        return api('GET', 'admin/projects/$project/environments');
      case ['environment', final project, final name]:
        return api('POST', 'admin/projects/$project/environments', {
          'name': name,
        });
      case ['seed', final project, final env]:
        final seed = await proof('seed', {
          'scope': [project, env, _fingerprint],
        });
        return api('PUT', 'access/environments/$env', seed);
      case ['invite', final env, final subject, final org]:
        return api('POST', 'admin/environments/$env/invitations', {
          'subject': subject,
          'organization': org == 'direct' ? null : org,
        });
      case ['invitations']:
        return api('GET', 'access');
      case ['revoke-invite', final id]:
        return api('DELETE', 'access/$id');
      case ['accept', final id]:
        return api('POST', 'access/$id/accept');
      case ['review', final id]:
        final record = await api('GET', 'access/$id') as Json;
        final binding = record['binding'] as List;
        if (binding[3] != id || binding[7] != _identity)
          throw StateError('Invitation mismatch');
        final review = await proof('review', {'record': record});
        return {
          ...review,
          'project': binding[0],
          'environment': binding[1],
          'recipient': binding[5],
          'organization': binding[6],
          'device': binding[9],
        };
      case [final action, final id, final code]
          when ['verify', 'approve', 'provision', 'receive'].contains(action):
        final record = await api('GET', 'access/$id') as Json;
        if (record['binding'][3] != id) throw StateError('Invitation mismatch');
        final signed = await proof(action, {
          'record': record,
          'expected': code,
        });
        if (action == 'receive') {
          await api('POST', 'access/$id/ack', signed);
          return {'verified': true, 'active': true};
        }
        return api('POST', 'access/$id/$action', signed);
      default:
        return configuration(words, password);
    }
  }
}
