part of 'workspace.dart';

/// The host is the only process allowed to read adapter paths. All secret
/// comparisons and changes run on the owner device with its selected account.
class DirectRotationSession {
  final RotationChannel _channel;
  final Account _account;
  final _client = http.Client();
  final String project, environment;
  late final List<Json> _items;
  int _next = 0;
  bool _closed = false, _busy = false;
  final Map<String, DirectSnapshot> _results = {};
  DirectRotationSession._(
    this.project,
    this.environment,
    this._account,
    this._channel,
  );
  void _close() {
    if (_closed) return;
    _closed = true;
    _channel.close();
    _client.close();
    _results.clear();
  }

  Future<Json> _call(Json message) async {
    if (_closed) throw const Failure(476);
    final seq = _next++;
    try {
      final packet = await _channel.seal(message, seq);
      final req =
          http.Request(
              'POST',
              Uri.http('127.0.0.1:${_channel.port}', '/rotation'),
            )
            ..followRedirects = false
            ..headers['Content-Type'] = 'application/octet-stream'
            ..bodyBytes = ascii.encode(packet);
      final res = await _client.send(req).timeout(const Duration(seconds: 38));
      if (res.statusCode != 200) throw const Failure(476);
      final raw = <int>[];
      await for (final bytes in res.stream.timeout(
        const Duration(seconds: 5),
      )) {
        if (raw.length + bytes.length > 524288) throw const Failure(476);
        raw.addAll(bytes);
      }
      final decoded = await _channel.open(
        ascii.decode(raw),
        seq,
        replyTo: RotationChannel.responseTo(packet),
      );
      if (decoded['rejected'] == true) throw const Rejected();
      return decoded['result'] as Json;
    } on Rejected {
      rethrow;
    } catch (_) {
      _close();
      throw const Failure(476);
    }
  }
}

class DirectSnapshot {
  final Json item, result;
  final String receipt;
  final ChangeSummary? approval;
  final Map<String, Map<String, String>> observations;
  final int checked;
  final int? sourceRevision;
  DirectSnapshot(
    this.item,
    this.result,
    this.receipt,
    this.checked, {
    this.sourceRevision,
    this.approval,
    this.observations = const {},
  });
  String get status => result['status'];
  String get phase => result['phase'];
  bool get idle => phase == 'verified' || phase == 'initial';
  bool get retirement => status == 'ready-to-retire';
  bool get blocked =>
      ['revision-drift', 'queued', 'blocked'].contains(status) ||
      approval != null &&
          !approval!.canPublish &&
          approval!.state != 'published';
  String? get action => blocked
      ? null
      : retirement
      ? 'Retire previous'
      : idle
      ? 'Start rotation'
      : phase == 'retiring'
      ? 'Verify revocation'
      : approval?.canPublish == true
      ? 'Publish and deploy'
      : phase == 'deploying'
      ? 'Check deployments'
      : 'Resume rotation';
}

extension StoredRotations on ConnectedWorkspace {
  void disconnectRotation() {
    _direct?._close();
    _direct = null;
  }

  DirectRotationSession? directSession(String project, String environment) {
    final s = _direct;
    return s != null &&
            !s._closed &&
            s._account == _keys &&
            s.project == project &&
            s.environment == environment
        ? s
        : null;
  }

  Future<void> connectRotation(
    Json doc,
    String environment,
    String code,
  ) async {
    final account = _keys!;
    final project = id(doc['project']), env = id(environment);
    await head(project, doc['set'], revision: doc['revision']);
    if (account != _keys) throw const Failure(409);
    DirectRotationSession? session;
    try {
      final s = session = DirectRotationSession._(
        project,
        env,
        account,
        RotationChannel.pair(code.trim()),
      );
      final config = await s._call({
        'op': 'describe',
        'project': project,
        'environment': env,
        'owner': _fingerprint,
      });
      requireRotation(
        account == _keys &&
            config['project'] == project &&
            config['environment'] == env,
      );
      s._items = (config['secrets'] as List).cast<Json>();
      requireRotation(s._items.isNotEmpty && s._items.length <= 64);
      final seen = <String>{};
      for (final item in s._items) {
        id(item['set']);
        requireRotation(
          seen.add(id(item['binding'])) &&
              validReceipt(item['plan']) &&
              RegExp(r'^[a-f0-9]{32}$').hasMatch(item['entry']),
        );
        RotationSchedule(item);
        for (final t in item['targets']) {
          id(t['id']);
          id(t['set']);
          id(t['subject']);
          requireRotation(validReceipt(t['pin']));
        }
      }
      disconnectRotation();
      _direct = s;
    } catch (_) {
      session?._close();
      throw const Failure(476);
    }
  }

  List<({Json item, DirectSnapshot? snapshot})> directItems(
    Json doc,
    String environment,
  ) {
    final s = directSession(doc['project'], environment);
    if (s == null) return [];
    return [
      for (final item in s._items)
        if (item['set'] == doc['set'])
          (
            item: item,
            snapshot:
                s._results[item['binding']]?.sourceRevision == doc['revision']
                ? s._results[item['binding']]
                : null,
          ),
    ];
  }

  Future<DirectSnapshot> runDirect(
    Json doc,
    String environment,
    String binding, {
    DirectSnapshot? advance,
  }) async {
    final s = directSession(doc['project'], environment);
    if (s == null || s._busy) throw const Failure(476);
    final item = s._items.singleWhere(
      (t) => t['binding'] == binding && t['set'] == doc['set'],
    );
    if (advance != null &&
        (s._results[binding] != advance ||
            advance.action == null ||
            advance.sourceRevision != doc['revision']))
      throw const Failure(409);
    s._busy = true;
    s._results.remove(binding);
    try {
      await head(s.project, doc['set'], revision: doc['revision']);
      final job = _DirectJob(this, s, item);
      await job.read();
      if (advance != null &&
          (advance.receipt != job.parent || advance.phase != job.phase))
        throw const Failure(409);
      var queued = false;
      if (!job.activeCycle && advance != null) {
        for (final other in s._items) {
          if (other == item) continue;
          final active = _DirectJob(this, s, other);
          await active.read();
          if (active.activeCycle) {
            queued = true;
            break;
          }
        }
      }
      if (advance != null && !queued && !job.activeCycle) {
        // Check the independently pinned workload contacts before changing
        // either the provider or an encrypted configuration revision.
        for (final target in job.targets) {
          await job.principal(target);
        }
      }
      final result = await job.tick(
        advance == null || queued,
        startEarly: advance != null,
        allowRetirement: advance?.retirement == true,
      );
      if (queued) result['status'] = 'queued';
      if (advance == null && job.phase == 'deploying') {
        for (final target in job.targets) {
          final release = job.state['issued'][target['id']];
          if (release != null) {
            final data = await job.evidence(target, release);
            if (adoption(
                  data,
                  target,
                  environment,
                  job.state['heads'][target['set']],
                ) ==
                null) {
              result['status'] = 'awaiting-adoption';
            }
          }
        }
      }
      if ((job.phase == 'retiring' || job.phase == 'verified') &&
          job.state['policy'] == job.planId) {
        result['releases'] = job.state['issued'];
        result['checkedAtRetirement'] = true;
      }
      if (job.phase == 'verified') {
        requireRotation(
          job.state['verification']?['previous_status'] == 'revoked' &&
              job.state['verification']?['status'] == 'active',
        );
        // On the completion tick the schedule still describes the retired generation.
        if (result['status'] == 'verified') result.remove('schedule');
      }
      ChangeSummary? approval;
      if (job.phase == 'approval') {
        approval = await inspectChange(s.project, {
          'id': job.cycle,
          'target': job.source,
        });
        if (approval.message != 'Rotate credential ${job.cycle}')
          throw const Failure(463);
      }
      job.check();
      final snapshot = DirectSnapshot(
        item,
        result,
        job.parent,
        job.now,
        sourceRevision:
            job.phase == 'verified' && result['status'] != 'verified'
            ? doc['revision']
            : job.state['heads']?[doc['set']]?['revision'] ?? doc['revision'],
        approval: approval,
        observations: job.observations,
      );
      s._results[binding] = snapshot;
      return snapshot;
    } on Failure {
      rethrow;
    } catch (_) {
      throw const Failure(477);
    } finally {
      s._busy = false;
    }
  }
}

class _DirectJob extends OwnerRotation {
  final ConnectedWorkspace ws;
  final DirectRotationSession session;
  final observations = <String, Map<String, String>>{};
  _DirectJob(this.ws, this.session, Json item)
    : super(
        session.project,
        session.environment,
        ws._fingerprint!,
        item,
        RotationSchedule(item),
        item['plan'],
      );
  void check() {
    if (ws.directSession(project, env) != session ||
        !DateTime.now().isBefore(ws.api.expires))
      throw const Failure(409);
  }

  @override
  String newCycle() => _identifier();
  @override
  Future<dynamic> api(String verb, String path, [Json? data]) async {
    check();
    final result = await ws._request(verb, path, data);
    check();
    return result;
  }

  @override
  Future<Json> vault(String action, Json request) async {
    check();
    return session._account.config({
      'type': 'rotation',
      'request': {'action': action, ...request},
    });
  }

  @override
  Future<Json> adapter(Json request, [Json? target]) async {
    check();
    final response = await session._call(request);
    check();
    for (final k in ['op', 'binding', 'cycle']) {
      requireRotation(response[k] == request[k]);
    }
    return response;
  }

  @override
  Future<List> changes() async =>
      await api('GET', 'changes/sets/$source') as List;
  @override
  Future<void> publishChange() async {
    check();
    final info = await ws.inspectChange(project, {
      'id': cycle,
      'target': source,
    });
    if (info.message != 'Rotate credential $cycle' || !info.canPublish)
      throw const RotationConflict();
    check();
    await ws.decideChange(info, 'publish');
  }

  @override
  Future<Json> replace(int revision, String value, Json graph) async {
    check();
    final doc = await ws.head(project, source, revision: revision);
    final update = await ws.prepareEdit(doc, {
      'action': 'replace',
      'entry': item['entry'],
      'environment': env,
      'value': value,
    });
    check();
    final parents = update._batch['previous'] as Json;
    requireRotation(
      parents.length == graph.length &&
          parents.keys.every((k) => parents[k] == graph[k]),
    );
    return ws._publishBatch(
      source,
      project,
      update._batch,
      'Rotate credential $cycle',
      changeId: cycle,
    );
  }

  Future<Json> principal(Json target) async {
    check();
    final key = await session._call({
      'op': 'public',
      'binding': binding,
      'target': target['id'],
    });
    check();
    return agentPrincipal(
      target['client'],
      target['subject'],
      target['pin'],
      jsonEncode(key),
    );
  }

  @override
  Future<Json> publish(Json target, int revision) async {
    final contact = await principal(target);
    final doc = await ws.head(project, target['set'], revision: revision);
    check();
    final profile = ws.enrollWorkload(
      doc,
      env,
      target['client'],
      target['id'],
      contact,
      remember: false,
    );
    try {
      final issued = await ws.publishRelease(doc, env, profile);
      return {
        'release': issued.id,
        'receipt': issued.receipt,
        'readiness': issued.readiness,
        'revision': revision.toString(),
        'environment': env,
        'target': target['id'],
      };
    } on Failure catch (e) {
      if (e.status == 409) throw const RotationConflict();
      rethrow;
    }
  }

  @override
  Future<Json> evidence(Json target, Json release) async {
    check();
    final doc = await ws.head(
      project,
      target['set'],
      revision: int.parse(release['revision']),
    );
    final row = (await ws.releases(
      doc['set'],
      env,
    )).singleWhere((r) => r['id'] == release['release']);
    check();
    final data = await ws.inspectRelease(doc, env, row, release['receipt']);
    final now = DateTime.now();
    final reports = (data['observations'] as List).cast<Json>();
    final stats = observations[target['id']] = <String, String>{};
    for (final r in reports) {
      final status = observationStatus(r, data['current'], now).toLowerCase();
      r['status'] = status;
      if (r['mode'] == 'environment')
        stats.putIfAbsent(r['instance'], () => status);
    }
    return data;
  }

  @override
  Future<Json> validation(String set) async {
    check();
    final doc = await ws.head(project, set);
    final reports = await api('GET', 'agents/sets/$set/environments/$env');
    return ws._agent('inspect', {
      'head': doc,
      'environment': env,
      'reports': reports,
    });
  }
}
