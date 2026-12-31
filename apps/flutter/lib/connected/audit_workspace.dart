part of 'workspace.dart';

const auditLimit = 64 * 1024 * 1024;

class AuditSnapshot {
  final String project;
  final List<Json> readers;
  final Json report;
  final String _frames;
  AuditSnapshot._(this.project, this.readers, this.report, this._frames);

  /// Match the exact public standby proof to the permanent audit row.
  /// The actor field commits PostgreSQL's JSONB tuple in audit_feed.
  String exerciseEvidence(Json receipt) {
    final nonce = id(receipt['nonce']);
    String digest(String text) => sha256.convert(utf8.encode(text)).toString();
    final proof = receipt['proof'] as Json;
    final hash = digest(
      [
        'envarin.poc/exercise-evidence-v1',
        project,
        nonce,
        receipt['successor'],
        receipt['expires'],
        proof['ed25519'],
        proof['ml_dsa_65'],
      ].join('|'),
    );
    final commitment = digest('["$project", "$project", "$hash", null, null]');
    final rows = events.where(
      (e) => e.action == 'recovery-exercised' && e.target == nonce,
    );
    if (rows.isEmpty) return 'No matching exercise in this history';
    if (rows.length != 1 || rows.single.fields[4] != commitment)
      throw const Failure(471);
    return rows.single.number <= (witness?['height'] ?? 0)
        ? 'Exercise independently witnessed'
        : 'Exercise recorded · awaiting witness';
  }

  Json get head => report['head'];
  Json? get witness => report['witness'];
  late final events = const LineSplitter()
      .convert(_frames)
      .asMap()
      .entries
      .map(
        (entry) => AuditEvent(
          entry.key + 1,
          (jsonDecode(entry.value) as List).cast<String>(),
        ),
      )
      .toList(growable: false);
}

/// Public audit fields only. Expired leaves retain commitments, never the
/// original actor, resource or action. Control events have a separate layout.
class AuditEvent {
  final int number;
  final List<String> fields;
  AuditEvent(this.number, this.fields);
  bool get expired => fields.length == 8;
  bool get control => fields.length == 17;
  String get action => expired
      ? 'expired'
      : control
      ? 'retention-${fields[5]}'
      : fields[5];
  String get environment =>
      fields[expired
          ? 5
          : control
          ? 2
          : 7];
  String get target =>
      fields[expired
          ? 7
          : control
          ? 4
          : 6];
  String get timestamp {
    final raw = int.tryParse(
      fields[expired
          ? 4
          : control
          ? 7
          : 3],
    );
    if (raw == null ||
        raw < 0 ||
        raw > (control ? 8640000000000 : 8640000000000000000))
      return 'Unknown time';
    return DateTime.fromMillisecondsSinceEpoch(
      control ? raw * 1000 : raw ~/ 1000,
      isUtc: true,
    ).toIso8601String().replaceFirst('T', ' ').split('.').first;
  }

  Map<String, String> get details => {
    if (expired) ...{
      'Expiration decision': target,
      'Original link': fields[6],
      'Previous link': fields[3],
    } else if (control) ...{
      'Decision': target,
      'Previous decision': fields[3],
      'Argument': fields[6],
      if (fields[5] == 'expire') ...{
        'Archive root': fields[9],
        'Receipt': fields[10],
        'Manifest': fields[11],
      },
    } else ...{
      'Resource': target,
      'Actor commitment': fields[4],
      'Event commitment': fields[12],
      'Previous link': fields[2],
      if (fields[8] != '-') 'Configuration set': fields[8],
      if (fields[9] != '0') ...{
        'Revision': fields[9],
        'Revision digest': fields[11],
      },
    },
    if (environment != '-') 'Environment': environment,
  };
}

extension AuditWorkspace on ConnectedWorkspace {
  Json _review(String data, Json request) {
    try {
      return _keys!.audit(data, request);
    } catch (_) {
      throw const Failure(471);
    }
  }

  Json _inspect(
    String project,
    String frames,
    Json head,
    Json? witness, {
    Json? previous,
    bool export = false,
  }) => _review(frames, {
    'op': 'inspect',
    'project': project,
    'head': head,
    'previous': previous,
    'receipt': witness?['receipt'],
    'pin': witness?['pin'],
    'export': export,
  });

  Future<AuditSnapshot> auditHistory(String project) async {
    final keys = _keys;
    final path = 'audit/${id(project)}';
    final state = await _request('GET', '$path/head');
    final anchor = state['anchor'] as Json;
    final height = anchor['height'] as int;
    if (height < 1 || height > 200000) throw const Failure(471);
    final frames = StringBuffer();
    int offset = 0;
    while (offset < height) {
      if (_keys != keys) throw const Failure(471);
      final page = await _request('GET', '$path/history/$offset/$height');
      final rows = page['events'] as List;
      if (page['head']['height'] != height ||
          page['head']['root'] != anchor['root'])
        throw const Failure(409);
      if (rows.isEmpty || rows.length > 32 || offset + rows.length > height)
        throw const Failure(471);
      for (final row in rows) {
        final line = jsonEncode(row);
        frames.writeln(line);
        if (line.length > 16384 || frames.length > auditLimit)
          throw const Failure(471);
      }
      offset += rows.length;
    }
    if (keys != _keys) throw const Failure(471);
    final previous = _checkpoints[project];
    final data = frames.toString();
    final report = _inspect(
      project,
      data,
      anchor,
      previous?.witness,
      previous: previous?.head,
    );
    _checkpoints[project] = (head: anchor, witness: previous?.witness);
    return AuditSnapshot._(
      project,
      (state['readers'] as List).cast<Json>(),
      report,
      data,
    );
  }

  AuditSnapshot attachWitness(
    AuditSnapshot current,
    String archive,
    String pin,
  ) {
    final project = current.project;
    final witness = _review(archive, {
      'op': 'archive',
      'project': project,
      'pin': pin,
    });
    final prior = _checkpoints[project];
    if (prior == null ||
        prior.head['root'] != current.head['root'] ||
        witness['height'] < (prior.witness?['height'] ?? 0))
      throw const Failure(471);
    final report = _inspect(
      project,
      current._frames,
      current.head,
      witness,
      previous: prior.head,
    );
    _checkpoints[project] = (head: current.head, witness: witness);
    return AuditSnapshot._(project, current.readers, report, current._frames);
  }

  String exportAudit(AuditSnapshot current) {
    final report = _inspect(
      current.project,
      current._frames,
      current.head,
      current.witness,
      export: true,
    );
    return '${report["header"]}\n${current._frames}';
  }

  Json verifyPackage(AuditSnapshot current, String package, String? pin) {
    final verified = _review(package, {
      'op': 'open',
      'project': current.project,
      'pin': pin,
    });
    // A valid but divergent or newer snapshot must not be reported as a match.
    _inspect(
      current.project,
      current._frames,
      current.head,
      current.witness,
      previous: verified['head'],
    );
    return verified;
  }
}
