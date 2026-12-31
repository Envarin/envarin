part of 'workspace.dart';

bool canInspectHistory(Json grant, Json entry) {
  final rights = (grant['rights'] as String).split(',');
  return currentGrant(grant) &&
      rights.toSet().containsAll([
        'config.read',
        'delivery.read',
        'history.read',
      ]) &&
      (entry['kind'] == 'config' ||
          entry['kind'] == 'secret' &&
              (rights.contains('secret.compare') ||
                  rights.contains('secret.read')));
}

enum ValueEvent { baseline, changed, unchanged }

class ValuePublication {
  final int revision;
  final ValueEvent event;
  final DateTime published;
  final String publisher;
  final int? requiredApprovals;
  final List<String> approvers;
  final DateTime? exported, confirmed;
  final String? format;
  const ValuePublication._(
    this.revision,
    this.event,
    this.published,
    this.publisher,
    this.requiredApprovals,
    this.approvers,
    this.exported,
    this.confirmed,
    this.format,
  );
}

class ValueHistory {
  final List<ValuePublication> revisions;
  ValueHistory._(this.revisions);

  factory ValueHistory.parse(
    dynamic data,
    Json invite,
    Json grant,
    Json entry,
  ) {
    final head = grant['revision'], bits = entry['history'];
    if (!canInspectHistory(grant, entry) ||
        head is! int ||
        head < 1 ||
        bits is! int ||
        bits < 1 ||
        bits > 0xffffffff ||
        data is! Json ||
        data['project'] != invite['project_id'] ||
        data['environment'] != invite['environment_id'] ||
        data['set'] != grant['set_id'] ||
        data['revision'] != head ||
        data['grant'] != grant['id'] ||
        data['revisions'] is! List) {
      throw const FormatException();
    }
    final rows = data['revisions'] as List;
    // The highest bit is an observation boundary, never proof of a change.
    final count = bits.bitLength;
    if (rows.length < count || rows.length > min(32, head))
      throw const FormatException();
    DateTime timestamp(dynamic seconds) {
      if (seconds is! int || seconds < 1 || seconds > 253402300799)
        throw const FormatException();
      return DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true);
    }

    String name(dynamic value) {
      if (value is! String ||
          value.trim().isEmpty ||
          value.length > 256 ||
          value.contains(RegExp(r'[\x00-\x1f]')))
        throw const FormatException();
      return value;
    }

    final result = <ValuePublication>[];
    for (var i = 0; i < count; i++) {
      final row = rows[i];
      if (row is! Json ||
          row['revision'] != head - i ||
          row['approvers'] is! List)
        throw const FormatException();
      final approvals = row['required'],
          format = row['format'],
          exported = row['exported'];
      final voters = (row['approvers'] as List)
          .map(name)
          .toList(growable: false);
      if (approvals != null &&
              (approvals is! int ||
                  approvals < 0 ||
                  approvals > 12 ||
                  voters.length < approvals) ||
          (approvals == null || approvals == 0) && voters.isNotEmpty ||
          (exported == null
              ? format != null
              : !fileFormats.containsKey(format))) {
        throw const FormatException();
      }
      final event = i == count - 1
          ? ValueEvent.baseline
          : (bits >>> i).isOdd
          ? ValueEvent.changed
          : ValueEvent.unchanged;
      result.add(
        ValuePublication._(
          head - i,
          event,
          timestamp(row['published']),
          name(row['publisher']),
          approvals as int?,
          List.unmodifiable(voters),
          exported == null ? null : timestamp(exported),
          row['confirmed'] == null ? null : timestamp(row['confirmed']),
          format as String?,
        ),
      );
    }
    return ValueHistory._(List.unmodifiable(result));
  }
}

extension ValueHistoryWorkspace on ConnectedWorkspace {
  Future<ValueHistory> valueHistory(Json invite, Json grant, Json entry) async {
    if (!activeIncoming(invite) || !canInspectHistory(grant, entry))
      throw const Failure(409);
    final account = _keys, selected = relationship;
    // Reopen the signed projection. No selected key, entry ID, mask or value
    // leaves this device. The metadata request is identical for every entry.
    final verified = await readShared(invite, grant);
    final matches = (verified['entries'] as List).cast<Json>().where(
      (e) =>
          e['id'] == entry['id'] &&
          e['name'] == entry['name'] &&
          e['kind'] == entry['kind'],
    );
    if (matches.length != 1 ||
        matches.single['history'] != entry['history'] ||
        account != _keys ||
        membership?['id'] != selected ||
        endedAccess(invite))
      throw const Failure(409);
    final data = await _request(
      'GET',
      'sets/${id(grant["set_id"])}/shared-history/${id(invite["environment_id"])}/${grant["revision"]}/${id(grant["id"])}',
    );
    if (account != _keys ||
        membership?['id'] != selected ||
        endedAccess(invite))
      throw const Failure(409);
    try {
      return ValueHistory.parse(data, invite, grant, matches.single);
    } on FormatException {
      throw const Failure(490);
    }
  }
}
