part of 'workspace.dart';

bool activeIncoming(Json row) =>
    row['outgoing'] == false &&
    row['usable'] == true &&
    row['state'] == 'active' &&
    !endedAccess(row);

bool readableShare(Json grant) => (grant['rights'] as String)
    .split(',')
    .any((r) => r == 'config.read' || r == 'secret.read' || r == 'secret.name');

bool sharesActivity(Json grant) =>
    currentGrant(grant) &&
    (grant['rights'] as String).split(',').contains('delivery.read');

typedef DeliveryEvent = ({int revision, DateTime at, String? format});

/// Server activity only. This type cannot assert a verified runtime result.
class DeliveryActivity {
  final Map<String, DeliveryEvent> events;
  DeliveryActivity._(this.events);

  factory DeliveryActivity.parse(
    dynamic data,
    String project,
    String set,
    String environment,
    int revision,
    String source,
  ) {
    if (data is! Json ||
        data['project'] != project ||
        data['set'] != set ||
        data['environment'] != environment ||
        data['revision'] != revision ||
        data['source'] != source ||
        data['events'] is! List) {
      throw const FormatException();
    }
    final events = <String, DeliveryEvent>{};
    for (final row in data['events']) {
      if (row is! Json) throw const FormatException();
      final kind = row['kind'],
          version = row['revision'],
          time = row['recorded'],
          format = row['format'];
      if (!const {
            'published',
            'release',
            'export',
            'supplier',
            'environment',
            'exit',
          }.contains(kind) ||
          events.containsKey(kind) ||
          version is! int ||
          version < 1 ||
          version > revision ||
          time is! int ||
          time <= 0 ||
          time > 253402300799 ||
          (kind == 'export'
              ? !fileFormats.containsKey(format)
              : format != null)) {
        throw const FormatException();
      }
      events[kind] = (
        revision: version,
        at: DateTime.fromMillisecondsSinceEpoch(time * 1000, isUtc: true),
        format: format as String?,
      );
    }
    if (events['published']?.revision != revision)
      throw const FormatException();
    return DeliveryActivity._(Map.unmodifiable(events));
  }
}

extension InvestigationWorkspace on ConnectedWorkspace {
  Future<DeliveryActivity> delivery(
    String project,
    String set,
    String environment,
    int revision, {
    String source = 'owner',
  }) async {
    final keys = _keys, selected = relationship;
    if (source != 'owner') id(source);
    final data = await _request(
      'GET',
      'sets/${id(set)}/delivery/${id(environment)}/$revision/$source',
    );
    if (keys == null || keys != _keys || membership?['id'] != selected)
      throw const Failure(403);
    return DeliveryActivity.parse(
      data,
      id(project),
      set,
      environment,
      revision,
      source,
    );
  }

  Future<DeliveryActivity?> activityFor(
    Json selection,
    String environment, {
    Json? recipient,
  }) async {
    if (recipient != null) {
      if (!sharesActivity(selection)) return null;
      if (!activeIncoming(recipient) ||
          verifiedCode(recipient) == null ||
          recipient['environment_id'] != environment)
        throw const Failure(409);
    }
    try {
      return await delivery(
        recipient == null ? selection['project'] : recipient['project_id'],
        recipient == null ? selection['set'] : selection['set_id'],
        environment,
        selection['revision'],
        source: recipient == null ? 'owner' : selection['id'],
      );
    } on Failure catch (e) {
      // Older servers lack this endpoint. Never swallow an authorization or revision failure.
      if (e.status != 404 && e.status < 500) rethrow;
      return null;
    } on FormatException {
      return null;
    } on TimeoutException {
      return null;
    } on http.ClientException {
      return null;
    }
  }
}
