part of 'workspace.dart';

bool confirmableGrant(Json grant) =>
    exportableGrant(grant) &&
    (grant['rights'] as String).split(',').contains('deployment.confirm');

class Handoff {
  final String _path, receipt, format;
  final DateTime reported;
  final DateTime? confirmed;
  const Handoff._(
    this._path,
    this.receipt,
    this.format,
    this.reported,
    this.confirmed,
  );

  static DateTime _time(dynamic seconds) {
    if (seconds is! int || seconds <= 0 || seconds > 253402300799)
      throw const Failure(409);
    return DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true);
  }
}

extension SupplierWorkspace on ConnectedWorkspace {
  String _handoffPath(Json row, Json grant) {
    if (!activeIncoming(row) ||
        !confirmableGrant(grant) ||
        verifiedCode(row) == null) {
      throw const Failure(409);
    }
    return 'sets/${id(grant["set_id"])}/handoffs/${id(row["environment_id"])}/${grant["revision"]}/${id(grant["id"])}';
  }

  Future<List<Handoff>> handoffs(Json row, Json grant) async {
    final path = _handoffPath(row, grant),
        keys = _keys,
        selected = relationship;
    final result = await _request('GET', path);
    if (keys == null ||
        keys != _keys ||
        membership?['id'] != selected ||
        path != _handoffPath(row, grant) ||
        result is! Json ||
        result['set'] != grant['set_id'] ||
        result['environment'] != row['environment_id'] ||
        result['revision'] != grant['revision'] ||
        result['grant'] != grant['id'] ||
        result['exports'] is! List) {
      throw const Failure(409);
    }
    final ids = <String>{};
    return [
      for (final item in result['exports'])
        if (item is Json &&
            fileFormats.containsKey(item['format']) &&
            ids.add(id(item['id'])))
          Handoff._(
            path,
            item['id'],
            item['format'],
            Handoff._time(item['reported']),
            item['confirmed'] == null ? null : Handoff._time(item['confirmed']),
          )
        else
          throw const Failure(409),
    ];
  }

  Future<void> confirmDeployment(Json row, Json grant, Handoff file) async {
    final path = _handoffPath(row, grant),
        keys = _keys!,
        selected = relationship;
    if (file._path != path || file.confirmed != null) throw const Failure(409);
    final set = id(grant['set_id']), source = id(row['id']);
    final access = await _verifiedAccess(row, grant, null);
    final packet = await _request('GET', 'sets/$set/grants/$source/export');
    if (keys != _keys ||
        membership?['id'] != selected ||
        path != _handoffPath(row, grant))
      throw const Failure(409);
    final proof = _sign(
      () => keys.config({
        'type': 'confirm_deployment',
        'set': set,
        'revision': grant['revision'],
        ..._side(grant, access, packet),
        'receipt': file.receipt,
        'format': file.format,
      }),
    );
    await _request('POST', '$path/${file.receipt}', proof);
  }
}
