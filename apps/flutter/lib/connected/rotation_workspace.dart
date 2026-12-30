part of 'workspace.dart';

const rotationOperations = {
  'reconcile': 'Check provider',
  'recover': 'Recover cycle',
  'emergency': 'Rotate now',
  'schedule': 'Schedule early rotation',
  'cancel': 'Cancel early rotation',
};

class RotationStatus {
  final Json status;
  final int issued;
  final int expires;
  final int? pendingSince;
  final String? pendingId;
  final Json _scope;
  final String ack;
  RotationStatus(
    this.status,
    this.issued,
    this.expires, {
    this.pendingSince,
    this.pendingId,
    this.ack = '-',
    Json scope = const {},
  }) : _scope = scope;
  int? get due => status['timing']?['due'];
  int? get deadline => status['timing']?['expires'];
  int? get early => status['early'];
  int get failures => status['failures'];
  String get phase => status['phase'];
  bool get idle => phase == 'scheduled' || phase == 'verified';
  bool fresh(int now) => issued <= now + 60 && now - issued <= 300;
  bool pending(int now) => pendingSince != null && now - pendingSince! <= 300;
  String expiration(int now) {
    final timing = status['timing'];
    if (timing == null) return 'Unknown';
    if (now >= timing['escalate']) return 'Overdue';
    if (now >= deadline!) return 'Expired';
    if (now >= due!) return 'Due';
    if (!fresh(now) ||
        status['inspected'] == null ||
        now - status['inspected'] > 360)
      return 'Stale';
    return 'Current';
  }

  bool allows(String operation, int now) {
    if (expires <= now ||
        !fresh(now) ||
        pending(now) ||
        status['control'] != true)
      return false;
    if (status['reconciliation']?['status'] == 'conflict' &&
        operation != 'reconcile' &&
        operation != 'cancel')
      return false;
    return switch (operation) {
      'reconcile' => true,
      'recover' => !idle,
      'emergency' => status['emergency'] == true,
      'schedule' =>
        status['emergency'] == true &&
            idle &&
            failures == 0 &&
            early == null &&
            due != null &&
            min(due!, expires) > now + 60,
      'cancel' => early != null,
      _ => false,
    };
  }
}

extension RotationWorkspace on ConnectedWorkspace {
  RotationStatus readRotation(
    Json doc,
    String environment,
    Json agent,
    Json job,
  ) {
    final scope = <String, dynamic>{
      'head': doc,
      'environment': id(environment),
      'id': id(agent['id']),
      'input': job['input'],
      'journal': job['journal'],
      'report': job['rotation_report'],
    };
    final verified = _keys!.config({
      'type': 'agent',
      'request': {'action': 'rotation_control', ...scope},
    });
    final s = verified['status'] as Json;
    final timing = s['timing'];
    bool epoch(dynamic v) => v is int && v >= 0 && v < 100000000000;
    if (!const {
          'scheduled',
          'preparing',
          'deploying',
          'retiring',
          'verified',
        }.contains(s['phase']) ||
        !epoch(s['next_run']) ||
        s['failures'] is! int ||
        s['failures'] < 0 ||
        s['instances'] is! int ||
        s['instances'] < 1 ||
        s['instances'] > 32 ||
        s['emergency'] is! bool ||
        s['control'] is! bool ||
        [
          'early',
          'inspected',
          'verified',
        ].any((k) => s[k] != null && !epoch(s[k])) ||
        timing != null &&
            (!epoch(timing['due']) ||
                !epoch(timing['expires']) ||
                !epoch(timing['escalate']) ||
                timing['due'] > timing['expires'] ||
                timing['expires'] > timing['escalate']) ||
        (s['last']?['id'] ?? '-') != verified['ack'])
      throw const Failure(474);
    return RotationStatus(
      s,
      verified['issued'],
      agent['expires'],
      ack: verified['ack'],
      pendingSince: job['pending_since'],
      pendingId: job['pending_id'],
      scope: scope,
    );
  }

  Future<String> requestRotation(
    Json agent,
    String operation, {
    int? at,
  }) async {
    final report = agent['monitor'] as RotationStatus?;
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    if (agent['invalid'] == true ||
        agent['eligible'] != true ||
        report == null ||
        !report.allows(operation, now) ||
        (operation == 'schedule') != (at != null) ||
        at != null && (at <= now || at >= report.expires || at >= report.due!))
      throw const Failure(474);
    final scope = report._scope, requestId = _identifier();
    final binding = id(scope['id']), set = id(scope['head']['set']);
    if (binding != agent['id'] || scope['environment'] != agent['environment'])
      throw const Failure(474);
    final sealed = _keys!.config({
      'type': 'agent',
      'request': {
        'action': 'rotation_control',
        ...scope,
        'instruction': {'operation': operation, 'id': requestId, 'at': at},
      },
    });
    final ack = await _request(
      'POST',
      'agents/sets/$set/$binding/rotation/request',
      sealed['packet'],
    );
    if (ack['receipt'] != sealed['receipt']) throw const Failure(475);
    return requestId;
  }
}
