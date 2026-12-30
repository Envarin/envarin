part of 'workspace.dart';

const reviewCategories = {
  'user': 'Individuals',
  'organization': 'External organizations',
  'service': 'Service accounts',
};
const reviewModes = {
  'advisory': 'Advisory',
  'mandatory': 'Mandatory',
  'enforced': 'Enforced',
};
const maxReviewSeconds = 315360000;
const reviewStatuses = {
  'overdue': 'Blocked',
  'escalated': 'Escalated',
  'due': 'Due',
  'current': 'Upcoming',
  'unscheduled': 'Unscheduled',
  'suspended': 'Suspended',
};
const reviewActions = {
  'schedule': 'Schedule changed',
  'confirm': 'Recertified',
  'suspend': 'Suspended',
  'reinstate': 'Reinstated',
  'automatic': 'Automatically suspended',
  'remind': 'Reminder recorded',
  'escalate': 'Escalated',
};

typedef ReviewPeriod = ({String mode, int interval, int grace});
typedef ReviewDecision = ({String action, String reason, ReviewPeriod? period});
final _reviewHash = RegExp(r'^[a-f0-9]{64}$');

bool validReviewPeriod(ReviewPeriod p) =>
    reviewModes.containsKey(p.mode) &&
    p.interval >= 1 &&
    p.interval <= maxReviewSeconds &&
    p.grace >= 0 &&
    p.grace <= maxReviewSeconds;

/// The stamp covers the exact PostgreSQL JSONB bytes. Labels and current status
/// are service metadata, never used to identify the subject of a decision.
class AccessReview {
  final String environment, category, target, status, stamp, name;
  final ReviewPeriod? period;
  final DateTime? due;
  final List<Json> bindings;
  final String? lastDecision;
  AccessReview._(
    this.environment,
    this.category,
    this.target,
    this.status,
    this.stamp,
    this.name,
    this.period,
    this.due,
    this.bindings,
    this.lastDecision,
  );

  bool get policy => target == '-';
  bool get needsAttention =>
      const {'due', 'escalated', 'overdue'}.contains(status);
  bool get canDecide => !policy && period != null && status != 'overdue';
  int get envelopes =>
      bindings.map((b) => b['envelope']).whereType<String>().toSet().length;
  int get grants => bindings.where((b) => b['kind'] == 'grant').length;
  String get title => policy
      ? reviewCategories[category]!
      : name.isEmpty
      ? '${target.substring(0, 12)}…'
      : name;
  bool permits(String action) => policy
      ? action == 'schedule'
      : canDecide &&
            (status == 'suspended'
                ? action == 'reinstate'
                : action == 'confirm' || action == 'suspend');

  factory AccessReview.parse(String env, Json row) {
    final raw = row['snapshot'] as String;
    final stamp = sha256.convert(utf8.encode(raw)).toString();
    if (stamp != row['stamp']) throw const Failure(472);
    final data = jsonDecode(raw) as Json;
    for (final key in [
      'category',
      'target',
      'mode',
      'period_seconds',
      'grace_seconds',
    ]) {
      if (data[key] != row[key]) throw const Failure(472);
    }
    final category = data['category'] as String,
        target = data['target'] as String,
        status = row['status'] as String;
    final policy = target == '-';
    if (data['environment'] != id(env) ||
        !reviewCategories.containsKey(category) ||
        (policy ? status != 'policy' : !reviewStatuses.containsKey(status)))
      throw const Failure(472);
    if (!policy) {
      if (category == 'organization') {
        id(target);
      } else if (!_reviewHash.hasMatch(target)) {
        throw const Failure(472);
      }
    }
    final ReviewPeriod? period = data['mode'] == null
        ? null
        : (
            mode: data['mode'] as String,
            interval: data['period_seconds'] as int,
            grace: data['grace_seconds'] as int,
          );
    if (period != null) {
      if (!validReviewPeriod(period)) throw const Failure(472);
      id(data['policy']);
    } else if (data['period_seconds'] != null ||
        data['grace_seconds'] != null ||
        data['policy'] != null) {
      throw const Failure(472);
    }
    final due = data['due_us'] as int?;
    if ((due != null) != (!policy && period != null) ||
        (!policy && (period == null) != (status == 'unscheduled')))
      throw const Failure(472);
    final bindings = (data['bindings'] as List).cast<Json>();
    if (policy && bindings.isNotEmpty) throw const Failure(472);
    for (final b in bindings) {
      if (b['environment_id'] != env ||
          b['category'] != category ||
          b['target'] != target ||
          !const {
            'invite',
            'grant',
            'reviewer',
            'release',
            'pipeline',
            'agent',
            'delegate',
            'delegated-pipeline',
          }.contains(b['kind']))
        throw const Failure(472);
      id(b['id']);
      id(b['subject']);
      for (final key in ['commitment', 'envelope']) {
        if (b[key] != null && !_reviewHash.hasMatch(b[key]))
          throw const Failure(472);
      }
    }
    return AccessReview._(
      env,
      category,
      target,
      status,
      stamp,
      row['display_name'] ?? '',
      period,
      due == null
          ? null
          : DateTime.fromMicrosecondsSinceEpoch(due, isUtc: true),
      bindings,
      data['decision'] == null ? null : id(data['decision']),
    );
  }
}

class ReviewQueue {
  final String environment;
  final List<AccessReview> targets = [];
  final Map<String, AccessReview> policies = {};
  ReviewQueue(this.environment, List<Json> rows) {
    final seen = <(String, String)>{};
    try {
      for (final row in rows) {
        final item = AccessReview.parse(environment, row);
        if (!seen.add((item.category, item.target))) throw const Failure(472);
        if (item.policy) {
          policies[item.category] = item;
        } else {
          targets.add(item);
        }
      }
      if (policies.length != reviewCategories.length ||
          targets.any((t) => t.period != policies[t.category]!.period))
        throw const Failure(472);
      final order = reviewStatuses.keys.toList();
      targets.sort((a, b) {
        final rank = order.indexOf(a.status).compareTo(order.indexOf(b.status));
        if (rank != 0) return rank;
        return a.due?.compareTo(b.due!) ?? a.title.compareTo(b.title);
      });
    } catch (_) {
      throw const Failure(472);
    }
  }
}

extension ReviewWorkspace on ConnectedWorkspace {
  Future<ReviewQueue> reviewQueue(String env) async =>
      ReviewQueue(env, await _list('access-reviews/${id(env)}'));

  Future<List<Json>> reviewHistory(String env, {int before = 0}) async {
    final records = await _list('access-reviews/${id(env)}/recent/$before');
    for (final r in records) {
      final pos = r['ordinal'] as int;
      if (r['environment_id'] != env ||
          pos < 1 ||
          before != 0 && pos >= before ||
          !reviewActions.containsKey(r['action']) ||
          !reviewCategories.containsKey(r['category']))
        throw const Failure(472);
      before = pos;
    }
    return records;
  }

  Future<int> processReviews(String env) async {
    final result = await _request('POST', 'access-reviews/${id(env)}/sweep');
    return result['recorded'] as int;
  }

  Future<String> decideAccess(
    AccessReview item,
    ReviewDecision decision,
  ) async {
    final period = decision.period;
    if (!item.permits(decision.action) ||
        item.policy != (period != null) ||
        period != null && !validReviewPeriod(period))
      throw const Failure(472);
    final requestId = _identifier();
    final packet = _keys!.accessReview({
      'env': item.environment,
      'category': item.category,
      'target': item.target,
      'action': decision.action,
      'stamp': item.stamp,
      'reason': id(decision.reason),
      'id': requestId,
      'mode': period?.mode ?? '-',
      'period': period?.interval.toString() ?? '-',
      'grace': period?.grace.toString() ?? '-',
    });
    final result = await _request(
      'POST',
      'access-reviews/${item.environment}',
      packet,
    );
    if (result['id'] != requestId) throw const Failure(473);
    if (decision.action == 'suspend') {
      for (final binding in item.bindings.where((b) => b['kind'] == 'invite')) {
        _verified.remove(binding['id']);
      }
    }
    return requestId;
  }
}
