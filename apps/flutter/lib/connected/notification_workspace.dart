part of 'workspace.dart';

const notificationTopics = {
  'proposals': 'Supplier proposals and decisions',
  'approvals': 'Approval requests and publication tasks',
  'publication': 'New shared revisions',
  'access': 'Expiring access',
  'deployment': 'Deployment updates and reminders',
  'checks': 'Runtime checks to verify (in-app only)',
};

const notificationKinds = {
  'proposal': ('proposals', 'Review a supplier proposal'),
  'applied': ('proposals', 'Your proposal was published'),
  'rejected': ('proposals', 'Your proposal was rejected'),
  'review': ('approvals', 'Your approval is requested'),
  'waiting': ('approvals', 'Waiting for reviewer votes'),
  'publish': ('approvals', 'Votes received. Review for publication'),
  'published': ('publication', 'A shared revision is available'),
  'received': ('access', 'Your access is ending'),
  'shared': ('access', 'Recipient access is ending'),
  'workload': ('access', 'Workload access is ending'),
  'agent': ('access', 'Agent access is ending'),
  'pipeline': ('access', 'Pipeline access is ending'),
  'confirm': ('deployment', 'Confirm your export after deployment'),
  'confirmed': ('deployment', 'Supplier reported a deployment'),
  'outdated': ('deployment', 'Supplier reported an earlier revision'),
  'release': ('deployment', 'Workload release is behind the approved revision'),
  'verify': ('checks', 'Verify a recent runtime report'),
};

class InboxNotice {
  final String key,
      kind,
      ref,
      project,
      environment,
      projectName,
      environmentName;
  final String? invite, set, recipient;
  final int? revision;
  final DateTime? recorded, deadline, wake;
  final bool seen;
  InboxNotice(Json row)
    : key = row['notice'],
      kind = row['kind'],
      ref = id(row['ref']),
      project = id(row['project_id']),
      environment = id(row['env']),
      projectName = row['project'],
      environmentName = row['environment'],
      recipient = row['recipient_name'],
      invite = row['invite'] == null ? null : id(row['invite']),
      set = row['set_id'] == null ? null : id(row['set_id']),
      revision = row['revision'],
      seen = row['seen'],
      recorded = _time(row['recorded']),
      deadline = _time(row['deadline']),
      wake = _time(row['wake']) {
    if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(key) ||
        !notificationKinds.containsKey(kind) ||
        notificationKinds[kind]!.$1 != row['topic'] ||
        (revision != null && revision! < 1) ||
        (deadline == null) == (recorded == null))
      throw const FormatException();
  }
  static DateTime? _time(dynamic seconds) {
    if (seconds == null) return null;
    if (seconds is! int || seconds <= 0 || seconds > 253402300799)
      throw const FormatException();
    return DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true);
  }

  bool active(DateTime now) => deadline?.isAfter(now) ?? true;
  bool snoozed(DateTime now) => wake?.isAfter(now) ?? false;
  bool unread(DateTime now) => active(now) && !seen && !snoozed(now);
}

class NotificationInbox {
  final String membership, device;
  final List<InboxNotice> items;
  final Set<String> topics;
  final int days;
  final Map<String, String> routes;
  final Set<String> enabled;
  NotificationInbox._(
    this.membership,
    this.device,
    this.items,
    this.topics,
    this.days,
    this.routes,
    this.enabled,
  );

  factory NotificationInbox.parse(Json data, String membership, String device) {
    if (data['membership'] != membership || data['device'] != device)
      throw const Failure(409);
    final prefs = data['settings'] as Json;
    final topics = (prefs['topics'] as List).cast<String>().toSet();
    final channels = <String, String>{};
    final enabled = <String>{};
    for (final name in ['email', 'webhook']) {
      final route = data['routes'][name];
      if (route != null) {
        channels[name] = id(route);
        if (prefs[name] == route) enabled.add(name);
      }
    }
    final items = (data['items'] as List)
        .cast<Json>()
        .map(InboxNotice.new)
        .toList();
    if (!topics.every(notificationTopics.containsKey) ||
        ![1, 7, 14, 30].contains(prefs['days']) ||
        items.map((i) => i.key).toSet().length != items.length ||
        items.any((i) => !topics.contains(notificationKinds[i.kind]!.$1)))
      throw const FormatException();
    return NotificationInbox._(
      membership,
      device,
      items,
      topics,
      prefs['days'],
      channels,
      enabled,
    );
  }
  int unread(DateTime now) => items.where((i) => i.unread(now)).length;
}

extension NotificationsWorkspace on ConnectedWorkspace {
  Future<NotificationInbox> notifications() async {
    final account = _keys, rel = relationship, holder = device!;
    final result = await _request('GET', 'notifications');
    if (account == null ||
        _keys != account ||
        membership?['id'] != rel ||
        device != holder)
      throw const Failure(409);
    return NotificationInbox.parse(result, rel, holder);
  }

  void _requireInbox(NotificationInbox box) {
    if (membership?['id'] != box.membership || device != box.device)
      throw const Failure(409);
  }

  Future<void> acknowledge(
    NotificationInbox box,
    InboxNotice item,
    String action,
  ) async {
    _requireInbox(box);
    if (!box.items.contains(item) ||
        !const {'read', 'unread', 'hour', 'tomorrow'}.contains(action))
      throw const Failure(409);
    await _request('POST', 'notifications/${item.key}/$action');
  }

  Future<void> notificationPreferences(
    NotificationInbox box,
    Set<String> topics,
    int days,
    Set<String> channels,
  ) async {
    _requireInbox(box);
    if (!channels.every(box.routes.containsKey)) throw const Failure(409);
    await _request('PUT', 'notifications/preferences', {
      'topics': topics.toList(),
      'days': days,
      for (final name in ['email', 'webhook'])
        name: channels.contains(name) ? box.routes[name] : null,
    });
  }
}
