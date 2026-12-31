part of 'screen.dart';

extension _NotificationCenter on _ConnectedState {
  void forgetInbox() {
    inboxVersion++;
    inbox = null;
  }

  Future<void> fetchInbox() async {
    final version = ++inboxVersion, client = ws;
    try {
      final result = await client.notifications();
      if (mounted && session == client && version == inboxVersion)
        inbox = result;
    } catch (_) {
      if (version == inboxVersion) inbox = null;
      rethrow;
    }
  }

  Future<void> pollInbox() async {
    pollingInbox = true;
    try {
      await fetchInbox();
    } catch (_) {
      // A badge failure must not interrupt a different operation. The
      // foreground request handles session errors and shows retry guidance.
    } finally {
      pollingInbox = false;
      if (mounted) updateInbox();
    }
  }

  NotificationInbox? get currentInbox =>
      inbox?.membership == session?.membership?['id'] &&
          inbox?.device == session?.device
      ? inbox
      : null;

  Widget notificationBell() {
    final count = currentInbox?.unread(DateTime.now()) ?? 0;
    return Badge.count(
      count: count,
      isLabelVisible: count > 0,
      backgroundColor: blue,
      child: tool(
        LucideIcons.bell,
        'Notifications',
        () => run(() => load(PageId.notifications)),
        color: count == 0 ? muted : blue,
      ),
    );
  }

  Future<void> editPreferences(NotificationInbox box) async {
    final client = ws;
    final prefs = await showDialog<NoticeOptions>(
      context: context,
      builder: (_) => NotificationSettings(box),
    );
    if (prefs == null || !mounted || session != client) return;
    await client.notificationPreferences(
      box,
      prefs.topics,
      prefs.days,
      prefs.channels,
    );
    if (!mounted || session != client) return;
    await fetchInbox();
    notice = 'Preferences saved for this relationship and device.';
  }

  Future<void> changeNotice(
    NotificationInbox box,
    InboxNotice item,
    String action,
  ) async {
    final client = ws;
    try {
      await client.acknowledge(box, item, action);
    } finally {
      if (mounted && session == client) await fetchInbox();
    }
  }

  Future<void> openNotice(NotificationInbox box, InboxNotice item) async {
    final client = ws;
    await changeNotice(box, item, 'read');
    if (!mounted || session != client) return;
    if (inbox?.items.any((i) => i.key == item.key) != true)
      throw const Failure(409);
    if (item.kind == 'review') {
      await load(PageId.reviews);
      if (!mounted || session != client) return;
      final change = submissions
          .where(
            (r) =>
                r['id'] == item.ref &&
                r['reviewer']['id'] == item.invite &&
                r['decision'] == null,
          )
          .firstOrNull;
      if (change == null) throw const Failure(409);
      await openChange(change);
      return;
    }
    if (const {
      'received',
      'published',
      'confirm',
      'applied',
      'rejected',
    }.contains(item.kind)) {
      final rows = await client.accessList();
      if (!mounted || session != client) return;
      final row = rows
          .where(
            (r) =>
                r['id'] == item.invite &&
                r['project_id'] == item.project &&
                r['environment_id'] == item.environment &&
                activeIncoming(r),
          )
          .firstOrNull;
      if (row == null) throw const Failure(409);
      if (item.kind == 'received') {
        await load(PageId.sharing);
        if (mounted && client == session) await manage(row);
      } else if (item.kind == 'published') {
        await load(PageId.investigate);
        if (mounted && client == session) await investigate(row, set: item.set);
      } else {
        await load(PageId.supplier);
        if (mounted && client == session)
          await openSupplier(row, set: item.set);
      }
      return;
    }

    await load(PageId.dashboard);
    if (!mounted || session != client) return;
    final candidates = dashboard!.items(
      DateTime.now(),
      project: item.project,
      environment: item.environment,
      days: box.days,
    );
    final target = candidates.where((task) {
      if (task.scope.set != item.set) return false;
      return switch (item.kind) {
        'shared' => task.link == OwnerLink.invite && task.ref == item.ref,
        'agent' =>
          task.link == OwnerLink.agent &&
              task.time == item.deadline!.millisecondsSinceEpoch ~/ 1000,
        'pipeline' =>
          task.link == OwnerLink.pipeline &&
              task.time == item.deadline!.millisecondsSinceEpoch ~/ 1000,
        'verify' => task.link == OwnerLink.release && task.ref == item.ref,
        'outdated' || 'confirmed' =>
          task.link == OwnerLink.deployment && task.ref == item.set,
        'release' ||
        'workload' => task.link == OwnerLink.deployment && task.ref == item.ref,
        'waiting' ||
        'publish' => task.link == OwnerLink.change && task.ref == item.ref,
        'proposal' => task.link == OwnerLink.proposal && task.ref == item.ref,
        _ => false,
      };
    }).firstOrNull;
    if (target == null) throw const Failure(409);
    await openOwnerItem(target);
  }

  List<Widget> notificationPage() {
    final box = currentInbox;
    if (box == null)
      return [
        if (!busy)
          const Text('Inbox unavailable. Refresh to try again.', style: small),
      ];
    final now = DateTime.now(), count = box.unread(now);
    final visible = box.items
        .where(
          (i) =>
              i.active(now) &&
              switch (inboxFilter) {
                'unread' => i.unread(now),
                'later' => i.snoozed(now),
                _ => !i.snoozed(now),
              },
        )
        .toList();
    return [
      Heading(
        ws.membership!['name'],
        '$count unread  ·  This relationship and device  ·  Refreshes every 30 seconds while active',
      ),
      const SizedBox(height: 16),
      Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        runSpacing: 10,
        spacing: 12,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              for (final option in const {
                'all': 'Inbox',
                'unread': 'Unread',
                'later': 'Snoozed',
              }.entries)
                ChoiceChip(
                  label: Text(option.value),
                  selected: inboxFilter == option.key,
                  onSelected: (_) => updateInbox(filter: option.key),
                ),
            ],
          ),
          action(
            LucideIcons.slidersHorizontal,
            'Preferences',
            () => run(() => editPreferences(box)),
          ),
        ],
      ),
      const SizedBox(height: 12),
      const Text(
        'Opening marks a reminder as read. Review and confirm decisions in the destination screen. Resolved tasks disappear automatically.',
        style: small,
      ),
      if (visible.isEmpty)
        Padding(
          padding: const EdgeInsets.only(top: 16),
          child: panel(
            Padding(
              padding: const EdgeInsets.all(24),
              child: Text(
                box.topics.isEmpty
                    ? 'All topics are muted. Open Preferences to enable reminders.'
                    : inboxFilter == 'later'
                    ? 'No snoozed reminders.'
                    : inboxFilter == 'unread'
                    ? 'No unread reminders.'
                    : 'No current notifications.',
                style: label,
              ),
            ),
          ),
        ),
      for (final item in visible.take(inboxLimit))
        NotificationCard(
          item,
          now,
          open: () => run(() => openNotice(box, item)),
          change: (action) => run(() => changeNotice(box, item, action)),
        ),
      if (visible.length > inboxLimit)
        TextButton(
          onPressed: () => updateInbox(more: true),
          child: const Text('Show more'),
        ),
    ];
  }
}

class NotificationCard extends StatelessWidget {
  final InboxNotice item;
  final DateTime now;
  final VoidCallback open;
  final ValueChanged<String> change;
  const NotificationCard(
    this.item,
    this.now, {
    super.key,
    required this.open,
    required this.change,
  });

  @override
  Widget build(BuildContext context) {
    final (topic, title) = notificationKinds[item.kind]!;
    final icon = switch (topic) {
      'proposals' => LucideIcons.gitPullRequest,
      'approvals' => LucideIcons.vote,
      'publication' => LucideIcons.fileCheck,
      'access' => LucideIcons.clock,
      'checks' => LucideIcons.activity,
      _ => LucideIcons.truck,
    };
    final later = item.snoozed(now), unread = item.unread(now);
    final verb = switch (item.kind) {
      'review' || 'publish' || 'proposal' || 'waiting' => 'Review',
      'verify' => 'Inspect checks',
      'published' => 'Investigate',
      'confirm' => 'View exports',
      'shared' || 'received' => 'View access',
      'applied' || 'rejected' => 'View proposals',
      _ => 'Open',
    };
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Badge(
                isLabelVisible: unread,
                backgroundColor: blue,
                child: Icon(icon, color: unread ? blue : muted, size: 20),
              ),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: label.copyWith(
                        color: unread ? ink : muted,
                        fontSize: 15,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      [
                        item.projectName,
                        item.environmentName,
                        if (item.recipient != null) item.recipient!,
                        if (item.revision != null) 'r${item.revision}',
                      ].join('  /  '),
                      style: label,
                    ),
                    const SizedBox(height: 4),
                    Text(
                      [
                        if (unread) 'Unread',
                        if (later) 'Remind ${_historyDate(item.wake!)}',
                        if (item.deadline != null)
                          'Ends ${_historyDate(item.deadline!)}'
                        else if (item.kind == 'applied' ||
                            item.kind == 'rejected')
                          'Proposed ${_historyDate(item.recorded!)}'
                        else
                          _historyDate(item.recorded!),
                        item.ref.substring(0, 8),
                      ].join('  ·  '),
                      style: small,
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 10,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        action(LucideIcons.arrowRight, verb, open),
                        TextButton(
                          onPressed: () => change(unread ? 'read' : 'unread'),
                          child: Text(
                            later
                                ? 'Move to inbox'
                                : unread
                                ? 'Mark read'
                                : 'Mark unread',
                          ),
                        ),
                        if (!later &&
                            item.kind != 'verify' &&
                            (item.deadline == null ||
                                item.deadline!.isAfter(
                                  now.add(const Duration(hours: 1)),
                                )))
                          PopupMenuButton<String>(
                            tooltip: 'Snooze',
                            onSelected: change,
                            itemBuilder: (_) => [
                              const PopupMenuItem(
                                value: 'hour',
                                child: Text('Remind me in 1 hour'),
                              ),
                              if (item.deadline == null ||
                                  item.deadline!.isAfter(
                                    now.add(const Duration(hours: 24)),
                                  ))
                                const PopupMenuItem(
                                  value: 'tomorrow',
                                  child: Text('Remind me in 24 hours'),
                                ),
                            ],
                            child: const Padding(
                              padding: EdgeInsets.symmetric(
                                vertical: 10,
                                horizontal: 6,
                              ),
                              child: Text('Snooze', style: label),
                            ),
                          ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

typedef NoticeOptions = ({Set<String> topics, int days, Set<String> channels});

class NotificationSettings extends StatefulWidget {
  final NotificationInbox inbox;
  const NotificationSettings(this.inbox, {super.key});
  @override
  State<NotificationSettings> createState() => _NotificationSettingsState();
}

class _NotificationSettingsState extends State<NotificationSettings> {
  late final topics = {...widget.inbox.topics},
      channels = {...widget.inbox.enabled};
  late int days = widget.inbox.days;
  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      scrollable: true,
      title: const Text('Notification preferences'),
      content: SizedBox(
        width: 500,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Applies only to this relationship on this device. Muting a topic also stops its external reminders.',
              style: small,
            ),
            for (final e in notificationTopics.entries)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: Text(e.value),
                value: topics.contains(e.key),
                onChanged: (v) => setState(() {
                  if (v!) {
                    topics.add(e.key);
                  } else {
                    topics.remove(e.key);
                  }
                }),
              ),
            const Divider(),
            const Text('Remind me before access ends', style: label),
            Wrap(
              spacing: 8,
              children: [
                for (final d in [1, 7, 14, 30])
                  ChoiceChip(
                    label: Text('$d day${d == 1 ? "" : "s"}'),
                    selected: days == d,
                    onSelected: (_) => setState(() => days = d),
                  ),
              ],
            ),
            const Divider(),
            const Text('External delivery', style: label),
            const Text(
              'Optional generic reminders for unread items. Destinations are set by your operator. No project names, keys, values or approval links are included.',
              style: small,
            ),
            for (final e in const {
              'email': 'Email',
              'webhook': 'Webhook',
            }.entries)
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(e.value),
                value: channels.contains(e.key),
                subtitle: Text(
                  widget.inbox.routes.containsKey(e.key)
                      ? 'Operator route ${widget.inbox.routes[e.key]!.substring(0, 8)}'
                      : 'No active route configured',
                  style: small,
                ),
                onChanged: !widget.inbox.routes.containsKey(e.key)
                    ? null
                    : (v) => setState(() {
                        if (v) {
                          channels.add(e.key);
                        } else {
                          channels.remove(e.key);
                        }
                      }),
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context, (
            topics: topics,
            days: days,
            channels: channels,
          )),
          child: const Text('Save preferences'),
        ),
      ],
    );
  }
}
