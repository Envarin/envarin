part of 'screen.dart';

extension _Recertification on _ConnectedState {
  void resetReviews() {
    accessQueue = null;
    decisions = [];
    reviewedAt = null;
    hasOlder = false;
  }

  Future<void> loadReviews(String? requested) async {
    final owner = ws, pid = id(project!['id']);
    resetReviews();
    env = 'base';
    final available = await owner.environments(pid);
    if (!mounted || owner != session || project?['id'] != pid) return;
    envs = available;
    if (envs.any((e) => e['id'] == requested)) {
      env = requested!;
    } else if (envs.length == 1) {
      env = id(envs.single['id']);
    }
    if (env != 'base') await pollReviews();
  }

  Future<void> pollReviews() async {
    final owner = ws, selected = env;
    try {
      final queue = await owner.reviewQueue(selected);
      if (!mounted || owner != session || env != selected) return;
      final recent = await owner.reviewHistory(selected);
      if (!mounted || owner != session || env != selected) return;
      // Preserve pages already opened when a poll overlaps them.
      final overlap =
          recent.isNotEmpty &&
          decisions.any((r) => r['id'] == recent.last['id']);
      if (overlap) {
        decisions = [
          ...recent,
          ...decisions.where((r) => r['ordinal'] < recent.last['ordinal']),
        ];
      } else {
        decisions = recent;
        hasOlder = recent.length == 50;
      }
      accessQueue = queue;
      reviewedAt = DateTime.now();
    } catch (_) {
      if (owner == session && selected == env) resetReviews();
      rethrow;
    }
  }

  Future<void> olderDecisions() async {
    final current = accessQueue;
    final older = await ws.reviewHistory(
      env,
      before: decisions.last['ordinal'],
    );
    if (current != accessQueue) return;
    decisions = [...decisions, ...older];
    hasOlder = older.length == 50;
  }

  Future<void> reviewAccess(AccessReview item) async {
    final current = accessQueue;
    final decision = await showDialog<ReviewDecision>(
      context: context,
      builder: (_) => AccessDecisionDialog(
        item: item,
        scope: '${project!["name"]} / $scope',
      ),
    );
    if (decision == null ||
        current != accessQueue ||
        env != item.environment ||
        !mounted)
      return;
    final owner = ws;
    try {
      final receipt = await owner.decideAccess(item, decision);
      if (owner != session) return;
      notice =
          '${reviewActions[decision.action]}  ·  ${item.title}  ·  Decision $receipt';
    } catch (_) {
      if (owner == session) resetReviews();
      rethrow;
    }
    await pollReviews();
  }

  Future<void> sweepReviews() async {
    final current = accessQueue;
    if (!await confirm(
          context,
          'Process due reviews for $scope?',
          'The scheduler will record reminders and escalations for all categories. It will suspend overdue access under enforced policies and permanently retire the affected grants. Filters do not limit this action.',
          'Process due reviews',
          danger: true,
        ) ||
        current != accessQueue ||
        !mounted)
      return;
    final count = await ws.processReviews(env);
    if (current != accessQueue) return;
    notice = 'Scheduler completed. $count new events recorded.';
    await pollReviews();
  }

  List<Widget> recertificationPage() => [
    Wrap(
      alignment: WrapAlignment.spaceBetween,
      spacing: 10,
      runSpacing: 10,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Text(project!['name'], style: label.copyWith(fontSize: 18)),
        if (envs.isNotEmpty)
          chooser('Environment', env, [
            if (env == 'base') ('base', 'Choose environment'),
            for (final e in envs)
              (id(e['id']), '${e["name"]}  ·  ${id(e["id"]).substring(0, 8)}'),
          ], (v) => run(() => loadReviews(v))),
      ],
    ),
    const SizedBox(height: 14),
    if (accessQueue != null)
      AccessReviewPanel(
        key: ValueKey(env),
        queue: accessQueue!,
        records: decisions,
        checked: reviewedAt!,
        open: (item) => run(() => reviewAccess(item)),
        process: () => run(sweepReviews),
        older: hasOlder ? () => run(olderDecisions) : null,
      )
    else if (!busy)
      Text(
        envs.isEmpty
            ? 'Create an environment to schedule access reviews.'
            : env == 'base'
            ? 'Choose an environment to review permissions.'
            : 'Refresh to load current permissions.',
        style: small,
      ),
  ];
}

const _reviewTone = Color(0xff9f5108), _reviewRed = Color(0xffb03240);
String _reviewDate(DateTime date) =>
    date.toUtc().toIso8601String().replaceFirst('T', ' ').split('.').first;
String _interval(int seconds) {
  for (final unit in const {
    'day': 86400,
    'hour': 3600,
    'minute': 60,
    'second': 1,
  }.entries) {
    if (seconds > 0 && seconds % unit.value == 0) {
      final value = seconds ~/ unit.value;
      return '$value ${unit.key}${value == 1 ? "" : "s"}';
    }
  }
  return '0 seconds';
}

Widget _reviewBadge(AccessReview item) {
  final color = switch (item.status) {
    'suspended' || 'overdue' => _reviewRed,
    'escalated' || 'due' => _reviewTone,
    'current' => blue,
    _ => muted,
  };
  return pill(
    reviewStatuses[item.status]!,
    color,
    color.withValues(alpha: .09),
  );
}

String _category(String category) => switch (category) {
  'organization' => 'Organization',
  'user' => 'Individual',
  _ => 'Service account',
};

String _bindingCounts(AccessReview item) {
  final n = item.bindings.length;
  return '$n binding${n == 1 ? "" : "s"}  ·  ${item.grants} grant${item.grants == 1 ? "" : "s"}  ·  ${item.envelopes} envelope${item.envelopes == 1 ? "" : "s"}';
}

class AccessReviewPanel extends StatefulWidget {
  final ReviewQueue queue;
  final List<Json> records;
  final DateTime checked;
  final ValueChanged<AccessReview> open;
  final VoidCallback process;
  final VoidCallback? older;
  const AccessReviewPanel({
    super.key,
    required this.queue,
    required this.records,
    required this.checked,
    required this.open,
    required this.process,
    this.older,
  });
  @override
  State<AccessReviewPanel> createState() => _AccessReviewPanelState();
}

class _AccessReviewPanelState extends State<AccessReviewPanel> {
  String tab = 'Permissions', filter = 'All', category = '', query = '';
  int limit = 12;
  List<AccessReview> get targets => widget.queue.targets;
  Widget metric(String name, int count, Color color) {
    final selected = filter == name && tab == 'Permissions';
    return InkWell(
      onTap: () => setState(() {
        filter = name;
        tab = 'Permissions';
        limit = 12;
      }),
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 12),
        decoration: BoxDecoration(
          color: selected ? color.withValues(alpha: .06) : null,
          border: Border(
            bottom: BorderSide(
              width: 3,
              color: selected ? color : Colors.transparent,
            ),
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '$count',
              style: TextStyle(
                fontSize: 23,
                fontWeight: FontWeight.w700,
                color: color,
              ),
            ),
            Text(name, style: label.copyWith(color: selected ? color : muted)),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final attention = targets.where((r) => r.needsAttention).length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        panel(
          LayoutBuilder(
            builder: (_, box) {
              final metrics = <Widget>[
                metric('All', targets.length, ink),
                metric('Due & overdue', attention, _reviewTone),
                metric(
                  'Upcoming',
                  targets.where((r) => r.status == 'current').length,
                  blue,
                ),
                metric(
                  'Suspended',
                  targets.where((r) => r.status == 'suspended').length,
                  _reviewRed,
                ),
                metric(
                  'Unscheduled',
                  targets.where((r) => r.status == 'unscheduled').length,
                  muted,
                ),
              ];
              Widget row(List<Widget> items) => Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [for (final item in items) Expanded(child: item)],
              );
              return box.maxWidth >= 620
                  ? row(metrics)
                  : Column(
                      children: [
                        row(metrics.take(2).toList()),
                        const Divider(height: 1),
                        row(metrics.skip(2).toList()),
                      ],
                    );
            },
          ),
        ),
        const SizedBox(height: 12),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          spacing: 10,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Checked ${_reviewDate(widget.checked)} UTC', style: small),
            action(
              LucideIcons.refreshCw,
              'Process due reviews',
              attention > 0 ? widget.process : null,
            ),
          ],
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 4,
          children: [
            for (final name in ['Permissions', 'Schedules', 'Decision history'])
              TextButton(
                style: TextButton.styleFrom(
                  backgroundColor: tab == name ? const Color(0xffe2ebff) : null,
                  foregroundColor: tab == name ? blue : muted,
                ),
                onPressed: () => setState(() => tab = name),
                child: Text(name),
              ),
          ],
        ),
        const SizedBox(height: 14),
        if (tab == 'Permissions')
          ...permissions()
        else if (tab == 'Schedules')
          ...schedules()
        else
          ...history(),
      ],
    );
  }

  List<Widget> permissions() {
    final matches = targets.where((r) {
      if (category.isNotEmpty && r.category != category) return false;
      if (filter == 'Due & overdue'
          ? !r.needsAttention
          : filter != 'All' && reviewStatuses[r.status] != filter)
        return false;
      return query.isEmpty ||
          [
            r.title,
            r.target,
            for (final b in r.bindings) ...[
              b['id'],
              b['relationship'],
              b['subject'],
              b['device'],
              b['set_id'],
            ],
          ].whereType<String>().any((v) => v.toLowerCase().contains(query));
    }).toList();
    return [
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          SizedBox(
            width: 246,
            child: TextFormField(
              initialValue: query,
              style: label,
              decoration: const InputDecoration(
                hintText: 'Search names or IDs',
                prefixIcon: Icon(LucideIcons.search, size: 17),
              ),
              onChanged: (v) => setState(() {
                query = v.trim().toLowerCase();
                limit = 12;
              }),
            ),
          ),
          SizedBox(
            width: 215,
            child: DropdownButtonFormField<String>(
              initialValue: category,
              isExpanded: true,
              style: label.copyWith(color: ink, fontFamily: 'Inter'),
              items: [
                const DropdownMenuItem(
                  value: '',
                  child: Text('All identities'),
                ),
                for (final c in reviewCategories.entries)
                  DropdownMenuItem(value: c.key, child: Text(c.value)),
              ],
              onChanged: (v) => setState(() {
                category = v!;
                limit = 12;
              }),
            ),
          ),
        ],
      ),
      const SizedBox(height: 12),
      if (matches.isEmpty)
        Text(
          targets.isEmpty
              ? 'No review subjects in this environment. Configure schedules before sharing access.'
              : 'No permissions match these filters.',
          style: small,
        )
      else
        panel(
          Column(
            children: [
              for (final item in matches.take(limit)) ...[
                if (item != matches.first) const Divider(height: 1),
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 14,
                  ),
                  child: Row(
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 10,
                              runSpacing: 5,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                Text(
                                  item.title,
                                  style: label.copyWith(fontSize: 15),
                                ),
                                _reviewBadge(item),
                              ],
                            ),
                            const SizedBox(height: 5),
                            Text(
                              '${_category(item.category)}  ·  ${item.target.substring(0, 8)}  ·  ${item.bindings.length} binding${item.bindings.length == 1 ? "" : "s"}',
                              style: small,
                            ),
                            const SizedBox(height: 3),
                            Text(
                              _reviewTiming(item),
                              style: small.copyWith(
                                color: item.needsAttention
                                    ? _reviewTone
                                    : muted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 8),
                      action(
                        LucideIcons.scanEye,
                        item.canDecide ? 'Review' : 'Inspect',
                        () => widget.open(item),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
      if (matches.length > limit)
        TextButton(
          onPressed: () => setState(() => limit += 12),
          child: const Text('Show more permissions'),
        ),
    ];
  }

  List<Widget> schedules() => [
    const Text(
      'Schedules apply to this environment. Each identity gets its own deadline. A person acting through a supplier must pass both reviews.',
      style: small,
    ),
    for (final c in reviewCategories.entries) ...[
      const SizedBox(height: 12),
      panel(
        Builder(
          builder: (_) {
            final policy = widget.queue.policies[c.key]!, p = policy.period;
            final blocked = targets.any(
              (r) => r.category == c.key && r.status == 'overdue',
            );
            return Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(c.value, style: label.copyWith(fontSize: 15)),
                      action(
                        LucideIcons.calendarClock,
                        p == null ? 'Set schedule' : 'Edit schedule',
                        blocked ? null : () => widget.open(policy),
                      ),
                    ],
                  ),
                  if (p == null)
                    const Text('No schedule configured', style: small)
                  else ...[
                    Text(
                      '${reviewModes[p.mode]}  ·  Every ${_interval(p.interval)}  ·  Grace ${_interval(p.grace)}',
                      style: label,
                    ),
                    const SizedBox(height: 6),
                    Text(
                      blocked
                          ? 'Process blocked reviews before changing this schedule.'
                          : _modeDescription[p.mode]!,
                      style: small,
                    ),
                  ],
                ],
              ),
            );
          },
        ),
      ),
    ],
  ];

  String recordName(Json record) {
    final category = record['category'] as String,
        target = record['target'] as String;
    if (target == '-') return reviewCategories[category]!;
    final item = targets
        .where((r) => r.target == target && r.category == category)
        .firstOrNull;
    return item?.title ??
        '${_category(category)}  ·  ${target.substring(0, min(8, target.length))}';
  }

  List<Widget> history() => [
    const Text(
      'Newest decisions first. Event numbers correspond to the project audit trail. Times are UTC.',
      style: small,
    ),
    const SizedBox(height: 10),
    if (widget.records.isEmpty)
      const Text('No decisions recorded', style: label)
    else
      panel(
        Column(
          children: [
            for (final r in widget.records) ...[
              if (r != widget.records.first) const Divider(height: 1),
              ExpansionTile(
                key: ValueKey(r['id']),
                shape: const Border(),
                title: Text(
                  '#${r["ordinal"]}  ·  ${reviewActions[r["action"]]}  ·  ${recordName(r)}',
                  style: label,
                ),
                subtitle: Text(
                  '${_reviewDate(DateTime.fromMicrosecondsSinceEpoch(r["recorded_us"], isUtc: true))}  ·  ${_category(r["category"])}  ·  ${r["actor"] == null ? "Scheduler" : "Owner device"}',
                  style: small,
                ),
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (['suspend', 'automatic'].contains(r['action']))
                          Text(
                            'Retired access  ·  Bindings ${r["bindings"]}  ·  Grants ${r["grants"]}  ·  Distinct envelopes ${r["envelopes"]}',
                            style: label.copyWith(color: _reviewRed),
                          ),
                        Text(
                          '${reviewModes[r["mode"]]}  ·  Every ${_interval(r["period_seconds"])}  ·  Grace ${_interval(r["grace_seconds"])}',
                          style: small,
                        ),
                        _reviewFacts({
                          if (r['target'] != '-') 'Target': r['target'],
                          'Decision ID': r['id'],
                          if (r['actor'] != null) 'Owner device': r['actor'],
                          if (r['reason'] != null)
                            'Reason reference': r['reason'],
                        }),
                      ],
                    ),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    if (widget.older != null)
      TextButton(
        onPressed: widget.older,
        child: const Text('Load older decisions'),
      ),
  ];
}

const _modeDescription = {
  'advisory': 'Record a reminder at the deadline. Access continues.',
  'mandatory':
      'Escalate after the grace period. Access continues pending a decision.',
  'enforced':
      'Block access after the grace period. The scheduler suspends access and retires grants.',
};

String _reviewTiming(AccessReview item) {
  final p = item.period;
  if (p == null) return 'Set a schedule to enable decisions';
  if (item.status == 'suspended')
    return 'Fresh grants required after reinstatement';
  if (item.status == 'overdue')
    return 'Overdue  ·  Access blocked pending retirement';
  final due = '${_reviewDate(item.due!)} UTC';
  if (item.status == 'escalated')
    return 'Overdue since $due  ·  Access continues';
  if (item.status == 'due' && p.mode != 'advisory') {
    final until = _reviewDate(item.due!.add(Duration(seconds: p.grace)));
    return '${p.mode == "mandatory" ? "Escalates" : "Blocks access"} at $until UTC';
  }
  return '${reviewModes[p.mode]}  ·  Due $due';
}

Widget _reviewFacts(Map<String, String> facts) => Column(
  crossAxisAlignment: CrossAxisAlignment.stretch,
  children: [
    for (final entry in facts.entries) ...[
      const SizedBox(height: 8),
      Text(entry.key, style: small),
      SelectableText(entry.value, style: mono.copyWith(fontSize: 12)),
    ],
  ],
);
