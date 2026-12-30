part of 'screen.dart';

const _states = {
  'pending': 'Pending',
  'rejected': 'Rejected',
  'cancelled': 'Cancelled',
  'published': 'Published',
  'stale': 'Stale',
};

String _rule(Json? r) {
  if (r == null) return 'Immediate publication';
  if (r['mode'] != 'approval') return changeModes[r['mode']]!;
  return '${r["approvals"]} required  ·  ${r["internal_min"]} internal minimum';
}

extension _Changes on _ConnectedState {
  Future<void> loadChanges(Json current) async {
    final history = await ws.changes(current['set']);
    if (!mounted || doc != current) return;
    submissions = history;
    final pending = await ws.pendingProposals(current['set']);
    final contacts = await ws.accessList();
    if (!mounted || doc != current) return;
    proposals = [
      for (final item in pending)
        {
          ...item,
          'supplier': contacts
              .where(
                (r) =>
                    r['id'] == item['invitation'] &&
                    r['outgoing'] == true &&
                    r['project_id'] == current['project'] &&
                    r['environment_id'] == item['environment_id'],
              )
              .firstOrNull,
        },
    ];
    if (env == 'base') return;
    final rules = await ws.changePolicy(env);
    if (!mounted || doc != current) return;
    reviewers = contacts
        .where(
          (r) =>
              r['outgoing'] == true &&
              r['environment_id'] == env &&
              r['project_id'] == project!['id'] &&
              r['usable'] == true,
        )
        .toList();
    changeRules = rules;
  }

  Future<void> loadInbox() async {
    final workspace = ws;
    final assignments = (await workspace.accessList()).where(
      (r) =>
          r['outgoing'] == false &&
          r['reviewer'] == true &&
          r['usable'] == true &&
          r['expired'] == false &&
          r['state'] == 'active',
    );
    final items = <Json>[];
    for (final r in assignments) {
      if (!mounted || session != workspace) return;
      for (final change in await workspace.reviews(r)) {
        items.add({...change, 'reviewer': r, 'state': 'pending'});
      }
    }
    items.sort((a, b) => b['created'].compareTo(a['created']));
    if (mounted && session == workspace) submissions = items;
  }

  List<Widget> reviewInbox() => [
    Heading(
      ws.membership!['name'],
      'Review requests for this relationship and device. Each person has one vote per environment.',
    ),
    const SizedBox(height: 18),
    if (submissions.isEmpty)
      tile(
        'No pending reviews',
        'Only active reviewer assignments appear here.',
        LucideIcons.inbox,
      ),
    for (final item in submissions) changeRow(item),
  ];

  List<Widget> changesPage() {
    final rules = changeRules;
    final set = doc?['set'];
    final pending = submissions.where((c) => c['state'] == 'pending');
    final history = submissions.where((c) => c['state'] != 'pending');
    return [
      Heading(
        project!['name'],
        doc == null
            ? 'Create a set in Configuration first.'
            : '${view!["title"]}  ·  Active revision ${doc!["revision"]}  ·  ${pending.length} pending',
      ),
      if (doc != null) ...[
        const SizedBox(height: 18),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            chooser('Set', set, [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
            if (envs.isNotEmpty)
              chooser('Policy environment', env, [
                ('base', 'Choose policy environment'),
                for (final e in envs) (e['id'] as String, e['name'] as String),
              ], (v) => run(() => loadConfig(environment: v))),
          ],
        ),
        if (rules != null) ...[const SizedBox(height: 14), policyPanel(rules)],
        supplierInbox(),
        const SizedBox(height: 24),
        const Text(
          'Pending changes',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 5),
        const Text(
          'All environments for this set. Publishing applies every affected revision together.',
          style: small,
        ),
        const SizedBox(height: 12),
        if (pending.isEmpty)
          tile(
            'No changes awaiting publication',
            'New approval requests will appear here.',
            LucideIcons.check,
          ),
        for (final item in pending) changeRow(item),
        const SizedBox(height: 18),
        const Text(
          'Change history',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 5),
        const Text(
          'The latest 100 governed submissions include pending changes. Immediate edits do not create a review record.',
          style: small,
        ),
        const SizedBox(height: 12),
        for (final item in history) changeRow(item),
      ],
    ];
  }

  Widget changeRow(Json item) {
    final Json? r = item['reviewer'];
    final status = item['decision'] == 'approve'
        ? 'You approved'
        : _states[item['state']]!;
    final color = switch (status) {
      'Pending' => blue,
      'You approved' || 'Published' => green,
      'Rejected' => Colors.red.shade800,
      _ => muted,
    };
    final title = r != null
        ? _route(r)
        : '${view!["title"]}  ·  Revision ${item["revision"]}';
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: panel(
        InkWell(
          onTap: () => run(() => openChange(item)),
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 12,
                        runSpacing: 8,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Text(title, style: label.copyWith(fontSize: 15)),
                          pill(status, color, color.withValues(alpha: .09)),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        '${item["created"].toString().split(".").first}  ·  ${item["id"]}',
                        style: small,
                      ),
                      if (r != null)
                        Text('${_person(r)}  ·  ${r["id"]}', style: small),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                const Icon(LucideIcons.chevronRight, size: 17),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Future<void> openChange(Json item) async {
    final Json? r = item['reviewer'];
    String? code;
    if (r != null) {
      code = ws.verifiedCode(r);
      if (code == null) {
        final record = await ws.evidence(r);
        if (!mounted || session == null) return;
        code = await showDialog<String>(
          context: context,
          builder: (_) => _Decision(r, record, 'review', null),
        );
        if (code == null || !mounted || session == null) return;
      }
    }
    final detail = await ws.inspectChange(
      r?['project_id'] ?? project!['id'],
      item,
      reviewer: r,
      code: code,
    );
    if (!mounted || session == null) return;
    if ((page == PageId.history && detail.state != 'published') ||
        (r == null && detail.revisions[doc!['set']] != item['revision']))
      throw const Failure(463);
    final operation = await showDialog<String>(
      context: context,
      builder: (_) => ChangeDialog(
        detail: detail,
        reviewer: r,
        relationship: ws.membership!['name'],
        sets: {for (final s in sets) s['id']: s['title']},
        environments: {
          for (final e in envs) e['id']: e['name'],
          if (r != null) r['environment_id']: r['environment'],
        },
      ),
    );
    if (operation == null || !mounted || session == null) return;
    final result = await ws.decideChange(detail, operation, reviewer: r);
    notice = switch (operation) {
      'approve' => 'Approval recorded. The owner must publish the change.',
      'reject' => 'Change rejected. The active configuration is unchanged.',
      'cancel' => 'Change cancelled. The active configuration is unchanged.',
      _ =>
        detail.revisions.length == 1
            ? 'Published revision ${detail.revisions[detail.target]}.'
            : 'Published all ${detail.revisions.length} affected sets.',
    };
    final delivery = result['distribution'];
    if (delivery != null) {
      notice =
          '$notice  ${delivery["refreshed"]} shares refreshed. ${delivery["review"]} need review.';
      if (delivery['failed'] > 0)
        notice =
            '$notice  ${delivery["failed"]} deliveries failed. Check Recipient access.';
    }
    if (mounted && session != null) await refresh();
  }

  Widget policyPanel(Json rules) {
    final policies = (rules['policies'] as List).cast<Json>();
    final baseline = policies.where((p) => p['set_id'] == null).firstOrNull;
    final extra = policies.where((p) => p['set_id'] == doc!['set']).firstOrNull;
    final assigned = (rules['reviewers'] as List).cast<Json>();
    return panel(
      ExpansionTile(
        leading: const Icon(LucideIcons.shieldCheck, color: blue),
        title: Text('$scope publication rules', style: label),
        subtitle: Text(
          [
            'Environment  ·  ${_rule(baseline)}',
            if (extra != null && extra['mode'] != 'immediate')
              'This set  ·  ${_rule(extra)}',
            assigned.length == 1
                ? '1 reviewer'
                : '${assigned.length} reviewers',
          ].join('\n'),
          style: small,
        ),
        childrenPadding: const EdgeInsets.fromLTRB(18, 4, 18, 18),
        expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text(
            'The strongest requirements across the environment and all affected sets apply. Changes to rules or reviewers immediately invalidate pending changes in this project.',
            style: small,
          ),
          for (final pair in [('Environment', baseline), ('This set', extra)])
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(pair.$1, style: label),
              subtitle: Text(
                pair.$1 == 'This set' &&
                        (extra == null || extra['mode'] == 'immediate')
                    ? 'No additional requirement'
                    : _rule(pair.$2),
              ),
              trailing: TextButton(
                onPressed: () =>
                    run(() => editRule(pair.$1 == 'This set', pair.$2)),
                child: const Text('Edit'),
              ),
            ),
          const Divider(),
          const SizedBox(height: 8),
          const Text('Environment reviewers', style: label),
          for (final a in assigned) reviewerRow(a),
          const SizedBox(height: 12),
          Align(
            alignment: Alignment.centerLeft,
            child: action(
              LucideIcons.userPlus,
              'Add reviewer',
              () => run(() => addReviewer(assigned)),
            ),
          ),
        ],
      ),
    );
  }

  Widget reviewerRow(Json a) {
    final r = reviewers.where((r) => r['id'] == a['invitation']).firstOrNull;
    final name = r == null ? 'Reviewer' : _person(r);
    return ListTile(
      contentPadding: EdgeInsets.zero,
      title: Text(name, style: label),
      subtitle: Text('${a["invitation"]}', style: small),
      trailing: tool(
        LucideIcons.userMinus,
        'Remove reviewer',
        () => run(() async {
          if (!await confirm(
                context,
                'Remove reviewer?',
                'Remove $name from $scope? Pending changes in this project become stale. Existing shares remain in place.',
                'Remove reviewer',
                danger: true,
              ) ||
              !mounted ||
              session == null)
            return;
          await ws.removeReviewer(a['invitation']);
          notice = 'Reviewer removed.';
          await loadConfig();
        }),
      ),
    );
  }

  Future<void> addReviewer(List<Json> assigned) async {
    final candidates = reviewers
        .where(
          (r) =>
              r['state'] == 'active' &&
              r['expired'] == false &&
              !assigned.any((a) => a['invitation'] == r['id']),
        )
        .toList();
    if (candidates.isEmpty) {
      notice =
          'No other active recipients. Provision a recipient for $scope first.';
      return;
    }
    final r = await showDialog<Json>(
      context: context,
      builder: (_) => ContactPicker(candidates, scope, existingOnly: true),
    );
    if (r == null || !mounted || session == null) return;
    final record = await ws.evidence(r);
    if (!mounted || session == null) return;
    final code = await showDialog<String>(
      context: context,
      builder: (_) => _Decision(r, record, 'nominate', ws.verifiedCode(r)),
    );
    if (code == null || !mounted || session == null) return;
    await ws.nominate(r, code);
    notice = 'Reviewer added for $scope.';
    await loadConfig();
  }

  Future<void> editRule(bool perSet, Json? rule) async {
    final change = await showDialog<Json>(
      context: context,
      builder: (_) => ChangePolicyDialog(
        environment: scope,
        set: perSet ? view!['title'] : null,
        rule: rule,
      ),
    );
    if (change == null || !mounted || session == null) return;
    await ws.configureChanges(
      env,
      change['mode'],
      set: perSet ? doc!['set'] : null,
      approvals: change['approvals'],
      internal: change['internal'],
    );
    notice = 'Publication rules updated for $scope.';
    await loadConfig();
  }
}
