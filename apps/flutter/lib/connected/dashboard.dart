part of 'screen.dart';

extension _OwnerHome on _ConnectedState {
  Future<void> refreshDashboard() async {
    final client = ws;
    try {
      final result = await client.ownerDashboard();
      if (mounted && session == client && page == PageId.dashboard)
        dashboard = result;
    } catch (_) {
      dashboard = null;
      rethrow;
    }
  }

  List<Widget> ownerPage() {
    final board = dashboard;
    if (board == null)
      return [
        if (!busy)
          const Text(
            'Dashboard unavailable. Refresh to try again.',
            style: small,
          ),
      ];
    return [
      OwnerOverview(
        board,
        ws.membership!['name'],
        onOpen: (item) => run(() => openOwnerItem(item)),
        onProjects: () => run(() => load(PageId.projects)),
      ),
    ];
  }

  // A dashboard row is for navigation only. Reload the exact scope and
  // re-enter the regular verification and decision flows before acting.
  Future<void> openOwnerItem(OwnerItem item) async {
    final client = ws, target = item.scope;
    final selected = dashboard!.projects.singleWhere(
      (p) => p['id'] == target.project,
    );
    if (item.link == OwnerLink.invite) {
      final incoming = await client.accessList();
      if (!mounted || session != client) return;
      final row = incoming
          .where(
            (r) =>
                r['id'] == item.ref &&
                r['project_id'] == target.project &&
                r['environment_id'] == target.environment &&
                r['usable'] == true &&
                r['outgoing'] == true &&
                r['state'] == 'active' &&
                !endedAccess(r),
          )
          .firstOrNull;
      if (row == null) throw const Failure(409);
      clear();
      page = PageId.sharing;
      rows = incoming;
      await manage(row);
      return;
    }
    clear();
    project = selected;
    page = switch (item.link) {
      OwnerLink.change || OwnerLink.proposal => PageId.changes,
      OwnerLink.agent => PageId.agents,
      OwnerLink.pipeline => PageId.schemas,
      _ => PageId.deployments,
    };
    await loadConfig(set: target.set, environment: target.environment);
    if (!mounted || session != client) return;
    if (doc?['set'] != target.set ||
        env != target.environment ||
        doc?['revision'] != target.revision) {
      clear();
      page = PageId.dashboard;
      throw const Failure(409);
    }
    switch (item.link) {
      case OwnerLink.change:
        final change = submissions
            .where((r) => r['id'] == item.ref && r['state'] == 'pending')
            .firstOrNull;
        if (change == null) throw const Failure(409);
        await openChange(change);
      case OwnerLink.proposal:
        final p = proposals
            .where((r) => r['id'] == item.ref && r['environment_id'] == env)
            .firstOrNull;
        if (p == null || p['change_id'] != null) throw const Failure(409);
        if (p['stale'] == false &&
            p['supplier']?['usable'] == true &&
            !endedAccess(p['supplier'])) {
          await reviewProposal(p, p['supplier']);
        }
      case OwnerLink.release:
        final release = releases
            .where((r) => r['id'] == item.ref && r['current'] == true)
            .firstOrNull;
        if (release == null) throw const Failure(409);
        await verifyRelease(release);
      default:
        break;
    }
  }
}

const _red = Color(0xffb33045);
const _queueKinds = {
  OwnerKind.proposals: ('Supplier proposals', LucideIcons.gitPullRequest, blue),
  OwnerKind.approvals: ('Pending approvals', LucideIcons.vote, blue),
  OwnerKind.outdated: ('Outdated deployments', LucideIcons.history, _amber),
  OwnerKind.expiring: ('Expiring access', LucideIcons.clock, _amber),
  OwnerKind.drift: ('Configuration drift', LucideIcons.activity, _red),
};

class OwnerOverview extends StatefulWidget {
  final OwnerDashboard board;
  final String organization;
  final ValueChanged<OwnerItem> onOpen;
  final VoidCallback onProjects;
  const OwnerOverview(
    this.board,
    this.organization, {
    super.key,
    required this.onOpen,
    required this.onProjects,
  });

  @override
  State<OwnerOverview> createState() => _OwnerOverviewState();
}

class _OwnerOverviewState extends State<OwnerOverview> {
  String? project, environment;
  int days = 7;
  OwnerKind? filter;
  bool evidence = false;
  Timer? clock;
  int limit = 25;

  @override
  void dispose() {
    clock?.cancel();
    super.dispose();
  }

  @override
  void didUpdateWidget(OwnerOverview old) {
    super.didUpdateWidget(old);
    if (!widget.board.projects.any((p) => p['id'] == project)) project = null;
    if (!widget.board.environments.containsKey(environment)) environment = null;
  }

  Widget select(
    String hint,
    String? selected,
    Map<String, String> options,
    ValueChanged<String?> changed,
  ) {
    return PopupMenuButton<String>(
      tooltip: hint,
      initialValue: selected ?? '',
      onSelected: (v) {
        limit = 25;
        changed(v.isEmpty ? null : v);
      },
      itemBuilder: (_) => [
        for (final e in options.entries)
          CheckedPopupMenuItem(
            value: e.key,
            checked: e.key == (selected ?? ''),
            child: Text(e.value),
          ),
      ],
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: Colors.white,
          border: Border.all(color: line),
          borderRadius: BorderRadius.circular(9),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Flexible(
              child: Text(
                options[selected ?? '']!,
                style: label,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 8),
            const Icon(LucideIcons.chevronDown, size: 15),
          ],
        ),
      ),
    );
  }

  Widget metric(OwnerKind kind, int count) {
    final (name, icon, color) = _queueKinds[kind]!;
    final selected = filter == kind;
    return Material(
      color: selected ? const Color(0xffedf3ff) : Colors.white,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: selected ? blue : line),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(12),
        onTap: () => setState(() {
          limit = 25;
          filter = selected ? null : kind;
          evidence = false;
        }),
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Text(
                    '$count',
                    style: const TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 25,
                    ),
                  ),
                  const Spacer(),
                  Icon(icon, color: count > 0 ? color : muted, size: 19),
                ],
              ),
              const SizedBox(height: 6),
              Text(name, style: label),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final board = widget.board;
    final projects = {
      for (final p in board.projects) p['id'] as String: p['name'] as String,
    };
    final now = DateTime.now();
    clock?.cancel();
    clock = Timer(board.nextUpdate(now, days), () => setState(() {}));
    final items = board.items(
      now,
      days: days,
      project: project,
      environment: environment,
    );
    final checks = items
        .where(
          (i) =>
              i.kind != OwnerKind.expiring &&
              (i.link == OwnerLink.release || i.link == OwnerLink.deployment),
        )
        .toList();
    final visible = evidence
        ? checks
        : items
              .where(
                (i) => filter == null
                    ? _queueKinds.containsKey(i.kind) ||
                          i.kind == OwnerKind.publication
                    : i.kind == filter,
              )
              .toList();
    final count = board.setsIn(
      project ?? board.environmentProjects[environment],
    );
    final projectCount = project == null && environment == null
        ? projects.length
        : 1;
    final verified = items
        .where((i) => i.kind == OwnerKind.matching || i.kind == OwnerKind.drift)
        .length;
    final coverage = verified == 0
        ? 'No current verified runtime results'
        : '$verified workload${verified == 1 ? "" : "s"} with current checks';
    final partial = project == null
        ? board.partial.isNotEmpty
        : board.partial.contains(project);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Heading(
          widget.organization,
          '$projectCount active project${projectCount != 1 ? "s" : ""}  ·  $count set${count == 1 ? "" : "s"} on this device  ·  Refreshed ${_historyDate(board.refreshed)}',
        ),
        const SizedBox(height: 16),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            select(
              'Filter projects',
              project,
              {'': 'All projects', ...projects},
              (v) => setState(() {
                project = v;
                environment = null;
              }),
            ),
            select('Filter environments', environment, {
              '': 'All environments',
              for (final e in board.environments.entries)
                if (project == null ||
                    board.environmentProjects[e.key] == project)
                  e.key: project == null
                      ? '${projects[board.environmentProjects[e.key]]} / ${e.value}'
                      : e.value,
            }, (v) => setState(() => environment = v)),
            select('Access expiration window', '$days', {
              for (final d in [1, 7, 14, 30])
                '$d': 'Access ending in $d day${d == 1 ? "" : "s"}',
            }, (v) => setState(() => days = int.parse(v!))),
            action(LucideIcons.box, 'Projects', widget.onProjects),
          ],
        ),
        if (partial)
          const Padding(
            padding: EdgeInsets.only(top: 12),
            child: Text(
              'Partial coverage. Another owner device holds additional sets or environments.',
              style: label,
            ),
          ),
        const SizedBox(height: 18),
        LayoutBuilder(
          builder: (_, box) {
            final columns = box.maxWidth >= 870
                ? 5
                : box.maxWidth >= 535
                ? 3
                : box.maxWidth >= 310
                ? 2
                : 1;
            return Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                for (final kind in _queueKinds.keys)
                  SizedBox(
                    width: (box.maxWidth - 10 * (columns - 1)) / columns,
                    child: metric(
                      kind,
                      items.where((i) => i.kind == kind).length,
                    ),
                  ),
              ],
            );
          },
        ),
        const SizedBox(height: 22),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 10,
          runSpacing: 8,
          children: [
            Text(
              evidence
                  ? 'Deployment evidence'
                  : filter == null
                  ? 'Needs attention'
                  : _queueKinds[filter]!.$1,
              style: label.copyWith(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                if (filter != null || evidence)
                  action(
                    LucideIcons.list,
                    'All tasks',
                    () => setState(() {
                      filter = null;
                      evidence = false;
                    }),
                  ),
                if (!evidence)
                  action(
                    LucideIcons.server,
                    'Deployment evidence (${checks.length})',
                    () => setState(() {
                      filter = null;
                      evidence = true;
                    }),
                  ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          evidence
              ? 'Includes earlier revisions, supplier reports, verified checks and unknown results. Environments without delivery activity have no evidence here.'
              : '$coverage. Drift requires a signed mismatch within five minutes. Earlier revisions can have unchanged values.',
          style: small,
        ),
        if (visible.isEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: panel(
              Padding(
                padding: const EdgeInsets.all(20),
                child: Text(
                  projects.isEmpty
                      ? 'Open Projects to create your first project.'
                      : evidence
                      ? 'No delivery evidence in this selection.'
                      : 'No tasks in this selection. Missing runtime checks leave the deployed configuration unknown.',
                  style: label,
                ),
              ),
            ),
          ),
        for (final item in visible.take(limit))
          OwnerTask(
            item,
            project: projects[item.scope.project]!,
            environment: board.environments[item.scope.environment]!,
            open: () => widget.onOpen(item),
          ),
        if (visible.length > limit)
          TextButton(
            onPressed: () => setState(() => limit += 25),
            child: Text('Show more  ·  ${visible.length - limit} remaining'),
          ),
      ],
    );
  }
}

class OwnerTask extends StatelessWidget {
  final OwnerItem item;
  final String project, environment;
  final VoidCallback open;
  const OwnerTask(
    this.item, {
    super.key,
    required this.project,
    required this.environment,
    required this.open,
  });
  @override
  Widget build(BuildContext context) {
    final (name, icon, color) =
        _queueKinds[item.kind] ??
        switch (item.kind) {
          OwnerKind.publication => (
            'Awaiting publication',
            LucideIcons.fileCheck,
            blue,
          ),
          OwnerKind.matching => (
            'Verified checks match',
            LucideIcons.shieldCheck,
            green,
          ),
          OwnerKind.reported => ('Supplier report', LucideIcons.truck, blue),
          _ => ('Runtime unknown', LucideIcons.circleHelp, muted),
        };
    final verb = switch (item.link) {
      OwnerLink.proposal => item.ready ? 'Review proposal' : 'View proposals',
      OwnerLink.change => 'Review change',
      OwnerLink.invite => 'Manage access',
      OwnerLink.agent => 'Open Agents',
      OwnerLink.pipeline => 'Open schemas',
      OwnerLink.release => 'Inspect checks',
      OwnerLink.deployment => 'Deployments',
    };
    final scope = [
      project,
      if (item.scope.title != null) item.scope.title,
      environment,
    ].join('  /  ');
    return Padding(
      padding: const EdgeInsets.only(top: 10),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(16),
          child: LayoutBuilder(
            builder: (_, box) {
              final body = Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(scope, style: label.copyWith(fontSize: 15)),
                  const SizedBox(height: 5),
                  Wrap(
                    spacing: 10,
                    runSpacing: 4,
                    children: [
                      Text(switch (item.kind) {
                        OwnerKind.proposals => 'Supplier proposal',
                        OwnerKind.approvals => 'Pending approval',
                        OwnerKind.outdated => 'Earlier revision',
                        _ => name,
                      }, style: label.copyWith(color: color)),
                      Text(item.title, style: label),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    [
                      item.detail,
                      if (item.time != null)
                        _historyDate(
                          DateTime.fromMillisecondsSinceEpoch(
                            item.time! * 1000,
                          ),
                        ),
                      item.ref.substring(0, 8),
                    ].join('  ·  '),
                    style: small,
                  ),
                ],
              );
              final button = action(icon, verb, open);
              return box.maxWidth < 565
                  ? Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [body, const SizedBox(height: 10), button],
                    )
                  : Row(
                      children: [
                        Expanded(child: body),
                        const SizedBox(width: 12),
                        button,
                      ],
                    );
            },
          ),
        ),
      ),
    );
  }
}
