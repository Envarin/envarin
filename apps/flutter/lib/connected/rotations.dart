part of 'screen.dart';

extension _Rotations on _ConnectedState {
  List<Widget> rotationPanel(List<Json> agents) {
    final entries = (view!['entries'] as List).cast<Json>().where(
      (e) => e['kind'] == 'secret',
    );
    return [
      ...directPanel(entries.toList()),
      const SizedBox(height: 20),
      if (agents.isEmpty) ...[
        panel(
          Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('No provider assignments', style: label),
                const SizedBox(height: 8),
                const Text(
                  'Use a dedicated set. Add an environment-specific secret with the value envarin-provider: followed by the provider binding UUID. Enroll a rotation Agent with the matching operator policy.',
                  style: small,
                ),
                const SizedBox(height: 12),
                action(
                  LucideIcons.slidersHorizontal,
                  'Configuration',
                  () => run(() => load(PageId.config)),
                ),
              ],
            ),
          ),
        ),
      ] else
        RotationBoard(
          agents: agents,
          now: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          operate: (a, op) => run(() => rotationDecision(a, op)),
          setup: (a) => run(() => agentSetup(a)),
        ),
      const SizedBox(height: 14),
      panel(
        ExpansionTile(
          title: const Text('Policy setup and entry IDs', style: label),
          shape: const Border(),
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text(
                    'Use these local IDs in your owner policy for stored values. Agent rotation requires a provider handle and a separate operator policy. Enable ENVARIN_ROTATION_CONTROL=1 on the Agent for remote requests.',
                    style: small,
                  ),
                  _reviewFacts({
                    'Project': project!['id'],
                    'Set': doc!['set'],
                    'Environment': env,
                    for (final e in entries) 'Secret  ·  ${e["name"]}': e['id'],
                  }),
                ],
              ),
            ),
          ],
        ),
      ),
    ];
  }

  Future<void> rotationDecision(Json agent, String operation) async {
    final selected = doc, owner = ws;
    final result = await showDialog<({int? at})>(
      context: context,
      builder: (_) => RotationDialog(
        agent: agent,
        operation: operation,
        scope: '${project!["name"]} / ${view!["title"]} / $scope',
      ),
    );
    if (result == null || !mounted || session != owner || selected != doc)
      return;
    try {
      final request = await owner.requestRotation(
        agent,
        operation,
        at: result.at,
      );
      if (session != owner) return;
      notice =
          'Request queued  ·  $request. Check the signed Agent response for the outcome.';
    } on Failure catch (e) {
      if (e.status == 409 && session == owner) await pollAgents();
      rethrow;
    }
    await pollAgents();
  }
}

String _rotDate(int? seconds) => seconds == null
    ? 'Unknown'
    : _reviewDate(
        DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true),
      );
const _phaseNames = {
  'scheduled': 'Scheduled',
  'preparing': 'Preparing credential',
  'deploying': 'Updating deployments',
  'retiring': 'Retiring previous credential',
  'verified': 'Revocation verified',
};
const _results = {
  'accepted': 'Accepted',
  'verified': 'Revocation verified',
  'retry': 'Retry pending',
  'rejected': 'Request rejected',
  'scheduled': 'Scheduled',
  'cancelled': 'Cancelled',
  'duplicate': 'Already processed',
  'uninitialized': 'Awaiting first inspection',
  'consistent': 'Provider and deployments agree',
  'conflict': 'Provider conflict',
  'rollout-incomplete': 'Deployment incomplete',
  'draining': 'Draining connections',
  'awaiting-confirmation': 'Retirement awaiting confirmation',
  'awaiting-retirement': 'Ready for retirement',
  'resume-preparation': 'Preparation incomplete',
  'awaiting-first-rotation': 'Awaiting first rotation',
  'due': 'Renewal due',
  'expired': 'Expired',
  'overdue': 'Overdue',
};

class RotationBoard extends StatelessWidget {
  final List<Json> agents;
  final int now;
  final void Function(Json, String) operate;
  final ValueChanged<Json> setup;
  const RotationBoard({
    super.key,
    required this.agents,
    required this.now,
    required this.operate,
    required this.setup,
  });

  String signal(Json a) {
    final r = a['monitor'] as RotationStatus?;
    if (a['invalid'] == true) return 'Unverified';
    if (a['expires'] <= now) return 'Assignment expired';
    if (a['eligible'] != true) return 'Blocked';
    if (r == null) return 'Awaiting report';
    if (!r.fresh(now)) return 'Stale report';
    if (r.pending(now)) return 'Request pending';
    final check = r.status['reconciliation']?['status'];
    if (check == 'conflict' || check == 'rollout-incomplete')
      return _results[check]!;
    if (r.failures > 0) return 'Retry pending';
    if (!r.idle) return 'In progress';
    final last = r.status['last']?['status'];
    if (last == 'rejected') return 'Request rejected';
    if (last == 'accepted') return 'Awaiting outcome';
    return r.expiration(now);
  }

  @override
  Widget build(BuildContext context) {
    final states = agents.map(signal).toList();
    final count = states.where((s) => s == 'Current').length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 10,
          runSpacing: 6,
          alignment: WrapAlignment.spaceBetween,
          children: [
            Text(
              'Provider-managed credentials',
              style: label.copyWith(fontSize: 17),
            ),
            Text(
              '$count current  ·  ${agents.length - count} to review  ·  UTC',
              style: small,
            ),
          ],
        ),
        for (final agent in agents) ...[
          const SizedBox(height: 12),
          card(agent),
        ],
      ],
    );
  }

  Widget card(Json a) {
    final r = a['monitor'] as RotationStatus?;
    final state = signal(a);
    final actionable =
        a['invalid'] != true && a['eligible'] == true && r != null;
    final color = switch (state) {
      'Current' => green,
      'Request pending' || 'In progress' => blue,
      'Awaiting report' ||
      'Stale report' ||
      'Retry pending' ||
      'Due' => _reviewTone,
      _ => _reviewRed,
    };
    final data = r?.status;
    final last = data?['last'];
    final check = data?['reconciliation'];
    final early = r?.early;
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              alignment: WrapAlignment.spaceBetween,
              children: [
                Text(
                  a['rotation_name'] ?? 'Provider handle',
                  style: mono.copyWith(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                pill(
                  state,
                  color,
                  color.withValues(alpha: .09),
                  icon: state == 'Current'
                      ? LucideIcons.shieldCheck
                      : LucideIcons.clock,
                ),
              ],
            ),
            const SizedBox(height: 5),
            Text(
              '${a["client"]}  ·  Assignment expires ${_rotDate(a["expires"])}',
              style: small,
            ),
            if (r == null || a['invalid'] == true) ...[
              const SizedBox(height: 14),
              Text(
                a['invalid'] == true
                    ? 'The current journal and signed report could not be matched. Wait for a new check-in or inspect the Agent.'
                    : 'Start the matching Agent in watch mode to receive signed rotation reports.',
                style: label,
              ),
            ] else ...[
              const SizedBox(height: 16),
              Wrap(
                spacing: 26,
                runSpacing: 12,
                children: [
                  field('Renewal starts', _rotDate(r.due)),
                  field(
                    'Effective expiry  ·  ${r.expiration(now)}',
                    _rotDate(r.deadline),
                  ),
                  field('Provider inspected', _rotDate(data!['inspected'])),
                  if (early != null) field('Early rotation', _rotDate(early)),
                ],
              ),
              const SizedBox(height: 16),
              Row(
                children: [
                  Icon(
                    r.failures > 0
                        ? LucideIcons.triangleAlert
                        : LucideIcons.activity,
                    size: 17,
                    color: r.failures > 0 ? _reviewTone : muted,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      '${_phaseNames[r.phase]}  ·  ${data["instances"]} deployment instance${data["instances"] == 1 ? "" : "s"}',
                      style: label,
                    ),
                  ),
                ],
              ),
              if (r.failures > 0) ...[
                const SizedBox(height: 6),
                Text(
                  'Failed attempts  ${r.failures}  ·  Retry scheduled for ${_rotDate(data["next_run"])}',
                  style: label.copyWith(color: _reviewTone),
                ),
                const Text(
                  'Check the provider before recovery. The Agent retries the same cycle and verifies retirement before completion.',
                  style: small,
                ),
              ],
              if (check != null)
                Text(
                  '${_results[check["status"]] ?? "Unknown result"}  ·  ${_rotDate(check["at"])}',
                  style: label,
                ),
              const SizedBox(height: 8),
              Text(
                'Signed report  ·  ${_rotDate(r.issued)}  ·  ${data["emergency"] ? "Emergency enabled" : "Emergency disabled"}',
                style: small,
              ),
              if (last != null)
                SelectableText(
                  '${rotationOperations[last["operation"]]}  ·  ${_results[last["status"]] ?? "Unknown result"}  ·  ${r.ack}',
                  style: small,
                ),
              if (r.pending(now))
                SelectableText(
                  'Waiting for Agent  ·  ${r.pendingId}',
                  style: small,
                )
              else if (data['control'] != true)
                const Text(
                  'Monitoring only. Remote requests are disabled on this Agent.',
                  style: small,
                ),
            ],
            const Divider(height: 28),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                if (actionable)
                  for (final op in [
                    'reconcile',
                    'recover',
                    'schedule',
                    'cancel',
                    'emergency',
                  ])
                    if (r.allows(op, now))
                      action(
                        switch (op) {
                          'recover' => LucideIcons.rotateCcw,
                          'schedule' => LucideIcons.calendarClock,
                          'emergency' => LucideIcons.zap,
                          'cancel' => LucideIcons.x,
                          _ => LucideIcons.refreshCw,
                        },
                        rotationOperations[op]!,
                        () => operate(a, op),
                        primary: op == 'recover',
                      ),
                TextButton(
                  onPressed: () => setup(a),
                  child: const Text('Operator setup'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget field(String name, String value) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(name, style: small),
      const SizedBox(height: 3),
      Text(value, style: mono.copyWith(fontSize: 12)),
    ],
  );
}
