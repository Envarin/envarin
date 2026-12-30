part of 'screen.dart';

extension _StoredRotations on _ConnectedState {
  List<Widget> directPanel(List<Json> entries) {
    final paired = ws.directSession(project!['id'], env) != null;
    final items = ws.directItems(doc!, env);
    final labels = <String, String>{
      for (final set in sets) set['id']: set['title'],
    };
    return [
      Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 12,
        runSpacing: 8,
        children: [
          Text(
            'Secrets stored in Envarin',
            style: label.copyWith(fontSize: 17),
          ),
          if (paired)
            action(
              LucideIcons.unplug,
              'Disconnect host',
              () => run(() async => ws.disconnectRotation()),
            )
          else
            action(LucideIcons.plug, 'Pair rotation host', () => run(pairHost)),
        ],
      ),
      if (items.isEmpty)
        Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Text(
            paired
                ? 'No binding for this set. Choose a source set from the paired policy.'
                : 'Pair the local provider to rotate an environment-specific value. Envarin checks linked sets, approvals and each deployment before retiring the previous credential.',
            style: small,
          ),
        ),
      for (final row in items) ...[
        const SizedBox(height: 12),
        DirectRotationCard(
          item: row.item,
          snapshot: row.snapshot,
          name: entries
              .where(
                (e) =>
                    e['id'] == row.item['entry'] && e['origin'] == 'override',
              )
              .firstOrNull?['name'],
          labels: labels,
          operate: (shown) => run(() => directAction(row.item, shown)),
          changes: () => run(() => load(PageId.changes)),
        ),
      ],
    ];
  }

  Future<void> pairHost() async {
    final account = ws, selected = doc!;
    final code = await showDialog<String>(
      context: context,
      builder: (_) => PairHostDialog(scope: '${project!["name"]} / $scope'),
    );
    if (code == null || !mounted || session != account || doc != selected)
      return;
    await account.connectRotation(selected, env, code);
  }

  Future<void> directAction(Json item, DirectSnapshot? shown) async {
    final account = ws, selected = doc!, environment = env;
    if (shown != null) {
      final entry = (view!['entries'] as List).singleWhere(
        (e) => e['id'] == item['entry'],
      );
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (_) => DirectDecision(
          shown: shown,
          scope: '${project!["name"]} / ${view!["title"]} / $scope',
          name: entry['name'],
        ),
      );
      if (confirmed != true ||
          !mounted ||
          session != account ||
          doc != selected)
        return;
    }
    try {
      await account.runDirect(
        selected,
        environment,
        item['binding'],
        advance: shown,
      );
    } finally {
      if (mounted && session == account && doc == selected && shown != null) {
        await loadConfig(set: selected['set'], environment: environment);
      }
    }
  }
}

class PairHostDialog extends StatefulWidget {
  final String scope;
  const PairHostDialog({super.key, required this.scope});
  @override
  State<PairHostDialog> createState() => _PairHostDialogState();
}

class _PairHostDialogState extends State<PairHostDialog> {
  final code = TextEditingController();
  @override
  void dispose() {
    code.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: const Text('Pair rotation host'),
    content: SizedBox(
      width: 500,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(widget.scope, style: label),
          const SizedBox(height: 12),
          const Text(
            'On this computer, review the owner policy and run this command from apps/cli. Replace POLICY with its path.',
            style: label,
          ),
          const SizedBox(height: 10),
          SelectableText(
            'dart run bin/rotation_host.dart POLICY ${_hostOrigin()}',
            style: mono,
          ),
          const SizedBox(height: 12),
          const Text(
            'Use the private code from your terminal. It grants access to the configured credentials for up to 15 minutes. Keep it out of logs and chat. Stop the host when finished.',
            style: small,
          ),
          const SizedBox(height: 18),
          TextField(
            controller: code,
            obscureText: true,
            autocorrect: false,
            enableSuggestions: false,
            enableIMEPersonalizedLearning: false,
            decoration: const InputDecoration(
              labelText: 'Private pairing code',
            ),
          ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Close'),
      ),
      FilledButton(
        onPressed: () => Navigator.pop(context, code.text.trim()),
        child: const Text('Pair host'),
      ),
    ],
  );
  String _hostOrigin() =>
      ['https', 'http'].contains(Uri.base.scheme) ? Uri.base.origin : 'desktop';
}

const _directStates = {
  'current': 'Current',
  'due': 'Renewal due',
  'expired': 'Expired',
  'overdue': 'Overdue',
  'in-progress': 'In progress',
  'awaiting-approval': 'Awaiting approval',
  'ready-to-retire': 'Ready for retirement',
  'awaiting-adoption': 'Awaiting deployment',
  'revocation-observed': 'Revocation observed',
  'verified': 'Revocation verified',
  'revocation-unconfirmed': 'Revocation unconfirmed',
  'overlap-unconfirmed': 'Overlap unconfirmed',
  'validation-blocked': 'Validation blocked',
  'revision-drift': 'Revision changed',
  'publication-blocked': 'Publication blocked',
  'queued': 'Another rotation is active',
};

class DirectRotationCard extends StatelessWidget {
  final Json item;
  final DirectSnapshot? snapshot;
  final String? name;
  final Map<String, String> labels;
  final ValueChanged<DirectSnapshot?> operate;
  final VoidCallback changes;
  const DirectRotationCard({
    super.key,
    required this.item,
    required this.snapshot,
    required this.name,
    required this.labels,
    required this.operate,
    required this.changes,
  });

  @override
  Widget build(BuildContext context) {
    final s = snapshot, review = s?.approval, timing = s?.result['schedule'];
    final targets = (item['targets'] as List).cast<Json>();
    final state = name == null
        ? 'Check source entry'
        : s == null
        ? 'Unchecked'
        : review != null
        ? (review.canPublish
              ? 'Approved'
              : review.pending
              ? 'Awaiting approval'
              : review.state)
        : _directStates[s.status] ?? 'Check status';
    final tone = switch (state) {
      'Current' || 'Approved' || 'Revocation verified' => green,
      'Awaiting approval' || 'Ready for retirement' || 'In progress' => blue,
      'Revocation unconfirmed' ||
      'Revision changed' ||
      'rejected' ||
      'Overdue' ||
      'Expired' => _reviewRed,
      _ => _reviewTone,
    };
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 6,
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  name ?? 'Missing environment override',
                  style: mono.copyWith(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                pill(
                  state,
                  tone,
                  tone.withValues(alpha: .09),
                  icon: state == 'Revocation verified'
                      ? LucideIcons.shieldCheck
                      : LucideIcons.keyRound,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              'Maximum age ${_interval(item["max_age_seconds"])}   ·   Renew ${_interval(item["renew_before_seconds"])} early',
              style: small,
            ),
            if (s != null)
              Text(
                'Checked ${_rotDate(s.checked)} UTC${timing == null ? "" : "   ·   Expires ${_rotDate(timing["expires"])} UTC"}',
                style: small,
              ),
            if (review != null) ...[
              const SizedBox(height: 14),
              for (final r in review.requirements)
                Text(
                  '${r.approved} of ${r.required} approvals   ·   ${r.internal} internal (${r.internalRequired} required)   ·   ${r.rejected} rejected',
                  style: label,
                ),
              SelectableText('Change  ${review.change}', style: small),
              if (review.pending && !review.canPublish)
                const Text(
                  'Reviewers vote in Review inbox. Refresh here after the decision.',
                  style: small,
                ),
            ],
            const Divider(height: 26),
            Text('Deployment targets  ·  ${targets.length}', style: label),
            for (final target in targets) targetRow(target),
            if (s?.phase == 'verified') ...[
              const SizedBox(height: 10),
              Text(
                'Previous credential revoked   ·   Replacement active',
                style: label.copyWith(color: green),
              ),
              Text(
                'Provider verified ${_rotDate(s!.result["verified_at"])} UTC',
                style: small,
              ),
            ] else if (s != null && !s.idle) ...[
              const SizedBox(height: 12),
              Text(switch (s.status) {
                'ready-to-retire' =>
                  'All required instances matched. Retirement will recheck the signed reports.',
                'revocation-unconfirmed' =>
                  'The provider has not confirmed both credentials. Verify the pair again before closing this cycle.',
                'revocation-observed' =>
                  'The provider reports the previous credential revoked. Verify again to close this cycle.',
                'revision-drift' =>
                  'Resolve the changed revisions with the operator before resuming.',
                'validation-blocked' =>
                  'Review schema readiness and Agent checks before resuming.',
                _ =>
                  'Retirement requires a fresh, matching environment report from every listed instance.',
              }, style: small),
            ],
            const Divider(height: 26),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (name != null) ...[
                  if (s?.action != null)
                    action(
                      s!.retirement
                          ? LucideIcons.shieldCheck
                          : LucideIcons.rotateCw,
                      s.action!,
                      () => operate(s),
                      primary: true,
                    ),
                  action(
                    LucideIcons.refreshCw,
                    s == null ? 'Inspect credential' : 'Refresh status',
                    () => operate(null),
                  ),
                ],
                if (review != null)
                  TextButton(
                    onPressed: changes,
                    child: const Text('Open changes'),
                  ),
              ],
            ),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              shape: const Border(),
              title: const Text('Binding and release receipts', style: small),
              children: [
                _reviewFacts({
                  'Binding': item['binding'],
                  if (s?.result['cycle'] != null) 'Cycle': s!.result['cycle'],
                  for (final t in targets) ...{
                    'Target  ·  ${t["id"]}': t['pin'],
                    if (s?.result['releases']?[t['id']] != null)
                      'Release  ·  ${s!.result["releases"][t["id"]]["release"]}':
                          s.result['releases'][t['id']]['receipt'],
                  },
                }),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget targetRow(Json t) {
    final release = snapshot?.result['releases']?[t['id']];
    final instances = (t['instances'] as List).cast<String>();
    final checks = snapshot?.observations[t['id']];
    final matches = instances.where((i) => checks?[i] == 'match').length;
    final reviewed = snapshot?.result['checkedAtRetirement'] == true;
    final complete = reviewed || matches == instances.length;
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            complete ? LucideIcons.circleCheck : LucideIcons.server,
            size: 17,
            color: complete ? green : muted,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${labels[t["set"]] ?? t["set"]}   ·   ${t["client"]}',
                  style: label,
                ),
                Text(
                  release == null
                      ? '${instances.length} expected   ·   ${t["rollout"] == true ? "Automatic dispatch" : "Manual delivery"}'
                      : reviewed
                      ? 'Revision ${release["revision"]}   ·   Matched before retirement'
                      : 'Revision ${release["revision"]}   ·   ${release["dispatched"] == true
                            ? "Dispatched"
                            : t["rollout"] == true
                            ? "Dispatch pending"
                            : "Manual delivery"}   ·   $matches/${instances.length} matched',
                  style: small,
                ),
                if (checks != null)
                  for (final i in instances)
                    if (checks[i] != 'match')
                      Text(
                        '${i.substring(0, 8)}   ·   ${checks[i] ?? "Waiting for report"}',
                        style: small.copyWith(color: _reviewTone),
                      ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class DirectDecision extends StatefulWidget {
  final DirectSnapshot shown;
  final String scope, name;
  const DirectDecision({
    super.key,
    required this.shown,
    required this.scope,
    required this.name,
  });
  @override
  State<DirectDecision> createState() => _DirectDecisionState();
}

class _DirectDecisionState extends State<DirectDecision> {
  bool accepted = false;
  @override
  Widget build(BuildContext context) {
    final s = widget.shown;
    return AlertDialog(
      scrollable: true,
      title: Text(s.action!),
      content: SizedBox(
        width: 500,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.scope, style: label),
            const SizedBox(height: 8),
            Text(widget.name, style: mono),
            _reviewFacts({
              'Provider binding': s.item['binding'],
              if (s.result['cycle'] != null && !s.idle)
                'Cycle': s.result['cycle'],
            }),
            const SizedBox(height: 16),
            Text(
              s.retirement
                  ? 'Recheck every deployment and retire the previous credential at the provider. Any remaining users of that credential may lose access. Completion requires independent confirmation of both credential states.'
                  : s.phase == 'retiring'
                  ? 'Query both generations and record verified revocation. A new retirement attempt requires separate confirmation.'
                  : 'The provider prepares an overlapping credential. The owner device updates encrypted revisions, requests required approvals and publishes approved releases to ${s.item["targets"].length} targets. Retirement requires separate confirmation.',
              style: label.copyWith(height: 1.55),
            ),
            CheckboxListTile(
              value: accepted,
              onChanged: (v) => setState(() => accepted = v == true),
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              title: Text(
                s.retirement
                    ? 'I authorize retirement of the previous credential.'
                    : 'I authorize this rotation step.',
                style: label,
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Close'),
        ),
        FilledButton(
          onPressed: accepted ? () => Navigator.pop(context, true) : null,
          style: s.retirement
              ? FilledButton.styleFrom(backgroundColor: _reviewRed)
              : null,
          child: Text(s.retirement ? 'Confirm retirement' : 'Continue'),
        ),
      ],
    );
  }
}
