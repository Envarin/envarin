part of 'screen.dart';

class ChangeDialog extends StatelessWidget {
  final ChangeSummary detail;
  final Json? reviewer;
  final String relationship;
  final Map<String, String> sets, environments;
  const ChangeDialog({
    super.key,
    required this.detail,
    required this.relationship,
    this.reviewer,
    this.sets = const {},
    this.environments = const {},
  });

  String describe(String key, Map<String, String> names) =>
      names[key] == null ? key : '${names[key]}  ·  ${key.substring(0, 8)}';

  Future<void> decide(BuildContext context, String operation) async {
    final (title, impact, button) = switch (operation) {
      'approve' => (
        'Sign approval?',
        'Your vote applies to the complete batch for ${reviewer!["environment"]}. The owner still needs to publish it.',
        'Sign approval',
      ),
      'reject' => (
        'Reject change?',
        'This ends the entire change for all environments. Further edits require a new submission.',
        'Sign rejection',
      ),
      'cancel' => (
        'Cancel change?',
        'This closes the request and discards any approvals for future use.',
        'Cancel change',
      ),
      _ => (
        'Publish change?',
        'All affected sets advance together after the server rechecks approvals. Existing shares follow their delivery policies.',
        'Publish now',
      ),
    };
    if (await confirm(
          context,
          title,
          '$impact\n\nChange  ·  ${detail.change}',
          button,
          danger: operation == 'reject' || operation == 'cancel',
        ) &&
        context.mounted) {
      Navigator.pop(context, operation);
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = detail;
    final owner = reviewer == null;
    final state = d.voted
        ? 'You approved'
        : d.canPublish
        ? 'Ready to publish'
        : _states[d.state]!;
    return AlertDialog(
      scrollable: true,
      title: Text(owner ? 'Change details' : 'Review change'),
      content: SizedBox(
        width: 560,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                pill(
                  'Signature verified',
                  green,
                  const Color(0xffe6f5f0),
                  icon: LucideIcons.shieldCheck,
                ),
                pill(state, blue, const Color(0xffedf3ff)),
              ],
            ),
            const SizedBox(height: 14),
            Text('Acting as $relationship', style: label),
            if (!owner) Text(_route(reviewer!), style: small),
            const SizedBox(height: 16),
            const Text('Encrypted commit message', style: small),
            const SizedBox(height: 6),
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: sky,
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: line),
              ),
              child: SelectableText(
                d.message,
                style: const TextStyle(fontSize: 15, color: ink, height: 1.45),
              ),
            ),
            const SizedBox(height: 12),
            const Text(
              'The signature covers the message, revisions and requirements. This summary excludes configuration names and values.',
              style: small,
            ),
            const Divider(height: 30),
            const Text('Affected revisions', style: label),
            for (final e in d.revisions.entries)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        '${describe(e.key, sets)}${e.key == d.target ? "  ·  Target" : ""}',
                        style: small,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Text('Revision ${e.value}', style: label),
                  ],
                ),
              ),
            const SizedBox(height: 14),
            Text(
              d.scope == 'all'
                  ? 'Scope  ·  All environments'
                  : 'Scope  ·  ${describe(d.scope, environments)}',
              style: small,
            ),
            const Divider(height: 30),
            const Text('Approval progress', style: label),
            for (final r in d.requirements) ...[
              const SizedBox(height: 10),
              Row(
                children: [
                  Icon(
                    r.complete ? LucideIcons.circleCheck : LucideIcons.clock,
                    size: 17,
                    color: r.complete ? green : muted,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      describe(r.environment, environments),
                      style: label,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 5),
              Text(
                r.required == 0
                    ? 'Commit message only'
                    : [
                        '${r.approved} of ${r.required} approvals',
                        if (r.internalRequired > 0)
                          '${r.internal} of ${r.internalRequired} internal',
                        if (r.rejected > 0) 'Rejected',
                      ].join('  ·  '),
                style: small,
              ),
            ],
            const SizedBox(height: 12),
            const Text(
              'Counts come from the server. Publication rechecks each signature and counts each person once per environment.',
              style: small,
            ),
            if (d.delegated) ...[
              const SizedBox(height: 8),
              const Text(
                'Includes Agent work. Publication requires an owner signature.',
                style: label,
              ),
            ],
            if (d.state == 'stale') ...[
              const SizedBox(height: 8),
              const Text(
                'The configuration, policy or reviewers changed. Submit a new change to proceed.',
                style: label,
              ),
            ],
            const SizedBox(height: 10),
            ExpansionTile(
              title: const Text('Verification details', style: label),
              tilePadding: EdgeInsets.zero,
              expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SelectableText(
                  [
                    'Project  ·  ${d.project}',
                    'Change  ·  ${d.change}',
                    'Target  ·  ${d.target}',
                    if (reviewer != null) 'Invitation  ·  ${reviewer!["id"]}',
                    for (final e in d.revisions.entries)
                      'Set  ·  ${e.key}  ·  ${e.value}',
                    for (final r in d.requirements)
                      'Environment  ·  ${r.environment}',
                    'Batch  ·  ${d.batch}',
                    'Receipt  ·  ${d.receipt}',
                  ].join('\n'),
                  style: mono.copyWith(fontSize: 12, height: 1.6),
                ),
              ],
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Close'),
        ),
        if (d.pending && (owner || !d.voted)) ...[
          TextButton(
            style: TextButton.styleFrom(foregroundColor: Colors.red.shade800),
            onPressed: () => decide(context, owner ? 'cancel' : 'reject'),
            child: Text(owner ? 'Cancel change' : 'Reject'),
          ),
          FilledButton(
            onPressed: owner && !d.canPublish
                ? null
                : () => decide(context, owner ? 'publish' : 'approve'),
            child: Text(owner ? 'Publish' : 'Approve'),
          ),
        ],
      ],
    );
  }
}

class ChangePolicyDialog extends StatefulWidget {
  final String environment;
  final String? set;
  final Json? rule;
  const ChangePolicyDialog({
    super.key,
    required this.environment,
    this.set,
    this.rule,
  });
  @override
  State<ChangePolicyDialog> createState() => _RuleState();
}

class _RuleState extends State<ChangePolicyDialog> {
  late String mode = widget.rule?['mode'] ?? 'immediate';
  late int approvals = widget.rule?['mode'] == 'approval'
      ? widget.rule!['approvals']
      : 1;
  late int internal = widget.rule?['internal_min'] ?? 0;
  bool get changed =>
      mode != (widget.rule?['mode'] ?? 'immediate') ||
      mode == 'approval' &&
          (approvals != widget.rule?['approvals'] ||
              internal != widget.rule?['internal_min']);

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Publication rules'),
    scrollable: true,
    content: SizedBox(
      width: 430,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            '${widget.environment}  /  ${widget.set ?? "All sets"}',
            style: label,
          ),
          const SizedBox(height: 16),
          DropdownButtonFormField<String>(
            decoration: const InputDecoration(labelText: 'Requirement'),
            isExpanded: true,
            initialValue: mode,
            items: [
              for (final option in changeModes.entries)
                DropdownMenuItem(
                  value: option.key,
                  child: Text(
                    option.key == 'immediate' && widget.set != null
                        ? 'No additional requirement'
                        : option.value,
                  ),
                ),
            ],
            onChanged: (v) => setState(() => mode = v!),
          ),
          if (mode == 'approval') ...[
            const SizedBox(height: 16),
            DropdownButtonFormField<int>(
              initialValue: approvals,
              decoration: const InputDecoration(
                labelText: 'Required approvals',
              ),
              items: [
                for (int n = 1; n <= 12; n++)
                  DropdownMenuItem(value: n, child: Text('$n')),
              ],
              onChanged: (v) => setState(() {
                approvals = v!;
                if (internal > approvals) internal = approvals;
              }),
            ),
            const SizedBox(height: 16),
            DropdownButtonFormField<int>(
              key: ValueKey(approvals),
              initialValue: internal,
              decoration: const InputDecoration(
                labelText: 'Minimum from owner organization',
              ),
              items: [
                for (int n = 0; n <= approvals; n++)
                  DropdownMenuItem(value: n, child: Text('$n')),
              ],
              onChanged: (v) => setState(() => internal = v!),
            ),
            const SizedBox(height: 10),
            const Text(
              'Use distinct reviewers. The owner submitting the change and its original proposer cannot vote. Too few eligible reviewers will block submissions.',
              style: small,
            ),
          ],
          const SizedBox(height: 12),
          const Text(
            'The environment sets the minimum. A set can only add requirements. Saving applies immediately and makes pending changes in this project stale.',
            style: small,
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
        onPressed: !changed
            ? null
            : () => Navigator.pop(context, <String, dynamic>{
                'mode': mode,
                'approvals': mode == 'approval' ? approvals : 0,
                'internal': mode == 'approval' ? internal : 0,
              }),
        child: const Text('Save rules'),
      ),
    ],
  );
}
