part of 'screen.dart';

const _units = {'Days': 86400, 'Hours': 3600, 'Minutes': 60, 'Seconds': 1};
String _bestUnit(int value) =>
    _units.keys.firstWhere((u) => value % _units[u]! == 0);

class AccessDecisionDialog extends StatefulWidget {
  final AccessReview item;
  final String scope;
  const AccessDecisionDialog({
    super.key,
    required this.item,
    required this.scope,
  });
  @override
  State<AccessDecisionDialog> createState() => _AccessDecisionState();
}

class _AccessDecisionState extends State<AccessDecisionDialog> {
  AccessReview get item => widget.item;
  final form = GlobalKey<FormState>();
  final scroll = ScrollController();
  String? choice;
  String reason = '';
  bool accepted = false;
  late String mode, interval, grace, intervalUnit, graceUnit;
  bool get retirement =>
      choice == 'suspend' || item.policy && mode == 'enforced';
  bool get signing => item.policy || choice != null;

  @override
  void initState() {
    super.initState();
    final period = item.period;
    mode = period?.mode ?? 'advisory';
    final days = switch (item.category) {
      'user' => 90,
      'organization' => 30,
      _ => 14,
    };
    final every = period?.interval ?? days * 86400;
    final delay = period?.grace ?? 0;
    intervalUnit = _bestUnit(every);
    graceUnit = _bestUnit(delay);
    interval = (every ~/ _units[intervalUnit]!).toString();
    grace = (delay ~/ _units[graceUnit]!).toString();
  }

  @override
  void dispose() {
    scroll.dispose();
    super.dispose();
  }

  void select(String? v) {
    if (scroll.hasClients) scroll.jumpTo(0);
    setState(() {
      choice = v;
      accepted = false;
      reason = '';
    });
  }

  void sign() {
    if (!form.currentState!.validate()) return;
    if (retirement && !accepted) return;
    final ReviewPeriod? period = item.policy
        ? (
            mode: mode,
            interval: int.parse(interval) * _units[intervalUnit]!,
            grace: int.parse(grace) * _units[graceUnit]!,
          )
        : null;
    Navigator.pop<ReviewDecision>(context, (
      action: choice ?? 'schedule',
      reason: reason,
      period: period,
    ));
  }

  @override
  Widget build(BuildContext context) => Dialog(
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 630),
      child: Padding(
        padding: const EdgeInsets.all(22),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(switch (choice) {
              'suspend' => 'Suspend and retire grants',
              'confirm' => 'Recertify permissions',
              'reinstate' => 'Allow fresh enrollment',
              _ => item.policy ? 'Review schedule' : 'Review permissions',
            }, style: label.copyWith(fontSize: 21)),
            const SizedBox(height: 6),
            Text(widget.scope, style: small),
            const SizedBox(height: 14),
            Flexible(
              child: SingleChildScrollView(
                controller: scroll,
                child: Form(
                  key: form,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Text(item.title, style: label.copyWith(fontSize: 16)),
                          if (!item.policy) _reviewBadge(item),
                        ],
                      ),
                      if (!item.policy) ...[
                        const SizedBox(height: 4),
                        Text(
                          '${_category(item.category)}  ·  ${_bindingCounts(item)}',
                          style: small,
                        ),
                        const SizedBox(height: 5),
                        Text(_reviewTiming(item), style: small),
                      ],
                      _reviewFacts({
                        'Environment': item.environment,
                        if (!item.policy) 'Review target': item.target,
                      }),
                      const SizedBox(height: 14),
                      if (item.policy)
                        ...schedule()
                      else if (choice == null)
                        ...inventory()
                      else ...[
                        Text(
                          switch (choice) {
                            'suspend' =>
                              'This permanently retires the listed grants and their key envelopes. Reinstatement requires fresh enrollment. Suspension cannot recall downloaded copies. Rotate exposed credentials separately.',
                            'confirm' =>
                              'Start a new ${_interval(item.period!.interval)} review interval. Existing rights and credential expiration dates stay unchanged.',
                            _ =>
                              'Allow fresh enrollment only. Old invitations, encrypted grants and Agent jobs stay retired. Other suspensions still apply.',
                          },
                          style: label.copyWith(
                            color: retirement ? _reviewRed : ink,
                            height: 1.55,
                          ),
                        ),
                        if (retirement && item.category == 'organization')
                          const Text(
                            'This affects everyone acting through this organization in the selected environment.',
                            style: label,
                          ),
                        if (retirement && item.category == 'service')
                          const Text(
                            'Dependent CI authorizations may also stop. Deployment readiness can remain blocked until a retired Agent is replaced.',
                            style: label,
                          ),
                      ],
                      if (signing) ...[
                        const SizedBox(height: 16),
                        TextFormField(
                          autocorrect: false,
                          enableSuggestions: false,
                          decoration: const InputDecoration(
                            labelText: 'Reason reference (UUID)',
                            helperText:
                                'Use the ID of a private decision record. Keep the reason text outside Envarin.',
                            helperMaxLines: 3,
                          ),
                          onChanged: (v) => reason = v.trim().toLowerCase(),
                          validator: (_) {
                            try {
                              id(reason);
                              return null;
                            } catch (_) {
                              return 'Enter a valid decision record UUID.';
                            }
                          },
                        ),
                        if (retirement) ...[
                          const SizedBox(height: 10),
                          CheckboxListTile(
                            value: accepted,
                            onChanged: (v) =>
                                setState(() => accepted = v == true),
                            contentPadding: EdgeInsets.zero,
                            controlAffinity: ListTileControlAffinity.leading,
                            title: Text(
                              item.policy
                                  ? 'I understand this policy can permanently retire grants.'
                                  : 'I understand retired grants cannot be restored.',
                              style: label,
                            ),
                          ),
                        ],
                      ],
                    ],
                  ),
                ),
              ),
            ),
            const SizedBox(height: 16),
            Wrap(
              alignment: WrapAlignment.end,
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(signing ? 'Cancel' : 'Close'),
                ),
                if (choice != null)
                  TextButton(
                    onPressed: () => select(null),
                    child: const Text('Back'),
                  ),
                if (signing)
                  FilledButton(
                    style: retirement
                        ? FilledButton.styleFrom(backgroundColor: _reviewRed)
                        : null,
                    onPressed: retirement && !accepted ? null : sign,
                    child: Text(switch (choice) {
                      'suspend' => 'Sign suspension',
                      'confirm' => 'Sign recertification',
                      'reinstate' => 'Sign reinstatement',
                      _ => 'Sign schedule',
                    }),
                  )
                else if (item.canDecide) ...[
                  if (item.status == 'suspended')
                    action(
                      LucideIcons.userCheck,
                      'Reinstate',
                      () => select('reinstate'),
                      primary: true,
                    )
                  else ...[
                    TextButton(
                      onPressed: () => select('suspend'),
                      child: const Text(
                        'Suspend',
                        style: TextStyle(color: _reviewRed),
                      ),
                    ),
                    action(
                      LucideIcons.check,
                      'Recertify',
                      () => select('confirm'),
                      primary: true,
                    ),
                  ],
                ],
              ],
            ),
          ],
        ),
      ),
    ),
  );

  List<Widget> inventory() => [
    if (item.category == 'organization' && item.bindings.isNotEmpty)
      Text(
        'Affected people  ·  ${item.bindings.map((b) => b["subject"]).toSet().length}. A decision covers the entire organization in this environment.',
        style: small,
      ),
    if (item.status == 'overdue')
      const Text(
        'Process due reviews to retire these grants before reinstating access.',
        style: label,
      ),
    if (item.status == 'suspended')
      const Text(
        'See Decision history for the retirement record.',
        style: label,
      ),
    for (final b in item.bindings) ...[
      const Divider(),
      ExpansionTile(
        tilePadding: EdgeInsets.zero,
        shape: const Border(),
        title: Text(
          '${b["kind"]}  ·  ${b["rights"]}${b["revision"] == null ? "" : "  ·  Revision ${b["revision"]}"}',
          style: label,
        ),
        subtitle: Text(
          '${b["id"]}  ·  Expires ${_reviewDate(DateTime.fromMillisecondsSinceEpoch(b["expires"] * 1000, isUtc: true))} UTC',
          style: small,
        ),
        children: [
          _reviewFacts({
            'Binding ID': b['id'],
            'Subject': b['subject'],
            if (b['relationship'] != null)
              'Organization or client': b['relationship'],
            if (b['device'] != null) 'Device': b['device'],
            if (b['set_id'] != null) 'Configuration set': b['set_id'],
            if (b['commitment'] != null) 'Packet commitment': b['commitment'],
            if (b['envelope'] != null)
              'Key envelope fingerprint': b['envelope'],
          }),
        ],
      ),
    ],
    const Divider(),
    _reviewFacts({
      'Snapshot SHA-256': item.stamp,
      if (item.lastDecision != null) 'Last decision': item.lastDecision!,
    }),
  ];

  List<Widget> schedule() => [
    DropdownButtonFormField<String>(
      initialValue: mode,
      decoration: const InputDecoration(labelText: 'Policy'),
      items: [
        for (final option in reviewModes.entries)
          DropdownMenuItem(value: option.key, child: Text(option.value)),
      ],
      onChanged: (v) => setState(() {
        mode = v!;
        accepted = false;
      }),
    ),
    const SizedBox(height: 8),
    Text(_modeDescription[mode]!, style: small),
    const SizedBox(height: 16),
    durationField(true),
    const SizedBox(height: 14),
    durationField(false),
    const SizedBox(height: 12),
    Text(
      'Changing a schedule keeps the previous start date. Shortening it can make existing access immediately overdue.',
      style: label.copyWith(color: retirement ? _reviewRed : ink),
    ),
  ];

  Widget durationField(bool every) {
    final unit = every ? intervalUnit : graceUnit;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: TextFormField(
            initialValue: every ? interval : grace,
            decoration: InputDecoration(
              labelText: every ? 'Review every' : 'Grace period',
            ),
            inputFormatters: [
              FilteringTextInputFormatter.digitsOnly,
              LengthLimitingTextInputFormatter(9),
            ],
            keyboardType: TextInputType.number,
            onChanged: (v) => setState(() {
              if (every) {
                interval = v;
              } else {
                grace = v;
              }
              accepted = false;
            }),
            validator: (v) {
              final n = int.tryParse(v ?? ''),
                  max = maxReviewSeconds ~/ _units[unit]!;
              return n == null || n < (every ? 1 : 0) || n > max
                  ? 'Enter ${every ? 1 : 0}–$max'
                  : null;
            },
          ),
        ),
        const SizedBox(width: 10),
        SizedBox(
          width: 126,
          child: DropdownButtonFormField<String>(
            initialValue: unit,
            isExpanded: true,
            items: [
              for (final m in _units.keys)
                DropdownMenuItem(value: m, child: Text(m)),
            ],
            onChanged: (v) => setState(() {
              if (every) {
                intervalUnit = v!;
              } else {
                graceUnit = v!;
              }
              accepted = false;
            }),
          ),
        ),
      ],
    );
  }
}
