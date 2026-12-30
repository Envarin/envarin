part of 'screen.dart';

extension _Agents on _ConnectedState {
  Future<void> pollAgents() async {
    final previous = doc;
    if (previous == null) return loadConfig();
    try {
      final current = await ws.agentOverview(previous, env);
      if (!mounted || session == null || doc != previous) return;
      roster = current;
      agentsChecked = DateTime.now();
    } catch (error) {
      if (!mounted || session == null || doc != previous) return;
      roster = null;
      agentsChecked = null;
      if (error is Failure && error.status == 409) {
        return loadConfig(set: previous['set'], environment: env);
      }
      rethrow;
    }
  }

  List<Widget> agentsPage() {
    final current = roster;
    final list = (current?['agents'] as List? ?? const []).cast<Json>();
    return [
      Heading(
        project!['name'],
        doc == null
            ? 'Select a configuration set.'
            : '${view!["title"]}  ·  Revision ${doc!["revision"]}  ·  $scope',
      ),
      const SizedBox(height: 16),
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (sets.isNotEmpty)
            chooser('Set', doc?['set'], [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
          if (envs.isNotEmpty)
            chooser('Environment', env, [
              for (final e in envs) (e['id'] as String, e['name'] as String),
            ], (v) => run(() => loadConfig(environment: v))),
          if (agentsChecked != null)
            Text(
              'Agents checked ${_clock(agentsChecked!)}  ·  Refreshes every 30 s',
              style: small,
            ),
        ],
      ),
      const SizedBox(height: 20),
      if (page == PageId.rotations && current != null)
        ...rotationPanel(list.where((a) => a['mode'] == 'rotate').toList())
      else if (current == null || list.isEmpty)
        panel(
          Padding(
            padding: const EdgeInsets.all(28),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Icon(LucideIcons.server, size: 28, color: blue),
                const SizedBox(height: 18),
                Text(
                  current == null
                      ? 'Choose a set and environment'
                      : 'No Agents enrolled',
                  style: const TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  sets.isEmpty || envs.isEmpty
                      ? 'Create a set and environment in Configuration first.'
                      : env == 'base'
                      ? 'Select a specific environment above. Each Agent works within one environment.'
                      : current == null
                      ? 'Refresh to load the latest Agent status.'
                      : 'Enroll a customer-operated Agent to validate releases, renew CI access, deliver grants or rotate a credential.',
                  style: small,
                ),
                if (sets.isEmpty || envs.isEmpty) ...[
                  const SizedBox(height: 14),
                  action(
                    LucideIcons.slidersHorizontal,
                    'Configuration',
                    () => run(() => load(PageId.config)),
                  ),
                ],
              ],
            ),
          ),
        )
      else ...[
        for (final agent in list) ...[
          AgentCard(
            agent: agent,
            now: agentsChecked!,
            onSetup: () => run(() => agentSetup(agent)),
            onDelegate: () => run(() => delegateAgent(agent)),
            onRemove: () => run(() => removeAgent(agent)),
          ),
          const SizedBox(height: 14),
        ],
        const Text(
          'A signed check-in confirms that the Agent verified this revision. Validation and delivery outcomes are shown separately.',
          style: small,
        ),
      ],
    ];
  }

  Future<void> enrollAgent() async {
    final result = await showDialog<Json>(
      context: context,
      builder: (_) => EnrollmentDialog(
        rotationOnly: page == PageId.rotations,
        project: project!['id'],
        set: doc!['set'],
        environment: env,
        scope: '${view!["title"]}  /  $scope',
      ),
    );
    if (result == null || !mounted || session == null) return;
    final response = await ws.enrollAgent(
      doc!,
      env,
      result['mode'],
      result['instance'],
      result['message'],
      pipeline: result['pipeline'],
      rotation: result['rotation'],
    );
    await afterAgentChange(response, true);
  }

  Future<void> removeAgent(Json agent) async {
    final message = await showDialog<String>(
      context: context,
      builder: (_) => RevokeAgentDialog(agent, '${view!["title"]}  /  $scope'),
    );
    if (message == null || !mounted || session == null) return;
    await afterAgentChange(
      await ws.removeAgent(doc!, agent['id'], message),
      false,
    );
  }

  Future<void> afterAgentChange(Json result, bool enroll) async {
    final pending = result['status'] == 'pending';
    notice = pending
        ? 'Submitted for approval. The active revision is unchanged. Change ${result["change"]}'
        : enroll
        ? 'Agent enrolled. Verify the setup details with the operator.'
        : 'Agent revoked. Future work on this binding is blocked.';
    final failed = result['distribution']?['failed'] as int? ?? 0;
    if (failed > 0)
      notice = '$notice  $failed share updates failed. Check Recipient access.';
    await loadConfig();
    if (enroll && !pending && mounted && roster != null) {
      final created = (roster!['agents'] as List)
          .where((a) => a['id'] == result['binding'])
          .firstOrNull;
      if (created != null) await agentSetup(created);
    }
  }

  Future<void> agentSetup(Json a) async {
    final current = roster!;
    final information = const JsonEncoder.withIndent('  ').convert({
      'issuer': widget.settings.issuer.toString(),
      'api': widget.settings.api.toString(),
      'client': a['client'],
      'subject': a['subject'],
      'agent_pin': a['pin'],
      'set': doc!['set'],
      'environment': env,
      'binding': a['id'],
      'owner_pin': current['owner'],
      'mode': a['mode'],
      'revision': current['revision'],
      'anchor': current['anchor'],
      if (a['pipeline'] != null) 'pipeline': a['pipeline'],
      if (a['pipeline_pin'] != null) 'pipeline_pin': a['pipeline_pin'],
      if (a['rotation'] != null) 'provider_binding': a['rotation'],
    });
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Operator setup'),
        scrollable: true,
        content: SizedBox(
          width: 550,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('${a["client"]}  ·  $scope', style: label),
              const SizedBox(height: 12),
              const Text(
                'Verify the owner pin and revision digest over an independent channel. The operator initializes a dedicated vault with the agreed approval minimum, then starts watch mode.',
                style: small,
              ),
              const SizedBox(height: 16),
              SelectableText(information, style: mono),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
          FilledButton(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: information));
              if (ctx.mounted) Navigator.pop(ctx);
              notice = 'Operator setup details copied.';
            },
            child: const Text('Copy details'),
          ),
        ],
      ),
    );
  }

  Future<void> delegateAgent(Json a) async {
    final choices = (await ws.accessList())
        .where(
          (r) =>
              r['outgoing'] == true &&
              r['project_id'] == project!['id'] &&
              r['environment_id'] == env &&
              r['state'] == 'active' &&
              r['usable'] == true &&
              r['expired'] == false,
        )
        .toList();
    if (!mounted || session == null) return;
    if (choices.isEmpty) {
      notice =
          'Provision an active recipient for $scope in Recipient access first.';
      return;
    }
    final row = await showDialog<Json>(
      context: context,
      builder: (_) => ContactPicker(
        choices,
        '${view!["title"]}  /  $scope',
        existingOnly: true,
      ),
    );
    if (row == null || !mounted || session == null) return;
    final record = await ws.evidence(row);
    final grant = (await ws.grants(
      doc!['set'],
    )).where((g) => g['invitation'] == row['id']).firstOrNull;
    final item = <String, dynamic>{
      'title': view!['title'],
      'revision': doc!['revision'],
      'grant': grant,
      'delegate': a,
      if (grant?['pending'] == true && grant?['stale'] == false)
        'pendingNames': await ws.distribution.pending(doc!, grant!['id']),
    };
    if (!mounted || session == null) return;
    final selection = await showDialog<GrantSelection>(
      context: context,
      builder: (_) => GrantDialog(row, record, item, ws.verifiedCode(row)),
    );
    if (selection == null ||
        !mounted ||
        session == null ||
        selection.binding != a['id'])
      return;
    await ws.share(
      row,
      doc!['set'],
      doc!['revision'],
      selection.rights,
      selection.code,
      binding: a['id'],
    );
    notice =
        'Updates for ${_person(row)} delegated to ${a["client"]}. Manage or withdraw this share in Recipient access.';
    await loadConfig();
  }
}

String _clock(DateTime t) => t.toLocal().toString().substring(11, 19);
String _date(int epoch) => DateTime.fromMillisecondsSinceEpoch(
  epoch * 1000,
).toLocal().toString().substring(0, 16);

String agentSignal(Json a, DateTime now) {
  final seconds = now.millisecondsSinceEpoch ~/ 1000;
  if (a['invalid'] == true) return 'Unverified';
  if (a['expires'] <= seconds) return 'Expired';
  if (a['eligible'] != true) return 'Blocked';
  if (a['seen'] == null) return 'Awaiting check-in';
  return seconds - a['seen'] <= 120 ? 'Checked in' : 'Overdue';
}

class AgentCard extends StatelessWidget {
  final Json agent;
  final DateTime now;
  final VoidCallback onSetup, onDelegate, onRemove;
  const AgentCard({
    super.key,
    required this.agent,
    required this.now,
    required this.onSetup,
    required this.onDelegate,
    required this.onRemove,
  });

  @override
  Widget build(BuildContext context) {
    final a = agent, status = agentSignal(a, now);
    final online = status == 'Checked in',
        waiting = status == 'Awaiting check-in';
    final color = online
        ? green
        : waiting
        ? muted
        : const Color(0xff9a5c14);
    final shares = (a['shares'] as List).cast<Json>();
    final review = shares.where((s) => s['pending'] == true).length;
    final changed = shares.where((s) => s['policy_changed'] == true).length;
    final queued = shares
        .where(
          (s) =>
              s['stale'] == true &&
              s['active'] == true &&
              s['policy_changed'] != true,
        )
        .length;
    final validation = a['validation'];
    final report = validation == null
        ? 'Awaiting report'
        : a['ready'] == true
        ? 'Passed'
        : validation == 'unconfigured'
        ? 'No schema'
        : validation == 'stale'
        ? 'Stale report'
        : 'Blocked';
    final metrics = <String, String>{
      'Last signed check-in': a['seen'] == null
          ? 'None for this revision'
          : _date(a['seen']),
      'Expires': _date(a['expires']),
      if (['validate', 'refresh'].contains(a['mode'])) 'Validation': report,
      if (a['mode'] == 'redistribute')
        'Delegated shares': '${shares.length} total  ·  $queued queued',
      if (a['mode'] == 'rotate')
        'Rotation journal': a['rotation_state'] ?? 'No events',
    };
    return panel(
      Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 12,
              runSpacing: 12,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Container(
                      padding: const EdgeInsets.all(11),
                      decoration: BoxDecoration(
                        color: const Color(0xffedf3ff),
                        borderRadius: BorderRadius.circular(11),
                      ),
                      child: const Icon(
                        LucideIcons.server,
                        color: blue,
                        size: 20,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Flexible(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            a['client'],
                            style: const TextStyle(
                              fontWeight: FontWeight.w700,
                              fontSize: 17,
                            ),
                          ),
                          Text(
                            agentModes[a['mode']] ?? 'Unknown mode',
                            style: small,
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                pill(
                  status,
                  color,
                  color.withValues(alpha: .09),
                  icon: online ? LucideIcons.shieldCheck : LucideIcons.clock,
                ),
              ],
            ),
            const Divider(height: 34),
            Wrap(
              spacing: 32,
              runSpacing: 14,
              children: [
                for (final m in metrics.entries)
                  SizedBox(
                    width: 184,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(m.key, style: small),
                        const SizedBox(height: 5),
                        Text(
                          m.value,
                          style: label.copyWith(
                            color: m.value == 'Blocked'
                                ? Colors.red.shade800
                                : ink,
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
            if (a['pipeline'] != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text('CI client  ·  ${a["pipeline"]}', style: label),
              ),
            if (changed + review > 0)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(
                  [
                    if (review > 0) '$review awaiting secret review',
                    if (changed > 0) '$changed require policy reauthorization',
                    'See Recipient access.',
                  ].join('  ·  '),
                  style: label.copyWith(color: const Color(0xff9a5c14)),
                ),
              ),
            const SizedBox(height: 17),
            SelectableText(
              'Binding  ·  ${a["id"]}',
              style: mono.copyWith(color: muted, fontSize: 12),
            ),
            const SizedBox(height: 14),
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                if (a['mode'] == 'redistribute' &&
                    (online || waiting || status == 'Overdue'))
                  action(
                    LucideIcons.share2,
                    'Delegate access',
                    onDelegate,
                    primary: true,
                  ),
                action(LucideIcons.keyRound, 'Setup details', onSetup),
                TextButton.icon(
                  style: TextButton.styleFrom(
                    foregroundColor: Colors.red.shade800,
                  ),
                  onPressed: onRemove,
                  icon: const Icon(LucideIcons.ban, size: 16),
                  label: const Text('Revoke'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
