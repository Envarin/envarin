part of 'screen.dart';

extension _TrustOperations on _ConnectedState {
  Future<void> pollTrust() async {
    final active = doc, account = session, environment = env;
    if (active == null || account == null || env == 'base') return;
    try {
      final rows = await account.trustInventory(active, environment);
      final current = await account.releases(active['set'], environment);
      if (!mounted || session != account || doc != active || env != environment)
        return;
      trustRows = rows;
      releases = current;
      trustChecked = DateTime.now();
    } catch (_) {
      if (mounted &&
          session == account &&
          doc == active &&
          env == environment) {
        trustRows = null;
        trustChecked = null;
      }
      rethrow;
    }
  }

  List<Widget> trustPage() {
    final inventory = trustRows;
    final profiles = ws.workloads(doc!['set'], env);
    return [
      Wrap(
        alignment: WrapAlignment.spaceBetween,
        spacing: 8,
        runSpacing: 8,
        children: [
          Text('Measured boot', style: label.copyWith(fontSize: 18)),
          action(LucideIcons.refreshCw, 'Refresh status', () => run(pollTrust)),
        ],
      ),
      const SizedBox(height: 8),
      if (inventory == null)
        const Text(
          'Trust inventory unavailable. Refresh before making changes.',
          style: label,
        )
      else ...[
        Text(
          'Owner signatures checked locally. The server reports live status, last proof and deadlines. Refreshed ${_reviewDate(trustChecked!)} UTC.',
          style: small,
        ),
        const SizedBox(height: 14),
        panel(
          Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text('Require fresh TPM evidence', style: label),
                const SizedBox(height: 6),
                const Text(
                  'Policies span all sets in this environment. Witness policies cover the entire project. Start with a verified deployment profile or a service identity.',
                  style: small,
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    action(
                      LucideIcons.folderOpen,
                      'Open workload profile',
                      () => run(openProfile),
                    ),
                    action(
                      LucideIcons.plus,
                      'Enroll workload',
                      () => run(enroll),
                    ),
                    for (final purpose in ['agent', 'ci', 'witness'])
                      action(
                        LucideIcons.shieldCheck,
                        devicePurposes[purpose]!,
                        () => run(() => editTrust(purpose)),
                      ),
                  ],
                ),
                for (final m in profiles)
                  if (!inventory.any((r) => r.target == m.target)) ...[
                    const Divider(height: 22),
                    Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        Text('${m.name}  ·  ${m.client}', style: label),
                        action(
                          LucideIcons.shieldCheck,
                          'Set policy',
                          () => run(() => editTrust('workload', profile: m)),
                          primary: true,
                        ),
                      ],
                    ),
                  ],
              ],
            ),
          ),
        ),
        if (inventory.isEmpty)
          const Padding(
            padding: EdgeInsets.only(top: 16),
            child: Text(
              'No policies administered from this environment.',
              style: small,
            ),
          ),
        for (final row in inventory) ...[
          const SizedBox(height: 14),
          TrustCard(
            record: row,
            now: DateTime.now().millisecondsSinceEpoch ~/ 1000,
            hasProfile: profiles.any(
              (m) =>
                  m.target == row.target &&
                  m.pin == row.policy.pin &&
                  m.client == row.policy.client &&
                  m.subject == row.policy.subject,
            ),
            onAction: (op) => run(() => trustAction(row, op)),
          ),
          for (final item in releases.where(
            (item) =>
                item['target_id'] == row.target && item['withdrawn'] != true,
          )) ...[
            const SizedBox(height: 6),
            ReleaseCard(
              row: item,
              verify: () => run(() => verifyRelease(item)),
              withdraw: () => run(() => withdraw(item)),
            ),
          ],
        ],
      ],
    ];
  }

  Future<void> editTrust(
    String purpose, {
    TrustRecord? previous,
    WorkloadProfile? profile,
  }) async {
    final account = ws, active = doc!, environment = env;
    bool valid() =>
        mounted && session == account && doc == active && env == environment;
    final target = previous?.target ?? profile?.target ?? newWorkloadTarget();
    var machine = profile;
    if (previous != null && purpose == 'workload') {
      final result = await showDialog<Json>(
        context: context,
        builder: (_) =>
            WorkloadDialog(scope: releaseScope, replacement: previous),
      );
      if (!valid() || result == null) return;
      machine = account.enrollWorkload(
        active,
        environment,
        result['name'],
        target,
        result['principal'],
        remember: false,
      );
      if (machine.pin == previous.policy.pin) throw const Failure(481);
    }
    if (!mounted) return;
    final policy = await showDialog<BootPolicy>(
      context: context,
      builder: (_) => TrustEditor(
        purpose: purpose,
        target: target,
        previous: previous,
        machine: machine,
      ),
    );
    if (policy == null || !valid() || !mounted) return;
    final approved = await showDialog<bool>(
      context: context,
      builder: (_) => TrustConfirmation(
        policy: policy,
        target: target,
        previous: previous,
        scope: '${project!["name"]}  ·  $scope',
      ),
    );
    if (approved != true || !valid()) return;
    final result = await account.authorizeDevice(
      active,
      environment,
      target,
      policy,
      previous: previous,
    );
    if (!valid()) return;
    if (previous != null && machine != null)
      account.openWorkload(active, environment, machine.file);
    notice =
        'Policy ${result.stateId} confirmed. ${machine == null ? "Check the service assignment and next proof." : "Save the workload profile and publish a fresh release for each affected set."}';
    await pollTrust();
  }

  Future<void> trustAction(TrustRecord row, String op) async {
    final account = ws;
    switch (op) {
      case 'verifier':
        await configureVerifier(row);
      case 'open':
        await openProfile();
      case 'replace':
        await editTrust(row.policy.purpose, previous: row);
      case 'export':
        await exportSetup(
          'baseline-${row.signedId}.json',
          prettyIdentity(row.baseline),
        );
      case 'runtime':
        final files = await showDialog<Map<String, String>>(
          context: context,
          builder: (_) => QuoteSettings(record: row),
        );
        if (files == null || !mounted || session != account) return;
        await showDialog<void>(
          context: context,
          builder: (_) => OperatorFiles(
            title: 'Attestation configuration',
            note:
                'Set these environment variables on the trusted workload host. For GitHub Actions merge the JSON into the runner profile. Keep the helper and relay outside the checkout.',
            files: files,
          ),
        );
      case 'devices':
        workloadTab = 'devices';
      case 'agents':
        await load(PageId.agents);
      case 'audit':
        await load(PageId.audit);
      case 'save' || 'publish':
        final profile = account
            .workloads(doc!['set'], env)
            .singleWhere(
              (m) => m.target == row.target && m.pin == row.policy.pin,
            );
        if (op == 'save')
          await saveProfile(profile);
        else
          await publish(profile);
    }
  }
}

class TrustCard extends StatelessWidget {
  final TrustRecord record;
  final int now;
  final bool hasProfile;
  final ValueChanged<String> onAction;
  const TrustCard({
    super.key,
    required this.record,
    required this.now,
    required this.hasProfile,
    required this.onAction,
  });

  @override
  Widget build(BuildContext context) {
    final r = record, p = r.policy;
    final blocked = r.suspended || r.expired(now);
    final color = blocked
        ? _reviewRed
        : r.seen == null
        ? _reviewTone
        : green;
    final deployment = p.purpose == 'workload';
    final message = switch (r.reason) {
      'measurement' =>
        'A signed TPM quote differed from the approved measurement.',
      'silence' => 'The device missed its proof deadline.',
      'update-expired' => 'The approved boot transition expired.',
      'stage' =>
        'A new measurement is staged. Review the transition before replacing this device.',
      'promote' =>
        'The service reports a successful switch to the new measurement.',
      _ =>
        r.expired(now)
            ? 'The deadline passed. Refresh to confirm the recorded suspension.'
            : r.seen == null
            ? 'No successful proof recorded for this policy.'
            : 'The service recorded a successful proof.',
    };
    String stamp(int n) =>
        '${_reviewDate(DateTime.fromMillisecondsSinceEpoch(n * 1000))} UTC';
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 8,
              alignment: WrapAlignment.spaceBetween,
              children: [
                Text(
                  p.client,
                  style: mono.copyWith(
                    fontWeight: FontWeight.w600,
                    fontSize: 15,
                  ),
                ),
                pill(
                  r.status(now),
                  color,
                  color.withValues(alpha: .09),
                  icon: blocked ? LucideIcons.ban : LucideIcons.shieldCheck,
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              '${devicePurposes[p.purpose]}  ·  $message',
              style: small.copyWith(color: blocked ? _reviewRed : muted),
            ),
            const Divider(height: 24),
            Wrap(
              spacing: 24,
              runSpacing: 10,
              children: [
                for (final e in {
                  'SHA-256 PCRs': p.pcrs,
                  'Ticket lifetime': _interval(p.seconds),
                  'Silence suspension': _silence(p),
                  'Last proof': r.seen == null ? 'None' : stamp(r.seen!),
                  if (r.deadline != null && !r.suspended)
                    'Deadline': stamp(r.deadline!),
                }.entries)
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(e.key, style: small),
                      Text(e.value, style: label),
                    ],
                  ),
              ],
            ),
            const SizedBox(height: 10),
            _reviewFacts({
              'Target': r.target,
              'Expected composite': r.effective,
            }),
            if (blocked) ...[
              const Divider(height: 22),
              const Text('Recovery steps', style: label),
              const SizedBox(height: 6),
              Text(
                'Isolate the host and revoke exposed credentials. Provision a new device and TPM key. Verify both keys before signing a replacement for this target. ${switch (p.purpose) {
                  "workload" => "Publish a fresh release for each set and check for a new proof.",
                  "witness" => "Restore the checkpoint from independently trusted history and resume monitoring.",
                  _ => "Reissue the assignment and grants, then confirm a fresh proof.",
                }}',
                style: small,
              ),
            ],
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: const Text(
                'Signed policy and reported state',
                style: label,
              ),
              children: [
                _reviewFacts({
                  'Service account': p.subject,
                  'Device pin': p.pin,
                  'AK SHA-256': p.akFingerprint,
                  'Verifier SHA-256':
                      p.verifierFingerprint ?? 'Service verification only',
                  'Owner authorization': r.signedId,
                  if (r.candidate != null) ...{
                    'Original measurement': p.digest,
                    'Candidate measurement': r.candidate!,
                  },
                  'Latest state ID  ·  Audit event ${r.ordinal}': r.stateId,
                }),
                const SizedBox(height: 8),
              ],
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (!blocked || r.suspended)
                  action(
                    LucideIcons.refreshCw,
                    r.suspended ? 'Recover device' : 'Replace device',
                    () => onAction('replace'),
                    primary: r.suspended,
                  ),
                if (!blocked) ...[
                  action(
                    LucideIcons.fileText,
                    'Quote settings',
                    () => onAction('runtime'),
                  ),
                  action(
                    LucideIcons.download,
                    'Signed baseline',
                    () => onAction('export'),
                  ),
                  if (p.verifier != null && r.candidate == null)
                    action(
                      LucideIcons.settings,
                      'Configure verifier',
                      () => onAction('verifier'),
                    ),
                  if (deployment && !hasProfile)
                    action(
                      LucideIcons.folderOpen,
                      'Open matching profile',
                      () => onAction('open'),
                    ),
                  if (deployment && hasProfile) ...[
                    action(
                      LucideIcons.download,
                      'Save workload profile',
                      () => onAction('save'),
                    ),
                    action(
                      LucideIcons.rocket,
                      'Publish release',
                      () => onAction('publish'),
                    ),
                  ],
                ],
                if (blocked)
                  action(
                    LucideIcons.fileKey,
                    'Device protection',
                    () => onAction('devices'),
                  ),
                if (!deployment && p.purpose != 'witness')
                  action(
                    LucideIcons.server,
                    'Agent assignments',
                    () => onAction('agents'),
                  ),
                TextButton(
                  onPressed: () => onAction('audit'),
                  child: const Text('Audit history'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
