part of 'screen.dart';

extension _Deployments on _ConnectedState {
  String get releaseScope => '${schema!["title"]} / $scope';
  List<Widget> deploymentsPage() {
    final report = schema;
    final profiles = report == null
        ? <WorkloadProfile>[]
        : ws.workloads(doc!['set'], env).toList();
    return [
      Heading(
        project!['name'],
        report == null
            ? 'Select a deployment environment to manage releases.'
            : '$releaseScope  ·  Revision ${doc!["revision"]}',
      ),
      const SizedBox(height: 16),
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (report != null)
            chooser('Set', doc!['set'], [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
          chooser('Environment', env, [
            if (env == 'base') ('base', 'Choose environment'),
            for (final e in envs) (e['id'] as String, e['name'] as String),
          ], (v) => run(() => loadConfig(environment: v))),
          if (report != null) ...[
            action(
              LucideIcons.listChecks,
              'Readiness',
              () => run(() => load(PageId.schemas)),
            ),
            _status(report['status']),
            action(
              LucideIcons.fingerprint,
              'Workload identities',
              () => run(() => load(PageId.workloads)),
            ),
          ] else
            action(
              LucideIcons.slidersHorizontal,
              'Configuration',
              () => run(() => load(PageId.config)),
            ),
        ],
      ),
      if (report != null) ...[
        const SizedBox(height: 18),
        deliveryPanel(),
        const SizedBox(height: 16),
        if (report['lease']?['present'] == true)
          Text(
            leaseReady(report['lease'])
                ? 'Vault lease profile bound. Use run-leased on the workload.'
                : 'Lease conflict. Resolve the profile binding or static database credentials before deployment.',
            style: label,
          ),
        if (report['ready'] != true)
          const Text(
            'Publication blocked. Review the schema and effective inputs in Readiness.',
            style: label,
          ),
        const SizedBox(height: 12),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          spacing: 10,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            const Text(
              'Workloads',
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                action(
                  LucideIcons.folderOpen,
                  'Open profile',
                  () => run(openProfile),
                ),
                action(
                  LucideIcons.plus,
                  'Enroll workload',
                  () => run(enroll),
                  primary: true,
                ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 10),
        const Text(
          'Profiles are local to this owner session. Save an encrypted profile to reuse it on this device. Publishing sends the full snapshot, including secrets, to one workload.',
          style: small,
        ),
        for (final profile in profiles) ...[
          const SizedBox(height: 12),
          panel(
            Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    alignment: WrapAlignment.spaceBetween,
                    children: [
                      Text(profile.name, style: label.copyWith(fontSize: 16)),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          action(
                            LucideIcons.download,
                            'Save profile',
                            () => run(() => saveProfile(profile)),
                          ),
                          action(
                            LucideIcons.rocket,
                            'Publish release',
                            report['ready'] == true &&
                                    leaseReady(report['lease'])
                                ? () => run(() => publish(profile))
                                : null,
                            primary: true,
                          ),
                        ],
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${profile.client}  ·  Target ${profile.target}',
                    style: small,
                  ),
                  _detail('Verified pin', profile.pin),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 26),
        const Text(
          'Release history',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        Text(
          releases.isEmpty
              ? 'No releases for this environment yet.'
              : 'Status reflects the last refresh. Verify a release with its publication receipt to inspect signed observations or export a current bundle.',
          style: small,
        ),
        for (final row in releases) ...[
          const SizedBox(height: 12),
          ReleaseCard(
            row: row,
            name: profiles
                .where(
                  (p) =>
                      p.target == row['target_id'] &&
                      p.pin == row['pin'] &&
                      p.subject == row['subject'] &&
                      p.client == row['client_id'],
                )
                .firstOrNull
                ?.name,
            verify: () => run(() => verifyRelease(row)),
            withdraw: () => run(() => withdraw(row)),
          ),
        ],
      ],
    ];
  }

  Future<void> enroll({DevicePlan? device}) async {
    final result = await showDialog<Json>(
      context: context,
      builder: (_) => WorkloadDialog(scope: releaseScope, device: device),
    );
    if (!mounted || session == null || result == null) return;
    final profile = ws.enrollWorkload(
      doc!,
      env,
      result['name'],
      result['target'],
      result['principal'],
    );
    notice =
        '${profile.name} enrolled locally. Save its profile before ending this session.';
  }

  Future<void> saveProfile(WorkloadProfile profile) async {
    if (await saveLocalFile(
      'workload-${profile.target}.envarin',
      profile.file,
    )) {
      notice =
          'Encrypted profile export requested. Keep the profile with this owner device.';
    }
  }

  Future<void> openProfile() async {
    final client = ws;
    final file = await openFile(confirmButtonText: 'Open encrypted profile');
    if (file == null || !mounted || session != client) return;
    if (await file.length() > 32768) throw const Failure(468);
    final raw = await file.readAsString();
    if (!mounted || session != client) return;
    final p = ws.openWorkload(doc!, env, raw);
    notice = 'Verified the encrypted profile for ${p.name}.';
  }

  Future<void> publish(WorkloadProfile profile) async {
    final client = ws;
    final approved = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: const Text('Publish encrypted release'),
        content: SizedBox(
          width: 510,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                '$releaseScope  ·  Revision ${doc!["revision"]}',
                style: label,
              ),
              const SizedBox(height: 12),
              Text(
                '${profile.name} will receive every effective variable and secret. This replaces any release for the same target. The lab release expires in 24 hours.',
                style: small,
              ),
              if (schema!['status'] == 'unconfigured')
                const Text('No typed schema is installed.', style: label),
              _detail('Target', profile.target),
              _detail('Client ID', profile.client),
              _detail('Service account subject', profile.subject),
              _detail('Workload pin', profile.pin),
              const SizedBox(height: 12),
              const Text(
                'Confirm these details against the workload operator’s records. Save the receipt after publication.',
                style: small,
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Publish'),
          ),
        ],
      ),
    );
    if (approved != true || !mounted || session != client) return;
    final issued = await ws.publishRelease(doc!, env, profile);
    if (!mounted || session != client) return;
    final export = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: const Text('Release published'),
        content: SizedBox(
          width: 510,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text('$releaseScope  ·  ${profile.name}', style: label),
              _detail('Release ID', issued.id),
              _detail('Receipt', issued.receipt),
              const SizedBox(height: 14),
              const Text(
                'Save both identifiers. Share them over a trusted channel separate from the encrypted bundle. You will need the receipt to verify reports after sign-in.',
                style: small,
              ),
              const SizedBox(height: 10),
              action(LucideIcons.copy, 'Copy ID and receipt', () async {
                await Clipboard.setData(
                  ClipboardData(text: '${issued.id}\n${issued.receipt}'),
                );
              }),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Done'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Export encrypted bundle'),
          ),
        ],
      ),
    );
    if (!mounted || session != client) return;
    notice = 'Published revision ${doc!["revision"]} for ${profile.name}.';
    await loadConfig();
    if (export == true && mounted && session == client) {
      final row = releases.where((r) => r['id'] == issued.id).firstOrNull;
      if (row == null) throw const Failure(409);
      await exportBundle(row, issued.receipt);
    }
  }

  Future<void> exportBundle(Json row, String receipt) async {
    final result = await ws.inspectRelease(doc!, env, row, receipt);
    if (!mounted || session == null) return;
    if (result['bundle'] == null) throw const Failure(409);
    if (await saveLocalFile('release-${row["id"]}.envarin', result['bundle'])) {
      notice =
          'Encrypted bundle export requested. Workload retrieval still requires authorization.';
    }
  }

  Future<void> verifyRelease(Json row) async {
    final client = ws;
    final receipt =
        client.savedReceipt(row['id']) ?? await _askReceipt(context, row['id']);
    if (receipt == null || !mounted || session != client) return;
    final result = await ws.inspectRelease(doc!, env, row, receipt);
    if (!mounted || session != client) return;
    final export = await showDialog<bool>(
      context: context,
      builder: (_) => EvidenceDialog(
        data: {...result, 'expires': row['expires']},
        scope: releaseScope,
      ),
    );
    if (export == true && mounted && session == client)
      await exportBundle(row, receipt);
  }

  Future<void> withdraw(Json row) async {
    if (!await confirm(
          context,
          'Withdraw release?',
          '$releaseScope  ·  ${row["client_id"]}\n${row["id"]}\n\nStop new retrievals and reports. Previously delivered copies cannot be recalled.',
          'Withdraw',
          danger: true,
        ) ||
        !mounted ||
        session == null)
      return;
    await ws.withdrawRelease(doc!['set'], row['id']);
    notice = 'Release withdrawn.';
    await loadConfig();
  }
}

class ReleaseCard extends StatelessWidget {
  final Json row;
  final String? name;
  final VoidCallback verify, withdraw;
  const ReleaseCard({
    super.key,
    required this.row,
    this.name,
    required this.verify,
    required this.withdraw,
  });
  @override
  Widget build(BuildContext context) {
    final withdrawn = row['withdrawn'] == true;
    final expires = DateTime.tryParse(row['expires']);
    final expired = expires != null && !expires.isAfter(DateTime.now());
    final live = !withdrawn && !expired && row['current'] == true;
    return panel(
      Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Wrap(
                  spacing: 12,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      name ?? row['client_id'],
                      style: label.copyWith(fontSize: 16),
                    ),
                    pill(
                      live
                          ? 'Current'
                          : withdrawn
                          ? 'Withdrawn or replaced'
                          : expired
                          ? 'Expired'
                          : 'Inactive',
                      live ? green : muted,
                      live ? const Color(0xffe6f7f1) : sky,
                    ),
                  ],
                ),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    action(LucideIcons.shieldCheck, 'Verify release', verify),
                    if (!withdrawn && !expired)
                      action(LucideIcons.ban, 'Withdraw', withdraw),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Revision ${row["revision"]}  ·  ${row["readiness"]}  ·  Target ${row["target_id"]}',
              style: small,
            ),
            const SizedBox(height: 5),
            SelectableText(row['id'], style: mono),
            const SizedBox(height: 5),
            Text(
              [
                if (row['created'] != null)
                  'Published ${_stamp(row["created"])}',
                'Expires ${_stamp(row["expires"])}',
              ].join('   ·   '),
              style: small,
            ),
          ],
        ),
      ),
    );
  }

  String _stamp(String raw) =>
      DateTime.tryParse(raw)?.toLocal().toString().substring(0, 16) ?? raw;
}
