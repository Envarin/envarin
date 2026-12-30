part of 'screen.dart';

String _utc(int value) =>
    '${_reviewDate(DateTime.fromMillisecondsSinceEpoch(value * 1000))} UTC';

extension _VerifierOperations on _ConnectedState {
  List<Widget> monitorPage() {
    final rows = trustRows;
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    bool attention(TrustRecord r) =>
        r.suspended ||
        r.expired(now) ||
        r.seen == null ||
        r.history.firstOrNull?.denied == true ||
        r.policy.verifier != null && r.health?.status(now) != 'Within validity';
    final visible = rows?.where(
      (r) => switch (monitorFilter) {
        'attention' => attention(r),
        'independent' => r.policy.verifier != null,
        'service' => r.policy.verifier == null,
        _ => true,
      },
    );
    return [
      Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        runSpacing: 8,
        spacing: 10,
        children: [
          Text('Trust monitor', style: label.copyWith(fontSize: 18)),
          action(LucideIcons.refreshCw, 'Refresh status', () => run(pollTrust)),
        ],
      ),
      const SizedBox(height: 8),
      if (rows == null)
        const Text(
          'Refresh to retrieve verified policies and recent observations.',
          style: label,
        )
      else ...[
        Text(
          '${_reviewDate(trustChecked!)} UTC  ·  Updates every 30 seconds while this view is active. The server reports activity. This device verifies signed policies and certificate reports.',
          style: small,
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final item in {
              'all': 'All targets  ${rows.length}',
              'attention': 'Needs attention  ${rows.where(attention).length}',
              'independent':
                  'Independent  ${rows.where((r) => r.policy.verifier != null).length}',
              'service':
                  'Service only  ${rows.where((r) => r.policy.verifier == null).length}',
            }.entries)
              ChoiceChip(
                label: Text(item.value),
                selected: monitorFilter == item.key,
                onSelected: (_) => filterMonitor(item.key),
              ),
          ],
        ),
        if (rows.isEmpty) ...[
          const SizedBox(height: 16),
          const Text(
            'Set the verifier public key when enrolling a measured boot policy.',
            style: label,
          ),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              onPressed: () => run(() async {
                workloadTab = 'trust';
                await pollTrust();
              }),
              child: const Text('Open remote attestation'),
            ),
          ),
        ] else if (visible!.isEmpty)
          const Padding(
            padding: EdgeInsets.only(top: 16),
            child: Text('No matching targets.', style: label),
          )
        else
          for (final row in visible) ...[
            const SizedBox(height: 14),
            VerifierCard(
              key: ValueKey((env, row.stateId)),
              record: row,
              now: now,
              onAction: (op) => run(() => trustAction(row, op)),
            ),
          ],
      ],
    ];
  }

  Future<void> configureVerifier(TrustRecord record) async {
    final account = ws, active = doc, environment = env;
    final settings = await showDialog<Map<String, String>>(
      context: context,
      builder: (_) => VerifierEditor(record: record),
    );
    if (settings == null ||
        !mounted ||
        session != account ||
        doc != active ||
        env != environment)
      return;
    await pollTrust();
    final live = trustRows
        ?.where((r) => r.stateId == record.stateId)
        .singleOrNull;
    if (live == null ||
        live.signedId != record.signedId ||
        live.suspended ||
        live.expired(DateTime.now().millisecondsSinceEpoch ~/ 1000) ||
        jsonEncode(live.baseline['fields']) !=
            jsonEncode(record.baseline['fields']))
      throw const Failure(409);
    if (!mounted || session != account || doc != active || env != environment)
      return;
    await showDialog<void>(
      context: context,
      builder: (_) => OperatorFiles(
        title: 'Verifier and relay profiles',
        note:
            'Install server.json and signed.json together on the verifier. Install relay.json on the workload. Follow the file paths below, keep private keys local and run attestation_service.py check before starting the listener. Confirm a fresh signed report after rollout.',
        files: settings,
      ),
    );
  }
}

class VerifierEditor extends StatelessWidget {
  final TrustRecord record;
  const VerifierEditor({super.key, required this.record});
  @override
  Widget build(BuildContext context) => _SetupFields<Map<String, String>>(
    title: 'Configure customer verifier',
    submit: 'Review profiles',
    note:
        '${record.policy.client}  ·  ${record.target}\nConfirm the owner pin, baseline ID and both TLS leaf fingerprints through a separate trusted channel. Use the certificate SAN for the relay destination. Enter public data only.',
    invalid:
        'Check the approved ID and owner pin, DNS names or IPv4 addresses, port and two distinct lowercase SHA-256 fingerprints. Choose yes or no for intermediates.',
    fields: const {
      'owner': ('Owner contact pin · Base64', ''),
      'id': ('Confirmed baseline ID', ''),
      'bind': ('Listener address', ''),
      'host': ('Verifier DNS name or IP in certificate', ''),
      'port': ('TLS port', '9443'),
      'server': ('Verifier TLS certificate SHA-256', ''),
      'client': ('Relay TLS certificate SHA-256', ''),
      'chain': ('Use manufacturer intermediate certificates · yes / no', 'no'),
    },
    buildResult: (v) =>
        record.profiles(v, DateTime.now().millisecondsSinceEpoch ~/ 1000),
  );
}

class VerifierCard extends StatelessWidget {
  final TrustRecord record;
  final int now;
  final ValueChanged<String> onAction;
  const VerifierCard({
    super.key,
    required this.record,
    required this.now,
    required this.onAction,
  });

  @override
  Widget build(BuildContext context) {
    final r = record, p = r.policy, report = r.health;
    final blocked = r.suspended || r.expired(now);
    final independent = p.verifier != null;
    final failed = r.history.firstOrNull?.denied == true;
    final state = blocked
        ? r.status(now)
        : failed
        ? 'Last check failed'
        : r.status(now);
    final tone = blocked || failed
        ? _reviewRed
        : r.seen == null
        ? _reviewTone
        : green;
    final status = report?.status(now);
    final color = switch (status) {
      'Expired' || 'Check clock' => _reviewRed,
      'Within validity' => green,
      _ => _reviewTone,
    };
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 12,
              runSpacing: 8,
              children: [
                Text(
                  p.client,
                  style: mono.copyWith(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                pill(
                  state,
                  tone,
                  tone.withValues(alpha: .09),
                  icon: blocked || failed
                      ? LucideIcons.ban
                      : LucideIcons.shieldCheck,
                ),
              ],
            ),
            const SizedBox(height: 5),
            Text(
              '${devicePurposes[p.purpose]}  ·  ${independent ? "Customer verifier" : "Service verification only"}  ·  ${r.target.substring(0, 8)}',
              style: small,
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 24,
              runSpacing: 8,
              children: [
                for (final item in {
                  'Last successful proof': r.seen == null
                      ? 'Awaiting proof'
                      : _utc(r.seen!),
                  if (!blocked)
                    'Next proof due': r.deadline == null
                        ? 'On access'
                        : _utc(r.deadline!),
                }.entries)
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(item.key, style: small),
                      Text(item.value, style: label),
                    ],
                  ),
              ],
            ),
            if (independent) ...[
              const Divider(height: 26),
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                runSpacing: 8,
                spacing: 10,
                children: [
                  const Text('Certificate health', style: label),
                  pill(
                    status ?? 'No signed report',
                    color,
                    color.withValues(alpha: .09),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              if (report == null)
                const Text(
                  'Use the monitored mTLS listener and relay. Certificate status remains unknown until a successful check.',
                  style: small,
                )
              else ...[
                Text(
                  'Last signed snapshot  ·  ${_utc(report.observed)}',
                  style: small,
                ),
                const SizedBox(height: 10),
                for (final item in report.deadlines.entries)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 3),
                    child: Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      spacing: 8,
                      runSpacing: 2,
                      children: [
                        Text(
                          item.key == CertificateReport.labels.last
                              ? 'Manufacturer CRLs · next update'
                              : '${item.key} · expires',
                          style: small,
                        ),
                        Text(
                          _utc(item.value),
                          style: mono.copyWith(
                            color: item.value <= now
                                ? _reviewRed
                                : item.value - now <=
                                      (item.key == CertificateReport.labels.last
                                          ? 86400
                                          : 14 * 86400)
                                ? _reviewTone
                                : ink,
                          ),
                        ),
                      ],
                    ),
                  ),
                if (status != 'Within validity')
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(
                      status == 'Stale report' || status == 'Check clock'
                          ? 'Check clock synchronization and obtain a fresh proof.'
                          : 'Refresh revocation data or renew affected certificates. Update both peer pins after TLS renewal and confirm a fresh proof.',
                      style: small.copyWith(color: color),
                    ),
                  ),
              ],
            ],
            if (failed && !blocked)
              Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Text(
                  'Inspect the latest denial and the verifier logs. A failed check does not extend the proof deadline.',
                  style: small.copyWith(color: _reviewRed),
                ),
              ),
            const SizedBox(height: 8),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: const Text('Pins and policy', style: label),
              children: [
                _reviewFacts({
                  'Target': r.target,
                  'Signed baseline': r.signedId,
                  'Owner contact pin': r.ownerContactPin,
                  if (independent)
                    'Verifier signer SHA-256': p.verifierFingerprint!,
                  if (report != null)
                    for (final fp in report.fingerprints.entries)
                      '${fp.key} SHA-256': fp.value,
                }),
              ],
            ),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: Text(
                'Verification history  ·  ${r.history.length}',
                style: label,
              ),
              children: [
                const Align(
                  alignment: Alignment.centerLeft,
                  child: Text(
                    'Up to 24 recent server events across replacements. Check witnessed audit history for policy changes.',
                    style: small,
                  ),
                ),
                for (final event in r.history)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 7),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(
                          event.denied
                              ? LucideIcons.circleAlert
                              : LucideIcons.circleCheck,
                          size: 16,
                          color: event.denied ? _reviewRed : green,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Wrap(
                            alignment: WrapAlignment.spaceBetween,
                            spacing: 8,
                            runSpacing: 2,
                            children: [
                              Text(
                                verificationLabels[event.result]!,
                                style: label,
                              ),
                              Text(
                                '${_utc(event.at)}  ·  ${event.policy.substring(0, 8)}',
                                style: small,
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (independent && !blocked && r.candidate == null)
                  action(
                    LucideIcons.settings,
                    'Configure verifier',
                    () => onAction('verifier'),
                    primary: true,
                  ),
                if (independent && !blocked)
                  action(
                    LucideIcons.fileText,
                    'Quote settings',
                    () => onAction('runtime'),
                  ),
                if (!blocked || r.suspended)
                  action(
                    LucideIcons.refreshCw,
                    r.suspended ? 'Recover device' : 'Replace device',
                    () => onAction('replace'),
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
