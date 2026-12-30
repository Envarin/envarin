part of 'screen.dart';

extension _DeviceProtection on _ConnectedState {
  Widget devicePanel() => DevicePanel(
    setup: localIdentity,
    enrolled: ws.workloads(doc!['set'], env),
    onAction: (op, device) => run(() => manageDevice(op, device)),
  );

  Future<void> manageDevice(String op, DevicePlan? device) async {
    final setup = localIdentity, account = ws;
    switch (op) {
      case 'create' || 'edit' || 'open':
        final DevicePlan? result;
        if (op == 'open') {
          final file = await openFile(confirmButtonText: 'Open device profile');
          if (file == null || !mounted || session != account) return;
          if (await file.length() > 16384) throw const Failure(480);
          result = DevicePlan.parse(await file.readAsBytes(), widget.settings);
        } else {
          result = await showDialog<DevicePlan>(
            context: context,
            builder: (_) => DeviceEditor(
              original: device,
              settings: widget.settings,
              clients: {
                for (final row in setup.plan?.clients ?? <FederatedClient>[])
                  row.client,
                for (final profile in ws.workloads(doc!['set'], env))
                  profile.client,
                for (final agent in roster!['agents']) ...[
                  agent['client'],
                  if (agent['pipeline'] != null) agent['pipeline'],
                ],
              },
            ),
          );
        }
        if (!mounted || session != account || result == null) return;
        final previous = setup.devices[result.client];
        if (previous != null &&
            previous.digest != result.digest &&
            !await confirm(
              context,
              'Replace the local draft?',
              'Even formatting changes alter the key binding. Keep the original file for existing devices. Provision a replacement in a new directory and verify its pin before retiring the old device.',
              'Replace draft',
            ))
          return;
        if (mounted && session == account) setup.remember(result);
      case 'files':
        await showDialog<void>(
          context: context,
          builder: (_) => OperatorFiles(
            title: 'Automatic provisioning',
            note:
                'Check every path and provider setting. Install ${device!.path} read-only. Place the script beside envarin-cli and envarin-device. Run it by absolute path at startup with a private persistent directory. A failed check must stop startup.',
            files: device.files,
          ),
        );
      case 'remove':
        if (await confirm(
              context,
              'Forget local profile?',
              'This clears the draft for ${device!.client}. The device, its grants and provider keys remain active.',
              'Forget',
            ) &&
            mounted &&
            session == account)
          setup.devices.remove(device.client);
      case 'enroll':
        await enroll(device: device!);
      case 'deployments':
        await load(PageId.deployments);
      case 'agents':
        await load(PageId.agents);
      case 'audit':
        await load(PageId.audit);
      case 'kubernetes' || 'github':
        workloadTab = op;
    }
  }
}

class DevicePanel extends StatelessWidget {
  final IdentitySetup setup;
  final Iterable<WorkloadProfile> enrolled;
  final void Function(String, DevicePlan?) onAction;
  const DevicePanel({
    super.key,
    required this.setup,
    this.enrolled = const [],
    required this.onAction,
  });
  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      panel(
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
                    'Device key protection',
                    style: label.copyWith(fontSize: 17),
                  ),
                  pill('Local setup', blue, sky, icon: LucideIcons.fileKey),
                ],
              ),
              const SizedBox(height: 8),
              const Text(
                'The host generates the device keys on first start. The provider protects the unlock key. Signing and decryption happen in host memory.',
                style: small,
              ),
              const SizedBox(height: 14),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  action(
                    LucideIcons.plus,
                    'Prepare device',
                    () => onAction('create', null),
                    primary: true,
                  ),
                  action(
                    LucideIcons.folderOpen,
                    'Open device profile',
                    () => onAction('open', null),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Text(protectionProviders.values.join('   ·   '), style: small),
            ],
          ),
        ),
      ),
      for (final device in setup.devices.values) ...[
        const SizedBox(height: 12),
        _card(device),
      ],
      const SizedBox(height: 18),
      const Text('Provision and approve', style: label),
      const SizedBox(height: 8),
      const Text(
        '1. Review and install the profile and startup script on the trusted host.\n2. Run the script before starting the service. It prints the device pin and checks the same identity on subsequent starts.\n3. Transfer only device.public. Confirm the pin separately before authorizing access.',
        style: small,
      ),
    ],
  );

  Widget _card(DevicePlan device) {
    final cfg = device.provider;
    final known = enrolled.where(
      (p) => device.purpose == 'workload' && p.client == device.client,
    );
    final mapping = setup.plan?.clients
        .where((r) => r.client == device.client)
        .firstOrNull;
    final compatible =
        mapping != null &&
        setup.plan!.audience == device.data['issuer'] &&
        (mapping.kind != 'github' || device.purpose == 'ci');
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              runSpacing: 8,
              spacing: 10,
              children: [
                Text(
                  device.client,
                  style: mono.copyWith(fontWeight: FontWeight.w600),
                ),
                pill(
                  protectionProviders[device.kind]!,
                  blue,
                  sky,
                  icon: LucideIcons.shieldCheck,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              '${devicePurposes[device.purpose]}  ·  ${device.label}',
              style: small,
            ),
            const Divider(height: 24),
            _reviewFacts({
              if (device.kind == 'tpm2')
                'Storage parent  ·  SHA-256 PCRs':
                    '${cfg["parent"]}  ·  ${cfg["pcrs"].join(", ")}',
              if (device.kind == 'pkcs11')
                'Token  ·  Key ID': '${cfg["token"]}  ·  ${cfg["key_id"]}',
              if (device.cloud)
                'Key': cfg['key_arn'] ?? cfg['key_version'] ?? cfg['key_id'],
              if (device.cloud) 'Provider assertion': cfg['token_file'],
              'Device directory': device.directory,
              'Profile SHA-256': device.digest,
            }),
            const SizedBox(height: 10),
            if (device.pinFile)
              Text(
                cfg.containsKey('softhsm_config')
                    ? 'SoftHSM test fixture  ·  PIN file required'
                    : 'PIN file required  ·  This provider still uses a secret.',
                style: label.copyWith(color: _reviewRed),
              ),
            Text(
              compatible
                  ? '${_identityTabs[mapping.kind]} mapping found locally. Verify the live assignment separately.'
                  : 'No matching federation plan. Confirm the issuer, client and purpose before deployment.',
              style: small,
            ),
            for (final profile in known)
              _reviewFacts({
                'Local enrollment  ·  ${profile.name}': profile.pin,
              }),
            const Divider(height: 24),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                action(
                  LucideIcons.download,
                  'Provisioning files',
                  () => onAction('files', device),
                  primary: true,
                ),
                if (device.purpose == 'workload')
                  action(
                    LucideIcons.fileKey,
                    'Enroll public key',
                    () => onAction('enroll', device),
                  )
                else if (device.purpose == 'witness')
                  action(
                    LucideIcons.fileKey,
                    'Audit witnesses',
                    () => onAction('audit', device),
                  )
                else
                  action(
                    LucideIcons.server,
                    'Agent assignments',
                    () => onAction('agents', device),
                  ),
                if (known.isNotEmpty)
                  action(
                    LucideIcons.rocket,
                    'Deployments',
                    () => onAction('deployments', device),
                  ),
                if (compatible)
                  action(
                    LucideIcons.box,
                    _identityTabs[mapping.kind]!,
                    () => onAction(mapping.kind, device),
                  ),
                if (!cfg.containsKey('softhsm_config'))
                  TextButton(
                    onPressed: () => onAction('edit', device),
                    child: const Text('Edit'),
                  ),
                TextButton(
                  onPressed: () => onAction('remove', device),
                  child: const Text('Forget'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
