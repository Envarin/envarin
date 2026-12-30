part of 'screen.dart';

const _identityTabs = {
  'vault': 'Vault leases',
  'kubernetes': 'Kubernetes',
  'github': 'GitHub Actions',
  'devices': 'Device protection',
  'trust': 'Remote attestation',
  'monitor': 'Trust monitor',
};

extension _WorkloadIdentities on _ConnectedState {
  IdentitySetup get localIdentity => ws.identitiesFor(doc!, env);
  List<Widget> workloadPage() {
    final ready = schema != null && roster != null;
    return [
      Heading(
        project!['name'],
        ready
            ? '$releaseScope  ·  Revision ${doc!["revision"]}'
            : 'Select a set and deployment environment.',
      ),
      const SizedBox(height: 16),
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (ready)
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
          action(
            LucideIcons.rocket,
            'Deployments',
            () => run(() => load(PageId.deployments)),
          ),
        ],
      ),
      if (ready) ...[
        const SizedBox(height: 20),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final entry in _identityTabs.entries)
              action(
                switch (entry.key) {
                  'vault' => LucideIcons.database,
                  'github' => LucideIcons.gitBranch,
                  'devices' => LucideIcons.shieldCheck,
                  'trust' => LucideIcons.fingerprint,
                  'monitor' => LucideIcons.activity,
                  _ => LucideIcons.box,
                },
                entry.value,
                () => run(() async {
                  workloadTab = entry.key;
                  if (trustTab) await pollTrust();
                }),
                primary: entry.key == workloadTab,
              ),
          ],
        ),
        const SizedBox(height: 18),
        if (workloadTab == 'vault') ...[
          LeasePanel(
            status: schema!['lease'],
            profile: localIdentity.lease,
            onAction: (op) => run(() => manageLease(op)),
          ),
          const SizedBox(height: 20),
          const Text('Release evidence', style: label),
          const SizedBox(height: 6),
          const Text(
            'Open a signed report to verify job exit, renewal and Vault cleanup. Missing reports leave cleanup unconfirmed. Withdrawal blocks further access and renewal checks. Existing leases can remain valid until cleanup or expiry.',
            style: small,
          ),
          if (releases.isEmpty)
            const Padding(
              padding: EdgeInsets.only(top: 12),
              child: Text('No releases in this environment.', style: small),
            ),
          for (final row in releases) ...[
            const SizedBox(height: 10),
            ReleaseCard(
              row: row,
              verify: () => run(() => verifyRelease(row)),
              withdraw: () => run(() => withdraw(row)),
            ),
          ],
        ] else if (workloadTab == 'monitor')
          ...monitorPage()
        else if (trustTab)
          ...trustPage()
        else if (workloadTab == 'devices')
          devicePanel()
        else
          ...federationPanel(),
      ],
    ];
  }

  Future<void> manageLease(String op) async {
    final account = ws,
        setup = localIdentity,
        selected = doc!,
        profile = setup.lease;
    switch (op) {
      case 'create':
        final next = await showDialog<LeaseProfile>(
          context: context,
          builder: (_) => LeaseEditor(profile: profile),
        );
        if (next != null && session == account && mounted) setup.lease = next;
      case 'import':
        final file = await openFile(confirmButtonText: 'Open lease profile');
        if (file == null || !mounted || session != account) return;
        if (await file.length() > LeaseProfile.maxBytes)
          throw const Failure(478);
        try {
          final candidate = LeaseProfile.parse(await file.readAsBytes());
          if (mounted && session == account) setup.lease = candidate;
        } catch (_) {
          throw const Failure(478);
        }
      case 'save':
        await exportSetup('lease.json', profile!.file);
      case 'changes':
        await load(PageId.changes);
      case 'bind' || 'remove':
        final remove = op == 'remove';
        final update = await account.prepareLease(
          selected,
          env,
          remove ? null : profile!,
        );
        if (mounted && session == account && doc == selected)
          await confirmImpact(
            update,
            remove ? 'Remove lease binding' : 'Bind Vault lease profile',
            message: remove
                ? 'Remove database lease binding'
                : 'Update database lease profile',
          );
    }
  }

  Future<void> exportSetup(String name, String file) async {
    if (await saveLocalFile(name, file) && mounted && session != null)
      notice = 'Export requested for $name. Keep this operator file private.';
  }

  List<Widget> federationPanel() {
    final plan = localIdentity.plan;
    final agents = (roster!['agents'] as List).cast<Json>();
    final github = workloadTab == 'github';
    final profiles = ws.workloads(doc!['set'], env);
    final clients = <String>{
      if (!github) ...[
        for (final w in profiles) w.client,
        for (final a in agents) a['client'],
      ],
      for (final a in agents)
        if (a['pipeline'] != null) a['pipeline'],
    };
    return [
      FederationPanel(
        kind: workloadTab,
        plan: plan,
        clients: clients,
        onAction: (op, row) => run(() => manageFederation(op, row, clients)),
      ),
      const SizedBox(height: 14),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          action(
            LucideIcons.shieldCheck,
            'Device protection',
            () => run(() async {
              workloadTab = 'devices';
            }),
          ),
          if (!github)
            action(
              LucideIcons.folderOpen,
              'Open workload profile',
              () => run(openProfile),
            ),
          if (!github)
            action(LucideIcons.plus, 'Enroll workload', () => run(enroll)),
          action(
            LucideIcons.server,
            github ? 'CI authorization' : 'Agent assignments',
            () => run(() => load(PageId.agents)),
          ),
        ],
      ),
      const SizedBox(height: 8),
      Text(
        github
            ? 'Grant the dedicated schema CI identity access through a refresh Agent. Keep the runner profile and signing device outside the checkout.'
            : 'Check the client ID against a pinned workload profile or Agent assignment. Use a separate service account per role.',
        style: small,
      ),
    ];
  }

  Future<void> manageFederation(
    String op,
    FederatedClient? row,
    Set<String> clients,
  ) async {
    final account = ws, setup = localIdentity, plan = setup.plan;
    switch (op) {
      case 'import':
        final file = await openFile(confirmButtonText: 'Open federation plan');
        if (file == null || !mounted || session != account) return;
        if (await file.length() > 65536) throw const Failure(478);
        final loaded = FederationPlan.parse(await file.readAsString());
        if (!mounted || session != account) return;
        if (plan != null &&
            !await confirm(
              context,
              'Replace local plan?',
              'This will replace both Kubernetes and GitHub mappings in the draft. Export your current plan first to keep it.',
              'Replace',
            ))
          return;
        if (mounted && session == account) setup.plan = loaded;
      case 'export':
        await exportSetup('federation.json', prettyIdentity(plan!.export()));
      case 'add' || 'edit':
        final result = await showDialog<FederationPlan>(
          context: context,
          builder: (_) => FederationEditor(
            kind: workloadTab,
            plan: plan,
            current: row,
            clients: clients,
            issuer: widget.settings.issuer.toString(),
          ),
        );
        if (result != null && mounted && session == account)
          setup.plan = result;
      case 'remove':
        if (!await confirm(
          context,
          'Remove mapping from draft?',
          'Removing ${row!.client} here does not revoke a Keycloak identity or a deployment grant.',
          'Remove',
          danger: true,
        ))
          return;
        final remaining = plan!.clients.where((c) => c != row);
        if (mounted && session == account)
          setup.plan = remaining.isEmpty
              ? null
              : FederationPlan(plan.audience, remaining);
      case 'pod':
        final device = setup.devices[row!.client];
        final lease = setup.lease;
        final status = schema!['lease'] as Json;
        final eligible =
            (device == null || device.purpose == 'workload') &&
            lease != null &&
            lease.data['token_file'] == '/run/envarin/identity/vault.jwt' &&
            status['present'] == true &&
            leaseReady(status) &&
            status['binding'] == lease.binding &&
            ws.workloads(doc!['set'], env).any((w) => w.client == row.client);
        var includeVault = false;
        if (eligible) {
          final choice = await showDialog<bool>(
            context: context,
            builder: (ctx) => AlertDialog(
              scrollable: true,
              title: const Text('Token projections'),
              content: Text(
                '${row.subject}\n\nOnly include a second projection if the Vault login role ${lease.data["auth_role"]} is restricted to this namespace and service account.',
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(ctx),
                  child: const Text('Cancel'),
                ),
                TextButton(
                  onPressed: () => Navigator.pop(ctx, true),
                  child: const Text('Include Vault'),
                ),
                FilledButton(
                  onPressed: () => Navigator.pop(ctx, false),
                  child: const Text('Keycloak only'),
                ),
              ],
            ),
          );
          if (choice == null || !mounted || session != account) return;
          includeVault = choice;
        }
        String? cloudAudience;
        if (device != null) {
          device.verifyMapping(row, plan!.audience);
          if (device.cloud &&
              device.provider['token_file'] ==
                  '/run/envarin/identity/provider.jwt') {
            final audience = await showDialog<String>(
              context: context,
              builder: (_) => _SetupFields<String>(
                title: 'Provider projection',
                submit: 'Review pod',
                note:
                    'Confirm the exact audience trusted by ${protectionProviders[device.kind]} for ${row.subject}. Leave blank to mount the provider token separately.',
                invalid:
                    'Use a dedicated audience, separate from Keycloak and Vault.',
                fields: const {
                  'audience': ('Provider audience (optional)', ''),
                },
                optional: const {'audience'},
                buildResult: (v) {
                  if (v['audience']!.isNotEmpty)
                    row.projection(
                      plan.audience,
                      device: device,
                      vault: includeVault,
                      cloudAudience: v['audience'],
                    );
                  return v['audience']!;
                },
              ),
            );
            if (audience == null || !mounted || session != account) return;
            if (audience.isNotEmpty) cloudAudience = audience;
          }
        }
        final spec = row.projection(
          plan!.audience,
          device: device,
          vault: includeVault,
          cloudAudience: cloudAudience,
        );
        await showDialog<void>(
          context: context,
          builder: (_) => OperatorFiles(
            title: 'Pod template fragment',
            note: [
              if (device != null)
                'Mount ${device.path} read-only and the persistent device directory. Run the provisioning script before the workload starts.',
              if (device?.cloud == true && cloudAudience == null)
                'Mount the separate provider assertion at ${device!.provider["token_file"]}.',
              if (includeVault)
                'Verify the Vault role is restricted to this service account.'
              else
                'Vault projection omitted. To include it, first open the enrolled workload profile and matching bound lease profile using /run/envarin/identity/vault.jwt.',
            ].join(' '),
            files: {'pod-identity.json': prettyIdentity(spec)},
          ),
        );
      case 'runner':
        final device = setup.devices[row!.client];
        device?.verifyMapping(row, plan!.audience);
        final files = await showDialog<Map<String, String>>(
          context: context,
          builder: (_) => RunnerEditor(
            row: row,
            device: device,
            audience: plan!.audience,
            api: widget.settings.api.toString(),
            doc: doc!,
            env: env,
            owner: roster!['owner'],
          ),
        );
        if (!mounted || session != account || files == null) return;
        await showDialog<void>(
          context: context,
          builder: (_) => OperatorFiles(
            title: 'GitHub Actions OIDC',
            note:
                'Install the runner profile privately. Merge the step into a trusted job that builds the schema first. Confirm the job subject and pin before use.',
            files: files,
          ),
        );
    }
  }
}

class LeasePanel extends StatelessWidget {
  final Json status;
  final LeaseProfile? profile;
  final ValueChanged<String> onAction;
  const LeasePanel({
    super.key,
    required this.status,
    this.profile,
    required this.onAction,
  });
  @override
  Widget build(BuildContext context) {
    final p = profile?.data;
    final active = status['present'] == true;
    final matched =
        active &&
        profile != null &&
        profile!.binding == status['binding'] &&
        status['valid'] == true;
    final conflict = status['conflict'] == true,
        local = status['local'] == true;
    final text = conflict
        ? 'Static credentials'
        : !local
        ? 'Check source'
        : !active
        ? 'Unbound'
        : !leaseReady(status)
        ? 'Invalid binding'
        : matched
        ? 'Profile matches'
        : p == null
        ? 'Bound'
        : 'Profile differs';
    final color = conflict || !local || !leaseReady(status)
        ? _reviewRed
        : matched
        ? green
        : blue;
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  'Vault database lease',
                  style: label.copyWith(fontSize: 17),
                ),
                pill(
                  text,
                  color,
                  color.withValues(alpha: .09),
                  icon: LucideIcons.database,
                ),
              ],
            ),
            const SizedBox(height: 8),
            const Text(
              'The workload requests a temporary database login at startup, renews it while authorized and requests revocation on exit. Only the profile digest goes into the encrypted set.',
              style: small,
            ),
            if (conflict || !local || !leaseReady(status))
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(
                  conflict
                      ? 'Remove effective DB_USERNAME and DB_PASSWORD entries before binding a lease.'
                      : !local
                      ? 'Resolve the imported or non-secret lease declaration at its source.'
                      : 'Replace the invalid lease binding before publication.',
                  style: label.copyWith(color: _reviewRed),
                ),
              ),
            if (p != null) ...[
              const Divider(height: 28),
              Text(p['origin'], style: mono),
              const SizedBox(height: 12),
              Wrap(
                spacing: 32,
                runSpacing: 10,
                children: [
                  for (final f in {
                    'Login role': '${p["auth_mount"]} / ${p["auth_role"]}',
                    'Database role':
                        '${p["database_mount"]} / ${p["database_role"]}',
                    'Maximum TTL': _interval(p['max_ttl_seconds']),
                  }.entries)
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(f.key, style: small),
                        Text(f.value, style: label),
                      ],
                    ),
                ],
              ),
              _reviewFacts({
                'Vault token projection': p['token_file'],
                if (p['ca_file'] != null) 'CA file': p['ca_file'],
                'Local profile digest': profile!.binding,
              }),
            ],
            if (active && !matched && status['binding'] != null)
              _reviewFacts({'Published profile digest': status['binding']}),
            const Divider(height: 26),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                action(
                  LucideIcons.folderOpen,
                  'Open profile',
                  () => onAction('import'),
                ),
                action(
                  LucideIcons.slidersHorizontal,
                  p == null ? 'Create profile' : 'Edit profile',
                  () => onAction('create'),
                ),
                if (p != null)
                  action(
                    LucideIcons.download,
                    'Save profile',
                    () => onAction('save'),
                  ),
                if (p != null && !conflict && local && !matched)
                  action(
                    LucideIcons.shieldCheck,
                    active ? 'Replace binding' : 'Bind profile',
                    () => onAction('bind'),
                    primary: true,
                  ),
                if (active && local)
                  TextButton(
                    onPressed: () => onAction('remove'),
                    child: const Text('Remove binding'),
                  ),
                TextButton(
                  onPressed: () => onAction('changes'),
                  child: const Text('Changes'),
                ),
              ],
            ),
            if (active && leaseReady(status))
              const ExpansionTile(
                tilePadding: EdgeInsets.zero,
                title: Text('Run a leased workload', style: label),
                children: [
                  SelectableText(
                    './scripts/workload.sh run-leased DIR LABEL ISSUER API CLIENT RELEASE RECEIPT INSTANCE /etc/envarin/lease.json -- /opt/app/bin/worker',
                    style: mono,
                  ),
                  SizedBox(height: 8),
                ],
              ),
            if (active)
              const Padding(
                padding: EdgeInsets.only(top: 10),
                child: Text(
                  'Install the exact profile on the workload and publish an encrypted release. Use run-leased with the release ID, receipt and profile file. Removing the binding changes future configuration.',
                  style: small,
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class FederationPanel extends StatelessWidget {
  final String kind;
  final FederationPlan? plan;
  final Set<String> clients;
  final void Function(String op, FederatedClient? row) onAction;
  const FederationPanel({
    super.key,
    required this.kind,
    this.plan,
    required this.clients,
    required this.onAction,
  });
  @override
  Widget build(BuildContext context) {
    final github = kind == 'github';
    final rows = plan?.clients.where((r) => r.kind == kind).toList() ?? [];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        panel(
          Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    Text(
                      github
                          ? 'GitHub Actions OIDC'
                          : 'Kubernetes service accounts',
                      style: label.copyWith(fontSize: 17),
                    ),
                    pill('Local draft', blue, sky, icon: LucideIcons.fileText),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  github
                      ? 'Bind a dedicated schema client to an exact repository branch or environment. Keycloak exchanges a fresh job assertion for each submission.'
                      : 'Map an exact namespace and service account to a dedicated Keycloak client. Projected tokens for Keycloak and Vault have separate audiences.',
                  style: small,
                ),
                if (plan != null)
                  _reviewFacts({'Keycloak audience': plan!.audience}),
                const Divider(height: 24),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    action(
                      LucideIcons.plus,
                      github ? 'Add repository' : 'Add service account',
                      () => onAction('add', null),
                      primary: true,
                    ),
                    action(
                      LucideIcons.folderOpen,
                      'Open plan',
                      () => onAction('import', null),
                    ),
                    if (plan != null)
                      action(
                        LucideIcons.download,
                        'Export plan',
                        () => onAction('export', null),
                      ),
                  ],
                ),
                const SizedBox(height: 12),
                const Text(
                  'Plans include both identity types. Apply the exported file through federation/clients.py and your Keycloak import process. Local edits leave live clients and permissions unchanged.',
                  style: small,
                ),
              ],
            ),
          ),
        ),
        for (final r in rows) ...[
          const SizedBox(height: 12),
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
                        r.client,
                        style: mono.copyWith(fontWeight: FontWeight.w600),
                      ),
                      Text(
                        clients.contains(r.client)
                            ? 'Client ID found locally'
                            : 'Check client assignment',
                        style: small,
                      ),
                    ],
                  ),
                  _reviewFacts({
                    'Exact subject': r.subject,
                    'Issuer  ·  ${r.alias}': r.source,
                    if (!github) 'JWKS URL': r.jwks!,
                  }),
                  const SizedBox(height: 12),
                  Text(
                    github
                        ? 'Single-use assertion  ·  5 minute maximum'
                        : 'Projected token  ·  10 minute maximum  ·  Reuse allowed during lifetime',
                    style: small,
                  ),
                  const Divider(height: 24),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      action(
                        LucideIcons.fileText,
                        github ? 'Runner setup' : 'Pod template',
                        () => onAction(github ? 'runner' : 'pod', r),
                      ),
                      action(
                        LucideIcons.slidersHorizontal,
                        'Edit mapping',
                        () => onAction('edit', r),
                      ),
                      TextButton(
                        onPressed: () => onAction('remove', r),
                        child: const Text('Remove'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }
}
