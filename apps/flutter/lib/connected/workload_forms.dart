part of 'screen.dart';

/// Only operator metadata belongs in these forms. No credentials or JWTs.
class _SetupFields<T> extends StatefulWidget {
  final String title, note, submit, invalid;
  final Map<String, (String, String)> fields;
  final Set<String> optional;
  final T Function(Map<String, String>) buildResult;
  const _SetupFields({
    required this.title,
    required this.note,
    required this.submit,
    required this.invalid,
    required this.fields,
    this.optional = const {},
    required this.buildResult,
  });
  @override
  State<_SetupFields<T>> createState() => _SetupFieldsState<T>();
}

class _SetupFieldsState<T> extends State<_SetupFields<T>> {
  late final values = {
    for (final f in widget.fields.entries) f.key: f.value.$2,
  };
  bool invalid = false;
  void finish() {
    try {
      if (values.entries.any(
        (e) => e.value.isEmpty && !widget.optional.contains(e.key),
      ))
        throw const FormatException();
      final result = widget.buildResult(values);
      Navigator.pop(context, result);
    } catch (_) {
      setState(() => invalid = true);
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: Text(widget.title),
    content: SizedBox(
      width: 530,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(widget.note, style: small),
          for (final f in widget.fields.entries) ...[
            const SizedBox(height: 16),
            TextFormField(
              initialValue: f.value.$2,
              autocorrect: false,
              enableSuggestions: false,
              decoration: InputDecoration(labelText: f.value.$1),
              onChanged: (v) => values[f.key] = v.trim(),
            ),
          ],
        ],
      ),
    ),
    actions: [
      if (invalid)
        SizedBox(
          width: 420,
          child: Text(widget.invalid, style: small.copyWith(color: _reviewRed)),
        ),
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Close'),
      ),
      FilledButton(onPressed: finish, child: Text(widget.submit)),
    ],
  );
}

class LeaseEditor extends StatelessWidget {
  final LeaseProfile? profile;
  const LeaseEditor({super.key, this.profile});
  @override
  Widget build(BuildContext context) {
    final p = profile?.data;
    String initial(String key, [String fallback = '']) =>
        p?[key]?.toString() ?? fallback;
    return _SetupFields<LeaseProfile>(
      title: 'Vault database profile',
      submit: 'Review profile',
      note:
          'Use paths on the workload. Keep the Keycloak projection separate. Editing regenerates the file and its digest. Save the exact bytes you bind.',
      invalid:
          'Check the HTTPS origin without a trailing slash, mount and role names, absolute paths and TTL from 30 to 3600 seconds.',
      fields: {
        'origin': ('Vault HTTPS origin', initial('origin')),
        'auth_mount': (
          'Authentication mount',
          initial('auth_mount', 'kubernetes'),
        ),
        'auth_role': ('Kubernetes login role', initial('auth_role')),
        'database_mount': (
          'Database mount',
          initial('database_mount', 'database'),
        ),
        'database_role': ('Database role', initial('database_role')),
        'max_ttl_seconds': (
          'Maximum TTL in seconds',
          initial('max_ttl_seconds', '300'),
        ),
        'token_file': (
          'Vault token projection path',
          initial('token_file', '/run/envarin/identity/vault.jwt'),
        ),
        'ca_file': ('CA file path (optional)', initial('ca_file')),
      },
      optional: const {'ca_file'},
      buildResult: (v) {
        return LeaseProfile.create({
          for (final e in v.entries)
            if (e.value.isNotEmpty)
              e.key: e.key == 'max_ttl_seconds' ? int.parse(e.value) : e.value,
        });
      },
    );
  }
}

class FederationEditor extends StatelessWidget {
  final String kind, issuer;
  final Set<String> clients;
  final FederationPlan? plan;
  final FederatedClient? current;
  const FederationEditor({
    super.key,
    required this.kind,
    required this.issuer,
    required this.clients,
    this.plan,
    this.current,
  });
  @override
  Widget build(BuildContext context) {
    final github = kind == 'github';
    final existing =
        current ?? plan?.clients.where((r) => r.kind == kind).firstOrNull;
    final subject = current?.subject.split(':');
    final audience =
        plan?.audience ?? (issuer.startsWith('https://') ? issuer : '');
    return _SetupFields<FederationPlan>(
      title: github ? 'GitHub Actions identity' : 'Kubernetes identity',
      submit: 'Save mapping',
      note:
          'Use a dedicated service client. ${github ? "Enter the exact protected subject, for example repo:example/service:ref:refs/heads/main." : "Confirm the cluster issuer and key set URL with the operator."}${clients.isEmpty ? "" : "\nKnown client IDs  ·  ${clients.join(", ")}"}',
      invalid:
          'Check the HTTPS audience and issuer, exact subject and unique client. Mappings for one issuer must share the alias and key source.',
      fields: {
        if (plan == null || plan!.clients.length == 1 && current != null)
          'audience': ('Keycloak realm URL', audience),
        'alias': (
          'Identity provider alias',
          existing?.alias ?? (github ? 'github-actions' : 'cluster'),
        ),
        'client': (
          'Keycloak client ID',
          current?.client ?? clients.singleOrNull ?? '',
        ),
        if (github)
          'subject': ('Exact OIDC subject', current?.subject ?? '')
        else ...{
          'issuer': ('Kubernetes HTTPS issuer', existing?.issuer ?? ''),
          'jwks': ('HTTPS JWKS URL', existing?.jwks ?? ''),
          'namespace': ('Namespace', subject?[2] ?? ''),
          'account': ('Service account', subject?[3] ?? ''),
        },
      },
      buildResult: (v) {
        final row = FederatedClient(
          kind,
          v['alias']!,
          v['client']!,
          github
              ? v['subject']!
              : 'system:serviceaccount:${v["namespace"]}:${v["account"]}',
          issuer: v['issuer'],
          jwks: v['jwks'],
        );
        return FederationPlan(v['audience'] ?? audience, [
          for (final r in plan?.clients ?? <FederatedClient>[])
            if (r != current) r,
          row,
        ]);
      },
    );
  }
}

class RunnerEditor extends StatelessWidget {
  final String audience, api, env, owner;
  final Json doc;
  final FederatedClient row;
  final DevicePlan? device;
  const RunnerEditor({
    super.key,
    required this.row,
    this.device,
    required this.audience,
    required this.api,
    required this.env,
    required this.doc,
    required this.owner,
  });
  @override
  Widget build(BuildContext context) => _SetupFields<Map<String, String>>(
    title: 'Prepare CI runner',
    submit: 'Preview files',
    note: device != null
        ? '${row.client}  ·  ${protectionProviders[device!.kind]}\nVerify the owner pin and install ${device!.path} on this runner. The device is unlocked through its provider.'
        : '${row.client}  ·  Revision ${doc["revision"]}\nVerify the owner pin independently. Use a protected device profile or supply the CI device password through the runner secret store.',
    invalid:
        'Use a trusted HTTPS API origin, absolute paths, a device label and the full lowercase commit SHA of the reviewed action.',
    fields: {
      if (device == null) ...{
        'api': ('Envarin API origin', api.startsWith('https://') ? api : ''),
        'directory': ('CI device directory', '/srv/envarin/ci'),
        'label': ('CI device label', 'runner'),
        'device': ('Protected device profile path (optional)', ''),
      },
      'commit': ('Action commit SHA', ''),
    },
    optional: const {'device'},
    buildResult: (v) {
      device?.verifyMapping(row, audience);
      final secure = device != null || v['device']!.isNotEmpty;
      final data = row.runner(
        audience: audience,
        api: device?.data['api'] ?? v['api']!,
        set: doc['set'],
        environment: env,
        owner: owner,
        directory: device?.directory ?? v['directory']!,
        label: device?.label ?? v['label']!,
        deviceProfile: device?.path ?? (secure ? v['device'] : null),
      );
      return {
        'ci-profile.json': prettyIdentity({
          ...data,
          if (device != null) 'device_profile_sha256': device!.digest,
        }),
        'submit-oidc.yml': row.actionStep(
          v['commit']!,
          doc['revision'],
          protected: secure,
        ),
      };
    },
  );
}

class OperatorFiles extends StatelessWidget {
  final String title, note;
  final Map<String, String> files;
  const OperatorFiles({
    super.key,
    required this.title,
    required this.note,
    required this.files,
  });
  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: Text(title),
    content: SizedBox(
      width: 580,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(note, style: small),
          for (final file in files.entries) ...[
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerLeft,
              child: action(LucideIcons.download, 'Save ${file.key}', () async {
                try {
                  await saveLocalFile(file.key, file.value);
                } catch (_) {
                  if (context.mounted)
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(
                        content: Text('Could not save this file.'),
                      ),
                    );
                }
              }),
            ),
            const SizedBox(height: 8),
            Container(
              padding: const EdgeInsets.all(12),
              color: sky,
              child: SelectableText(
                file.value,
                style: mono.copyWith(fontSize: 12),
              ),
            ),
          ],
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Done'),
      ),
    ],
  );
}
