part of 'screen.dart';

const _providerNotes = {
  'tpm2':
      'Seal the unlock key to measured boot. Use an existing storage parent and sorted SHA-256 PCR indices from 0 to 23. Plan for boot updates.',
  'pkcs11':
      'Use a private, non-extractable AES-256 key. Protected authentication may require user presence. A PIN file still requires a provider secret.',
  'aws-kms':
      'Use the full symmetric key ARN and a dedicated IAM role. Mount a separate short-lived STS projection.',
  'azure-key-vault':
      'Pin the RSA key version and supply a dedicated Microsoft Entra assertion. Verify the protection tier in Azure.',
  'google-kms':
      'Use a versioned symmetric key and a dedicated federated identity. Verify the protection tier in Google Cloud.',
};

class DeviceEditor extends StatefulWidget {
  final Settings settings;
  final Set<String> clients;
  final DevicePlan? original;
  const DeviceEditor({
    super.key,
    required this.settings,
    required this.clients,
    this.original,
  });
  @override
  State<DeviceEditor> createState() => _DeviceEditorState();
}

class _DeviceEditorState extends State<DeviceEditor> {
  late String kind = widget.original?.kind ?? 'tpm2';
  late String purpose = widget.original?.purpose ?? 'workload';
  late bool pinFile = widget.original?.pinFile ?? false;
  late final values = <String, String>{
    'client': widget.clients.singleOrNull ?? '',
    'directory': '/var/lib/envarin/worker',
    'label': 'worker',
    'python': '/opt/envarin/venv/bin/python',
    'helper': '/opt/envarin/protection/protect.py',
    'token_file': '/run/envarin/identity/provider.jwt',
    if (widget.original != null) ...{
      for (final e in widget.original!.data.entries)
        if (e.key != 'provider') e.key: e.value.toString(),
      for (final e in widget.original!.provider.entries)
        '${widget.original!.kind}.${e.key}': e.value is List
            ? (e.value as List).join(', ')
            : e.value.toString(),
    },
  };
  String? error;
  Map<String, String> get providerFields => switch (kind) {
    'tpm2' => {
      'parent': 'Persistent parent (0x81 followed by 6 hex digits)',
      'pcrs': 'PCR indices, comma separated',
    },
    'pkcs11' => {
      'module': 'Trusted PKCS#11 module path',
      'token': 'Token label',
      'key_id': 'AES key ID (lowercase hex)',
      if (pinFile) 'pin_file': 'Owner-only PIN file path',
    },
    'aws-kms' => {'key_arn': 'KMS key ARN', 'role_arn': 'IAM role ARN'},
    'azure-key-vault' => {
      'tenant': 'Tenant UUID',
      'client': 'Application UUID',
      'key_id': 'Versioned Azure key URL',
    },
    _ => {
      'audience': 'Workload identity provider audience',
      'key_version': 'Full key version resource',
    },
  };

  void finish() {
    try {
      final provider = <String, dynamic>{'type': kind};
      for (final k in providerFields.keys) {
        final v = values['$kind.$k']!;
        provider[k] = k == 'pcrs'
            ? v
                  .split(',')
                  .map((item) => int.parse(item.trim(), radix: 10))
                  .toList()
            : v;
      }
      if (kind == 'pkcs11')
        provider['login'] = pinFile ? 'pin_file' : 'protected';
      if (!{'tpm2', 'pkcs11'}.contains(kind))
        provider['token_file'] =
            values['$kind.token_file'] ?? values['token_file'];
      final plan = DevicePlan.create({
        for (final key in ['directory', 'client', 'label', 'python', 'helper'])
          key: values[key],
        'purpose': purpose,
        'provider': provider,
      }, widget.settings);
      Navigator.pop(context, plan);
    } catch (_) {
      setState(
        () => error =
            'Check the client, device label, absolute paths and ${protectionProviders[kind]} settings. Keep the helper and token files outside the device directory.',
      );
    }
  }

  Widget choice(
    String title,
    Map<String, String> items,
    String current,
    ValueChanged<String> select,
  ) => DropdownButtonFormField<String>(
    initialValue: current,
    isExpanded: true,
    decoration: InputDecoration(labelText: title),
    items: [
      for (final e in items.entries)
        DropdownMenuItem(value: e.key, child: Text(e.value)),
    ],
    onChanged: (v) {
      if (v != null)
        setState(() {
          select(v);
          error = null;
        });
    },
  );
  Widget field(String key, String label, {String fallback = ''}) => Padding(
    padding: const EdgeInsets.only(top: 15),
    child: TextFormField(
      key: ValueKey(key),
      initialValue: values[key] ?? fallback,
      autocorrect: false,
      enableSuggestions: false,
      decoration: InputDecoration(labelText: label),
      onChanged: (v) => values[key] = v.trim(),
    ),
  );
  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: Text(
      widget.original == null ? 'Prepare device' : 'Revise device profile',
    ),
    content: SizedBox(
      width: 560,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text(
            'Enter operator settings only. Never enter a PIN, password, private key or token.',
            style: small,
          ),
          if (widget.clients.isNotEmpty)
            Text(
              'Known clients  ·  ${widget.clients.join(", ")}',
              style: small,
            ),
          const SizedBox(height: 18),
          choice('Purpose', devicePurposes, purpose, (v) => purpose = v),
          field('client', 'Keycloak client ID'),
          field('label', 'Device label'),
          field('directory', 'Private device directory'),
          const SizedBox(height: 18),
          choice(
            'Protection provider',
            protectionProviders,
            kind,
            (v) => kind = v,
          ),
          const SizedBox(height: 10),
          Text(_providerNotes[kind]!, style: small),
          if (kind == 'pkcs11')
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text(
                'Use an operator-managed PIN file',
                style: label,
              ),
              value: pinFile,
              onChanged: (v) => setState(() => pinFile = v == true),
            ),
          for (final e in providerFields.entries)
            field('$kind.${e.key}', e.value),
          if (!{'tpm2', 'pkcs11'}.contains(kind))
            field(
              '$kind.token_file',
              'Dedicated provider JWT path',
              fallback: values['token_file']!,
            ),
          const Divider(height: 28),
          const Text('Trusted executables on the workload', style: label),
          field('python', 'Python interpreter'),
          field('helper', 'Envarin protection helper'),
          const SizedBox(height: 12),
          Text(
            '${widget.settings.issuer}\n${widget.settings.api}',
            style: mono,
          ),
          if (error != null)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: small.copyWith(color: _reviewRed)),
            ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(onPressed: finish, child: const Text('Review profile')),
    ],
  );
}
