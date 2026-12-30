part of 'screen.dart';

String _trustScope(String purpose) => switch (purpose) {
  'witness' => 'all audit witnesses across this project',
  'workload' => 'deployments across every set in this environment',
  'agent' => 'all Agents in this environment',
  _ => 'all CI clients in this environment',
};

String _silence(BootPolicy p) =>
    p.silence == 0 ? 'Off · fresh proof still required' : _interval(p.silence);

class TrustEditor extends StatelessWidget {
  final String purpose, target;
  final WorkloadProfile? machine;
  final TrustRecord? previous;
  const TrustEditor({
    super.key,
    required this.purpose,
    required this.target,
    this.machine,
    this.previous,
  });
  @override
  Widget build(BuildContext context) {
    final old = previous?.policy;
    return _SetupFields<BootPolicy>(
      title: previous == null ? 'Measured boot policy' : 'Replacement policy',
      submit: 'Review policy',
      note:
          '${devicePurposes[purpose]}  ·  $target\n'
          'Use a known-good reference image. Independently confirm the TPM key and device pin. Enter public data only.'
          '${machine == null ? "" : "\nVerified workload profile  ·  ${machine!.name}  ·  ${machine!.client}"}'
          '${old == null ? "" : "\nUse a new device and a different TPM attestation key."}',
      invalid:
          'Check the public key encodings, unique ascending PCRs (0–23), lowercase digest, ticket time (15–120) and silence (0 or 30–604800). Independent verification uses static PCRs 0–15. Replacement requires two new keys.',
      fields: {
        if (machine == null) ...{
          'client': ('Keycloak client ID', old?.client ?? ''),
          'subject': ('Service account UUID', old?.subject ?? ''),
          'pin': ('Independently verified device pin', ''),
        },
        'ak': ('TPM attestation key · Base64 DER RSA public key', ''),
        'pcrs': ('SHA-256 PCRs in order, e.g. 0,7', old?.pcrs ?? ''),
        'digest': ('Expected composite SHA-256 · 64 hex digits', ''),
        'seconds': ('Challenge lifetime in seconds', '${old?.seconds ?? 45}'),
        'silence': (
          'Suspend after seconds without proof · 0 disables',
          '${old?.silence ?? 0}',
        ),
        'verifier': (
          'Independent verifier · Base64 DER Ed25519 key (optional)',
          old?.verifier ?? '',
        ),
      },
      optional: const {'verifier'},
      buildResult: (v) {
        final policy = BootPolicy(
          purpose: purpose,
          client: machine?.client ?? v['client']!,
          subject: machine?.subject ?? v['subject']!,
          pin: machine?.pin ?? v['pin']!,
          ak: v['ak']!,
          pcrs: v['pcrs']!,
          digest: v['digest']!,
          seconds: int.parse(v['seconds']!, radix: 10),
          silence: int.parse(v['silence']!, radix: 10),
          verifier: v['verifier']!.isEmpty ? null : v['verifier'],
        );
        if (policy.verifier != null &&
            policy.pcrs.split(',').any((p) => int.parse(p) > 15))
          throw const FormatException();
        policy.checkReplacement(previous);
        return policy;
      },
    );
  }
}

class TrustConfirmation extends StatefulWidget {
  final BootPolicy policy;
  final String target, scope;
  final TrustRecord? previous;
  const TrustConfirmation({
    super.key,
    required this.policy,
    required this.target,
    required this.scope,
    this.previous,
  });
  @override
  State<TrustConfirmation> createState() => _TrustConfirmationState();
}

class _TrustConfirmationState extends State<TrustConfirmation> {
  bool verified = false, impact = false;
  @override
  Widget build(BuildContext context) {
    final p = widget.policy, prior = widget.previous;
    return AlertDialog(
      scrollable: true,
      title: Text(
        prior == null ? 'Authorize measured boot?' : 'Replace trusted device?',
      ),
      content: SizedBox(
        width: 560,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.scope, style: label),
            const SizedBox(height: 10),
            Text(
              prior == null
                  ? 'The first policy immediately restricts ${_trustScope(p.purpose)}. Unlisted identities lose access. Suspension keeps the restriction in force.'
                  : 'The previous identity and outstanding tickets lose access immediately. Reissue grants and releases for the new device. Delivered credentials need separate revocation.',
              style: label.copyWith(color: _reviewRed),
            ),
            if (prior != null) ...[
              if (prior.policy.verifier != null &&
                  p.verifier != null &&
                  p.verifier != prior.policy.verifier)
                Text(
                  'The verifier signer will change. Confirm the new fingerprint independently.',
                  style: label.copyWith(color: _reviewRed),
                ),
              if (prior.policy.verifier != null && p.verifier == null)
                Text(
                  'Independent verification will be removed.',
                  style: label.copyWith(color: _reviewRed),
                ),
              if (prior.policy.silence != 0 && p.silence == 0)
                Text(
                  'Silence suspension will be disabled.',
                  style: label.copyWith(color: _reviewRed),
                ),
              if (prior.policy.client != p.client ||
                  prior.policy.subject != p.subject)
                Text(
                  'The service identity will change.',
                  style: label.copyWith(color: _reviewRed),
                ),
            ],
            _reviewFacts({
              'Target': widget.target,
              if (prior != null) 'Current state ID': prior.stateId,
              'Service':
                  '${devicePurposes[p.purpose]}  ·  ${p.client}  ·  ${p.subject}',
              'Device pin': p.pin,
              'Attestation key SHA-256': p.akFingerprint,
              'PCRs ${p.pcrs}  ·  Expected composite': p.digest,
              'Verifier SHA-256':
                  p.verifierFingerprint ?? 'Service verification only',
              'Ticket lifetime': _interval(p.seconds),
              'Silence suspension': _silence(p),
            }),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: verified,
              onChanged: (v) => setState(() => verified = v == true),
              title: const Text(
                'I independently verified the identity, keys and reference measurement.',
                style: label,
              ),
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: impact,
              onChanged: (v) => setState(() => impact = v == true),
              title: const Text(
                'I reviewed the affected services and immediate access changes.',
                style: label,
              ),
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
          onPressed: verified && impact
              ? () => Navigator.pop(context, true)
              : null,
          child: Text(prior == null ? 'Sign and enforce' : 'Sign replacement'),
        ),
      ],
    );
  }
}

class QuoteSettings extends StatelessWidget {
  final TrustRecord record;
  const QuoteSettings({super.key, required this.record});
  @override
  Widget build(BuildContext context) => _SetupFields<Map<String, String>>(
    title: 'Quote helper settings',
    submit: 'Preview files',
    note:
        'Confirm the persistent handle corresponds to the approved AK for ${record.policy.client}. Install the helper on the trusted host.',
    invalid:
        'Use a persistent handle starting with 0x81 and trusted absolute executable paths.',
    fields: {
      'ak': ('Persistent AK handle', ''),
      'helper': ('Quote executable', '/opt/envarin/quote.py'),
      if (record.policy.verifier != null)
        'relay': ('Customer verifier relay', ''),
    },
    buildResult: (v) {
      final env = record.policy.runtime(v['ak']!, v['helper']!, v['relay']);
      return {
        'quote.env': env.entries.map((e) => '${e.key}=${e.value}\n').join(),
        if (record.policy.purpose == 'ci')
          'ci-attestation.json': prettyIdentity({
            'attestation': {
              'ak': v['ak'],
              'helper': v['helper'],
              'pcrs': record.policy.pcrs,
              if (v['relay'] != null) 'verifier': v['relay'],
            },
          }),
      };
    },
  );
}
