part of 'screen.dart';

class _Principal {
  String client = '', subject = '', pin = '', raw = '', name = '';
  Json validate() => agentPrincipal(client, subject, pin, raw);
}

Widget _changeNote(ValueChanged<String> onChanged) => TextFormField(
  decoration: const InputDecoration(
    labelText: 'Commit message',
    hintText: 'Reviewers can read this. Omit keys and values.',
  ),
  maxLines: 2,
  autocorrect: false,
  enableSuggestions: false,
  validator: (text) => utf8.encode(text ?? '').length > 1024
      ? 'Limit the message to 1,024 bytes.'
      : null,
  onChanged: (v) => onChanged(v.trim()),
);

const _impact = {
  'validate':
      'Decrypt effective entries, secrets and applicable rules to verify deployment readiness.',
  'redistribute':
      'Decrypt the set title, effective entries, secrets and defaults. The Agent can renew only the shares you explicitly delegate.',
  'refresh':
      'Validate the configuration and renew schema access for one CI service. The Agent sees effective secrets. CI receives the repository schema and readiness.',
  'rotate':
      'Authorize one provider binding and the local rotation policy. This Agent receives no configuration values.',
};

class EnrollmentDialog extends StatefulWidget {
  final String project, set, environment, scope;
  final bool rotationOnly;
  final Future<XFile?> Function()? pick;
  const EnrollmentDialog({
    super.key,
    required this.project,
    required this.set,
    required this.environment,
    required this.scope,
    this.pick,
    this.rotationOnly = false,
  });
  @override
  State<EnrollmentDialog> createState() => _EnrollmentState();
}

class _EnrollmentState extends State<EnrollmentDialog> {
  final form = GlobalKey<FormState>();
  final agent = _Principal();
  var pipeline = _Principal();
  late String mode = widget.rotationOnly ? 'rotate' : 'validate';
  String message = '';
  String? error, policyFile;
  Json? rotation;
  bool loading = false;

  Future<void> read(_Principal? target) async {
    setState(() {
      loading = true;
      error = null;
    });
    try {
      final file =
          await (widget.pick?.call() ??
              openFile(
                confirmButtonText: target == null
                    ? 'Choose policy'
                    : 'Choose public key',
              ));
      if (file == null || !mounted) return;
      if (await file.length() > (target == null ? 32768 : 8192))
        throw const FormatException();
      final raw = await file.readAsString();
      if (target == null) {
        rotation = rotationScope(
          raw,
          widget.project,
          widget.set,
          widget.environment,
        );
        final policy = jsonDecode(raw) as Json;
        policyFile =
            '${file.name}  ·  Emergency rotation ${policy["emergency"] ? "enabled" : "disabled"}\nMaximum age ${_interval(policy['max_age_seconds'])}  ·  Renew ${_interval(policy['renew_before_seconds'] ?? 0)} early  ·  Grace ${_interval(policy['grace_seconds'] ?? 0)}  ·  ${policy['instances'].length} instances';
      } else {
        final key = jsonDecode(raw) as Json;
        if (key.length != 2 ||
            key['signing'] is! Json ||
            key['encryption'] is! String)
          throw const FormatException();
        target.raw = raw;
        target.name = file.name;
      }
    } catch (_) {
      if (target == null) {
        rotation = null;
        policyFile = null;
      } else {
        target.raw = '';
        target.name = '';
      }
      error = target == null
          ? 'Check the policy format, project, set and environment.'
          : 'Choose an Envarin public key file. Private vaults are not accepted.';
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  void submit() {
    setState(() => error = null);
    if (!form.currentState!.validate()) return;
    if (agent.raw.isEmpty ||
        mode == 'refresh' && pipeline.raw.isEmpty ||
        mode == 'rotate' && rotation == null) {
      setState(() => error = 'Choose each required file before enrolling.');
      return;
    }
    try {
      final instance = agent.validate();
      if (mode == 'refresh' &&
          (agent.client == pipeline.client ||
              agent.subject == pipeline.subject ||
              agent.pin == pipeline.pin)) {
        setState(
          () => error =
              'Use separate clients, service accounts and keys for the Agent and CI.',
        );
        return;
      }
      Navigator.pop(context, <String, dynamic>{
        'mode': mode,
        'message': message,
        'instance': instance,
        if (mode == 'refresh') 'pipeline': pipeline.validate(),
        if (mode == 'rotate') 'rotation': rotation,
      });
    } on Failure {
      setState(
        () => error =
            'The public key does not match the independently verified pin.',
      );
    } catch (_) {
      setState(
        () => error =
            'Check the public key format and service account identifiers.',
      );
    }
  }

  Widget principal(String role, _Principal p) => Column(
    key: ValueKey(role),
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      const SizedBox(height: 18),
      Text('$role identity', style: label),
      const SizedBox(height: 12),
      TextFormField(
        autocorrect: false,
        enableSuggestions: false,
        decoration: InputDecoration(labelText: '$role client ID'),
        onChanged: (v) => p.client = v.trim(),
        validator: (v) => RegExp(r'^[a-zA-Z0-9._-]{1,100}$').hasMatch(p.client)
            ? null
            : 'Enter the Keycloak client ID.',
      ),
      const SizedBox(height: 12),
      TextFormField(
        autocorrect: false,
        enableSuggestions: false,
        decoration: const InputDecoration(
          labelText: 'Service account subject (UUID)',
        ),
        onChanged: (v) => p.subject = v.trim(),
        validator: (v) {
          try {
            id(p.subject);
            return null;
          } catch (_) {
            return 'Enter a lowercase UUID.';
          }
        },
      ),
      const SizedBox(height: 12),
      TextFormField(
        autocorrect: false,
        enableSuggestions: false,
        style: mono,
        decoration: const InputDecoration(
          labelText: 'Independently verified key pin',
        ),
        onChanged: (v) => p.pin = v.trim(),
        validator: (v) =>
            p.pin.length == 44 ? null : 'Enter all 44 characters of the pin.',
      ),
      const SizedBox(height: 10),
      Wrap(
        spacing: 12,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          action(
            LucideIcons.fileKey,
            '$role public key',
            loading ? null : () => read(p),
          ),
          Text(p.name.isEmpty ? 'No file selected' : p.name, style: small),
        ],
      ),
    ],
  );

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Enroll Agent'),
    scrollable: true,
    content: SizedBox(
      width: 520,
      child: Form(
        key: form,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('${widget.scope}  ·  30-day binding', style: label),
            const SizedBox(height: 16),
            DropdownButtonFormField<String>(
              initialValue: mode,
              isExpanded: true,
              decoration: const InputDecoration(labelText: 'Capability'),
              items: [
                for (final option in agentModes.entries)
                  DropdownMenuItem(
                    value: option.key,
                    child: Text(option.value),
                  ),
              ],
              onChanged: loading || widget.rotationOnly
                  ? null
                  : (v) => setState(() {
                      mode = v!;
                      error = null;
                      if (mode != 'refresh') pipeline = _Principal();
                      if (mode != 'rotate') {
                        rotation = null;
                        policyFile = null;
                      }
                    }),
            ),
            const SizedBox(height: 10),
            Text(_impact[mode]!, style: small.copyWith(height: 1.55)),
            principal('Agent', agent),
            if (mode == 'refresh') principal('CI', pipeline),
            if (mode == 'rotate') ...[
              const SizedBox(height: 12),
              Align(
                alignment: Alignment.centerLeft,
                child: action(
                  LucideIcons.fileText,
                  'Rotation policy',
                  loading ? null : () => read(null),
                ),
              ),
              Text(
                policyFile ??
                    'Select the operator’s policy file. Only its digest and binding identifiers enter the encrypted job.',
                style: small,
              ),
              if (rotation != null)
                SelectableText(
                  'Provider binding  ·  ${rotation!["binding"]}\nPolicy digest  ·  ${rotation!["policy"]}',
                  style: small,
                ),
            ],
            const SizedBox(height: 16),
            const Text(
              'Verify each pin directly with the operator. Keep service secrets and private keys on the Agent host.',
              style: small,
            ),
            const SizedBox(height: 16),
            _changeNote((v) => message = v),
            if (error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(
                  error!,
                  style: label.copyWith(color: Colors.red.shade800),
                ),
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: loading ? null : submit,
        child: const Text('Submit enrollment'),
      ),
    ],
  );
}

class RevokeAgentDialog extends StatefulWidget {
  final Json agent;
  final String scope;
  const RevokeAgentDialog(this.agent, this.scope, {super.key});
  @override
  State<RevokeAgentDialog> createState() => _RevokeState();
}

class _RevokeState extends State<RevokeAgentDialog> {
  final form = GlobalKey<FormState>();
  String message = '';
  @override
  Widget build(BuildContext context) {
    final a = widget.agent;
    return AlertDialog(
      title: Text('Revoke ${a["client"]}?'),
      scrollable: true,
      content: SizedBox(
        width: 450,
        child: Form(
          key: form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                '${widget.scope}  ·  ${agentModes[a["mode"]]}',
                style: label,
              ),
              const SizedBox(height: 10),
              SelectableText(a['id'], style: mono),
              const SizedBox(height: 14),
              const Text(
                'Publication ends this binding. Required approvals still apply. The service account and any copies already received remain with the operator.',
              ),
              if (a['mode'] == 'redistribute')
                Text(
                  'Automatic delivery stops for ${a["shares"].length} shares. Review access in Recipient access.',
                  style: label,
                ),
              if (a['mode'] == 'refresh')
                const Text('Automatic CI renewal stops.', style: label),
              if (a['mode'] == 'rotate')
                const Text(
                  'Check any in-progress rotation with the operator before revoking.',
                  style: label,
                ),
              const SizedBox(height: 16),
              _changeNote((v) => message = v),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          style: FilledButton.styleFrom(backgroundColor: Colors.red.shade800),
          onPressed: () {
            if (form.currentState!.validate()) Navigator.pop(context, message);
          },
          child: const Text('Revoke binding'),
        ),
      ],
    );
  }
}
