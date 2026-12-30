part of 'screen.dart';

class RotationDialog extends StatefulWidget {
  final Json agent;
  final String operation, scope;
  const RotationDialog({
    super.key,
    required this.agent,
    required this.operation,
    required this.scope,
  });
  @override
  State<RotationDialog> createState() => _RotationDialogState();
}

class _RotationDialogState extends State<RotationDialog> {
  final form = GlobalKey<FormState>();
  bool accepted = false;
  int? at;

  @override
  Widget build(BuildContext context) {
    final a = widget.agent, op = widget.operation;
    final r = a['monitor'] as RotationStatus;
    final urgent = op == 'emergency';
    final needsConsent = urgent || op == 'recover';
    return AlertDialog(
      scrollable: true,
      title: Text(rotationOperations[op]!),
      content: SizedBox(
        width: 500,
        child: Form(
          key: form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(widget.scope, style: label),
              const SizedBox(height: 8),
              Text(a['rotation_name'] ?? 'Provider handle', style: mono),
              Text('${a["client"]}  ·  ${_phaseNames[r.phase]}', style: small),
              _reviewFacts({'Provider binding': a['rotation']}),
              const SizedBox(height: 16),
              Text(switch (op) {
                'reconcile' =>
                  'Ask the Agent to inspect the provider and check deployment adoption where applicable. This check leaves provider and deployment state unchanged.',
                'recover' =>
                  'The Agent checks the current provider versions and resumes the same cycle. It may retry rollout or retire the previous credential after verifying deployment health. A conflicting provider state stops recovery.',
                'emergency' =>
                  'Ask the Agent to start immediately or accelerate the current cycle. This supersedes any early schedule. The Agent waits for healthy deployments before retiring the previous credential, then verifies revocation. Use the provider incident procedure if immediate containment is necessary.',
                'schedule' =>
                  'Choose a one-time start before the next policy renewal and assignment expiry. The regular schedule remains in force. The Agent must be running to process the request.',
                _ =>
                  'Remove the early start at ${_rotDate(r.early)} UTC. This leaves policy renewal and any active cycle unchanged.',
              }, style: label.copyWith(height: 1.55, color: urgent ? _reviewRed : ink)),
              if (op == 'schedule') ...[
                const SizedBox(height: 16),
                TextFormField(
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(
                    labelText: 'Start in UTC',
                    hintText: 'YYYY-MM-DD HH:MM',
                    helperText:
                        'Before ${_rotDate(min(r.due!, r.expires))} UTC',
                    errorMaxLines: 2,
                  ),
                  validator: (v) {
                    final text = v?.trim() ?? '';
                    final date = DateTime.tryParse('${text}Z');
                    if (date == null ||
                        !RegExp(
                          r'^\d{4}-\d\d-\d\d \d\d:\d\d$',
                        ).hasMatch(text) ||
                        _reviewDate(date).substring(0, 16) != text)
                      return 'Use YYYY-MM-DD HH:MM in UTC.';
                    at = date.millisecondsSinceEpoch ~/ 1000;
                    if (at! <=
                            DateTime.now().millisecondsSinceEpoch ~/ 1000 +
                                60 ||
                        at! >= min(r.expires, r.due!))
                      return 'Choose a time at least one minute ahead and before the cutoff.';
                    return null;
                  },
                ),
              ],
              const SizedBox(height: 14),
              const Text(
                'The signed request expires after five minutes. Check the Agent response before assuming completion.',
                style: small,
              ),
              if (needsConsent)
                CheckboxListTile(
                  value: accepted,
                  onChanged: (v) => setState(() => accepted = v == true),
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  title: Text(
                    urgent
                        ? 'I authorize emergency rotation for this binding.'
                        : 'I authorize resuming this rotation cycle.',
                    style: label,
                  ),
                ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Close'),
        ),
        FilledButton(
          style: urgent
              ? FilledButton.styleFrom(backgroundColor: _reviewRed)
              : null,
          onPressed: needsConsent && !accepted
              ? null
              : () {
                  if (form.currentState!.validate())
                    Navigator.pop(context, (at: at));
                },
          child: const Text('Sign request'),
        ),
      ],
    );
  }
}
