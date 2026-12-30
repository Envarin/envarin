part of 'screen.dart';

extension _Audit on _ConnectedState {
  Future<void> loadAudit() async {
    auditSnapshot = null;
    final owner = ws;
    final pid = id(project!['id']);
    final environments = await owner.environments(pid);
    if (session != owner || project?['id'] != pid) return;
    final snapshot = await owner.auditHistory(pid);
    if (session != owner || project?['id'] != pid || !mounted) return;
    envs = environments;
    auditSnapshot = snapshot;
  }

  List<Widget> auditPage() {
    final snapshot = auditSnapshot;
    if (snapshot == null)
      return [
        if (!busy)
          const Text('Refresh to verify project history.', style: small),
      ];
    return [
      AuditDashboard(
        project: project!['name'],
        events: snapshot.events,
        readers: snapshot.readers,
        environments: environmentNames,
        report: snapshot.report,
        now: DateTime.now(),
        witness: () => run(() => checkEvidence(snapshot, true)),
        verify: () => run(() => checkEvidence(snapshot, false)),
        save: () => run(() => downloadEvidence(snapshot)),
      ),
    ];
  }

  Future<void> checkEvidence(AuditSnapshot current, bool witness) async {
    final file = await openFile(
      confirmButtonText: witness
          ? 'Choose witness archive'
          : 'Choose evidence package',
    );
    if (!mounted || file == null || current != auditSnapshot) return;
    if (await file.length() > auditLimit) throw const Failure(471);
    final data = await file.readAsString();
    if (!mounted || current != auditSnapshot) return;
    final pin = await showDialog<String>(
      context: context,
      builder: (_) => _AuditPin(witness),
    );
    if (pin == null || current != auditSnapshot) return;
    if (witness) {
      auditSnapshot = ws.attachWitness(current, data, pin);
      notice =
          'Verified the witness signature and matched the checkpoint to this project.';
    } else {
      final report = ws.verifyPackage(current, data, pin.isEmpty ? null : pin);
      final covered = report['witness']?['height'] ?? 0;
      notice =
          'Owner signature verified. The package from ${_auditTime(report["observed"])} matches the first ${report["head"]["height"]} events. Independent witness coverage in this file extends to $covered events.';
    }
  }

  Future<void> downloadEvidence(AuditSnapshot current) async {
    final height = current.head['height'];
    final covered = current.witness?['height'] ?? 0;
    if (!await confirm(
          context,
          'Sign and download evidence?',
          'This file includes all $height events, regardless of filters. A witness covers $covered of them. The file contains readable audit metadata and identifiers. Store it securely.',
          'Sign and download',
        ) ||
        current != auditSnapshot)
      return;
    final data = ws.exportAudit(current);
    if (await saveLocalFile('envarin-${current.project}-$height.jsonl', data) &&
        current == auditSnapshot) {
      notice = 'Saved the signed evidence package for $height events.';
    }
  }
}

class _AuditPin extends StatefulWidget {
  final bool witness;
  const _AuditPin(this.witness);
  @override
  State<_AuditPin> createState() => _AuditPinState();
}

class _AuditPinState extends State<_AuditPin> {
  String pin = '';
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      widget.witness ? 'Check witness archive' : 'Verify evidence package',
    ),
    content: SizedBox(
      width: 410,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            widget.witness
                ? 'Use the witness key pin you received independently from the operator.'
                : 'Use the device that signed this package. Enter the independently confirmed witness pin if the package includes a witness receipt. Otherwise leave it blank.',
          ),
          const SizedBox(height: 16),
          TextField(
            autofocus: true,
            autocorrect: false,
            enableSuggestions: false,
            maxLength: 44,
            decoration: const InputDecoration(labelText: 'Witness key pin'),
            onChanged: (v) => setState(() => pin = v.trim()),
          ),
          const Text('The file and pin stay on this device.', style: small),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: validReceipt(pin) || (!widget.witness && pin.isEmpty)
            ? () => Navigator.pop(context, pin)
            : null,
        child: const Text('Verify'),
      ),
    ],
  );
}
