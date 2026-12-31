part of 'screen.dart';

String _replacementKind(String kind) =>
    kind == 'secret' ? 'secret' : 'variable';

const _proposalStatus = {
  'pending': 'Awaiting owner',
  'review': 'Awaiting approval or publication',
  'applied': 'Published',
  'rejected': 'Rejected',
  'stale': 'Outdated',
};

extension _Proposals on _ConnectedState {
  Future<void> shareEntryId(Json item) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: const Text('Entry ID for a supplier'),
        content: SizedBox(
          width: 490,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('${view!["title"]}  ·  ${item["name"]}', style: label),
              const SizedBox(height: 12),
              SelectableText(
                'Set  ·  ${doc!["set"]}\nEntry  ·  ${item["id"]}',
                style: mono,
              ),
              const SizedBox(height: 14),
              const Text(
                'Send the IDs through a trusted channel. They help a write-only supplier target an existing entry without its name or value. Write permission covers the entire kind within this set and environment.',
                style: small,
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
          FilledButton(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: item['id']));
              if (ctx.mounted) Navigator.pop(ctx);
            },
            child: const Text('Copy entry ID'),
          ),
        ],
      ),
    );
  }

  Future<String?> proposalCode(Json row) async {
    final known = ws.verifiedCode(row);
    if (known != null) return known;
    final record = await ws.evidence(row);
    if (!mounted || session == null) return null;
    return showDialog<String>(
      context: context,
      builder: (_) => _Decision(row, record, 'proposal', null),
    );
  }

  Future<void> propose(Json row, Json grant, String kind, {Json? entry}) async {
    final code = await proposalCode(row);
    if (code == null || !mounted || session == null || selectedInvite != row)
      return;
    final draft = await showDialog<({String entry, String value})>(
      context: context,
      builder: (_) => ReplacementDialog(row, grant, kind, entry: entry),
    );
    if (draft == null || !mounted || session == null || selectedInvite != row)
      return;
    final pid = await ws.proposeReplacement(
      row,
      grant,
      kind: kind,
      entry: draft.entry,
      value: draft.value,
      expectedCode: code,
    );
    if (!mounted || session == null) return;
    notice =
        'Proposal ${pid.substring(0, 8)} sent for owner review. The active revision is unchanged.';
    if (page == PageId.supplier) {
      await refreshSupplier();
    } else if (page != PageId.investigate) {
      await manage(row);
    }
  }

  Widget proposalHistory(Json row) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const SizedBox(height: 18),
      Wrap(
        spacing: 16,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          const Text(
            'Sent proposals',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
          ),
          action(
            LucideIcons.refreshCw,
            'Refresh status',
            () => run(() => manage(row)),
          ),
        ],
      ),
      for (final item in sent)
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(
            '${_proposalStatus[item["status"]] ?? "Unknown"}  ·  ${_replacementKind(item["kind"])}',
          ),
          subtitle: SelectableText(
            '${item["created"].toString().split(".").first}  ·  From revision ${item["revision"]}\nSet ${item["set_id"]}\nProposal ${item["id"]}',
            style: small,
          ),
        ),
    ],
  );

  Future<void> declineProposal(Json item) async {
    final set = doc!['set'];
    if (!await confirm(
      context,
      'Reject supplier proposal?',
      '${view!["title"]}  ·  Revision ${item["revision"]}\nProposal ${item["id"]}\n\nRejecting closes this proposal. No configuration or grants will change.',
      'Reject proposal',
      danger: true,
    ))
      return;
    if (!mounted || session == null || doc?['set'] != set) return;
    await ws.rejectProposal(set, item['id']);
    notice = 'Proposal rejected. Active configuration unchanged.';
    await loadConfig();
  }

  Future<void> reviewProposal(Json item, Json row) async {
    final selected = doc!;
    final code = await proposalCode(row);
    if (code == null || !mounted || session == null || doc != selected) return;
    final review = await ws.inspectProposal(
      selected,
      item,
      row,
      expectedCode: code,
    );
    if (!mounted || session == null || doc != selected) return;
    final decision = await showDialog<({bool approve, String message})>(
      context: context,
      builder: (_) => ProposalDialog(
        item,
        row,
        review.preview,
        review.impact,
        review.set,
        environmentNames,
        review.ready,
      ),
    );
    if (decision == null || !mounted || session == null || doc != selected)
      return;
    if (!decision.approve) return declineProposal(item);
    final result = await ws.approveProposal(review, decision.message);
    await afterConfigUpdate(result);
  }

  Widget supplierInbox() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      const SizedBox(height: 24),
      Text(
        'Supplier proposals  ·  ${proposals.length}',
        style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 6),
      const Text(
        'Replacements for this set across all environments. Approving starts the applicable publication workflow.',
        style: small,
      ),
      for (final item in proposals) proposalCard(item),
    ],
  );

  Widget proposalCard(Json item) {
    final Json? row = item['supplier'];
    final change = item['change_id'];
    final linked = change == null
        ? null
        : submissions.where((c) => c['id'] == change).firstOrNull;
    final unavailable =
        item['stale'] == true ||
        row == null ||
        row['usable'] != true ||
        endedAccess(row);
    final status = unavailable
        ? 'Outdated or inactive'
        : change != null
        ? 'In approval workflow'
        : 'Awaiting owner';
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                '${row?["environment"] ?? item["environment_id"]}  ·  ${_replacementKind(item["kind"])}  ·  Revision ${item["revision"]}',
                style: label,
              ),
              const SizedBox(height: 6),
              if (row != null) Text(_person(row), style: small),
              SelectableText(
                '$status  ·  ${item["created"].toString().split(".").first}\n${item["id"]}',
                style: small,
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                children: [
                  if (change != null)
                    action(
                      LucideIcons.fileText,
                      'Open change',
                      () => run(
                        () => openChange(
                          linked ??
                              {
                                'id': change,
                                'target': doc!['set'],
                                'revision': (item['revision'] as int) + 1,
                              },
                        ),
                      ),
                    )
                  else ...[
                    if (!unavailable)
                      action(
                        LucideIcons.fileText,
                        'Review proposal',
                        () => run(() => reviewProposal(item, row)),
                        primary: true,
                      ),
                    action(
                      LucideIcons.x,
                      'Reject proposal',
                      () => run(() => declineProposal(item)),
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class ReplacementDialog extends StatefulWidget {
  final Json row, grant;
  final String kind;
  final Json? entry;
  const ReplacementDialog(
    this.row,
    this.grant,
    this.kind, {
    this.entry,
    super.key,
  });
  @override
  State<ReplacementDialog> createState() => _ReplacementDialogState();
}

class _ReplacementDialogState extends State<ReplacementDialog> {
  final form = GlobalKey<FormState>();
  final value = TextEditingController();
  String entry = '';
  bool empty = false;
  @override
  void dispose() {
    value.clear();
    value.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final secret = widget.kind == 'secret';
    return AlertDialog(
      scrollable: true,
      title: Text('Propose ${_replacementKind(widget.kind)} replacement'),
      content: SizedBox(
        width: 520,
        child: Form(
          key: form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(_route(widget.row), style: label),
              const SizedBox(height: 6),
              SelectableText(
                'Set ${widget.grant["set_id"]}  ·  Revision ${widget.grant["revision"]}',
                style: small,
              ),
              const SizedBox(height: 16),
              if (widget.entry == null)
                TextFormField(
                  autocorrect: false,
                  enableSuggestions: false,
                  onChanged: (v) => entry = v.trim(),
                  validator: (_) => localEntryId(entry)
                      ? null
                      : 'Enter the 32-character ID provided by the owner.',
                  decoration: const InputDecoration(
                    labelText: 'Entry ID',
                    helperText:
                        'Ask the owner for the ID of an existing local entry.',
                  ),
                )
              else
                Text(widget.entry!['name'], style: mono),
              const SizedBox(height: 18),
              TextFormField(
                controller: value,
                enabled: !empty,
                obscureText: secret,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                smartDashesType: SmartDashesType.disabled,
                smartQuotesType: SmartQuotesType.disabled,
                maxLines: secret ? 1 : 3,
                validator: (s) =>
                    !empty && (s ?? '').isEmpty ? 'Enter a replacement.' : null,
                decoration: InputDecoration(
                  labelText: secret ? 'New secret' : 'New value',
                ),
              ),
              if (!secret)
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: empty,
                  title: const Text('Set an empty string'),
                  onChanged: (v) => setState(() {
                    empty = v!;
                    value.clear();
                  }),
                ),
              const SizedBox(height: 14),
              const Text(
                'The owner receives an encrypted proposal. Publication requires an owner decision and any additional approvals for this environment.',
                style: small,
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
          onPressed: () {
            if (form.currentState!.validate())
              Navigator.pop(context, (
                entry: (widget.entry?['id'] ?? entry) as String,
                value: value.text,
              ));
          },
          child: const Text('Send proposal'),
        ),
      ],
    );
  }
}

class ProposalDialog extends StatefulWidget {
  final Json item, row, preview;
  final List<Json> impact;
  final String set;
  final Map<String, String> environments;
  final bool ready;
  const ProposalDialog(
    this.item,
    this.row,
    this.preview,
    this.impact,
    this.set,
    this.environments,
    this.ready, {
    super.key,
  });
  @override
  State<ProposalDialog> createState() => _ProposalDialogState();
}

class _ProposalDialogState extends State<ProposalDialog> {
  final form = GlobalKey<FormState>();
  String message = '';
  String ordinary(Object? value) => value == null
      ? 'Unset'
      : value == ''
      ? 'Empty string'
      : jsonEncode(value);
  @override
  Widget build(BuildContext context) {
    final preview = widget.preview;
    final secret = preview['kind'] == 'secret';
    return AlertDialog(
      scrollable: true,
      title: const Text('Review supplier proposal'),
      content: SizedBox(
        width: 600,
        child: Form(
          key: form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(_route(widget.row), style: label),
              Text(_person(widget.row), style: small),
              SelectableText(
                'Proposal ${widget.item["id"]}  ·  Revision ${widget.item["revision"]}',
                style: small,
              ),
              const Divider(height: 28),
              SelectableText(preview['name'], style: mono),
              Text(
                '${_replacementKind(preview["kind"])}  ·  ${preview["origin"]} → override',
                style: small,
              ),
              const SizedBox(height: 8),
              if (secret)
                Text(
                  preview['changed'] == true
                      ? 'Secret value changes. Both values stay hidden.'
                      : 'Secret value is unchanged. The override is explicit.',
                  style: label,
                )
              else
                SelectableText(
                  'Current    ${ordinary(preview["current"])}\nProposed   ${ordinary(preview["proposed"])}',
                  style: mono,
                ),
              if (!widget.ready) ...[
                const SizedBox(height: 16),
                const Text(
                  'Validation blocked this replacement. Review the schema and request a corrected proposal.',
                  style: TextStyle(color: Colors.red),
                ),
              ] else ...[
                for (final set in widget.impact)
                  affectedSet(set, widget.set, widget.environments),
                const SizedBox(height: 16),
                _changeNote((v) => message = v),
                const SizedBox(height: 12),
                const Text(
                  'Approval may publish immediately. Where additional approvals are required, publish from Changes once they are collected. Publication refreshes eligible shares under their existing policies.',
                  style: small,
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Close'),
        ),
        TextButton(
          onPressed: () =>
              Navigator.pop(context, (approve: false, message: '')),
          child: const Text('Reject'),
        ),
        if (widget.ready)
          FilledButton(
            onPressed: () {
              if (form.currentState!.validate())
                Navigator.pop(context, (approve: true, message: message));
            },
            child: const Text('Approve proposal'),
          ),
      ],
    );
  }
}
