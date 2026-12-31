part of 'screen.dart';

extension _ValueInvestigation on _ConnectedState {
  Future<void> inspectValue(Json row) async {
    final invite = selectedInvite!, grant = receivedGrant!, client = ws;
    final result = await client.valueHistory(invite, grant, row);
    if (!mounted ||
        session != client ||
        selectedInvite != invite ||
        receivedGrant != grant ||
        endedAccess(invite))
      return;
    await showDialog<void>(
      context: context,
      builder: (_) => ValueHistoryDialog(
        name: row['name'],
        scope: [
          _route(invite),
          view?['title'],
        ].whereType<String>().join('  /  '),
        secret: row['kind'] == 'secret',
        history: result,
      ),
    );
  }
}

class ValueHistoryDialog extends StatefulWidget {
  final String name, scope;
  final bool secret;
  final ValueHistory history;
  const ValueHistoryDialog({
    super.key,
    required this.name,
    required this.scope,
    required this.secret,
    required this.history,
  });
  @override
  State<ValueHistoryDialog> createState() => _ValueHistoryState();
}

String _historyDate(DateTime at) =>
    '${at.toUtc().toIso8601String().substring(0, 19).replaceFirst("T", " ")} UTC';

class _ValueHistoryState extends State<ValueHistoryDialog> {
  bool showAll = false;

  @override
  Widget build(BuildContext context) {
    final revisions = widget.history.revisions;
    final updates = revisions.where((r) => r.event == ValueEvent.changed);
    final latest = updates.firstOrNull;
    final base = revisions.last;
    final unchanged = revisions.length - updates.length - 1;
    return Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      child: SizedBox(
        width: 710,
        height: 660,
        child: Column(
          children: [
            Container(
              color: navy,
              padding: const EdgeInsets.fromLTRB(20, 14, 12, 14),
              child: Row(
                children: [
                  const Icon(LucideIcons.history, color: steel, size: 20),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Value history',
                          style: label.copyWith(color: steel),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          widget.name,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: mono.copyWith(
                            color: Colors.white,
                            fontSize: 17,
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: 'Close',
                    onPressed: () => Navigator.pop(context),
                    icon: const Icon(LucideIcons.x, color: Colors.white),
                  ),
                ],
              ),
            ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.all(18),
                children: [
                  Text(widget.scope, style: label),
                  const SizedBox(height: 12),
                  Container(
                    decoration: BoxDecoration(
                      color: sky,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          latest != null
                              ? 'Last changed in revision ${latest.revision}'
                              : revisions.length == 1
                              ? 'First observation'
                              : 'No change in this window',
                          style: const TextStyle(
                            fontWeight: FontWeight.w700,
                            fontSize: 17,
                            color: ink,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          latest == null
                              ? 'History starts at revision ${base.revision}. Earlier changes are unknown.'
                              : '${_historyDate(latest.published)}  ·  ${latest.exported == null ? "No export reported for that revision" : "Export reported for that revision"}',
                          style: label.copyWith(color: muted),
                        ),
                        if (widget.secret)
                          const Padding(
                            padding: EdgeInsets.only(top: 6),
                            child: Text(
                              'Secret values stay hidden.',
                              style: small,
                            ),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        '${updates.length} value ${updates.length == 1 ? "change" : "changes"}  ·  ${revisions.length} ${revisions.length == 1 ? "revision" : "revisions"}',
                        style: label,
                      ),
                      if (unchanged > 0)
                        TextButton(
                          onPressed: () => setState(() => showAll = !showAll),
                          child: Text(
                            showAll
                                ? 'Hide unchanged revisions'
                                : 'Show unchanged ($unchanged)',
                          ),
                        ),
                    ],
                  ),
                  const Text(
                    'Publication times, names and exports are server records. An export only reports a file handoff for that revision.',
                    style: small,
                  ),
                  const SizedBox(height: 12),
                  for (final r in revisions)
                    if (showAll || r.event != ValueEvent.unchanged)
                      _PublicationCard(r),
                  const Text(
                    'Up to 32 consecutive shared revisions. The starting value may predate this window. A replacement grant or gap starts a new window.',
                    style: small,
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _PublicationCard extends StatelessWidget {
  final ValuePublication publication;
  const _PublicationCard(this.publication);
  @override
  Widget build(BuildContext context) {
    final r = publication;
    final changed = r.event == ValueEvent.changed;
    final caption = switch (r.event) {
      ValueEvent.baseline => 'Starting point',
      ValueEvent.changed => 'Value changed',
      ValueEvent.unchanged => 'Value unchanged',
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: 12,
                runSpacing: 6,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  pill(
                    'Revision ${r.revision}  ·  $caption',
                    changed ? blue : ink,
                    changed ? const Color(0xffedf2ff) : sky,
                  ),
                  Text(_historyDate(r.published), style: small),
                ],
              ),
              const SizedBox(height: 10),
              Text('Published by ${r.publisher}', style: label),
              const SizedBox(height: 4),
              Text(
                r.approvers.isNotEmpty
                    ? 'Approved by ${r.approvers.join(", ")}  ·  ${r.requiredApprovals} required'
                    : r.requiredApprovals == 0
                    ? 'Commit message required'
                    : 'No separate approval recorded for this environment',
                style: small,
              ),
              const Divider(height: 18),
              Row(
                children: [
                  Icon(
                    LucideIcons.download,
                    size: 15,
                    color: r.exported == null ? muted : blue,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      r.exported == null
                          ? 'No export reported'
                          : 'Last export  ·  ${fileFormats[r.format]}  ·  ${_historyDate(r.exported!)}',
                      style: label.copyWith(
                        color: r.exported == null ? muted : blue,
                      ),
                    ),
                  ),
                ],
              ),
              if (r.confirmed case final at?)
                Text(
                  'Supplier reported deployment  ·  ${_historyDate(at)}  ·  Runtime unverified',
                  style: small,
                ),
            ],
          ),
        ),
      ),
    );
  }
}
