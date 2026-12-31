part of 'screen.dart';

extension _Supplier on _ConnectedState {
  Future<void> refreshSupplier() async {
    final prior = selectedInvite!, set = receivedGrant?['set_id'];
    final row = (await ws.accessList())
        .where((r) => r['id'] == prior['id'] && activeIncoming(r))
        .firstOrNull;
    if (!mounted || selectedInvite != prior || session == null) return;
    if (row == null) throw const Failure(409);
    await openSupplier(row, set: set);
  }

  Future<void> openSupplier(Json row, {String? set}) async {
    final client = ws;
    if (!activeIncoming(row)) throw const Failure(409);
    final grants = (await client.received(row))
        .where(
          (g) =>
              writableKinds(g).isNotEmpty ||
              (g['rights'] as String).split(',').contains('export'),
        )
        .toList();
    final history = await client.sentProposals(row);
    if (!mounted || session != client || endedAccess(row)) return;
    final selected = set == null
        ? (grants.length == 1 ? grants.single : null)
        : grants.where((g) => g['set_id'] == set).firstOrNull;
    Json? opened;
    List<Handoff> files = [];
    final readable = grants.where(
      (g) =>
          (selected == null || selected == g) &&
          currentGrant(g) &&
          readableShare(g),
    );
    if (readable.isNotEmpty) {
      final code = await verifyForRead(row);
      if (!mounted || session != client || endedAccess(row)) return;
      if (code != null) {
        for (final g in readable) {
          final data = await client.readShared(row, g, expectedCode: code);
          if (!mounted || session != client || endedAccess(row)) return;
          g['title'] = data['title'];
          if (g == selected) {
            // Keep only names and local identifiers needed for the picker.
            opened = {
              'title': data['title'],
              'entries': [
                for (final entry in data['entries'])
                  if (localEntryId(entry['id']) &&
                      entry['reference'] == null &&
                      entry['name'] is String)
                    {
                      'id': entry['id'],
                      'kind': entry['kind'],
                      'name': entry['name'],
                    },
              ],
            };
            if (confirmableGrant(g)) files = await client.handoffs(row, g);
          }
        }
      }
    }
    if (!mounted || session != client || endedAccess(row)) return;
    clear();
    trackShare(row);
    availableShares.addAll(grants);
    sent = history;
    receivedGrant = selected;
    handoffs = files;
    view = opened;
  }

  Future<void> chooseReplacement(Json row, Json grant, String kind) async {
    final options = (view?['entries'] as List? ?? [])
        .cast<Json>()
        .where((e) => e['kind'] == kind)
        .toList();
    Json? selected;
    if (options.isNotEmpty) {
      selected = await showDialog<Json>(
        context: context,
        builder: (ctx) => SimpleDialog(
          title: Text('Replace a ${_replacementKind(kind)}'),
          children: [
            for (final entry in options)
              SimpleDialogOption(
                onPressed: () => Navigator.pop(ctx, entry),
                child: Text(entry['name'], style: mono),
              ),
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, <String, dynamic>{}),
              child: const Text('Use an entry ID'),
            ),
          ],
        ),
      );
      if (selected == null || !mounted || receivedGrant != grant) return;
      if (selected.isEmpty) selected = null;
    }
    await propose(row, grant, kind, entry: selected);
  }

  Future<void> confirmFile(Json row, Json grant, Handoff file) async {
    final accepted = await confirm(
      context,
      'Confirm deployed revision?',
      '${_route(row)} / ${view!["title"]}  ·  Revision ${grant["revision"]}\n${fileFormats[file.format]}  ·  ${_historyDate(file.reported)}\nReceipt ${file.receipt}\n\nSign only if you deployed this exact export to this environment. This records your report. It does not check a running instance.',
      'I deployed this export',
    );
    if (!accepted ||
        !mounted ||
        receivedGrant != grant ||
        selectedInvite != row)
      return;
    await ws.confirmDeployment(row, grant, file);
    if (!mounted || receivedGrant != grant) return;
    notice =
        'Deployment of revision ${grant["revision"]} reported. Runtime unverified.';
    await refreshSupplier();
  }

  Widget _section(IconData icon, String title, String description) => Padding(
    padding: const EdgeInsets.only(top: 4, bottom: 4),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(icon, size: 19, color: blue),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                title,
                style: label.copyWith(
                  fontSize: 18,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 5),
        Text(description, style: small),
      ],
    ),
  );

  List<Widget> supplierPage() {
    final row = selectedInvite, g = receivedGrant;
    if (row == null) return sharedEnvironments(supplier: true);
    final items = sent.where((p) => g == null || p['set_id'] == g['set_id']);
    return [
      Wrap(
        spacing: 10,
        runSpacing: 8,
        children: [
          action(
            LucideIcons.arrowLeft,
            'Environments',
            () => run(() => load(PageId.supplier)),
          ),
          if (g != null && availableShares.length > 1)
            action(
              LucideIcons.layers,
              'All sets',
              () => run(() => openSupplier(row)),
            ),
          action(
            LucideIcons.refreshCw,
            'Refresh status',
            () => run(refreshSupplier),
          ),
        ],
      ),
      const SizedBox(height: 16),
      Heading(
        _route(row),
        [
          ws.membership!['name'],
          _terms(row),
        ].where((s) => s != '').join('  ·  '),
      ),
      if (g == null) ...[
        if (availableShares.isEmpty)
          const Text(
            'No proposal or export grants on this device.',
            style: small,
          ),
        for (final grant in availableShares)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: panel(
              ListTile(
                title: Text(grant['title'] ?? 'Shared set', style: label),
                subtitle: Text(
                  '${grant["set_id"]}  ·  Revision ${grant["revision"]}${currentGrant(grant) ? "" : "  ·  Waiting for current access"}',
                  style: small,
                ),
                trailing: const Icon(LucideIcons.chevronRight),
                onTap: () => run(() => openSupplier(row, set: grant['set_id'])),
              ),
            ),
          ),
      ] else ...[
        const SizedBox(height: 14),
        panel(
          Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${g["title"] ?? "Shared set"}  ·  Revision ${g["revision"]}',
                  style: label,
                ),
                SelectableText(g['set_id'], style: small),
                const SizedBox(height: 10),
                if (!currentGrant(g))
                  const Text(
                    'Waiting for current access. Ask the owner to refresh this grant before proposing or exporting.',
                    style: small,
                  )
                else ...[
                  if (!readableShare(g))
                    const Text(
                      'Write only. Ask the owner for the entry ID. Names and values stay hidden.',
                      style: small,
                    )
                  else if (view == null)
                    const Text(
                      'Refresh and verify the owner code to open this set.',
                      style: small,
                    ),
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      for (final kind in writableKinds(g))
                        action(
                          LucideIcons.gitPullRequest,
                          'Propose ${_replacementKind(kind)} change',
                          () => run(() => chooseReplacement(row, g, kind)),
                        ),
                      if (view != null && exportableGrant(g))
                        action(
                          LucideIcons.download,
                          'Download approved r${g["revision"]}',
                          () => run(exportFile),
                          primary: true,
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        if (view != null && exportableGrant(g)) ...[
          const SizedBox(height: 20),
          _section(
            LucideIcons.server,
            'Deployment reports',
            confirmableGrant(g)
                ? 'Up to 20 exports on this device under the current grant. Confirm only after deployment. Runtime remains unverified.'
                : 'You can export this revision. The owner has not granted deployment confirmation.',
          ),
          if (confirmableGrant(g) && handoffs.isEmpty)
            const Text(
              'Download the approved revision to get an export receipt.',
              style: small,
            ),
          for (final file in handoffs)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: panel(
                Padding(
                  padding: const EdgeInsets.all(16),
                  child: Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 12,
                    runSpacing: 8,
                    children: [
                      Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'r${g["revision"]}  ·  ${fileFormats[file.format]}',
                            style: label,
                          ),
                          Text(
                            'Exported ${_historyDate(file.reported)}  ·  ${file.receipt.substring(0, 8)}',
                            style: small,
                          ),
                        ],
                      ),
                      if (file.confirmed case final at?)
                        Text(
                          'Reported deployed  ·  ${_historyDate(at)}',
                          style: label,
                        )
                      else
                        action(
                          LucideIcons.check,
                          'Confirm deployment',
                          () => run(() => confirmFile(row, g, file)),
                        ),
                    ],
                  ),
                ),
              ),
            ),
        ],
      ],
      const SizedBox(height: 20),
      _section(
        LucideIcons.gitPullRequest,
        'Change proposals',
        'Only published changes can appear in an approved export. Refresh after an owner decision.',
      ),
      if (items.isEmpty)
        const Text('No proposals sent for this selection.', style: small),
      for (final item in items) SupplierProposal(item, showSet: g == null),
    ];
  }
}

class SupplierProposal extends StatelessWidget {
  final Json item;
  final bool showSet;
  const SupplierProposal(this.item, {super.key, this.showSet = false});

  @override
  Widget build(BuildContext context) {
    final required = item['required'],
        internal = item['internal_required'] ?? 0;
    final reviewing = item['status'] == 'review' && required is int;
    final approved = item['approved'] ?? 0,
        inside = item['internal_approved'] ?? 0;
    final status = switch (item['status']) {
      'applied' when item['published_revision'] != null =>
        'Published r${item["published_revision"]}',
      'review' when reviewing && approved >= required && inside >= internal =>
        'Votes received · Awaiting publication',
      'review' when reviewing => 'Awaiting approvals',
      'pending' when item['review_state'] == 'rejected' =>
        'Review rejected · Back with owner',
      _ => _proposalStatus[item['status']] ?? 'Unknown',
    };
    final created = DateTime.tryParse(item['created'] ?? '');
    return Padding(
      padding: const EdgeInsets.only(top: 10),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                spacing: 12,
                runSpacing: 6,
                children: [
                  Text(
                    '${item["kind"] == "secret" ? "Secret" : "Variable"}  ·  From r${item["revision"]}',
                    style: label,
                  ),
                  Text(status, style: label.copyWith(color: blue)),
                ],
              ),
              if (reviewing)
                Text(
                  'This environment  ·  $approved/$required approvals${internal > 0 ? "  ·  $inside/$internal internal" : ""}',
                  style: small,
                ),
              Text(
                '${item["id"].substring(0, 8)}${created == null ? "" : "  ·  Sent ${_historyDate(created)}"}${item["published"] == null ? "" : "  ·  Published ${_historyDate(DateTime.fromMillisecondsSinceEpoch(item["published"] * 1000, isUtc: true))}"}',
                style: small,
              ),
              if (showSet)
                SelectableText('Set ${item["set_id"]}', style: small),
            ],
          ),
        ),
      ),
    );
  }
}
