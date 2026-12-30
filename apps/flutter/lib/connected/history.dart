part of 'screen.dart';

extension _History on _ConnectedState {
  Future<void> loadHistory(Json head) async {
    final history = await ws.history(head);
    if (!mounted || session == null || doc != head) return;
    revisions = history;
    final active = history.active;
    final left = (
      revision: active > history.firstReadable ? active - 1 : active,
      environment: active > history.firstReadable ? env : 'base',
    );
    final right = (
      revision: active,
      environment:
          active == history.firstReadable && env == 'base' && envs.isNotEmpty
          ? envs.first['id'] as String
          : env,
    );
    await compare(left, right);
  }

  Future<void> compare(RevisionSide left, RevisionSide right) async {
    final history = revisions!;
    leftSide = left;
    rightSide = right;
    comparison = null;
    final result = await ws.compareRevisions(history, left, right);
    if (!mounted || session == null || history != revisions) return;
    comparison = result;
  }

  Map<String, String> get environmentNames => {
    'base': 'Base',
    for (final e in envs) e['id']: e['name'],
  };

  Widget sideSelector(bool before) {
    final side = before ? leftSide! : rightSide!;
    final name = before ? 'From' : 'To';
    void select(RevisionSide next) => run(
      () => before ? compare(next, rightSide!) : compare(leftSide!, next),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(name, style: small),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            chooser(
              '$name revision',
              side.revision.toString(),
              [
                for (final row in revisions!.entries)
                  if (row['revision'] >= revisions!.firstReadable)
                    (
                      row['revision'].toString(),
                      'Revision ${row["revision"]}${row["revision"] == revisions!.active ? " · Active" : ""}',
                    ),
              ],
              (v) => select((
                revision: int.parse(v),
                environment: side.environment,
              )),
            ),
            chooser('$name environment', side.environment, [
              for (final e in environmentNames.entries) (e.key, e.value),
            ], (v) => select((revision: side.revision, environment: v))),
          ],
        ),
      ],
    );
  }

  List<Widget> historyPage() {
    final history = revisions;
    return [
      Heading(
        project!['name'],
        doc == null
            ? 'Select a set in Configuration first.'
            : '${view!["title"]}  ·  Revision ${doc!["revision"]} active',
      ),
      if (sets.isNotEmpty) ...[
        const SizedBox(height: 16),
        chooser('Set', doc?['set'], [
          for (final s in sets)
            (s['id'] as String, '${s["title"]}  ·  ${s["id"].substring(0, 8)}'),
        ], (v) => run(() => loadConfig(set: v))),
      ],
      if (history != null) ...[
        const SizedBox(height: 22),
        const Text(
          'Compare configurations',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 14),
        panel(
          Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Wrap(
                  spacing: 14,
                  runSpacing: 12,
                  crossAxisAlignment: WrapCrossAlignment.end,
                  children: [
                    sideSelector(true),
                    IconButton(
                      tooltip: 'Swap sides',
                      onPressed: () =>
                          run(() => compare(rightSide!, leftSide!)),
                      icon: const Icon(
                        LucideIcons.arrowRightLeft,
                        color: blue,
                        size: 18,
                      ),
                    ),
                    sideSelector(false),
                  ],
                ),
                if (comparison != null) ...[
                  const Divider(height: 30),
                  ComparisonView(
                    result: comparison!,
                    showMetadata: leftSide!.revision != rightSide!.revision,
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 26),
        const Text(
          'Revision history',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 6),
        const Text(
          'Compare an earlier revision with the active one or inspect a rollback. Opening a revision checks its signed links back from the active revision.',
          style: small,
        ),
        const SizedBox(height: 12),
        for (final row in history.entries.take(historyLimit))
          revisionRow(history, row),
        if (historyLimit < history.active)
          TextButton(
            onPressed: showOlderRevisions,
            child: const Text('Show earlier revisions'),
          ),
      ],
    ];
  }

  Widget revisionRow(RevisionHistory history, Json row) {
    final version = row['revision'] as int;
    final current = version == history.active;
    final verified = version >= history.verifiedThrough;
    final reason = (row['source'] as String).split(':').first;
    final description = version == 1
        ? 'Created'
        : switch (reason) {
            'resolve' => 'Reference update',
            'edit' => 'Owner update',
            'recovery' => 'Owner device replaced',
            _ => 'Accepted proposal',
          };
    void compareTo(int to) => run(
      () => compare(
        (revision: version, environment: rightSide!.environment),
        (revision: to, environment: rightSide!.environment),
      ),
    );
    final created = DateTime.tryParse(row['created']);
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: panel(
        Padding(
          padding: const EdgeInsets.all(17),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Wrap(
                spacing: 10,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    'Revision $version',
                    style: label.copyWith(fontSize: 15),
                  ),
                  if (current) pill('Active', blue, const Color(0xffedf3ff)),
                  if (verified)
                    pill(
                      'Verified',
                      green,
                      const Color(0xffe6f5f0),
                      icon: LucideIcons.shieldCheck,
                    ),
                  Text(description, style: small),
                  if (created != null)
                    Text(
                      created.toLocal().toString().split('.').first,
                      style: small,
                    ),
                ],
              ),
              const SizedBox(height: 10),
              SelectableText(
                row['digest'],
                style: mono.copyWith(fontSize: 11, color: muted),
              ),
              if (version < history.firstReadable)
                const Text(
                  'Earlier device required • metadata only',
                  style: small,
                )
              else if (!current ||
                  row['change_id'] != null ||
                  version > history.firstReadable) ...[
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    if (!current)
                      action(
                        LucideIcons.arrowRightLeft,
                        'Compare to active',
                        () => compareTo(history.active),
                      ),
                    if (current && version > history.firstReadable)
                      action(
                        LucideIcons.arrowRightLeft,
                        'Compare to previous',
                        () => run(
                          () => compare(
                            (
                              revision: version - 1,
                              environment: rightSide!.environment,
                            ),
                            (
                              revision: version,
                              environment: rightSide!.environment,
                            ),
                          ),
                        ),
                      ),
                    if (row['change_id'] != null)
                      action(
                        LucideIcons.fileText,
                        'Change details',
                        () => run(
                          () => openChange({
                            'id': row['change_id'],
                            'target': row['target'],
                            'revision': '$version',
                          }),
                        ),
                      ),
                    if (!current)
                      action(
                        LucideIcons.history,
                        'Preview rollback',
                        () => run(() => previewRollback(history, version)),
                      ),
                  ],
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Future<void> previewRollback(RevisionHistory history, int version) async {
    final plan = await ws.prepareRollback(history, version);
    if (!mounted || session == null || history != revisions) return;
    final message = await showDialog<String>(
      context: context,
      builder: (_) => RollbackDialog(
        source: version,
        active: history.active,
        target: history.set,
        impact: plan.impact,
        environments: environmentNames,
      ),
    );
    if (message == null || !mounted || session == null || history != revisions)
      return;
    final result = await ws.submitRollback(plan, message);
    if (!mounted || session == null) return;
    if (result['status'] == 'pending') {
      notice =
          'Rollback submitted for approval. Revision ${history.active} is still active. Open Changes to track and publish it.';
    } else {
      notice =
          'Rollback published as revision ${result["revision"]}. All earlier revisions remain in history.';
      final delivery = result['distribution'];
      if (delivery != null) {
        notice =
            '$notice  ${delivery["refreshed"]} shares refreshed. ${delivery["review"]} need review. ${delivery["failed"]} deliveries failed.';
      }
    }
    await loadConfig(set: history.set, environment: rightSide!.environment);
  }
}
