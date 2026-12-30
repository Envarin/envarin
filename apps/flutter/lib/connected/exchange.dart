part of 'screen.dart';

String _terms(Json row) {
  final limit = accessCutoff(row);
  if (limit == null) return '';
  final time = DateTime.fromMillisecondsSinceEpoch(
    limit * 1000,
  ).toLocal().toString().substring(0, 16);
  if (row['state'] == 'invited' && row['access_days'] != null) {
    return 'Accept by $time  ·  ${row["access_days"]} days from acceptance, subject to membership limits';
  }
  return 'Access until $time${limit != row["expires"] ? "  ·  Limited by membership" : ""}';
}

extension _Exchange on _ConnectedState {
  Future<(int, int)?> chooseTerms(String target) => showDialog<(int, int)>(
    context: context,
    builder: (_) => _SetupFields<(int, int)>(
      title: 'Invitation and access duration',
      submit: 'Continue',
      invalid: 'Enter whole hours from 1 to 720 and days from 1 to 3650.',
      note:
          '$target\n\nAccess starts on acceptance and ends sooner if either membership expires. Revocation can stop future access at any time.',
      fields: const {
        'hours': ('Accept within (hours)', '24'),
        'days': ('Access after acceptance (days)', '30'),
      },
      buildResult: (v) {
        final h = int.parse(v['hours']!), d = int.parse(v['days']!);
        if (h < 1 || h > 720 || d < 1 || d > 3650)
          throw const FormatException();
        return (h, d);
      },
    ),
  );

  Future<void> importFile() async {
    final active = doc!, target = env;
    final docker = await showDialog<bool>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Choose import syntax'),
        children: [
          for (final raw in [false, true])
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, raw),
              child: ListTile(
                title: Text(raw ? 'Docker env file' : 'Literal .env'),
                subtitle: Text(
                  raw
                      ? 'Keep everything after =, including quotes and spaces.'
                      : 'Use NAME=value or quoted values. No interpolation or shell evaluation.',
                ),
              ),
            ),
        ],
      ),
    );
    if (docker == null || !mounted || session == null) return;
    final file = await openFile(confirmButtonText: 'Preview locally');
    if (file == null || !mounted || session == null || doc != active) return;
    final List<ImportRow> items;
    try {
      if (await file.length() > maxImportBytes)
        throw const ImportProblem('Choose a file up to 48 KiB.');
      final content = utf8.decode(await file.readAsBytes());
      if (!mounted || session == null || doc != active) return;
      items = previewImport(
        parseEnvironment(content, docker: docker),
        view!['entries'],
        references: (view!['import_conflicts'] as List? ?? [])
            .cast<String>()
            .toSet(),
      );
    } on ImportProblem catch (e) {
      problem = e.message;
      return;
    } on FormatException {
      problem = 'Choose a UTF-8 environment file.';
      return;
    }
    if (!mounted || session == null || doc != active) return;
    final selected = await showDialog<bool>(
      context: context,
      builder: (_) => ImportDialog(
        '${project!["name"]} / ${view!["title"]} / $scope  ·  Revision ${active["revision"]}',
        items,
      ),
    );
    if (selected != true || !mounted || session == null || doc != active)
      return;
    final PreparedUpdate plan;
    try {
      plan = await ws.prepareEdit(active, importChange(target, items));
    } on Failure catch (error) {
      if (error.status != 466) rethrow;
      problem =
          'Cannot prepare this import. Check references, classifications and the final encrypted set size (256 entries and 48 KiB before sealing).';
      return;
    }
    await confirmImpact(
      plan,
      'Import ${items.where((r) => r.selected).length} entries',
    );
  }

  Future<void> exportFile() async {
    final row = selectedInvite;
    final active = receivedGrant ?? doc!;
    final environment = row?['environment_id'] ?? env;
    final label = row == null ? '${project!["name"]} / $scope' : _route(row);
    final version = active['revision'];
    final format = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Export complete configuration'),
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 0, 24, 12),
            child: Text(
              '$label\n${view!["title"] ?? active["set_id"]}  ·  Revision $version',
            ),
          ),
          for (final option in fileFormats.entries)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, option.key),
              child: Text(option.value),
            ),
        ],
      ),
    );
    if (format == null || !mounted || session == null) return;
    if (!await confirm(
      context,
      'Save plaintext secrets?',
      '$label  ·  Revision $version  ·  ${fileFormats[format]}\n\nThe complete effective configuration includes secret names and values. Save to a private location outside source control. Revocation cannot recall copies. Envarin reports the export without file contents. Runtime remains unknown.',
      'Export plaintext',
    ))
      return;
    if (!mounted || session == null || (receivedGrant ?? doc) != active) return;
    final ext = switch (format) {
      'shell' => 'sh',
      'ansible' || 'json' => 'json',
      _ => 'env',
    };
    final writer = await outputFile.destination(
      'envarin-r$version-$format.$ext',
    );
    if (writer == null ||
        !mounted ||
        session == null ||
        (receivedGrant ?? doc) != active)
      return;
    final reported = await ws.exportConfiguration(
      selection: active,
      environment: environment,
      format: format,
      write: writer,
      recipient: row,
    );
    notice =
        '${outputFile.handoff}. ${reported ? "Export reported." : "Receipt failed. Check the local destination before retrying."} Runtime unknown.';
  }

  Future<void> compareEnvironments() async {
    final current = selectedInvite!, grant = receivedGrant!;
    final choices = await ws.comparisonTargets(current, grant);
    if (!mounted || session == null || receivedGrant != grant) return;
    if (choices.isEmpty) {
      notice =
          'No other complete, current share for this set on this device and relationship.';
      return;
    }
    final choice = await showDialog<(Json, Json)>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Compare with'),
        children: [
          for (final option in choices)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, option),
              child: ListTile(
                title: Text(_route(option.$1)),
                subtitle: Text(
                  '${_rights(option.$2["rights"])}\n${_terms(option.$1)}',
                ),
              ),
            ),
        ],
      ),
    );
    if (choice == null || !mounted || session == null) return;
    final other = choice.$1;
    String? code = ws.verifiedCode(other);
    if (code == null) {
      final record = await ws.evidence(other);
      if (!mounted || session == null) return;
      code = await showDialog<String>(
        context: context,
        builder: (_) => _Decision(other, record, 'open', null),
      );
      if (code == null) return;
    }
    if (!mounted || session == null || receivedGrant != grant) return;
    final result = await ws.compareShared(
      current,
      grant,
      other,
      choice.$2,
      expectedCode: code,
    );
    if (!mounted || session == null || receivedGrant != grant) return;
    await showDialog<void>(
      context: context,
      builder: (_) => SharedComparison(
        current,
        other,
        grant['revision'],
        (result['rows'] as List).cast<Json>(),
      ),
    );
  }

  List<Widget> sharedTools(Json grant) => [
    const SizedBox(height: 12),
    Wrap(
      spacing: 10,
      runSpacing: 8,
      children: [
        if (currentGrant(grant))
          action(
            LucideIcons.columns2,
            'Compare environments',
            () => run(compareEnvironments),
          ),
        if (exportableGrant(grant))
          action(LucideIcons.download, 'Export file', () => run(exportFile)),
      ],
    ),
    const SizedBox(height: 8),
    Text(
      !currentGrant(grant)
          ? 'Historical or awaiting review. Comparison and export unavailable.'
          : exportableGrant(grant)
          ? 'Runtime unknown. Export reports file handoff only.'
          : 'Export requires both read permissions and export on this share.',
      style: small,
    ),
    TextField(
      controller: search,
      onChanged: filterShared,
      decoration: const InputDecoration(
        prefixIcon: Icon(LucideIcons.search, size: 16),
        hintText: 'Search shared keys',
      ),
    ),
  ];
}

class ImportDialog extends StatefulWidget {
  final String target;
  final List<ImportRow> rows;
  const ImportDialog(this.target, this.rows, {super.key});
  @override
  State<ImportDialog> createState() => _ImportDialogState();
}

class _ImportDialogState extends State<ImportDialog> {
  @override
  Widget build(BuildContext context) {
    final count = widget.rows.where((r) => r.selected).length;
    return AlertDialog(
      title: const Text('Review import'),
      content: SizedBox(
        width: 660,
        height: 460,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(widget.target, style: label),
            const SizedBox(height: 10),
            const Text(
              'Preview stays on this device. Values are hidden. New keys default to secret. Select an existing key to replace its value in this scope. Unselected keys stay unchanged.',
              style: small,
            ),
            const SizedBox(height: 10),
            Expanded(
              child: ListView.builder(
                itemCount: widget.rows.length,
                itemBuilder: (_, i) {
                  final r = widget.rows[i];
                  return CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: r.selected,
                    onChanged: r.conflict
                        ? null
                        : (v) => setState(() => r.selected = v!),
                    title: Text(r.name, style: mono),
                    subtitle: Text(
                      [
                        if (r.conflict)
                          'Reference conflict · skipped'
                        else if (r.existing != null)
                          'Replace (${r.existing!["origin"]})'
                        else
                          'New',
                        if (r.value.isEmpty) 'Empty value',
                      ].join('  ·  '),
                    ),
                    secondary: r.conflict
                        ? null
                        : r.existing != null
                        ? Text(r.secret ? 'Secret' : 'Variable')
                        : DropdownButton<bool>(
                            value: r.secret,
                            items: const [
                              DropdownMenuItem(
                                value: true,
                                child: Text('Secret'),
                              ),
                              DropdownMenuItem(
                                value: false,
                                child: Text('Variable'),
                              ),
                            ],
                            onChanged: (v) => setState(() => r.secret = v!),
                          ),
                  );
                },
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
          onPressed: count == 0 ? null : () => Navigator.pop(context, true),
          child: Text('Review $count changes'),
        ),
      ],
    );
  }
}

class SharedComparison extends StatefulWidget {
  final Json left, right;
  final int revision;
  final List<Json> rows;
  const SharedComparison(
    this.left,
    this.right,
    this.revision,
    this.rows, {
    super.key,
  });
  @override
  State<SharedComparison> createState() => _SharedComparisonState();
}

class _SharedComparisonState extends State<SharedComparison> {
  String query = '';
  late final Timer timer;
  @override
  void initState() {
    super.initState();
    timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (endedAccess(widget.left) || endedAccess(widget.right))
        Navigator.pop(context);
    });
  }

  @override
  void dispose() {
    timer.cancel();
    super.dispose();
  }

  String cell(Json r, bool left) {
    final meta = r[left ? 'before' : 'after'];
    if (meta == null) return 'Unknown';
    final value = r[left ? 'left' : 'right'];
    return '${meta["origin"]}  ·  ${meta["kind"] == "secret"
        ? "Secret"
        : value == ""
        ? "Empty"
        : value}';
  }

  @override
  Widget build(BuildContext context) {
    final rows = widget.rows
        .where((r) => r['name'].toString().toLowerCase().contains(query))
        .toList();
    const statuses = {
      'changed': 'Value changed',
      'same': 'Same value',
      'source': 'Same value, different source',
      'type': 'Different type',
      'unknown': 'Unknown',
    };
    return AlertDialog(
      title: Text(
        '${widget.left["environment"]}  /  ${widget.right["environment"]}',
      ),
      content: SizedBox(
        width: 700,
        height: 440,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Revision ${widget.revision}  ·  Runtime unknown',
              style: label,
            ),
            const Text(
              'Unknown means one side may be missing, hidden or lack comparison access. Secret values stay hidden.',
              style: small,
            ),
            TextField(
              decoration: const InputDecoration(
                hintText: 'Search compared keys',
              ),
              onChanged: (v) => setState(() => query = v.trim().toLowerCase()),
            ),
            Expanded(
              child: rows.isEmpty
                  ? const Center(child: Text('No visible matches'))
                  : ListView.builder(
                      itemCount: rows.length,
                      itemBuilder: (_, i) {
                        final r = rows[i];
                        return ListTile(
                          contentPadding: EdgeInsets.zero,
                          title: Text(r['name'], style: mono),
                          subtitle: Text(
                            '${widget.left["environment"]}  ·  ${cell(r, true)}\n${widget.right["environment"]}  ·  ${cell(r, false)}',
                          ),
                          trailing: Text(
                            statuses[r['status']] ?? 'Unknown',
                            style: small,
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Close'),
        ),
      ],
    );
  }
}
