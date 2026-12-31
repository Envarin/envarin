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
    if (!mounted || session == null || (receivedGrant ?? doc) != active) return;
    activity = null;
    // Keep the handoff outcome even if the subsequent metadata refresh fails.
    notice =
        '${outputFile.handoff}. ${reported ? "Export reported." : "Receipt failed. Check the local destination before retrying."} Runtime unknown.';
    if (!reported) return;
    if (page == PageId.supplier) {
      if (confirmableGrant(active)) {
        final files = await ws.handoffs(row!, active);
        if (mounted && receivedGrant == active) handoffs = files;
      }
      return;
    }
    final recent = await ws.activityFor(active, environment, recipient: row);
    if (!mounted || session == null || (receivedGrant ?? doc) != active) return;
    activity = recent;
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
    final code = await verifyForRead(other);
    if (code == null || !mounted || session == null || receivedGrant != grant)
      return;
    final result = await ws.compareShared(
      current,
      grant,
      other,
      choice.$2,
      expectedCode: code,
    );
    if (!mounted || session == null || receivedGrant != grant) return;
    final recent = await Future.wait([
      ws.activityFor(grant, current['environment_id'], recipient: current),
      ws.activityFor(choice.$2, other['environment_id'], recipient: other),
    ]);
    if (!mounted || session == null || receivedGrant != grant) return;
    if (endedAccess(current) || endedAccess(other)) throw const Failure(409);
    activity = recent.first;
    await showDialog<void>(
      context: context,
      builder: (_) => SharedComparison(
        current,
        other,
        grant['revision'],
        (result['rows'] as List).cast<Json>(),
        title: view!['title'],
        initialQuery: search.text,
        leftActivity: recent.first,
        rightActivity: recent.last,
        leftRestricted: !sharesActivity(grant),
        rightRestricted: !sharesActivity(choice.$2),
      ),
    );
  }

  List<Widget> sharedTools(Json grant) {
    final field = TextField(
      autocorrect: false,
      enableSuggestions: false,
      controller: search,
      onChanged: filterShared,
      decoration: InputDecoration(
        prefixIcon: const Icon(LucideIcons.search, size: 16),
        hintText: 'Search shared keys',
        suffixIcon: query.isEmpty
            ? null
            : IconButton(
                tooltip: 'Clear search',
                onPressed: () {
                  search.clear();
                  filterShared('');
                },
                icon: const Icon(LucideIcons.x, size: 16),
              ),
      ),
    );
    final buttons = Wrap(
      spacing: 10,
      runSpacing: 8,
      children: [
        action(
          LucideIcons.columns2,
          'Compare environments',
          () => run(compareEnvironments),
          primary: true,
        ),
        if (exportableGrant(grant))
          action(LucideIcons.download, 'Export file', () => run(exportFile)),
      ],
    );
    if (!currentGrant(grant))
      return [
        const Text(
          'Historical or awaiting review. Comparison and export unavailable.',
          style: small,
        ),
        const SizedBox(height: 12),
        field,
      ];
    return [
      deliveryPanel(),
      const SizedBox(height: 16),
      LayoutBuilder(
        builder: (_, box) => box.maxWidth < 640
            ? Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [field, const SizedBox(height: 10), buttons],
              )
            : Row(
                children: [
                  Expanded(child: field),
                  const SizedBox(width: 12),
                  buttons,
                ],
              ),
      ),
    ];
  }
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
  final String? title;
  final String initialQuery;
  final DeliveryActivity? leftActivity, rightActivity;
  final bool leftRestricted, rightRestricted;
  const SharedComparison(
    this.left,
    this.right,
    this.revision,
    this.rows, {
    this.title,
    this.initialQuery = '',
    this.leftActivity,
    this.rightActivity,
    this.leftRestricted = true,
    this.rightRestricted = true,
    super.key,
  });
  @override
  State<SharedComparison> createState() => _SharedComparisonState();
}

class _SharedComparisonState extends State<SharedComparison> {
  late String query = widget.initialQuery.trim().toLowerCase();
  late final input = TextEditingController(text: widget.initialQuery);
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
    input.dispose();
    timer.cancel();
    super.dispose();
  }

  String filter = 'All';

  static const statuses = {
    'changed': 'Value changed',
    'type': 'Different type',
    'source': 'Source changed',
    'unknown': 'Unknown',
    'same': 'Same value',
  };

  String group(Json row) => switch (row['status']) {
    'changed' || 'source' || 'type' => 'Differences',
    'same' => 'Same',
    _ => 'Unknown',
  };

  Widget side(Json env, DeliveryActivity? activity, bool restricted) {
    final exported = activity?.events['export'];
    final supplier = activity?.events['supplier'];
    final report = activity?.events['environment'];
    final older = exported != null && exported.revision < widget.revision;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: sky,
        borderRadius: BorderRadius.circular(9),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(env['environment'], style: label.copyWith(color: blue)),
          const SizedBox(height: 4),
          Text(
            exported == null
                ? 'Exported  ·  ${restricted && activity == null
                      ? "Not shared"
                      : activity == null
                      ? "Unavailable"
                      : "None reported"}'
                : 'Exported  ·  r${exported.revision}${older ? " (earlier)" : ""}  ·  ${_stamp(exported)}',
            style: small.copyWith(color: older ? const Color(0xff95510a) : ink),
          ),
          Text(
            supplier != null
                ? 'Deployed  ·  Supplier reported r${supplier.revision}${supplier.revision < widget.revision ? " (earlier)" : ""}  ·  Runtime unverified'
                : report == null
                ? 'Deployed  ·  Unknown'
                : 'Deployed  ·  Unknown  ·  r${report.revision} check unverified',
            style: small.copyWith(color: ink),
          ),
        ],
      ),
    );
  }

  Widget cell(Json r, bool left, bool compact) {
    final meta = r[left ? 'before' : 'after'];
    final env = (left ? widget.left : widget.right)['environment'];
    final value = r[left ? 'left' : 'right'];
    final masked = meta?['kind'] != 'config' || r['status'] == 'type';
    final display = meta == null
        ? 'Unknown'
        : masked
        ? (meta['kind'] == 'secret' ? 'Secret hidden' : 'Value hidden')
        : value == ''
        ? 'Empty'
        : value ?? 'Unknown';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          compact ? '$env  ·  $display' : display,
          style: masked ? label.copyWith(color: muted) : mono,
        ),
        if (meta != null) Text(meta['origin'] ?? '', style: small),
      ],
    );
  }

  Widget difference(Json row, bool compact) {
    final color = group(row) == 'Differences' ? blue : muted;
    final key = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(row['name'], style: mono.copyWith(fontWeight: FontWeight.w600)),
        Text(
          statuses[row['status']] ?? 'Unknown',
          style: small.copyWith(color: color, fontWeight: FontWeight.w600),
        ),
      ],
    );
    return Container(
      decoration: const BoxDecoration(
        border: Border(bottom: BorderSide(color: line)),
      ),
      padding: const EdgeInsets.symmetric(vertical: 11),
      child: compact
          ? Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                key,
                const SizedBox(height: 6),
                cell(row, true, true),
                cell(row, false, true),
              ],
            )
          : Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: key),
                const SizedBox(width: 12),
                Expanded(child: cell(row, true, false)),
                const SizedBox(width: 12),
                Expanded(child: cell(row, false, false)),
              ],
            ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final rows = widget.rows
        .where((r) => r['name'].toString().toLowerCase().contains(query))
        .toList();
    final counts = {
      'All': rows.length,
      'Differences': 0,
      'Unknown': 0,
      'Same': 0,
    };
    for (final r in rows) {
      counts[group(r)] = counts[group(r)]! + 1;
    }
    final visible = [
      for (final category in counts.keys.skip(1))
        if (filter == 'All' || filter == category)
          ...rows.where((r) => group(r) == category),
    ];
    final left = side(widget.left, widget.leftActivity, widget.leftRestricted),
        right = side(
          widget.right,
          widget.rightActivity,
          widget.rightRestricted,
        );
    return Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 18),
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      child: SizedBox(
        width: 850,
        height: 650,
        child: LayoutBuilder(
          builder: (_, box) {
            final compact = box.maxWidth < 610;
            return Column(
              children: [
                Container(
                  color: navy,
                  padding: const EdgeInsets.fromLTRB(20, 14, 12, 14),
                  child: Row(
                    children: [
                      const Icon(LucideIcons.columns2, color: steel, size: 20),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              [
                                widget.left['project'],
                                widget.title ?? 'Compare environments',
                              ].whereType<String>().join('  /  '),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                color: Colors.white,
                                fontSize: 18,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            Text(
                              'Approved  ·  Revision ${widget.revision}',
                              style: small.copyWith(color: steel),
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
                      if (compact) ...[
                        left,
                        const SizedBox(height: 8),
                        right,
                      ] else
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Expanded(child: left),
                            const SizedBox(width: 12),
                            Expanded(child: right),
                          ],
                        ),
                      const SizedBox(height: 10),
                      const Text(
                        'Comparing approved values only. Exports do not confirm what is running. Secret values stay hidden.',
                        style: small,
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: input,
                        autocorrect: false,
                        enableSuggestions: false,
                        decoration: InputDecoration(
                          prefixIcon: const Icon(LucideIcons.search, size: 16),
                          suffixIcon: query.isEmpty
                              ? null
                              : IconButton(
                                  tooltip: 'Clear search',
                                  icon: const Icon(LucideIcons.x, size: 16),
                                  onPressed: () {
                                    input.clear();
                                    setState(() => query = '');
                                  },
                                ),
                          hintText: 'Search compared keys',
                        ),
                        onChanged: (v) =>
                            setState(() => query = v.trim().toLowerCase()),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: [
                          for (final entry in counts.entries)
                            ChoiceChip(
                              label: Text(
                                '${entry.key}  ${entry.value}',
                                style: label.copyWith(
                                  color: filter == entry.key
                                      ? Colors.white
                                      : ink,
                                ),
                              ),
                              selected: filter == entry.key,
                              selectedColor: blue,
                              showCheckmark: false,
                              onSelected: (_) =>
                                  setState(() => filter = entry.key),
                            ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      if (!compact)
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            const Expanded(child: Text('Key', style: label)),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                widget.left['environment'],
                                style: label,
                              ),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                widget.right['environment'],
                                style: label,
                              ),
                            ),
                          ],
                        ),
                      const Divider(height: 14),
                      if (visible.isEmpty)
                        const Padding(
                          padding: EdgeInsets.all(16),
                          child: Text('No visible matches'),
                        ),
                      for (final r in visible) difference(r, compact),
                      if (counts['Unknown']! > 0)
                        const Padding(
                          padding: EdgeInsets.only(top: 10),
                          child: Text(
                            'Unknown means one side may be missing, hidden or lack comparison access.',
                            style: small,
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}
