part of 'screen.dart';

extension _Schemas on _ConnectedState {
  List<Widget> schemasPage() {
    final report = schema;
    final active = schemaVersion == doc?['revision'];
    return [
      Heading(
        project!['name'],
        report == null
            ? 'Select a set and a deployment environment to check its effective configuration.'
            : '${report["title"]}  ·  $scope  ·  Revision $schemaVersion${active ? "" : " (historical)"}',
      ),
      const SizedBox(height: 16),
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (report != null && sets.isNotEmpty)
            chooser('Set', doc?['set'], [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
          chooser('Environment', env, [
            if (env == 'base') ('base', 'Choose environment'),
            for (final e in envs) (e['id'] as String, e['name'] as String),
          ], (v) => run(() => loadConfig(environment: v))),
          if (report != null)
            chooser('Revision', '$schemaVersion', [
              for (int i = doc!['revision']; i >= 1; i--)
                (
                  '$i',
                  'Revision $i${i == doc!["revision"] ? " · Active" : ""}',
                ),
            ], (v) => run(() => checkRevision(int.parse(v)))),
          if (report != null && active)
            action(LucideIcons.refreshCw, 'Recheck', () => run(refresh)),
          action(
            LucideIcons.slidersHorizontal,
            'Configuration',
            () => run(() => load(PageId.config)),
          ),
        ],
      ),
      const SizedBox(height: 18),
      if (report != null) ...[
        if (!active) ...[
          const Text(
            'Historical check using the rules and inputs stored at this revision. Return to the active revision to edit.',
            style: label,
          ),
          const SizedBox(height: 12),
        ],
        LayoutBuilder(
          builder: (_, c) {
            final results = ReadinessPanel(
              key: ValueKey(report),
              report: report,
            );
            final layers = SchemaLayers(
              report: report,
              scope: scope,
              onEdit: active
                  ? (layer, remove) => run(() => editSchema(layer, remove))
                  : null,
            );
            if (c.maxWidth < 840)
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [layers, const SizedBox(height: 16), results],
              );
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 5, child: layers),
                const SizedBox(width: 16),
                Expanded(flex: 7, child: results),
              ],
            );
          },
        ),
        const SizedBox(height: 16),
        const Text(
          'Checked locally against the selected revision, including inherited entries, references and defaults. Deployment approval and runtime verification are separate.',
          style: small,
        ),
      ],
    ];
  }

  Future<void> checkRevision(int version) async {
    final head = doc!;
    final history = revisions ?? await ws.history(head);
    if (!mounted || session == null || head != doc) return;
    final report = await ws.historicalSchema(history, version, env);
    if (!mounted || session == null || head != doc) return;
    revisions = history;
    schemaVersion = version;
    schema = report;
  }

  Future<void> editSchema(String layer, bool remove) async {
    final head = doc!;
    if (schemaVersion != head['revision']) throw const Failure(409);
    final client = ws;
    final names = environmentNames;
    final selected = env;
    final result = await showDialog<SchemaSubmission>(
      context: context,
      barrierDismissible: false,
      builder: (_) => SchemaEditor(
        layer: layer,
        remove: remove,
        active: schema!,
        environment: selected,
        environments: names,
        inspect: client.inspectSchemaPlan,
        prepare: (contract) => client.prepareSchema(
          head,
          selected,
          layer,
          contract,
          envs.map((e) => e['id'] as String),
        ),
      ),
    );
    if (result == null || !mounted || session != client || doc != head) return;
    if (result.failure != null) throw result.failure!;
    await afterConfigUpdate(
      await client.submitPrepared(result.plan!.update, result.message),
    );
  }
}

class SchemaLayers extends StatelessWidget {
  final Json report;
  final String scope;
  final void Function(String, bool)? onEdit;
  const SchemaLayers({
    super.key,
    required this.report,
    required this.scope,
    this.onEdit,
  });
  @override
  Widget build(BuildContext context) {
    final contracts = report['contracts'] as Json;
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Schema layers',
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 7),
            Text(
              report['application'] ?? 'No application schema installed',
              style: mono,
            ),
            for (final layer in schemaLayers.keys) ...[
              const Divider(height: 28),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    schemaLayers[layer]!,
                    style: label.copyWith(fontSize: 15),
                  ),
                  if (contracts[layer] != null)
                    pill(
                      'Revision ${report["layers"][layer]}',
                      blue,
                      const Color(0xffedf3ff),
                    )
                  else
                    const Text('Optional', style: small),
                ],
              ),
              const SizedBox(height: 6),
              Text(switch (layer) {
                'repository' =>
                  'Technical requirements from the application repository.',
                'project' =>
                  'Additional constraints for this set in every environment.',
                _ => 'Additional constraints for $scope only.',
              }, style: small),
              if (layer == 'environment') ...[
                const SizedBox(height: 6),
                Text(
                  report['strict']
                      ? 'Strict · Invalid saves blocked'
                      : 'Invalid values block deployment',
                  style: label,
                ),
              ],
              if (onEdit != null) ...[
                const SizedBox(height: 10),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    action(
                      layer == 'repository'
                          ? LucideIcons.fileUp
                          : LucideIcons.slidersHorizontal,
                      layer == 'repository'
                          ? (contracts[layer] == null
                                ? 'Import schema'
                                : 'Replace schema')
                          : (contracts[layer] == null
                                ? 'Add constraints'
                                : 'Edit constraints'),
                      () => onEdit!(layer, false),
                    ),
                    if (contracts[layer] != null)
                      tool(
                        LucideIcons.trash2,
                        'Remove ${schemaLayers[layer]} layer',
                        () => onEdit!(layer, true),
                      ),
                  ],
                ),
              ],
            ],
          ],
        ),
      ),
    );
  }
}
