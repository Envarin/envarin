part of 'screen.dart';

extension _References on _ConnectedState {
  List<Widget> referencesPage() {
    final g = graph;
    return [
      Heading(
        project!['name'],
        g == null
            ? 'Choose a set and an environment to manage its sources.'
            : '${g.title(g.target)}  ·  Revision ${g.revision(g.target)}  ·  $scope',
      ),
      const SizedBox(height: 16),
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (sets.isNotEmpty)
            chooser('Set', doc?['set'], [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
          action(LucideIcons.plus, 'New set', () => run(() => create('set'))),
          chooser('Environment', env, [
            if (env == 'base') ('base', 'Choose environment'),
            for (final e in envs) (e['id'] as String, e['name'] as String),
          ], (v) => run(() => loadConfig(environment: v))),
          action(
            LucideIcons.plus,
            'New environment',
            () => run(() => create('environment')),
          ),
          if (g != null)
            action(
              LucideIcons.slidersHorizontal,
              'Default · ${referenceModes[g.defaultMode]}',
              () => run(() => changeMode(g)),
            ),
        ],
      ),
      const SizedBox(height: 20),
      if (g != null) ...[
        DependencyGraph(
          nodes: g.nodes,
          selected: g.target,
          onSelect: (id) => run(() => loadConfig(set: id)),
        ),
        const SizedBox(height: 24),
        Text(
          'Sources for ${g.title(g.target)}',
          style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        if (g.sources.isEmpty)
          const Text(
            'Create another set to add a source. This set and its downstream consumers cannot be selected.',
            style: small,
          )
        else if (g.links(g.target).isEmpty)
          const Text(
            'Use Add reference to import a shared set or a single entry.',
            style: small,
          ),
        for (final link in g.links(g.target)) ...[
          const SizedBox(height: 10),
          sourceCard(g, link),
        ],
      ] else
        const Text(
          'References apply to one environment. Base values are resolved in the source before import.',
          style: small,
        ),
    ];
  }

  String sourceLabel(ReferenceGraph g, String source) =>
      '${g.title(source)} · ${source.substring(0, 8)}';

  Widget sourceCard(ReferenceGraph g, Json link) {
    final source = link['source'] as String;
    final inputs = (link['inputs'] as List).cast<Json>();
    final Json selection = link['selection'];
    final whole = selection['type'] == 'set';
    final prefix = selection['prefix'] ?? '';
    final name = whole
        ? 'Whole set${prefix == "" ? "" : " · Prefix $prefix"}'
        : 'Single entry${selection["alias"] == null ? "" : " · Alias ${selection['alias']}"}';
    final mode = referenceModes[link['effective']];
    return panel(
      Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 10,
              runSpacing: 8,
              children: [
                Text(
                  sourceLabel(g, source),
                  style: label.copyWith(fontSize: 16),
                ),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    action(
                      LucideIcons.settings2,
                      '$mode${link["mode"] == "inherit" ? " · Default" : ""}',
                      () => run(() => changeMode(g, link)),
                    ),
                    tool(
                      LucideIcons.arrowUpRight,
                      'Inspect source',
                      () => run(() => loadConfig(set: source)),
                    ),
                    tool(
                      LucideIcons.unlink,
                      'Remove reference',
                      () => run(
                        () => previewLink(
                          g,
                          {'action': 'remove', 'reference': link['id']},
                          'Remove $name from ${sourceLabel(g, source)} including local overrides',
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              '$name  ·  Imported at revision ${link["revision"]}  ·  Source now at ${g.revision(source)}',
              style: small,
            ),
            if (inputs.isNotEmpty)
              ExpansionTile(
                key: ValueKey(link['id']),
                tilePadding: EdgeInsets.zero,
                title: Text(
                  '${inputs.length} inputs  ·  ${inputs.where((i) => i["kind"] == "secret").length} secrets',
                  style: label,
                ),
                children: [
                  for (final input in inputs) inputRow(g, link, input),
                ],
              )
            else
              const Text('No inputs currently selected.', style: small),
          ],
        ),
      ),
    );
  }

  Widget inputRow(ReferenceGraph g, Json link, Json input) {
    final origin = input['origin'];
    final shadow = g
        .entries(g.target)
        .any((e) => e['name'] == input['name'] && e['id'] != input['id']);
    void setOrigin(String action) => run(() async {
      final plan = await ws.prepareEdit(doc!, {
        'action': action,
        'entry': input['id'],
        'environment': g.environment,
      });
      await confirmImpact(
        plan,
        '${action == "exclude" ? "Exclude" : "Resume inheritance for"} ${input["name"]}',
      );
    });
    return Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(input['name'], style: mono),
              Text(
                '${input["kind"] == "secret" ? "Secret" : "Variable"} · $origin${shadow ? " · Local entry takes precedence" : ""}',
                style: small,
              ),
            ],
          ),
        ),
        if (!shadow)
          tool(
            LucideIcons.pencil,
            'Override value',
            () => run(() => edit({...input, 'reference': link['id']})),
          ),
        if (!shadow && origin != 'excluded')
          tool(
            LucideIcons.circleMinus,
            'Exclude input',
            () => setOrigin('exclude'),
          ),
        if (origin != 'reference')
          tool(
            LucideIcons.rotateCcw,
            'Resume inheritance',
            () => setOrigin('inherit'),
          ),
      ],
    );
  }

  Future<void> addReference() async {
    final g = graph!;
    final result = await showDialog<ReferenceChoice>(
      context: context,
      builder: (_) => ReferenceDialog(
        scope: '${g.title(g.target)} / $scope',
        nodes: g.nodes,
        sources: g.sources,
        defaultMode: g.defaultMode,
        load: (source, v) => ws.referenceEntries(g, source, v),
      ),
    );
    if (result == null || !mounted || session == null || g != graph) return;
    final change = result.change;
    final Json selection = change['selection'];
    final what = selection['type'] == 'set'
        ? 'whole set with ${selection["secrets"].length} selected secrets'
        : selection['kind'] == 'secret'
        ? 'one secret'
        : 'one variable';
    final mode = change['mode'] == 'inherit'
        ? 'default · ${referenceModes[g.defaultMode]}'
        : referenceModes[change['mode']];
    await previewLink(
      g,
      change,
      'Import $what from ${sourceLabel(g, change["source"])} · $mode${result.version == null ? "" : " · Revision ${result.version}"}',
      version: result.version,
    );
  }

  Future<void> changeMode(ReferenceGraph g, [Json? link]) async {
    final subject = link == null
        ? 'Environment default'
        : sourceLabel(g, link['source']);
    final result = await showDialog<Json>(
      context: context,
      builder: (_) => ReferenceModeDialog(
        scope: '$subject / $scope',
        mode: link?['mode'] ?? g.defaultMode,
        revision: link?['revision'],
        head: link == null ? null : g.revision(link['source']),
      ),
    );
    if (result == null || !mounted || session == null || graph != g) return;
    final version = result['version'];
    await previewLink(
      g,
      {
        'action': link == null
            ? 'default'
            : version == null
            ? 'mode'
            : 'pin',
        if (link != null) 'reference': link['id'],
        if (version == null) 'mode': result['mode'],
      },
      '$subject → ${referenceModes[result["mode"]]}${version == null ? "" : " · Revision $version"}',
      version: version,
    );
  }

  Future<void> previewLink(
    ReferenceGraph g,
    Json change,
    String title, {
    int? version,
  }) async {
    final plan = await ws.prepareReference(g, change, version: version);
    if (graph == g) await confirmImpact(plan, title);
  }

  Future<void> confirmImpact(
    PreparedUpdate plan,
    String title, {
    String? message,
  }) async {
    if (!mounted || session == null || doc?['set'] != plan.target) return;
    final result = await showDialog<String>(
      context: context,
      builder: (_) => ImpactDialog(
        title: title,
        scope: '${project!["name"]} / $scope',
        target: plan.target,
        impact: plan.impact,
        environments: environmentNames,
        message: message,
      ),
    );
    if (result == null || !mounted || session == null) return;
    await afterConfigUpdate(await ws.submitPrepared(plan, result));
  }
}
