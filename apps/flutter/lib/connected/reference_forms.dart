part of 'screen.dart';

typedef ReferenceChoice = ({Json change, int? version});

Widget _picker(
  String labelText,
  String value,
  Map<String, String> items,
  ValueChanged<String>? changed,
) => DropdownButtonFormField<String>(
  key: ValueKey((labelText, value)),
  isExpanded: true,
  initialValue: value,
  decoration: InputDecoration(labelText: labelText),
  items: [
    for (final option in items.entries)
      DropdownMenuItem(
        value: option.key,
        child: Text(option.value, overflow: TextOverflow.ellipsis),
      ),
  ],
  onChanged: changed == null
      ? null
      : (v) {
          if (v != null && v != value) changed(v);
        },
);

Widget _revisionPicker(int version, int head, ValueChanged<int>? change) =>
    _picker('Source revision', '$version', {
      for (int v = head; v > 0; v--)
        '$v': 'Revision $v${v == head ? " · Current" : ""}',
    }, change == null ? null : (v) => change(int.parse(v)));

class ReferenceDialog extends StatefulWidget {
  final Map<String, Json> nodes;
  final List<String> sources;
  final String scope, defaultMode;
  final Future<List<Json>> Function(String, int) load;
  const ReferenceDialog({
    super.key,
    required this.scope,
    required this.nodes,
    required this.sources,
    required this.defaultMode,
    required this.load,
  });
  @override
  State<ReferenceDialog> createState() => _ReferenceState();
}

class _ReferenceState extends State<ReferenceDialog> {
  final form = GlobalKey<FormState>();
  late String source = widget.sources.first;
  int get head => widget.nodes[source]!['revision'];
  late int version = head;
  String mode = 'inherit', type = 'set', name = '';
  String? selected;
  final secrets = <String>{};
  List<Json> get current =>
      (widget.nodes[source]!['entries'] as List).cast<Json>();
  late List<Json> entries = current;
  bool loading = false, failed = false;
  void resetSelection() {
    selected = null;
    secrets.clear();
    name = '';
  }

  Future<void> switchVersion(int value) async {
    setState(() {
      version = value;
      resetSelection();
      failed = false;
      loading = value != head;
      entries = loading ? [] : current;
    });
    if (!loading) return;
    try {
      final result = await widget.load(source, value);
      if (mounted) setState(() => entries = result);
    } catch (_) {
      if (mounted) setState(() => failed = true);
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  void submit() {
    if (!form.currentState!.validate()) return;
    final option = <String, dynamic>{'type': type};
    if (type == 'set') {
      option.addAll({'prefix': name, 'secrets': secrets.toList()});
    } else {
      final row = entries.singleWhere((r) => r['id'] == selected);
      option.addAll({
        'entry': selected,
        'kind': row['kind'],
        'alias': name.isEmpty ? null : name,
      });
    }
    Navigator.pop<ReferenceChoice>(context, (
      change: <String, dynamic>{
        'action': 'link',
        'source': source,
        'mode': mode,
        'selection': option,
      },
      version: mode == 'pinned' ? version : null,
    ));
  }

  @override
  Widget build(BuildContext context) {
    final available = entries.where((e) => e['kind'] == 'secret');
    final effective = mode == 'inherit' ? widget.defaultMode : mode;
    return AlertDialog(
      title: const Text('Add reference'),
      scrollable: true,
      content: SizedBox(
        width: 510,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(widget.scope, style: label),
              const SizedBox(height: 14),
              _picker(
                'Source set',
                source,
                {
                  for (final id in widget.sources)
                    id: '${widget.nodes[id]!["title"]}  ·  ${id.substring(0, 8)}',
                },
                loading
                    ? null
                    : (v) {
                        source = v;
                        switchVersion(head);
                      },
              ),
              const SizedBox(height: 12),
              _picker(
                'Update mode',
                mode,
                {
                  ...referenceModes,
                  'inherit':
                      'Environment default · ${referenceModes[widget.defaultMode]}',
                },
                loading
                    ? null
                    : (v) {
                        setState(() => mode = v);
                        if (v != 'pinned' && version != head)
                          switchVersion(head);
                      },
              ),
              if (mode == 'pinned') ...[
                const SizedBox(height: 12),
                _revisionPicker(version, head, loading ? null : switchVersion),
              ],
              const SizedBox(height: 8),
              Text(
                effective == 'live'
                    ? 'Changes to selected inputs can update this set on publication.'
                    : 'The imported values stay at the selected revision until the pin or update mode changes.',
                style: small,
              ),
              const Divider(height: 28),
              _picker(
                'Import',
                type,
                const {'set': 'Whole set', 'entry': 'Single entry'},
                loading
                    ? null
                    : (v) => setState(() {
                        type = v;
                        resetSelection();
                      }),
              ),
              if (loading) ...[
                const SizedBox(height: 16),
                const LinearProgressIndicator(),
              ] else if (failed) ...[
                const Text(
                  'Could not verify this revision. Refresh before continuing.',
                  style: label,
                ),
                TextButton(
                  onPressed: () => switchVersion(version),
                  child: const Text('Retry'),
                ),
              ] else ...[
                const SizedBox(height: 12),
                if (type == 'entry') ...[
                  if (entries.isEmpty)
                    const Text(
                      'This source has no effective entries here.',
                      style: small,
                    )
                  else
                    DropdownButtonFormField<String>(
                      key: ValueKey((source, version)),
                      decoration: const InputDecoration(
                        labelText: 'Source entry',
                      ),
                      isExpanded: true,
                      initialValue: selected,
                      items: [
                        for (final row in entries)
                          DropdownMenuItem<String>(
                            value: row['id'],
                            child: Text(
                              '${row["kind"] == "secret" ? "Secret" : "Variable"}  ·  ${row["name"]}',
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                      ],
                      onChanged: (v) => setState(() => selected = v),
                    ),
                  const SizedBox(height: 12),
                ],
                TextFormField(
                  key: ValueKey((type, source, version)),
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(
                    labelText: type == 'set'
                        ? 'Optional key prefix'
                        : 'Optional alias',
                    hintText: type == 'set' ? 'DB_' : 'DATABASE_HOST',
                  ),
                  onChanged: (v) => name = v.trim(),
                  validator: (_) {
                    if (name.isNotEmpty &&
                        !RegExp(
                          r'^[A-Za-z_][A-Za-z0-9_]{0,127}$',
                        ).hasMatch(name))
                      return 'Use a valid environment name.';
                    if (type == 'set' &&
                        entries.any(
                          (e) =>
                              (e['kind'] == 'config' ||
                                  secrets.contains(e['id'])) &&
                              name.length + e['name'].length > 128,
                        ))
                      return 'The prefix makes an imported name too long.';
                    return null;
                  },
                ),
                if (type == 'set') ...[
                  const SizedBox(height: 14),
                  Text(
                    '${entries.length - available.length} variables included. Select each secret explicitly. New secrets stay excluded.',
                    style: small,
                  ),
                  for (final e in available)
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(e['name'], style: mono),
                      subtitle: const Text('Secret', style: small),
                      value: secrets.contains(e['id']),
                      onChanged: (v) => setState(() {
                        if (v == true) {
                          secrets.add(e['id']);
                        } else {
                          secrets.remove(e['id']);
                        }
                      }),
                    ),
                ],
                const SizedBox(height: 12),
                const Text(
                  'Recipients of this set can receive the imported entries under their existing permissions. They do not gain access to the source set.',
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
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: loading || failed || type == 'entry' && selected == null
              ? null
              : submit,
          child: const Text('Preview impact'),
        ),
      ],
    );
  }
}

class ReferenceModeDialog extends StatefulWidget {
  final String scope, mode;
  final int? revision, head;
  const ReferenceModeDialog({
    super.key,
    required this.scope,
    required this.mode,
    this.revision,
    this.head,
  });
  @override
  State<ReferenceModeDialog> createState() => _ModeState();
}

class _ModeState extends State<ReferenceModeDialog> {
  late String mode = widget.mode;
  late int version = widget.mode == 'pinned'
      ? (widget.revision ?? 1)
      : (widget.head ?? 1);
  @override
  Widget build(BuildContext context) {
    final policy = widget.head == null;
    final changed =
        mode != widget.mode ||
        mode == 'pinned' && !policy && version != widget.revision;
    return AlertDialog(
      scrollable: true,
      title: Text(policy ? 'Environment default' : 'Update reference'),
      content: SizedBox(
        width: 460,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.scope, style: label),
            const SizedBox(height: 16),
            _picker('Update mode', mode, {
              for (final e in referenceModes.entries)
                if (!policy || e.key != 'inherit') e.key: e.value,
            }, (v) => setState(() => mode = v)),
            if (!policy && mode == 'pinned') ...[
              const SizedBox(height: 12),
              _revisionPicker(
                version,
                widget.head!,
                (v) => setState(() => version = v),
              ),
            ],
            const SizedBox(height: 12),
            Text(
              policy
                  ? 'The default applies to inherited references across the entire project in this environment. Explicit modes stay unchanged.'
                  : mode == 'pinned'
                  ? 'The selected snapshot includes the transitive inputs stored at that revision.'
                  : 'Changing mode resolves this selection against the current source.',
              style: small,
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
          onPressed: !changed
              ? null
              : () => Navigator.pop(context, <String, dynamic>{
                  'mode': mode,
                  if (!policy && mode == 'pinned') 'version': version,
                }),
          child: const Text('Preview impact'),
        ),
      ],
    );
  }
}

class ImpactDialog extends StatefulWidget {
  final String title, scope, target;
  final List<Json> impact;
  final Map<String, String> environments;
  final String? message;
  const ImpactDialog({
    super.key,
    required this.title,
    required this.scope,
    required this.target,
    required this.impact,
    required this.environments,
    this.message,
  });
  @override
  State<ImpactDialog> createState() => _ImpactState();
}

class _ImpactState extends State<ImpactDialog> {
  final form = GlobalKey<FormState>();
  String message = '';
  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: const Text('Review impact'),
    content: SizedBox(
      width: 560,
      child: Form(
        key: form,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.title, style: label.copyWith(fontSize: 16)),
            const SizedBox(height: 6),
            Text(widget.scope, style: small),
            const SizedBox(height: 12),
            Text(
              widget.impact.length == 1
                  ? 'Only the target set will advance.'
                  : '${widget.impact.length} sets will advance together.',
              style: label,
            ),
            for (final set
                in widget.impact
                    .where((s) => s['set'] == widget.target)
                    .followedBy(
                      widget.impact.where((s) => s['set'] != widget.target),
                    ))
              affectedSet(set, widget.target, widget.environments),
            const SizedBox(height: 16),
            if (widget.message == null)
              _changeNote((v) => message = v)
            else if (widget.message!.isNotEmpty)
              Text(widget.message!, style: label),
            const SizedBox(height: 12),
            const Text(
              'Current publication and sharing rules apply. This may publish immediately and deliver new entries to authorized recipients. Deployment releases remain separate.',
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
            Navigator.pop(context, widget.message ?? message);
        },
        child: const Text('Submit change'),
      ),
    ],
  );
}
