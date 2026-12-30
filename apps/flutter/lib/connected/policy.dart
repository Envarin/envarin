part of 'screen.dart';

extension _Policies on _ConnectedState {
  Future<void> policy({Json? recipient, Json? item}) async {
    final pid = id(recipient?['project_id'] ?? project!['id']);
    final envId = id(recipient?['environment_id'] ?? env);
    final current = await ws.distribution.settings(pid, envId);
    final set = item?['set_id'] ?? doc?['set'];
    if (!mounted || session == null) return;
    final result = await showDialog<bool>(
      context: context,
      builder: (_) => PolicyDialog(
        rules: current['rules'],
        environment: recipient == null ? scope : _route(recipient),
        set: set,
        title: item?['title'] ?? view?['title'],
        recipient: recipient,
        entries: recipient == null
            ? (view?['entries'] as List?)?.cast<Json>() ?? []
            : const [],
      ),
    );
    if (result != true) return;
    await ws.distribution.save(pid, envId, current);
    notice =
        'Sharing policy saved. It applies to future publications. Existing review requests remain open.';
  }

  Future<void> labelDevice() async {
    final result = await form(context, 'Name this device', Task.name);
    if (result == null) return;
    await ws.nameDevice(result['name']);
    await load(PageId.devices);
  }

  Future<void> aliasOrganization(Json row) async {
    final result = await form(
      context,
      'Organization alias',
      Task.alias,
      row: row,
    );
    if (result == null) return;
    await ws.alias(row['id'], result['alias']);
    await load(PageId.sharing);
  }
}

/// Edit one encrypted policy document. The caller only persists on Save.
/// Scope keys are stable IDs, never the displayed names.
class PolicyDialog extends StatefulWidget {
  final Json rules;
  final String environment;
  final String? set, title;
  final Json? recipient;
  final List<Json> entries;
  const PolicyDialog({
    super.key,
    required this.rules,
    required this.environment,
    this.set,
    this.title,
    this.recipient,
    this.entries = const [],
  });
  @override
  State<PolicyDialog> createState() => _PolicyDialogState();
}

class _PolicyDialogState extends State<PolicyDialog> {
  late String scope = widget.recipient == null ? 'environment' : 'recipient';
  String? entry;
  String get bucket => switch (scope) {
    'set' => 'sets',
    'recipient' => 'recipients',
    'entry' => 'entries',
    _ => 'environment',
  };
  String get key => switch (scope) {
    'set' => widget.set!,
    'recipient' => '${widget.set}/${widget.recipient!["id"]}',
    'entry' => '${widget.set}/$entry',
    _ => '',
  };
  Json get selected => scope == 'environment'
      ? widget.rules['environment']
      : widget.rules[bucket][key] ?? <String, dynamic>{};
  bool inherited(String field) {
    final rules = widget.rules;
    if (scope == 'entry' || scope == 'recipient') {
      final v = rules['sets'][widget.set]?[field];
      if (v != null) return v;
    }
    if (scope != 'environment' && rules['environment'][field] != null)
      return rules['environment'][field];
    return distributionDefaults[field]!;
  }

  void setRule(String field, String? value) {
    if (value == null) return;
    setState(() {
      final layer = selected;
      if (value == 'inherit') {
        layer.remove(field);
      } else {
        layer[field] = value == 'auto';
      }
      if (scope != 'environment') {
        if (layer.isEmpty) {
          widget.rules[bucket].remove(key);
        } else {
          widget.rules[bucket][key] = layer;
        }
      }
    });
  }

  String choice(bool v) => v ? 'Automatic' : 'Review';
  @override
  Widget build(BuildContext context) {
    final scopes = {
      'environment': 'Environment default',
      if (widget.set != null) 'set': 'Set  ·  ${widget.title}',
      if (widget.recipient != null)
        'recipient':
            'Recipient  ·  ${widget.recipient!["recipient_name"] ?? "Selected device"}',
      if (widget.entries.isNotEmpty) 'entry': 'Individual entry',
    };
    final fields = distributionLabels.entries.where((f) {
      if (scope != 'entry') return true;
      final secret =
          widget.entries.firstWhere((r) => r['id'] == entry)['kind'] ==
          'secret';
      return f.key.contains('secret') == secret;
    });
    return AlertDialog(
      title: const Text('Sharing policy'),
      scrollable: true,
      content: SizedBox(
        width: 525,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.environment, style: label),
            const SizedBox(height: 8),
            const Text(
              'Automatic delivery follows publication and existing permissions. Review withholds the affected entries until the owner shares them explicitly.',
              style: small,
            ),
            const SizedBox(height: 20),
            DropdownButtonFormField<String>(
              icon: const Icon(LucideIcons.chevronDown, size: 16),
              initialValue: scope,
              isExpanded: true,
              decoration: const InputDecoration(labelText: 'Apply to'),
              items: [
                for (final s in scopes.entries)
                  DropdownMenuItem(
                    value: s.key,
                    child: Text(
                      s.value,
                      overflow: TextOverflow.ellipsis,
                      style: label,
                    ),
                  ),
              ],
              onChanged: (v) => setState(() {
                scope = v!;
                if (v == 'entry') entry ??= widget.entries.first['id'];
              }),
            ),
            if (scope == 'entry') ...[
              const SizedBox(height: 16),
              DropdownButtonFormField<String>(
                icon: const Icon(LucideIcons.chevronDown, size: 16),
                initialValue: entry,
                isExpanded: true,
                decoration: const InputDecoration(labelText: 'Entry'),
                items: [
                  for (final e in widget.entries)
                    DropdownMenuItem<String>(
                      value: e['id'],
                      child: Text(
                        e['name'],
                        style: mono,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
                onChanged: (v) => setState(() => entry = v),
              ),
            ],
            if (scope == 'recipient')
              Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Text(_target(widget.recipient!), style: small),
              ),
            const SizedBox(height: 8),
            for (final f in fields)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Builder(
                  builder: (context) {
                    final picker = DropdownButtonFormField<String>(
                      icon: const Icon(LucideIcons.chevronDown, size: 16),
                      key: ValueKey((scope, key, f.key)),
                      isExpanded: true,
                      initialValue: selected[f.key] == null
                          ? 'inherit'
                          : selected[f.key]
                          ? 'auto'
                          : 'review',
                      items: [
                        DropdownMenuItem(
                          value: 'inherit',
                          child: Text(
                            '${scope == "environment" ? "Default" : "Inherit"} · ${choice(inherited(f.key))}',
                            style: small,
                          ),
                        ),
                        const DropdownMenuItem(
                          value: 'auto',
                          child: Text('Automatic', style: label),
                        ),
                        const DropdownMenuItem(
                          value: 'review',
                          child: Text('Review', style: label),
                        ),
                      ],
                      onChanged: (v) => setRule(f.key, v),
                    );
                    final text = Text(f.value, style: label);
                    return MediaQuery.sizeOf(context).width < 590
                        ? Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [text, const SizedBox(height: 6), picker],
                          )
                        : Row(
                            children: [
                              Expanded(child: text),
                              SizedBox(width: 210, child: picker),
                            ],
                          );
                  },
                ),
              ),
            const SizedBox(height: 16),
            const Text(
              'Entry rules take priority over recipient, set and environment rules, in that order. Pinned shares stay on their selected revision. A policy change never releases an entry already awaiting review.',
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
          onPressed: () => Navigator.pop(context, true),
          child: const Text('Save policy'),
        ),
      ],
    );
  }
}
