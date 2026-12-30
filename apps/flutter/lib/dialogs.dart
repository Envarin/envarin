part of 'dashboard.dart';

extension _Dialogs on _DashboardState {
  Future<bool> confirm(
    String title,
    String description,
    String yes, {
    bool danger = false,
  }) async {
    hide();
    return await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(title),
            content: SizedBox(width: 360, child: Text(description)),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('Cancel'),
              ),
              FilledButton(
                style: danger
                    ? FilledButton.styleFrom(
                        backgroundColor: const Color(0xffbf3544),
                      )
                    : null,
                onPressed: () => Navigator.pop(ctx, true),
                child: Text(yes),
              ),
            ],
          ),
        ) ??
        false;
  }

  Future<void> endSession() async {
    if (await confirm(
          'End this session?',
          'All demo changes and encryption keys will be discarded. This does not clear your system clipboard.',
          'End session',
          danger: true,
        ) &&
        mounted)
      widget.end();
  }

  void explain(String title, String text) {
    hide();
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: Text(text, style: const TextStyle(height: 1.55)),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }

  void security() => explain(
    'Session security',
    'This demo keeps names and values encrypted in the local Rust engine using AES-256-GCM. Names and visible values are decrypted for display. Hidden values stay in the engine until requested.\n\nDemo identities illustrate permissions. They do not authenticate users. No data is synced to a server. Closing or reloading discards this session. Use synthetic data only.',
  );
  void help() => explain(
    'Workspace help',
    'Choose a project at the top and an environment in the blue panel. Use Ctrl K or ⌘ K to find a key. Press Escape to hide a revealed secret.\n\nSwitch demo identities at the bottom of the sidebar to try different permissions. Compare checks values without displaying them.\n\nThis workspace is temporary. Never enter real credentials. Export and copy actions can put plaintext on your clipboard.',
  );
  Future<void> copyKey(Entry row) async {
    try {
      await Clipboard.setData(ClipboardData(text: row.name));
      message('Key copied');
    } catch (_) {
      message('Could not copy the key');
    }
  }

  void details(Entry row) {
    hide();
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Entry details'),
        content: SizedBox(
          width: 390,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${ws.project}  /  ${ws.env.label}  /  Revision ${ws.revision}',
                  style: small,
                ),
                const SizedBox(height: 19),
                kind(row.secret),
                const SizedBox(height: 12),
                SelectableText(row.name, style: mono),
                const SizedBox(height: 14),
                Text(
                  row.value ??
                      (ws.owner
                          ? 'Secret hidden. Use the eye in the configuration list for a brief reveal.'
                          : 'This identity cannot read the secret.'),
                  style: row.secret ? small : mono,
                ),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
          if (ws.canEdit && (ws.owner || !row.secret))
            FilledButton(
              onPressed: () {
                Navigator.pop(ctx);
                editor(row);
              },
              child: const Text('Edit'),
            ),
        ],
      ),
    );
  }

  Future<void> delete(Entry row) async {
    if (await confirm(
          'Delete entry?',
          'Remove ${row.name} from ${ws.project} in ${ws.env.label}? This cannot be undone.',
          'Delete',
          danger: true,
        ) &&
        mounted) {
      ws.remove(row.id);
      navigate(Section.config);
      message('Entry deleted');
    }
  }

  Future<void> editor([Entry? row]) async {
    hide();
    final saved = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _Editor(ws, row),
    );
    if (saved == true && mounted) {
      navigate(Section.config);
      message('Entry saved to ${ws.env.label} · Revision ${ws.revision}');
    }
  }

  Future<void> export() async {
    hide();
    var format = 'dotenv', include = false;
    String? error;
    const formats = {
      'dotenv': '.env',
      'shell': 'Shell export',
      'docker': 'Docker',
      'pod': 'Pod',
      'ansible': 'Ansible',
      'json': 'JSON',
    };
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, refresh) => AlertDialog(
          title: const Text('Export configuration'),
          content: SizedBox(
            width: 400,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${ws.project}  /  ${ws.env.label}  /  Revision ${ws.revision}',
                    style: small,
                  ),
                  const SizedBox(height: 22),
                  DropdownButtonFormField<String>(
                    initialValue: format,
                    decoration: const InputDecoration(labelText: 'Format'),
                    items: [
                      for (final f in formats.entries)
                        DropdownMenuItem(value: f.key, child: Text(f.value)),
                    ],
                    onChanged: (v) => refresh(() {
                      format = v!;
                      error = null;
                    }),
                  ),
                  const SizedBox(height: 8),
                  CheckboxListTile(
                    value: include,
                    onChanged: (v) => refresh(() => include = v!),
                    title: const Text('Include secret values'),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                  ),
                  Text(
                    'Copies all ${include ? "entries" : "non-secret variables"} in this environment as plaintext, including filtered rows. Clipboard history may retain this data.',
                    style: const TextStyle(height: 1.5, fontSize: 13),
                  ),
                  if (error != null)
                    Text(error!, style: TextStyle(color: Colors.red.shade800)),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel'),
            ),
            action(LucideIcons.copy, 'Copy export', () async {
              try {
                final text = ws.export(format, includeSecrets: include);
                if (text.isEmpty) {
                  refresh(() => error = 'No entries selected.');
                  return;
                }
                await Clipboard.setData(ClipboardData(text: text));
                if (ctx.mounted) {
                  Navigator.pop(ctx);
                  message('Export copied');
                }
              } catch (_) {
                if (ctx.mounted)
                  refresh(
                    () => error =
                        'Could not export. Check the format and clipboard permissions.',
                  );
              }
            }, primary: true),
          ],
        ),
      ),
    );
  }
}

class _Editor extends StatefulWidget {
  const _Editor(this.ws, this.row);
  final Workspace ws;
  final Entry? row;
  @override
  State<_Editor> createState() => _EditorState();
}

class _EditorState extends State<_Editor> {
  late final name = TextEditingController(text: widget.row?.name);
  late final value = TextEditingController(text: widget.row?.value);
  late bool secret = widget.row?.secret ?? false;
  String? error;
  @override
  void dispose() {
    name.dispose();
    value.dispose();
    super.dispose();
  }

  void save() {
    final key = name.text.trim();
    final problem = widget.ws.validate(key, value.text, id: widget.row?.id);
    if (problem != null || secret && value.text.isEmpty) {
      setState(() => error = problem ?? 'Enter a nonempty secret.');
      return;
    }
    try {
      widget.ws.save(key, value.text, id: widget.row?.id, secret: secret);
      Navigator.of(context).pop(true);
    } catch (_) {
      setState(() => error = 'Unable to save this entry.');
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.row == null ? 'Add entry' : 'Edit entry'),
    insetPadding: const EdgeInsets.all(18),
    content: SizedBox(
      width: 440,
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              '${widget.ws.project}  /  ${widget.ws.env.label} · Synthetic data only',
              style: small,
            ),
            const SizedBox(height: 23),
            TextField(
              controller: name,
              autofocus: true,
              autocorrect: false,
              enableSuggestions: false,
              style: mono,
              decoration: const InputDecoration(
                labelText: 'Key',
                hintText: 'API_BASE_URL',
              ),
            ),
            const SizedBox(height: 22),
            TextField(
              key: ValueKey(secret),
              controller: value,
              obscureText: secret,
              autocorrect: false,
              enableSuggestions: false,
              style: mono,
              decoration: InputDecoration(
                labelText: secret && widget.row != null
                    ? 'Replacement secret'
                    : 'Value',
              ),
            ),
            if (widget.row == null && widget.ws.owner)
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                title: const Text('Store as secret', style: label),
                value: secret,
                onChanged: (v) => setState(() {
                  secret = v;
                  error = null;
                }),
              ),
            if (secret && widget.row != null)
              const Padding(
                padding: EdgeInsets.only(top: 10),
                child: Text(
                  'The current secret stays hidden. Saving replaces its value.',
                  style: small,
                ),
              ),
            if (error != null)
              Text(
                error!,
                style: TextStyle(fontSize: 13, color: Colors.red.shade800),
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
      FilledButton(onPressed: save, child: const Text('Save entry')),
    ],
  );
}
