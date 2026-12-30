part of 'screen.dart';

class SchemaSubmission {
  final SchemaPlan? plan;
  final String message;
  final Failure? failure;
  const SchemaSubmission(this.plan, this.message, [this.failure]);
}

class SchemaEditor extends StatefulWidget {
  final String layer, environment;
  final bool remove;
  final Json active;
  final Map<String, String> environments;
  final Future<SchemaPlan> Function(Json?) prepare;
  final Json Function(SchemaPlan, String)? inspect;
  final Future<XFile?> Function()? pick;
  const SchemaEditor({
    super.key,
    required this.layer,
    required this.environment,
    required this.remove,
    required this.active,
    required this.environments,
    required this.prepare,
    this.pick,
    this.inspect,
  });
  @override
  State<SchemaEditor> createState() => _SchemaEditorState();
}

class _SchemaEditorState extends State<SchemaEditor> {
  final source = TextEditingController();
  final form = GlobalKey<FormState>();
  final encoder = const JsonEncoder.withIndent('  ');
  bool get repository => widget.layer == 'repository';
  bool get environment => widget.layer == 'environment';
  List<Json> get rules => (widget.active['rules'] as List).cast<Json>();
  late String keyName = rules.first['name'];
  String? error;
  String message = '';
  bool loading = false;
  SchemaPlan? plan;
  late String selected = widget.environment;
  Json? otherReport;

  void selectReport(String env) {
    try {
      final report = widget.inspect!(plan!, env);
      setState(() {
        selected = env;
        otherReport = report;
      });
    } on Failure catch (e) {
      Navigator.pop(context, SchemaSubmission(null, '', e));
    }
  }

  @override
  void initState() {
    super.initState();
    if (!widget.remove && !repository) {
      source.text = encoder.convert(
        widget.active['contracts'][widget.layer] ??
            {
              'schemaVersion': 1,
              'application': widget.active['application'] ?? '',
              'variables': <String, dynamic>{},
            },
      );
    }
  }

  @override
  void dispose() {
    source.dispose();
    super.dispose();
  }

  static const invalid =
      'Use one YAML or JSON schema up to 32 KiB. Check the fields, types and duplicate keys.';
  Future<void> readFile() async {
    setState(() {
      loading = true;
      error = null;
    });
    try {
      final file =
          await (widget.pick?.call() ??
              openFile(confirmButtonText: 'Choose schema'));
      if (file == null || !mounted) return;
      if (await file.length() > 32768) throw const FormatException();
      final text = await file.readAsString();
      final data = parseSchema(text);
      if (data['schemaVersion'] != 1 ||
          data['application'] is! String ||
          data['variables'] is! Json)
        throw const FormatException();
      if (mounted) source.text = text;
    } catch (_) {
      if (mounted) {
        source.clear();
        error = invalid;
      }
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Future<void> adjust() async {
    final Json draft;
    try {
      draft = parseSchema(source.text);
      if (draft['variables'] is! Json ||
          draft['variables'][keyName] != null &&
              draft['variables'][keyName] is! Json)
        throw const FormatException();
    } catch (_) {
      setState(() => error = invalid);
      return;
    }
    final result = await showDialog<Json>(
      context: context,
      builder: (_) => ConstraintDialog(
        rule: rules.singleWhere((r) => r['name'] == keyName),
        initial: draft['variables'][keyName] ?? <String, dynamic>{},
      ),
    );
    if (result == null || !mounted) return;
    if (result.isEmpty) {
      draft['variables'].remove(keyName);
    } else {
      draft['variables'][keyName] = result;
    }
    setState(() {
      error = null;
      source.text = encoder.convert(draft);
    });
  }

  Future<void> preview() async {
    setState(() {
      loading = true;
      error = null;
    });
    try {
      final contract = widget.remove ? null : parseSchema(source.text);
      final result = await widget.prepare(contract);
      if (mounted) setState(() => plan = result);
    } on Failure catch (e) {
      if (!mounted) return;
      if (e.status == 422 && e.policy?['issues'] != null) {
        error = schemaFailure(e, widget.environments, []);
      } else if (e.status == 467) {
        error = 'Check the schema format and the size of the encrypted set.';
      } else {
        Navigator.pop(context, SchemaSubmission(null, '', e));
      }
    } catch (_) {
      error = invalid;
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Widget strictSwitch() {
    Json? data;
    try {
      data = parseSchema(source.text);
    } catch (_) {
      data = null;
    }
    final draft = data;
    return SwitchListTile.adaptive(
      contentPadding: EdgeInsets.zero,
      title: const Text('Strict validation', style: label),
      subtitle: const Text(
        'Block invalid saves, including changes from live references.',
        style: small,
      ),
      value: draft?['strict'] == true,
      onChanged: draft == null || loading
          ? null
          : (v) => setState(() {
              draft['strict'] = v;
              source.text = encoder.convert(draft);
            }),
    );
  }

  @override
  Widget build(BuildContext context) {
    final current = plan;
    final report = otherReport ?? current?.report;
    final scope = widget.environments[widget.environment]!;
    final layer = schemaLayers[widget.layer]!;
    final title = widget.remove
        ? 'Remove $layer layer'
        : repository
        ? 'Repository schema'
        : '$layer constraints';
    return AlertDialog(
      title: Text(current == null ? title : 'Review schema change'),
      scrollable: true,
      content: SizedBox(
        width: 600,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                '${widget.active["title"]}  /  ${environment ? scope : "All environments"}',
                style: label,
              ),
              const SizedBox(height: 8),
              if (current == null) ...[
                if (widget.remove)
                  Text(
                    'Remove this layer and its constraints. The other layers remain in effect. Check the resulting requirements before submitting.',
                    style: small,
                  )
                else ...[
                  Text(
                    repository
                        ? 'Import a repository contract or enter YAML or JSON. Use ordinary defaults only. Keep credentials out of schemas.'
                        : 'This layer can add rules or tighten inherited requirements. Wider limits leave stricter rules in place. Only the repository can set defaults.',
                    style: small,
                  ),
                  const SizedBox(height: 14),
                  Wrap(
                    spacing: 8,
                    runSpacing: 10,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      action(
                        LucideIcons.fileUp,
                        'Load file',
                        loading ? null : readFile,
                      ),
                      if (!repository && rules.isNotEmpty) ...[
                        SizedBox(
                          width: 230,
                          child: _picker(
                            'Effective rule',
                            keyName,
                            {
                              for (final r in rules)
                                r['name'] as String: r['name'] as String,
                            },
                            loading ? null : (v) => setState(() => keyName = v),
                          ),
                        ),
                        action(
                          LucideIcons.slidersHorizontal,
                          'Adjust rule',
                          loading ? null : adjust,
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 14),
                  TextField(
                    controller: source,
                    enabled: !loading,
                    minLines: 6,
                    maxLines: 14,
                    style: mono,
                    autocorrect: false,
                    enableSuggestions: false,
                    smartDashesType: SmartDashesType.disabled,
                    smartQuotesType: SmartQuotesType.disabled,
                    onChanged: (_) => setState(() => error = null),
                    decoration: const InputDecoration(
                      labelText: 'Layer definition',
                      alignLabelWithHint: true,
                      hintText:
                          'schemaVersion: 1\napplication: payments-api\nvariables:\n  TIMEOUT: {type: integer, minimum: 1}',
                    ),
                  ),
                  if (environment) strictSwitch(),
                  const SizedBox(height: 8),
                  const Text(
                    'Preview replaces this entire layer locally. No changes are submitted until you confirm.',
                    style: small,
                  ),
                ],
                if (error != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(error!, style: label.copyWith(color: _blocked)),
                  ),
                if (loading) ...[
                  const SizedBox(height: 10),
                  const LinearProgressIndicator(),
                ],
              ] else ...[
                Text(
                  '$title  ·  Revision ${current.update.impact.singleWhere((s) => s["set"] == current.update.target)["revision"]}',
                  style: label,
                ),
                const SizedBox(height: 12),
                for (final e in current.statuses.entries)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            widget.environments[e.key]!,
                            style: label,
                          ),
                        ),
                        _status(e.value),
                      ],
                    ),
                  ),
                if (current.statuses.containsValue('blocked'))
                  const Text(
                    'This change can be saved, but blocked environments cannot deploy.',
                    style: TextStyle(color: _blocked, fontSize: 13),
                  ),
                const SizedBox(height: 10),
                if (current.statuses.length > 1 && widget.inspect != null) ...[
                  _picker('Inspect environment', selected, {
                    for (final e in current.statuses.keys)
                      e: widget.environments[e]!,
                  }, selectReport),
                  const SizedBox(height: 10),
                ],
                Text(
                  '${widget.environments[selected]}  ·  ${report!["strict"] ? "Strict validation" : "Deployment checks"}',
                  style: label,
                ),
                const SizedBox(height: 10),
                ReadinessPanel(key: ValueKey(selected), report: report),
                const SizedBox(height: 14),
                _changeNote((v) => message = v),
                const SizedBox(height: 10),
                const Text(
                  'Current publication and sharing policies apply. This may publish immediately. A release must be published separately.',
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
        if (current != null)
          TextButton(
            onPressed: () => setState(() {
              plan = null;
              selected = widget.environment;
              otherReport = null;
              message = '';
            }),
            child: const Text('Back'),
          ),
        FilledButton(
          onPressed: loading
              ? null
              : current == null
              ? preview
              : () {
                  if (form.currentState!.validate())
                    Navigator.pop(context, SchemaSubmission(current, message));
                },
          child: Text(
            current == null
                ? 'Preview readiness'
                : widget.remove
                ? 'Submit removal'
                : 'Submit change',
          ),
        ),
      ],
    );
  }
}

class ConstraintDialog extends StatefulWidget {
  final Json rule, initial;
  const ConstraintDialog({
    super.key,
    required this.rule,
    required this.initial,
  });
  @override
  State<ConstraintDialog> createState() => _ConstraintState();
}

class _ConstraintState extends State<ConstraintDialog> {
  final form = GlobalKey<FormState>();
  late final draft = <String, dynamic>{...widget.initial};
  String get type => widget.rule['type'];

  Widget flag(String field, String title) => CheckboxListTile(
    contentPadding: EdgeInsets.zero,
    title: Text(title, style: label),
    value: draft[field] == true,
    onChanged: (v) => setState(() {
      if (v == true) {
        draft[field] = true;
      } else {
        draft.remove(field);
      }
    }),
  );

  Widget bound(String field, String title, {bool length = false}) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: TextFormField(
      initialValue: draft[field]?.toString() ?? '',
      decoration: InputDecoration(labelText: title),
      autocorrect: false,
      enableSuggestions: false,
      validator: (v) {
        final text = v!.trim();
        if (text.isEmpty) return null;
        if (!RegExp(r'^-?[0-9]+$').hasMatch(text))
          return 'Enter a whole number.';
        if (length &&
            (text.startsWith('-') ||
                int.tryParse(text) == null ||
                int.parse(text) > 9007199254740991))
          return 'Enter a nonnegative length within the supported range.';
        return null;
      },
      onSaved: (v) {
        final text = v!.trim();
        if (text.isEmpty) {
          draft.remove(field);
        } else {
          draft[field] = length ? int.parse(text) : text;
        }
      },
    ),
  );

  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: const Text('Adjust rule'),
    content: SizedBox(
      width: 430,
      child: Form(
        key: form,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.rule['name'], style: mono),
            const SizedBox(height: 8),
            Text(
              'Current requirements  ·  ${_constraints(widget.rule)}',
              style: small,
            ),
            const SizedBox(height: 14),
            const Text(
              'Unchecked options and blank limits inherit earlier requirements.',
              style: small,
            ),
            flag('required', 'Required'),
            flag('secret', 'Must be a secret'),
            if (type == 'string') ...[
              flag('nonBlank', 'Reject blank text'),
              _picker('Length unit', draft['lengthUnit'] ?? 'scalar', const {
                'scalar': 'Unicode scalars',
                'utf16': 'UTF-16 units',
              }, (v) => setState(() => draft['lengthUnit'] = v)),
              bound('minLength', 'Minimum length', length: true),
              bound('maxLength', 'Maximum length', length: true),
            ],
            if (type == 'integer' || type == 'port') ...[
              bound('minimum', 'Minimum'),
              bound('maximum', 'Maximum'),
            ],
            if (type == 'enum')
              const Text(
                'Edit the values list in the layer definition to restrict allowed options.',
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
      if (widget.initial.isNotEmpty)
        TextButton(
          onPressed: () => Navigator.pop(context, <String, dynamic>{}),
          child: const Text('Remove rule'),
        ),
      FilledButton(
        onPressed: () {
          if (!form.currentState!.validate()) return;
          form.currentState!.save();
          Navigator.pop(context, draft);
        },
        child: const Text('Apply to draft'),
      ),
    ],
  );
}
