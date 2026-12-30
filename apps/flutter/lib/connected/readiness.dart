part of 'screen.dart';

const _blocked = Color(0xffb33236);
const _issueText = {
  'type': 'Use the declared type and format.',
  'minimum': 'Use a value at or above the minimum.',
  'maximum': 'Use a value at or below the maximum.',
  'required': 'Supply the required entry.',
  'secret': 'Store this entry as a secret.',
  'nonBlank': 'Supply non-blank text.',
  'values': 'Choose an allowed option.',
  'minLength': 'Increase the character count.',
  'maxLength': 'Reduce the character count.',
  'minUtf16Length': 'Increase the UTF-16 length.',
  'maxUtf16Length': 'Reduce the UTF-16 length.',
  'empty': 'Add at least one effective entry before deploying.',
  'invalid-value': 'Remove embedded null characters.',
  'invalid-contract': 'Check the application, version, fields and rule types.',
  'application-conflict': 'Use the same application identifier in every layer.',
  'type-conflict': 'Keep the inherited type.',
  'missing-type': 'Declare a type for every new rule.',
  'downgrade': 'Keep inherited requirements enabled.',
  'empty-range': 'The numeric ranges do not overlap.',
  'empty-length': 'The length limits conflict.',
  'empty-enum': 'No allowed options remain.',
  'invalid-default': 'The repository default must satisfy all layers.',
  'secret-default': 'Remove the default for this secret.',
  'administrative-default': 'Only the repository can set defaults.',
  'invalid-name': 'Use a valid environment variable name.',
};

String _issue(Json issue) {
  final layer = schemaLayers[issue['layer']] ?? 'Deployment';
  final code = issue['code'];
  return '$layer${issue["rule"] == 0 ? "" : " · Rule ${issue['rule']}"}  ·  ${_issueText[code] ?? code}';
}

String schemaFailure(Failure e, Map<String, String> names, List<Json> sets) {
  final data = e.policy!;
  final title = sets.where((s) => s['id'] == data['set']).firstOrNull?['title'];
  final scope = names[data['environment']];
  return [
    'Cannot save',
    if (title != null) title,
    if (scope != null) scope,
    for (final issue in (data['issues'] as List).take(4)) _issue(issue),
  ].join('  ·  ');
}

String _constraints(Json rule) => [
  rule['type'],
  if (rule['secret']) 'Secret',
  if (rule['required']) 'Required',
  if (rule['nonBlank']) 'Non-blank',
  if (rule['minimum'] != null) 'Min ${rule["minimum"]}',
  if (rule['maximum'] != null) 'Max ${rule["maximum"]}',
  if (rule['minLength'] > 0) 'Min ${rule["minLength"]} characters',
  if (rule['maxLength'] != null) 'Max ${rule["maxLength"]} characters',
  if (rule['minUtf16Length'] > 0) 'Min ${rule["minUtf16Length"]} UTF-16 units',
  if (rule['maxUtf16Length'] != null)
    'Max ${rule["maxUtf16Length"]} UTF-16 units',
  if (rule['options'] != null) '${rule["options"]} options',
  if (rule['hasDefault']) 'Has default',
].join('  ·  ');

Widget _status(String status) => switch (status) {
  'validated' => pill(
    'Ready',
    green,
    const Color(0xffe6f7f1),
    icon: LucideIcons.circleCheck,
  ),
  'unconfigured' => pill(
    'No schema',
    _frozen,
    const Color(0xfffff4df),
    icon: LucideIcons.circleHelp,
  ),
  _ => pill(
    'Blocked',
    _blocked,
    const Color(0xffffecec),
    icon: LucideIcons.circleAlert,
  ),
};

class ReadinessPanel extends StatefulWidget {
  final Json report;
  const ReadinessPanel({super.key, required this.report});
  @override
  State<ReadinessPanel> createState() => _ReadinessState();
}

class _ReadinessState extends State<ReadinessPanel> {
  bool failures = false;
  @override
  Widget build(BuildContext context) {
    final report = widget.report;
    final rules = (report['rules'] as List).cast<Json>();
    final issues = (report['issues'] as List).cast<Json>();
    final failing = {
      for (final i in issues)
        if (i['rule'] != 0) i['rule']: i,
    };
    final absent = rules
        .where((r) => r['origin'] == 'absent' && !r['required'])
        .length;
    final passed = rules.length - failing.length - absent;
    final status = report['status'];
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 10,
              runSpacing: 8,
              children: [
                const Text(
                  'Deployment readiness',
                  style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
                ),
                _status(status),
              ],
            ),
            const SizedBox(height: 8),
            Text(switch (status) {
              'validated' =>
                'The effective configuration passes the installed rules.',
              'unconfigured' =>
                'Deployment is allowed without a schema. No typed rules were checked.',
              _ =>
                'Resolve the issues below before exporting or publishing a release.',
            }, style: small),
            for (final issue in issues.where((i) => i['rule'] == 0))
              Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Text(
                  _issue(issue),
                  style: label.copyWith(color: _blocked),
                ),
              ),
            if (rules.isNotEmpty) ...[
              const SizedBox(height: 16),
              ClipRRect(
                borderRadius: BorderRadius.circular(4),
                child: SizedBox(
                  height: 6,
                  child: Row(
                    children: [
                      for (final segment in [
                        (passed, green),
                        (absent, line),
                        (failing.length, _blocked),
                      ])
                        if (segment.$1 > 0)
                          Expanded(
                            flex: segment.$1,
                            child: ColoredBox(
                              color: segment.$2,
                              child: const SizedBox.expand(),
                            ),
                          ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 8,
                runSpacing: 6,
                children: [
                  Text(
                    '$passed passed  ·  ${failing.length} failed  ·  $absent optional absent',
                    style: label,
                  ),
                  if (failing.isNotEmpty)
                    FilterChip(
                      label: const Text('Failed only', style: label),
                      selected: failures,
                      onSelected: (v) => setState(() => failures = v),
                    ),
                ],
              ),
              for (final (index, rule) in rules.indexed)
                if (!failures ||
                    failing.isEmpty ||
                    failing.containsKey(index + 1)) ...[
                  const Divider(height: 24),
                  _rule(rule, index + 1, failing[index + 1]),
                ],
            ],
          ],
        ),
      ),
    );
  }

  Widget _rule(Json rule, int index, Json? issue) {
    final missing = rule['origin'] == 'absent';
    final layers = (rule['sources'] as Json).values.toSet();
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(
          issue != null
              ? LucideIcons.circleAlert
              : missing
              ? LucideIcons.circleMinus
              : LucideIcons.circleCheck,
          size: 18,
          color: issue != null
              ? _blocked
              : missing
              ? muted
              : green,
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 10,
                runSpacing: 5,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    rule['name'],
                    style: mono.copyWith(
                      color: ink,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text('${rule["origin"]}', style: small),
                ],
              ),
              const SizedBox(height: 4),
              Text(_constraints(rule), style: label),
              const SizedBox(height: 4),
              Text(
                'Rule $index  ·  ${schemaLayers.keys.where(layers.contains).map((k) => schemaLayers[k]).join(" / ")}',
                style: small,
              ),
              if (issue != null)
                Padding(
                  padding: const EdgeInsets.only(top: 5),
                  child: Text(
                    _issue(issue),
                    style: label.copyWith(color: _blocked),
                  ),
                ),
            ],
          ),
        ),
      ],
    );
  }
}
