part of 'screen.dart';

String _auditTime(int seconds) =>
    '${DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true).toIso8601String().substring(0, 16).replaceFirst("T", " ")} UTC';

const _amber = Color(0xff985409);
String witnessAge(int observed, DateTime now) {
  final age = now.millisecondsSinceEpoch ~/ 1000 - observed;
  if (age < 0) return 'Clock mismatch';
  if (age > 300) return 'Stale checkpoint';
  return 'Recent checkpoint';
}

class AuditDashboard extends StatefulWidget {
  final String project;
  final List<AuditEvent> events;
  final List<Json> readers;
  final Map<String, String> environments;
  final Json report;
  final DateTime now;
  final VoidCallback witness, verify, save;
  const AuditDashboard({
    super.key,
    required this.project,
    required this.events,
    required this.readers,
    required this.environments,
    required this.report,
    required this.now,
    required this.witness,
    required this.verify,
    required this.save,
  });
  @override
  State<AuditDashboard> createState() => _AuditDashboardState();
}

class _AuditDashboardState extends State<AuditDashboard> {
  String query = '', env = '', kind = '', section = 'History';
  int offset = 0;
  static const size = 12;
  Json? get checkpoint => widget.report['witness'];
  int get covered => checkpoint?['height'] ?? 0;
  String name(String id) =>
      id == '-' ? 'Project' : widget.environments[id] ?? id;
  String title(String value) {
    final words = value.replaceAll(RegExp('[-.]'), ' ');
    return words[0].toUpperCase() + words.substring(1);
  }

  Widget badge(String text, Color color, IconData icon) =>
      pill(text, color, color.withValues(alpha: .08), icon: icon);

  @override
  Widget build(BuildContext context) {
    final count = widget.events.length;
    final proof = checkpoint;
    final age = proof == null
        ? 'No witness evidence'
        : witnessAge(proof['observed'], widget.now);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        panel(
          Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 12,
                  runSpacing: 10,
                  children: [
                    Text(widget.project, style: label.copyWith(fontSize: 18)),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        badge('Chain verified', green, LucideIcons.shieldCheck),
                        badge(
                          age,
                          age == 'Recent checkpoint' ? blue : _amber,
                          LucideIcons.clock,
                        ),
                      ],
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  spacing: 12,
                  runSpacing: 6,
                  children: [
                    Text('$covered of $count events witnessed', style: label),
                    Text(
                      covered == count
                          ? 'All events covered'
                          : '${count - covered} awaiting independent verification',
                      style: small,
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                LinearProgressIndicator(
                  value: count == 0 ? 0 : covered / count,
                  minHeight: 6,
                  color: blue,
                  backgroundColor: line,
                  borderRadius: BorderRadius.circular(4),
                ),
                const SizedBox(height: 12),
                Text(
                  'Checked ${_auditTime(widget.report["observed"])}  ·  ${widget.report["expired"]} expired  ·  Witness assignments  ${widget.readers.length}',
                  style: small,
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            action(LucideIcons.shieldCheck, 'Check witness', widget.witness),
            action(LucideIcons.fileCheck, 'Verify package', widget.verify),
            action(
              LucideIcons.download,
              'Download evidence',
              widget.save,
              primary: true,
            ),
          ],
        ),
        const SizedBox(height: 18),
        Wrap(
          spacing: 5,
          children: [
            for (final tab in ['History', 'Witnesses', 'Retention'])
              TextButton(
                style: TextButton.styleFrom(
                  backgroundColor: section == tab
                      ? const Color(0xffe2ebff)
                      : null,
                  foregroundColor: section == tab ? blue : muted,
                ),
                onPressed: () => setState(() => section = tab),
                child: Text(tab),
              ),
          ],
        ),
        const SizedBox(height: 12),
        if (section == 'History')
          ...history()
        else if (section == 'Witnesses')
          ...witnesses()
        else
          ...retention(),
      ],
    );
  }

  Widget filter(
    String hint,
    String selected,
    Map<String, String> names,
    ValueChanged<String> update,
  ) => SizedBox(
    width: 198,
    child: DropdownButtonFormField<String>(
      key: ValueKey((hint, selected)),
      initialValue: selected,
      isExpanded: true,
      style: label.copyWith(color: ink, fontFamily: 'Inter'),
      decoration: const InputDecoration(
        contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 12),
      ),
      items: [
        DropdownMenuItem(value: '', child: Text(hint)),
        for (final e in names.entries)
          DropdownMenuItem(
            value: e.key,
            child: Text(e.value, overflow: TextOverflow.ellipsis),
          ),
      ],
      onChanged: (v) => setState(() {
        update(v!);
        offset = 0;
      }),
    ),
  );

  List<Widget> history() {
    final matches = widget.events.reversed.where((e) {
      if (kind != '' && kind != e.action || env != '' && e.environment != env)
        return false;
      if (query.isEmpty) return true;
      return [
        e.action,
        title(e.action),
        name(e.environment),
        '#${e.number}',
        e.timestamp,
        ...e.details.values,
      ].any((v) => v.toLowerCase().contains(query));
    }).toList();
    final actions = widget.events.map((e) => e.action).toSet().toList()..sort();
    final scopes = widget.events.map((e) => e.environment).toSet().toList()
      ..sort();
    return [
      Wrap(
        spacing: 10,
        runSpacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          SizedBox(
            width: 274,
            child: TextFormField(
              initialValue: query,
              style: label,
              decoration: const InputDecoration(
                hintText: 'Search events, dates or IDs',
                prefixIcon: Icon(LucideIcons.search, size: 17),
              ),
              onChanged: (v) => setState(() {
                query = v.toLowerCase().trim();
                offset = 0;
              }),
            ),
          ),
          filter('All environments', env, {
            for (final id in scopes) id: name(id),
          }, (v) => env = v),
          filter('All actions', kind, {
            for (final a in actions) a: title(a),
          }, (v) => kind = v),
        ],
      ),
      const SizedBox(height: 12),
      if (matches.isEmpty)
        const Text('No matching events', style: small)
      else ...[
        Text(
          '${offset + 1}–${min(offset + size, matches.length)} of ${matches.length} events  ·  Newest first  ·  UTC',
          style: small,
        ),
        const SizedBox(height: 8),
        panel(
          Column(
            children: [
              for (final e in matches.skip(offset).take(size)) ...[
                if (e != matches[offset]) const Divider(height: 1),
                ExpansionTile(
                  key: ValueKey(e.number),
                  shape: const Border(),
                  tilePadding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 4,
                  ),
                  leading: Tooltip(
                    message: e.number <= covered
                        ? 'Witnessed'
                        : 'Awaiting witness',
                    child: Icon(
                      e.expired
                          ? LucideIcons.archive
                          : e.number <= covered
                          ? LucideIcons.shieldCheck
                          : LucideIcons.clock,
                      size: 19,
                      color: e.expired
                          ? muted
                          : e.number <= covered
                          ? green
                          : _amber,
                    ),
                  ),
                  title: Wrap(
                    spacing: 10,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        '#${e.number}',
                        style: mono.copyWith(color: muted, fontSize: 12),
                      ),
                      Text(
                        e.expired ? 'Expired event' : title(e.action),
                        style: label,
                      ),
                      if (!e.expired && !e.control && e.fields[9] != '0')
                        Text('Revision ${e.fields[9]}', style: small),
                    ],
                  ),
                  subtitle: Text(
                    '${e.timestamp}  ·  ${name(e.environment)}',
                    style: small,
                  ),
                  children: [
                    facts({
                      'Coverage': e.number <= covered
                          ? 'Witnessed'
                          : 'Awaiting witness',
                      ...e.details,
                    }),
                  ],
                ),
              ],
            ],
          ),
        ),
        if (matches.length > size)
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            children: [
              TextButton(
                onPressed: offset == 0
                    ? null
                    : () => setState(() => offset -= size),
                child: const Text('Newer'),
              ),
              TextButton(
                onPressed: offset + size >= matches.length
                    ? null
                    : () => setState(() => offset += size),
                child: const Text('Older'),
              ),
            ],
          ),
      ],
    ];
  }

  Widget facts(Map<String, String> entries) => Padding(
    padding: const EdgeInsets.fromLTRB(18, 8, 18, 16),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (final entry in entries.entries) ...[
          const SizedBox(height: 6),
          Text(entry.key, style: small),
          SelectableText(entry.value, style: mono.copyWith(fontSize: 12)),
        ],
      ],
    ),
  );

  List<Widget> witnesses() {
    final proof = checkpoint;
    return [
      const Text('Independent evidence', style: label),
      const SizedBox(height: 6),
      const Text(
        'Check a signed archive using the pin supplied by the witness operator. Reader access alone cannot confirm coverage. Checkpoints older than five minutes are marked stale.',
        style: small,
      ),
      const SizedBox(height: 12),
      panel(
        facts({
          'Project ID': widget.report['project'],
          'Owner device pin': widget.report['owner'],
          'Project root at event ${widget.events.length}':
              widget.report['head']['root'],
          if (proof != null) ...{
            'Signed checkpoint':
                'Event $covered  ·  ${_auditTime(proof["observed"])}',
            'Witness key pin': proof['pin'],
            'Reader at observation': proof['reader'],
          } else
            'Signed checkpoint': 'No archive checked in this session',
        }),
      ),
      const SizedBox(height: 16),
      const Text('Reader assignments reported by the service', style: label),
      if (widget.readers.isEmpty)
        const Text('No current assignments', style: small),
      for (final reader in widget.readers) ...[
        const SizedBox(height: 8),
        panel(
          ListTile(
            title: Text(reader['client_id'], style: label),
            subtitle: Text(
              '${reader["id"]}\nExpires ${reader["expires"]}',
              style: small,
            ),
            trailing:
                DateTime.tryParse(reader['expires'])?.isAfter(widget.now) ==
                    true
                ? badge('Authorized', blue, LucideIcons.keyRound)
                : badge('Expired', _amber, LucideIcons.clock),
          ),
        ),
      ],
    ];
  }

  List<Widget> retention() {
    final policies = widget.report['policies'] as Json;
    return [
      const Text('Signed retention decisions', style: label),
      const SizedBox(height: 6),
      Text(
        '${widget.report["expired"]} expired events retain only their commitments. Periods and legal holds reflect the decisions replayed on this device.',
        style: small,
      ),
      for (final id in {
        ...widget.environments.keys.where((v) => v != 'base'),
        ...policies.keys,
      }) ...[
        const SizedBox(height: 10),
        panel(
          ListTile(
            leading: const Icon(LucideIcons.archive),
            title: Text(name(id), style: label),
            subtitle: Text(id, style: small),
            trailing: Text(
              '${policies[id]?["days"] == null ? "No period set" : "${policies[id]["days"]} days"}  ·  ${policies[id]?["holds"] ?? 0} holds',
              style: label,
            ),
          ),
        ),
      ],
    ];
  }
}
