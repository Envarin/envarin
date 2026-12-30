part of 'screen.dart';

const _differences = {
  'added': 'Added',
  'removed': 'Removed',
  'type': 'Type changed',
  'changed': 'Value changed',
  'source': 'Source changed',
  'same': 'Match',
};
const _metadataLabels = {
  'title': 'Title',
  'references': 'References',
  'defaults': 'Reference defaults',
  'schemas': 'Schemas',
  'agents': 'Agent bindings',
  'declarations': 'Local entries',
};
String _metadata(Json result) => [
  for (final entry in _metadataLabels.entries)
    if (result['metadata'][entry.key] == true) entry.value,
].join('  ·  ');

String _origin(Json? side, bool showKind) {
  if (side == null) return 'Absent';
  final ref = side['source'] as String?;
  final origin = showKind
      ? '${side["kind"]} · ${side["origin"]}'
      : side['origin'];
  return ref == null
      ? origin
      : '$origin · ${ref.substring(0, 8)} r${side["revision"]}';
}

class DifferenceRow extends StatelessWidget {
  final Json row;
  const DifferenceRow(this.row, {super.key});
  @override
  Widget build(BuildContext context) {
    final status = row['status'];
    final secret =
        row['before']?['kind'] == 'secret' || row['after']?['kind'] == 'secret';
    final color = switch (status) {
      'same' => green,
      'added' => blue,
      'removed' => Colors.red.shade800,
      _ => const Color(0xff925410),
    };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 11),
      child: Wrap(
        alignment: WrapAlignment.spaceBetween,
        spacing: 10,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                secret ? LucideIcons.lockKeyhole : LucideIcons.braces,
                size: 17,
                color: secret ? const Color(0xff7146c7) : muted,
              ),
              const SizedBox(width: 11),
              Flexible(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(row['name'], style: mono.copyWith(color: ink)),
                    const SizedBox(height: 4),
                    Text(
                      '${_origin(row["before"], status == "type")}  →  ${_origin(row["after"], status == "type")}',
                      style: small,
                    ),
                  ],
                ),
              ),
            ],
          ),
          pill(_differences[status]!, color, color.withValues(alpha: .085)),
        ],
      ),
    );
  }
}

class ComparisonView extends StatefulWidget {
  final Json result;
  final bool showMetadata;
  const ComparisonView({
    super.key,
    required this.result,
    required this.showMetadata,
  });
  @override
  State<ComparisonView> createState() => _ComparisonState();
}

class _ComparisonState extends State<ComparisonView> {
  bool changesOnly = true;
  @override
  Widget build(BuildContext context) {
    final rows = (widget.result['rows'] as List).cast<Json>();
    final changes = rows.where((r) => r['status'] != 'same');
    final shown = changesOnly ? changes : rows;
    final metadata = _metadata(widget.result);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 16,
          runSpacing: 8,
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              '${changes.length} of ${rows.length} entries differ',
              style: label.copyWith(fontSize: 15),
            ),
            FilterChip(
              selected: changesOnly,
              label: const Text('Differences only', style: label),
              onSelected: (value) => setState(() => changesOnly = value),
            ),
          ],
        ),
        const SizedBox(height: 6),
        const Text(
          'Effective entries are compared locally by name. Values stay hidden. A source change means the value matches but its origin or entry identity differs.',
          style: small,
        ),
        if (widget.showMetadata && metadata.isNotEmpty) ...[
          const SizedBox(height: 10),
          Text('Set-wide changes  ·  $metadata', style: label),
        ],
        const SizedBox(height: 14),
        if (shown.isEmpty)
          Text(
            rows.isEmpty
                ? 'No effective entries on either side.'
                : 'No differences in these effective entries.',
            style: label,
          ),
        for (final row in shown) ...[
          const Divider(height: 1),
          DifferenceRow(row),
        ],
      ],
    );
  }
}

class RollbackDialog extends StatefulWidget {
  final int source, active;
  final String target;
  final List<Json> impact;
  final Map<String, String> environments;
  const RollbackDialog({
    super.key,
    required this.source,
    required this.active,
    required this.target,
    required this.impact,
    required this.environments,
  });
  @override
  State<RollbackDialog> createState() => _RollbackState();
}

class _RollbackState extends State<RollbackDialog> {
  final form = GlobalKey<FormState>();
  String message = '';
  bool confirmed = false;
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Preview rollback'),
    scrollable: true,
    content: SizedBox(
      width: 580,
      child: Form(
        key: form,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              'Restore revision ${widget.source} as revision ${widget.active + 1}',
              style: label.copyWith(fontSize: 16),
            ),
            const SizedBox(height: 8),
            const Text(
              'This applies to the whole set across all environments. Earlier revisions remain in history. Current schemas, reference defaults and Agent bindings stay in place. Live references resolve again.',
              style: small,
            ),
            const SizedBox(height: 10),
            const Text(
              'Base changes also affect environments that inherit those entries. Values stay hidden.',
              style: small,
            ),
            for (final set in widget.impact.where(
              (s) => s['set'] == widget.target,
            ))
              affectedSet(set, widget.target, widget.environments),
            for (final set in widget.impact.where(
              (s) => s['set'] != widget.target,
            ))
              affectedSet(set, widget.target, widget.environments),
            const SizedBox(height: 18),
            _changeNote((v) => message = v),
            const SizedBox(height: 10),
            const Text(
              'Current publication and sharing rules apply. This may publish immediately and redistribute older secrets to eligible recipients. Revoked grants remain revoked.',
              style: small,
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              title: const Text(
                'I reviewed the affected sets and the risk of restoring old credentials.',
                style: label,
              ),
              value: confirmed,
              onChanged: (v) => setState(() => confirmed = v == true),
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
        onPressed: !confirmed
            ? null
            : () {
                if (form.currentState!.validate())
                  Navigator.pop(context, message);
              },
        child: const Text('Submit rollback'),
      ),
    ],
  );
}

Widget affectedSet(
  Json set,
  String targetId,
  Map<String, String> environments,
) {
  final scopes = set['impact'] as Json;
  final metadata = _metadata(set);
  final target = set['set'] == targetId;
  return Padding(
    padding: const EdgeInsets.only(top: 12),
    child: panel(
      Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              '${set["title"]}  ·  Revision ${set["revision"]}',
              style: label.copyWith(fontSize: 15),
            ),
            const SizedBox(height: 5),
            Text(
              '${target ? "Target" : "Dependent set"}  ·  ${set["set"]}',
              style: small,
            ),
            if (metadata.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(metadata, style: label),
            ],
            if (scopes.isEmpty) ...[
              const SizedBox(height: 10),
              const Text('No effective entry differences.', style: small),
            ],
            for (final e in scopes.entries)
              ExpansionTile(
                key: PageStorageKey('${set["set"]}/${e.key}'),
                tilePadding: EdgeInsets.zero,
                initiallyExpanded: target && scopes.length == 1,
                expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
                title: Text(
                  '${environments[e.key] ?? e.key}  ·  ${e.value.length} ${e.value.length == 1 ? "difference" : "differences"}',
                  style: label,
                ),
                children: [for (final row in e.value) DifferenceRow(row)],
              ),
          ],
        ),
      ),
    ),
  );
}
