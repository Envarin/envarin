part of 'dashboard.dart';

extension _Sections on _DashboardState {
  Widget environments(double w) => panel(
    Column(
      children: [
        for (final env in Environment.values) ...[
          ListTile(
            contentPadding: const EdgeInsets.symmetric(
              horizontal: 23,
              vertical: 10,
            ),
            leading: dot(env),
            title: Text(env.label, style: label),
            subtitle: Text(
              '${ws.entries(env).length} entries · ${ws.actor.canEdit(env) ? "Can edit" : "Read only"}',
              style: small,
            ),
            trailing: const Icon(LucideIcons.chevronRight, size: 18),
            onTap: () => navigate(Section.config, env: env),
          ),
          if (env != Environment.values.last)
            const Divider(height: 1, color: line),
        ],
      ],
    ),
  );

  Widget access(double w) => panel(
    Padding(
      padding: const EdgeInsets.all(21),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Demo identities',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 8),
          const Text(
            'Choose who you are acting as. These local profiles simulate access without signing in.',
            style: TextStyle(color: muted, height: 1.55),
          ),
          for (final actor in Actor.values) ...[
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 19),
              child: Divider(color: line, height: 1),
            ),
            Wrap(
              spacing: 12,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text('${actor.name} · ${actor.role}', style: label),
                if (actor == ws.actor)
                  pill('Active', green, const Color(0xffe6f8f2))
                else
                  OutlinedButton(
                    onPressed: () => navigate(Section.access, actor: actor),
                    child: const Text('Switch identity'),
                  ),
              ],
            ),
            const SizedBox(height: 9),
            Text(
              actor == Actor.owner
                  ? 'Read and edit variables and secrets, compare environments and export the complete configuration.'
                  : 'Read variables and compare entries in all environments. Edit non-secret variables outside production. Secret values and exports are restricted.',
              style: const TextStyle(color: muted, height: 1.55),
            ),
          ],
        ],
      ),
    ),
  );

  Widget activity(double w) => panel(
    Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Padding(
          padding: EdgeInsets.all(20),
          child: Text(
            'This session only · Key names and values are omitted.',
            style: TextStyle(color: muted),
          ),
        ),
        for (final event in ws.events) ...[
          const Divider(height: 1, color: line),
          ListTile(
            leading: const Icon(LucideIcons.history, size: 17),
            title: Text(event.action, style: label),
            subtitle: Text(
              '${event.actor} · ${event.environment}',
              style: small,
            ),
            trailing: Text(age(event.time), style: small),
          ),
        ],
      ],
    ),
  );

  Widget compare(double w) {
    final rows = ws
        .compare(other)
        .entries
        .where((e) => !differencesOnly || e.value != Difference.equal);
    return panel(
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.all(20),
            child: Wrap(
              spacing: 20,
              runSpacing: 10,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                picker(ws.env, (e) => navigate(Section.compare, env: e)),
                const Icon(LucideIcons.arrowRightLeft, size: 17),
                picker(
                  other,
                  (e) => change(() => other = e),
                  excludeCurrent: true,
                ),
                FilterChip(
                  selected: differencesOnly,
                  onSelected: (v) => change(() => differencesOnly = v),
                  label: const Text('Differences only', style: label),
                ),
              ],
            ),
          ),
          const Padding(
            padding: EdgeInsets.fromLTRB(20, 0, 20, 20),
            child: Text(
              'Values are compared locally without displaying them.',
              style: small,
            ),
          ),
          if (rows.isEmpty)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Text('No entries to compare.'),
            ),
          for (final item in rows) ...[
            const Divider(height: 1, color: line),
            Padding(
              padding: const EdgeInsets.all(16),
              child: Wrap(
                alignment: WrapAlignment.spaceBetween,
                spacing: 10,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(item.key, style: mono),
                  switch (item.value) {
                    Difference.equal => pill(
                      'Match',
                      green,
                      const Color(0xffe6f8f2),
                    ),
                    Difference.changed => pill(
                      'Different',
                      const Color(0xff96540b),
                      const Color(0xfffff3dc),
                    ),
                    Difference.onlyHere => pill(
                      'Only in ${ws.env.label}',
                      blue,
                      sky,
                    ),
                    Difference.onlyThere => pill(
                      'Only in ${other.label}',
                      blue,
                      sky,
                    ),
                  },
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}
