part of 'dashboard.dart';

extension _Config on _DashboardState {
  void reveal(Entry row) {
    final open = shown?.id != row.id;
    hide();
    if (open) {
      final text = ws.access(row.id);
      change(() => shown = (id: row.id, value: text));
      _timer = Timer(const Duration(seconds: 15), hide);
    }
  }

  Future<void> copyValue(Entry row) async {
    hide();
    if (row.secret &&
        !await confirm(
          'Copy secret?',
          'The plaintext value will be available to other apps and may be saved by clipboard history.',
          'Copy secret',
        ))
      return;
    if (!mounted) return;
    try {
      await Clipboard.setData(
        ClipboardData(text: ws.access(row.id, copy: true)),
      );
      message('Value copied');
    } catch (_) {
      message('Could not copy the value');
    }
  }

  Widget picker(
    Environment value,
    ValueChanged<Environment> onChange, {
    bool light = false,
    bool excludeCurrent = false,
  }) {
    return PopupMenuButton<Environment>(
      position: PopupMenuPosition.under,
      tooltip: 'Select environment',
      onOpened: hide,
      onSelected: onChange,
      itemBuilder: (_) => [
        for (final env in Environment.values)
          if (!excludeCurrent || env != ws.env)
            PopupMenuItem(
              value: env,
              child: Row(
                children: [
                  dot(env),
                  const SizedBox(width: 12),
                  Text(env.label, style: label),
                  const Spacer(),
                  if (env == value)
                    const Icon(LucideIcons.check, size: 16, color: blue),
                ],
              ),
            ),
      ],
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            dot(value),
            const SizedBox(width: 11),
            Text(
              value.label,
              style: light
                  ? const TextStyle(
                      color: Colors.white,
                      fontSize: 23,
                      fontWeight: FontWeight.w600,
                      letterSpacing: -.55,
                    )
                  : label,
            ),
            const SizedBox(width: 10),
            Icon(
              LucideIcons.chevronDown,
              color: light ? Colors.white : muted,
              size: light ? 19 : 15,
            ),
          ],
        ),
      ),
    );
  }

  Widget dot(Environment env) => Container(
    width: 10,
    height: 10,
    decoration: BoxDecoration(
      color: tint(env),
      shape: BoxShape.circle,
      boxShadow: [
        BoxShadow(color: tint(env).withValues(alpha: .14), spreadRadius: 4),
      ],
    ),
  );

  Widget banner(double w, List<Entry> all) {
    final secrets = all.where((e) => e.secret).length;
    final compact = w < 510;
    Widget metric(IconData icon, String name) => Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (w > 410) ...[
          Icon(icon, color: const Color(0xff9cbefb), size: 15),
          const SizedBox(width: 7),
        ],
        Text(
          name,
          style: TextStyle(
            color: const Color(0xffd9e7ff),
            fontSize: compact ? 11.5 : 13,
            fontWeight: FontWeight.w500,
          ),
        ),
      ],
    );
    Widget divider() => Container(
      width: 1,
      height: 14,
      color: Colors.white24,
      margin: EdgeInsets.symmetric(horizontal: compact ? 9 : 17),
    );
    return Container(
      clipBehavior: Clip.antiAlias,
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(13),
        gradient: const LinearGradient(
          colors: [Color(0xff132747), Color(0xff153264), Color(0xff164688)],
          begin: Alignment.bottomLeft,
          end: Alignment.topRight,
        ),
      ),
      child: Stack(
        children: [
          Positioned.fill(
            left: w * .28,
            child: Opacity(
              opacity: compact ? .32 : 1,
              child: const CustomPaint(painter: Terrain()),
            ),
          ),
          Padding(
            padding: EdgeInsets.symmetric(
              vertical: 21,
              horizontal: compact ? 18 : 26,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                picker(
                  ws.env,
                  (e) => navigate(Section.config, env: e),
                  light: true,
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    metric(
                      LucideIcons.braces,
                      '${all.length - secrets} variables',
                    ),
                    divider(),
                    metric(LucideIcons.lockKeyhole, '$secrets secrets'),
                    divider(),
                    metric(LucideIcons.gitBranch, 'Revision ${ws.revision}'),
                  ],
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget configuration(double w) {
    final all = ws.entries();
    final rows = all
        .where(
          (r) =>
              r.name.toLowerCase().contains(query.toLowerCase()) &&
              (filter == 'All types' || r.secret == (filter == 'Secrets')),
        )
        .toList();
    rows.sort((a, b) {
      final order = sort == 'Key'
          ? a.name.compareTo(b.name)
          : a.updated.compareTo(b.updated);
      return descending ? -order : order;
    });
    const count = 8;
    final start = count * page;
    final visible = rows.skip(start).take(count).toList();
    final compact = w < 680;
    final pad = w < 480 ? 13.0 : 21.0;
    final textSearch = TextField(
      controller: _search,
      focusNode: _focus,
      onChanged: (text) => change(() {
        query = text;
        page = 0;
      }),
      style: const TextStyle(fontSize: 13.5),
      decoration: InputDecoration(
        prefixIcon: const Icon(LucideIcons.search, size: 17, color: muted),
        prefixIconConstraints: const BoxConstraints.tightFor(width: 40),
        hintText: w < 420 ? 'Search keys' : 'Search by key',
        contentPadding: const EdgeInsets.symmetric(vertical: 12),
        suffixIconConstraints: const BoxConstraints(minWidth: 36),
        suffixIcon: query.isNotEmpty
            ? tool(
                LucideIcons.x,
                'Clear search',
                () => change(() {
                  _search.clear();
                  query = '';
                  page = 0;
                }),
                size: 15,
              )
            : w < 590
            ? null
            : Container(
                padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 2),
                margin: const EdgeInsets.only(right: 10),
                decoration: BoxDecoration(
                  color: sky,
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(color: line),
                ),
                child: Text(
                  Theme.of(context).platform == TargetPlatform.macOS
                      ? '⌘ K'
                      : 'Ctrl K',
                  style: small.copyWith(fontSize: 11),
                ),
              ),
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        banner(w, all),
        const SizedBox(height: 23),
        panel(
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: EdgeInsets.symmetric(horizontal: pad, vertical: 17),
                child: Row(
                  children: [
                    Expanded(
                      child: Align(
                        alignment: Alignment.centerLeft,
                        child: ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 355),
                          child: textSearch,
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    PopupMenuButton<String>(
                      tooltip: 'Filter by type',
                      onOpened: hide,
                      position: PopupMenuPosition.under,
                      onSelected: (s) => change(() {
                        filter = s;
                        page = 0;
                      }),
                      itemBuilder: (_) => [
                        for (final s in ['All types', 'Variables', 'Secrets'])
                          CheckedPopupMenuItem(
                            value: s,
                            checked: s == filter,
                            child: Text(s),
                          ),
                      ],
                      child: Container(
                        height: 41,
                        padding: const EdgeInsets.symmetric(horizontal: 13),
                        decoration: BoxDecoration(
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(
                            color: filter == 'All types' ? line : blue,
                          ),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              LucideIcons.listFilter,
                              size: 16,
                              color: filter == 'All types' ? ink : blue,
                            ),
                            if (w > 398) ...[
                              const SizedBox(width: 8),
                              Text(filter, style: label),
                              const SizedBox(width: 10),
                              const Icon(
                                LucideIcons.chevronDown,
                                size: 14,
                                color: muted,
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                    if (w >= 760) ...[
                      const SizedBox(width: 15),
                      Container(height: 22, width: 1, color: line),
                      const SizedBox(width: 8),
                      TextButton.icon(
                        onPressed: () => navigate(Section.compare),
                        icon: const Icon(LucideIcons.arrowRightLeft, size: 15),
                        label: const Text('Compare', style: label),
                      ),
                    ],
                  ],
                ),
              ),
              if (!compact)
                Container(
                  height: 43,
                  padding: EdgeInsets.symmetric(horizontal: pad),
                  decoration: const BoxDecoration(
                    color: Color(0xfff8fafd),
                    border: Border.symmetric(
                      horizontal: BorderSide(color: line),
                    ),
                  ),
                  child: Row(
                    children: [
                      Expanded(flex: 38, child: sortHeader('Key')),
                      const Expanded(
                        flex: 49,
                        child: Text(
                          'Value',
                          style: TextStyle(
                            color: muted,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      const Expanded(
                        flex: 22,
                        child: Text(
                          'Type',
                          style: TextStyle(
                            color: muted,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      SizedBox(
                        width: w < 800 ? 89 : 109,
                        child: sortHeader('Updated'),
                      ),
                      const SizedBox(width: 35),
                    ],
                  ),
                ),
              if (rows.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(
                    vertical: 40,
                    horizontal: 20,
                  ),
                  child: Column(
                    children: [
                      const Icon(LucideIcons.searchX, size: 28),
                      const SizedBox(height: 9),
                      Text(
                        all.isEmpty
                            ? 'No entries in this environment'
                            : 'No matching keys',
                        style: label,
                      ),
                      if (all.isNotEmpty)
                        TextButton(
                          onPressed: () => navigate(Section.config),
                          child: const Text('Reset filters'),
                        ),
                    ],
                  ),
                ),
              for (final row in visible) entryRow(w, row, pad),
              if (rows.isNotEmpty)
                Padding(
                  padding: EdgeInsets.symmetric(vertical: 10, horizontal: pad),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          '${start + 1}–${start + visible.length} of ${rows.length} entries',
                          style: small,
                        ),
                      ),
                      IconButton(
                        tooltip: 'Previous page',
                        onPressed: page == 0
                            ? null
                            : () => change(() => page--),
                        icon: const Icon(LucideIcons.chevronLeft, size: 17),
                      ),
                      Text(
                        '${page + 1} / ${(rows.length / count).ceil()}',
                        style: label,
                      ),
                      IconButton(
                        tooltip: 'Next page',
                        onPressed: start + count >= rows.length
                            ? null
                            : () => change(() => page++),
                        icon: const Icon(LucideIcons.chevronRight, size: 17),
                      ),
                    ],
                  ),
                ),
            ],
          ),
        ),
      ],
    );
  }

  Widget sortHeader(String name) => Align(
    alignment: Alignment.centerLeft,
    child: InkWell(
      onTap: () => change(() {
        descending = sort == name ? !descending : name == 'Updated';
        sort = name;
        page = 0;
      }),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              name,
              style: const TextStyle(
                color: muted,
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(width: 6),
            Icon(
              sort != name
                  ? LucideIcons.arrowUpDown
                  : descending
                  ? LucideIcons.arrowDown
                  : LucideIcons.arrowUp,
              size: 13,
              color: sort == name ? blue : muted,
            ),
          ],
        ),
      ),
    ),
  );

  Widget entryRow(double w, Entry row, double pad) {
    final compact = w < 680;
    final isOpen = shown?.id == row.id;
    final allowed = ws.owner || !row.secret;
    final edit = ws.canEdit && allowed;
    final keyText = Text(
      row.name,
      style: mono.copyWith(color: ink, fontSize: w < 790 ? 12 : 13),
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
    );
    final value = Row(
      children: [
        Expanded(
          child: row.secret && !isOpen
              ? const Text(
                  '••••••••••••',
                  semanticsLabel: 'Secret hidden',
                  maxLines: 1,
                  overflow: TextOverflow.clip,
                  style: TextStyle(
                    letterSpacing: 1.75,
                    fontWeight: FontWeight.w700,
                    fontSize: 13,
                    color: Color(0xff7988a1),
                  ),
                )
              : Text(
                  row.value ?? shown!.value,
                  style: mono.copyWith(
                    color: const Color(0xff50617c),
                    fontSize: 12.5,
                  ),
                  maxLines: isOpen ? null : 1,
                  overflow: isOpen
                      ? TextOverflow.visible
                      : TextOverflow.ellipsis,
                ),
        ),
        if (row.secret && allowed)
          tool(
            isOpen ? LucideIcons.eyeOff : LucideIcons.eye,
            isOpen ? 'Hide secret' : 'Reveal for 15 seconds',
            () => reveal(row),
            size: 16,
          ),
        if (allowed)
          tool(LucideIcons.copy, 'Copy value', () => copyValue(row), size: 15)
        else
          const Tooltip(
            message: 'Secret value restricted',
            child: Padding(
              padding: EdgeInsets.all(8),
              child: Icon(LucideIcons.lockKeyhole, size: 15, color: muted),
            ),
          ),
        if (!compact) SizedBox(width: w < 850 ? 12 : 26),
      ],
    );
    final more = PopupMenuButton<String>(
      tooltip: 'Entry options',
      position: PopupMenuPosition.under,
      onOpened: hide,
      onSelected: (s) {
        if (s == 'Edit') editor(row);
        if (s == 'Delete') delete(row);
        if (s == 'Details') details(row);
        if (s == 'Copy key') copyKey(row);
      },
      itemBuilder: (_) => [
        for (final s in [
          'Details',
          'Copy key',
          if (edit) ...['Edit', 'Delete'],
        ])
          PopupMenuItem(
            value: s,
            child: Text(
              s,
              style: label.copyWith(
                color: s == 'Delete' ? Colors.red.shade800 : ink,
              ),
            ),
          ),
      ],
      child: const SizedBox.square(
        dimension: 34,
        child: Icon(LucideIcons.ellipsis, color: muted, size: 19),
      ),
    );
    return InkWell(
      onTap: () => details(row),
      child: Container(
        padding: EdgeInsets.symmetric(
          horizontal: pad,
          vertical: compact || isOpen ? 9 : 0,
        ),
        constraints: const BoxConstraints(minHeight: 57),
        decoration: const BoxDecoration(
          border: Border(bottom: BorderSide(color: Color(0xffe9edf4))),
        ),
        child: compact
            ? Column(
                children: [
                  Row(
                    children: [
                      Expanded(child: keyText),
                      kind(row.secret),
                      more,
                    ],
                  ),
                  value,
                ],
              )
            : Row(
                children: [
                  Expanded(
                    flex: 38,
                    child: Padding(
                      padding: const EdgeInsets.only(right: 8),
                      child: keyText,
                    ),
                  ),
                  Expanded(flex: 49, child: value),
                  Expanded(
                    flex: 22,
                    child: Align(
                      alignment: Alignment.centerLeft,
                      child: kind(row.secret),
                    ),
                  ),
                  SizedBox(
                    width: w < 800 ? 89 : 109,
                    child: Text(age(row.updated), style: small),
                  ),
                  more,
                ],
              ),
      ),
    );
  }
}
