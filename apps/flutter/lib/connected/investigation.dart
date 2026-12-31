part of 'screen.dart';

extension _Investigations on _ConnectedState {
  Future<void> startRelationship() async {
    final incoming = await ws.accessList();
    if (!mounted || session == null) return;
    if (incoming.any(activeIncoming)) {
      clear();
      page = PageId.investigate;
      rows = incoming;
    } else if (ws.membership!['owner'] == true) {
      await load(PageId.dashboard);
    } else {
      clear();
      page = PageId.sharing;
      rows = incoming;
    }
  }

  List<Widget> investigations() {
    final selected = selectedInvite;
    if (receivedGrant != null) return sharing();
    if (selected != null) {
      return [
        Heading(
          _route(selected),
          'Choose a configuration set  ·  ${_terms(selected)}',
        ),
        for (final grant in availableShares)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: panel(
              ListTile(
                title: Text(grant['title'] ?? 'Shared set', style: label),
                subtitle: Text(
                  'Revision ${grant["revision"]}  ·  ${_rights(grant["rights"])}\n${grant["set_id"]}',
                  style: small,
                ),
                trailing: const Icon(LucideIcons.chevronRight),
                onTap: () => run(() => openShared(selected, grant)),
              ),
            ),
          ),
      ];
    }
    return sharedEnvironments();
  }

  List<Widget> sharedEnvironments({bool supplier = false}) {
    final active = rows.where(activeIncoming).toList()
      ..sort((a, b) => _route(a).compareTo(_route(b)));
    final matches = active
        .where(
          (row) => '${_route(row)} ${_organization(row)}'
              .toLowerCase()
              .contains(query),
        )
        .toList();
    return [
      Heading(
        supplier ? 'Supplier environments' : 'Shared environments',
        supplier
            ? 'Acting as ${ws.membership!["name"]}. Propose replacements, track decisions and report deployments.'
            : 'Acting as ${ws.membership!["name"]}. Open a set to search approved values or compare environments.',
      ),
      const SizedBox(height: 16),
      TextField(
        controller: search,
        autocorrect: false,
        enableSuggestions: false,
        onChanged: filterShared,
        decoration: const InputDecoration(
          prefixIcon: Icon(LucideIcons.search, size: 16),
          hintText: 'Find an owner, project or environment',
        ),
      ),
      const SizedBox(height: 14),
      if (matches.isEmpty && !busy)
        Text(
          active.isEmpty
              ? 'No active environments for this device. Check Recipient access for pending invitations.'
              : 'No matching environments.',
          style: small,
        ),
      for (final row in matches)
        Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: panel(
            ListTile(
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 18,
                vertical: 6,
              ),
              leading: const Icon(LucideIcons.layers, color: blue),
              title: Text(_route(row), style: label),
              subtitle: Text(
                [
                  _organization(row),
                  _terms(row),
                ].where((s) => s.isNotEmpty).join('  ·  '),
                style: small,
              ),
              trailing: const Icon(LucideIcons.chevronRight),
              onTap: () =>
                  run(() => supplier ? openSupplier(row) : investigate(row)),
            ),
          ),
        ),
      if (!supplier && active.isNotEmpty)
        Align(
          alignment: Alignment.centerLeft,
          child: action(
            LucideIcons.truck,
            'Supplier workflow',
            () => run(() => load(PageId.supplier)),
          ),
        ),
      Align(
        alignment: Alignment.centerLeft,
        child: action(
          LucideIcons.share2,
          'Recipient access',
          () => run(() => load(PageId.sharing)),
        ),
      ),
    ];
  }

  Widget backToEnvironments() => action(
    LucideIcons.arrowLeft,
    'Shared environments',
    () => run(() => load(PageId.investigate)),
  );

  Future<void> investigate(Json row, {String? set}) async {
    if (!activeIncoming(row)) throw const Failure(409);
    final grants = (await ws.received(
      row,
    )).where((g) => currentGrant(g) && readableShare(g)).toList();
    if (!mounted || session == null) return;
    if (set != null) {
      final match = grants.where((g) => g['set_id'] == set).firstOrNull;
      if (match == null) throw const Failure(409);
      return openShared(row, match);
    }
    if (grants.isEmpty) {
      notice =
          'No complete, current read access here. Check Recipient access for pinned sets, pending reviews or write-only access.';
      return;
    }
    if (grants.length == 1) return openShared(row, grants.single);
    // Titles are encrypted too. Verify once before reading this environment.
    final code = await verifyForRead(row);
    if (code == null || !mounted || session == null) return;
    for (final grant in grants) {
      final opened = await ws.readShared(row, grant, expectedCode: code);
      if (!mounted || session == null || endedAccess(row)) return;
      grant['title'] = opened['title'];
    }
    clear();
    trackShare(row);
    availableShares.addAll(
      grants..sort(
        (a, b) => a['title'].toString().compareTo(b['title'].toString()),
      ),
    );
  }

  Future<void> refreshInvestigation() async {
    final invite = selectedInvite!['id'], set = receivedGrant?['set_id'];
    final previous = search.text;
    await load(PageId.investigate);
    if (!mounted || session == null) return;
    final row = rows
        .where((r) => r['id'] == invite && activeIncoming(r))
        .firstOrNull;
    if (row == null) {
      notice = 'This environment is no longer available.';
      return;
    }
    await investigate(row, set: set);
    if (mounted && receivedGrant != null && receivedGrant!['set_id'] == set) {
      search.text = previous;
      query = previous.trim().toLowerCase();
    }
  }

  DeliveryPanel deliveryPanel() => DeliveryPanel(
    revision: (receivedGrant ?? doc!)['revision'],
    activity: activity,
    restricted: receivedGrant != null && !sharesActivity(receivedGrant!),
    verify: receivedGrant == null && page == PageId.config
        ? () => run(() => load(PageId.deployments))
        : null,
  );
}

String _stamp(DeliveryEvent event) =>
    '${event.at.toIso8601String().substring(0, 16).replaceFirst("T", " ")} UTC';

class DeliveryPanel extends StatelessWidget {
  final int revision;
  final DeliveryActivity? activity;
  final bool restricted;
  final VoidCallback? verify;
  const DeliveryPanel({
    super.key,
    required this.revision,
    this.activity,
    this.restricted = false,
    this.verify,
  });

  @override
  Widget build(BuildContext context) {
    final events = activity?.events,
        approved = events?['published'],
        supplier = events?['supplier'],
        exported = events?['export'];
    final unavailable = restricted
        ? 'Activity not shared'
        : 'Activity unavailable';
    Widget stage(
      IconData icon,
      String name,
      String status,
      String note,
      Color color,
    ) => Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(icon, size: 16, color: color),
            const SizedBox(width: 8),
            Text(name, style: label.copyWith(color: muted)),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          status,
          style: TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w700,
            color: color,
          ),
        ),
        const SizedBox(height: 3),
        Text(note, style: small),
      ],
    );
    final older = exported != null && exported.revision < revision;
    final stages = [
      stage(
        LucideIcons.fileCheck,
        'Approved',
        'Revision $revision',
        approved == null
            ? 'Published set'
            : 'Published  ·  ${_stamp(approved)}',
        blue,
      ),
      stage(
        LucideIcons.download,
        'Exported',
        exported == null
            ? (events == null ? unavailable : 'None reported')
            : 'Revision ${exported.revision}${older ? "  ·  Earlier" : ""}',
        exported == null
            ? 'File handoff only'
            : '${fileFormats[exported.format]}  ·  ${_stamp(exported)}',
        older ? const Color(0xff95510a) : ink,
      ),
      stage(
        LucideIcons.server,
        'Deployed',
        supplier == null
            ? 'Unknown'
            : 'Supplier reported r${supplier.revision}${supplier.revision < revision ? "  ·  Earlier" : ""}',
        supplier != null
            ? '${_stamp(supplier)}  ·  Runtime unverified'
            : events == null
            ? unavailable
            : events.containsKey('environment')
            ? 'Check received · Result unverified here'
            : 'No runtime check reported',
        ink,
      ),
    ];
    return panel(
      Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            LayoutBuilder(
              builder: (_, box) => box.maxWidth < 610
                  ? Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        for (final s in stages)
                          Padding(
                            padding: const EdgeInsets.only(bottom: 10),
                            child: s,
                          ),
                      ],
                    )
                  : Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        for (final s in stages)
                          Expanded(
                            child: Padding(
                              padding: const EdgeInsets.only(right: 8),
                              child: s,
                            ),
                          ),
                      ],
                    ),
            ),
            const Divider(height: 24),
            if (events != null)
              for (final item in const {
                'release': 'Release issued',
                'exit': 'Job report received',
                'environment': 'Runtime report received',
              }.entries)
                if (events[item.key] case final event?)
                  Text(
                    '${item.value}  ·  Revision ${event.revision}  ·  ${_stamp(event)}',
                    style: small,
                  ),
            Text(
              verify == null && restricted
                  ? 'Ask the owner for delivery activity or a verified runtime check.'
                  : 'Latest activity at refresh. Only the owner can verify signed checks for individual instances in Deployments.',
              style: small,
            ),
            if (verify != null)
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton(
                  onPressed: verify,
                  child: const Text('Inspect deployments'),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
