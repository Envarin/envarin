part of 'screen.dart';

String _route(Json row) => [
  if (row['owner_name'] != null) row['owner_name'],
  row['project'],
  row['environment'],
].join('  /  ');
String _organization(Json row) {
  if (row['organization_id'] == null) return 'Direct relationship';
  final name = row['organization_name'] ?? 'External organization';
  return row['organization_alias'] == null
      ? name
      : '${row["organization_alias"]} ($name)';
}

String _person(Json row) => [
  row['recipient_name'] ??
      (row['outgoing'] == false ? 'Your invitation' : 'Awaiting acceptance'),
  _organization(row),
  if (row['device_name'] != null) row['device_name'],
].join('  ·  ');

String _target(Json row) =>
    '${_person(row)}\nSubject  ·  ${row["subject"]}\nOrganization  ·  ${row["organization_id"] ?? "Direct relationship"}';

class ContactPicker extends StatefulWidget {
  final List<Json> contacts;
  final String scope;
  final bool existingOnly;
  const ContactPicker(
    this.contacts,
    this.scope, {
    super.key,
    this.existingOnly = false,
  });
  @override
  State<ContactPicker> createState() => _ContactPickerState();
}

class _ContactPickerState extends State<ContactPicker> {
  String query = '';
  @override
  Widget build(BuildContext context) {
    final matches = widget.contacts
        .where((r) => _target(r).toLowerCase().contains(query))
        .toList();
    return AlertDialog(
      title: const Text('Choose recipient'),
      scrollable: true,
      content: SizedBox(
        width: 510,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.scope, style: label),
            const SizedBox(height: 8),
            Text(
              widget.existingOnly
                  ? 'Only verified, active recipients in this environment are listed.'
                  : 'Your members and known recipients. Check the relationship and full IDs before inviting.',
              style: small,
            ),
            const SizedBox(height: 16),
            TextField(
              autocorrect: false,
              decoration: const InputDecoration(
                labelText: 'Search by name, organization or ID',
                prefixIcon: Icon(LucideIcons.search),
              ),
              onChanged: (v) => setState(() => query = v.trim().toLowerCase()),
            ),
            const SizedBox(height: 12),
            if (matches.isEmpty)
              const Text('No matching contacts.', style: small),
            for (final contact in matches.take(30))
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(LucideIcons.user, color: blue),
                title: Text(_person(contact), style: label),
                subtitle: Text(
                  [
                    contact['subject'],
                    if (contact['organization_id'] != null)
                      contact['organization_id'],
                  ].join('\n'),
                  style: small,
                ),
                onTap: () => Navigator.pop(context, contact),
              ),
            if (matches.length > 30)
              const Text(
                'Showing the first 30 matches. Refine your search.',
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
        if (!widget.existingOnly)
          OutlinedButton(
            onPressed: () => Navigator.pop(context, <String, dynamic>{}),
            child: const Text('Use contact details or IDs'),
          ),
      ],
    );
  }
}

String _rights(String raw) =>
    raw.split(',').map((r) => grantLabels[r] ?? r).join('  ·  ');

extension _Sharing on _ConnectedState {
  List<Widget> identityDetails() => [
    SelectableText('Subject ID  ·  $subject', style: small),
    if (ws.membership!['organizationId'] != '')
      SelectableText('Organization ID  ·  ${ws.organization}', style: small),
    SelectableText('Device ID  ·  ${ws.device}', style: small),
    const SizedBox(height: 8),
    Align(
      alignment: Alignment.centerLeft,
      child: action(
        LucideIcons.copy,
        'Copy contact details',
        () => run(() async {
          await Clipboard.setData(
            ClipboardData(text: contactCard(ws.membership!, subject)),
          );
          notice =
              'Contact details copied. Send these to the owner through a trusted channel.';
        }),
      ),
    ),
    const SizedBox(height: 14),
  ];

  Future<void> inviteRecipient() async {
    if (env == 'base') return;
    final contacts = await ws.contacts();
    if (!mounted || session == null) return;
    final target = '${project!["name"]}  /  $scope';
    final contact = await showDialog<Json>(
      context: context,
      builder: (_) => ContactPicker(contacts, target),
    );
    if (contact == null || !mounted || session == null) return;
    final terms = await chooseTerms(target);
    if (terms == null || !mounted || session == null) return;
    if (contact.isEmpty) {
      final result = await form(
        context,
        'Invite recipient',
        Task.recipient,
        scope: target,
      );
      if (result == null || !mounted || session == null) return;
      if (result['contact'] != null &&
          !await confirm(
            context,
            'Check supplied details',
            '$target\n\n${_target(result["contact"])}\n\nNames are supplied by the sender. Confirm the IDs independently.',
            'Invite',
          ))
        return;
      await ws.inviteRecipient(
        project!['id'],
        env,
        result['subject'],
        acceptHours: terms.$1,
        accessDays: terms.$2,
        organizationId: result['organization'],
      );
    } else {
      if (!await confirm(
        context,
        'Invite recipient?',
        '$target\n\n${_target(contact)}',
        'Invite',
      ))
        return;
      await ws.inviteRecipient(
        project!['id'],
        env,
        contact['subject'],
        acceptHours: terms.$1,
        accessDays: terms.$2,
        organizationId: contact['organization_id'],
      );
    }
    await load(PageId.sharing);
    notice =
        'Invitation created. Ask the recipient to accept on the intended device.';
  }

  Future<void> acceptInvitation(Json row) async {
    if (!await confirm(
      context,
      'Accept invitation?',
      '${_route(row)}\n${_terms(row)}\n\nThis binds the invitation to your current relationship and device. A different device requires a new invitation.\n\nDevice  ·  ${ws.device}',
      'Accept on this device',
    ))
      return;
    await ws.acceptAccess(row);
    await load(PageId.sharing);
    final current = rows.singleWhere((r) => r['id'] == row['id']);
    await showCode(current);
  }

  Future<void> showCode(Json row) async {
    final record = await ws.evidence(row);
    final code = ws.review(record);
    if (!mounted || session == null) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Your device code'),
        scrollable: true,
        content: SizedBox(
          width: 464,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'Compare these details with the owner over an independent authenticated channel. Send the full code through that channel.',
                style: TextStyle(height: 1.45),
              ),
              const SizedBox(height: 16),
              _Binding(row, record),
              const SizedBox(height: 16),
              SelectableText(
                code,
                style: mono.copyWith(color: blue, fontSize: 15),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
          FilledButton(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: code));
              if (ctx.mounted) Navigator.pop(ctx);
            },
            child: const Text('Copy full code'),
          ),
        ],
      ),
    );
  }

  Future<void> decide(Json row, String step) async {
    final record = await ws.evidence(row);
    final code = step == 'verify' ? null : ws.verifiedCode(row);
    if (!mounted || session == null) return;
    final result = await showDialog<String>(
      context: context,
      builder: (_) => _Decision(row, record, step, code),
    );
    if (result == null) return;
    await ws.transition(row, step, result);
    await load(PageId.sharing);
    notice = switch (step) {
      'verify' => 'Device verified. Approve this device to allow provisioning.',
      'approve' => 'Device approved. Provision it when you are ready.',
      'provision' =>
        'Provisioned. The recipient must now receive and acknowledge access.',
      _ => 'Access acknowledged. The owner can now share encrypted sets.',
    };
  }

  Future<void> revokeInvitation(Json row) async {
    if (!await confirm(
      context,
      'Revoke invitation?',
      '${_route(row)}\n${_target(row)}\n\nThis stops future access to all sets on this invitation. Previously downloaded copies remain.',
      'Revoke',
      danger: true,
    ))
      return;
    await ws.revokeAccess(row);
    await load(PageId.sharing);
    notice = 'Invitation revoked.';
  }

  Future<void> manage(Json row) async {
    final shares = <Json>[];
    List<Json> history = [];
    if (row['outgoing']) {
      final pid = id(row['project_id']);
      for (final set in await ws.sets(pid)) {
        final doc = await ws.head(pid, set['id'], revision: set['head']);
        final title = ws.view(doc, row['environment_id'])['title'];
        final grant = (await ws.grants(
          set['id'],
        )).where((g) => g['invitation'] == row['id']).firstOrNull;
        shares.add({
          'set_id': set['id'],
          'revision': set['head'],
          'title': title,
          'grant': grant,
          'agents': await ws.distribution.distributors(
            doc,
            row['environment_id'],
          ),
          if (grant?['pending'] == true && grant?['stale'] == false)
            'pendingNames': await ws.distribution.pending(doc, grant!['id']),
        });
      }
    } else {
      shares.addAll(await ws.received(row));
      history = await ws.sentProposals(row);
    }
    clear();
    if (!mounted || session == null) return;
    trackShare(row);
    sent = history;
    availableShares.addAll(shares);
  }

  Future<void> shareSet(Json row, Json item) async {
    final record = await ws.evidence(row);
    if (!mounted || session == null) return;
    final selection =
        await showDialog<
          ({String code, Set<String> rights, bool pinned, String? binding})
        >(
          context: context,
          builder: (_) => GrantDialog(row, record, item, ws.verifiedCode(row)),
        );
    if (selection == null) return;
    await ws.share(
      row,
      item['set_id'],
      item['revision'],
      selection.rights,
      selection.code,
      pinned: selection.pinned,
      binding: selection.binding,
    );
    await manage(row);
    notice =
        'Encrypted revision ${item["revision"]} shared with the verified device.';
  }

  Future<void> stopSharing(Json row, Json item) async {
    if (!await confirm(
      context,
      'Stop sharing this set?',
      '${item["title"]}  ·  ${_route(row)}\n${_target(row)}\n\nExisting copies are unaffected. Other sets remain available.',
      'Stop sharing',
      danger: true,
    ))
      return;
    await ws.unshare(item['set_id'], row);
    await manage(row);
    notice = 'Set access revoked.';
  }

  Future<String?> verifyForRead(Json row) async {
    String? code = ws.verifiedCode(row);
    if (code == null) {
      final record = await ws.evidence(row);
      if (!mounted || session == null) return null;
      code = await showDialog<String>(
        context: context,
        builder: (_) => _Decision(row, record, 'open', null),
      );
    }
    return code;
  }

  Future<void> openShared(Json row, Json grant) async {
    final code = await verifyForRead(row);
    if (code == null || !mounted || session == null) return;
    final result = await ws.readShared(row, grant, expectedCode: code);
    if (!mounted || session == null) return;
    final recent = await ws.activityFor(
      grant,
      row['environment_id'],
      recipient: row,
    );
    if (!mounted || session == null) return;
    if (endedAccess(row)) throw const Failure(409);
    clear();
    activity = recent;
    trackShare(row);
    receivedGrant = grant;
    view = result;
  }

  List<Widget> sharing() {
    final selected = selectedInvite;
    if (selected == null)
      return [
        const Heading(
          'Environment invitations',
          'Refresh to check for new invitations, decisions and shared revisions.',
        ),
        const SizedBox(height: 16),
        ...identityDetails(),
        if (ws.membership!['owner'] == true)
          const Padding(
            padding: EdgeInsets.only(bottom: 16),
            child: Text(
              'To invite someone, open a project and select a specific environment in Configuration.',
              style: small,
            ),
          ),
        if (rows.isEmpty && !busy && problem == null)
          panel(
            const Padding(
              padding: EdgeInsets.all(24),
              child: Text('No invitations for this relationship.'),
            ),
          ),
        for (final row in rows)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: invitationCard(row),
          ),
      ];
    final outgoing = selected['outgoing'] as bool;
    return [
      if (page != PageId.investigate) ...[
        Align(
          alignment: Alignment.centerLeft,
          child: action(
            LucideIcons.arrowLeft,
            receivedGrant == null ? 'All invitations' : 'Shared sets',
            () => run(
              () => receivedGrant == null
                  ? load(PageId.sharing)
                  : manage(selected),
            ),
          ),
        ),
        const SizedBox(height: 16),
      ],
      Heading(
        [
          _route(selected),
          if (view?['title'] != null) view!['title'],
        ].join('  /  '),
        receivedGrant != null
            ? [
                if (!currentGrant(receivedGrant!))
                  'Received revision ${receivedGrant!["revision"]}',
                _organization(selected),
                writableKinds(receivedGrant!).isEmpty
                    ? 'Read only'
                    : 'Replacements require owner review',
                _terms(selected),
              ].where((s) => s.isNotEmpty).join('  ·  ')
            : outgoing
            ? 'Manage encrypted shares'
            : 'Shared with this device',
      ),
      const SizedBox(height: 14),
      if (receivedGrant == null) ...[
        SelectableText(_target(selected), style: small),
        Text(_terms(selected), style: small),
        const SizedBox(height: 16),
      ],
      if (receivedGrant != null) ...[
        ...sharedTools(receivedGrant!),
        const SizedBox(height: 12),
        panel(
          Column(
            children: [
              if (query.isNotEmpty &&
                  !(view!['entries'] as List).any(
                    (r) => r['name'].toString().toLowerCase().contains(query),
                  ))
                const Padding(
                  padding: EdgeInsets.all(20),
                  child: Text('No matching visible keys.'),
                )
              else if ((view!['entries'] as List).isEmpty)
                const Padding(
                  padding: EdgeInsets.all(20),
                  child: Text('No entries visible under these permissions.'),
                ),
              for (final row in view!['entries'])
                if (row['name'].toString().toLowerCase().contains(query)) ...[
                  entry(row),
                  const Divider(height: 1),
                ],
            ],
          ),
        ),
        ExpansionTile(
          trailing: const Icon(LucideIcons.chevronDown, size: 16),
          tilePadding: EdgeInsets.zero,
          title: const Text('Access details', style: small),
          expandedAlignment: Alignment.centerLeft,
          children: [
            if (currentGrant(receivedGrant!))
              Text(
                (receivedGrant!['rights'] as String)
                        .split(',')
                        .contains('history.read')
                    ? 'Use the history icon next to a key to see when its value changed. Name-only secrets have no history.'
                    : 'Value history is not shared. The owner can enable it for this set and environment.',
                style: small,
              ),
            SelectableText(
              '${_target(selected)}\nSet  ·  ${receivedGrant!["set_id"]}\n${_rights(receivedGrant!["rights"])}',
              style: small,
            ),
          ],
        ),
      ] else ...[
        if (availableShares.isEmpty)
          Text(
            outgoing
                ? 'No sets held by this device. Create a set in Configuration.'
                : 'No sets are currently shared with this device.',
            style: small,
          ),
        for (final item in availableShares)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: shareCard(selected, item),
          ),
        if (!outgoing && sent.isNotEmpty) proposalHistory(selected),
      ],
    ];
  }

  Widget shareCard(Json row, Json item) {
    final outgoing = row['outgoing'] as bool;
    final Json? grant = outgoing ? item['grant'] : item;
    final distributor = (item['agents'] as List? ?? const [])
        .where((a) => a['id'] == grant?['binding'])
        .firstOrNull;
    final pinned = grant?['mode'] == 'pinned';
    final stale = grant?['stale'] == true && !pinned;
    final readable = grant != null && readableShare(grant);
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '${item["title"] ?? "Encrypted set"}  ·  Revision ${item["revision"]}',
              style: label,
            ),
            const SizedBox(height: 6),
            SelectableText(item['set_id'], style: mono),
            const SizedBox(height: 10),
            Text(
              grant == null ? 'Not shared' : _rights(grant['rights']),
              style: small,
            ),
            if (grant?['mode'] == 'agent')
              Text(
                outgoing && distributor == null
                    ? 'Agent removed or expired. Share again to resume updates.'
                    : grant?['policy_changed'] == true
                    ? 'Sharing policy changed. Share again to authorize the Agent.'
                    : stale
                    ? 'Waiting for delivery from ${distributor?["client"] ?? "the customer Agent"}.'
                    : 'Updates delegated to ${distributor?["client"] ?? "the customer Agent"}.',
                style: small,
              ),
            if (pinned)
              Text(
                'Pinned at revision ${grant!["revision"]}. Later revisions require a new share.',
                style: small,
              ),
            if (!outgoing && grant?['pending'] == true)
              const Text(
                'Some entries are awaiting owner review.',
                style: small,
              ),
            if (item['pendingNames'] != null)
              Text(
                'Awaiting review  ·  ${(item["pendingNames"] as List).join(", ")}',
                style: const TextStyle(color: Color(0xff9a5c14)),
              ),
            if (stale && grant?['mode'] != 'agent')
              Text(
                outgoing
                    ? 'Grant for revision ${grant!["revision"]} is stale. Review permissions before refreshing.'
                    : 'A newer revision exists. Ask the owner to refresh access.',
                style: const TextStyle(color: Color(0xff9a5c14)),
              ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 10,
              runSpacing: 8,
              children: [
                if (outgoing) ...[
                  action(
                    LucideIcons.share2,
                    grant == null
                        ? 'Share set'
                        : item['pendingNames'] != null
                        ? 'Review entries'
                        : stale || pinned
                        ? 'Refresh share'
                        : 'Change permissions',
                    () => run(() => shareSet(row, item)),
                    primary: true,
                  ),
                  action(
                    LucideIcons.slidersHorizontal,
                    'Sharing policy',
                    () => run(() => policy(recipient: row, item: item)),
                  ),
                  if (stale &&
                      grant?['mode'] == 'follow' &&
                      grant!['revision'] + 1 == item['revision'])
                    action(
                      LucideIcons.refreshCw,
                      'Retry delivery',
                      () => run(() async {
                        final head = await ws.head(
                          row['project_id'],
                          item['set_id'],
                          revision: item['revision'],
                        );
                        await ws.distribution.renew(head, grant);
                        await manage(row);
                      }),
                    ),
                  if (grant != null)
                    action(
                      LucideIcons.ban,
                      'Stop sharing',
                      () => run(() => stopSharing(row, item)),
                    ),
                ] else if (!stale && readable)
                  action(
                    LucideIcons.lockOpen,
                    'Open set',
                    () => run(() => openShared(row, item)),
                    primary: true,
                  )
                else if (!readable)
                  const Text(
                    'Write only. Obtain an entry ID from the owner.',
                    style: small,
                  ),
                if (!outgoing && currentGrant(item))
                  for (final kind in writableKinds(item))
                    action(
                      LucideIcons.pencil,
                      'Propose ${_replacementKind(kind)} by ID',
                      () => run(() => propose(row, item, kind)),
                    ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget invitationCard(Json row) {
    final outgoing = row['outgoing'] as bool;
    final state = row['state'] as String;
    final ended = endedAccess(row);
    final next = outgoing
        ? const {
            'accepted': 'verify',
            'verified': 'approve',
            'approved': 'provision',
          }[state]
        : state == 'provisioned'
        ? 'receive'
        : null;
    return panel(
      Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 12,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  _route(row),
                  style: const TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 16,
                  ),
                ),
                pill(outgoing ? 'Sent' : 'Received', blue, sky),
                pill(
                  row['expired'] == true ? 'Expired' : state,
                  ended
                      ? muted
                      : state == 'active'
                      ? green
                      : blue,
                  sky,
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(_person(row), style: label),
            Text(_terms(row), style: small),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              childrenPadding: const EdgeInsets.only(bottom: 10),
              expandedAlignment: Alignment.centerLeft,
              dense: true,
              title: const Text('Technical identifiers', style: small),
              children: [
                SelectableText(
                  'Invitation  ·  ${row["id"]}\n${_target(row)}\nProject  ·  ${row["project_id"]}\nEnvironment  ·  ${row["environment_id"]}',
                  style: small,
                ),
              ],
            ),
            if (!ended) ...[
              const SizedBox(height: 12),
              if (row['usable'] != true)
                const Text(
                  'Switch to the device bound to this invitation.',
                  style: small,
                ),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (row['usable'] == true) ...[
                    if (next != null)
                      action(
                        LucideIcons.shieldCheck,
                        stepLabels[next]!,
                        () => run(() => decide(row, next)),
                        primary: true,
                      ),
                    if (!outgoing && state == 'invited')
                      action(
                        LucideIcons.check,
                        'Accept invitation',
                        () => run(() => acceptInvitation(row)),
                        primary: true,
                      ),
                    if (state == 'active')
                      action(
                        LucideIcons.layers,
                        outgoing ? 'Manage shares' : 'Shared sets',
                        () => run(() => manage(row)),
                        primary: true,
                      ),
                    if (!outgoing && state != 'invited')
                      action(
                        LucideIcons.keyRound,
                        'Device code',
                        () => run(() => showCode(row)),
                      ),
                    if (outgoing && row['organization_id'] != null)
                      action(
                        LucideIcons.arrowRightLeft,
                        'Replace supplier',
                        () => run(() => replaceSupplier(row)),
                      ),
                    if (outgoing && state == 'invited')
                      const Text('Waiting for acceptance', style: small),
                    if (outgoing && state == 'provisioned')
                      const Text('Waiting for acknowledgment', style: small),
                  ],
                  if (outgoing && row['organization_id'] != null)
                    action(
                      LucideIcons.pencil,
                      'Organization alias',
                      () => run(() => aliasOrganization(row)),
                    ),
                  if (outgoing)
                    action(
                      LucideIcons.ban,
                      'Revoke invitation',
                      () => run(() => revokeInvitation(row)),
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

const stepLabels = {
  'verify': 'Verify device',
  'approve': 'Approve device',
  'provision': 'Provision device',
  'receive': 'Receive access',
  'open': 'Confirm device code',
  'nominate': 'Add reviewer',
  'review': 'Verify and open',
  'proposal': 'Verify proposal device',
};

class _Binding extends StatelessWidget {
  final Json row, record;
  const _Binding(this.row, this.record);
  @override
  Widget build(BuildContext context) {
    final b = record['binding'] as List;
    return SelectableText(
      '${_route(row)}\nProject  ·  ${b[0]}\nEnvironment  ·  ${b[1]}\nInvitation  ·  ${b[3]}\n${_target(row)}\nRecipient device  ·  ${b[9]}\nRecipient fingerprint  ·  ${b[10]}\nOwner fingerprint  ·  ${b[2]}',
      style: small.copyWith(height: 1.55),
    );
  }
}

Widget _codeInput(
  String? verified,
  ValueChanged<String> changed, {
  bool recipient = false,
}) {
  if (verified != null)
    return SelectableText('Device code  ·  $verified', style: mono);
  return TextFormField(
    autocorrect: false,
    enableSuggestions: false,
    onChanged: changed,
    decoration: InputDecoration(
      labelText: 'Full device code',
      helperText: recipient
          ? 'Enter the original code you exchanged with the owner over an independent channel. Compare all IDs.'
          : 'Obtain this directly from the recipient over an independent authenticated channel. Compare all IDs.',
      helperMaxLines: 4,
    ),
    validator: (v) => RegExp(r'^[A-Za-z0-9+/]{43}=$').hasMatch(v?.trim() ?? '')
        ? null
        : 'Enter the complete 44-character code.',
  );
}

class _Decision extends StatefulWidget {
  final Json row, record;
  final String step;
  final String? verified;
  const _Decision(this.row, this.record, this.step, this.verified);
  @override
  State<_Decision> createState() => _DecisionState();
}

class _DecisionState extends State<_Decision> {
  final key = GlobalKey<FormState>();
  String input = '';
  @override
  Widget build(BuildContext context) {
    final label = stepLabels[widget.step]!;
    return AlertDialog(
      title: Text(label),
      scrollable: true,
      content: SizedBox(
        width: 475,
        child: Form(
          key: key,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(switch (widget.step) {
                'verify' =>
                  'Check the recipient and device before signing this verification.',
                'approve' => 'Authorize this specific device for provisioning.',
                'provision' =>
                  'Release the encrypted test key to this device. Each configuration set still needs a separate grant.',
                'nominate' =>
                  'This device will receive encrypted change messages and can vote in this environment. Adding it invalidates pending changes for this project.',
                'review' =>
                  'Confirm the original device binding before opening the signed change summary.',
                'proposal' =>
                  'Check the original device binding before sending or reviewing an encrypted replacement.',
                'open' =>
                  'Check the original device binding before opening this set.',
                _ =>
                  'Verify the owner signatures and acknowledge receipt on this device.',
              }),
              const SizedBox(height: 16),
              _Binding(widget.row, widget.record),
              const SizedBox(height: 18),
              _codeInput(
                widget.verified,
                (v) => input = v.trim(),
                recipient: widget.row['outgoing'] == false,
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
            if (key.currentState!.validate())
              Navigator.pop(context, widget.verified ?? input);
          },
          child: Text(label),
        ),
      ],
    );
  }
}

typedef GrantSelection = ({
  String code,
  Set<String> rights,
  bool pinned,
  String? binding,
});

class GrantDialog extends StatefulWidget {
  final Json row, record, item;
  final String? verified;
  const GrantDialog(
    this.row,
    this.record,
    this.item,
    this.verified, {
    super.key,
  });
  @override
  State<GrantDialog> createState() => _GrantDialogState();
}

class _GrantDialogState extends State<GrantDialog> {
  final key = GlobalKey<FormState>();
  String input = '';
  // Every new grant needs an explicit choice, including revision refreshes.
  final rights = <String>{};
  late String? binding = widget.item['delegate']?['id'];
  late bool pinned =
      widget.item['delegate'] == null &&
      widget.item['grant']?['mode'] == 'pinned';
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text('Share ${widget.item["title"]}'),
    scrollable: true,
    content: SizedBox(
      width: 490,
      child: Form(
        key: key,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _Binding(widget.row, widget.record),
            const SizedBox(height: 16),
            _codeInput(widget.verified, (v) => input = v.trim()),
            const SizedBox(height: 16),
            Text(
              'Revision ${widget.item["revision"]}  ·  Replaces earlier permissions',
              style: label,
            ),
            if (widget.item['pendingNames'] != null)
              Text(
                'Review these entries before including them  ·  ${(widget.item["pendingNames"] as List).join(", ")}',
                style: label,
              ),
            const Text(
              'This approves all current entries covered by the rights you select, including any withheld entries.',
              style: small,
            ),
            if (widget.item['delegate'] != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: SelectableText(
                  'Delegate updates to ${widget.item["delegate"]["client"]}  ·  ${widget.item["delegate"]["id"]}',
                  style: label,
                ),
              )
            else
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text('Pin this revision'),
                subtitle: const Text(
                  'Leave off to follow the sharing policy. Older pinned revisions are read only.',
                  style: small,
                ),
                value: pinned,
                onChanged: (v) => setState(() {
                  pinned = v!;
                  if (pinned) binding = null;
                }),
              ),
            if (!pinned)
              for (final agent in widget.item['agents'] as List? ?? const [])
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  title: Text('Delegate updates to ${agent["client"]}'),
                  subtitle: Text(
                    'Only for this share and policy version. Binding ${agent["id"]}',
                    style: small,
                  ),
                  value: binding == agent['id'],
                  onChanged: (v) => setState(() {
                    binding = v! ? agent['id'] : null;
                    if (binding != null) rights.remove('secret.compare');
                  }),
                ),
            for (final permission in grantLabels.entries)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: Text(permission.value),
                value: rights.contains(permission.key),
                onChanged:
                    permission.key == 'secret.compare' && binding != null ||
                        permission.key == 'history.read' &&
                            !rights.contains('delivery.read') ||
                        permission.key == 'delivery.read' &&
                            !rights.contains('config.read') ||
                        permission.key == 'deployment.confirm' &&
                            !rights.contains('export') ||
                        permission.key == 'export' &&
                            !rights.containsAll(['config.read', 'secret.read'])
                    ? null
                    : (v) => setState(() {
                        if (v!) {
                          rights.add(permission.key);
                          if (permission.key == 'secret.read')
                            rights.removeAll(['secret.name', 'secret.compare']);
                          if (permission.key == 'secret.compare') {
                            rights.remove('secret.read');
                            rights.add('secret.name');
                          }
                          if (permission.key == 'secret.name')
                            rights.remove('secret.read');
                        } else {
                          rights.remove(permission.key);
                          if (permission.key == 'config.read')
                            rights.remove('delivery.read');
                          if (!rights.contains('delivery.read'))
                            rights.remove('history.read');
                          if (permission.key == 'secret.name')
                            rights.remove('secret.compare');
                        }
                        if (!rights.containsAll(['config.read', 'secret.read']))
                          rights.remove('export');
                        if (!rights.contains('export'))
                          rights.remove('deployment.confirm');
                      }),
              ),
            const Text(
              'Activity covers this set and environment. History requires activity and shares publisher and approver names for up to 32 revisions from this grant. Secret history requires comparison or read access. Comparison requires names and owner delivery on a new-format revision. Export requires both reads and a complete current share. Confirmation requires export and records a supplier statement only. Write permissions allow proposals for all local entries of that kind.',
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
        onPressed:
            validRights(rights) &&
                !(binding != null && rights.contains('secret.compare'))
            ? () {
                if (key.currentState!.validate())
                  Navigator.pop(context, (
                    code: widget.verified ?? input,
                    rights: Set<String>.of(rights),
                    pinned: pinned,
                    binding: binding,
                  ));
              }
            : null,
        child: Text(
          widget.item['delegate'] != null
              ? 'Encrypt and delegate'
              : 'Encrypt and share',
        ),
      ),
    ],
  );
}
