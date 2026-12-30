part of 'screen.dart';

String _route(Json row) => '${row["project"]}  /  ${row["environment"]}';
String _target(Json row) =>
    'Subject  ·  ${row["subject"]}\nOrganization  ·  ${row["organization_id"] ?? "Direct relationship"}';
String _rights(String raw) =>
    raw.split(',').map((r) => grantLabels[r] ?? r).join('  ·  ');

extension _Sharing on _ConnectedState {
  List<Widget> identityDetails() => [
    SelectableText('Subject ID  ·  $subject', style: small),
    if (ws.membership!['organizationId'] != '')
      SelectableText('Organization ID  ·  ${ws.organization}', style: small),
    SelectableText('Device ID  ·  ${ws.device}', style: small),
    const SizedBox(height: 14),
  ];

  Future<void> inviteRecipient() async {
    if (env == 'base') return;
    final result = await form(
      context,
      'Invite recipient',
      Task.recipient,
      scope: '${project!["name"]}  /  $scope',
    );
    if (result == null) return;
    await ws.inviteRecipient(
      project!['id'],
      env,
      result['subject'],
      organizationId: result['organization'],
    );
    await load(PageId.sharing);
    notice =
        'Invitation created. Ask the recipient to accept on the intended device.';
  }

  Future<void> acceptInvitation(Json row) async {
    if (!await confirm(
      context,
      'Accept invitation?',
      '${_route(row)}\n\nThis binds the invitation to your current relationship and device. A different device requires a new invitation.\n\nDevice  ·  ${ws.device}',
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
        });
      }
    } else {
      shares.addAll(await ws.received(row));
    }
    clear();
    selectedInvite = row;
    availableShares.addAll(shares);
  }

  Future<void> shareSet(Json row, Json item) async {
    final record = await ws.evidence(row);
    if (!mounted || session == null) return;
    final selection = await showDialog<({String code, Set<String> rights})>(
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

  Future<void> openShared(Json row, Json grant) async {
    String? code = ws.verifiedCode(row);
    if (code == null) {
      final record = await ws.evidence(row);
      if (!mounted || session == null) return;
      code = await showDialog<String>(
        context: context,
        builder: (_) => _Decision(row, record, 'open', null),
      );
      if (code == null) return;
    }
    final result = await ws.readShared(row, grant, expectedCode: code);
    clear();
    selectedInvite = row;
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
      Align(
        alignment: Alignment.centerLeft,
        child: action(
          LucideIcons.arrowLeft,
          receivedGrant == null ? 'All invitations' : 'Shared sets',
          () => run(
            () =>
                receivedGrant == null ? load(PageId.sharing) : manage(selected),
          ),
        ),
      ),
      const SizedBox(height: 16),
      Heading(
        _route(selected),
        receivedGrant != null
            ? 'Received revision ${receivedGrant!["revision"]}  ·  Read only'
            : outgoing
            ? 'Manage encrypted shares'
            : 'Shared with this device',
      ),
      const SizedBox(height: 14),
      SelectableText(_target(selected), style: small),
      const SizedBox(height: 16),
      if (receivedGrant != null) ...[
        SelectableText('Set  ·  ${receivedGrant!["set_id"]}', style: small),
        const SizedBox(height: 12),
        panel(
          Column(
            children: [
              if ((view!['entries'] as List).isEmpty)
                const Padding(
                  padding: EdgeInsets.all(20),
                  child: Text('No entries visible under these permissions.'),
                ),
              for (final row in view!['entries']) ...[
                entry(row),
                const Divider(height: 1),
              ],
            ],
          ),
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
      ],
    ];
  }

  Widget shareCard(Json row, Json item) {
    final outgoing = row['outgoing'] as bool;
    final Json? grant = outgoing ? item['grant'] : item;
    final stale = grant?['stale'] == true;
    final readable =
        grant != null &&
        (grant['rights'] as String)
            .split(',')
            .any((r) => r.endsWith('.read') || r == 'secret.name');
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
            if (stale)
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
                        : stale
                        ? 'Refresh share'
                        : 'Change permissions',
                    () => run(() => shareSet(row, item)),
                    primary: true,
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
                    'Write only. Use the CLI to propose a change.',
                    style: small,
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
    final ended = row['expired'] == true || state == 'revoked';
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
            SelectableText(
              'Invitation  ·  ${row["id"]}\n${_target(row)}',
              style: small,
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
                    if (outgoing && state == 'invited')
                      const Text('Waiting for acceptance', style: small),
                    if (outgoing && state == 'provisioned')
                      const Text('Waiting for acknowledgment', style: small),
                  ],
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
};

class _Binding extends StatelessWidget {
  final Json row, record;
  const _Binding(this.row, this.record);
  @override
  Widget build(BuildContext context) {
    final b = record['binding'] as List;
    return SelectableText(
      '${_route(row)}\nProject  ·  ${b[0]}\nEnvironment  ·  ${b[1]}\nInvitation  ·  ${b[3]}\n${_target(row)}\nRecipient device  ·  ${b[9]}',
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
            for (final permission in grantLabels.entries)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: Text(permission.value),
                value: rights.contains(permission.key),
                onChanged:
                    permission.key == 'export' &&
                        !rights.containsAll(['config.read', 'secret.read'])
                    ? null
                    : (v) => setState(() {
                        if (v!) {
                          rights.add(permission.key);
                          if (permission.key == 'secret.read')
                            rights.remove('secret.name');
                          if (permission.key == 'secret.name')
                            rights.remove('secret.read');
                        } else {
                          rights.remove(permission.key);
                        }
                        if (!rights.containsAll(['config.read', 'secret.read']))
                          rights.remove('export');
                      }),
              ),
            const Text(
              'Export requires both read permissions. Proposals and exports use the CLI. A new revision requires a fresh share.',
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
        onPressed: validRights(rights)
            ? () {
                if (key.currentState!.validate())
                  Navigator.pop(context, (
                    code: widget.verified ?? input,
                    rights: Set<String>.of(rights),
                  ));
              }
            : null,
        child: const Text('Encrypt and share'),
      ),
    ],
  );
}
