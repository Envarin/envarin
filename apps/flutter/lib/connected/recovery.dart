part of 'screen.dart';

extension _Continuity on _ConnectedState {
  Future<void> replaceSupplier(Json row) async {
    final old = id(row['organization_id']);
    final scope = _route(row);
    final target = await showDialog<(String, String)>(
      context: context,
      builder: (_) => _SetupFields<(String, String)>(
        title: 'Replace supplier',
        note:
            '$scope\n\nRemove every invitation, set grant and reviewer role for ${_organization(row)} in this environment. Direct relationships and other environments stay in place. Check independent service accounts and rotate any credentials the supplier could read.',
        submit: 'Review duration',
        invalid:
            'Enter valid IDs for a different organization and its recipient.',
        fields: const {
          'org': ('New supplier organization UUID', ''),
          'person': ('Keycloak subject UUID', ''),
        },
        buildResult: (v) {
          final org = id(v['org']);
          if (org == old) throw const FormatException();
          return (org, id(v['person']));
        },
      ),
    );
    if (target == null || !mounted || session == null) return;
    final terms = await chooseTerms(scope);
    if (terms == null || !mounted || session == null) return;
    if (!await confirm(
      context,
      'Retire ${_organization(row)}?',
      '$scope\n\nRemove organization $old.\nInvite ${target.$2} through ${target.$1} for ${terms.$2} days after acceptance. Verify their device and grant access separately.',
      'Replace supplier',
    ))
      return;
    await ws.inviteRecipient(
      row['project_id'],
      row['environment_id'],
      target.$2,
      organizationId: target.$1,
      replaceSupplier: old,
      acceptHours: terms.$1,
      accessDays: terms.$2,
    );
    await load(PageId.sharing);
    notice =
        'Supplier replaced for $scope. Verify the new recipient before sharing. Review service accounts and rotate exposed credentials.';
  }

  Future<RecoveredDevice?> readKit(Json member) async {
    final archive = await openFile(confirmButtonText: 'Open recovery archive');
    if (archive == null || !mounted || session == null) return null;
    if (await archive.length() > 490 * 1024) throw const Failure(489);
    try {
      final data = jsonDecode(await archive.readAsString()) as Json;
      final k = data['threshold'] as int;
      if (k < 1 || k > 5) throw const Failure(489);
      final files = await openFiles(
        confirmButtonText: 'Open $k distinct recovery part(s)',
      );
      if (files.isEmpty) return null;
      if (files.length != k) throw const Failure(489);
      final parts = <Json>[];
      for (final f in files) {
        if (await f.length() > 1024) throw const Failure(489);
        parts.add(jsonDecode(await f.readAsString()) as Json);
      }
      return await RecoveredDevice.open(member, data, parts);
    } catch (_) {
      throw const Failure(489);
    }
  }

  Future<void> recoveryKit() async {
    final selected = project!['id'] as String;
    final choice = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Project recovery'),
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 0, 24, 16),
            child: Text(
              '${project!["name"]}  ·  All environments\n\nRefresh after any set, environment or sharing policy change. Keep the current archive, its parts and passwords separate. Anyone with the required files and replacement password can open the snapshot offline. Test data only.',
            ),
          ),
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, 'create'),
            child: const Text('Create a recovery kit'),
          ),
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, 'check'),
            child: const Text('Check an existing kit'),
          ),
        ],
      ),
    );
    if (choice == null || !mounted || session == null) return;
    if (choice == 'check') {
      final kit = await readKit(ws.membership!);
      if (kit == null) return;
      if (kit.project != selected) throw const Failure(484);
      await ws.checkKit(kit);
      notice =
          'The parts open the current project snapshot. Passwords and device enrollment were not tested.';
      return;
    }
    final quorum = await showDialog<(int, int)>(
      context: context,
      builder: (_) => _SetupFields<(int, int)>(
        title: 'Choose recovery parts',
        note:
            'Give each custodian one part offline. Envarin checks distinct parts. You control who holds them. Use 1 of 1 for a single custodian.',
        submit: 'Continue',
        invalid: 'Use 1 of 1, or require at least two of up to five parts.',
        fields: const {
          'minimum': ('Parts required', '2'),
          'total': ('Parts to create', '3'),
        },
        buildResult: (v) {
          final k = int.parse(v['minimum']!), n = int.parse(v['total']!);
          if (k < 1 || k > n || n > 5 || k == 1 && n != 1)
            throw const FormatException();
          return (k, n);
        },
      ),
    );
    if (quorum == null || !mounted || session == null) return;
    final data = await form(
      context,
      'Protect replacement device',
      Task.prepareKit,
    );
    if (data == null || !mounted || session == null) return;
    final file = await readVault();
    if (file == null || !mounted || session == null) return;
    final Json kit;
    try {
      kit = await ws.recoveryKit(
        selected,
        file,
        data['root'],
        data['device'],
        quorum.$1,
        quorum.$2,
      );
    } on Failure {
      rethrow;
    } catch (_) {
      throw const Failure(489);
    }
    final prefix =
        'envarin-${base64Url.encode(base64.decode(kit["kit"])).substring(0, 12)}';
    final files = <String, dynamic>{
      'archive': kit['archive'],
      for (int i = 1; i <= quorum.$2; i++) 'part-$i': kit['parts'][i - 1],
    };
    for (final item in files.entries) {
      if (!mounted || session == null) return;
      if (!await confirm(
            context,
            'Save ${item.key}',
            '$prefix  ·  ${quorum.$1} of ${quorum.$2}\n\nStore each part separately from the archive and other parts. If you stop now, discard incomplete files and create a fresh kit.',
            'Save file',
          ) ||
          !await saveLocalFile(
            '$prefix-${item.key}.json',
            jsonEncode(item.value),
          )) {
        notice = 'Kit incomplete. Discard these files and start again.';
        return;
      }
    }
    notice =
        'Kit $prefix saved. Use Check an existing kit to test the saved archive and ${quorum.$1} parts before handing them out.';
  }

  Future<void> recoverProject(Json member) async {
    final mode = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Recover a project'),
        children: [
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, 'continuous'),
            child: const Text('Continuous recovery • customer card'),
          ),
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, 'kit'),
            child: const Text('Snapshot • archive and parts'),
          ),
        ],
      ),
    );
    if (mode == null || !mounted || session == null) return;
    if (mode == 'continuous') return recoverContinuously(member);
    if (!await confirm(
      context,
      'Recover a project',
      '${member["name"]}\n\nOpen the current customer-held archive, then select the required recovery parts. Keep the replacement device file private.',
      'Choose archive',
    ))
      return;
    final kit = await readKit(member);
    if (kit == null || !mounted || session == null) return;
    final data = await form(context, 'Unlock replacement', Task.recover);
    if (data == null || !mounted || session == null) return;
    await transferProject(member, kit, data);
  }

  Future<void> transferProject(
    Json member,
    RecoveredDevice kit,
    Json data, {
    bool continuous = false,
  }) async {
    if (!await saveVault(kit.file) || !mounted || session == null) return;
    if (!await confirm(
      context,
      'Check replacement file',
      'Reopen the new .vault file to verify that it was saved. Keep it even if transfer is interrupted.',
      'Reopen',
    ))
      return;
    if (await readVault() != kit.file) throw const Failure(489);
    if (!mounted || session == null) return;
    final workspace = ws;
    final Json result;
    try {
      final plan = await workspace.planRecovery(
        member,
        kit,
        data['device'],
        data['root'],
      );
      final name = (await workspace.projects()).singleWhere(
        (r) => r['id'] == kit.project,
      );
      final info = plan.summary;
      if (!mounted || session == null) return;
      final retirement = info['retireDevice'] == true
          ? 'The old device will be revoked.'
          : 'The old device still holds other projects. Recover those too and revoke it under Devices.';
      if (!await confirm(
        context,
        'Transfer ${name["name"]}?',
        '${kit.project}\n${info["sets"]} sets  ·  ${info["environments"]} environments\n\n$retirement Earlier revisions remain encrypted to the old device. This retires invitations, grants, reviewers, Agents, releases, schema pipelines and audit readers. Reauthorize only trusted recipients and rotate exposed credentials.\n\nCancel leaves the replacement enrolled without transferring this project.',
        'Transfer project',
      )) {
        notice =
            'Transfer canceled. The replacement is enrolled. Keep the new vault or revoke that device.';
        return;
      }
      result = await workspace.restoreProject(plan);
      project = name;
    } on Failure catch (e) {
      if (e.status == 409) throw const Failure(484);
      rethrow;
    } on StateError {
      throw const Failure(489);
    } finally {
      if (project == null) workspace.lock();
    }
    await load(PageId.config);
    notice =
        'Project recovered. Create a fresh kit, review policies and reauthorize recipients and integrations. ${result["retireDevice"] == true ? "Old device revoked." : "Review the previous device under Devices."}';
    if (continuous)
      notice =
          'Recovered. Enable continuous recovery with a new card before the next change. Reauthorize recipients and integrations, and rotate exposed credentials.';
    final candidates = (result['previousRecipients'] as List).cast<String>();
    if (candidates.isEmpty) return;
    final previous = (await workspace.accessList())
        .where(
          (r) =>
              r['outgoing'] == true &&
              r['project_id'] == kit.project &&
              candidates.contains(r['id']),
        )
        .toList();
    while (previous.isNotEmpty && mounted && session != null) {
      final row = await showDialog<Json>(
        context: context,
        builder: (ctx) => SimpleDialog(
          title: const Text('Review former recipients'),
          children: [
            const Padding(
              padding: EdgeInsets.symmetric(horizontal: 24, vertical: 8),
              child: Text(
                'All previous routes are revoked. Select a previously active recipient for a new invitation. Set a new duration, verify the device and choose grants again.',
              ),
            ),
            for (final r in previous)
              SimpleDialogOption(
                onPressed: () => Navigator.pop(ctx, r),
                child: Text('${r["environment"]}  ·  ${_person(r)}'),
              ),
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Finish'),
            ),
          ],
        ),
      );
      if (row == null || !mounted || session == null) break;
      final terms = await chooseTerms('${_route(row)}\n${_target(row)}');
      if (terms == null || !mounted || session == null) continue;
      if (!await confirm(
        context,
        'Invite again?',
        '${_target(row)}\n\n${row["environment"]}  ·  ${terms.$2} days from acceptance. This may extend the prior deadline.',
        'Send invitation',
      ))
        continue;
      await workspace.inviteRecipient(
        kit.project,
        row['environment_id'],
        row['subject'],
        organizationId: row['organization_id'],
        acceptHours: terms.$1,
        accessDays: terms.$2,
      );
      previous.remove(row);
      notice =
          'Project recovered. Open Sharing to verify new invitations. Review integrations and renew recovery coverage.';
    }
  }
}
