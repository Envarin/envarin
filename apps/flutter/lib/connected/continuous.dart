part of 'screen.dart';

const _purpose = {
  'exercise': 'Restoration exercise',
  'restore': 'Live device replacement',
  'replace': 'Replace recovery policy',
};

/// A project set contains every environment. Display all gates together.
class RecoveryStatusPanel extends StatelessWidget {
  final Json state;
  final Map<String, String> names;
  const RecoveryStatusPanel(this.state, this.names, {super.key});
  @override
  Widget build(BuildContext context) {
    final ch = state['challenge'] as Json;
    final exercise = state['exercise'] as Json;
    final capsule = state['capsule'] as Json;
    final schedule = state['schedule'] as Json? ?? {};
    String date(int epoch) => DateTime.fromMillisecondsSinceEpoch(
      epoch * 1000,
      isUtc: true,
    ).toIso8601String().substring(0, 16).replaceFirst('T', ' ');
    final overdue =
        schedule.isNotEmpty &&
        schedule['due'] <= DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final roster = state['directory'] as Json?;
    final eligible = (state['eligible'] as List).cast<String>();
    final rules = capsule['plan']['policy']['rules'] as Json;
    final current = exercise['successor'] == capsule['transfer']['successor'];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '${(capsule["transfer"]["updates"] as Json).length} sets covered',
          style: label,
        ),
        const SizedBox(height: 8),
        const Text(
          'A full restore requires every environment. Changes refresh coverage and close pending requests.',
          style: small,
        ),
        const Divider(height: 24),
        for (final row in QuorumStatus.from(state).entries) ...[
          Text(
            '${names[row.key] ?? row.key}  ·  ${row.value.health}',
            style: label,
          ),
          Text(
            '${row.value.required} required  ·  ${row.value.available} of ${row.value.total} eligible${liveChallenge(ch) ? "  ·  ${row.value.approved} approved" : ""}',
            style: small,
          ),
          if (roster != null)
            for (final who in (rules[row.key][1] as List).cast<String>())
              Text(
                '${roster[who] ?? "Unavailable device"}  ·  ${who.substring(0, 8)}…  ·  ${!eligible.contains(who)
                    ? "Ineligible"
                    : liveChallenge(ch) && ch["votes"][who] != null
                    ? "Approved"
                    : "Eligible"}',
                style: small,
              ),
          const SizedBox(height: 12),
        ],
        if (eligible.length <
            (capsule['plan']['policy']['members'] as Json? ?? {}).length)
          const Text(
            'Publication paused. Replace unavailable custodians using the existing quorum.',
            style: small,
          ),
        if (ch.isNotEmpty)
          Text(
            '${_purpose[ch["kind"]]}  ·  ${liveChallenge(ch) ? "Open" : "Expired"}',
            style: label,
          ),
        if (liveChallenge(ch))
          SelectableText(
            'Request  ·  ${ch["nonce"]}\nUntil ${DateTime.fromMillisecondsSinceEpoch(int.parse(ch["expires"]) * 1000).toLocal()}',
            style: small,
          ),
        const Divider(height: 24),
        Text(
          exercise.isEmpty
              ? 'No completed exercise'
              : current
              ? 'Current coverage exercised'
              : 'Coverage changed since last exercise',
          style: label,
        ),
        if (exercise.isNotEmpty) Text(exercise['at'], style: small),
        if (state['evidence'] != null) Text(state['evidence'], style: small),
        const Divider(height: 24),
        Text(
          schedule.isEmpty
              ? 'Manual exercises'
              : 'Every ${schedule["days"]} days',
          style: label,
        ),
        if (schedule.isNotEmpty)
          Text(
            '${overdue ? "Due since" : "Next exercise"} ${date(schedule["due"])} UTC',
            style: small,
          ),
        if (overdue && schedule['retry'] != null && !liveChallenge(ch))
          Text('Retry from ${date(schedule["retry"])} UTC', style: small),
        const SizedBox(height: 10),
        const Text(
          'Share your owner device fingerprint independently with custodians.',
          style: small,
        ),
        SelectableText(
          capsule['transfer']['previous'],
          style: mono.copyWith(fontSize: 12),
        ),
      ],
    );
  }
}

extension _ContinuousRecovery on _ConnectedState {
  Future<Json?> readCard() async {
    final file = await openFile(
      confirmButtonText: 'Open customer recovery card',
    );
    if (file == null) return null;
    if (await file.length() > 24 * 1024) throw const Failure(489);
    final card = jsonDecode(await file.readAsString()) as Json;
    id(card['project']);
    id(card['membership']);
    return card;
  }

  Future<void> coveragePanel() async {
    final pid = id(project!['id']);
    final current = await ws.continuityStatus(pid, ws.membership!);
    if (current.isNotEmpty) {
      final receipt = current['exercise'] as Json;
      if (receipt.isNotEmpty &&
          receipt['successor'] == current['capsule']['transfer']['successor']) {
        try {
          current['evidence'] = (await ws.auditHistory(
            pid,
          )).exerciseEvidence(receipt);
        } on Failure {
          current['evidence'] =
              'Could not verify exercise evidence. Check the audit history.';
        }
      }
      current['directory'] = <String, dynamic>{
        for (final row in await ws.custodianDevices(pid))
          row['fingerprint']: row['name'],
      };
    }
    if (!mounted || session == null) return;
    final ch = current['challenge'] as Json? ?? {};
    final active = liveChallenge(ch);
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) {
        Widget button(String text, String code) => TextButton(
          onPressed: () => Navigator.pop(ctx, code),
          child: Text(text),
        );
        return AlertDialog(
          title: const Text('Continuous recovery'),
          scrollable: true,
          content: SizedBox(
            width: 460,
            child: current.isEmpty
                ? const Text(
                    'Set up coverage before writing after a restore. Protect every set automatically with verified devices from your organization. Save one customer card and keep it separate from both passwords. Protecting a project requires at least one other organization member. Test data only.',
                  )
                : RecoveryStatusPanel(current, environmentNames),
          ),
          actions: [
            button('Close', 'close'),
            if (current.isEmpty)
              button('Set up coverage', 'setup')
            else ...[
              button('Schedule', 'schedule'),
              if (active && ch['kind'] == 'replace') ...[
                button('Configure replacement', 'setup'),
                button('Add environment', 'add'),
              ] else
                button('Request policy change', 'replace'),
              if (active && ch['kind'] == 'exercise')
                button('Run exercise', 'run')
              else
                button('Request exercise', 'exercise'),
            ],
          ],
        );
      },
    );
    if (result == null || result == 'close' || !mounted || session == null)
      return;
    if (result == 'schedule') {
      final choice = await showDialog<(int, bool)>(
        context: context,
        builder: (_) => _RecoverySchedule(current['schedule']?['days'] ?? 0),
      );
      if (choice == null || !mounted || session == null) return;
      await ws.scheduleExercises(pid, choice.$1, startNow: choice.$2);
      notice = choice.$1 == 0
          ? 'Automatic requests disabled. Existing requests keep their deadline.'
          : 'Schedule saved. Reopen Continuous recovery for the next deadline and request ID.';
      return;
    }
    if (result == 'setup' || result == 'add') {
      if (current.isNotEmpty &&
          QuorumStatus.from(current).values.any((q) => q.approved < q.required))
        throw const Failure(412);
      return configureCoverage(pid, result == 'add');
    }
    if (result == 'run') {
      final card = await readCard();
      if (card == null || !mounted || session == null) return;
      if (card['project'] != pid) throw const Failure(489);
      final data = await form(context, 'Restoration exercise', Task.exercise);
      if (data == null || !mounted || session == null) return;
      await ws.finishQuorum(
        ws.membership!,
        card,
        data['device'],
        data['root'],
        'exercise',
      );
      notice =
          'Exercise passed. The replacement opened every covered head and policy. No device or access changed.';
      return;
    }
    await startRequest(pid, ws.membership!, result);
  }

  Future<void> startRequest(String project, Json member, String kind) async {
    if (!await confirm(
      context,
      _purpose[kind]!,
      'Project $project\n\nThis replaces any open request. Custodians have 15 minutes to contribute under Devices → Custodian requests. Verify the request ID and purpose independently.',
      'Start request',
    ))
      return;
    final ch = await ws.requestQuorum(project, member, kind);
    notice =
        '${_purpose[kind]} requested. Reopen this screen after approval. Request ID ${ch["nonce"]}';
  }

  Future<void> configureCoverage(String pid, bool add) async {
    final roster = await ws.custodianDevices(pid);
    if (!mounted || session == null) return;
    if (roster.isEmpty || envs.isEmpty) {
      notice =
          'Create an environment and enroll a second member of your organization first.';
      return;
    }
    Json? extra;
    if (add) {
      final label = await form(context, 'Add protected environment', Task.name);
      if (label == null) return;
      extra = ws.protectedEnvironment(label['name']);
    }
    final rules = <String, RecoveryRule>{};
    final summary = <String>[];
    for (final e in [...envs, ?extra]) {
      if (!mounted || session == null) return;
      final rule = await showDialog<RecoveryRule>(
        context: context,
        builder: (_) => _SetupFields<RecoveryRule>(
          title: 'Protect ${e["name"]}',
          submit: 'Continue',
          note:
              'Obtain device fingerprints directly from the custodians under Devices. Enter one per person, separated by commas. Choose up to five people across this project. Every environment must reach its own threshold.',
          fields: const {
            'pins': ('Verified device fingerprints', ''),
            'required': ('Required people', '1'),
          },
          invalid: 'Check fingerprints, unique membership and threshold.',
          buildResult: (v) {
            final pins = v['pins']!.split(',').map((p) => p.trim()).toList();
            final count = int.parse(v['required']!);
            final people = pins
                .map(
                  (p) => roster.singleWhere(
                    (r) => r['fingerprint'] == p,
                  )['subject'],
                )
                .toSet();
            if (people.length != pins.length ||
                pins.length > 5 ||
                count < 1 ||
                count > pins.length)
              throw const FormatException();
            return (required: count, pins: pins);
          },
        ),
      );
      if (rule == null) return;
      rules[id(e['id'])] = rule;
      final names = rule.pins
          .map((p) => roster.singleWhere((r) => r['fingerprint'] == p)['name'])
          .join(', ');
      summary.add(
        '${e["name"]}  ·  ${rule.required} of ${rule.pins.length}  ·  $names',
      );
    }
    if (!mounted ||
        session == null ||
        !await confirm(
          context,
          'Review all environments',
          '${summary.join("\n")}\n\nKeep the card and both passwords separate. Run an exercise after activation. Uncovered writes will be blocked. Changing the policy or adding environments requires the current quorum.',
          'Prepare card',
        ))
      return;
    if (!mounted || session == null) return;
    final data = await form(context, 'Protect customer card', Task.prepareKit);
    if (data == null) return;
    final file = await readVault();
    if (file == null || !mounted || session == null) return;
    final draft = await ws.prepareCoverage(
      pid,
      rules,
      file,
      data['root'],
      data['device'],
      environment: extra,
    );
    if (!await saveLocalFile(
          'envarin-$pid-${DateTime.now().millisecondsSinceEpoch}.card',
          jsonEncode(draft.card),
        ) ||
        !mounted ||
        session == null)
      return;
    if (!await confirm(
      context,
      'Verify saved card',
      'Reopen the saved card to activate automatic coverage for all sets. Any existing snapshot kit will no longer authorize a transfer.',
      'Reopen and activate',
    ))
      return;
    if (jsonEncode(await readCard()) != jsonEncode(draft.card))
      throw const Failure(489);
    await ws.activateCoverage(draft);
    await load(PageId.config);
    notice =
        'Continuous recovery enabled. Open Continuous recovery to request a restoration exercise.';
  }

  Future<void> custodianInbox() async {
    final pending = await ws.pendingRecovery();
    if (!mounted || session == null) return;
    if (pending.isEmpty) {
      notice = 'No open requests for this device.';
      return;
    }
    final item = await showDialog<Json>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('Custodian requests'),
        children: [
          for (final r in pending)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, r),
              child: Text('${r["name"]}  ·  ${_purpose[r["kind"]]}'),
            ),
        ],
      ),
    );
    if (item == null || !mounted || session == null) return;
    final pin = await showDialog<String>(
      context: context,
      builder: (_) => _SetupFields<String>(
        title: _purpose[item['kind']]!,
        note:
            '${item["name"]}  ·  ${item["id"]}\nRequest ${item["nonce"]}\n\nConfirm this purpose and request ID independently with the owner. ${item["kind"] == "replace" ? "This allows the owner to change all thresholds and custodians." : "Your encrypted contribution helps the customer open the current configuration on a replacement device."}',
        fields: const {'pin': ('Verified owner device fingerprint', '')},
        invalid: 'Enter the owner device fingerprint.',
        submit: 'Approve request',
        buildResult: (v) => v['pin']!,
      ),
    );
    if (pin == null || !mounted || session == null) return;
    final vote = await ws.contribution(item['id'], item, pin.trim());
    await ws.submitContribution(item['id'], vote);
    notice = 'Signed approval submitted for ${item["name"]}.';
  }

  Future<void> recoverContinuously(Json member) async {
    final card = await readCard();
    if (card == null || !mounted || session == null) return;
    final pid = id(card['project']);
    if (card['membership'] != member['id']) throw const Failure(489);
    final state = await ws.continuityStatus(pid, member);
    if (state.isEmpty ||
        state['planDigest'] != card['plan'] ||
        !mounted ||
        session == null)
      throw const Failure(412);
    final ch = state['challenge'] as Json;
    if (ch['kind'] != 'restore' || !liveChallenge(ch))
      return startRequest(pid, member, 'restore');
    final status = QuorumStatus.from(state);
    if (status.values.any((q) => q.approved < q.required)) {
      notice =
          'Awaiting approval for ${ch["nonce"]}. ${status.values.where((q) => q.approved < q.required).length} environments still need custodians.';
      return;
    }
    final data = await form(context, 'Unlock customer card', Task.recover);
    if (data == null || !mounted || session == null) return;
    final kit = await ws.finishQuorum(
      member,
      card,
      data['device'],
      data['root'],
      'restore',
    );
    if (kit != null && mounted && session != null)
      await transferProject(member, kit, data, continuous: true);
  }
}

class _RecoverySchedule extends StatefulWidget {
  final int days;
  const _RecoverySchedule(this.days);
  @override
  State<_RecoverySchedule> createState() => _ScheduleState();
}

class _ScheduleState extends State<_RecoverySchedule> {
  late int? days = widget.days;
  bool now = false;
  @override
  Widget build(BuildContext context) {
    final valid = days != null && days! >= 0 && days! <= 365;
    return AlertDialog(
      title: const Text('Schedule restoration exercises'),
      scrollable: true,
      content: SizedBox(
        width: 410,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'A scheduled request gives custodians 15 minutes to approve. The owner still needs the offline card and both passwords. Missed requests retry daily.',
            ),
            const SizedBox(height: 18),
            TextFormField(
              initialValue: widget.days.toString(),
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: 'Interval in days',
                helperText: 'Enter 0 to disable future requests',
                errorText: valid ? null : 'Enter 0 to 365 days',
              ),
              onChanged: (v) =>
                  setState(() => days = int.tryParse(v.trim(), radix: 10)),
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Start now if no request is open'),
              value: valid && days != 0 && now,
              onChanged: !valid || days == 0
                  ? null
                  : (v) => setState(() => now = v!),
            ),
            const Text(
              'Saving resets the interval. An open request keeps its original deadline.',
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
        FilledButton(
          onPressed: valid
              ? () => Navigator.pop(context, (days!, days != 0 && now))
              : null,
          child: const Text('Save schedule'),
        ),
      ],
    );
  }
}
