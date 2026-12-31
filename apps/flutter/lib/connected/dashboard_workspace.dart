part of 'workspace.dart';

enum OwnerKind {
  drift,
  outdated,
  proposals,
  approvals,
  publication,
  expiring,
  unknown,
  reported,
  matching,
}

enum OwnerLink {
  proposal,
  change,
  invite,
  deployment,
  release,
  agent,
  pipeline,
}

typedef OwnerScope = ({
  String project,
  String environment,
  String? set,
  String? title,
  int? revision,
});

class OwnerItem {
  final OwnerScope scope;
  final OwnerKind kind;
  final OwnerLink link;
  final String ref, title, detail;
  final int? time;
  final bool ready;
  const OwnerItem(
    this.scope,
    this.kind,
    this.link,
    this.ref,
    this.title,
    this.detail, {
    this.time,
    this.ready = false,
  });
}

bool expiresSoon(int deadline, DateTime now, int days) {
  final seconds = now.millisecondsSinceEpoch ~/ 1000;
  return deadline > seconds && deadline <= seconds + days * 86400;
}

// Only feed this function observations returned by inspectRelease. For a tie
// at the signed timestamp a mismatch remains visible until a later check.
({int mismatches, int matches, int stale}) latestChecks(
  List<Json> observations,
  DateTime now,
) {
  final latest = <String, Json>{};
  for (final row in observations) {
    if (row['mode'] != 'environment') continue;
    final key = row['instance'] as String, prior = latest[key];
    final order = prior == null
        ? 1
        : int.parse(row['observed']).compareTo(int.parse(prior['observed']));
    if (order > 0 || order == 0 && row['success'] == false) latest[key] = row;
  }
  final states = latest.values
      .map((r) => observationStatus(r, true, now))
      .toList();
  final mismatches = states.where((s) => s == 'Mismatch').length;
  final matches = states.where((s) => s == 'Match').length;
  return (
    mismatches: mismatches,
    matches: matches,
    stale: states.length - matches - mismatches,
  );
}

class _Runtime {
  final OwnerScope scope;
  final String release, client;
  final int expires;
  final List<Json> observations;
  final bool current;
  final String? unavailable;
  _Runtime(
    this.scope,
    this.release,
    this.client,
    this.expires,
    this.observations,
    this.current,
    this.unavailable,
  );

  OwnerItem at(DateTime now) {
    final checks = latestChecks(observations, now);
    final expired = expires <= now.millisecondsSinceEpoch ~/ 1000;
    final reason = expired ? 'Release expired' : unavailable;
    final kind = reason != null
        ? OwnerKind.unknown
        : checks.mismatches > 0
        ? OwnerKind.drift
        : checks.matches > 0 && checks.stale == 0
        ? OwnerKind.matching
        : OwnerKind.unknown;
    final detail =
        reason ??
        (checks.matches + checks.mismatches + checks.stale == 0
            ? 'No signed environment checks'
            : '${checks.mismatches} differing  ·  ${checks.matches} matching  ·  ${checks.stale} stale');
    return OwnerItem(
      scope,
      kind,
      expired || !current ? OwnerLink.deployment : OwnerLink.release,
      release,
      '$client  ·  r${scope.revision}',
      detail,
    );
  }
}

class OwnerDashboard {
  final DateTime refreshed;
  final List<Json> projects;
  final Map<String, String> environments = {};
  final Map<String, String> environmentProjects = {};
  final Set<String> partial = {};
  final _items = <OwnerItem>[], _runtime = <_Runtime>[];
  final _sets = <String, String>{};
  OwnerDashboard._(this.projects) : refreshed = DateTime.now();

  int setsIn(String? project) =>
      _sets.values.where((p) => project == null || p == project).length;

  // Recalculate freshness and the access window at their boundaries without
  // polling the server or rebuilding every task on each tick.
  Duration nextUpdate(DateTime now, int days) {
    final ms = now.millisecondsSinceEpoch;
    var delay = 60000;
    void consider(int seconds) {
      final until = seconds * 1000 - ms;
      if (until > 0) delay = min(delay, until);
    }

    for (final item in _items) {
      if (item.kind == OwnerKind.expiring) {
        consider(item.time!);
        consider(item.time! - days * 86400);
      }
    }
    for (final release in _runtime) {
      consider(release.expires);
      for (final row in release.observations) {
        if (row['mode'] == 'environment')
          consider(int.parse(row['observed']) + 301);
      }
    }
    return Duration(milliseconds: delay);
  }

  List<OwnerItem> items(
    DateTime now, {
    int days = 7,
    String? project,
    String? environment,
  }) {
    final result = [..._items, for (final runtime in _runtime) runtime.at(now)]
      ..removeWhere(
        (item) =>
            project != null && item.scope.project != project ||
            environment != null && item.scope.environment != environment ||
            item.kind == OwnerKind.expiring &&
                !expiresSoon(item.time!, now, days),
      );
    result.sort((a, b) {
      final kind = a.kind.index.compareTo(b.kind.index);
      if (kind != 0) return kind;
      final order = (a.time ?? 0).compareTo(b.time ?? 0);
      return order == 0 ? a.ref.compareTo(b.ref) : order;
    });
    return result;
  }
}

extension OwnerWorkspace on ConnectedWorkspace {
  Future<OwnerDashboard> ownerDashboard() async {
    final account = _keys, rel = membership?["id"], holder = device;
    if (account == null || membership?['owner'] != true || holder == null)
      throw const Failure(403);
    void checkSession() {
      if (_keys != account || membership?['id'] != rel || device != holder)
        throw const Failure(403);
    }

    final owned = (await projects())
        .where((p) => p['archived'] == false)
        .toList();
    checkSession();
    final contacts = {
      for (final row in await accessList())
        if (row['outgoing'] == true && row['usable'] == true)
          id(row['id']): row,
    };
    checkSession();
    final board = OwnerDashboard._(owned);
    for (final project in owned) {
      final pid = id(project['id']);
      final data =
          await _request('GET', 'sets/projects/$pid/dashboard') as Json;
      checkSession();
      if (data['project'] != pid || data['device'] != holder)
        throw const Failure(409);
      if (data['partial'] == true) board.partial.add(pid);
      List<Json> rows(String key) => (data[key] as List).cast<Json>();
      for (final e in rows('environments')) {
        final env = id(e['id']);
        if (board.environments.containsKey(env)) throw const Failure(409);
        board.environments[env] = e['name'];
        board.environmentProjects[env] = pid;
      }
      final heads = <String, Json>{}, titles = <String, String>{};
      for (final head in rows('heads')) {
        final set = id(head['set']);
        if (head['project'] != pid || board._sets.containsKey(set))
          throw const Failure(409);
        final meta = _revisionOp({'type': 'revision_info', 'head': head});
        titles[set] = meta['title'];
        heads[set] = head;
        board._sets[set] = pid;
      }
      OwnerScope scope(Json r, {bool recipient = false}) {
        final env = id(r['environment_id']),
            set = recipient ? null : id(r['set_id']);
        if (board.environmentProjects[env] != pid ||
            set != null && !heads.containsKey(set))
          throw const Failure(409);
        return (
          project: pid,
          environment: env,
          set: set,
          title: titles[set],
          revision: heads[set]?['revision'] as int?,
        );
      }

      Json? contact(String invitation, OwnerScope s) {
        final row = contacts[invitation];
        return row?['project_id'] == pid &&
                row?['environment_id'] == s.environment
            ? row
            : null;
      }

      String person(Json row) => [
        row['recipient_name'] ?? 'Recipient',
        row['organization_alias'] ??
            row['organization_name'] ??
            'Direct access',
        if (row['device_name'] != null) row['device_name'],
      ].toSet().join('  ·  ');
      for (final p in rows('proposals')) {
        final s = scope(p), who = contact(id(p['invitation']), s);
        final stale = p['stale'] == true || who == null || endedAccess(who);
        board._items.add(
          OwnerItem(
            s,
            OwnerKind.proposals,
            OwnerLink.proposal,
            id(p['id']),
            '${p["kind"] == "secret" ? "Secret" : "Variable"} change  ·  From r${p["revision"]}',
            '${stale ? "Outdated or inactive" : "Awaiting owner"}  ·  ${who == null ? "Recipient unavailable" : person(who)}',
            time: p['created'],
            ready: !stale,
          ),
        );
      }
      final rules = rows('approvals');
      final pending = {
        for (final r in rules)
          if (r['approved'] < r['required'] ||
              r['internal_approved'] < r['internal_required'])
            r['id'],
      };
      for (final rule in rules) {
        final s = scope(rule),
            needed = rule['required'] as int,
            inside = rule['internal_required'] as int;
        final ready =
            rule['approved'] >= needed && rule['internal_approved'] >= inside;
        if (ready && pending.contains(rule['id'])) continue;
        board._items.add(
          OwnerItem(
            s,
            ready ? OwnerKind.publication : OwnerKind.approvals,
            OwnerLink.change,
            id(rule['id']),
            rule['proposal'] == null
                ? 'Configuration change'
                : 'Supplier change',
            '${rule["approved"]}/$needed approvals${inside > 0 ? "  ·  ${rule['internal_approved']}/$inside internal" : ""}  ·  ${ready ? "Votes received" : "Awaiting votes"}',
            time: rule['created'],
            ready: ready,
          ),
        );
      }
      for (final r in rows('active')) {
        final s = scope(r, recipient: true), who = contact(id(r['id']), s);
        if (who == null || who['state'] != 'active' || endedAccess(who))
          continue;
        final deadline = accessCutoff(who);
        if (deadline == null) continue;
        board._items.add(
          OwnerItem(
            s,
            OwnerKind.expiring,
            OwnerLink.invite,
            id(r['id']),
            person(who),
            deadline == who['expires']
                ? 'Recipient access ends'
                : 'Membership ends first',
            time: deadline,
          ),
        );
      }
      for (final service in rows('services')) {
        final s = scope(service), agent = service['kind'] == 'Agent';
        board._items.add(
          OwnerItem(
            s,
            OwnerKind.expiring,
            agent ? OwnerLink.agent : OwnerLink.pipeline,
            s.set!,
            service['client_id'],
            '${service["kind"]} authorization ends',
            time: service['expires'],
          ),
        );
      }
      for (final d in rows('deliveries')) {
        final s = scope(d), rev = d['revision'] as int;
        if (rev < 1 || rev > s.revision!) throw const Failure(409);
        final confirmed = d['confirmed'] != null;
        board._items.add(
          OwnerItem(
            s,
            !confirmed
                ? OwnerKind.unknown
                : rev < s.revision!
                ? OwnerKind.outdated
                : OwnerKind.reported,
            OwnerLink.deployment,
            s.set!,
            confirmed ? 'Supplier reported r$rev' : 'Exported r$rev',
            confirmed
                ? 'Approved r${s.revision}  ·  Supplier report only'
                : 'No supplier deployment report',
            time: d['confirmed'],
          ),
        );
      }
      for (final r in rows('releases')) {
        final s = scope(r),
            release = id(r['id']),
            rev = r['revision'] as int,
            client = r['client_id'] as String;
        if (rev < 1 || rev > s.revision!) throw const Failure(409);
        if (rev < s.revision!) {
          board._items.add(
            OwnerItem(
              s,
              OwnerKind.outdated,
              OwnerLink.deployment,
              release,
              '$client  ·  Release r$rev',
              'Approved r${s.revision}  ·  Earlier release, runtime unknown',
            ),
          );
          continue;
        }
        final receipt = savedReceipt(release);
        var current = r['current'] == true;
        String? reason = !current
            ? 'Release inactive'
            : receipt == null
            ? 'Verify with publication receipt'
            : null;
        List<Json> observations = [];
        if (current) {
          board._items.add(
            OwnerItem(
              s,
              OwnerKind.expiring,
              OwnerLink.deployment,
              release,
              client,
              'Workload access ends',
              time: r['expires'],
            ),
          );
          if (receipt != null) {
            try {
              final result = await inspectRelease(
                heads[s.set]!,
                s.environment,
                r,
                receipt,
              );
              checkSession();
              if (result['current'] == true) {
                observations = (result['observations'] as List).cast<Json>();
              } else {
                current = false;
                reason = 'Release changed. Refresh to check again.';
              }
            } on Failure catch (error) {
              if (error.status != 468 && error.status != 470) rethrow;
              reason = 'Verification failed. Check the original receipt.';
            }
          }
        }
        board._runtime.add(
          _Runtime(
            s,
            release,
            client,
            r['expires'],
            observations,
            current,
            reason,
          ),
        );
      }
    }
    checkSession();
    return board;
  }
}
