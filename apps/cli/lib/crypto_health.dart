import 'dart:convert';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

const _suites = {'aes256', 'chacha20'};
const _roles = {'recipient', 'agent', 'ci', 'workload'};
final _uuid = RegExp(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$');

void _check(bool ok) {
  if (!ok) throw const Rejected();
}

bool _pin(String value) =>
    value.length == 44 &&
    base64.encode(base64.decode(value)) == value &&
    base64.decode(value).length == 32;

class _Rules {
  final int? interval;
  final int warning;
  final Set<String> deprecated, incidents;
  _Rules(Json data, [_Rules? parent])
    : interval = data['rotation_seconds'] ?? parent?.interval,
      warning = data['warning_seconds'] ?? parent?.warning ?? 604800,
      deprecated = {
        ...?parent?.deprecated,
        ...(data['deprecated_suites'] as List? ?? []).cast<String>(),
      },
      incidents = {
        ...?parent?.incidents,
        ...(data['compromised_pins'] as List? ?? []).cast<String>(),
      } {
    _check(
      data.keys.every(
        {
          'rotation_seconds',
          'warning_seconds',
          'deprecated_suites',
          'compromised_pins',
        }.contains,
      ),
    );
    _check(
      (interval == null || interval! > 0 && interval! < 1 << 31) &&
          warning >= 0 &&
          warning < 1 << 31,
    );
    _check(deprecated.every(_suites.contains) && incidents.every(_pin));
    if (parent?.interval != null) _check(interval! <= parent!.interval!);
  }
}

class _Findings {
  final critical = <String>{}, warning = <String>{}, unknown = <String>{};
  Json report() => {
    'status': critical.isNotEmpty
        ? 'critical'
        : warning.isNotEmpty
        ? 'warning'
        : unknown.isNotEmpty
        ? 'unknown'
        : 'ok',
    'critical': critical.toList(),
    'warnings': warning.toList(),
    'unknown': unknown.toList(),
  };
  void include(_Findings other) {
    critical.addAll(other.critical);
    warning.addAll(other.warning);
    unknown.addAll(other.unknown);
  }
}

// Never echo the raw server object, decrypted documents, or policy file.
// The inventory's deployment metadata is advisory. Only the current owner
// packets have been authenticated and opened by the native device.
Json cryptoHealth(
  String project,
  String owner,
  Json response,
  Json verified,
  Json policy,
  int now,
) {
  try {
    _check(
      _uuid.hasMatch(project) &&
          response['project'] == project &&
          _pin(owner) &&
          response['owner']['pin'] == owner &&
          verified['owner'] == owner,
    );
    final environments = (response['environments'] as List).cast<String>();
    _check(
      environments.every(_uuid.hasMatch) &&
          environments.toSet().length == environments.length,
    );
    final options = Json.from(policy);
    final overrides = options.remove('environments') as Json? ?? {};
    _check(overrides.keys.every(environments.contains));
    final rules = _Rules(options);
    final scope = response['outside'] as Json;
    final total = _Findings();
    final otherSets = scope['sets'] as int,
        otherEnvs = scope['environments'] as int;
    _check(otherSets >= 0 && otherEnvs >= 0);
    if (otherSets + otherEnvs > 0) total.unknown.add('other-owner-devices');
    final heads = verified['sets'] as Json;
    final sets = <String, Json>{};
    for (final row in response['revisions'] as List) {
      final id = row['id'] as String;
      final item = heads[id] as Json;
      final version = item['revision'] as int;
      final prior = row['prior_chacha'] as int;
      final created = row['created'] as int;
      final applies = (item['environments'] as List).cast<String>();
      _check(
        _uuid.hasMatch(id) &&
            !sets.containsKey(id) &&
            version > 0 &&
            version == row['head'] &&
            item['digest'] == row['digest'] &&
            _suites.contains(item['suite']) &&
            applies.every(environments.contains) &&
            prior >= 0 &&
            prior < version &&
            created > 0 &&
            created <= now + 60,
      );
      sets[id] = {
        'set': id,
        'revision': version,
        'suite': item['suite'],
        'age_seconds': (now - created).clamp(0, now),
        'environments': applies,
        'prior_revisions': version - 1,
        'prior_chacha': prior,
      };
    }
    _check(sets.length == heads.length);
    final routes = <String, List<Json>>{
      for (final env in environments) env: [],
    };
    for (final binding in response['bindings'] as List) {
      final env = binding['environment_id'] as String;
      final set = binding['set_id'] as String;
      final revision = binding['revision'] as int;
      _check(
        routes.containsKey(env) &&
            sets.containsKey(set) &&
            _roles.contains(binding['role']) &&
            revision > 0 &&
            revision <= (sets[set]!['revision'] as int),
      );
      routes[env]!.add(binding as Json);
    }

    Json device(String pin, int? enrolled, _Rules rule, _Findings findings) {
      _check(_pin(pin));
      final compromised = rule.incidents.contains(pin);
      if (compromised) findings.critical.add('reported-compromise');
      final due = enrolled == null || rule.interval == null
          ? null
          : enrolled + rule.interval!;
      if (enrolled == null) {
        findings.unknown.add('enrollment-unavailable');
      } else {
        _check(enrolled > 0 && enrolled <= now + 60);
        if (due == null) {
          findings.unknown.add('rotation-unscheduled');
        } else if (now >= due) {
          findings.critical.add('rotation-overdue');
        } else if (due - now <= rule.warning) {
          findings.warning.add('rotation-upcoming');
        }
      }
      return {
        'pin': pin,
        'reported_compromised': compromised,
        'enrollment_age_seconds': enrolled == null
            ? null
            : (now - enrolled).clamp(0, now),
        'rotation_at': due,
      };
    }

    Json coverage(Iterable<Json> selected, _Rules rule, _Findings findings) {
      final items = selected.toList();
      final migrated = items.where((s) => s['suite'] == 'chacha20').length;
      if (items.isEmpty) findings.unknown.add('no-applicable-revisions');
      if (items.any((s) => rule.deprecated.contains(s['suite'])))
        findings.warning.add('deprecated-owner-suite');
      return {
        'current': items.length,
        'chacha20': migrated,
        'aes256': items.length - migrated,
        'chacha20_percent': items.isEmpty
            ? null
            : migrated * 100 ~/ items.length,
      };
    }

    final enrolled = response['owner']['enrolled'] as int;
    final ownerKey = device(owner, enrolled, rules, total);
    final projectCoverage = coverage(sets.values, rules, total);
    final reports = <Json>[];
    for (final env in environments) {
      final local = _Rules(overrides[env] as Json? ?? {}, rules);
      final findings = _Findings();
      final bindings = <Json>[];
      for (final b in routes[env]!) {
        final state = _Findings();
        final expires = b['expires'] as int;
        final stale = sets[b['set_id']]!['revision'] != b['revision'];
        if (stale) state.warning.add('stale-revision');
        if (b['disabled'] as bool) state.warning.add('disabled-recipient');
        if (now >= expires) {
          state.warning.add('authorization-expired');
        } else if (expires - now <= local.warning) {
          state.warning.add('authorization-expiring');
        }
        if (local.deprecated.contains('aes256'))
          state.warning.add('deprecated-binding-suite');
        final key = device(b['pin'], b['enrolled'], local, state);
        bindings.add({
          'role': b['role'],
          'set': b['set_id'],
          'revision': b['revision'],
          'suite': 'aes256',
          'expires_at': expires,
          ...key,
          ...state.report(),
        });
        findings.include(state);
      }
      final selected = sets.values.where(
        (s) => (s['environments'] as List).contains(env),
      );
      final progress = coverage(selected, local, findings);
      final holder = device(owner, enrolled, local, findings);
      reports.add({
        'environment': env,
        'owner': holder,
        'coverage': progress,
        'bindings': bindings,
        ...findings.report(),
      });
      total.include(findings);
    }
    if (environments.isEmpty) total.unknown.add('no-environments');
    return {
      'profile': 'envarin.poc/crypto-health-v1',
      'project': project,
      'observed_at': now,
      'evidence': 'locally-verified-heads-server-reported-metadata',
      'owner': ownerKey,
      'coverage': projectCoverage,
      'other_sets': otherSets,
      'other_environments': otherEnvs,
      'sets': sets.values.toList(),
      'environments': reports,
      ...total.report(),
    };
  } catch (_) {
    throw const Rejected();
  }
}

/// Only the requested environment is exported. Project totals include other
/// environments and must never be treated as this environment's findings.
Json incidentObservation(Json report, String environment) {
  final rows = (report['environments'] as List).where(
    (e) => e['environment'] == environment,
  );
  _check(rows.length == 1 && _uuid.hasMatch(environment));
  final row = rows.single;
  return {
    'profile': 'envarin.poc/incident-observation-v1',
    'project': report['project'],
    'environment': environment,
    'observed_at': report['observed_at'],
    for (final key in ['status', 'critical', 'warnings', 'unknown'])
      key: row[key],
  };
}
