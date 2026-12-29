/// Customer-side incident state, reconstructed from authenticated inputs.
library;

import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void requireIncident(bool valid) {
  if (!valid) throw const Rejected();
}

String incidentHash(Object value) =>
    sha256.convert(utf8.encode(jsonEncode(value))).toString();
final incidentUuid = RegExp(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$');
bool validPin(String text) =>
    text.length == 44 &&
    base64.decode(text).length == 32 &&
    base64.encode(base64.decode(text)) == text;

// No source-provided text, IDs, contacts or labels enter notification payloads.
const projectCodes = {
  'critical': {'rotation-overdue', 'reported-compromise'},
  'warning': {
    'stale-revision',
    'disabled-recipient',
    'authorization-expired',
    'authorization-expiring',
    'deprecated-binding-suite',
    'rotation-upcoming',
    'deprecated-owner-suite',
  },
  'unknown': {
    'rotation-unscheduled',
    'enrollment-unavailable',
    'no-applicable-revisions',
  },
};
const backupCodes = {
  'critical': {
    'checkpoint-mismatch',
    'active-chain-unverified',
    'rotation-overdue',
    'quorum-unavailable',
    'compromise-hold',
    'rotation-request-expired',
    'successor-policy-mismatch',
    'candidate-chain-unverified',
    'candidate-size-mismatch',
    'exercise-incomplete',
  },
  'warning': {
    'capture-due',
    'exercise-due',
    'deprecated-recipient-suite',
    'rotation-upcoming',
    'no-spare-custodian',
    'rotation-pending',
    'deprecated-target-suite',
  },
  'unknown': {
    'independent-checkpoint-missing',
    'rotation-unscheduled',
    'first-observation-unavailable',
  },
};

Json findings(Json data, bool backup) {
  final result = <String, dynamic>{};
  final codes = backup ? backupCodes : projectCodes;
  String? level;
  for (final entry in codes.entries) {
    final list = data[entry.key == 'warning' ? 'warnings' : entry.key] as List;
    for (final code in list.cast<String>()) {
      requireIncident(entry.value.contains(code) && !result.containsKey(code));
      result[code] = entry.key;
      level ??= entry.key;
    }
  }
  requireIncident(data['status'] == (level ?? 'ok'));
  return result;
}

class IncidentPolicy {
  final Json source;
  final String monitor;
  final Map<String, String> responders;
  final int maxAge, ackSeconds, remedySeconds;
  final bool independent;
  final Map<String, int> thresholds;
  IncidentPolicy(Json config)
    : source = config['source'],
      monitor = config['monitor'],
      responders = {
        for (final row in config['responders'] as List)
          row['pin'] as String: row['person'] as String,
      },
      maxAge = config['max_age_seconds'],
      ackSeconds = config['ack_seconds'],
      remedySeconds = config['remedy_seconds'],
      independent = config['independent_review'] ?? true,
      thresholds = {
        'critical': 1,
        'warning': 2,
        'unknown': 2,
        ...(config['thresholds'] as Json? ?? {}).cast<String, int>(),
      } {
    requireIncident(
      validPin(monitor) &&
          responders.keys.every(validPin) &&
          !responders.containsKey(monitor) &&
          responders.length == (config['responders'] as List).length &&
          responders.length == responders.values.toSet().length &&
          responders.values.every(incidentUuid.hasMatch) &&
          responders.length >= (independent ? 2 : 1),
    );
    requireIncident(
      maxAge > 0 &&
          maxAge <= 86400 &&
          ackSeconds > 0 &&
          remedySeconds > ackSeconds &&
          remedySeconds <= 31536000 &&
          thresholds.length == 3 &&
          thresholds.values.every((x) => x > 0 && x <= 100),
    );
    if (backup) {
      requireIncident(
        source.length == 1 && incidentUuid.hasMatch(source['deployment']),
      );
    } else {
      requireIncident(
        source.length == 3 &&
            incidentUuid.hasMatch(source['project']) &&
            incidentUuid.hasMatch(source['environment']) &&
            validPin(source['owner']) &&
            source['owner'] != monitor,
      );
    }
  }
  bool get backup => source.containsKey('deployment');
  String get binding => incidentHash([
    'envarin.poc/incidents-v1',
    if (backup)
      source['deployment']
    else ...[
      source['project'],
      source['environment'],
      source['owner'],
    ],
    monitor,
    for (final key in responders.keys.toList()..sort()) [key, responders[key]],
    independent,
    maxAge,
    ackSeconds,
    remedySeconds,
    for (final level in ['critical', 'warning', 'unknown']) thresholds[level],
  ]);
}

class IncidentState {
  final IncidentPolicy policy;
  final cases = <String, Json>{};
  final active = <String, String>{};
  final history = <Json>[];
  final outbox = <String, Json>{};
  final _streak = <String, int>{};
  int lastAt = 0, observed = 0;
  String? sampleHash;
  bool gap = false;
  String root = 'initial';
  int height = 0;
  String get checkpoint => '$height:$root';
  IncidentState(this.policy);

  void _transition(
    Json item,
    String event,
    int now, {
    String? actor,
    String? evidence,
  }) {
    final entry = <String, dynamic>{
      'incident': item['incident'],
      'event': event,
      'time': now,
      'code': item['code'],
      'severity': item['severity'],
      'state': item['state'],
      if (actor != null) 'person': policy.responders[actor],
      if (evidence != null) 'evidence': evidence,
    };
    history.add(entry);
    final id = incidentHash([root, height, entry]);
    final message = Json.from(entry)
      ..remove('person')
      ..remove('evidence');
    outbox[id] = {
      'message': {
        'profile': 'envarin.poc/notification-v1',
        'id': id,
        ...message,
      },
      'destination': event.startsWith('escalate-') ? 'escalation' : 'primary',
      'attempts': 0,
      'next': now,
    };
  }

  void _observe(String code, String severity, int now) {
    final count = (_streak[code] ?? 0) + 1;
    _streak[code] = count;
    if (active.containsKey(code)) {
      final item = cases[active[code]]!;
      item.remove('clear_at');
      return;
    }
    if (code != 'monitor-unavailable' && count < policy.thresholds[severity]!)
      return;
    final id = incidentHash([root, height, code]);
    active[code] = id;
    final item = cases[id] = {
      'incident': id,
      'code': code,
      'severity': severity,
      'state': 'open',
      'opened': now,
      'ack_due': now + policy.ackSeconds,
      'remedy_due': now + policy.remedySeconds,
    };
    _transition(item, 'opened', now);
  }

  bool due(int now) => active.values.any((id) {
    final item = cases[id]!;
    return item['state'] == 'open' &&
            !item.containsKey('ack_missed') &&
            now >= item['ack_due'] ||
        !item.containsKey('remedy_missed') && now >= item['remedy_due'];
  });

  void _deadlines(int now) {
    for (final id in active.values) {
      final item = cases[id]!;
      for (final step in ['ack', 'remedy']) {
        if (step == 'ack' && item['state'] != 'open') continue;
        if (!item.containsKey('${step}_missed') && now >= item['${step}_due']) {
          item['${step}_missed'] = now;
          _transition(item, 'escalate-$step', now);
        }
      }
    }
  }

  // This method is also used during replay. All lifecycle checks apply to
  // historical transitions, including actor separation and observation order.
  void apply(Json body) {
    final at = body['time'] as int;
    final actor = body['actor'] as String;
    final action = body['action'] as String;
    requireIncident(
      body['binding'] == policy.binding &&
          body['parent'] == root &&
          body['sequence'] == height + 1 &&
          at >= lastAt &&
          (height == 0) == (action == 'init'),
    );
    if (['ack', 'remediate', 'resolve'].contains(action)) {
      requireIncident(policy.responders.containsKey(actor));
    } else {
      requireIncident(actor == policy.monitor);
    }
    _deadlines(at);
    switch (action) {
      case 'init':
        requireIncident(incidentUuid.hasMatch(body['journal']));
      case 'tick':
        break;
      case 'gap':
        gap = true;
        _streak.clear();
        for (final id in active.values) {
          cases[id]!.remove('clear_at');
        }
        _observe('monitor-unavailable', 'critical', at);
      case 'sample':
        final stamp = body['observed_at'] as int;
        final sample = body['findings'] as Json;
        requireIncident(
          stamp > observed && stamp <= at && at - stamp <= policy.maxAge,
        );
        if (stamp - observed > policy.maxAge) _streak.clear();
        observed = stamp;
        sampleHash = incidentHash(sample);
        gap = false;
        _streak.removeWhere((code, _) => !sample.containsKey(code));
        for (final id in active.values) {
          final item = cases[id]!;
          if (item['state'] == 'remediated' &&
              !sample.containsKey(item['code']) &&
              stamp > item['remediated_at']) {
            item['clear_at'] = stamp;
          }
        }
        for (final entry in sample.entries) {
          requireIncident(
            (policy.backup ? backupCodes : projectCodes)[entry.value]?.contains(
                  entry.key,
                ) ==
                true,
          );
          _observe(entry.key, entry.value, at);
        }
      case 'ack':
      case 'remediate':
      case 'resolve':
        final item = cases[body['incident']]!;
        requireIncident(active[item['code']] == item['incident']);
        if (action == 'ack') {
          requireIncident(item['state'] == 'open');
          item.addAll({
            'state': 'acknowledged',
            'assignee': policy.responders[actor],
          });
        } else if (action == 'remediate') {
          requireIncident(
            item['state'] == 'acknowledged' &&
                item['assignee'] == policy.responders[actor] &&
                incidentUuid.hasMatch(body['evidence']),
          );
          item.addAll({
            'state': 'remediated',
            'evidence': body['evidence'],
            'remediated_at': at,
          });
        } else {
          requireIncident(
            item['state'] == 'remediated' &&
                !gap &&
                item['clear_at'] == observed &&
                at - observed <= policy.maxAge &&
                (!policy.independent ||
                    item['assignee'] != policy.responders[actor]),
          );
          item.addAll({'state': 'resolved', 'resolved_at': at});
          active.remove(item['code']);
          _streak.remove(item['code']);
        }
        _transition(
          item,
          item['state'],
          at,
          actor: actor,
          evidence: body['evidence'],
        );
      case 'delivery':
        for (final result in (body['results'] as Json).entries) {
          final job = outbox[result.key]!;
          requireIncident(job['next'] <= at);
          if (result.value as bool) {
            outbox.remove(result.key);
          } else {
            final attempts = job['attempts'] as int;
            job['attempts'] = attempts + 1;
            job['next'] = at + (30 << attempts.clamp(0, 7)).clamp(30, 3600);
          }
        }
      default:
        throw const Rejected();
    }
    height++;
    lastAt = at;
    root = incidentHash(body);
  }
}
