import 'dart:convert';
import 'package:envarin_agent/incidents.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void check(bool valid) {
  if (!valid) throw StateError('Unexpected incident result');
}

void reject(void Function() call) {
  try {
    call();
  } on Rejected {
    return;
  }
  throw StateError('Invalid incident transition accepted');
}

String pin(int n) => base64.encode(List.filled(32, n));

void main() {
  const id = '12345678-1000-4000-8000-000000000001';
  const code = 'capture-due';
  Json responder(int n) => {
    'person': '12345678-1000-4000-8000-00000000000$n',
    'pin': pin(n),
  };
  final config = <String, dynamic>{
    'source': {'deployment': id},
    'monitor': pin(1),
    'responders': [responder(2), responder(3)],
    'max_age_seconds': 30,
    'ack_seconds': 10,
    'remedy_seconds': 20,
  };
  final policy = IncidentPolicy(config);
  reject(
    () => IncidentPolicy({
      ...config,
      'thresholds': {'critical': 0},
    }),
  );
  reject(
    () => IncidentPolicy({
      ...config,
      'responders': [responder(1), responder(3)],
    }),
  );
  reject(
    () => IncidentPolicy({
      ...config,
      'responders': [
        responder(2),
        {...responder(2), 'pin': pin(3)},
      ],
    }),
  );
  reject(
    () => findings({
      'status': 'critical',
      'critical': ['PRIVATE_FIXTURE'],
      'warnings': [],
      'unknown': [],
    }, true),
  );
  final state = IncidentState(policy);
  final records = <Json>[];
  void apply(
    String action,
    int time, {
    int actor = 1,
    Json details = const {},
  }) {
    final body = <String, dynamic>{
      'binding': policy.binding,
      'parent': state.root,
      'sequence': state.height + 1,
      'time': time,
      'action': action,
      'actor': pin(actor),
      ...details,
    };
    state.apply(body);
    records.add(body);
  }

  void observe(int time, [bool warning = true]) => apply(
    'sample',
    time,
    details: {
      'observed_at': time,
      'findings': {if (warning) code: 'warning'},
    },
  );
  apply('init', 100, details: {'journal': id});
  observe(101);
  reject(() => observe(101));
  observe(102, false);
  observe(103);
  check(state.active.isEmpty);
  observe(104);
  final first = state.active[code]!;
  final job = state.outbox.keys.single;
  observe(105);
  check(state.active[code] == first && state.outbox.length == 1);
  apply(
    'delivery',
    106,
    details: {
      'results': {job: false},
    },
  );
  check(state.outbox[job]!['next'] == 136);
  check(!state.due(113) && state.due(114));
  apply('tick', 114);
  apply('tick', 115);
  check(state.history.where((e) => e['event'] == 'escalate-ack').length == 1);
  apply('ack', 116, actor: 2, details: {'incident': first});
  apply(
    'remediate',
    117,
    actor: 2,
    details: {'incident': first, 'evidence': id},
  );
  observe(119, false);
  observe(120);
  reject(() => apply('resolve', 121, actor: 3, details: {'incident': first}));
  apply('tick', 124);
  check(state.history.last['event'] == 'escalate-remedy');
  apply('gap', 125);
  check(state.active.containsKey('monitor-unavailable'));
  reject(() => apply('resolve', 126, actor: 3, details: {'incident': first}));
  observe(127, false);
  reject(() => apply('resolve', 128, actor: 2, details: {'incident': first}));
  apply('resolve', 128, actor: 3, details: {'incident': first});
  observe(129);
  observe(130);
  check(state.active[code] != first && state.active[code] != null);
  apply(
    'delivery',
    136,
    details: {
      'results': {job: true},
    },
  );
  check(!state.outbox.containsKey(job));
  final replay = IncidentState(policy);
  for (final record in records) {
    replay.apply(record);
  }
  check(
    replay.checkpoint == state.checkpoint &&
        jsonEncode(replay.outbox) == jsonEncode(state.outbox),
  );
  reject(() => replay.apply(records.last));
  check(
    !jsonEncode(state.outbox).contains(pin(2)) &&
        !jsonEncode(state.outbox).contains(id),
  );
  print(
    'PASS  Thresholds, deadlines, recurrence, recovery evidence, retry identity and replay',
  );
}
