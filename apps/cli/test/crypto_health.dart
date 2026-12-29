import 'dart:convert';
import 'package:envarin_cli/crypto_health.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void check(bool valid) {
  if (!valid) throw StateError('Unexpected health result');
}

void reject(void Function() call) {
  try {
    call();
  } on Rejected {
    return;
  }
  throw StateError('Invalid policy or metadata accepted');
}

void main() {
  const project = '11111111-1111-4111-8111-111111111111';
  const env = '22222222-2222-4222-8222-222222222222';
  const other = '33333333-3333-4333-8333-333333333333';
  const set = '44444444-4444-4444-8444-444444444444';
  final owner = base64.encode(List.filled(32, 1));
  final recipient = base64.encode(List.filled(32, 2));
  final data = <String, dynamic>{
    'project': project,
    'owner': {'pin': owner, 'enrolled': 100},
    'environments': [env, other],
    'outside': {'sets': 0, 'environments': 0},
    'revisions': [
      {'id': set, 'head': 2, 'created': 160, 'digest': 'ok', 'prior_chacha': 0},
    ],
    'bindings': [
      {
        'environment_id': env,
        'role': 'recipient',
        'pin': recipient,
        'enrolled': 120,
        'expires': 220,
        'revision': 1,
        'disabled': false,
        'set_id': set,
        'unexpected': 'PRIVATE_FIXTURE',
      },
    ],
    'heads': [
      {'packet': 'PRIVATE_FIXTURE'},
    ],
  };
  final verified = <String, dynamic>{
    'owner': owner,
    'sets': {
      set: {
        'revision': 2,
        'digest': 'ok',
        'suite': 'chacha20',
        'environments': [env],
      },
    },
  };
  Json run(Json policy, [int now = 200]) =>
      cryptoHealth(project, owner, data, verified, policy, now);
  final rules = <String, dynamic>{
    'rotation_seconds': 500,
    'warning_seconds': 20,
    'environments': {
      env: {
        'rotation_seconds': 120,
        'deprecated_suites': ['aes256'],
        'compromised_pins': [recipient],
      },
    },
  };
  final report = run(rules);
  check(
    report['status'] == 'critical' &&
        report['coverage']['chacha20_percent'] == 100,
  );
  check(
    report['warnings'].contains('rotation-upcoming') &&
        report['warnings'].contains('stale-revision'),
  );
  final primary = report['environments'][0];
  check(
    primary['bindings'].single['reported_compromised'] &&
        primary['warnings'].contains('deprecated-binding-suite'),
  );
  check(primary['warnings'].contains('authorization-expiring'));
  final secondary = report['environments'][1];
  check(
    secondary['status'] == 'unknown' &&
        secondary['coverage']['chacha20_percent'] == null,
  );
  check(!jsonEncode(report).contains('PRIVATE_FIXTURE'));
  check(run(rules, 220)['critical'].contains('rotation-overdue'));
  check(run({})['unknown'].contains('rotation-unscheduled'));
  reject(
    () => run({
      'deprecated_suites': ['bogus'],
    }),
  );
  reject(
    () => run({
      'rotation_seconds': 10,
      'environments': {
        env: {'rotation_seconds': 11},
      },
    }),
  );
  reject(
    () => run({
      'compromised_pins': ['invalid'],
    }),
  );
  data['revisions'][0]['digest'] = 'changed';
  reject(() => run({}));
  print(
    'PASS  Health policy, isolation, redaction, expiry and metadata consistency',
  );
}
