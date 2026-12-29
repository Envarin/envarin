import 'dart:convert';
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart' show Rejected;

void check(bool value) {
  if (!value) throw StateError('Unexpected rotation decision');
}

void reject(void Function() call) {
  try {
    call();
  } on Rejected {
    return;
  }
  throw StateError('Accepted unsafe input');
}

void main() {
  const instance = '00000000-0000-4000-8000-000000000001';
  const second = '00000000-0000-4000-8000-000000000002';
  const challenge = '00000000-0000-4000-8000-000000000003';
  final schedule = RotationSchedule({
    'max_age_seconds': 100,
    'renew_before_seconds': 20,
    'grace_seconds': 10,
  });
  check(schedule.timing(179, 100, null)['status'] == 'current');
  check(schedule.timing(180, 100, null)['status'] == 'due');
  check(schedule.timing(200, 100, null)['status'] == 'expired');
  check(schedule.timing(210, 100, null)['status'] == 'overdue');
  check(schedule.timing(130, 100, 150)['status'] == 'due');
  reject(() => schedule.timing(100, 111, null));
  reject(() => schedule.timing(150, 100, 99));
  reject(() => RotationSchedule({'max_age_seconds': 101}, schedule));
  reject(() => RotationSchedule({'grace_seconds': 11}, schedule));
  reject(() => RotationSchedule({'renew_before_seconds': 19}, schedule));
  check(
    RotationSchedule({
          'max_age_seconds': 50,
        }, schedule).timing(130, 100, null)['status'] ==
        'due',
  );
  final target = <String, dynamic>{
    'id': second,
    'set': instance,
    'instances': [instance, second],
    'client': 'worker',
    'subject': instance,
    'pin': base64.encode(List.filled(32, 0)),
    'public_key': '/test',
  };
  final secret = <String, dynamic>{
    'set': instance,
    'entry': 'b' * 32,
    'provider': ['/provider'],
    'binding': challenge,
    'targets': [target],
  };
  final policy = <String, dynamic>{
    'project': instance,
    'environment': second,
    'max_age_seconds': 100,
    'secrets': [secret],
  };
  RotationPolicy(policy);
  reject(
    () => RotationPolicy({
      ...policy,
      'secrets': [secret, secret],
    }),
  );
  reject(
    () => RotationPolicy({
      ...policy,
      'secrets': [
        {...secret, 'targets': []},
      ],
    }),
  );
  reject(
    () => RotationPolicy({
      ...policy,
      'secrets': [
        {
          ...secret,
          'provider': ['relative'],
        },
      ],
    }),
  );
  reject(() => RotationPolicy({...policy, 'renew_before_second': 90}));
  const head = {'revision': 2, 'digest': 'exact'};
  final match = {
    'instance': instance,
    'mode': 'environment',
    'status': 'match',
    'challenge': challenge,
  };
  final other = {...match, 'instance': second, 'challenge': second};
  final evidence = <String, dynamic>{
    'current': true,
    'revision': '2',
    'digest': 'exact',
    'environment': second,
    'target': second,
    'pin': target['pin'],
    'client': 'worker',
    'subject': instance,
  };
  List? evaluate(List<Json> reports, [Json? changed]) => adoption(
    {...evidence, ...?changed, 'observations': reports},
    target,
    second,
    head,
  );
  check(evaluate([match, other])!.length == 2);
  check(evaluate([match]) == null);
  check(evaluate([match, other], {'current': false}) == null);
  check(
    evaluate([
          {...match, 'mode': 'exit'},
          other,
        ]) ==
        null,
  );
  for (final failure in ['stale', 'mismatch', 'unknown']) {
    check(
      evaluate([
            {...match, 'status': failure},
            match,
            other,
          ]) ==
          null,
    );
  }
  check(
    evaluate([
          match,
          other,
          {...match, 'instance': challenge},
        ]) ==
        null,
  );
  for (final field in [
    'revision',
    'digest',
    'client',
    'pin',
    'subject',
    'environment',
    'target',
  ]) {
    reject(() => evaluate([match, other], {field: 'wrong'}));
  }
  final report = {
    'previous': instance,
    'version': second,
    'status': 'active',
    'previous_status': 'revoked',
  };
  check(revocationVerified(report, instance, second));
  for (final key in report.keys) {
    check(!revocationVerified({...report, key: 'unknown'}, instance, second));
  }
  check(!revocationVerified({'accepted': true}, instance, second));
  print(
    'PASS  Expiry, stricter overrides, complete current evidence and explicit revocation',
  );
}
