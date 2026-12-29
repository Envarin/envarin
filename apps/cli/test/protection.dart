import 'dart:io';
import 'package:envarin_cli/connect.dart';
import 'package:envarin_crypto/scenario.dart';

/// Invoked by the native SoftHSM test. No network or test passwords.
Future<void> main(List<String> args) async {
  final runtime = [
    'fetch',
    args.single,
    'worker',
    'https://id.invalid',
    'https://api.invalid',
    'worker',
  ];
  String forbidden() => throw StateError('Password fallback');
  Future<void> rejects(Future<dynamic> Function() invoke) async {
    try {
      await invoke();
    } on Rejected {
      return;
    }
    throw StateError('Unexpected device use');
  }

  Future<String> open(List<String> key, String purpose) =>
      MachineProtection.unlock(key, purpose, forbidden);
  if (!Platform.environment.containsKey(MachineProtection.variable)) {
    await rejects(() => open(runtime, 'workload'));
    return;
  }
  await rejects(() async => Workload.serviceSecret((_) => forbidden()));
  await rejects(() => open(runtime, 'ci'));
  await rejects(() => open(runtime, 'witness'));
  await rejects(() => open(runtime, 'agent'));
  for (final index in [1, 2, 3, 4, 5]) {
    await rejects(() => open([...runtime]..[index] += 'changed', 'workload'));
  }
  if ((await open(runtime, 'workload')).isEmpty)
    throw StateError('Missing key');
}
