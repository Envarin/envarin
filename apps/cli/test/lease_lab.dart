import 'dart:io';
import 'package:envarin_cli/database_lease.dart';

/// Test driver for the disposable Vault/Kubernetes/PostgreSQL lab.
Future<void> main(List<String> args) async {
  try {
    final lease = await DatabaseLease.open(args[0], args[1]);
    var checks = 0;
    final success = await lease.supervise(args.sublist(3), {}, () async {
      checks++;
      if (args[2] == 'deny') throw StateError('Withdrawn assignment');
    });
    if (!success || checks < 1) exitCode = 2;
  } catch (_) {
    stderr.writeln('Lease unavailable');
    exitCode = 1;
  }
}
