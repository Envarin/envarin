import 'dart:convert';
import 'dart:io';
import 'package:envarin_cli/scenario.dart';
import 'package:envarin_cli/identity.dart';
import 'package:envarin_cli/connect.dart';
import 'package:envarin_crypto/envarin_crypto.dart';

Future<void> main(List<String> args) async {
  if (args.isNotEmpty && args.first == 'ci') {
    await ciCommand(args.sublist(1));
    return;
  }
  if (args.isNotEmpty && args.first == 'workload') {
    await workloadCommand(args.sublist(1));
    return;
  }
  if (args.isNotEmpty && args.first == 'connect') {
    await connect(args.skip(1).toList());
    return;
  }
  if (args.isNotEmpty && args.first == 'identity') {
    await manageIdentity(args.skip(1).toList());
    return;
  }
  const usage =
      'Usage: envarin demo [--json | --store] or envarin scenario [--json | --standby-transcript] or envarin ci --help or envarin identity --help or envarin connect <issuer> <API origin>\nSynthetic data only. --store emits the encrypted fixture instead of the report.';
  if (args.length == 1 && args.first == '--help') {
    stdout.writeln(usage);
    return;
  }
  if (args.isNotEmpty &&
      args.first == 'scenario' &&
      (args.length == 1 ||
          (args.length == 2 &&
              ['--json', '--standby-transcript'].contains(args.last)))) {
    try {
      late Json transcript;
      final report = await runScenario(
        onStandby: (value) => transcript = value,
      );
      if (args.last == '--standby-transcript') {
        stdout.writeln(jsonEncode(transcript));
      } else if (args.last == '--json') {
        stdout.writeln(jsonEncode(report));
      } else {
        stdout.writeln('Envarin  /  independent device experiment');
        stdout.writeln('Signatures  Ed25519 and ML-DSA-65 verified');
        stdout.writeln(
          'Owner       Verified the enrolled devices and issued a scoped grant',
        );
        stdout.writeln(
          'Supplier    Replaced a secret without opening the previous revision',
        );
        stdout.writeln(
          'Approver    Signed the change without a decryption grant',
        );
        stdout.writeln(
          'Developer   Received only the staging vs production comparison',
        );
        stdout.writeln(
          'Deployment  Opened production entry a, revision 2 only',
        );
        stdout.writeln(
          'Recovery    Owner recovery device verified all fields after supplier and owner disconnect',
        );
        stdout.writeln(
          'Identity    Reopened the encrypted standby device and checked live and restart revocation',
        );
        stdout.writeln(
          'Standby     Three custodians released an encrypted envelope to the pre-enrolled workload',
        );
        stdout.writeln(
          'Quorum      Separate archive restored by three of five owners at the replacement device',
        );
        stdout.writeln(
          'Rejected    ${report["rejected"].length} invalid operations',
        );
      }
    } on Object {
      stderr.writeln(
        'Device scenario failed. Run scripts/scenario.sh from the repository root.',
      );
      exitCode = 1;
    }
    return;
  }
  if (args.isEmpty ||
      args.first != 'demo' ||
      args.length > 2 ||
      (args.length == 2 && !['--json', '--store'].contains(args.last))) {
    stderr.writeln(usage);
    exitCode = 64;
    return;
  }
  try {
    late Json store;
    final result = await runDemo(onStore: (value) => store = value);
    if (args.last == '--store' || args.last == '--json') {
      stdout.writeln(jsonEncode(args.last == '--store' ? store : result));
      return;
    }
    final scope = result['scope'] as Json;
    stdout.writeln('Envarin  /  synthetic encryption experiment');
    stdout.writeln('Profile      ${result["profile"]}');
    stdout.writeln(
      'Deployment   ${scope["environment"]} / ${scope["entry"]} / revision ${scope["revision"]} verified',
    );
    stdout.writeln(
      'Comparison   ${result["comparison"]} (staging vs production)',
    );
    stdout.writeln(
      'Denied       prior revision, staging, sibling entry, developer decryption',
    );
    stdout.writeln(
      'Store        ${result["records"]} records, ${result["store_bytes"]} bytes',
    );
  } on Object {
    stderr.writeln(
      'Experiment failed. Check the native library path and rebuild from the repository root.',
    );
    exitCode = 1;
  }
}
