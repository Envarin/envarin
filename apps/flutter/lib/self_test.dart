import 'dart:io';
import 'package:envarin_crypto/envarin_crypto.dart';

/// Run the same exchange inside the packaged app, without a test shell.
Future<void> selfTestIfRequested() async {
  if (Platform.environment['ENVARIN_LAB_SELF_TEST'] != '1') return;
  try {
    final report = await runDemo();
    if (report['deployment_match'] != true ||
        report['comparison'] != 'different' ||
        report['excluded_fields_denied'] != true ||
        report['developer_decryption_denied'] != true) {
      throw StateError('Unexpected grant');
    }
    stdout.writeln('Envarin Lab self-test passed');
    await stdout.flush();
    exit(0);
  } on Object {
    stderr.writeln('Envarin Lab self-test failed');
    await stderr.flush();
    exit(1);
  }
}
