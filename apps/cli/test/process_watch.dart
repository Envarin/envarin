import 'dart:async';
import 'package:envarin_cli/process_watch.dart';

Future<void> main() async {
  final exit = Completer<int>();
  var checks = 0;
  final watch = ProcessWatch(exit.future);
  final status = await watch.supervise(() async {
    if (++checks == 3) exit.complete(7);
  }, interval: Duration.zero);
  if (status != 7 || checks != 3 || await watch.poll(Duration.zero) != 7) {
    throw StateError('Unexpected renewal or exit');
  }
  for (final stall in [true, false]) {
    final running = Completer<int>();
    try {
      await ProcessWatch(running.future).supervise(
        () async {
          if (stall) return Completer<void>().future;
          throw const FormatException();
        },
        interval: Duration.zero,
        deadline: const Duration(milliseconds: 5),
      );
      throw StateError('Continued after failed authorization');
    } on TimeoutException {
      if (!stall) rethrow;
    } on FormatException {
      if (stall) rethrow;
    } finally {
      running.complete(0);
    }
  }
  print(
    'PASS  Repeated authorization, child exit, withdrawal and stalled renewal',
  );
}
