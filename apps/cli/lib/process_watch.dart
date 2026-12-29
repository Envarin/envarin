import 'dart:async';

/// Observe the child once, even when it runs through many renewal windows.
class ProcessWatch {
  int? _status;
  Completer<int>? _waiting;

  ProcessWatch(Future<int> exitCode) {
    unawaited(
      exitCode.then((code) {
        _status = code;
        _waiting?.complete(code);
      }),
    );
  }

  /// A timeout requests reauthorization. There is only one supervisor.
  Future<int?> poll(Duration interval) async {
    if (_status != null) return _status;
    if (_waiting != null) throw StateError('Concurrent poll');
    final waiting = _waiting = Completer<int>();
    try {
      return await waiting.future
          .then<int?>((code) => code)
          .timeout(interval, onTimeout: () => null);
    } finally {
      _waiting = null;
    }
  }

  Future<int> supervise(
    Future<void> Function() renew, {
    Duration interval = const Duration(seconds: 15),
    Duration deadline = const Duration(seconds: 15),
  }) async {
    while (true) {
      final status = await poll(interval);
      if (status != null) return status;
      await renew().timeout(deadline);
    }
  }
}
