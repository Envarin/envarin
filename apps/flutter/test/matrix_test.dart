import 'package:flutter_test/flutter_test.dart';
import 'package:flutter/foundation.dart';
import 'support/peer.dart';

void main() {
  const url = String.fromEnvironment('BROKER');
  test(
    'cross-platform grant exchange',
    () => exchange(kIsWeb ? 'web' : 'desktop', url),
    timeout: const Timeout(Duration(minutes: 3)),
    skip: url.isEmpty,
  );
}
