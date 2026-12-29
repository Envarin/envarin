import 'package:envarin_crypto/envarin_crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'self_test_stub.dart' if (dart.library.io) 'self_test.dart';

const ink = Color(0xff0c2140);
const accent = Color(0xff204de6);

Future<void> main() async {
  await selfTestIfRequested();
  runApp(const Lab());
}

class Lab extends StatelessWidget {
  const Lab({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'Envarin · Encryption lab',
    theme: ThemeData(
      splashFactory: InkRipple.splashFactory,
      colorScheme: ColorScheme.fromSeed(seedColor: accent),
      scaffoldBackgroundColor: const Color(0xfff4f7fc),
      textTheme: ThemeData.light().textTheme.apply(
        bodyColor: ink,
        displayColor: ink,
      ),
    ),
    home: const GrantDemo(),
  );
}

class GrantDemo extends StatefulWidget {
  const GrantDemo({super.key});
  @override
  State<GrantDemo> createState() => _GrantDemoState();
}

class _GrantDemoState extends State<GrantDemo> {
  bool busy = false;
  Json? result;
  bool failed = false;

  Future<void> run() async {
    setState(() {
      busy = true;
      failed = false;
      result = null;
    });
    try {
      final response = await runDemo();
      if (mounted)
        setState(() {
          result = response;
        });
    } on Object {
      if (mounted)
        setState(() {
          failed = true;
        });
    } finally {
      if (mounted)
        setState(() {
          busy = false;
        });
    }
  }

  @override
  Widget build(BuildContext context) {
    final report = result;
    final scope = report?['scope'] as Json?;
    return Scaffold(
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 32),
          children: [
            Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 720),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Row(
                      children: [
                        Icon(Icons.layers_rounded, color: accent, size: 32),
                        SizedBox(width: 8),
                        Text(
                          'Envarin',
                          style: TextStyle(
                            fontSize: 24,
                            fontWeight: FontWeight.w700,
                            letterSpacing: -.8,
                          ),
                        ),
                        SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            textAlign: TextAlign.right,
                            kIsWeb ? 'Rust · WebAssembly' : 'Rust · Native',
                            style: TextStyle(color: Color(0xff53647b)),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 32),
                    const Text(
                      'One entry. Two kinds of access.',
                      style: TextStyle(
                        fontSize: 32,
                        height: 1.13,
                        letterSpacing: -1,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 12),
                    const Text(
                      'Run a local exchange between two temporary clients. The deployment receives one production entry. The developer can only compare staging with production.',
                      style: TextStyle(fontSize: 16, height: 1.5),
                    ),
                    const SizedBox(height: 24),
                    DecoratedBox(
                      decoration: BoxDecoration(
                        color: ink,
                        borderRadius: BorderRadius.circular(18),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.all(24),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            const Text(
                              'ENCRYPTION LAB   /   SYNTHETIC DATA',
                              style: TextStyle(
                                color: Color(0xff76f1ce),
                                fontSize: 12,
                                letterSpacing: 1.3,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 14),
                            Text(
                              busy
                                  ? 'Verifying access…'
                                  : failed
                                  ? 'Exchange failed'
                                  : report == null
                                  ? 'Ready to test'
                                  : 'Grant verified',
                              style: const TextStyle(
                                fontSize: 26,
                                fontWeight: FontWeight.w600,
                                color: Colors.white,
                              ),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              failed
                                  ? 'Check the Rust build and library path. No data was exported.'
                                  : report == null
                                  ? 'X-Wing · AES-256-GCM · Ed25519'
                                  : '${report["records"]} encrypted records · ${report["store_bytes"]} bytes',
                              style: const TextStyle(color: Color(0xffd5e0fb)),
                            ),
                            const SizedBox(height: 20),
                            FilledButton.icon(
                              style: FilledButton.styleFrom(
                                backgroundColor: Colors.white,
                                foregroundColor: ink,
                              ),
                              onPressed: busy ? null : run,
                              icon: const Icon(Icons.play_arrow_rounded),
                              label: Text(
                                report == null
                                    ? 'Run experiment'
                                    : 'Run with new keys',
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    for (final row in [
                      (
                        Icons.key_outlined,
                        'Deployment',
                        scope == null
                            ? 'Awaiting grant'
                            : '${scope["environment"]} · entry ${scope["entry"]} · revision ${scope["revision"]}',
                      ),
                      (
                        Icons.compare_arrows,
                        'Developer',
                        report == null
                            ? 'Awaiting comparison'
                            : 'Values are ${report["comparison"]}. Decryption denied.',
                      ),
                      (
                        Icons.lock_outline,
                        'Excluded data',
                        report == null
                            ? 'Awaiting checks'
                            : 'Previous revision, staging and sibling entry denied.',
                      ),
                    ])
                      ListTile(
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 3,
                        ),
                        leading: Icon(row.$1, color: accent),
                        title: Text(row.$2),
                        subtitle: Text(row.$3),
                      ),
                    const Divider(),
                    const Text(
                      'Prototype only. Each run creates fresh keys in memory and simulates fingerprint verification. No server or real credentials are involved.',
                      style: TextStyle(color: Color(0xff53647b), height: 1.5),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
