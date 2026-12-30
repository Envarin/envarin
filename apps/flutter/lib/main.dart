import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'self_test_stub.dart' if (dart.library.io) 'self_test.dart';
import 'workspace.dart';
import 'dashboard.dart';
import 'style.dart';
import 'connected/auth.dart' show Settings;
import 'connected/screen.dart';
import 'connected/auth_native.dart'
    if (dart.library.js_interop) 'connected/auth_web.dart'
    show captureCallback;

export 'lab.dart' show Lab;

Future<void> main() async {
  captureCallback();
  WidgetsFlutterBinding.ensureInitialized();
  await selfTestIfRequested();
  for (final font in ['Inter', 'PlexMono']) {
    LicenseRegistry.addLicense(() async* {
      yield LicenseEntryWithLineBreaks([
        font,
      ], await rootBundle.loadString('assets/fonts/$font-OFL.txt'));
    });
  }
  runApp(const Envarin());
}

class Envarin extends StatelessWidget {
  const Envarin({super.key});
  Widget _start() {
    try {
      final settings = Settings.configured();
      if (settings != null) return ConnectedScreen(settings);
      return const SessionHost();
    } on FormatException {
      return const Scaffold(
        body: Center(
          child: Text(
            'Invalid workspace settings. Check the three public URLs and rebuild.',
          ),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
    initialRoute: '/',
    title: 'Envarin',
    debugShowCheckedModeBanner: false,
    theme: theme(),
    home: _start(),
  );
}

class SessionHost extends StatefulWidget {
  const SessionHost({super.key});
  @override
  State<SessionHost> createState() => _SessionHostState();
}

class _SessionHostState extends State<SessionHost> {
  Workspace? session;
  bool loading = true, failed = false;
  @override
  void initState() {
    super.initState();
    _open();
  }

  Future<void> _open() async {
    try {
      final opened = await Workspace.demo();
      if (!mounted) {
        opened.close();
        return;
      }
      setState(() {
        session = opened;
        loading = false;
      });
    } catch (_) {
      if (mounted)
        setState(() {
          failed = true;
          loading = false;
        });
    }
  }

  void _end() {
    session?.close();
    setState(() {
      session = null;
    });
  }

  @override
  void dispose() {
    session?.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (session != null) return Dashboard(session!, end: _end);
    return Scaffold(
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const CustomPaint(size: Size.square(50), painter: Brand()),
              const SizedBox(height: 18),
              Text(
                loading
                    ? 'Envarin'
                    : failed
                    ? 'Encryption engine unavailable'
                    : 'Session ended',
                style: const TextStyle(
                  fontSize: 24,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 14),
              if (loading)
                const SizedBox(
                  width: 120,
                  child: LinearProgressIndicator(minHeight: 3),
                )
              else ...[
                Text(
                  failed
                      ? 'The local Rust build could not be loaded. The workspace remains closed.'
                      : 'The temporary workspace and its encryption keys were discarded.',
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 24),
                FilledButton(
                  onPressed: () {
                    setState(() {
                      failed = false;
                      loading = true;
                    });
                    _open();
                  },
                  child: Text(failed ? 'Try again' : 'Open new demo'),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
