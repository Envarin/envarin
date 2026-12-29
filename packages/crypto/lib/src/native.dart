import 'dart:ffi';
import 'dart:io';
import 'package:ffi/ffi.dart';

typedef _Handle = Pointer<Void>;
typedef _Text = Pointer<Utf8>;

final class Engine {
  _Handle _handle;
  final _Text Function(_Handle, _Text) _call;
  final void Function(_Text) _free;
  final void Function(_Handle) _close;

  Engine._(DynamicLibrary lib)
    : _call = lib
          .lookupFunction<
            _Text Function(_Handle, _Text),
            _Text Function(_Handle, _Text)
          >('envarin_call'),
      _free = lib.lookupFunction<Void Function(_Text), void Function(_Text)>(
        'envarin_free',
      ),
      _close = lib
          .lookupFunction<Void Function(_Handle), void Function(_Handle)>(
            'envarin_close',
          ),
      _handle = lib.lookupFunction<_Handle Function(), _Handle Function()>(
        'envarin_new',
      )() {
    if (_handle == nullptr) throw StateError('Engine initialization failed');
  }

  static Future<Engine> load() async {
    if (Platform.isMacOS) {
      final executable = File(Platform.resolvedExecutable);
      final frameworks = executable.parent.parent;
      if (frameworks.path.endsWith('/Contents')) {
        final bundled = File(
          '${frameworks.path}/Frameworks/libenvarin_bridge.dylib',
        );
        if (bundled.existsSync())
          return Engine._(DynamicLibrary.open(bundled.path));
      }
    }
    final path = Platform.environment['ENVARIN_POC_LIBRARY'];
    if (path == null || !File(path).isAbsolute) {
      throw StateError(
        'Set ENVARIN_POC_LIBRARY to the absolute Rust library path.',
      );
    }
    return Engine._(DynamicLibrary.open(path));
  }

  String call(String request) {
    if (_handle == nullptr) throw StateError('Engine is closed');
    final input = request.toNativeUtf8();
    try {
      final result = _call(_handle, input);
      if (result == nullptr) throw StateError('Request rejected');
      try {
        return result.toDartString();
      } finally {
        _free(result);
      }
    } finally {
      malloc.free(input);
    }
  }

  void close() {
    if (_handle == nullptr) return;
    _close(_handle);
    _handle = nullptr;
  }
}
