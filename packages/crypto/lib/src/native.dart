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

  static Future<Engine> load() async => Engine._(_library());

  static void saveNewFile(String path, String content) {
    if (path.contains('\x00') || content.contains('\x00'))
      throw const FormatException();
    final save = _library()
        .lookupFunction<
          Bool Function(_Text, _Text),
          bool Function(_Text, _Text)
        >('envarin_save_new');
    final destination = path.toNativeUtf8();
    final data = content.toNativeUtf8();
    try {
      if (!save(destination, data))
        throw const FileSystemException('Cannot create export');
    } finally {
      data.cast<Uint8>().asTypedList(data.length).fillRange(0, data.length, 0);
      malloc.free(data);
      malloc.free(destination);
    }
  }

  static DynamicLibrary _library() {
    if (Platform.isMacOS) {
      final executable = File(Platform.resolvedExecutable);
      final frameworks = executable.parent.parent;
      if (frameworks.path.endsWith('/Contents')) {
        final bundled = File(
          '${frameworks.path}/Frameworks/libenvarin_bridge.dylib',
        );
        if (bundled.existsSync()) return DynamicLibrary.open(bundled.path);
      }
    }
    final path = Platform.environment['ENVARIN_POC_LIBRARY'];
    if (path == null || !File(path).isAbsolute) {
      throw StateError(
        'Set ENVARIN_POC_LIBRARY to the absolute Rust library path.',
      );
    }
    return DynamicLibrary.open(path);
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
