import 'dart:js_interop';
import 'dart:js_interop_unsafe';

extension type _Module(JSObject _) implements JSObject {
  @JS('default')
  external JSPromise<JSAny> initialize();
  @JS('Engine')
  external JSFunction get engine;
}

extension type _Peer(JSObject _) implements JSObject {
  external JSString call(JSString request);
  external void free();
}

final class Engine {
  _Peer? _peer;
  Engine._(this._peer);

  static Future<Engine> load() async {
    const path = String.fromEnvironment(
      'ENVARIN_MODULE',
      defaultValue: 'pkg/envarin_bridge.js',
    );
    final module = _Module(
      await importModule(Uri.base.resolve(path).toString().toJS).toDart,
    );
    await module.initialize().toDart;
    return Engine._(_Peer(module.engine.callAsConstructor<JSObject>()));
  }

  String call(String request) {
    final peer = _peer;
    if (peer == null) throw StateError('Engine is closed');
    try {
      return peer.call(request.toJS).toDart;
    } on Object {
      throw StateError('Request rejected');
    }
  }

  void close() {
    _peer?.free();
    _peer = null;
  }
}
