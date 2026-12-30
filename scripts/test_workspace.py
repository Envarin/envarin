"""Run workspace tests with the native and WebAssembly Rust libraries."""
import os
import subprocess as sp
import sys
import threading
from http.server import ThreadingHTTPServer

from matrix import APP, ROOT, Broker, PREFIX


class Assets(Broker):
    """Serve the bundled fonts since the web test shell ignores asset messages."""

    def do_GET(self):
        for font in ("Inter", "PlexMono"):
            if self.path == f"{PREFIX}{font}.ttf":
                path = APP / f"assets/fonts/{font}.ttf"
                return self.reply(200, path.read_bytes(), "font/ttf")
        super().do_GET()


def main():
    sp.run(["scripts/web.sh"], cwd=ROOT, check=True)
    sp.run(["cargo", "build", "--locked", "--release", "-p", "envarin-bridge"],
           cwd=ROOT, check=True)
    sp.run(["flutter", "pub", "get", "--enforce-lockfile"], cwd=APP, check=True)
    ext = "dylib" if sys.platform == "darwin" else "so"
    library = ROOT / f"target/release/libenvarin_bridge.{ext}"
    env = dict(os.environ, ENVARIN_POC_LIBRARY=str(library))
    test = ["flutter", "test", "--no-pub", "-r", "expanded"]
    sp.run([*test, "test/workspace_test.dart", "test/lab_test.dart", "test/connected_test.dart"],
           cwd=APP, env=env, check=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), Assets) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}{PREFIX}envarin_bridge.js"
        try:
            sp.run([*test, "--platform", "chrome", f"--dart-define=ENVARIN_MODULE={url}",
                    "test/workspace_test.dart", "test/connected_test.dart"], cwd=APP, check=True, timeout=150)
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
