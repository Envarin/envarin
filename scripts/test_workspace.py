"""Run workspace tests with the native and WebAssembly Rust libraries."""
from pathlib import Path
import json
import re
import tempfile
import os
import subprocess as sp
import sys
import threading
from http.server import ThreadingHTTPServer

from matrix import APP, ROOT, Broker, PREFIX


class Assets(Broker):
    """Serve the bundled fonts since the web test shell ignores asset messages."""

    def do_GET(self):
        if self.path == f"{PREFIX}pair":
            origin = self.headers.get("Origin", "")
            if not re.fullmatch(r"http://(?:127[.]0[.]0[.]1|localhost):[0-9]+", origin):
                return self.reply(403)
            if self.server.host_process is not None:
                return self.reply(409)
            # This disposable host contains no credentials or executable adapter.
            policy = self.server.policy
            example = "00000000-0000-4000-8000-000000000007"
            target = dict(id=example, set=example, subject=example, client="runner",
                          public_key="/missing", pin="A"*43+"=", instances=[example])
            item = dict(binding=example, set=example, entry="a"*32,
                        provider=["/unused"], targets=[target])
            policy.write_text(json.dumps(dict(project=example, environment=example,
                                             secrets=[item], max_age_seconds=60)))
            host = sp.Popen(["dart", "run", "bin/rotation_host.dart", policy, origin],
                            cwd=ROOT / "apps/cli", stdout=sp.PIPE)
            self.server.host_process = host
            return self.reply(200, host.stdout.readline().strip(), "text/plain")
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
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Assets) as server:
        server.host_process = None
        server.policy = Path(tmp) / "policy.json"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}{PREFIX}envarin_bridge.js"
        try:
            sp.run([*test, "--platform", "chrome", f"--dart-define=ENVARIN_MODULE={url}",
                    "test/workspace_test.dart", "test/connected_test.dart"], cwd=APP, check=True, timeout=150)
        finally:
            server.shutdown()
            if server.host_process is not None:
                server.host_process.terminate()
                server.host_process.wait()


if __name__ == "__main__":
    main()
