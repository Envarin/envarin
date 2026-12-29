#!/usr/bin/env python3
"""Exercise the actual Rust bridge from Dart VM, Flutter's native test shell and Chrome."""
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps/flutter"
PEERS = ("cli", "desktop", "web")
PREFIX = "/" + secrets.token_hex(24) + "/"
ASSETS = {"envarin_bridge.js": "text/javascript", "envarin_bridge_bg.wasm": "application/wasm"}
DATA = {}
READY = threading.Condition()
FIXTURE = json.loads((ROOT / "protocol/fixtures/restricted-v1.json").read_text())


class Broker(BaseHTTPRequestHandler):
    """Loopback-only test transport. Trusted for pins and receipts in this experiment."""

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", mime="application/json"):
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith(PREFIX):
            return self.reply(404)
        key = self.path[len(PREFIX):]
        if key in ASSETS:
            return self.reply(200, (APP / "web/pkg" / key).read_bytes(), ASSETS[key])
        with READY:
            if not READY.wait_for(lambda: key in DATA, timeout=90):
                return self.reply(408)
            payload = DATA[key]
        self.reply(200, payload)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not self.path.startswith(PREFIX) or not 0 < size < 512 * 1024:
            return self.reply(400)
        key = self.path[len(PREFIX):]
        payload = self.rfile.read(size)
        if key.startswith(("store/", "prior/")):
            for record in FIXTURE["records"]:
                if any(record[k].encode() in payload for k in ("name", "value")):
                    return self.reply(400)
        with READY:
            if key in DATA:
                return self.reply(409)
            DATA[key] = payload
            READY.notify_all()
        self.reply(201)


def main():
    if "--verify" in sys.argv:
        sys.path.insert(0, str(ROOT / "verify"))
        from transcript import decode, verify
    subprocess.run(["scripts/web.sh"], cwd=ROOT, check=True)
    subprocess.run(["cargo", "build", "--release", "--locked"], cwd=ROOT, check=True)
    subprocess.run(["flutter", "pub", "get", "--enforce-lockfile"], cwd=APP, check=True)
    ext = "dylib" if sys.platform == "darwin" else "so"
    env = dict(os.environ, ENVARIN_POC_LIBRARY=str(ROOT / f"target/release/libenvarin_bridge.{ext}"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Broker)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}" + PREFIX[:-1]
    test = ["flutter", "test", "--no-pub", "--no-test-assets", "-r", "expanded", f"--dart-define=BROKER={url}"]
    commands = [
        ["dart", "run", "test/support/peer.dart", url],
        [*test, "test/matrix_test.dart"],
        [*test, "--platform", "chrome", f"--dart-define=ENVARIN_MODULE={url}/envarin_bridge.js",
         "test/matrix_test.dart"],
    ]
    processes = []
    try:
        for command in commands:
            processes.append(subprocess.Popen(command, cwd=APP, env=env))
        deadline = time.monotonic() + 180
        while any(p.poll() is None for p in processes):
            if time.monotonic() > deadline or any(p.poll() for p in processes):
                raise SystemExit("Interop failed (timeout or failed peer)")
            time.sleep(0.25)
        if any(p.returncode for p in processes):
            raise SystemExit("Interop peer failed")
        for sender in PEERS:
            for receiver in PEERS:
                result = json.loads(DATA[f"result/{sender}/{receiver}"])
                if result["scope"] != FIXTURE["expected"]["deployment"]:
                    raise SystemExit("Incorrect deployed scope")
                if "--verify" in sys.argv:
                    source = decode(DATA[f"enroll/{sender}"])
                    target = decode(DATA[f"enroll/{receiver}"])
                    receipt = decode(DATA[f"receipt/{sender}/{receiver}"])["digest"]
                    verify({"source": source["enrollment"], "target": target["enrollment"],
                            "store": decode(DATA[f"store/{sender}/{receiver}"]), "receipt": receipt},
                           source["pin"], target["pin"], receipt)
                print(f"{sender:8} -> {receiver:8} PASS  {result['store_bytes']} bytes")
    finally:
        for p in processes:
            if p.poll() is None:
                p.terminate()
            p.wait()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
