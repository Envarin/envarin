import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import api_keys
from managed_keys import exchange
import https_provider


class ManagedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "provider"
        self.request = dict(binding=str(uuid4()), cycle=str(uuid4()), metadata_only=True)
        api_keys.initialize(self.directory, self.request["binding"])

    def call(self, op):
        result = exchange(self.directory, dict(self.request, op=op))
        self.assertNotIn("value", result)
        return result

    def test_metadata_only_and_actual_adoption(self):
        self.request["previous"] = self.call("inspect")["version"]
        self.request["version"] = self.call("prepare")["version"]
        instance = str(uuid4())
        self.request.update(instance=instance, challenge=str(uuid4()))
        self.assertTrue(self.call("deploy")["accepted"])
        self.assertTrue(self.call("observe")["adopted"])
        path = self.directory / ("instance-" + instance)
        path.write_text("invalid")
        self.assertFalse(self.call("observe")["healthy"])
        self.call("deploy")
        self.call("retire")
        self.assertEqual(self.call("verify")["previous_status"], "revoked")
        with self.assertRaises(ValueError):
            self.call("deploy")

    @patch.object(https_provider, "HTTPSConnection")
    def test_scoped_https_transport(self, connection):
        token = self.directory / "auth"
        token.write_text("fixture")
        token.chmod(0o600)
        request = dict(self.request, op="inspect")
        def call(url="https://provider.invalid/api", role="provider"):
            return https_provider.exchange(url, request["binding"], role, token, request)
        with self.assertRaises(ValueError):
            call("http://provider.invalid/api")
        with self.assertRaises(ValueError):
            call(role="rollout")
        connection.assert_not_called()
        response = connection.return_value.getresponse.return_value
        response.status = 302
        with self.assertRaises(ValueError):
            call()
        response.status = 200
        response.getheader.return_value = "application/json"
        response.read.return_value = b'{"value":"unexpected"}'
        with self.assertRaises(ValueError):
            call()
        response.read.return_value = json.dumps(request).encode()
        self.assertEqual(call(), request)
        token.chmod(0o644)
        with self.assertRaises(ValueError):
            call()

    def test_https_metadata_round_trip(self):
        import http.server
        import ssl
        import subprocess
        import threading

        home = self.directory
        cert, key = home / "cert.pem", home / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        token = home / "fixture-token"
        token.write_text("test-only")
        token.chmod(0o600)

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                if self.path != "/keys" or self.headers["Authorization"] != "Bearer test-only":
                    self.send_error(403)
                    return
                message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                data = json.dumps(exchange(home, message)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

        server = http.server.HTTPServer(("127.0.0.1", 0), Endpoint)
        self.addCleanup(server.server_close)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        endpoint = f"https://127.0.0.1:{server.server_port}/keys"
        with patch.dict("os.environ", {"SSL_CERT_FILE": str(cert)}):
            def call(op):
                return https_provider.exchange(endpoint, self.request["binding"], "provider",
                                               token, dict(self.request, op=op))
            self.request["previous"] = call("inspect")["version"]
            prepared = call("prepare")
            self.assertNotIn("value", prepared)
            self.request["version"] = prepared["version"]
            self.assertEqual(call("verify")["previous_status"], "active")
            self.assertTrue(call("retire")["accepted"])
            self.assertEqual(call("verify")["previous_status"], "revoked")
