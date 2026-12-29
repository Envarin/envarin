import base64
import copy
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from destinations import api, rollout, store


def record():
    return dict(binding=str(uuid4()), version=str(uuid4()), username="slot_a", password="old")


class DestinationTests(unittest.TestCase):
    def setUp(self):
        self.old = record()
        self.new = dict(self.old, version=str(uuid4()), username="slot_b", password="replacement")
        self.vault = dict(kind="vault", mount="secret", path="test/key")
        self.kube = dict(kind="kubernetes", name="app", namespace="test", uid=str(uuid4()))
        self.obj = dict(kind="Secret", type="Opaque", apiVersion="v1",
                        metadata=dict(name="app", namespace="test", uid=self.kube["uid"],
                                      labels={"team": "test"}, resourceVersion="42"),
                        data={k: base64.b64encode(v.encode()).decode() for k,v in self.old.items()})

    @patch("destinations.api")
    def test_kubernetes_conflicts_and_observation(self, http):
        req = dict(op="deploy", version=self.new["version"], previous=self.old["version"],
                   challenge=str(uuid4()), binding=self.old["binding"], instance=str(uuid4()),
                   cycle=str(uuid4()), metadata_only=True)
        target = dict(store=self.kube, observer={"route": "observe"})
        def invoke():
            return rollout(target, req, "slot_a", "slot_b", self.new["password"])

        http.side_effect = [copy.deepcopy(self.obj), ValueError("409")]
        with self.assertRaises(ValueError):
            invoke()
        self.assertEqual(http.call_count, 2)
        writes = []
        def fake(config, method, path, body=None, vault=False):
            if path == "/observe":
                self.assertNotIn("password", body)
                return dict(body, adopted=True, healthy=True)
            self.assertEqual(path, "/api/v1/namespaces/test/secrets/app")
            if method == "PUT":
                self.assertEqual(body["metadata"], self.obj["metadata"])
                self.obj = body
                self.obj["metadata"]["resourceVersion"] = "43"
                writes.append(method)
            return copy.deepcopy(self.obj)
        http.side_effect = fake
        self.assertTrue(invoke()["accepted"])
        self.assertTrue(invoke()["accepted"])
        self.assertEqual(writes, ["PUT"])
        req["op"] = "observe"
        self.assertTrue(invoke()["healthy"])
        http.side_effect = [self.obj, dict(req, challenge="stale", adopted=True, healthy=True)]
        with self.assertRaises(ValueError):
            invoke()
        self.obj["metadata"]["uid"] = str(uuid4())
        http.side_effect = [self.obj]
        with self.assertRaises(ValueError):
            invoke()

    @patch("destinations.api")
    def test_vault_compare_and_set(self, http):
        def reply(data):
            return {"data":dict(metadata=dict(version=4, destroyed=False, deletion_time=""), data=data)}
        def write():
            return store(self.vault, self.new, "slot_a", self.old["version"], True)
        http.side_effect = [reply(self.old), {}, reply(self.new)]
        self.assertTrue(write())
        self.assertEqual(http.call_args_list[1].args[3], {"options":{"cas":4},"data":self.new})
        for conflict in [dict(self.old, extra="foreign"), record(), dict(self.new, password="drift")]:
            http.side_effect = [reply(conflict)]
            with self.assertRaises(ValueError):
                write()
        http.side_effect = [reply(self.old), ValueError("CAS")]
        with self.assertRaises(ValueError):
            write()

    @unittest.skipUnless(os.getenv("ENVARIN_TEST_VAULT") == "1", "requires Docker")
    def test_vault_tls(self):
        def docker(*args):
            return subprocess.check_output(["docker", *args], text=True,
                                            stderr=subprocess.DEVNULL).strip()
        token = secrets.token_hex(24)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            auth = directory/"token"
            auth.write_text(token)
            auth.chmod(0o600)
            ca = directory/"ca.pem"
            with patch.dict(os.environ, {"VAULT_DEV_ROOT_TOKEN_ID": token}):
                container = docker("run", "-d", "--rm", "-p", "127.0.0.1::8200",
                                   "-e", "VAULT_DEV_ROOT_TOKEN_ID", "hashicorp/vault:1.20",
                                   "server", "-dev", "-dev-tls", "-dev-tls-cert-dir=/tmp",
                                   "-dev-listen-address=0.0.0.0:8200")
            self.addCleanup(docker, "stop", "-t", "1", container)
            self.vault.update(origin="https://" + docker("port", container, "8200/tcp"),
                              ca=str(ca), token_file=str(auth))
            for _ in range(50):
                try:
                    docker("cp", container+":/tmp/vault-ca.pem", str(ca))
                    api(self.vault, "GET", "/v1/sys/health", vault=True)
                    break
                except (subprocess.CalledProcessError, OSError, ValueError):
                    time.sleep(.2)
            else:
                self.fail("Vault TLS listener unavailable")
            api(self.vault, "POST", "/v1/secret/data/test/key",
                {"options":{"cas":0}, "data":self.old}, vault=True)
            for write in (True, True, False):
                self.assertTrue(store(self.vault, self.new, "slot_a", self.old["version"], write))
            self.assertEqual(api(self.vault,"GET","/v1/secret/data/test/key",vault=True)
                             ["data"]["metadata"]["version"], 2)
