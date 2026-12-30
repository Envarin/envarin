"""End-to-end native vault provisioning. Requires built client and SoftHSM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from machine_fixture import profile

HERE = Path(__file__).resolve().parent
BIN = HERE.parent.parent / "target/release"


@unittest.skipUnless(os.getenv("SOFTHSM_MODULE") and os.getenv("SOFTHSM_UTIL"), "needs local SoftHSM")
class MachineTest(unittest.TestCase):
    def test_device(self):
        with tempfile.TemporaryDirectory() as temp:
            path, directory = profile(Path(temp), "https://id.invalid", "https://api.invalid", "worker")
            env = dict(ENVARIN_POC_DEVICE=str(BIN/"envarin-device"), ENVARIN_DEVICE_PROFILE=str(path))
            def run(success=True, label="worker"):
                result = subprocess.run([BIN/"envarin-cli", "workload", "provision", directory, label],
                                        env=env, input=b"", capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
                if success:
                    self.assertFalse(result.stderr)
                    self.assertEqual(len(result.stdout.splitlines()), 1)
                else:
                    self.assertFalse(result.stdout)
                return result.stdout
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            env["ENVARIN_DEVICE_PROFILE_SHA256"] = "0"*64
            run(False)
            self.assertFalse(directory.exists())
            env["ENVARIN_DEVICE_PROFILE_SHA256"] = digest
            pin = run()
            self.assertTrue(pin.strip())
            contact = (directory/"device.public").read_bytes()
            envelope = directory/"protection.json"
            blob = envelope.read_bytes()
            self.assertEqual(set(json.loads(blob)), {"blob"})
            self.assertEqual(envelope.stat().st_mode & 0o077, 0)
            self.assertEqual(pin, run())
            run(False, "another")
            for enabled in (False, True):
                runtime = dict(os.environ)
                runtime.pop("ENVARIN_DEVICE_PROFILE", None)
                runtime.pop("ENVARIN_DEVICE_PROFILE_SHA256", None)
                runtime.pop("ENVARIN_KUBERNETES_TOKEN_FILE", None)
                if enabled:
                    runtime.update(env)
                result = subprocess.run(["dart", HERE.parent.parent/"apps/cli/test/protection.dart", directory],
                                        env=runtime, input=b"", timeout=30, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(result.stdout)
            public = directory/"device.public"
            public.write_bytes(b"other")
            run(False)
            self.assertEqual(public.read_bytes(), b"other")
            public.write_bytes(contact)
            # Older deployments rely on the provider binding alone. Keep
            # testing that check independently of the startup pin.
            env.pop("ENVARIN_DEVICE_PROFILE_SHA256")
            self.assertEqual(run(), pin)
            original = path.read_text()
            path.write_text(original.replace("api.invalid", "other.invalid"))
            run(False)
            path.write_text(original)
            path.chmod(0o666)
            run(False)
            path.chmod(0o600)
            envelope.write_text('{"blob":"bad"}')
            run(False)
            self.assertEqual(json.loads(envelope.read_bytes()), {"blob":"bad"})
            envelope.write_bytes(blob)
            self.assertEqual(run(), pin)
            self.assertEqual(contact, (directory/"device.public").read_bytes())
            envelope.unlink()
            run(False)
            self.assertFalse(envelope.exists())
