from importlib.util import find_spec
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from fixture import fixture
import protect


class ProtectionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)

    def exercise(self, cfg):
        base = dict(provider=cfg, profile="ac"*32)
        blob = protect.protect(dict(base, create=True))
        self.assertEqual(list(blob), ["blob"])
        request = dict(base, **blob)
        key = protect.protect(request)
        self.assertEqual(len(protect.decode(key["unlock"])), 32)
        self.assertEqual(protect.protect(request), key)
        with self.assertRaises(Exception):
            protect.protect(dict(request, profile="bc"*32))
        return request

    @unittest.skipUnless(os.getenv("SOFTHSM_MODULE") or shutil.which("softhsm2-util"), "needs SoftHSM")
    def test_pkcs11(self):
        cfg = fixture(self.home, os.getenv("SOFTHSM_MODULE", "/usr/lib/softhsm/libsofthsm2.so"),
                      os.getenv("SOFTHSM_UTIL", "softhsm2-util"))
        request = self.exercise(cfg)
        raw = protect.decode(request["blob"])
        with self.assertRaises(Exception):
            protect.protect(dict(request, blob=protect.encode(bytes([raw[0]^1])+raw[1:])))
        Path(cfg["pin_file"]).chmod(0o644)
        with self.assertRaises(ValueError):
            protect.protect(request)

    @unittest.skipUnless(shutil.which("swtpm"), "needs isolated swtpm")
    def test_tpm(self):
        socket = str(self.home / "tpm")
        proc = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.home}",
                                 "--ctrl", f"type=unixio,path={socket}.ctrl",
                                 "--server", f"type=unixio,path={socket}", "--flags", "not-need-init,startup-clear"], stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.terminate)
        for _ in range(50):
            if Path(socket).exists():
                break
            time.sleep(.02)
        backend = "swtpm:path=" + socket
        def run(tool, *args):
            subprocess.run(["tpm2_"+tool, "-T", backend, *args], cwd=self.home, check=True,
                           stdout=subprocess.DEVNULL)
        run("createprimary", "-C", "o", "-c", "srk")
        run("evictcontrol", "-C", "o", "-c", "srk", "0x81000001")
        original = protect.tpm
        def isolated(*args):
            # swtpm has no resource manager. Only flush this test's private instance.
            run("flushcontext", "-t")
            return original(*args, tcti=backend)
        with patch("protect.tpm", isolated):
            request = self.exercise(dict(type="tpm2", parent="0x81000001", pcrs=[7]))
            run("pcrextend", "7:sha256="+"55"*32)
            with self.assertRaises(subprocess.CalledProcessError):
                protect.protect(request)

    @unittest.skipUnless(find_spec("moto"), "needs moto")
    def test_kms_round_trip(self):
        import boto3
        from moto import mock_aws
        jwt = self.home/"identity"
        jwt.write_text("test.jwt.signature")
        with mock_aws():
            # Moto omits the algorithm field in its symmetric KMS replies.
            # Supply it only for these emulated SDK responses.
            def algorithm(parsed, **kwargs):
                parsed.setdefault("EncryptionAlgorithm", "SYMMETRIC_DEFAULT")
            boto3.setup_default_session(region_name="eu-central-1")
            boto3.DEFAULT_SESSION.events.register("after-call.kms.*", algorithm)
            kms = boto3.client("kms", region_name="eu-central-1")
            arn = kms.create_key()["KeyMetadata"]["Arn"]
            cfg = dict(type="aws-kms", key_arn=arn, role_arn="arn:aws:iam::123456789012:role/deploy",
                       token_file=str(jwt))
            request = self.exercise(cfg)
            kms.disable_key(KeyId=arn)
            with self.assertRaises(Exception):
                protect.protect(request)

    @patch("boto3.client")
    def test_aws(self, client):
        jwt = self.home/"token"
        jwt.write_text("test.jwt.signature")
        arn = "arn:aws:kms:eu-central-1:123456789012:key/12345678-0000-4000-8000-0123456789ab"
        cfg = dict(type="aws-kms", key_arn=arn, role_arn="arn:aws:iam::123456789012:role/deploy",
                   token_file=str(jwt))
        service = client.return_value
        service.assume_role_with_web_identity.return_value = dict(Credentials=dict(
            AccessKeyId="access", SecretAccessKey="secret", SessionToken="session"))
        common = dict(KeyId=arn, EncryptionAlgorithm="SYMMETRIC_DEFAULT")
        service.encrypt.return_value = dict(common, CiphertextBlob=b"wrapped")
        request = dict(provider=cfg, profile="ff"*32)
        blob = protect.protect(dict(request, create=True))
        self.assertEqual(protect.decode(blob["blob"]), b"wrapped")
        args = service.encrypt.call_args.kwargs
        jwt.write_text("fresh.jwt.signature")
        service.decrypt.return_value = dict(common, Plaintext=args["Plaintext"])
        result = protect.protect(dict(request, **blob))
        self.assertEqual(protect.decode(result["unlock"]), args["Plaintext"])
        service.decrypt.assert_called_once_with(**common, CiphertextBlob=b"wrapped",
                                                EncryptionContext=args["EncryptionContext"])
        self.assertEqual(service.assume_role_with_web_identity.call_args.kwargs["WebIdentityToken"],
                         "fresh.jwt.signature")
        service.decrypt.return_value["KeyId"] = "different"
        with self.assertRaises(ValueError):
            protect.protect(dict(request, **blob))
        with self.assertRaises(ValueError):
            protect.protect(dict(request, provider=dict(cfg, endpoint="http://localhost"), **blob))
