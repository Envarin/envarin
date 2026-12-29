"""No network or cloud credentials. Check the actual HTTP request boundaries."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import protect


class CloudTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.jwt = Path(temp.name)/"identity"
        self.jwt.write_text("first.jwt.value")
        self.azure = dict(type="azure-key-vault", tenant="00000000-0000-4000-8000-000000000001",
                          client="00000000-0000-4000-8000-000000000002", token_file=str(self.jwt),
                          key_id="https://fixture.vault.azure.net/keys/device/"+"a"*32)
        self.google = dict(type="google-kms",token_file=str(self.jwt),
                           audience="//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/jobs/providers/kube",
                           key_version="projects/example/locations/global/keyRings/test/cryptoKeys/device/cryptoKeyVersions/2")
        mock = patch("http.client.HTTPSConnection")
        self.https = mock.start()
        self.addCleanup(mock.stop)
        self.conn = self.https.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 200

    def request(self, cfg, result, profile="ac"*32, **kwargs):
        self.response.read.side_effect = [
            b'{"token_type":"Bearer","access_token":"temporary"}', json.dumps(result).encode()]
        data = protect.protect(dict(provider=cfg, profile=profile, **kwargs))
        auth, kms = self.conn.request.call_args_list[-2:]
        self.assertNotIn("Authorization", auth.args[3])
        self.assertEqual(kms.args[3]["Authorization"], "Bearer temporary")
        self.assertNotIn("jwt", str(kms))
        return data, auth.args, kms.args

    def test_azure(self):
        wrapped = dict(kid=self.azure["key_id"], value=protect._url_encode(bytes(256)))
        blob, auth, kms = self.request(self.azure, wrapped, create=True)
        self.assertEqual(self.https.call_args_list[0].args[0], "login.microsoftonline.com")
        self.assertEqual(self.https.call_args.args[0], "fixture.vault.azure.net")
        self.assertEqual(parse_qs(auth[2])[b"client_assertion"], [b"first.jwt.value"])
        self.assertTrue(kms[1].endswith("/wrapkey?api-version=2025-07-01"))
        self.assertEqual(json.loads(kms[2])["alg"], "RSA-OAEP-256")
        opened = dict(wrapped, value=json.loads(kms[2])["value"])
        self.jwt.write_text("second.jwt.value")
        key, auth, kms = self.request(self.azure, opened, **blob)
        self.assertIn(b"second.jwt.value", auth[2])
        self.assertIn("/unwrapkey?", kms[1])
        self.assertEqual(protect.decode(key["unlock"]), protect._url_decode(opened["value"])[32:])
        with self.assertRaises(ValueError):
            self.request(self.azure, opened, profile="ff"*32, **blob)
        with self.assertRaises(ValueError):
            self.request(self.azure, dict(wrapped,kid="other"), create=True)

    def test_google(self):
        wrapped = dict(name=self.google["key_version"], ciphertext="YWJj")
        blob, auth, kms = self.request(self.google, wrapped, create=True)
        self.assertEqual(self.https.call_args_list[0].args[0], "sts.googleapis.com")
        self.assertEqual(self.https.call_args.args[0], "cloudkms.googleapis.com")
        self.assertEqual(json.loads(auth[2])["subjectToken"], "first.jwt.value")
        self.assertTrue(kms[1].endswith("/cryptoKeyVersions/2:encrypt"))
        plain = json.loads(kms[2])
        key, _, request = self.request(self.google, dict(plaintext=plain["plaintext"]), **blob)
        self.assertEqual(key["unlock"], plain["plaintext"])
        self.assertTrue(request[1].endswith("/cryptoKeys/device:decrypt"))
        self.assertEqual(json.loads(request[2]), dict(ciphertext="YWJj",
                         additionalAuthenticatedData=plain["additionalAuthenticatedData"]))
        with self.assertRaises(ValueError):
            self.request(self.google, dict(wrapped,name="other"),create=True)

    def test_fail_closed(self):
        for cfg in [dict(self.azure,key_id=self.azure["key_id"].replace(".net/",".net.evil/")),
                    dict(self.google,key_version="../foo"), dict(self.google,endpoint="other")]:
            with self.assertRaises(ValueError):
                self.request(cfg, {}, create=True)
        self.https.assert_not_called()
        for code in (302, 403, 500):
            self.response.status = code
            with self.assertRaises(ValueError):
                self.request(self.google, {}, create=True)
        self.assertEqual(self.https.call_count,3)
