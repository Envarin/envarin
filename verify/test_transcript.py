"""Public compatibility checks. No access to private key material."""
import base64
import unittest

from cryptography.exceptions import InvalidSignature
from jsonschema.exceptions import ValidationError

from transcript import PROTOCOL, binary, decode, digest, typed, verify


class TranscriptTests(unittest.TestCase):
    def setUp(self):
        self.doc = decode((PROTOCOL / "fixtures/transcript-v1.json").read_bytes())
        self.store = self.doc["store"]
        self.revision = self.store["revision"]
        self.pins = self.revision["author"], self.store["grant"]["recipient"]

    def validate(self):
        verify(self.doc, *self.pins, self.doc["receipt"])

    def test_member_order_is_reconstructed(self):
        self.store["revision"] = dict(reversed(self.revision.items()))
        self.validate()

    def test_signature_fails_even_with_new_receipt(self):
        signature = bytearray(binary(self.store["provisioned"]))
        signature[0] ^= 1
        self.store["provisioned"] = base64.b64encode(signature).decode()
        self.doc["receipt"] = digest(typed("transcript-v1", self.doc)["store"])
        with self.assertRaises(InvalidSignature):
            self.validate()

    def test_wrong_trust_anchor(self):
        self.pins = self.pins[::-1]
        with self.assertRaises(ValueError):
            self.validate()

    def test_ambiguous_documents(self):
        for raw in (br'{"n":1,"\u006e":2}', b'[1.0]', b'[-0]', b'[NaN]',
                    b'[18446744073709551616]', b' ' * 524289):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                decode(raw)

    def test_unknown_profile(self):
        self.revision["profile"] = "unknown"
        with self.assertRaises(ValidationError):
            self.validate()

    def test_extra_field(self):
        self.revision["fallback"] = True
        with self.assertRaises(ValidationError):
            self.validate()

    def test_short_nonce(self):
        self.revision["records"][0]["value"]["encrypted"]["nonce"].pop()
        with self.assertRaises(ValidationError):
            self.validate()
