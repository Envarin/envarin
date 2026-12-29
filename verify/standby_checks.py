"""Run regression checks against a fresh synthetic standby transcript on stdin."""
import base64
from copy import deepcopy
import sys
import time
import unittest

from cryptography.exceptions import InvalidSignature

from standby import inspect
from transcript import binary, decode


class LiveStandbyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = decode(sys.stdin.buffer.read(524289))
        cls.now = int(time.time())

    def test_live_quorum(self):
        self.assertEqual(inspect(self.document, self.now), 3)

    def test_repeated_custodian(self):
        changed = deepcopy(self.document)
        changed["votes"][2] = changed["votes"][0]
        with self.assertRaises(ValueError):
            inspect(changed, self.now)

    def test_both_vote_signatures_are_required(self):
        for component in ("ed25519", "ml_dsa_65"):
            with self.subTest(component=component):
                changed = deepcopy(self.document)
                signatures = changed["votes"][1]["signature"]
                raw = bytearray(binary(signatures[component]))
                raw[0] ^= 1
                signatures[component] = base64.b64encode(raw).decode()
                with self.assertRaises(InvalidSignature):
                    inspect(changed, self.now)

    def test_permit_window(self):
        order = self.document["permit"]["order"]
        self.assertEqual(inspect(self.document, order["issued"]), 3)
        for now in (order["issued"] - 1, order["expires"]):
            with self.subTest(now=now), self.assertRaises(ValueError):
                inspect(self.document, now)


if __name__ == "__main__":
    unittest.main(verbosity=2)
