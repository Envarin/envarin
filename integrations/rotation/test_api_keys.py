import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

import api_keys


class ExternalAuthorityTest(unittest.TestCase):
    def test_overlap_restart_and_terminal_denial(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)/"provider"
            binding, cycle = str(uuid4()), str(uuid4())
            old_mask = os.umask(0o077)
            try:
                api_keys.initialize(directory, binding)
            finally:
                os.umask(old_mask)
            request = dict(binding=binding, cycle=cycle)

            def call(op, **extra):
                return api_keys.transact(directory, {**request, **extra, "op": op})

            old = call("inspect")
            request["previous"] = old["version"]
            prepared = call("prepare")
            self.assertEqual(prepared, call("prepare"))
            self.assertNotEqual(old["value"], prepared["value"])
            with self.assertRaises(ValueError):
                call("prepare", cycle=str(uuid4()))
            request["version"] = prepared["version"]
            with self.assertRaises(ValueError):
                call("retire", version=old["version"])
            with sqlite3.connect(directory/"authority.db") as service:
                self.assertTrue(api_keys.accepts(service, old["value"]))
                self.assertTrue(api_keys.accepts(service, prepared["value"]))
                self.assertEqual(call("verify")["previous_status"], "active")
                call("retire")
                call("retire")
                self.assertFalse(api_keys.accepts(service, old["value"]))
                self.assertTrue(api_keys.accepts(service, prepared["value"]))
            self.assertEqual(call("verify")["previous_status"], "revoked")
            self.assertEqual(call("inspect")["value"], prepared["value"])
            with self.assertRaises(ValueError):
                call("prepare")
            with sqlite3.connect(directory/"authority.db") as service:
                service.execute("DELETE FROM credentials WHERE version=?", (old["version"],))
            with self.assertRaises(TypeError):
                call("verify")
