"""Opt-in disposable local cluster. Never connect to a configured service."""
import hashlib
import json
import sys
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from uuid import uuid4


@unittest.skipUnless(os.getenv("ENVARIN_TEST_POSTGRES") == "1", "requires initdb and pg_ctl")
class PostgresRotation(unittest.TestCase):
    def test_role_rotation(self):
        import psycopg
        from cryptography.fernet import Fernet
        import postgres
        from unittest.mock import patch

        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        data = home/"cluster"
        subprocess.run(["initdb", "-D", data, "-U", "lab", "-A", "trust", "--no-sync"],
                       check=True, stdout=subprocess.DEVNULL)
        hba = data/"pg_hba.conf"
        hba.write_text("local all service_b scram-sha-256\n" + hba.read_text())
        ctl = ["pg_ctl", "-D", data, "-w"]
        subprocess.run([*ctl, "-l", home/"log", "-o", f"-k {home} -h ''", "start"],
                       check=True, stdout=subprocess.DEVNULL)
        self.addCleanup(subprocess.run, [*ctl, "-m", "fast", "stop"], check=True,
                        stdout=subprocess.DEVNULL)
        binding, previous, cycle, instance = [str(uuid4()) for _ in range(4)]
        key, login = home/"key", home/"login"
        key.write_bytes(Fernet.generate_key())
        login.write_text(secrets.token_urlsafe(24))
        for path in (key, login):
            path.chmod(0o600)
        config = dict(binding=binding, key_file=str(key), targets={instance: {}},
                      postgres=dict(host=str(home), port=5432, database="postgres",
                                    user="operator", password_file=str(login)))
        admin = psycopg.connect(host=str(home), dbname="postgres", user="lab", autocommit=True)
        self.addCleanup(admin.close)
        admin.execute(Path(__file__).with_name("postgres.sql").read_text())
        admin.execute("""CREATE ROLE service_a LOGIN;
            CREATE ROLE service_b NOLOGIN;
            CREATE ROLE operator LOGIN;
            GRANT USAGE ON SCHEMA envarin_rotation TO operator;
            GRANT EXECUTE ON FUNCTION envarin_rotation.step TO operator;""")
        admin.execute("""INSERT INTO envarin_rotation.pair
          (binding,slot_a,slot_b,active,version,activated)
          VALUES (%s,'service_a','service_b','service_a',%s,1)""", (binding, previous))
        admin.execute("INSERT INTO envarin_rotation.operator VALUES ('operator',%s)", (binding,))
        base = dict(binding=binding, cycle=cycle, metadata_only=True)
        def call(op, **extra):
            return postgres.exchange(config, {**base, "op":op, **extra}, "provider")
        profile = home/"config.json"
        profile.write_text(json.dumps(config))
        digest = hashlib.sha256(profile.read_bytes()).hexdigest()
        def adapter(pin):
            return subprocess.run([sys.executable, Path(postgres.__file__).resolve(), "provider",
                                   profile, pin],input=json.dumps(dict(base, op="inspect")),
                                  text=True,capture_output=True,env={})
        self.assertNotEqual(adapter("0"*64).returncode,0)
        self.assertEqual(json.loads(adapter(digest).stdout)["version"],previous)
        self.assertEqual(call("inspect")["version"], previous)
        base.update(previous=previous)
        prepared = call("prepare")
        self.assertEqual(prepared, call("prepare"))
        with self.assertRaises(psycopg.Error):
            call("prepare", cycle=str(uuid4()))
        base.update(version=prepared["version"])
        with patch("destinations.rollout") as deliver:
            postgres.exchange(config, dict(base, op="deploy", instance=instance,
                                           challenge=str(uuid4())), "rollout")
            self.assertEqual(deliver.call_args.args[2:4], ("service_a","service_b"))
            password = deliver.call_args.args[-1]
            self.assertNotIn(password, json.dumps(prepared))
            with psycopg.connect(host=str(home), dbname="postgres", user="service_b",
                                 password=password) as client:
                self.assertEqual(client.execute("SELECT current_user").fetchone()[0], "service_b")
        with self.assertRaises(psycopg.Error):
            call("retire", version=previous)
        with psycopg.connect(host=str(home), dbname="postgres", user="service_a"):
            call("retire")
            self.assertEqual(call("verify")["previous_status"], "draining")
        call("retire")
        self.assertEqual(call("verify")["previous_status"], "revoked")
        self.assertEqual(call("inspect")["version"], prepared["version"])
        self.assertEqual(admin.execute("""SELECT rolcanlogin,rolpassword IS NULL FROM pg_authid
              WHERE rolname='service_a'""").fetchone(), (False, True))
        with self.assertRaises(psycopg.Error):
            call("prepare")
        base.update(cycle=str(uuid4()), previous=base.pop("version"))
        self.assertNotEqual(call("prepare")["version"],previous)
