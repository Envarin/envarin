import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from gate import gate


class ActionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.env = dict(GATE_BIN=str(Path(__file__).resolve().parents[2]/"target/release"),
                        GITHUB_OUTPUT=str(self.home/"output"), GITHUB_SHA="a"*40, GITHUB_RUN_ID="42",
                        GITHUB_RUN_ATTEMPT="1", GATE_REV="9", GATE_JOB=str(uuid4()))

    def test_native_diff(self):
        base, candidate = self.home/"base.json", self.home/"$(echo do-not-execute).json"
        self.env.update(GATE_MODE="diff", GATE_BASE=str(base), GATE_SCHEMA=str(candidate))
        document = dict(schemaVersion=1, application="private-fixture",
                        variables=dict(PRIVATE=dict(type="integer",maximum=20)))
        base.write_text(json.dumps(document))
        for limit, code in ((20,0),(10,3)):
            document["variables"]["PRIVATE"]["maximum"] = limit
            candidate.write_text(json.dumps(document))
            run = subprocess.run([sys.executable,"-I",Path(__file__).with_name("gate.py")],
                                 env=self.env, capture_output=True)
            self.assertEqual(run.returncode,code)
            self.assertNotIn(b"PRIVATE",run.stdout+run.stderr)
        self.assertIn("status=incompatible", (self.home/"output").read_text())

    @patch("gate.execute")
    def test_no_submission_from_pr_and_protected_stdin(self, execute):
        profile = self.home/"profile.json"
        profile.write_text(json.dumps(dict(directory="/vault",label="ci",client="pipeline",
            issuer="https://issuer.invalid",api="https://api.invalid",set=str(uuid4()),
            environment=str(uuid4()),owner_pin="owner")))
        self.env.update(GATE_MODE="submit", GATE_SCHEMA="schema.json", GATE_PROFILE=str(profile),
                        ENVARIN_DEVICE_PASSWORD="unlock", ENVARIN_CLIENT_SECRET="credential",
                        GITHUB_EVENT_NAME="pull_request")
        with self.assertRaises(ValueError):
            gate(self.env)
        execute.assert_not_called()
        self.env["GITHUB_EVENT_NAME"]="push"
        execute.return_value = (2,dict(status="pending",revision="9",build=self.env["GITHUB_SHA"]))
        self.assertEqual(gate(self.env),(2,"pending","9"))
        args,_,payload=execute.call_args.args
        self.assertEqual(payload,"unlock\ncredential\n")
        self.assertNotIn("credential",args)
        self.assertEqual(args[-2:],["--revision","9"])
        execute.return_value = (0,dict(status="ready",revision="8",build=self.env["GITHUB_SHA"]))
        with self.assertRaises(ValueError):
            gate(self.env)

    @patch("gate.execute")
    def test_expired_attestation(self, execute):
        now=int(time.time())
        report=self.home/"report.json"
        self.env.update(GATE_MODE="rotation",GATE_PIN="p",GATE_REPORT=str(report))
        report.write_text(json.dumps(dict(body=["consistent",self.env["GATE_JOB"],"9","a"*40,
                                                "42-1",now-61,now-1],proof={})))
        with self.assertRaises(ValueError):
            gate(self.env)
        execute.assert_not_called()

    @patch("gate.execute")
    @patch("oidc.HTTPSConnection")
    def test_submit_federated(self, https, execute):
        profile=self.home/"ci.json"
        issuer="https://login.example.invalid/realms/envarin"
        profile.write_text(json.dumps(dict(directory="/vault",label="ci",client="pipeline",issuer=issuer,
            api="https://api.invalid",set=str(uuid4()),environment=str(uuid4()),owner_pin="owner")))
        self.env.update(GATE_MODE="submit-oidc",GATE_PROFILE=str(profile),GATE_SCHEMA="schema.json",
                        GITHUB_ACTIONS="true",GITHUB_EVENT_NAME="push",ENVARIN_DEVICE_PASSWORD="unlock",
                        ACTIONS_ID_TOKEN_REQUEST_TOKEN="request-only",
                        ACTIONS_ID_TOKEN_REQUEST_URL="https://test.actions.githubusercontent.com/job?api-version=2")
        response=https.return_value.getresponse.return_value
        response.status=200
        response.read.return_value=b'{"value":"one.two.three"}'
        execute.return_value=(0,dict(status="ready",revision="9",build=self.env["GITHUB_SHA"]))
        self.assertEqual(gate(self.env),(0,"ready","9"))
        args,_,payload=execute.call_args.args
        self.assertEqual(args[2],"submit-oidc")
        self.assertEqual(payload,"unlock\none.two.three\n")
        self.assertNotIn("one.two.three",args)
        self.assertIn("api-version=2&audience=https%3A%2F%2Flogin.example.invalid%2Frealms%2Fenvarin",
                      https.return_value.request.call_args.args[1])
        response.status=302
        with self.assertRaises(ValueError):
            gate(self.env)
        for override in (dict(ENVARIN_CLIENT_SECRET="no-fallback"),
                         dict(ACTIONS_ID_TOKEN_REQUEST_URL="https://other.invalid/token"),
                         dict(GITHUB_EVENT_NAME="pull_request_target")):
            with self.assertRaises(ValueError):
                gate({**self.env,**override})
        self.assertEqual(execute.call_count,1)
        self.assertEqual(https.call_count,2)

    @patch("gate.assertion", return_value="only.job.jwt")
    @patch("gate.subprocess.run")
    def test_passwordless(self, run, assertion):
        profile=self.home/"ci.json"
        data=dict(directory="/vault", label="ci", client="pipeline",
                  issuer="https://login.invalid", api="https://api.invalid", set=str(uuid4()),
                  environment=str(uuid4()), owner_pin="pin", device_profile="/trusted/ci-machine.json")
        profile.write_text(json.dumps(data))
        self.env.update(GATE_MODE="submit-oidc", GATE_PROFILE=str(profile), GATE_SCHEMA="schema.json",
                        GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push", ACTIONS_ID_TOKEN_REQUEST_TOKEN="private")
        run.return_value.returncode=0
        run.return_value.stdout=json.dumps(dict(status="ready",revision="9",build=self.env["GITHUB_SHA"]))
        self.assertEqual(gate(self.env),(0,"ready","9"))
        self.assertEqual(run.call_args.kwargs["input"], b"only.job.jwt\n")
        self.assertEqual(run.call_args.kwargs["env"], {
            "ENVARIN_POC_DEVICE":str(Path(self.env["GATE_BIN"])/"envarin-device"),
            "ENVARIN_DEVICE_PROFILE":data["device_profile"]})
        with self.assertRaises(ValueError):
            gate(dict(self.env, ENVARIN_DEVICE_PASSWORD="no-fallback"))
        profile.write_text(json.dumps(dict(data,device_profile="relative")))
        with self.assertRaises(ValueError):
            gate(self.env)
        assertion.assert_called_once()
        profile.write_text(json.dumps(dict(data,device_profile_sha256="b"*64)))
        self.assertEqual(gate(self.env),(0,"ready","9"))
        self.assertEqual(run.call_args.kwargs["env"]["ENVARIN_DEVICE_PROFILE_SHA256"],"b"*64)
        profile.write_text(json.dumps(dict(data,device_profile_sha256="bad")))
        with self.assertRaises(ValueError):
            gate(self.env)
        policy = dict(helper="/trusted/quote", ak="0x81000011", pcrs="7", verifier="/trusted/relay")
        profile.write_text(json.dumps(dict(data,attestation=policy)))
        self.assertEqual(gate(self.env),(0,"ready","9"))
        self.assertEqual(run.call_args.kwargs["env"], {
            "ENVARIN_POC_DEVICE":str(Path(self.env["GATE_BIN"])/"envarin-device"),
            "ENVARIN_DEVICE_PROFILE":data["device_profile"],
            "ENVARIN_QUOTE_HELPER":policy["helper"], "ENVARIN_AK":policy["ak"],
            "ENVARIN_PCRS":"7", "ENVARIN_VERIFIER_HELPER":policy["verifier"]})
        for change in (dict(helper="relative"),dict(verifier="relative"),dict(PATH="/tmp")):
            profile.write_text(json.dumps(dict(data,attestation={**policy,**change})))
            with self.assertRaises(ValueError):
                gate(self.env)
        self.assertEqual(run.call_count,3)
