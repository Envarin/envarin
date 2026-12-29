"""Independent customer gates, including an API that hands out every stage early."""
import copy
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

import attestation_service as service
import governance as g
import verifier as v
from test_service import install


class Governance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.now = int(time.time())
        uid = lambda: str(uuid4())
        self.keys = {"ed25519": ed25519.Ed25519PrivateKey.generate(),
                     "ml_dsa_65": mldsa.MLDSA65PrivateKey.generate()}
        signing = {k: v.b64(key.public_key().public_bytes_raw()) for k, key in self.keys.items()}
        owner = dict(signing=signing, encryption=v.b64(bytes(1216)))
        pin = g.digest([signing, owner["encryption"]])
        self.controller = ed25519.Ed25519PrivateKey.generate()
        self.admins = {uid(): ed25519.Ed25519PrivateKey.generate() for _ in range(3)}
        p = self.p = [g.POLICY, uid(), uid(), pin, g.public(self.controller), "2"]
        for person, key in self.admins.items():
            p.extend([person, g.public(key)])
        self.verifier = ed25519.Ed25519PrivateKey.generate()
        window = [str(self.now-60), str(self.now+900)]
        stages = [[*p[1:3], uid(), uid(), uid(), "ci", uid(), "pin", "ak", "7", "11"*32,
                   "45", "ci", "300", g.public(self.verifier), "22"*32, *window] for _ in range(3)]
        f = [*p[1:3], uid(), "rollout", uid(), uid(), "1", "1", "0", "60", *window,
             *map(g.digest, stages), g.digest(p)]
        self.req = dict(owner=owner, plan=f, stages=stages, proof=self.proof("fleet-v1", f),
                        head=f[2], released=0)
        self.proposal = g.propose(p, self.req, self.home, self.now)
        self.approvals = self.approve(self.proposal)

    def proof(self, domain, fields):
        data = g.compact(["envarin.poc/config-v1", domain, fields])
        return {k: v.b64(key.sign(data)) for k, key in self.keys.items()}

    def approve(self, proposal):
        return [g.approve(self.p, proposal, name, key, self.now)
                for name, key in list(self.admins.items())[:2]]

    def release(self, proposal=None, approvals=None):
        return g.release(self.p, proposal or self.proposal, approvals or self.approvals,
                         self.controller, self.home)

    def baseline(self, permit, index=0):
        stage = self.req["stages"][index]
        packet = dict(owner=self.req["owner"], fields=stage, proof=self.proof("workload-trust", stage))
        home = self.home/str(index)
        home.mkdir()
        install(home, packet, dict(governance=self.p, authorization=permit))
        return service.profile(home/"server.json", True)

    def test_quorum_and_signed_health(self):
        for votes in (self.approvals[:1], self.approvals[:1]*2):
            with self.assertRaises(ValueError):
                self.release(approvals=votes)
        with self.assertRaises(ValueError):
            g.policy(self.p[:-1]+[self.p[7]])
        with self.assertRaises(ValueError):
            g.policy(self.p[:-2]+[self.p[6], self.p[-1]])
        with self.assertRaises(ValueError):
            g.policy(self.p[:-1]+[self.p[4]])
        permit = self.release()
        self.assertEqual(self.release(), permit)
        g.validate(self.p, permit, self.now)
        with self.assertRaises(ValueError):
            g.validate(self.p, permit, self.now+300)
        for field in ("report", "signature", "approvals"):
            bad = copy.deepcopy(permit)
            if field == "report":
                bad[field][3] = str(uuid4())
            elif field == "signature":
                bad[field] = self.approvals[0][1]
            else:
                bad[field].reverse()
            with self.assertRaises(InvalidSignature):
                g.validate(self.p, bad, self.now)

    def test_early_stage_and_expired_activation(self):
        permit = self.release()
        with self.assertRaises(ValueError):
            self.baseline(permit, 1)
        cfg = self.baseline(permit)
        b = service.Baseline(cfg)
        b.commit(self.verifier, b.fields[10])
        self.assertFalse(b.observation.exists())
        with patch("time.time", return_value=self.now+301):
            with self.assertRaises(ValueError):
                b.commit(self.verifier, b.fields[15])
            with self.assertRaises(ValueError):
                service.Baseline(cfg)

    def test_owner_scope_and_inventory(self):
        for key in ("proof", "owner", "stages", "plan"):
            bad = copy.deepcopy(self.req)
            if key == "proof":
                bad[key]["ml_dsa_65"] = self.approvals[0][1]
            elif key == "owner":
                bad[key]["encryption"] = v.b64(bytes([1])*1216)
            elif key == "stages":
                bad[key].reverse()
            else:
                bad[key][5] = str(uuid4())
            with self.assertRaises((InvalidSignature, ValueError)):
                g.propose(self.p, bad, self.home, self.now)

    def test_prior_signed_observation_and_local_checkpoint(self):
        permit = self.release()
        cfg = self.baseline(permit)
        b = service.Baseline(cfg)
        req = dict(self.req, released=1, head=str(uuid4()))
        with self.assertRaises(FileNotFoundError):
            g.propose(self.p, req, b.state, self.now)
        b.commit(self.verifier, b.fields[15])
        self.now = int(time.time())
        proposal = g.propose(self.p, req, b.state, self.now)
        with patch("time.time", return_value=self.now+301):
            restarted = service.Baseline(cfg)
            self.assertTrue(restarted.allowed(b.fields[15]))
            self.assertFalse(restarted.allowed(b.fields[10]))
        with self.assertRaises(ValueError):
            g.propose(self.p, req, b.state, self.now+61)
        bad = g.load(b.observation)
        bad[3] = self.approvals[0][1]
        g.store(b.observation, bad)
        with self.assertRaises(InvalidSignature):
            g.propose(self.p, req, b.state, self.now)
        votes = self.approve(proposal)
        with self.assertRaises(ValueError):
            g.release(self.p, proposal, votes, self.controller, b.state)
        with self.assertRaises(InvalidSignature):
            self.release(proposal)
        second = self.release(proposal, votes)
        self.assertEqual(second["report"][4:6], ["1", "2"])
        with self.assertRaises(ValueError):
            self.release()
        with self.assertRaises(ValueError):
            self.baseline(second, 2)

    def test_signed_snapshot_missing_stale_and_replay(self):
        permit = self.release()
        b = service.Baseline(self.baseline(permit))
        challenge = str(uuid4())

        def observe(now):
            data = g.snapshot(self.p, self.req, self.home, b.state, challenge, self.controller, now)
            return data, [row[1] for row in g.inspect(self.p, self.req, challenge, data, now)]

        self.assertEqual(observe(self.now)[1], ["missing", "unreleased", "unreleased"])
        b.commit(self.verifier, b.fields[15])
        now = int(time.time())
        data, rows = observe(now)
        self.assertEqual(rows[0], "observed")
        self.assertEqual(observe(now+61)[1][0], "stale")
        for nonce, timestamp in [(str(uuid4()), now), (challenge, now+60)]:
            with self.assertRaises(ValueError):
                g.inspect(self.p, self.req, nonce, data, timestamp)
        data["observations"][0] = None
        with self.assertRaises(ValueError):
            g.inspect(self.p, self.req, challenge, data, now)

    def test_controller_cli_handoff(self):
        import subprocess
        import sys

        def run(*args):
            return subprocess.check_output(
                [sys.executable, "-B", g.__file__, *args], cwd=self.home, text=True, timeout=10).strip()

        p = self.p[:4]+[run("keygen", "controller"), "2"]
        for name in ("alice", "bob"):
            p.extend([str(uuid4()), run("keygen", name)])
        self.req["plan"][-1] = g.digest(p)
        self.req["proof"] = self.proof("fleet-v1", self.req["plan"])
        g.store(self.home/"policy", p)
        g.store(self.home/"request", self.req)
        (self.home/"state").mkdir(mode=0o700)
        run("propose", "policy", "request", ".", "proposal")
        run("approve", "policy", "proposal", p[6], "alice", "alice.vote")
        run("approve", "policy", "proposal", p[8], "bob", "bob.vote")
        run("release", "policy", "proposal", "controller", "state", "permit", "alice.vote", "bob.vote")
        self.assertIn(g.HEALTH, run("verify", "policy", "request", "permit"))
        nonce = str(uuid4())
        run("snapshot", "policy", "request", "state", ".", nonce, "controller", "snapshot.json")
        self.assertIn("missing", run("inspect", "policy", "request", nonce, "snapshot.json"))

    def test_expired_lost_reply_and_new_head(self):
        old = self.release()
        changed = dict(self.req, head=str(uuid4()))
        proposal = g.propose(self.p, changed, self.home, self.now)
        votes = self.approve(proposal)
        with self.assertRaises(ValueError):
            self.release(proposal, votes)
        self.now = int(old["report"][7])
        proposal = g.propose(self.p, changed, self.home, self.now)
        with patch("time.time", return_value=self.now):
            with self.assertRaises(InvalidSignature):
                self.release(proposal, votes)
            fresh = self.release(proposal, self.approve(proposal))
        self.assertEqual(fresh["report"][3], changed["head"])
        self.assertNotEqual(fresh["signature"], old["signature"])

    def test_observation_must_cover_soak_and_exact_plan(self):
        f = self.req["plan"]
        f[8] = "15"
        self.req["proof"] = self.proof("fleet-v1", f)
        req = dict(self.req, released=1, head=str(uuid4()))
        path = self.home/(req["stages"][0][3]+".health")

        def observe(age, plan_hash):
            data = [f[12], str(self.now-age), str(self.now)]
            sig = self.verifier.sign(g.compact([g.OBSERVE, plan_hash, *data]))
            g.store(path, [*data, v.b64(sig)])
            return g.propose(self.p, req, self.home, self.now)

        with self.assertRaises(ValueError):
            observe(14, g.digest(f))
        with self.assertRaises(InvalidSignature):
            observe(15, g.digest(f[:-1]))
        self.assertEqual(observe(15, g.digest(f))["report"][4:6], ["1", "2"])
