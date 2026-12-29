"""Optional loopback envtest using kube-apiserver and etcd, never kubeconfig."""
import base64
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from uuid import uuid4

from destinations import api, store


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


@unittest.skipUnless(os.getenv("KUBEBUILDER_ASSETS"), "requires envtest binaries")
class KubernetesTest(unittest.TestCase):
    def launch(self, name, *args):
        program = Path(os.environ["KUBEBUILDER_ASSETS"]).resolve() / name
        log = (self.home / (name+".log")).open("wb")
        self.addCleanup(log.close)
        proc = subprocess.Popen([program,*args], cwd=self.home, env={}, stdout=log, stderr=log)
        def stop():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        self.addCleanup(stop)
        return proc

    def test_api(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        token = secrets.token_hex(32)
        auth = self.home/"token"
        auth.write_text(token)
        auth.chmod(0o600)
        (self.home/"tokens.csv").write_text(f"{token},lab,1,system:masters\n")
        cert = self.home/"tls.crt"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",
                        "tls.key","-out",cert,"-days","1","-subj","/CN=localhost","-addext",
                        "subjectAltName=IP:127.0.0.1"],cwd=self.home,check=True,stderr=subprocess.DEVNULL)
        data = f"http://127.0.0.1:{port()}"
        peer = f"http://127.0.0.1:{port()}"
        etcd = self.launch("etcd", "--data-dir=etcd-data","--name=lab",
                           "--listen-client-urls="+data,"--advertise-client-urls="+data,
                           "--listen-peer-urls="+peer, "--initial-advertise-peer-urls="+peer,
                           "--initial-cluster=lab="+peer)
        secure = port()
        kube = self.launch("kube-apiserver","--bind-address=127.0.0.1","--advertise-address=127.0.0.1",
                           f"--secure-port={secure}", "--etcd-servers="+data, "--authorization-mode=RBAC",
                           "--token-auth-file=tokens.csv","--anonymous-auth=false",
                           "--tls-cert-file=tls.crt","--tls-private-key-file=tls.key",
                           "--service-account-issuer=https://lab.invalid",
                           "--service-account-key-file=tls.crt","--service-account-signing-key-file=tls.key",
                           "--service-cluster-ip-range=10.10.0.0/24")
        cfg = dict(origin=f"https://127.0.0.1:{secure}",ca=str(cert),token_file=str(auth),
                   namespace="default", name="fixture",kind="kubernetes")
        for _ in range(120):
            self.assertIsNone(etcd.poll())
            self.assertIsNone(kube.poll())
            try:
                api(cfg,"GET","/api/v1/namespaces/default")
                break
            except (ValueError,OSError):
                time.sleep(.25)
        else:
            self.fail("Isolated API server failed to initialize")
        old = dict(binding=str(uuid4()),version=str(uuid4()),username="service_a",password="old")
        replacement = dict(old, version=str(uuid4()), username="service_b",password="new")
        path = "/api/v1/namespaces/default/secrets"
        obj = api(cfg,"POST",path,dict(apiVersion="v1",kind="Secret",type="Opaque",
                  metadata=dict(name="fixture"),stringData=old))
        cfg["uid"] = obj["metadata"]["uid"]
        for write in (True,True,False):
            self.assertTrue(store(cfg,replacement,"service_a",old["version"],write))
        live = api(cfg,"GET",path+"/fixture")
        self.assertEqual({k:base64.b64decode(v).decode() for k,v in live["data"].items()},replacement)
