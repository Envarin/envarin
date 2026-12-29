"""Opt-in real service-account login, database lease, renewal and revocation."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess as sp
import sys
import time
import unittest
from urllib import request, error

import test_kubernetes
from destinations import api


@unittest.skipUnless(os.environ.get("ENVARIN_VAULT_BINARY") and os.environ.get("KUBEBUILDER_ASSETS"),
                     "requires vault, initdb, pg_ctl, Dart, envtest and psycopg")
class DatabaseLeaseTest(unittest.TestCase):
    def setUp(self):
        import psycopg
        cluster = test_kubernetes.KubernetesTest("test_api")
        self.addCleanup(cluster.doCleanups)
        kube = cluster.start_api()
        self.home = cluster.home
        path = "/api/v1/namespaces/default/serviceaccounts"
        api(kube, "POST", path, dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(name="worker")))
        def issue(audience):
            token = api(kube, "POST", path + "/worker/token", dict(
                apiVersion="authentication.k8s.io/v1", kind="TokenRequest",
                spec=dict(audiences=[audience], expirationSeconds=600)))
            return token["status"]["token"]
        self.issue = issue
        self.projected = self.home/"worker.jwt"
        self.projected.write_text(issue("vault"))
        passfile = self.home/"pw"
        pgpass = secrets.token_hex(24)
        passfile.write_text(pgpass)
        data = self.home/"pg"
        self.port = test_kubernetes.port()
        sp.run(["initdb","-D",data,"-U","lab","--auth-host=scram-sha-256","--auth-local=trust",
                "--pwfile",passfile,"--no-sync"],check=True,stdout=sp.DEVNULL)
        ctl = ["pg_ctl","-D",data,"-w"]
        sp.run([*ctl,"-l",self.home/"pg.log","-o",f"-k {self.home} -h 127.0.0.1 -p {self.port}","start"],
               check=True,stdout=sp.DEVNULL)
        self.addCleanup(sp.run,[*ctl,"-m","fast","stop"],check=True,stdout=sp.DEVNULL)
        self.db = psycopg.connect(host=str(self.home),port=self.port,user="lab",dbname="postgres",autocommit=True)
        self.addCleanup(self.db.close)
        root = secrets.token_hex(32)
        address = f"127.0.0.1:{test_kubernetes.port()}"
        self.origin = "https://"+address
        cert = self.home/"vault-ca.pem"
        vault = sp.Popen([os.environ["ENVARIN_VAULT_BINARY"],"server","-dev","-dev-tls",
                          "-dev-tls-cert-dir="+str(self.home),"-dev-listen-address="+address],
                         env={"HOME":str(self.home),"VAULT_DEV_ROOT_TOKEN_ID":root},
                         cwd=self.home,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        def stop():
            vault.terminate()
            try:
                vault.wait(timeout=10)
            except sp.TimeoutExpired:
                vault.kill()
                vault.wait()
        self.addCleanup(stop)
        for _ in range(100):
            if vault.poll() is not None:
                self.fail("Vault stopped during startup")
            if cert.exists():
                try:
                    self.http=request.build_opener(request.ProxyHandler({}),request.HTTPSHandler(
                        context=ssl.create_default_context(cafile=str(cert))))
                    self.http.open(self.origin+"/v1/sys/health",timeout=1).close()
                    break
                except OSError:
                    pass
            time.sleep(.15)
        else:
            self.fail("No TLS Vault listener")
        def configure(path, **body):
            req=request.Request(self.origin+"/v1/"+path,json.dumps(body).encode(),
                                {"Content-Type":"application/json","X-Vault-Token":root})
            try:
                self.http.open(req,timeout=10).close()
            except error.HTTPError as ex:
                self.fail(f"Vault configuration {path} failed with {ex.code}")
        configure("sys/auth/kubernetes",type="kubernetes")
        configure("auth/kubernetes/config",kubernetes_host=kube["origin"],
                  kubernetes_ca_cert=Path(kube["ca"]).read_text(),
                  token_reviewer_jwt=Path(kube["token_file"]).read_text())
        configure("auth/kubernetes/role/worker",bound_service_account_names=["worker"],
                  bound_service_account_namespaces=["default"],audience="vault",
                  token_policies=["app"],token_ttl="45s",token_max_ttl="120s")
        configure("sys/mounts/database",type="database")
        configure("database/config/lab",plugin_name="postgresql-database-plugin",
                  connection_url="postgresql://{{username}}:{{password}}@127.0.0.1:"+str(self.port)+"/postgres?sslmode=disable",
                  username="lab",password=pgpass,allowed_roles=["reader"])
        configure("database/roles/reader",db_name="lab",default_ttl="30s",max_ttl="90s",
                  creation_statements=['''CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';'''])
        configure("sys/policies/acl/app",policy="""
            path "database/creds/reader" { capabilities = ["read"] }
            path "sys/leases/revoke/database/creds/reader/*" { capabilities = ["update"] }
            path "sys/leases/renew/database/creds/reader/*" { capabilities = ["update"] }
        """)
        self.profile = self.home/"profile.json"
        self.profile.write_text(json.dumps(dict(origin=self.origin,auth_mount="kubernetes", auth_role="worker",
            database_mount="database",database_role="reader",token_file=str(self.projected),
            ca_file=str(cert), max_ttl_seconds=60)))
        self.program = self.home/"client.py"
        self.program.write_text("""
import os,sys,time,psycopg
assert 'VAULT_TOKEN' not in os.environ and 'ENVARIN_KUBERNETES_TOKEN_FILE' not in os.environ
def verify():
    with psycopg.connect(host='127.0.0.1',user=os.environ['DB_USERNAME'],password=os.environ['DB_PASSWORD'],
                          dbname='postgres',port=int(sys.argv[1])) as db:
        assert db.execute('select current_user').fetchone()[0]==os.environ['DB_USERNAME']
verify()
time.sleep(32)
verify()
""")

    def test_expiry_and_cleanup(self):
        root=Path(__file__).resolve().parents[2]
        digest="sha256:"+hashlib.sha256(self.profile.read_bytes()).hexdigest()
        def execute(mode, expected, pin=digest):
            result=sp.run(["dart","apps/cli/test/lease_lab.dart",self.profile,pin,mode,
                           sys.executable,self.program,str(self.port)],cwd=root,capture_output=True,timeout=50)
            self.assertEqual(result.returncode,expected,mode)
            self.assertIn(result.stderr,(b"",b"Lease unavailable\n"))
            self.assertEqual(result.stdout,b"")
            self.assertEqual(self.db.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-%'").fetchone()[0],0)
        execute("wrong-pin",1,"sha256:"+"0"*64)
        execute("allow",0)
        execute("deny",1)
        self.projected.write_text(self.issue("not-vault"))
        execute("wrong-audience",1)
