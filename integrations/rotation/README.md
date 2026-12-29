# Rotate a PostgreSQL login through Vault and Kubernetes

This proof of concept uses PostgreSQL to issue and revoke credentials. The Agent can deliver the same replacement to Vault KV v2, Kubernetes Secrets or both. Each instance needs an independent HTTPS observation from the running application or its trusted deployment controller. The adapter does not restart pods, configure a Vault database secrets engine or grant database access to applications.

Use synthetic data and a dedicated test database. The customer controls the adapter host. It sees plaintext during generation and delivery. Keep its credentials and files separate from the Envarin server, CI workers and application containers.

## Bootstrap the authority

1. Install Python 3.12 and the packages in [requirements.txt](requirements.txt) into a dedicated virtual environment. Install this directory in a location writable only by trusted administrators. Use the absolute virtual environment interpreter in both commands below.
2. Provision two dedicated login slots with the same application permissions through a common group role. The initial slot must have LOGIN and a working password. Set the other to NOLOGIN with a null password. Neither slot may have elevated role attributes, a password expiry or membership in a privileged role. Reserve both across the entire PostgreSQL cluster. Use a separate login for the adapter.
3. Review [postgres.sql](postgres.sql) and apply it once in the customer database. The owner of its SECURITY DEFINER function needs authority to [alter the two roles](https://www.postgresql.org/docs/current/sql-alterrole.html) and inspect sessions. Keep that owner separate from the operator. Restrict changes to the schema and the role memberships. The function checks the session user and designated pair. Anyone with the operator credentials can invoke database operations directly, outside Agent governance.
4. Insert an initial mapping as the provisioning role. Replace all placeholders including the original activation time in Unix seconds. Use a new UUID for the starting generation and another for the provider binding.

```sql
INSERT INTO envarin_rotation.pair
  (binding,slot_a,slot_b,active,version,activated)
VALUES ('PROVIDER_UUID','app_a','app_b','app_a','INITIAL_UUID',ACTIVATION_SECONDS);
INSERT INTO envarin_rotation.operator VALUES ('rotation_service','PROVIDER_UUID');
GRANT USAGE ON SCHEMA envarin_rotation TO rotation_service;
GRANT EXECUTE ON FUNCTION envarin_rotation.step TO rotation_service;
```

Generate a Fernet key once with `cryptography.fernet.Fernet.generate_key()` in the operator's secret provisioning system. Store its encoded bytes in a private file and back it up separately. The adapter uses it to encrypt a recovery copy of the replacement password bound to the generation and cycle. PostgreSQL receives the SCRAM verifier and ciphertext in one transaction. Losing the key prevents delivery and reconciliation. Restrict operator password, key and bearer token files to the adapter user with mode 0600. Use regular files with absolute paths and protect parent directories.

## Configure destinations

Create each destination first with exactly four string fields named `binding`, `version`, `username` and `password`. Use the initial UUIDs and current credential. Restrict the Vault token to read and update on the specific KV v2 data path. Grant the Kubernetes identity get and update on the named Opaque Secret. Restrict access to prior Vault versions and configure storage encryption and retention independently.

The adapter uses the [Vault check-and-set version](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2) and the [Kubernetes UID and resourceVersion](https://kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources). It compares the binding, previous generation and username, refuses unrelated fields and verifies the stored replacement. On a conflict, investigate concurrent writers. A retry rereads the destination. An already matching credential needs no write.

Use an operator profile like this example. Origins have no path or trailing slash. Supply a CA file for private HTTPS authorities. PostgreSQL supports a protected local Unix socket directory or a TCP hostname with a CA file and full certificate verification.

```json
{
  "binding":"PROVIDER_UUID",
  "key_file":"/run/rotation/fernet",
  "postgres":{
    "host":"db.example.invalid","port":5432,"database":"app","user":"rotation_service",
    "password_file":"/run/rotation/pg","ca":"/etc/rotation/pg-ca.pem"
  },
  "targets":{
    "INSTANCE_UUID_A":{
      "store":{"kind":"vault","origin":"https://vault.example.invalid","mount":"secret",
               "path":"app/database","token_file":"/run/rotation/vault"},
      "observer":{"origin":"https://a.example.invalid","route":"observe","token_file":"/run/rotation/a"}
    },
    "INSTANCE_UUID_B":{
      "store":{"kind":"kubernetes","origin":"https://api.example.invalid:6443","namespace":"app",
               "name":"database","uid":"SECRET_UID","ca":"/etc/rotation/cluster.pem",
               "token_file":"/run/rotation/kube"},
      "observer":{"origin":"https://b.example.invalid","route":"observe","token_file":"/run/rotation/b"}
    }
  }
}
```

The observer receives a POST with the [Agent metadata contract](../../protocol/agent-rotation.md#adapter-contract). It must authenticate the request, compare the requested version with the running instance, confirm health using the replacement and echo the request fields with boolean `adopted` and `healthy`. Never return credentials. A Secret update alone cannot establish adoption. An application consuming environment variables needs a separate restart or reload mechanism. The Agent trusts each observer's statement.

Take SHA-256 over the exact profile bytes and use its lowercase hex value in the [owner-approved policy](../../protocol/agent-rotation.md). Every consumer must be in `instances`. A changed profile requires a new approval. Review binaries, CA files, permissions and token scopes separately.

```json
{
  "instances":["INSTANCE_UUID_A","INSTANCE_UUID_B"],
  "provider":["/opt/rotation/venv/bin/python","/opt/rotation/postgres.py","provider","/etc/rotation/profile.json","PROFILE_SHA256"],
  "rollout":["/opt/rotation/venv/bin/python","/opt/rotation/postgres.py","rollout","/etc/rotation/profile.json","PROFILE_SHA256"]
}
```

## Handle a failed rotation

Run the following on the customer host with the Agent device password and Keycloak secret on separate lines through private stdin.

```sh
./scripts/agent.sh reconcile DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE
./scripts/agent.sh recover DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE
```

Reconciliation makes no provider changes or workflow appends. Normal local trust checkpoints can advance. Only a verified, current generation with fresh adoption evidence returns `consistent` and exit 0. Exit 2 means the check did not pass. Exit 1 indicates an unavailable check, denied assignment or invalid evidence.

| Observation | Operator response |
| --- | --- |
| uninitialized or awaiting-first-rotation | Start the watcher and allow a first cycle to complete. |
| due, expired, overdue or retry | Check the watcher, timing and provider availability. |
| resume-preparation or awaiting-retirement | Resume the same cycle with recover or wait for automatic retry. |
| rollout-incomplete | Repair the target or reload path. During an open cycle recover can repeat delivery while the previous login is still active. After completion investigate drift manually. |
| draining | Allow old sessions to close. The adapter disables new logins and clears the password. It never terminates sessions. |
| awaiting-confirmation | Recover checks the committed result without issuing another credential. |
| conflict or unavailable | Check the provider pair, current grant, local receipt, store versions and independent witness. Resolve the cause before retrying. |

Recovery advances the recorded cycle only. It rejects idle assignments and unexplained generations. Never edit a journal to force completion. The provider cannot make a database change, store writes and workload rollout atomic across systems. Retain the protected provider state and key during any restore.

## Test locally

The opt-in tests start isolated services with generated credentials. Use the virtual environment above. For PostgreSQL put initdb and pg_ctl on PATH. Vault uses Docker and the hashicorp/vault:1.20 image. Point KUBEBUILDER_ASSETS at an envtest directory containing etcd and kube-apiserver. The tests do not use kubeconfig.

```sh
ENVARIN_TEST_POSTGRES=1 ENVARIN_TEST_VAULT=1 KUBEBUILDER_ASSETS=/path/to/envtest \
  python -m unittest discover -s integrations/rotation -v
dart apps/agent/test/reconciliation.dart
```
