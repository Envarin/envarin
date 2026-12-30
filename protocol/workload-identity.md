# Short-lived workload identities

Use synthetic data with matching client and server builds. The workload keeps its Envarin device key for decrypting a release and signing reports. Keycloak exchanges a workload assertion for a short-lived access token. A separate Vault login issues a database credential to one process. Envarin's server receives neither the service account JWT nor the database password.

## Choose the local unlock method

For a passwordless device, follow [protected device provisioning](../integrations/protection/README.md) first. With `ENVARIN_DEVICE_PROFILE` configured, omit the device password in the following examples. A protected deployment uses the projected Keycloak token and empty stdin. Keep the device profile and the Vault lease profile separate.

See [attested releases](workload-trust.md) to require TPM evidence on a deployment target.

## Configure Kubernetes

Use the matching server checkout's `federation/README.md` to bind a dedicated Keycloak service client to an exact namespace and service account. Keep the existing service UUID, client ID and deployment grant. Use separate service accounts for deployment, the Agent and the audit witness.

Mount [projected service account tokens](https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken) with distinct audiences. This example shows the relevant pod fields. Supply the actual image, trusted TLS roots, encrypted device directory and operator profile. Mount the volume as a directory so rotated files remain visible.

```yaml
spec:
  serviceAccountName: worker
  automountServiceAccountToken: false
  volumes:
    - name: identity
      projected:
        sources:
          - serviceAccountToken:
              audience: https://login.example.invalid/realms/envarin
              expirationSeconds: 600
              path: keycloak.jwt
          - serviceAccountToken:
              audience: vault
              expirationSeconds: 600
              path: vault.jwt
  containers:
    - name: workload
      image: example.invalid/workload
      env:
        - name: ENVARIN_KUBERNETES_TOKEN_FILE
          value: /run/identity/keycloak.jwt
      volumeMounts:
        - name: identity
          mountPath: /run/identity
          readOnly: true
```

With this variable set, the Agent, witness, workload and ordinary CI submission read only the device password on private stdin. They reopen the file at each Keycloak login and send a JWT bearer client assertion. A missing, malformed or rejected token fails the operation. Without the variable the existing client-secret flow works as before. Use the exact configured Keycloak HTTPS URL and protect the launch environment and projected mount from writes. No trust decision depends on client-side decoding of JWT claims.

For the Kubernetes Secret delivery adapter use `service_account_token_file` in the Kubernetes store instead of `token_file`. Mount a third projection with the API server's audience. The adapter rereads it on each API call. Grant only get and update on the intended Secret. Keep the Vault and Keycloak projections out of that adapter.

## Prepare Vault

1. Configure [Kubernetes authentication](https://developer.hashicorp.com/vault/api-docs/auth/kubernetes) with the cluster's trusted API address, CA and a dedicated reviewer identity. Bind the login role to the exact workload namespace, service account and audience `vault`. Issue renewable service tokens with short TTLs. Batch tokens are ineligible.
2. Configure a [database role](https://developer.hashicorp.com/vault/api-docs/secret/databases) that creates a distinct PostgreSQL login for each request with the application's minimum permissions. Configure expiration, renewal and revocation statements. Use a distinct role per trust boundary. Test removal under real database permissions, including ownership and open sessions.
3. Grant the login identity only the paths it needs. This example assumes the `database` mount and `reader` role. The two lease paths cover every lease for this role, so isolate untrusted workloads under different roles. Do not grant prefix-wide revocation.

```hcl
path "database/creds/reader"                  { capabilities = ["read"] }
path "sys/leases/renew/database/creds/reader/*" { capabilities = ["update"] }
path "sys/leases/revoke/database/creds/reader/*" { capabilities = ["update"] }
path "auth/token/renew-self"                  { capabilities = ["update"] }
path "auth/token/revoke-self"                 { capabilities = ["update"] }
```

4. Install an operator-controlled profile on the workload host. Use a dedicated CA file or omit the field to use system trust. The token file must be separate from the Keycloak projection.

```json
{
  "origin": "https://vault.example.invalid:8200",
  "auth_mount": "kubernetes",
  "auth_role": "worker",
  "database_mount": "database",
  "database_role": "reader",
  "token_file": "/run/identity/vault.jwt",
  "ca_file": "/etc/envarin/vault-ca.pem",
  "max_ttl_seconds": 300
}
```

The TTL ceiling applies to both Vault tokens and database leases, including renewals. It can range from 30 to 3600 seconds. The client needs at least 15 seconds of usable lifetime on receipt. Set explicit maximum lifetimes in Vault too. The profile pins file locations. Independently secure the contents of the CA, adapter and token files.

## Publish and run

Compute the lowercase SHA-256 of the exact profile bytes. For example, run `shasum -a 256 /etc/envarin/lease.json`. Use [Workload identities in Flutter](../apps/flutter/README.md#set-up-workload-identities) or set the local secret override `ENVARIN_DATABASE_LEASE` to `sha256:HEX_DIGEST` in the owner-controlled configuration. Leave `DB_USERNAME` and `DB_PASSWORD` unset. Follow the [deployment workflow](deployment-v1.md) to approve and publish that revision. Supply the release ID and receipt independently.

```sh
./scripts/workload.sh run-leased DIR LABEL ISSUER API CLIENT RELEASE RECEIPT INSTANCE \
  /etc/envarin/lease.json -- /opt/app/bin/worker
```

The CLI verifies the release and the profile binding before logging into Vault. It replaces the marker with the two leased values in the child environment. It passes no parent environment, closes stdin and drains both output streams. Use a trusted foreground executable that does not launch detached children. The process receives plaintext credentials. Host administrators and processes able to read the same mounted files remain trusted.

The supervisor periodically refreshes Keycloak authorization, obtains a fresh release challenge and renews the Vault token and database lease as needed. Authorization failure, expiry risk or renewal failure stops the direct child. On exit it requests [synchronous lease revocation](https://developer.hashicorp.com/vault/api-docs/system/leases#revoke-lease) and [revokes the login token](https://developer.hashicorp.com/vault/api-docs/auth/token#revoke-a-token-self). The workload reports process success only after cleanup. An unavailable backend can prevent confirmed cleanup and result delivery. Investigate Vault and PostgreSQL before retrying. TTLs provide a fallback for abrupt host loss. Database role removal alone does not close an already established database session.

The release publisher rejects an inherited, imported or malformed binding and conflicts with static database credentials. For a bound release the CLI rejects ordinary `run` and `check`. The digest describes a profile, so checking it against a process environment cannot verify a leased password.

A changed profile needs a newly approved digest. The file hash covers no credential values. The encrypted exit report attests to the job result. It does not expose a credential, Vault lease ID or application logs.

### Reading signed lease evidence

Update the CLI, device binary and owner bridge together. The encrypted report retains its existing signed context and single result byte. Values 0 and 1 retain the original failure and success meanings with no lease evidence. Exit reports use 2 and 3 for cleanup, or 4 and 5 for database renewal followed by cleanup. The low bit records job success. Older readers reject the extended values. A successful Vault login token renewal alone does not count as database renewal.

The workload emits a cleanup result only after both revocation requests succeed. This is a signed statement by the workload at exit. It provides no live TTL, independent Vault attestation or proof that existing database sessions were terminated. A missing, stale or rejected report requires operator investigation.

## Verification

Run the matching server's `examples/lab/run.py --client ../envarin --workload-identity` for the integrated release scenario. The standalone client lab exercises wrong audience, changed profile, database reconnect after the initial TTL and loss of authorization. It needs Python with the [provider dependencies](../integrations/rotation/requirements.txt), Dart, initdb, pg_ctl, OpenSSL, Vault and Kubernetes envtest binaries. It creates disposable loopback services and never selects a kubeconfig context.

```sh
ENVARIN_VAULT_BINARY=/absolute/path/to/vault KUBEBUILDER_ASSETS=/absolute/path/to/envtest \
  python -m unittest discover -s integrations/rotation -p test_leases.py -v
```
