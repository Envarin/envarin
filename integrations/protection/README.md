# Protected workload devices

This proof of concept combines [workload federation](../../protocol/workload-identity.md) with provider-backed local device unlock. It supports the deployment CLI, CI submissions, Agent assignments and audit witness. Use disposable identities and synthetic data.

## What is protected

A trusted bootstrap job creates one standalone Envarin machine identity. The Rust vault generates and encrypts the signing and decryption keys. A separate provider protects a random 32-byte device unlock key. Only the wrapped blob goes into `protection.json`. The client sends the helper the SHA-256 digest of the exact profile bytes. The adapter binds the blob to that digest under a versioned domain. Provider configuration comes exclusively from the operator profile. No code or endpoint is selected by the blob or by a server response.

The workload needs no stored Envarin password or Keycloak client secret. The host, installed helper and interpreter, native binary, application and operator configuration are trusted. Unlock material exists in RAM and crosses private pipes. The Rust process holds the actual device keys during use. This design provides hardware-backed storage when a real hardware provider is used. Remote attestation is an independent opt-in policy. Device signing uses software and memory erasure cannot be guaranteed. Prevent access to process memory, dumps, device nodes and mounted tokens by other workloads. Limit which jobs can run on a trusted runner.

## Prepare a profile

Build the [native CLI and device](../../README.md#deliver-and-verify-a-release). Install the adapter in a trusted, read-only path. Use Python 3.12 with the [provider dependencies](requirements.txt) in a dedicated virtual environment. For TPM only, the adapter uses the standard library and local TPM tools. The CLI starts the specified Python interpreter with `-I` and an empty inherited environment. Keep the profile outside the vault, repository and any writable application directory. Use a regular absolute path with mode 0600 or 0644. The profile selects executable code. Secure all parent directories and dependencies too.

Example for a TPM-backed deployment host, using a distinct persistent device directory for each trust boundary.

```json
{
  "directory": "/var/lib/envarin/worker",
  "label": "worker",
  "purpose": "workload",
  "issuer": "https://login.example.invalid/realms/envarin",
  "api": "https://api.example.invalid",
  "client": "worker",
  "python": "/opt/envarin/venv/bin/python",
  "helper": "/opt/envarin/protection/protect.py",
  "provider": {"type": "tpm2", "parent": "0x81000001", "pcrs": [7]}
}
```

Choose `workload`, `ci`, `agent` or `witness`. Use a separate machine client and directory for each purpose. The CLI checks the label, directory, purpose, issuer, API and client at runtime. Server grants and owner-signed releases still determine access to a set or environment. Local profile checks do not constrain an administrator who controls the host.

### TPM 2.0

Provide the Linux resource manager at `/dev/tpmrm0`, tpm2-tools in `/usr/bin` and an operator-provisioned persistent storage parent accessible without a password. Pick the SHA-256 PCRs to match the host's measured boot policy. The sample index is illustrative. The helper uses [TPM sealing](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_unseal.1/) with a PCR policy and no password authorization path on the sealed object. It neither creates persistent parents nor evicts them. PCR policy binds to measured state. Isolate other processes that can use the same TPM. Prepare a replacement before changing boot measurements or clearing a TPM.

### PKCS#11

Replace the provider object with the following fields. Supply the trusted vendor library, exact token label and lowercase hex key ID.

```json
{
  "type": "pkcs11",
  "module": "/opt/vendor/libpkcs11.so",
  "token": "worker-hsm",
  "key_id": "01",
  "login": "protected"
}
```

Pre-create a unique private, sensitive, never-extractable, persistent AES-256 key with AES-GCM encrypt and decrypt permissions. The adapter uses a fresh 96-bit nonce and 128-bit tag. The [PKCS#11 protected authentication path](https://python-pkcs11.readthedocs.io/en/latest/api.html) relies on the module. Some devices require user presence. For a module needing a PIN, use `"login": "pin_file"` and add `"pin_file": "/run/credentials/hsm-pin"` with owner-only permissions. This mode still requires a provider secret. The SoftHSM fixture uses this mode and a private simulator configuration. Never use fixture PIN handling to provision real hardware.

### AWS KMS

The first cloud adapter targets symmetric AWS KMS keys in the standard AWS partition. Use a full immutable key ARN and a dedicated role. Mount a separate short-lived token for STS with the audience approved by the role, typically `sts.amazonaws.com`. Keep it independent of the Keycloak and Vault projections.

```json
{
  "type": "aws-kms",
  "key_arn": "arn:aws:kms:eu-central-1:123456789012:key/12345678-0000-4000-8000-0123456789ab",
  "role_arn": "arn:aws:iam::123456789012:role/envarin-worker",
  "token_file": "/run/identity/sts.jwt"
}
```

Restrict the role trust policy to the exact OIDC provider, subject and audience. The helper rereads the token for [AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html), requests a 900-second session and uses its credentials explicitly. It has no static credential fallback. Permit `kms:Encrypt` and `kms:Decrypt` on this key for bootstrap. Keep only decrypt permission at runtime. The [KMS encryption context](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html) contains only the domain-separated profile digest under `envarin-device-v1`. Profile formatting matters. Restrict key usage by context where appropriate. AWS KMS processes the random unlock key. Envarin configuration, device seeds and database credentials stay outside that operation.

### Azure Key Vault

Use a versioned RSA key in an Azure public cloud vault. Register a Microsoft Entra federated identity credential with the exact issuer, workload subject and dedicated audience. Mount a short-lived JWT for that credential separately from Keycloak and Vault. Use your actual tenant and application IDs.

```json
{
  "type": "azure-key-vault",
  "tenant": "11111111-2222-4333-8444-555555555555",
  "client": "11111111-2222-4333-8444-666666666666",
  "key_id": "https://example-worker.vault.azure.net/keys/device/0123456789abcdef0123456789abcdef",
  "token_file": "/run/identity/entra.jwt"
}
```

The helper exchanges the projected [client assertion](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) at the tenant token endpoint for a Key Vault token. [Wrap Key](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/wrap-key/wrap-key) protects the profile binding and unlock key together with RSA-OAEP-256. [Unwrap Key](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/unwrap-key/unwrap-key) must return the pinned key ID and the original binding. Use an RSA key of 2048, 3072 or 4096 bits. Grant wrap and unwrap for provisioning and only unwrap at runtime. Choose hardware protection in the vault where required. The helper does not attest to the provider's protection tier.

### Google Cloud KMS

Configure [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation-with-other-providers) with an exact issuer and restricted subject mapping. Grant the federated principal direct access to one symmetric key. Use a provider audience with the pool project number and a versioned resource name for the encryption key.

```json
{
  "type": "google-kms",
  "audience": "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/jobs/providers/kubernetes",
  "key_version": "projects/example-worker/locations/europe-west3/keyRings/worker/cryptoKeys/device/cryptoKeyVersions/1",
  "token_file": "/run/identity/google.jwt"
}
```

The helper exchanges a dedicated projected JWT with [Google STS](https://cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token). It [encrypts](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/encrypt) with the pinned version and verifies the returned resource. [Decryption](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/decrypt) uses the parent key and the same profile digest as additional authenticated data. Permit encrypt and decrypt at bootstrap and only decrypt at runtime. Service account impersonation is outside this adapter.

Both helpers read the JWT anew on each operation, use fixed HTTPS service endpoints and reject redirects. They have no static credential fallback. The provider processes a random unlock key. Protect the projected files and profile independently. Keep the pinned key version enabled through a planned replacement. These integrations have HTTP contract tests with synthetic responses. Verify real federation and IAM configuration in a separate nonproduction tenant.

### Require a measured boot policy

[Remote attestation](../../protocol/workload-trust.md) is a separate control. You can combine a protected device with a TPM attestation key. If the same measurements guard local unsealing, a changed host may fail locally before it can present signed evidence for suspension.

## Provision from Flutter

In the [connected owner workspace](../../apps/flutter/README.md#protect-a-device-and-automate-startup), export the profile and startup script from **Device protection**. The editor targets POSIX hosts. It accepts absolute paths without spaces, traversal or shell syntax. Use a distinct persistent directory for each device. The parent must exist with private permissions and the leaf must be absent on first use. Check the interpreter, helper, provider library, mounts, identity and provider policy before installing these files. Never launch an operator file supplied by an untrusted party.

For a device labeled `worker`, install `worker.json` read-only under `/etc/envarin/devices/`. Install `provision-worker.sh` beside trusted matching builds of `envarin-cli` and `envarin-device`. Run the following in a trusted startup job. Keep its output private for independent pin verification.

```sh
/bin/sh /opt/envarin/bin/provision-worker.sh
```

The generated script sets `ENVARIN_DEVICE_PROFILE_SHA256` to the lowercase SHA-256 of the exported bytes. The CLI checks this pin before invoking any provider code. Reformatting the JSON invalidates it. The script uses the default profile location unless the operator sets `ENVARIN_DEVICE_PROFILE`. Require a zero exit status. Never delete or recreate a failed device automatically. Provider keys, TPM parents, IAM permissions and storage must already exist.

The startup process does not set variables in its parent. At runtime supply the same `ENVARIN_DEVICE_PROFILE` and `ENVARIN_DEVICE_PROFILE_SHA256` independently through the service manager, protected runner profile or generated Kubernetes fragment. Older unpinned profiles remain supported. Use an operator-controlled pin and protect the bootstrap script and executables independently. A profile digest neither authenticates the installed binaries nor attests to the provider. A device public pin must still be verified before enrollment. For provider rotation keep the old file and directory until replacement grants are active.

## Provision, approve and run

Prepare the parent of the device directory with private permissions. Invoke this command as a bootstrap or init job with persistent storage. The leaf directory must initially be absent.

```sh
export ENVARIN_DEVICE_PROFILE=/etc/envarin/worker.json
./scripts/workload.sh provision /var/lib/envarin/worker worker </dev/null
```

1. On first use the helper wraps a random key and reopens it before native vault creation. The CLI discards the separate root unlock after enrolling one device. The native vault creates the directory exclusively.
2. The command writes `device.public` inside the directory and prints its public fingerprint. A second run verifies the same device. A conflicting contact, partial vault, unavailable provider or altered envelope fails closed. Never recreate the directory automatically on error.
3. Transfer only the public contact to the owner. Verify its fingerprint independently before approving the appropriate workload release, CI grant, Agent assignment or witness. Creating a device grants no server permissions.
4. Configure the [projected Keycloak token](../../protocol/workload-identity.md) and use the matching client ID. Use the same profile when initializing the Agent or witness. Watches reopen the provider on every poll. The [GitHub Action](../github-actions/README.md) can supply an OIDC assertion instead of the Keycloak projection.

```sh
export ENVARIN_KUBERNETES_TOKEN_FILE=/run/identity/keycloak.jwt
./scripts/workload.sh run /var/lib/envarin/worker worker \
  https://login.example.invalid/realms/envarin https://api.example.invalid \
  worker "$RELEASE" "$RECEIPT" "$INSTANCE" -- /opt/app/bin/worker </dev/null
```

Provider denial blocks the next unlock. Already running jobs can retain credentials and decrypted material. Withdraw the release or grant as part of incident response. A long-running leased deployment separately rechecks server authorization. Changing any profile byte, losing the provider or changing measured boot state can make a device unavailable. Provision a new directory, verify the new fingerprint, issue replacement grants and retire the original. Preserve any required checkpoints and witness archives independently. No automatic migration or recovery of the original machine root is provided.

## Verification

Run the simulator suite from the client root. Only test fixtures use a software TPM, SoftHSM and Moto. No cloud account is required.

```sh
docker build -t envarin-protection-test -f integrations/protection/Dockerfile.test integrations/protection
docker run --rm --network none -v "$PWD/integrations/protection:/tests:ro" envarin-protection-test
```

Run the native device test separately on the host with built binaries, Dart, Python with [test dependencies](requirements-test.txt) and SoftHSM installed. Pass absolute paths. Use the same environment for the matching server's `--workload-identity --protected-device` lab.

```sh
export SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
export SOFTHSM_UTIL=/usr/bin/softhsm2-util
python3 -m unittest discover -s integrations/protection -p test_machine.py -v
```

Validate physical TPM behavior across reboots, vendor module authentication and live IAM policies separately before relying on them. The emulator does not establish these properties.

For customer-operated EK checks, credential activation and measured boot replay, see [independent verification](VERIFICATION.md).
