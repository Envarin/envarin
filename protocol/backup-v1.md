# Customer-operated database recovery

The native device protects a PostgreSQL recovery chain. The matching server checkout contains the operator guide in `recovery/README.md` and the runnable lab in `examples/lab/recovery_drill.py`. This experimental profile is for synthetic deployments. It operates independently of the running Quarkus API and Keycloak.

For multiple administrators and scheduled captures see [threshold recovery](backup-v2.md).

## Establish a recovery identity

Use a dedicated offline-capable recovery host. Build the device, then create a fresh, separate member vault. Never use a configuration owner, audit witness or deployment vault for this purpose.

```sh
cargo build --locked --release --bin envarin-device
mkdir -p .poc
./scripts/identity.sh init member .poc/recovery
./scripts/identity.sh add member .poc/recovery custodian
./scripts/identity.sh list member .poc/recovery
```

Record the fingerprint of the **custodian device**. Protect a separate copy of the encrypted recovery vault and its unlock credentials under customer control. Test unlocking that copy. The prototype uses a single device for signing and decryption. Loss of its private encryption key makes these packages unrecoverable. It has no application membership or configuration decryption rights.

Choose a stable UUID per installation. Independently retain it, the recovery pin, each [witness pin](audit-v1.md), the latest package digest and the corresponding signed witness archives. Protect this register from modification and rollback by the storage operator. A previously valid chain can look current if all independent evidence is also rolled back.

## Binary protocol

The [device implementation](../crypto/core/src/scenario/vault/backup.rs) accepts one operation via a bounded pipe. The PostgreSQL tool supplies these arguments.

```text
envarin-device backup seal DEPLOYMENT PARENT PIN VAULT LABEL
envarin-device backup open DEPLOYMENT PARENT PIN VAULT LABEL
envarin-device backup verify DEPLOYMENT PARENT PIN
```

Seal and open read a device password line followed by the payload on standard input. The output is binary. Use the operator tool to avoid writing decrypted database metadata to a terminal. Public verification takes the sealed package alone and exits successfully without emitting its contents. Errors return exit 2. A package holds at most 32 MiB of input, with a 45 MiB sealed input limit.

The header binds the profile `envarin.poc/backup-v1`, deployment, parent, signing keys and device encryption public key. The first parent is `initial`. Each subsequent parent is the lowercase hexadecimal SHA-256 of the entire preceding canonical package. The existing AES-256-GCM content primitive uses a fresh key and nonce and authenticates the header. The X-Wing HPKE envelope wraps the key for the device with the same header context. Ed25519 and ML-DSA-65 both sign the compact JSON tuple of profile, header, wrapped key and content fingerprint. The content fingerprint is the standard Base64 SHA-256 of the serialized Content structure. Verification requires the supplied pin, exact profile, expected parent, deployment and canonical serialization before opening.

Public verification checks the encrypted chain. Before database restoration the server tool also verifies the [signed audit streams](audit-v1.md) and [expiration decisions](audit-retention.md). Restore relies on the customer-controlled backup device for changes outside the project feed. Retain the latest checkpoint externally after every successful capture. No package can reconstruct events that were never captured.
