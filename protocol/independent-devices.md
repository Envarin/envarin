# Independent devices and a supplier deployment

Run `./scripts/scenario.sh` from the repository root. Add `--json` for the six per-device reports, the separate standby and ordinary quorum results and all rejected operations. The command needs Rust and Dart, runs without a service account, and exits nonzero if an expected success or denial changes.

This native experiment exercises one production change. Each device is a separate Rust child process with its own signing and encryption keys. Each relationship root runs in a separate short-lived process and closes after certification. The Dart controller never receives private keys, data keys or plaintext values. The controller generates throwaway passwords for a temporary standby vault. It therefore has administrative control over that test device. Running the command again creates a new deployment with a new roster.

## Who can do what

| Device | Relationship | Outcome checked by the runner |
|---|---|---|
| Owner administrator | Project owner, managed | Creates the baseline, verifies coverage, reads through the holder route and provisions the release |
| Supplier writer | Supplier, managed | Generates and signs a new value locally. Cannot open stored names or values, sign an approval or issue a grant |
| Approver | Project owner, managed | Signs the exact proposed change without an owner, recovery or deployment key |
| Developer | Direct, temporary | Opens a single encrypted equality result for the fixed staging and production pair |
| Deployment | Supplier workload | Opens only the name and value of production entry `a` at revision 2 |
| Recovery | Project owner, managed | Independently opens all eight protected fields, including after both supplier devices and the primary owner process exit |

The supplier writer and direct developer represent the **same person** acting through two relationships. The test verifies separate roots and device keys. Their permissions cannot be merged through the directory. The simulated writer knows the value it generates. Write-only access concerns retrieval of existing encrypted data.

## Enrollment and activation

1. A relationship root supplies its public key. The device signs its role, relationship, root and public device keys. The root verifies that signature and sends a fresh challenge encrypted to the proposed device. It checks the signed response before certifying the device. A challenge is consumed once.
2. The controller records each certificate fingerprint directly from the identity process. The simulated store carries the public certificates separately. Devices verify all six fingerprints, signatures, assignments and key uniqueness before binding a roster once. A second certified device for the same deployment identity has a different fingerprint and cannot silently replace the first.
3. The owner signs the initial staging record, previous production revision and sibling entry. The supplier generates a new random sample for production `a` revision 2. Every field has independent data keys wrapped to the owner and recovery devices. The supplier signs the change including the baseline. The approver verifies both signatures and the permitted scope.
4. The recovery device opens and authenticates every field before signing a coverage statement for that approval. The controller passes the current approval digest to each device directly. Each accepts a single checkpoint. The owner verifies the complete signed evidence, the checkpoint and its own decryption route before wrapping the two authorized keys to the deployment device. It compares the committed values locally and wraps a one-byte answer to the developer.
5. Every device receives the same signed release from simulated storage. Each verifies the chain, attempts the owner and recovery paths, and tries both deployment envelopes and the comparison envelope using its own keys. The deployment device also tries the granted keys against all excluded fields. Only redacted checks return to Dart.

The [Rust implementation](../crypto/core/src/scenario/mod.rs) reuses the [field encryption and HPKE adapters](../crypto/core/src/primitives.rs) from the [cross-platform demo](README.md). The native process profile is distinct and fixed to the synthetic project, epoch, scopes and roster. The [Dart controller](../apps/cli/lib/scenario.dart) starts the [participant processes](../packages/crypto/lib/scenario.dart) and sends serialized objects to a separate, keyless storage process. It also supplies altered copies to test verification. Storage receives the public directory and signed ciphertext, including public scope labels and envelope sizes. The direct enrollment pins and approval checkpoint bypass storage.

## Native signature policy

The `process-v2` scenario requires both Ed25519 and ML-DSA-65 on enrollment proofs, certificates, challenge responses, baseline records, proposals, approvals, recovery attestations and release grants. The [signature adapter](../crypto/core/src/scenario/dual.rs) uses separate keys and the same typed bytes for each signature. Missing components and signatures from another action fail verification. There is no single-signature fallback. This application-level experiment uses [RustCrypto ml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/ml_dsa/) and ed25519-dalek 2.2.0. The ML-DSA provider warns that it has not received an independent audit. See [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for the primitive. No certification or production assurance is implied.

## Three-of-five recovery

After the first six roles close, the CLI runs a [separate backup experiment](../crypto/core/src/scenario/quorum.rs). The dealer encrypts one fresh synthetic value and splits its data key with `vsss-rs 6.0.1` using a three-of-five threshold. Each share is sealed to one owner's process. The dealer signs the archive and exits **before** the replacement device is created.

The controller directly supplies an authorization containing the expected dealer keys, archive fingerprint, active slots and replacement public key. One slot is retired. Three eligible processes open only their own share and sign an encrypted contribution bound to the policy and destination. The replacement process checks signatures and distinct slots, reconstructs the key and authenticates the ciphertext after all five custodian processes exit. Only the result and count return to the controller.

**Ordinary reconstruction only.** Both the dealer and destination have full key access at different times. This test assumes one distinct owner per slot, a trusted controller and an approved destination. It provides no independent evidence of person identity, endpoint control, persistent replay prevention, or non-disclosing restoration. The separate deployment example still uses a single recovery device. Its recovery path is never used as a fallback for the quorum archive.

## Custodian non-disclosure

The [standby experiment](recovery-and-identity.md) uses a separate archive with a fixed workload recipient. The quorum reconstructs an encrypted envelope. Only the enrolled workload has the corresponding private key. The scenario restarts that workload from protected local storage and then tests revocation. See the [public transcript checks](wire.md) for independent signature verification.

## Signature migration

Run `cargo test --locked --release scenario::migration` for the [test-only migration](../crypto/core/src/scenario/migration.rs). It preserves the original Ed25519 evidence, authorizes a versioned transition to mandatory dual signatures, serializes an interrupted migration and checks the resumed state. Separate reader and recovery signatures are required before cutover. The test rejects a signed downgrade, substituted backup and legacy read after activation. Repeating the verified activation leaves the same checkpoint in place. Trust and checkpoint state remain in memory. This test has no durable job runner, rollback witness or archive inventory.

## Results and limitations

The native run on Apple silicon passed all six role checks and both three-of-five recoveries. It rejected 47 invalid operations across the three experiments. These include stale approvals, an unapproved device, substituted relationship and deployment keys, ciphertext changes, self-approval, missing recovery evidence and checkpoint rollback, stripped signatures, repeated contributions and a wrong restoration target. The Rust suite also tests an authorized writer signing an incorrect recovery or owner envelope, a release presented to a different roster, and plaintext absence in serialized releases. See `cargo test --locked --release scenario::`.

- The controller and local pipes simulate a trusted enrollment and checkpoint channel. A compromised controller, host or identity issuer, or loss of the latest checkpoint across restart is outside the experiment. No external witness or hardware attestation is present.
- The owner administrator acts as a plaintext-capable holder. The separate recovery device is also plaintext-capable. These two devices demonstrate basic owner custody for the deployment scenario.
- The six deployment roles use ephemeral identities. The native vault supports separate persistent keys and local revocation for the standby and identity commands. Device classes follow a fixed test policy. Remote revocation, persistent checkpoints, user switching and configurable policy enforcement remain open.
- Only the original restricted-grant fixture runs through the nine native and browser combinations. This multi-process scenario uses the native CLI. Hybrid recipient encryption uses X-Wing. The original cross-platform fixture retains Ed25519 signatures. Dual signatures and the custodian processes are native-only.
