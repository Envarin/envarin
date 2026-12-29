# Recovery and local identity lab

Use only synthetic data. Run `./scripts/scenario.sh --json` on macOS or Linux. The CLI creates **three independent examples**. Each uses fresh material. The ordinary paths cannot open the standby archive.

| Report | Recipient | Who can see plaintext during restoration? |
|---|---|---|
| `participants.recovery` | Owner recovery device enrolled in the six-role deployment | The owner and recovery device can each decrypt the deployment. |
| `quorum` | Replacement chosen after the dealer exits | Three of five owners send data-key shares. The replacement reconstructs the key. A cooperating quorum could reconstruct it elsewhere. |
| `standby` | Workload enrolled before the dealer exits | The workload opens the key locally. Combining even five custodian fragments yields an encrypted envelope. |

## Standby lifecycle

1. The controller supplies a trusted roster of a dealer, permit issuer, workload and five custodians. Every participant checks its own keys and rejects key reuse across contacts. One slot represents one person in this simulation.
2. The dealer encrypts one fresh 32-byte value and wraps the data key to the standby using X-Wing HPKE. It splits the serialized **wrapped key** with a three-of-five Shamir threshold, encrypts each fragment to one custodian, signs the archive and exits. The dealer has plaintext access during creation.
3. The workload closes and reopens its registered keys from a temporary local vault. The controller supplies the original roster and archive fingerprint separately from storage. The workload signs a fresh nonce and archive fingerprint. A separate issuer signs a five-minute permit for `restore-to-standby` with active slots. The last slot is retired in this run.
4. Three active custodians verify the archive, request and permit. Each encrypts its fragment to the workload and signs the contribution. The workload checks distinct slots, signatures, validity, the pending nonce and fragment indexes. It reconstructs the envelope, unwraps the key and authenticates the synthetic value internally. The CLI receives a count and a success flag.
5. The workload rejects a second activation in that session. The controller revokes the device and checks both an existing session and a new unlock. The scenario removes its temporary vault on normal exit.

Run `cargo test --locked --release even_all_five_custodians` for the [Rust check](../crypto/core/src/scenario/standby.rs). It compares all ten triples, combines all five fragments, checks that the custodian and issuer keys cannot open the envelope, verifies expiry boundaries and restores on the workload. The [CLI scenario](../apps/cli/lib/scenario.dart) also checks insufficient votes, repeated slots, plaintext substitution and revocation.

**Loss of the only enrolled workload key makes this archive unusable.** A new device with the same label cannot take over. Plan replacement while the original key is available. The lab has no automatic rewrap, alternate recovery key or plaintext fallback for this archive.

The controller knows the test passwords and supplies trust anchors. It runs all participants on one host. The test assumes a trusted dealer, issuer, clock, enrollment channel and isolated workload. A person controlling the workload can access its plaintext. The lab does not attest the host, establish distinct human identities or persist the archive checkpoint and replay history across restarts. A permit limits the behavior of the participating software. A group that already possesses the fragments can always reconstruct the **encrypted** envelope.

## Try a persistent relationship

Use a private parent directory on a trusted local filesystem. Choose a new directory for each relationship and a different password for each device. Use fresh lab passwords of 16–1024 UTF-8 bytes. The CLI prompts with terminal echo disabled. Keep passwords out of command arguments.

```sh
mkdir -p .poc
./scripts/identity.sh init deployment .poc/example
./scripts/identity.sh add deployment .poc/example spare
./scripts/identity.sh add deployment .poc/example second
./scripts/identity.sh list deployment .poc/example
./scripts/identity.sh check deployment .poc/example spare
./scripts/identity.sh revoke deployment .poc/example spare
./scripts/identity.sh check deployment .poc/example second
```

The relationship password authorizes initialization, listing, registration and revocation. The device password alone unlocks that device for `check`. After revocation, repeating the check for `spare` should return exit code 1. The standalone identity commands leave the files in place. The scenario always uses its own throwaway directory.

- Supported roles are `owner`, `writer`, `approver`, `deployment`, `recovery` and [`member`](member-v1.md). The temporary developer role cannot persist. Standby requires `deployment`. Labels accept 1–48 ASCII letters, digits, underscores or hyphens. The lab keeps up to 64 registrations including revoked labels and disallows label reuse.
- The [Unix vault](../crypto/core/src/scenario/vault.rs) creates a private directory (0700) and files (0600). Separate `root.vault` and `device-<label>.vault` files encrypt key seeds with AES-256-GCM and a fresh 96-bit nonce. Each file uses Argon2id version 19 with a random 16-byte salt, 64 MiB, three passes and four lanes, following the second profile in [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4). Authenticated context includes the format, profile, role and key type. Device files also bind the relationship fingerprint and label.
- `devices.json` contains visible public keys, labels, role and registration and revocation revisions. The root signs it with Ed25519 and ML-DSA-65. Directory changes invalidate existing sessions on the next operation. Reopen unaffected devices after any update.
- Revocation preserves history and encrypted key files. It cannot recall copied keys or detect restoration of an older valid directory after restart. Hardware key protection, secure erasure of Dart strings, remote revocation, crash recovery across multiple files and an external rollback witness remain open. No real secrets belong in these files.
