# Project provisioning lab v1

The [Dart CLI](../apps/cli/lib/admin.dart) uses the [member-v1](member-v1.md) vault and [Rust project operations](../crypto/core/src/scenario/project.rs). A separate Community server checkout provides the `examples/lab/administration.md` walkthrough. The native client implements this profile for a single synthetic encrypted value. The restricted-grant and standby profiles are unchanged.

## Signed data

Use the compact JSON and Base64 conventions from [wire profiles](wire.md). All signatures require both Ed25519 and ML-DSA-65 on identical bytes. Let V be `envarin.poc/project-v1`, H the Base64 SHA-256 digest of typed JSON bytes, and the device fingerprint `H([signing, encryption])` as in member-v1.

1. Scope S is the ordered string array of project UUID, environment UUID and owner device fingerprint. The owner seals 32 random bytes with a fresh AES-256-GCM key under associated data `[V,S]`. P is Base64 of the serialized Content. The owner wraps the key with X-Wing HPKE using `[V,"owner",S,P]` as associated data. E is Base64 of the serialized envelope. The holder signs `[V,"seed",S,P,E]`.
2. Binding B is a fixed array of 14 strings, in order. These are project UUID, environment UUID, owner device fingerprint, invitation UUID, issuer URL, recipient subject UUID, partner organization UUID or `direct`, membership UUID, relationship root fingerprint, device UUID, recipient device fingerprint, `consume`, `1` and `H(P)`.
3. Both peers recompute the device fingerprints from public keys. The recipient checks its own root and device. Its independently communicated code C is `H([V,"verify",B])`. The owner checks the supplied code and the signed seed locally on every sensitive step.
4. Verification signs `[V,"verify",C]`. Approval signs `[V,"approve",C]` after checking the verification signature. The holder verifies both before opening E and authenticating the content. The new recipient envelope R uses `[V,"recipient",C]` as HPKE associated data. The owner signs `[V,"provision",C,R]`. The encrypted value P stays byte-identical.
5. The recipient checks its code, public key binding and the owner signatures before opening R and authenticating P. It signs `[V,"ack",C]` on success. A repeated read authenticates the material again.

The independent code comparison is meaningful only if the intended person's separate channel is authenticated. The lab assumes a trusted local vault and server-side enforcement of current status and expiry. It cannot revoke offline copies or establish that a human compared the code. No production secrets belong in this experiment.

Run `cargo test --locked --release exact_recipient_and_scope` to check substitutions across all 14 fields, another device, missing approvals and a changed envelope.
