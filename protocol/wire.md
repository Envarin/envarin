# Public transcript compatibility

These two lab profiles describe signed public evidence. They exclude private keys, passwords, local vault records and controller commands. The [native deployment](independent-devices.md) and its migration tests have their own process messages. Neither is a public network API.

## Encoding

- Accept one UTF-8 JSON document up to 524,288 bytes. Reject duplicate member names after unescaping, extra fields, unsupported versions, fractional numbers, negative numbers and integers larger than an unsigned 64-bit integer. Apply the narrower type and range checks in each schema.
- Rebuild every object in the order of its schema's `required` array before hashing or signing. This ordering is an Envarin convention beyond JSON Schema validation. Preserve array order. Emit compact JSON with no whitespace or trailing newline, ordinary decimal integers and no escaping of forward slashes. The current profiles use only ASCII field values. Incoming object order and whitespace may vary.
- Binary strings use canonical padded standard Base64. Validate by decoding and re-encoding. Enforce `x-byteLength` on decoded bytes where present. Content nonces are arrays of 12 unsigned bytes.
- Write `H(x)` for standard Base64 of SHA-256 over these typed JSON bytes. A public key expressed as a JSON string includes the surrounding quotes in the hash input. Sign the typed bytes of the arrays below. Each quoted string is literal.

The [Rust adapters](../crypto/core/src/primitives.rs) use [HPKE base mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.1) with the [experimental X-Wing profile](README.md#experimental-profile), HKDF-SHA-256 and AES-256-GCM. HPKE info is the ASCII string `envarin/experimental/1/recipient`. All associated data below uses the typed JSON encoding.

## Restricted grant v1

See the [schema](schema/transcript-v1.schema.json), [frozen exchange](fixtures/transcript-v1.json), [scope fixture](fixtures/restricted-v1.json) and [independent verifier](../verify/transcript.py). Let `r` be the revision and `g` the grant. Check the expected source and target pins against `H(directory.identity)` for the respective enrollments, `r.author` and `g.recipient`. Verify record order, deployment scope and the independently supplied receipt `H(store)`.

| Ed25519 signer | Signed array |
|---|---|
| Each enrollment identity | `[r.profile, "enroll", directory]` |
| Source writer | `["write", r]` |
| Source approver | `["approve", H(r), store.authored]` |
| Source owner | `["grant", H(r), store.approved, g]` |

For each field, let `f = H([r.profile, r.project, r.epoch, r.author, scope, field])` where field is `"name"` or `"value"`. Content uses `f` as associated data. The owner and recovery envelopes use `[f, "owner"]` and `[f, "recovery"]`. Deployment uses `[H(r), g.recipient, f, "deploy"]`. The comparison uses `[H(r), g.recipient, "compare-staging-current"]` and contains one byte, 1 for equal or 0 for different.

## Standby v1

See the [schema](schema/standby-v1.schema.json), [recovery sequence](recovery-and-identity.md) and [public verifier](../verify/standby.py). Both Ed25519 and ML-DSA-65 signatures must verify over identical message bytes. Let `b` be the backup and `s = b.suite`. Check `b.roster = H([s, b.scope, 3, roster])` and `claim.archive = H(archive)`. Check unique keys, three to five distinct active zero-based slots, operation `restore-to-standby` and Unix seconds satisfying `issued <= now < expires = issued + 300`.

| Signer | Signed array |
|---|---|
| Dealer | `[s, "archive", H(b)]` |
| Workload | `[s, "claim", claim.archive, claim.nonce]` |
| Issuer | `[s, "permit", permit.order]` |
| Custodian at slot i | `[[s, "vote", H(permit), i], vote.envelope]` |

Content uses `[s, b.scope, b.roster]` as associated data. Let `c = [s, b.scope, b.roster, H(b.content)]`. The encrypted data key uses `["workload", c]`. Split its serialized envelope, including the encapsulation and ciphertext, with the lab's three-of-five GF(256) sharing implementation. Share identifier `i + 1` belongs to slot `i`. Deposit and contribution envelopes use `["deposit", c, i]` and `[s, "vote", H(permit), i]` respectively.

## Reproduce the checks

From the repository root, install the [matrix prerequisites](../README.md#reproduce-the-checks) and use Python 3.12 with venv and pip. Run `./scripts/verify.sh`. It installs the [pinned packages](../verify/requirements.txt) under `.poc/verify`, exercises invalid inputs, verifies the frozen exchange, verifies a live standby transcript with [Python ML-DSA support](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/) and checks all nine restricted-grant exchanges. The [live tests](../verify/standby_checks.py) cover both vote signatures, repeated slots and the permit time window. The following command generates and checks a new standby exchange within the permit window.

```sh
./scripts/scenario.sh --standby-transcript | .poc/verify/bin/python verify/standby.py
```

The Python checks validate structure, public signatures and consistency. They cannot validate the decrypted contents or establish who controls a key. The frozen exchange uses pinned fingerprints and a receipt in the verifier. The live matrix trusts its loopback broker for those values. The standalone standby verifier reads the roster from its input and has no independent checkpoint. The running Rust participants receive those trust anchors directly from the controller. Scope identifiers, public keys, timing, counts and ciphertext lengths remain visible.

Generate a fresh randomized grant with `cargo run --locked --release --example transcript`. Preserve the existing vector for regression tests. A change to signed field order, encoding, suite, signature requirements or binding rules requires a new profile identifier, schema and vector. Reject unknown profiles without fallback. These are experimental compatibility rules and carry no production security assurance.
