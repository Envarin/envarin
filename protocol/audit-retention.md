# Retain and expire witnessed audit evidence

This proof of concept covers single-environment administration events. Use synthetic data with matching builds of the CLI, Agent, Rust device and server. See the [witness setup](audit-v1.md) for credentials and isolation.

## Pin the authority before enabling retention

Use `./scripts/identity.sh list member OWNER_DIRECTORY` on the owner host. Authenticate the fingerprint of the enrolled **device** that owns the environment through a separate channel. This version supports one retention signing device per witnessed project. Use the same device for every governed environment in that project. Keep the witness on a separate machine with its own keys.

Append the owner fingerprint to the witness initialization command. An existing witness can add it on its next successful observation.

```sh
./scripts/agent.sh witness-once DIR LABEL ISSUER API CLIENT PROJECT OWNER_PIN
```

The witness remembers this pin in its signed archive. It rejects a replacement pin. A witness without a pin refuses streams containing retention decisions. Upgrade every verifier and witness before issuing the first decision. Keep independently authenticated copies of both pins, the latest receipt and the archives under separate administrative control.

## Configure an environment

In the connected CLI select the project owner relationship and the environment's owner device. These commands inspect state, then set an example minimum of 365 days.

```text
audit-retention PROJECT ENV
audit-retention PROJECT ENV 365
```

An unset minimum keeps all records. The first policy covers existing and future records. Values from 1 to 36500 whole days are valid. A day is 86400 seconds. In this experiment a configured minimum may only increase or stay unchanged. Choose the initial value carefully. There is no scheduled deletion or automatic maximum age.

The result includes the minimum in `days`, active `holds`, the total number of expired records in `expired` and the last decision UUID in `previous`. A dash means no prior decision. Operator state from the API is provisional until independently witnessed.

## Preserve evidence for an investigation

```text
audit-hold PROJECT ENV
audit-release PROJECT ENV HOLD_ID
```

Record the returned decision UUID as the hold ID. Keep case notes separately. Each hold blocks expiration of all remaining and incoming environment records until explicitly released. Releasing one hold leaves all others active. Changing the policy, adding a hold or releasing one invalidates any pending expiration authorization. A hold cannot restore records already removed. Apply corresponding holds separately to external archives and backups.

## Authorize one expiration

1. Run a fresh witness observation after the last policy or hold change. Copy the completed JSONL file to the owner's host. Verify its signature, age and continuity against a separately retained receipt using [audit-verify](audit-v1.md#verify-without-envarin).
2. In the owner CLI issue the following command only when ready to expire eligible records. Supply the actual witness fingerprint from enrollment.

```text
audit-expire PROJECT ENV SNAPSHOT.jsonl WITNESS_PIN
```

3. Save the returned `previous` UUID as the expiration ID. The Rust device checks the archive signature, owner pin, project, policy, active holds and a maximum observation age of 300 seconds. It selects up to 128 eligible records in stream order, including records exactly at the cutoff. It writes the verified project snapshot to `retained-EXPIRATION_ID.jsonl` in the owner vault before signing. An existing file or failed write blocks signing. A rejected request or lost response can leave an extra snapshot. Inspect the next verified stream before retrying.
4. The server independently computes the batch and applies it in one transaction. If approval is stale, the records have changed or a hold has intervened, obtain a new snapshot and investigate. A successful expiration removes the selected administration rows and keeps their original chain links, time, scope and authorization reference.
5. Observe again and export the retained JSONL file alone to controlled storage. Never export the device vault. Repeat from a new observation for additional batches.

## Verify a specific archive offline

```sh
./scripts/agent.sh audit-verify PROJECT CURRENT.jsonl CURRENT_PIN 300
./scripts/agent.sh audit-verify PROJECT CURRENT.jsonl CURRENT_PIN 300 RETAINED.jsonl ORIGINAL_PIN EXPIRATION_ID
```

The first command verifies the current chain, signatures, chronology of decisions, holds and exact commitments. Check `owner` against the independently authenticated owner pin. A successful result with `coverage` equal to `commitments-only-for-expired` verifies authorized removal. It cannot recover or validate the original details alone. The result lists `authorizedExpirations` as a record count and `segments` as the individual decisions.

The second command additionally checks the full saved snapshot against the signed archive receipt, reconstructs the eligible batch and checks the prefix against the current stream. Require exit 0 and the expected `verifiedSegment`. A detached receipt or a different valid snapshot cannot establish this. The freshness limit applies to the current view. An unavailable file returns 1, integrity failure returns 2 and overdue evidence returns 3. Retain the latest signed receipt separately to detect a rollback after restoring a backup.

## Wire format and scope

The [Rust implementation](../crypto/core/src/scenario/audit/retention.rs) replays the following two additional JSON arrays of strings alongside [ordinary audit frames](audit-v1.md#evidence-and-boundaries).

- A control contains `envarin.poc/retention-v1`, project, environment, previous environment decision ID, decision ID, action, argument, Unix seconds, archive height, archive root, archive receipt fingerprint, manifest digest, Ed25519 public key, ML-DSA-65 public key, device encryption public key and both corresponding signatures. Both signatures cover the compact JSON array of the first fifteen strings. Actions are `policy` with days, `hold` with a dash, `release` with a hold ID and `expire` with the record count. The four archive fields use dashes outside expiration. The control link hashes the UTF-8 bytes of `envarin.poc/control-v1|ordinal|previousLink|` followed by all seventeen fields joined by vertical bars.
- An expired position contains `expired`, project, ordinal, previous link, original Unix microseconds, environment, original link and decision ID. Its original link carries the chain forward. Each manifest hashes the concatenation of `ordinal:microseconds:previousLink:originalLink|` for that decision in stream order. Both hashes use lowercase hexadecimal SHA-256. A compact position without a matching signed decision fails verification.

Project-wide events, configuration revisions and lifecycle controls remain in the chain. Operational records, encrypted configuration history, backups and independent snapshots have separate lifetimes. Each retained snapshot contains the entire witnessed project through its checkpoint, including metadata about other environments. Protect it accordingly. The [recovery chain](backup-v1.md) reapplies captured expirations on database restore. Automated backup purge, device rotation, evidence-category scheduling and proof of destruction of third-party copies remain open. The project stream still has the full-scan size limit.
