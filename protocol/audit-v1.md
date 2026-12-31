# Witness a project audit stream

A customer-operated witness runs as a separate instance of the [Envarin Agent](agent-v1.md). It retains event history and signs checkpoints outside the service. It needs no configuration keys, CI grants, approval authority or deployment credentials. The verifier works without network access or a paid service. Use synthetic data with matching client and server builds. See `examples/lab/audit.md` in the server checkout for the disposable test.

Before enabling [retention, legal holds or expiration](audit-retention.md), pin the owner device on each witness.

## Enroll a separate observer

Build the Agent and native device as described in the [Agent guide](agent-v1.md#build-and-enroll). Use a dedicated machine, a new vault and a dedicated Keycloak service account with the API audience and only the `envarin.audit` application scope. Keep the witness's device and account secrets separate from the server and from every validator.

```sh
mkdir -p .poc
./scripts/identity.sh init member .poc/witness
./scripts/identity.sh add member .poc/witness observer
./scripts/workload.sh key .poc/witness observer .poc/witness.public
```

Record the printed key pin independently. Use the connected project owner CLI to authorize the Keycloak client and service subject UUID for one project. Record the reader ID for revocation.

```text
witness-add PROJECT CLIENT SUBJECT
audit-head PROJECT
```

Transfer the project ID, current HEIGHT and ROOT to the witness operator over an independent channel. Compare with any existing external archive first. On the witness host run the following commands with the exact issuer and API origin. Initialization is offline and takes only the device password. Observation requires the device password and then the account secret via hidden prompts or private stdin.

```sh
./scripts/agent.sh witness-init .poc/witness observer ISSUER API CLIENT PROJECT HEIGHT ROOT
./scripts/agent.sh witness-once .poc/witness observer ISSUER API CLIENT PROJECT
./scripts/agent.sh witness-watch .poc/witness observer ISSUER API CLIENT PROJECT
```

Initialization refuses to overwrite an existing archive. Each successful observation reads the entire stream through a fresh challenge, verifies the prior prefix and atomically replaces `audit-observer-PROJECT.jsonl` in the witness vault. A failed scan leaves the previous verified file intact. Watch repeats after 60 seconds. Monitor the age of retained evidence independently of the observer process. Stop watch with Ctrl+C. Reader grants last 30 days in this lab. Use `witness-revoke PROJECT READER` to end access. Existing customer copies stay verifiable.

## Verify without Envarin

Copy only the completed JSONL archive to a trusted verifier. Protect this operational metadata. Never distribute the vault. Use the expected witness pin from enrollment. The example allows 300 seconds since the latest observation. Adjust for the customer's maximum permitted gap.

```sh
./scripts/agent.sh audit-verify PROJECT CURRENT.jsonl WITNESS_PIN 300
./scripts/agent.sh audit-verify PROJECT CURRENT.jsonl WITNESS_PIN 300 PREVIOUS.jsonl OTHER_PIN
```

The optional second file can be a previous full archive or its signed first line. Retain a copy after each successful observation on a second system. To compare observers, use the newer archive first and the other observer's independently pinned checkpoint second. The first stream must contain the entire prefix committed by the second. A shorter first stream fails even when both signatures are valid. Check both observers' freshness separately. Each result includes the observation time, age in seconds, head and receipt fingerprint when verification succeeds.

| Exit | Result | Operator response |
|---|---|---|
| 0 | verified | Record the witnessed height and retain the signed receipt. |
| 1 | unavailable | Restore access to the archive and check monitoring. |
| 2 | integrity-failure | Preserve both copies and investigate scope, pin, signatures, gaps or forks. |
| 3 | overdue | Investigate the unwitnessed interval since the last successful observation. |

Only the verifier uses these four states. The witness process returns 0 for successful initialization or observation, 1 for unavailable service or storage and 2 for rejected evidence or vault operations.

## Require an independent view before validation

For a new validation or CI Agent, append the following options to its normal `init` command. Supply a customer-controlled read-only copy of the witness archive, its verified public pin and the maximum age in seconds.

```text
--witness /trusted/audit/current.jsonl WITNESS_PIN 300
```

The Agent stores the requirement in its signed local checkpoint. Each subsequent job must match the witnessed set revision and encrypted packet digest. Offline catch-up checks intermediate revisions too. The witness archive must extend the last accepted audit head. Missing, stale, rolled-back or conflicting evidence stops processing before opening the projected inputs or refreshing grants. A new revision may need to wait for the next scan. Keep the witness and Agent clocks synchronized. This gate does not recall previously issued CI grants, deployment releases or still-valid reports.

## Verify an owner evidence package

The Flutter owner dashboard exports the complete reviewed project stream. For an offline audit, obtain the expected project UUID and owner device pin through a separate trusted channel. Confirm the witness pin directly with the witness operator when independent evidence is expected. Build the Agent and device as described above. No login, vault or server connection is required to run either verification command.

```sh
./scripts/agent.sh audit-package PROJECT snapshot.jsonl OWNER_PIN WITNESS_PIN
./scripts/agent.sh audit-package PROJECT owner-only.jsonl OWNER_PIN
```

The first form requires an embedded witness receipt. The second accepts only owner-only packages. Check the returned head, export time, witnessed event count and observation time against the expected coverage and an independently retained checkpoint. Exit code 0 means the supplied snapshot verified. An older valid package can still be replayed. A missing file returns 1 and invalid evidence returns 2.

The first JSONL line contains a canonical `envarin.poc/audit-package-v1` manifest with project, head, export time in Unix seconds, SHA-256 of the exact remaining bytes and the optional witness receipt. The owner device signs the format, manifest and public keys with Ed25519 and ML-DSA-65. Remaining lines are the replayable frames, each terminated by LF. The verifier checks the expected owner pin, both signatures, exact stream digest, retention decisions, project head and any independently pinned receipt including its pulse and prefix. The owner's signature alone gives zero independent coverage. The offline result describes a historical snapshot and makes no freshness decision.

Keep packages under restricted access. They are signed, readable metadata and may preserve information later expired by the service. They exclude configuration payloads and the service's current reader directory. Keep the original Agent archive separately for witness continuity and retention workflows. The connected prototype reads up to 200,000 events and limits each file to 64 MiB including the header.

## Observe continuous recovery

V25 records permanent project events for coverage, consumption, schedule changes, requests, votes and exercises. The witness receives identifiers and commitments. It receives no recovery shares, ballots, card or configuration. The recovery actor field is the SHA-256 digest of the PostgreSQL JSONB array containing project UUID twice, the lowercase payload digest and two nulls. The payload for coverage is the PostgreSQL JSONB text of the capsule. For an exercise it is the UTF-8 string formed by joining `envarin.poc/exercise-evidence-v1`, project UUID, nonce, successor pin, expiry, Ed25519 signature and ML-DSA-65 signature with vertical bars. Both signatures use their original base64 encoding.

The Agent reconstructs `recovery.covered` and `recovery.exercised` from the signed archive during scans and offline verification. A new revision clears both flags and a new coverage record clears the exercise flag. A completion must match the preceding exercise request for this coverage. The most recent completed nonce remains available as `last_exercise`. A request ID in a historical archive does not establish that the request remains live. Check deadlines and eligibility online. A new witness should start from a trusted owner head.

## Evidence and boundaries

The service assigns contiguous positions under a project lock in the administration transaction. The first predecessor is `initial`. The [Rust verifier](../crypto/core/src/scenario/audit.rs) rebuilds each SHA-256 link over UTF-8 bytes of `envarin.poc/audit-v1` and fourteen ordered ASCII fields separated by vertical bars. Empty fields and embedded separators are rejected. The fields are project, position, previous link, microsecond timestamp, project-specific actor commitment, action, resource, environment, set, revision, revision parent, revision receipt, source commitment and challenge UUID. Absent IDs and digests use a dash. Unversioned actions use zero. Revision links must also form a contiguous chain in each set. The source commitment covers selected immutable evidence, including the approval threshold and internal minimum on policy events.

The owner-supplied starting head pins a prefix. Every scan requires a new random challenge at the final position and a matching full history. The witness signs the checkpoint with Ed25519 and ML-DSA-65. The signed statement includes the project, assignment commitment, head, local observation time, challenge and prior receipt fingerprint. A fresh challenge catches replay of a cached response. A malicious service can still hide unwitnessed operations or maintain separate views until independent observers compare evidence. Signatures attest to the witness observation. They cannot establish the truth of every reported action.

The prototype covers project administration events, including configuration revisions, governance, sharing, exports, releases, Agent and CI events. It excludes organization-only activity and the separate synthetic delivery-slot log. No customer plaintext or encrypted configuration packets are sent to the witness. The metadata can still be sensitive. This version scans the full stream, with a 64 MiB archive limit. The [retention extension](audit-retention.md) covers single-environment administration rows. Signing key rotation remains open. Protect external copies against rollback. Restoring every independent copy to an older state defeats local detection.

### Supplier deployment reports

V26 binds a grant-linked export to its grant ID, reporting device and export timestamp in the export evidence hash. Adding a confirmation leaves that frame unchanged. Legacy and owner receipts retain their original encoding.

After explicit confirmation the recipient device signs a JSON array with the existing protocol version, `deployment-confirmation`, project ID, set ID, environment ID, decimal revision string, invitation ID, grant ID, receipt ID, export format and verified access code. The API checks both signatures and the current grant. A separate `deployment-confirmed` event commits to the receipt, grant, device, signature and confirmation time in the same project and environment. The statement records an operator report. Verify signed workload evidence separately.
