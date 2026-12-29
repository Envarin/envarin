# Independent rollout governance

This experimental profile lets a customer authorize one exact wave at a time, independently of the Envarin operator. It works with the [fleet CLI](fleet.md), server migration V18 and [customer verifier](../integrations/protection/ROLLOUT.md). Use synthetic deployments. Upgrade the recovery tools and start a fresh backup chain.

A rollout without a policy still releases automatically. For a governed rollout, configure **both** the signed plan and the verifier. The coordinator holds all owner-signed stages. A compromised coordinator could disclose them out of order. An independently administered verifier checks locally pinned policy, controller signature, administrator quorum and stage membership before accepting a new measurement.

## Establish local trust

Run [governance.py](../integrations/protection/governance.py) from the protection directory with the verifier Python dependencies on a POSIX host. This is a file-based controller. It does not take a bearer token, contact the API or install images. Keep a single durable controller state directory per authority with mode 0700, protected against deletion and rollback. Use a private workspace, synchronized clocks and authenticated file transfers. The examples below use short filenames in each custodian's workspace.

Generate one controller key and one key per administrator, each on its custodian's own machine. Each command creates an unencrypted mode-0600 PEM file and prints only its Ed25519 public key as base64 DER SubjectPublicKeyInfo. Keep the private files separate. Authenticate each public key and its holder independently.

```sh
python3 governance.py keygen controller.pem
python3 governance.py keygen alice.pem
python3 governance.py keygen bob.pem
```

Assemble the public policy in this exact order. Replace all placeholders. Use canonical UUIDs for project, environment and people. Use the trusted environment owner device fingerprint for OWNER_PIN. The example requires both people.

```json
[
  "envarin.fleet/policy-v1", "PROJECT", "ENV", "OWNER_PIN",
  "CONTROLLER_PUBLIC", "2",
  "ALICE_PERSON_UUID", "ALICE_PUBLIC",
  "BOB_PERSON_UUID", "BOB_PUBLIC"
]
```

Provide the same policy.json independently to the owner, controller, reviewers and verifier operators. The roster accepts 1–16 distinct person IDs and distinct keys. A controller key cannot also vote. The customer is responsible for one enrollment per human across all organizational relationships. These are customer-managed signing identities. The controller does not consult Keycloak for revocations. Cancel and replace a plan if the roster or a key changes. The owner plan and individual stages retain Ed25519 plus ML-DSA-65 signatures. The additional controller, administrator and verifier signatures use Ed25519 only.

## Approve a wave

After preparing the fleet group and baseline, run the following in the owner CLI. The example releases one canary, then at most two devices per batch, with a two-minute observation period and a fifteen-minute timeout.

```text
fleet-rollout SET ENV GROUP BASELINE 1 2 120 900 START_EPOCH RETIRE_EPOCH policy.json
fleet-request SET ENV ROLLOUT request.json
```

Use the returned rollout ID. Keep the original request for later health checks. Each request contains the owner-signed plan and ordered device fields, without future stage signatures. Treat it as sensitive inventory. Prepare a proposal after the start time on the controller. The observations directory can be empty for the canary.

```sh
python3 governance.py propose policy.json request.json observations proposal.json
```

Each reviewer should compare the exact proposal with the intended change, including environment, rollout, head, range, device order, image digests, validity and prior observations. Compare the head against independently retained history. Each reviewer signs the same proposal separately.

```sh
python3 governance.py approve policy.json proposal.json ALICE_PERSON_UUID alice.pem alice.vote
python3 governance.py approve policy.json proposal.json BOB_PERSON_UUID bob.pem bob.vote
```

Return the votes to the controller. Release revalidates the signed inventory, soak, observation freshness, votes, checkpoint and controller key under a local lock. It persists the signed permit before handing it out. Use a new output path on every invocation.

```sh
python3 governance.py release policy.json proposal.json controller.pem state permit.json alice.vote bob.vote
python3 governance.py verify policy.json request.json permit.json
```

Send the public permit to the owner and verifier operator. The owner submits it to the API and checks the released range before exporting the corresponding stages.

```text
fleet-authorize SET ENV ROLLOUT permit.json
fleet-health SET ENV
fleet-export SET ENV ROLLOUT TARGET stage.json
```

Follow the [mTLS preflight and installation steps](../integrations/protection/ROLLOUT.md). For each staged verifier, keep the separate owner pin and exact approved baseline ID. Set `baseline` to the absolute stage path. Add absolute paths `governance` for the locally provisioned policy file and `authorization` for this permit to the serving profile. Protect this profile and the state directory from the coordinator. Omitting both fields selects legacy behavior. Never let an API response choose these paths or trust anchors.

The permit covers a half-open range of zero-based device positions. Its validity is capped at five minutes from proposal creation, the plan retirement time and the earliest included proof timeout. Budget for review, transport, restart and **first successful new boot** inside this window. A promoted verifier can restart using its durable marker and original permit after expiry. A pause or cancel cannot recall a signed file. Halt local installation immediately during an incident.

After each successful new-image attestation the verifier atomically publishes `STAGE_UUID.health` in its private state directory. Transfer just these signed files for **all** earlier positions to the controller's observations directory. Each binds the plan and stage fingerprints to the first promotion and latest successful proof times. A later observation must cover the soak interval. These are point-in-time boot checks. They do not establish continuous uptime or application readiness. Repeat from fleet-request with fresh filenames for every wave.

## Signed health snapshots

A reader supplies a fresh unpredictable UUID challenge and accepts it only once. The controller can answer even when an observation is missing or stale, including after the last wave. Use a retained request for this plan. Keep the state directory private.

```sh
python3 governance.py snapshot policy.json request.json state observations CHALLENGE controller.pem health.json
python3 governance.py inspect policy.json request.json CHALLENGE health.json
```

The reader verifies the controller signature, challenge, plan, last authorized permit and individual observation signatures. Responses expire in 60 seconds. Each row gives the target UUID, observed, soaking, stale, missing or unreleased status, and last observation time if known. This is the controller's authorization and evidence view. Compare with fleet-health for actual coordinator acceptance, suspensions, pauses and completion.

## Retries and recovery

- A stale head, missing proof, invalid quorum or expired permit cannot advance a governed wave. Check fleet-health before retrying. Repeating the identical release while valid returns the checkpointed permit. The API rejects double consumption.
- If the API has yet to accept a permit, wait for expiry before issuing a new one for that range. Fetch a fresh request and collect new votes. If the API already released a device but activation timed out, pause and reconcile it locally. A replacement plan or fresh enrollment may be necessary.
- Protect the controller checkpoint and verifier markers independently of Envarin backups. The controller refuses to start partway through a rollout without a checkpoint. File locking protects a single state directory. Cloned, deleted or rolled-back state, compromised custodians, clock manipulation and withheld evidence remain operational risks. Reconcile against witnessed records before restoring service.
- Authorization uses compact JSON arrays, standard padded base64 and SHA-256 commitments. Controller signatures bind the exact signed report and ordered approval list. The report binds the policy, owner plan, current head, previous and next cumulative counts, issuance, expiry and ordered observations. Separate domains distinguish votes, releases, observations and read-only snapshots. The server stores consumed permits in witnessed wave events.
