# Run a customer-operated Envarin Agent

This proof of concept lets a customer validate one configuration set and environment on a machine they operate. Other modes renew CI authorization, rotate provider credentials or redistribute explicitly delegated shares. Use synthetic data with matching client and server checkouts. Manual CI grants remain available without an Agent.

## Choose a trust boundary

In validation and CI refresh modes the Agent **can decrypt effective names, values, secrets and applicable rules**. Treat its host, operators and device key as trusted for that environment. Keep it separate from build workers and use a separate vault and Keycloak client for each instance. The owner device retains its private keys, edit rights and approval duties. CI receives the repository schema and an aggregate readiness bit. It cannot read administrative constraints, deployment secrets or the Agent's candidate assessment through this interface.

| Mode | Work performed |
|---|---|
| `redistribute` | [Deliver updates to existing recipients](#unattended-grant-redistribution) under signed owner mandates. |
| `rotate` | [Rotate a provider-managed secret](agent-rotation.md) with an opaque entry handle and a local policy. This mode receives no configuration rows. |
| `validate` | Validate each published revision and seal a signed result to the owner. |
| `refresh` | Also renew the named CI runner's grant and independently preview submitted contracts for the owner. |

## Build and enroll

Run from the client checkout with Rust and Dart. Create a dedicated service account with the API audience and `envarin.agent` scope. Use a distinct client, subject and key for the [CI runner](ci-v1.md). Keep the vault root password offline.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
(cd apps/agent && dart pub get --enforce-lockfile)
dart compile exe apps/cli/bin/envarin.dart -o target/release/envarin-cli
dart compile exe apps/agent/bin/envarin_agent.dart -o target/release/envarin-agent
mkdir -p .poc
./scripts/identity.sh init member .poc/agent
./scripts/identity.sh add member .poc/agent runner
./scripts/workload.sh key .poc/agent runner .poc/agent.public
```

Transfer just the public file and verify its pin independently. In the connected owner CLI choose **one** enrollment command. Supply UUIDs for SET, ENV and each service account SUBJECT. Use the current set revision for REV.

```text
agent-add SET REV ENV CLIENT SUBJECT AGENT_PIN .poc/agent.public
agent-add SET REV ENV CLIENT SUBJECT AGENT_PIN .poc/agent.public CI_CLIENT CI_SUBJECT CI_PIN .poc/ci.public
```

Enrollment creates a governed revision. Complete any [required votes and publication](change-control.md). Use `agents SET` to confirm the binding ID, owner pin, mode and expiry. Send the binding ID, owner pin, current revision and `anchor` to the customer operator over an independent channel. The anchor is the digest of the signed encrypted set revision. Each binding lasts 30 days from preparation in this experiment.

## Initialize local trust once

The operator starts with a known published revision. Confirm the latest revision and digest with the owner, especially when restoring a deployment. Run this command offline on the customer host. It requires the device password only.

```sh
./scripts/agent.sh init .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN refresh REV ANCHOR 2 1 OWNER_ORG
```

Replace `refresh` with `validate` for validation-only enrollment. The last three arguments above require two distinct approvals, including one through the pinned owner organization UUID. Configure the owner policy before enrolling. For immediate or message-only changes use `0 0` in place of `2 1 OWNER_ORG` to follow the signed policy without an extra local minimum. The organization UUID is optional when the internal minimum is zero. The minimum applies to changes scoped to this environment or all environments. Every signed rule on a batch is checked, including other affected environments.

The first accepted job must match REV and ANCHOR. Initialization refuses to replace an existing checkpoint. Keep the same device, issuer, API, client, mode, owner pin and binding for subsequent runs. A missing, corrupt or mismatched checkpoint stops processing. If the checkpoint is lost or the policy needs to change, remove the old binding, enroll a fresh one and initialize from an independently confirmed revision. Never bootstrap from an unverified work response.

To require an independent view of each revision, append `--witness ARCHIVE PIN MAX_AGE_SECONDS` at initialization. Follow the [witness setup](audit-v1.md) and supply a trusted, read-only archive path and separately verified witness pin. The requirement persists across restarts.

For protected projects, choose `--recovery-witness ARCHIVE PIN MAX_AGE_SECONDS` at initialization. This also requires a witnessed coverage event after the latest configuration revision across the project. Consumption during live recovery stops the check until the owner reactivates coverage. This check is applied when verifying a job, including history catch-up. A later publication can make a previously fresh archive stale. Allow the independent witness to catch up before retrying. The Agent never holds the customer card or acts as a custodian.

## Check once or poll

Use a trusted Keycloak realm issuer and API origin. The lab permits loopback HTTP. Enter the Agent device password and then the Agent's client secret at the hidden prompts or on two separate lines via private stdin. Keep both out of arguments and logs.

```sh
./scripts/agent.sh once .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN validate
./scripts/agent.sh watch .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN refresh
```

Use once or watch with validation, CI refresh or redistribution. The local mode must match the enrollment. The Dart executable authenticates on each poll, invokes the Rust device process and checks the returned receipt. No inbound port or remote command execution is needed. Watch polls every 30 seconds, backing off up to five minutes after errors. Stop it with Ctrl+C. It keeps both supplied credentials in process memory.

One-shot exit 0 means the **installed** schema passed. Exit 2 means blocked or unconfigured, 1 means unavailable and 64 indicates invalid arguments. Standard output reports only the installed status, revision and operation. An operation of `preview` means a proposed contract was processed. Its assessment is visible only to the owner. Each poll handles at most one candidate for the current grant. A renewal takes priority.

## Review and release

- `agent-status SET ENV` checks signed reports locally. A missing, stale or failed report from any enrolled instance blocks a new `publish`. The owner also runs the existing local deployment checks. Install a schema before relying on this gate. An unconfigured Agent cannot authorize release.
- `ci-grants SET` identifies the binding responsible for each automatic grant. After a published edit, including an automatic reference update, wait for the next poll before retrying [CI submission](ci-v1.md). For unchanged revisions the Agent renews after six days. Reports and CI grants are valid for at most seven days, capped by the delegation expiry.
- `ci-review SET SUBMISSION RECEIPT` shows the owner's local preview immediately. After a delegated build is processed, it also shows `independent`. The owner verifies the Agent signature, submission receipt and equality of the two encrypted contracts before displaying that result. A missing preview is pending or unavailable. The preview is advisory and never casts a vote. Check discrepancies with the owner, particularly new defaults for names that were absent from the projection. Only the owner sees all excluded declarations.
- To stop delegation, publish `agent-remove SET REV BINDING`. This advances the set and invalidates the old job and automatic grant. Direct manual replacement and revocation of a live delegated grant are disabled. Disable the service client as well if necessary. After expiry, remove the binding or remove and re-enroll it before publishing a release. Removal cannot erase data already received.

## Unattended grant redistribution

A dedicated customer host can deliver changes while the owner is offline. **Trust this Agent with the set title, all effective entries including secrets, and applicable defaults in one environment.** It also sees the distribution rules for its delegated shares. Its service login alone cannot issue grants. Keep the device key separate from recipients, CI and other Agents. The owner retains the power to add recipients, increase permissions and release withheld entries.

1. Build the Agent and verify its public key as above. In the owner CLI run the following command and complete any required approvals.

   ```text
   agent-redistribute SET REV ENV CLIENT SUBJECT AGENT_PIN .poc/agent.public
   agents SET
   ```

2. Independently confirm the binding, owner pin, **published** revision and digest. Set the local approval floor to match your needs. The example follows signed policy without a higher local minimum.

   ```sh
   ./scripts/agent.sh init .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN redistribute REV ANCHOR 0 0
   ./scripts/agent.sh watch .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN redistribute
   ```

3. After provisioning and verifying the recipient, choose **Delegate updates** in the sharing dialog or use the following owner command. Replace REV with the current published revision. Each explicit share authorizes the **entire current projection** within the chosen rights.

   ```text
   share SET REV INVITE CODE config.read,secret.read agent:BINDING
   ```

4. Publish an edit. Check `grants SET` for the revision, binding, pending flag and policy status. By default a changed timeout and an existing password rotation follow automatically. A new secret stays hidden until the owner reviews it and shares again. A new policy version pauses older mandates for the environment. Confirm the new rules and explicitly share again with the desired binding. Use an ordinary share to return to owner delivery.

Each poll processes stale delegated grants independently. Output contains the revision and aggregate counts. Exit 2 indicates failures or withheld entries **on that pass**. An idle poll returns zero even if a previously delivered share still needs review. Watch polls again after partial failure. Checkpoint and authentication failures return 1 in once mode. Withdrawal via `unshare SET INVITE` stops that recipient. Publishing `agent-remove SET REV BINDING` stops future deliveries for the binding. Expiry also ends renewal authority. Neither operation erases previous disclosures.

Redistribution performs no CI refresh or independent validation and does not count as a deployment readiness report. Export projections require the owner's signed readiness result. Use a separate validation binding for independent checks. See [the distribution protocol](configuration-v1.md#delegated-delivery) for replay handling and trust limits.

## Signed check-ins

The [connected workspace](../apps/flutter/README.md#manage-customer-operated-agents) can enroll and remove bindings under the same change policy as the CLI. Upgrade the server through V20 and rebuild the Agent to see check-ins.

After verifying the live assignment and its governance evidence, the Agent signs a fresh check-in even on an idle poll. Historical catch-up and individual delivery retries do not generate check-ins. The Agent posts to `/v1/agents/sets/{set}/{binding}/heartbeat`. The server requires the active workload, the assigned signing key and the current job context. It accepts a timestamp up to 120 seconds old or 60 seconds ahead and retains the latest check-in per binding. Replaying a packet cannot advance its signed time. A reporting error logs a warning and leaves the assigned work running.

The owner reads `GET /v1/agents/sets/{set}/environments/{env}/health`. Rust verifies the enrolled signing key, scope, revision digest, input receipt and signed time before display. The owner checks validation results separately. Eligibility, rotation stage and delivery counters are server observations. A check-in establishes that the Agent processed the assignment at the signed time. It cannot prove successful downstream delivery or continuous uptime. No configuration names or values appear in the check-in. The server sees binding identifiers and timing. After restoration, wait for a fresh observation.

## Protocol and limits

The [Rust engine](../crypto/core/src/scenario/project/configuration/agent.rs) uses signed encrypted configuration packets. Each input digest enters the owner's signed batch under `agent/BINDING`. The server installs jobs atomically with the governed revisions. The Agent verifies the owner signature, local pin, assignment, mode and lifetime before decrypting. Its input contains the resolved environment, selected schema layers and explicit absence for applicable declared rules. Other environment overrides, set titles, reference definitions and unrelated unset declarations are omitted.

| Packet | Signed context in order | Recipient and content |
|---|---|---|
| `agent-input` | Project, set, revision, environment, owner pin, CI pin/client/subject or three dashes, binding, revision digest, Agent pin/client/subject, mode, expiry | Agent receives scoped inputs and rules |
| `agent-heartbeat` | Project, set, revision, environment, binding, input digest, revision digest, Unix seconds | Owner receives an encrypted unit value |
| `agent-result` | Binding, revision digest, input digest, CI grant digest or dash, Unix time | Owner receives the assessment |
| `agent-candidate` | CI grant digest, submission ID, owner submission digest | Agent receives the runner's contract |
| `agent-preview` | Input digest, owner submission digest, candidate digest | Owner receives assessment and contract fingerprint inside encryption |

A delegated [CI grant](ci-v1.md) carries the owner-signed input ciphertext as evidence of authority. The runner verifies the owner and Agent signatures, recipient, environment, revision, expiry and scope. Manual grants keep their original wire format. Use matching binaries for delegated sets.

## Independent governance and replay checks

The [native verifier](../crypto/core/src/scenario/project/configuration/agent/trust.rs) runs before the Agent opens any projected inputs or issues CI grants. Both Ed25519 and ML-DSA-65 signatures must verify.

1. Reconstruct the signed `batch-v2` manifest using the project, target set, change source, scope, ordered parent map and ordered update map. Match both the current encrypted revision and this binding's exact input packet to their signed digests.
2. Verify the owner's `agent-policy` signature on the batch digest, change ID, policy stamp, note commitment, owner organization and fingerprint of the ordered rules and roster. Immediate publication has empty rules and a dash commitment. A commit requires the owner vault to seal a nonblank message. The Agent receives its commitment.
3. For each approval verify the reviewer key pin and both signatures over the assigned note receipt and the literal decision `approve`. The owner vault certifies each roster entry after checking the enrolled invitation, provisioning and reviewer mandate. It binds the invitation to an environment, issuer/subject fingerprint, organization, signing pin and exact encrypted note receipt. Count each person and signing key once per environment. Check total and internal minima separately. An approval policy also requires the owner's distinct `agent-release` signature on the batch digest, change ID, stamp and commitment when running `publish-change`.
4. Check the local revision chain. An older revision, a different decision at the same revision, a mismatched parent or missing intermediate evidence stops authorization. For gaps the Agent verifies intermediate jobs in order without opening their values or producing side effects for those revisions. Each poll can advance through 32 intermediate jobs. Continue polling for longer gaps.
5. The native vault exclusively locks the directory and writes a device-signed, owner-only checkpoint before returning work to Dart. It uses a synced temporary file and atomic replacement. A crash before delivery can resend the same sealed result within the renewal window. Observing that result on the next fetch confirms it. Hiding an acknowledged result or replaying an older one fails. The Agent tracks up to 2,048 candidate receipts per grant. A retry of the most recent pending preview returns the original ciphertext.

### Remaining trust assumptions

The service sees governance and routing metadata, public keys, packet lengths, timestamps and build IDs. The owner device attests to the policy and eligible reviewers supplied during change preparation. An operator who needs an independent minimum should pin it locally. A zero minimum cannot detect a weaker policy presented to the owner before signing. Membership changes, omitted rejections and the latest head or revocation still depend on timely service delivery. The Agent verifies authorization to publish. It cannot prove a database commit or discover a withheld newer head.

Protect the customer host, clock and vault directory. A local administrator who restores an older valid vault snapshot can also roll back its checkpoint. Use a separately retained [witness archive](audit-v1.md) to detect a rollback relative to that external copy. Hardware monotonic storage is outside this experiment. Previously issued releases and build provenance require separate controls.
