# Run a customer-operated Envarin Agent

This proof of concept lets a customer validate one configuration set and environment on a machine they operate. A second mode also keeps one CI runner authorized. Use synthetic data with matching client and server checkouts. Manual CI grants remain available without an Agent.

## Choose a trust boundary

The Agent **can decrypt effective names, values, secrets and applicable rules**. Treat its host, operators and device key as trusted for that environment. Keep it separate from build workers and use a separate vault and Keycloak client for each instance. The owner device retains its private keys, edit rights and approval duties. CI receives the repository schema and an aggregate readiness bit. It cannot read administrative constraints, deployment secrets or the Agent's candidate assessment through this interface.

| Mode | Work performed |
|---|---|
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

Enrollment creates a governed revision. Complete any [required votes and publication](change-control.md). Use `agents SET` to confirm the binding ID, owner pin, mode and expiry. Send the binding ID and independently verified owner pin to the customer operator. Each binding lasts 30 days from preparation in this experiment.

## Check once or poll

Use a trusted Keycloak realm issuer and API origin. The lab permits loopback HTTP. Enter the Agent device password and then the Agent's client secret at the hidden prompts or on two separate lines via private stdin. Keep both out of arguments and logs.

```sh
./scripts/agent.sh once .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN validate
./scripts/agent.sh watch .poc/agent runner ISSUER API CLIENT SET ENV BINDING OWNER_PIN refresh
```

Either execution style works with either mode. The local mode must match the enrollment. The Dart executable authenticates on each poll, invokes the Rust device process and checks the returned receipt. No inbound port or remote command execution is needed. Watch polls every 30 seconds, backing off up to five minutes after errors. Stop it with Ctrl+C. It keeps both supplied credentials in process memory.

One-shot exit 0 means the **installed** schema passed. Exit 2 means blocked or unconfigured, 1 means unavailable and 64 indicates invalid arguments. Standard output reports only the installed status, revision and operation. An operation of `preview` means a proposed contract was processed. Its assessment is visible only to the owner. Each poll handles at most one candidate for the current grant. A renewal takes priority.

## Review and release

- `agent-status SET ENV` checks signed reports locally. A missing, stale or failed report from any enrolled instance blocks a new `publish`. The owner also runs the existing local deployment checks. Install a schema before relying on this gate. An unconfigured Agent cannot authorize release.
- `ci-grants SET` identifies the binding responsible for each automatic grant. After a published edit, including an automatic reference update, wait for the next poll before retrying [CI submission](ci-v1.md). For unchanged revisions the Agent renews after six days. Reports and CI grants are valid for at most seven days, capped by the delegation expiry.
- `ci-review SET SUBMISSION RECEIPT` shows the owner's local preview immediately. After a delegated build is processed, it also shows `independent`. The owner verifies the Agent signature, submission receipt and equality of the two encrypted contracts before displaying that result. A missing preview is pending or unavailable. The preview is advisory and never casts a vote. Check discrepancies with the owner, particularly new defaults for names that were absent from the projection. Only the owner sees all excluded declarations.
- To stop delegation, publish `agent-remove SET REV BINDING`. This advances the set and invalidates the old job and automatic grant. Direct manual replacement and revocation of a live delegated grant are disabled. Disable the service client as well if necessary. After expiry, remove the binding or remove and re-enroll it before publishing a release. Removal cannot erase data already received.

## Protocol and limits

The [Rust engine](../crypto/core/src/scenario/project/configuration/agent.rs) uses signed encrypted configuration packets. Each input digest enters the owner's signed batch under `agent/BINDING`. The server installs jobs atomically with the governed revisions. The Agent verifies the owner signature, local pin, assignment, mode and lifetime before decrypting. Its input contains the resolved environment, selected schema layers and explicit absence for applicable declared rules. Other environment overrides, set titles, reference definitions and unrelated unset declarations are omitted.

| Packet | Signed context in order | Recipient and content |
|---|---|---|
| `agent-input` | Project, set, revision, environment, owner pin, CI pin/client/subject or three dashes, binding, revision digest, Agent pin/client/subject, mode, expiry | Agent receives scoped inputs and rules |
| `agent-result` | Binding, revision digest, input digest, CI grant digest or dash, Unix time | Owner receives the assessment |
| `agent-candidate` | CI grant digest, submission ID, owner submission digest | Agent receives the runner's contract |
| `agent-preview` | Input digest, owner submission digest, candidate digest | Owner receives assessment and contract fingerprint inside encryption |

A delegated [CI grant](ci-v1.md) carries the owner-signed input ciphertext as evidence of authority. The runner verifies the owner and Agent signatures, recipient, environment, revision, expiry and scope. Manual grants keep their original wire format. Use matching binaries for delegated sets.

The service sees routing metadata, public keys, packet lengths, timestamps and build IDs. This prototype relies on the service for the current head, approval state, delivery, revocation and grant freshness. A malicious service could withhold reports or replay a still-valid signed input, including a proposed input before approval. There is no independent log witness or host attestation. These checks cover configuration readiness at publication time. They do not measure a running deployment, recall existing releases or validate build provenance.
