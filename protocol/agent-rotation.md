# Unattended provider rotation

Use this proof of concept with synthetic credentials and the matching server. Choose a provider that can keep two generations active, retry a request by cycle ID and report the state of both generations. The customer runs the Agent and controls which provider and deployment adapters it can invoke.

See the [PostgreSQL, Vault and Kubernetes walkthrough](../integrations/rotation/README.md) for a concrete setup and the `reconcile` and `recover` commands. Use [signed rotation attestations](../integrations/github-actions/README.md) to gate a deployment without exposing Agent credentials to CI.

## Choose the credential model

* **Provider-managed credentials** use a stable handle in Envarin. The deployment system resolves that handle to a selected provider generation and installs the credential. The Agent works with version IDs. Neither the provider's admin credential nor any workload value belongs in the policy.
* For **values stored directly in Envarin**, use the [owner coordinator](secret-rotation.md). It updates the encrypted configuration, resolves linked sets, obtains per-change approvals and verifies signed workload reports. The rotation Agent has no permission to edit those revisions.

Use a dedicated set for provider handles. A regular export contains the literal handle. The standard release route requires validation results that a rotation assignment cannot issue. Keep ordinary releases and references out of this set. Every consumer of this credential must appear in the managed rollout inventory. The Agent cannot discover an omitted consumer. In this mode the enrollment authorizes subsequent cycles in advance. Use the owner workflow when every credential change needs a separate vote.

## Authorize a single entry

1. Build the [Agent and dedicated device](agent-v1.md#build-and-enroll). Use one private directory, service principal, pinned Agent key and provider binding per assignment. Set the environment's change policy before enrollment.
2. Provision the credential and choose an opaque provider binding UUID. In the owner CLI use `entry SET REV secret ENV`. Enter a name and the literal value `envarin-provider:PROVIDER_UUID` at the private prompts. Use `view SET ENV` to obtain the 32-character entry ID. Base, inherited and imported values are ineligible.
3. Review the policy with the deployment operator. Keep identical copies on the owner and Agent hosts. The signature commits to the parsed JSON including key order, timing, executable paths, arguments, emergency flag and instance list. Only locally installed commands run. Protect the files, executables and token directories against modification by other users. Use absolute paths valid on the Agent.

```json
{
  "project": "PROJECT_UUID",
  "set": "SET_UUID",
  "environment": "ENV_UUID",
  "entry": "ENTRY_ID",
  "binding": "PROVIDER_UUID",
  "max_age_seconds": 1209600,
  "renew_before_seconds": 86400,
  "grace_seconds": 3600,
  "emergency": true,
  "instances": ["INSTANCE_UUID_1", "INSTANCE_UUID_2"],
  "provider": ["/usr/bin/python3", "/opt/envarin/https_provider.py", "https://keys.example.invalid/rotate", "PROVIDER_UUID", "provider", "/run/keys/provider.token"],
  "rollout": ["/usr/bin/python3", "/opt/envarin/https_provider.py", "https://deploy.example.invalid/rotate", "PROVIDER_UUID", "rollout", "/run/keys/rollout.token"]
}
```

4. In the connected owner CLI, run the following command and follow the configured approval process. Use `agents SET` after publication to get the trusted revision, anchor, assignment ID and expiry. Verify the owner pin and anchor independently on the Agent host.

```text
agent-rotate SET REV ENV CLIENT SUBJECT AGENT_PIN PUBLIC_FILE POLICY_FILE
agents SET
```

5. Initialize once. This example requires one approval. Match the approval floor and optional witness parameters to the [trust policy](agent-v1.md). Use the assignment ID for `JOB`, which is separate from the provider binding.

```sh
./scripts/agent.sh init DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate REV ANCHOR 1 0
./scripts/agent.sh once DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE
./scripts/agent.sh watch DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE
```

Supply the device password on private stdin. After initialization also supply the Keycloak service secret on the second line. Run one supervised watcher per assignment. The watcher polls at most 30 seconds apart under normal conditions. It wakes earlier for a pending deadline or retry. A supervisor must supply credentials again after process restart. No owner password is required.

## Operate and recover

* The earlier of provider expiry and activation plus maximum age sets the deadline. The renewal window advances the start. Grace changes the overdue classification only. The Agent refreshes provider timing at least every five minutes while polling successfully. Enrollment expires after 30 days. Monitor `agents SET` and arrange renewal before expiry, even for long-lived credentials.
* Use `./scripts/agent.sh emergency DIR LABEL ISSUER API CLIENT SET ENV JOB OWNER_PIN rotate POLICY_FILE INCIDENT_UUID` on the customer host. This requires local Agent credentials and an owner-approved emergency flag. Use the same UUID for retries. Each assignment remembers up to 256 distinct incidents and rejects additional ones. An urgent request accelerates an existing cycle. It preserves rollout and revocation checks. For immediate containment when deployments are unhealthy, use the provider's incident procedure.
* `once` returns 0 for successful or waiting work, 2 for a pending retry and 1 for unavailable authorization, transport or checkpoint state. The signed, encrypted journal persists the current stage, incident IDs, versions, due time, failures and next attempt. Adapter errors back off from five seconds to 15 minutes. Monitor repeated failures. Service outages use the watcher's separate reconnect delay.
* The Agent checks the current job and receipt before each adapter invocation. It saves intent before creating or retiring credentials. A local exclusive lock and the server's receipt and sequence checks serialize updates. Keep the private vault, including `rotation-JOB.head`, together. The server may be one step ahead after a lost acknowledgment. A conflicting head stops work. If both copies are rolled back together, the local comparison alone cannot establish freshness. Reconcile the independent audit witness, active provider pair and all replicas before restarting after restoration.
* Publish `agent-remove SET REV JOB` to stop future checks. Suspend the service principal and revoke the adapter tokens separately for a compromised host. An operation already accepted by the provider may finish. Resolve any overlap before re-enrollment or changing policy. The Agent cannot undo an external operation or cancel an in-flight call.

## Connected owner requests

A matching Agent publishes an encrypted summary at the end of each successful poll, including polls that record a retry. The owner sees timing, adoption phase, instance count, failures and the latest request outcome. The summary omits names, provider version IDs, credential values and adapter configuration. Flutter resolves the name from the owner’s local copy of the encrypted set. An unavailable reporting endpoint leaves local scheduling operational.

Enable `ENVARIN_ROTATION_CONTROL=1` in the operator’s environment for `once` or `watch` to process owner requests. The default is monitoring only. No request can change the adapter commands, instances or policy. An early start requires the same permission and consumes the same incident budget on execution as an emergency. It must precede both automatic renewal and assignment expiry. Keep control enabled for the scheduled start. The regular policy continues independently. An earlier automatic or immediate rotation supersedes the one-time schedule.

The Agent signs `rotation-report` for the pinned owner. The owner verifies that report against the current assignment and signs `rotation-request` for the Agent. Both use the existing sealed packet format with ordered context fields for project, set, revision, environment, assignment, input digest, revision digest, journal receipt, issue time and request UUID (or `-` before the first acknowledgement). These routing fields are visible to the server. The operation and optional UTC start time are encrypted. The service accepts one outstanding request at a time. Reports older than five minutes disable controls. Requests expire five minutes after signing and become unusable when the bound journal advances.

The Agent records acceptance in the encrypted journal before calling an adapter. Acceptance alone cannot prove completion. A lost response or interruption can leave an accepted request without a final result. Compare the signed request ID, phase and provider state before taking further action. Reconciliation only observes the external systems. Scheduled work and retries can still run when due. Recovery inspects the active pair and resumes the same cycle. A reported conflict blocks further remote starts and recovery for that cycle and phase until a new check resolves it. For an incident requiring immediate containment, follow the provider’s incident procedure.

## Adapter contract

Each invocation receives one JSON object on stdin and returns one on stdout. Commands run without a shell or inherited environment, with a 30-second timeout and a 64 KiB output limit. Responses must echo all request fields except the optional echo of `metadata_only`. Omit credential values. Every request includes `op`, `binding`, `cycle` and `metadata_only: true`. Versions, cycles, challenges, bindings and instances are UUIDs. Times are Unix seconds.

| Operation | Additional request fields | Required evidence |
| --- | --- | --- |
| inspect | None | Current version, activated time, optional expires time, active status and overlap true |
| prepare | previous | Stable replacement version for this cycle, both statuses active |
| deploy | previous, version, instance, challenge | accepted true after idempotent installation |
| observe | Same as deploy with a fresh challenge | adopted and healthy both true for this instance and generation |
| verify | previous, version | Explicit previous_status and status for the exact pair |
| retire | previous, version | accepted true for idempotent retirement of only the previous generation |

The Agent rechecks every instance before retiring. A separate verify call must show the old generation revoked and the replacement active. A final inspect must identify that replacement. After an interrupted retirement the Agent checks the pair before attempting retirement again. Unknown observations and missing records keep the cycle open.

The [HTTPS bridge](../integrations/rotation/https_provider.py) posts the same JSON to a fixed endpoint. Install [api_keys.py](../integrations/rotation/api_keys.py) beside it for the common validators. Use separate, owner-only bearer token files and limit each token at the provider to the declared role, binding and permitted instances. The endpoints must implement this contract. The Agent trusts their observations. Challenge echoes detect stale responses but provide no independent workload signature. No vendor-specific service is assumed.

The [local lab adapter](../integrations/rotation/managed_keys.py) uses a private SQLite authority and per-instance test files. It shares a host with the Agent and has access to synthetic key material. Use it only in an isolated lab. Run `dart apps/agent/test/rotation.dart` and `python3 -m unittest discover -s integrations/rotation` for the scheduler and adapter tests. The HTTPS test uses a temporary loopback certificate and OpenSSL.
