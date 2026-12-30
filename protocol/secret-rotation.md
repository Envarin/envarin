# Rotate a secret across live deployments

This proof of concept runs the coordinator on the customer host in the connected owner CLI or Flutter workspace. The provider creates overlapping credentials. Envarin updates the encrypted sets, obtains the required approvals, publishes releases and waits for signed workload checks. Only then does the coordinator request retirement and independently query the provider for both credential states.

Use **synthetic data only**. Run matching client and server builds with the V21 schema. The disposable lab in the server repository runs a complete example with a separate [API-key authority](../integrations/rotation/api_keys.py), two linked sets and a simulated deployment inbox. It creates and removes its own provider directory. No production service is contacted.

## Before starting

1. Select the owner relationship on the environment's owner device. Keep the provider's administrative credentials and the workload's credentials separate from this login. The coordinator needs the owner's vault to update encrypted revisions and open reports.
2. Choose a secret with an explicit value in this environment. Use the local 32-character entry ID from `view SET ENV`. Give the provider binding its own random UUID. Keep it stable. The provider must already manage the current value.
3. Identify the source, each live dependent set, every workload target and the expected instance IDs. Pin public keys independently as described in the [deployment guide](deployment-v1.md). Plan a check for every set, including the source. Resolve pinned or locally overridden copies before starting.
4. Save the trusted local policy in a private directory. Review executable paths and arguments as code. An administrator able to change them can run programs as the coordinator account. Keep secrets out of the policy, command line and hook responses intended for deployment.

## Policy and scheduling

Use one JSON file per environment. This example has a 90-day maximum age and a seven-day renewal window. The listed secret has a stricter 30-day maximum. Replace all placeholders with local identifiers and paths. List additional targets in the same array.

```json
{
  "project": "PROJECT_UUID",
  "environment": "ENVIRONMENT_UUID",
  "max_age_seconds": 7776000,
  "renew_before_seconds": 604800,
  "grace_seconds": 86400,
  "secrets": [
    {
      "binding": "PROVIDER_BINDING_UUID",
      "set": "SOURCE_SET_UUID",
      "entry": "LOCAL_SECRET_ENTRY_ID",
      "max_age_seconds": 2592000,
      "provider": ["/opt/customer/bin/credential-provider"],
      "targets": [
        {
          "set": "SOURCE_SET_UUID",
          "id": "TARGET_UUID",
          "client": "deployer",
          "subject": "SERVICE_SUBJECT_UUID",
          "pin": "WORKLOAD_PUBLIC_PIN",
          "public_key": "/opt/customer/keys/workload.public",
          "instances": ["INSTANCE_UUID"],
          "rollout": ["/opt/customer/bin/rollout"]
        }
      ]
    }
  ]
}
```

Per-secret overrides may shorten the maximum age or grace period and increase the renewal window. Durations use integer seconds. Maximum age is 1–315360000, renewal lead is zero to one second less than maximum age, and grace is 0–315360000. Both optional durations default to zero. The earlier of provider expiry and activation plus maximum age sets the deadline. Rekeying, editing a label and refreshing a release leave activation unchanged. Grace controls overdue reporting. It never extends a credential's real lifetime or permits retirement without evidence. Allow enough time for approvals and rollout.

In the connected CLI run the following commands as needed.

```text
rotation-check /private/rotation.json
rotation-tick /private/rotation.json
rotation-watch /private/rotation.json 60
```

- **Check** inspects status and timing without creating credentials, editing configuration or retiring anything. Normal authenticated reads can generate audit events.
- **Tick** advances due and pending work. The CLI gives in-progress cycles priority within the policy so another edit does not invalidate their approvals. Use a single coordinator per project. The signed journal rejects conflicting writes to the same binding.
- **Watch** repeats ticks every 1–86400 seconds while the selected owner session remains usable. It reads the policy once and holds the unlock password in process memory. Stop it with Ctrl+C. On session expiry sign in again, select the same device and resume. This version has no unattended owner credential or background login.

A policy supports up to 64 bindings. Each rotation supports 32 targets, 20 instances per target and 128 instances overall. The existing graph and packet size limits still apply. Keep the policy unchanged during a cycle.

## Pair the Flutter owner device

The [Flutter workflow](../apps/flutter/README.md#secrets-stored-in-envarin) uses the same policy, encrypted journal, cycle IDs, graph checks and rollout gates as the CLI. Flutter advances one binding at a time. Stop any CLI watcher before using it. The owner can start early and must explicitly authorize retirement after reviewing adoption. Reviewers use their usual independent identities and the signed change named `Rotate credential <cycle UUID>`.

Start the adapter host from `apps/cli` on the owner computer. Use one of the following commands. For the browser, substitute the exact trusted Flutter origin, including its port when nonstandard. The browser may prompt for permission to contact loopback.

```sh
dart pub get --enforce-lockfile
dart run bin/rotation_host.dart /private/rotation.json desktop
dart run bin/rotation_host.dart /private/rotation.json https://workspace.example.org
```

The host binds a random IPv4 loopback port and displays a private pairing code once on standard output. Enter it in **Pair rotation host**. Protect terminal output and clipboard history. Never include a code in a URL, log, issue or screenshot. The code contains a temporary 256-bit key. Anyone with that key and local connectivity could exercise the adapter operations for this policy, including credential preparation and retirement. Run only on a trusted machine. The host checks a fixed browser origin or accepts requests without an Origin header in desktop mode. Browser code must be trusted with the owner’s session. The pairing code is independent of Keycloak and the host has no owner vault. The owner client and server enforce the workflow. The adapter host is a trusted extension of the owner client and does not independently verify approvals.

Requests and replies use AES-256-GCM through the Dart cryptography library. The authenticated context includes port, message sequence and direction. A reply is bound to the request nonce. An invalid sequence is refused. The local process selects commands and public files from its reviewed policy. The client receives pinned target metadata and the provider values needed to verify and encrypt the edit. Those values exist in local process memory. Quarkus receives signed encrypted packets and the existing public routing metadata. The browser never supplies executable paths. Use the same policy including key order and paths for recovery.

After a lost connection, start a new host, pair again and check the same binding before proceeding. Disconnecting or signing out clears the app session. Stop the local process with Ctrl+C to terminate adapter access immediately. The host shuts down after 15 minutes even if the workflow is waiting for approvals. An operation already accepted by an external system may still complete.

## Handle outstanding work

| Status | Operator action |
| --- | --- |
| current, due, expired, overdue | Inspect the activation-based schedule. Start a tick or watch for due work. |
| queued | Complete the in-flight rotation first. |
| awaiting-approval | Review the encrypted change using the returned change ID. A later tick attempts publication through regular quorum checks. |
| publication-blocked, validation-blocked | Check the schema, approval policy, Agent validation and service account access. |
| awaiting-adoption | Deliver the returned release and receipt through the trusted rollout path. Run a fresh `workload check` on each instance. A hook acknowledgment, fetch or successful process exit does not count. |
| revision-drift, blocked | Stop and reconcile the provider, journal, current graph and grants. Investigate stale or rejected changes and expired or withdrawn releases. |
| overlap-unconfirmed, revocation-unconfirmed | Check both generations at the authority. Resolve outages and retry with the same binding. Never revoke by guessing which key is live. |
| verified | The provider confirmed the previous generation revoked and the replacement active. The next cycle uses the replacement's activation time. |

The provider must keep the previous credential valid while evidence is missing. Key expiry outside Envarin can still interrupt service. If a cycle cannot continue, reconcile the external credential and deployment state manually. Automatic rollback, single-credential cutover, automatic reauthorization of withdrawn releases and automatic resolution of rejected changes are outside this version. Never delete the journal to force a new cycle.

## Adapter protocol

A provider or rollout hook is an argument array with an absolute executable path. The coordinator starts it directly with an empty inherited environment and sends one JSON object over stdin. Reply with one JSON object on stdout, up to 64 KiB, within 30 seconds. Echo `op`, `binding` and `cycle` exactly. Exit nonzero on any failure. The coordinator discards diagnostics. Only use trusted customer-side processes. Load credentials through a private local mechanism. Do not log request or response bodies.

The stable binding selects the credential. The cycle UUID is the idempotency key and may be `-` for the first inspection. Version identifiers are UUIDs. Times use Unix seconds. The following fields are additional to the three echoed fields.

| Operation | Input | Required response and behavior |
| --- | --- | --- |
| inspect | No additional fields | Return `overlap: true`, `status: active`, `version`, `value`, `activated` and optional `expires`. The current value must match the encrypted environment declaration. |
| prepare | previous | Atomically create or retrieve the same replacement for this cycle. Return `previous`, `version`, `value`, `previous_status: active` and `status: active`. Reject competing cycles and stale predecessors. |
| verify | previous, version | Read the authoritative state of both generations. Return both IDs, `previous_status` and `status`. Only explicit `revoked` and `active` respectively complete retirement. A missing row, timeout or unknown state is inconclusive. |
| retire | previous, version | Check the pair and cycle, disable only the predecessor and keep the replacement active. Repeating the operation must be safe. Return an acknowledgment. The coordinator verifies the outcome separately. |
| deploy | environment, set, target, instances, release, receipt | Optional rollout hook. Dispatch the exact pinned release once per release ID. Return `accepted: true` and the matching `release`. Workloads fetch and decrypt independently. |

The [reference adapter](../integrations/rotation/api_keys.py) is a local synthetic application authority backed by SQLite. Its independently stored private root can derive its test credentials. An application calls `accepts` against its active-key registry. The [test](../integrations/rotation/test_api_keys.py) exercises both keys before and after retirement. For a full integration, use the matching server lab. Providers that cannot reproduce a staged value must implement their own protected staging mechanism.

## Evidence and trust

The Rust device verifies the current encrypted graph and follows secret provenance through live links. It seals state to the owner using the existing config packet with purpose `secret-rotation`. The signed context contains project, set, environment, owner pin, opaque binding, sequence, prior receipt, phase, cycle and gate digest. Each field is a string. The first parent is `initial`. The API receives routing identifiers, timing, phases, release and challenge metadata and commitments over encrypted revision digests. Entry IDs, names, provider values, version IDs and adapter commands stay out of public routing metadata.

The server checks graph freshness and the declared deployments before preparation. At retirement the owner verifies the latest encrypted environment comparisons, workload pins and revision digests. The server independently checks the exact target and instance coverage, active service grants, release receipts and latest challenge IDs under set locks. Observations must be fresh within five minutes. The provider update happens after the database transaction. There is no distributed transaction with a deployment system. A restart in the retiring phase checks provider status before any retry.

The workflow depends on trusted provider adapters, workloads, owner policy, clocks and complete deployment inventory. It cannot discover unmanaged consumers or prove that a compromised host reported truthfully. Revocation prevents further use at an enforcing authority. It does not erase previously exported values. Preserve independent witness receipts and protect the provider's own backup separately.
