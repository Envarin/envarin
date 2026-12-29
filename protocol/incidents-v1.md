# Security notifications and incident handling

This is a customer-operated proof of concept for synthetic data. Each Agent instance tracks one environment or one managed backup deployment. The incident monitor requires its own member device and public fingerprints. It does not need the configuration owner's vault, application credentials or backup shares.

## Provision a stream

Build the native tools from the client root.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/agent && dart pub get --enforce-lockfile)
dart compile exe apps/agent/bin/envarin_agent.dart -o target/release/envarin-agent
```

Create a separate [member vault](backup-v1.md#establish-a-recovery-identity) for the monitor and for each responder. Verify the device fingerprints and the association between each person and their UUID independently. Use a single device per responder in this roster. Duplicate people, duplicate pins and reuse of the monitor pin for a responder are rejected.

Create private directories for events, the independent checkpoint, the feed and both inboxes. Use a local filesystem with exclusive locks, hard links and atomic rename. Put the checkpoint under separate protection from the event directory. Distribute a protected local JSON policy to the participants. Substitute real absolute paths, UUIDs and Base64 fingerprints.

```json
{
  "journal": "/customer/incidents/events",
  "checkpoint": "/independent/incident-head",
  "feed": "/customer/observations/production.json",
  "source": {
    "project": "11111111-1111-4111-8111-111111111111",
    "environment": "22222222-2222-4222-8222-222222222222",
    "owner": "VERIFIED_OWNER_DEVICE_PIN"
  },
  "monitor": "MONITOR_DEVICE_PIN",
  "responders": [
    {"person": "33333333-3333-4333-8333-333333333333", "pin": "FIRST_DEVICE_PIN"},
    {"person": "44444444-4444-4444-8444-444444444444", "pin": "SECOND_DEVICE_PIN"}
  ],
  "thresholds": {"critical": 1, "warning": 2, "unknown": 2},
  "poll_seconds": 30,
  "max_age_seconds": 300,
  "ack_seconds": 900,
  "remedy_seconds": 14400,
  "independent_review": true,
  "primary": {"directory": "/customer/inbox/on-call"},
  "escalation": {"directory": "/customer/inbox/security"}
}
```

Thresholds count consecutive distinct source observations per finding code. Re-reading a file does not count again. A gap resets pending counts. The example alerts immediately for a critical finding and after two observations for warnings and unknowns. One incident per scope and code remains active until reviewed. A recurrence after resolution gets a new ID.

Acknowledgement and remediation deadlines run from opening. The example escalates an unacknowledged incident after 15 minutes and any unresolved incident after four hours. Each missed deadline triggers one escalation. Acknowledgement stops the first timer. Closing the incident stops the second. Use separate policies for different environments.

## Supply observations

In the [owner console](crypto-health.md), write one signed observation or continue publishing every 60 seconds during the current authenticated session.

```text
crypto-feed PROJECT ENV FILE [LOCAL_POLICY_FILE]
crypto-watch PROJECT ENV FILE 60 [LOCAL_POLICY_FILE]
```

Use the configured feed path. The watcher retains the unlock password in process memory until stopped or the session fails. Stop with Ctrl+C. An expired Keycloak session requires a fresh login. The owner device signs only the selected environment's finding codes, severity, time and routing scope. The Agent verifies these against the pinned owner key and archives the signed observation.

For managed backups replace `source` with `{"deployment":"55555555-5555-4555-8555-555555555555"}` using the actual deployment UUID. Publish with the server checkout's `recovery/managed.py health --feed FILE` and an independent `--latest` digest. The backup feed is a protected local handoff. Its authenticity depends on filesystem permissions and the health producer. The monitor signs its observation of the codes.

A missing, invalid, stale, future-dated, conflicting or rolled-back observation raises an immediate `monitor-unavailable` incident. No previous incident closes automatically. Monitor the Agent process separately because a stopped Agent cannot report its own outage.

## Run and respond

Each signing command takes a hidden password or a single line of private standard input. Run the initial setup once. Run either the watcher or periodic one-shot checks. Use the same journal and checkpoint from the responder hosts.

```sh
./scripts/agent.sh incident-init "$CONFIG" "$MONITOR_VAULT" laptop
./scripts/agent.sh incident-once "$CONFIG" "$MONITOR_VAULT" laptop
./scripts/agent.sh incident-watch "$CONFIG" "$MONITOR_VAULT" laptop
```

The one-shot command exits with 0 for a successful scan and drained queue, 2 for an observation gap or outstanding deliveries, and 1 for a rejected command. Check the JSON active count separately. Configure service supervision for unexpected exits. Inspect and respond using the incident ID from the local list or notification.

```sh
./scripts/agent.sh incident-list "$CONFIG"
./scripts/agent.sh incident-ack "$CONFIG" "$ID" "$PIN_A" "$VAULT_A" laptop
./scripts/agent.sh incident-remediate "$CONFIG" "$ID" "$PIN_A" "$VAULT_A" laptop "$TICKET_UUID"
# Publish fresh health evidence and let the monitor process it.
./scripts/agent.sh incident-resolve "$CONFIG" "$ID" "$PIN_B" "$VAULT_B" laptop
./scripts/agent.sh incident-history "$CONFIG"
./scripts/agent.sh incident-verify "$CONFIG" "$PREVIOUS_CHECKPOINT"
```

The acknowledger becomes the assignee. Only that person can record the corrective action reference. Store details in an access-controlled ticket system. The Agent accepts an opaque UUID and does not check the ticket's contents. A later fresh observation must omit the finding and still be current at resolution. By default another roster member must verify closure. Setting `independent_review` to false permits the assignee to close it. The roster relies on customer identity verification and does not query Keycloak for personnel changes. Acknowledging an incident never removes a compromise hold or rotates a credential.

## Delivery and evidence

A local directory receives one private JSON file per delivery ID. For authenticated webhooks configure either destination as `{"url":"https://alerts.example.org/envarin","token_file":"/run/credentials/incident-webhook"}`. Protect the destination policy and token files separately. The Agent sends a bearer token over HTTPS, refuses redirects, and accepts a 2xx response. The payload includes the profile, opaque notification and incident IDs, fixed code, severity, state, transition and timestamp. Use separate routes to distinguish environments. No configuration names, values, person identifiers, device pins or ticket references go to the recipient.

The Agent commits transitions before sending. Responder events dispatch on the next poll. It retries failed deliveries after 30 seconds with exponential backoff capped at an hour, in batches of up to 32. Deduplicate using the `Idempotency-Key` header. A crash after remote acceptance can repeat a delivery. An inbox write or HTTP success is transport acceptance. Only a signed acknowledgement changes the assignee.

Each journal record binds its sequence, prior digest, policy, actor, time and action. Rust signs with Ed25519 and ML-DSA-65. The Agent verifies both signatures and replays the state changes before use. Preserve the reported `height:digest` independently. Verification requires the protected checkpoint and accepts an additional previously retained prefix. A signed extension beyond a saved checkpoint can survive an interrupted checkpoint update. Rollback of every independent copy can conceal deletion.

This prototype replays the full journal and keeps all records. Use bounded lab runs. Identity roster, source, thresholds and deadlines are bound to the journal. Keep the original policy with the archive and initialize a separate stream for a changed policy. Operational paths and delivery URLs are local settings. Protect journal access because signed records contain sensitive incident metadata.
