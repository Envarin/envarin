# Fleet trust and staged OS updates

An environment owner can approve one measurement transition for multiple devices, release a canary first and stop later waves when the fleet stops reporting healthy boots. Envarin authorizes the measurement change. The customer's deployment tooling installs the verifier packet and OS image.

For customer-controlled releases, use [independent wave governance](governance.md). Append the policy file when creating the rollout and configure each verifier before deploying. The following example describes automatic coordinator-managed waves.

## Prepare the inventory

Use matching client and server builds through migration V18. Start a new backup chain. Each target must have an active [enrollment](workload-trust.md) with an independent verifier, current measurement, matching ordered SHA-256 PCR selection and a unique device pin and AK. Follow the [mTLS guide](../integrations/protection/ROLLOUT.md). Test the local unlock policy with the replacement image. Allow for reboot and network delays when setting silence windows.

Select the owner's membership and use its environment owner device. SET is an owned configuration set in the project. Fleet definitions and rollout reservations are shared between sets in ENV. Use opaque labels without sensitive information. The API sees the catalog, identities, public measurements and operation timing.

```text
fleet-health SET ENV
fleet-baseline SET ENV os-2027-01 0,7 CURRENT_DIGEST NEXT_DIGEST
fleet-group SET ENV production-ring TARGET_A,TARGET_B,TARGET_C,TARGET_D
```

Replace the placeholders with real IDs and lower-case SHA-256 composite digests. Both creation commands return immutable IDs. Record them as BASELINE and GROUP. A baseline can serve multiple compatible groups. A group can be reused for a sequence of different approved updates. To change the group, create a new definition. Order matters. Choose representative canaries first. A group accepts 1–32 distinct target UUIDs. Use separate groups for larger fleets or different image measurements.

## Authorize a rollout

```text
fleet-rollout SET ENV GROUP BASELINE 1 2 120 900 START_EPOCH RETIRE_EPOCH
```

The example releases one canary, then at most two devices per batch. With the four devices above the waves are A, B and C together, then D. Every released device must present an approved new boot, then a successful attestation at least 120 seconds after promotion. Timeout is 900 seconds. Plan for repeated checks, including on earlier waves. Sporadic CI runners need scheduled trusted jobs to produce fresh evidence. For an immediate promotion gate use zero soak. Timeout must be greater than soak, between 10 and 604800 seconds. Choose a start no more than 30 days ahead and a future retirement time at most seven days after start. Both timestamps are Unix seconds common to the entire rollout. Budget for all waves and any planned pauses.

The CLI verifies the signed group, baseline and original enrollments locally. It prepares the exact successor for each current device policy. Ed25519 and ML-DSA-65 signatures cover every stage. A separate signed plan commits to their ordered hashes and rollout limits. The server rechecks the signatures, membership and live predecessors while holding the environment lock. It rejects overlapping reservations, stale devices and a return to a retired digest on the same enrollment. The server receives no owner private keys. Keep the rollout ID returned by the command.

## Deploy each released wave

1. Poll `fleet-health SET ENV`. Find the rollout and its current head, release count, reason and member rows. Wait for a member to become `staged`. Verify its target and stage ID against the approved rollout.
2. Run `fleet-export SET ENV ROLLOUT TARGET SIGNED_FILE` for that target with a fresh file path. The CLI checks the owner signatures and scope before saving the private file. The API withholds queued, paused, cancelled and completed stages.
3. Independently confirm the released ID with the operator. Install the packet and ID at the matching verifier, run preflight and restart it. Then deploy the OS through your existing tooling. Keep the previous image available until the canary is healthy. Booting an unapproved image or rolling back after promotion can suspend the device.
4. Trigger a protected operation to attest the boot. Confirm `promoted` and continue producing fresh proofs through the observation period. The monitor polls every five seconds. It stages the next batch atomically. The final wave must meet the same gate before `complete`.

## Health and intervention

Use `fleet-health SET all` for project-wide counts, paused rollout heads and detailed environment reports. The CLI uses separate authorized reads, so observations can have different timestamps. A denied environment increments `restricted` and sets `complete` to false. Connectivity failures stop the report. Counts represent enrolled targets in visible environments.

`fleet-health SET ENV` returns JSON with environment-wide counts and per-device state, deadline and last successful verification. `verified` means a successful observation exists and the applicable trust deadline has not elapsed. A device with silence monitoring disabled can have an old observation. Check its timestamp. The report also includes catalog definitions, rollout heads and active member positions, canary flags, stage IDs and status. Device attestations measure trust in the boot configuration. Use the application's own checks for business readiness.

A suspension, unexpected replacement, inactive owner, missed update deadline, stale proof or conflicting stage automatically pauses future releases. A pause is sticky. Investigate before signing another decision. Use the latest head from the report. Each control returns a new head. A stale head is rejected.

```text
fleet-control SET ENV pause ROLLOUT HEAD
fleet-control SET ENV resume ROLLOUT HEAD
fleet-control SET ENV cancel ROLLOUT HEAD
```

Resume requires an unexpired plan and intact devices. It resets the wave timer and requires fresh observations from previously promoted members. Cancel is terminal and frees reservations. Neither operation unwinds an already issued stage, adds time to its signed cutoff, reinstates suspended devices or revokes an exported file. If a staged device needs recovery, follow the owner-approved replacement procedure. After a restore reconcile verifier markers with witnessed events, then reattest before advancing.

Without an independent policy the customer must trust the coordinator to enforce timing and wave order. It holds pre-signed packets for later waves. Confirm the release independently before installing a verifier packet. Witnessed history and matching recovery tooling make missing or modified fleet records detectable against the customer's checkpoint.
