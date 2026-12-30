# Customer-operated attestation service

## Boundaries

Run one [verifier listener](attestation_service.py) for each device under a dedicated account. It accepts a quote and binary firmware log from one pinned mTLS client. It has no endpoint for changing trust, fetching URLs or uploading certificates. Keep it on a private network. Use synthetic data for qualification. This service is experimental and needs independent review before a production rollout.

The project owner approves an image. The customer verifier checks the signed policy, manufacturer certificate revocation, log replay and TPM quote. Envarin independently checks the owner signatures, quote, device proof and customer verdict. The server sees the measurements and verdict, while the firmware event log stays within the customer boundary. Quotes cannot establish that an entire OS is safe. Select static SHA-256 PCRs that actually change for the software you intend to control.

## Provision

1. Apply server migrations through V22 and grant the API role access to the monitoring table. Start a fresh backup chain. Follow [EK and AK enrollment](VERIFICATION.md) including the manufacturer CRL bundle. Record the approved Envarin pin, AK, ordered selection and image digest independently. Keep the signer separate from both TLS keys.
2. Install Python 3.12 and [dependencies](requirements-verifier.txt) on both hosts. Use a build supporting [ML-DSA-65](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/). Install `verifier.py` and `attestation_service.py` together in a root-controlled directory. The server also requires OpenSSL 3 and TPM2 tools in `/usr/bin`.
3. Issue distinct private PKI certificates for server and client authentication. The server certificate must contain its host name or IP in the subject alternative name. Configure [TLS](https://docs.python.org/3/library/ssl.html) trust roots locally and pin the opposite leaf certificate on each endpoint. Get the lower-case hex SHA-256 fingerprint with `openssl x509 -in peer.pem -outform DER | openssl dgst -sha256`. Use the 64 hex characters alone. Use mode 0600 for private keys, 0700 for the state directory and read-only access for the service to its configuration. Restrict key access to the relevant service account.
4. Use the owner's [policy file](../../protocol/workload-trust.md) with `purpose`, `silence` and `verifier` set. The verifier field contains the verdict signer's Ed25519 public key. From the selected membership run the following commands.

```text
trust-device SET ENV TARGET initial policy.json signed.json
trust-list SET ENV
```

The optional output path must be new. The CLI writes the signed packet before sending it. A rejected or interrupted POST can leave a signed file. **Only install a packet after confirming its ID in the owner's trust list.** Obtain the signing device's Envarin contact pin and the confirmed ID over a separate administrative channel. Deriving these anchors from an unverified packet defeats the check.

## Listener

The example uses a service instance named `ci`. Replace every placeholder and install the approved packet as `signed.json`. Omit `chain` for direct issuance by a pinned manufacturer root.

```json
{
  "host": "10.1.0.10",
  "port": 9443,
  "ca": "/etc/envarin/verifiers/ci/client-ca.pem",
  "cert": "/etc/envarin/verifiers/ci/server.pem",
  "key": "/etc/envarin/verifiers/ci/server.key",
  "peer_sha256": "CLIENT_CERTIFICATE_FINGERPRINT",
  "roots": "/etc/envarin/verifiers/ci/manufacturer-roots.pem",
  "chain": "/etc/envarin/verifiers/ci/intermediates.pem",
  "crls": "/etc/envarin/verifiers/ci/current-crls.pem",
  "signer": "/etc/envarin/verifiers/ci/signer.pem",
  "record": "/etc/envarin/verifiers/ci/device.json",
  "state": "/var/lib/envarin-verifier-ci",
  "baseline": "/etc/envarin/verifiers/ci/signed.json",
  "baseline_id": "OWNER_CONFIRMED_POLICY_UUID",
  "owner_pin": "OWNER_DEVICE_CONTACT_PIN"
}
```

Before starting or replacing a listener, run preflight under the service account. It checks the TLS configuration, owner signatures, record binding, state, signer and EK revocation data. Check peer connectivity separately.

```sh
/opt/envarin/venv/bin/python -B /opt/envarin/protection/attestation_service.py check /etc/envarin/verifiers/ci/server.json
```

Use the [systemd template](envarin-verifier@.service) with a pre-created `envarin-verifier-ci` account and group, or run the listener directly.

```sh
/opt/envarin/venv/bin/python -B /opt/envarin/protection/attestation_service.py serve /etc/envarin/verifiers/ci/server.json
```

The listener uses TLS 1.3, ALPN `envarin-attestation/2` with legacy `envarin-attestation/1` support, no session tickets, at most eight simultaneous handlers and one request per connection. Each frame has a four-byte network-order length. Send JSON up to 8192 bytes and then a binary log up to 16 MiB. The response is a single JSON frame up to 1024 bytes. Limit traffic at the network boundary and alert on connection and attestation denials. Verify latency on real logs against the CLI's ten-second helper timeout.

## Certificate reports

Use current listener and relay builds together. Protocol 2 adds a signed snapshot to a successful verdict. Restart the listener when replacing TLS material and update the peer certificate pins. The service uses the server leaf loaded at listener startup, the relay leaf from the mutual TLS connection, the endorsement leaf checked during verification and the earliest next update in the checked manufacturer CRL bundle. The monitor does not report intermediate or CA expiry. TLS failures before a completed request may leave no evidence on the server. Keep local alerts for connection failures and CRL refresh.

The [Flutter owner workflow](../../apps/flutter/README.md#manage-customer-verifiers-and-monitor-trust) exports the listener profile, baseline and relay profile. Validate the public inputs independently before installation. It never needs a copy of the TLS or verdict signing keys.

## Presenting host

Install the following as `/etc/envarin/relay.json` on the enrolled machine. Permit the helper to read the current binary log. A mounted, access-controlled snapshot refreshed at boot can also be used. Do not copy the verdict signer to this host.

```json
{
  "host": "verify.example.internal",
  "port": 9443,
  "ca": "/etc/envarin/server-ca.pem",
  "cert": "/etc/envarin/client.pem",
  "key": "/etc/envarin/client.key",
  "peer_sha256": "SERVER_CERTIFICATE_FINGERPRINT",
  "log": "/sys/kernel/security/tpm0/binary_bios_measurements"
}
```

Point `ENVARIN_VERIFIER_HELPER` or the trusted GitHub runner's `attestation.verifier` setting at an absolute executable wrapper. The CLI clears inherited environment variables.

```sh
#!/bin/sh
exec /opt/envarin/venv/bin/python -B /opt/envarin/protection/attestation_service.py relay /etc/envarin/relay.json
```

An unavailable relay or a rejected proof yields no verdict. A valid signed measurement outside policy may still trigger suspension. Each certificate renewal needs a coordinated peer pin change. Reload profiles by restarting the listener and updating the client profile atomically. Use short-lived transport certificates and remove compromised pins immediately. Manufacturer CRLs cover EK chains only.

## Controlled OS update

For multiple devices, use the [fleet rollout commands](../../protocol/fleet.md) to sign and release updates in waves. For [independent wave governance](../../protocol/governance.md), add both absolute paths `governance` and `authorization` to the serving profile for every staged baseline. Maintain the policy separately from packets supplied by the coordinator.

1. Capture the next image's expected digest independently. Test one canary first. Check that the local unlock policy also permits the new image. A sealed device that cannot unlock after reboot cannot attest. Pick a silence interval at enrollment that accommodates reboot and verification time.
2. Copy the existing active policy file unchanged and add the following `update` object. Replace both example Unix timestamps. Start may be at most 30 days ahead. The overlap is at most seven days. The retire time must be in the future.

```json
{
  "update": {
    "digest": "LOWERCASE_SHA256_HEX_OF_THE_NEW_PCR_COMPOSITE",
    "start": 1814400000,
    "retire": 1814486400
  }
}
```

3. Run `trust-device SET ENV TARGET CURRENT_ID update.json signed-next.json`. Confirm the stage ID, the candidate and the deadline with `trust-list SET ENV`. Install the new signed packet and its confirmed stage ID at the verifier. Restart it and verify that the current image still works. Staging preserves the prior silence timer. No job, account, AK, verifier or device key changes are allowed.
4. During the window, use your normal OS deployment mechanism to install and boot the approved image. The first successful verification writes a durable per-stage marker before returning a verdict. The API promotes the new digest in witnessed history and invalidates earlier tickets. A lost response can be retried on the new image. Confirm `promote` and the new digest before continuing to other machines.
5. Keep the signed stage and marker on the verifier. The API's new promotion ID becomes the predecessor for the next update. For a subsequent stage, use the promoted measurement as the current `digest` and supply a new candidate. Reusing an earlier measurement on the same enrollment is rejected.

Booting the candidate before its start or presenting a retired measurement after promotion can suspend the device. Missing the cutoff without server promotion closes access even if silence monitoring is disabled. Plan recovery using [owner-approved replacement](../../protocol/workload-trust.md#suspension-and-secure-replacement). Back up the verifier's protected state, keys and approved packet separately. After a restore reconcile against witnessed history before reconnecting. Never clear a promotion marker to enable rollback.

The integration lab exercises synthetic certificates, a software TPM and a simulated measurement change. Real OS installation, firmware behavior, private PKI provisioning, CRL distribution, physical TPM support and service availability remain operator responsibilities.
