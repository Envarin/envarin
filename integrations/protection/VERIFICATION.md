# Independent TPM verification

This experimental verifier belongs on infrastructure controlled by the customer. It adds a signature to each [attestation challenge](../../protocol/workload-trust.md). The API checks that signature against the verifier key approved by the owner. The verifier can deny a request even when the API would accept the quote. The API still controls delivery and the client still trusts its own host.

For the network service, signed baselines and controlled OS upgrades, follow the [mTLS rollout guide](ROLLOUT.md) after registration.

## Establish the trust boundary

Use a separate Linux host with Python 3.12, [cryptography](requirements-verifier.txt), OpenSSL 3 and TPM2 tools in `/usr/bin`. The verifier needs no TPM. Give its service account exclusive write access to a private directory for each enrollment. Keep the signer, trusted roots, expected measurements and pending credentials away from the requester and Envarin. For this demonstration run from that directory with synthetic data. Provision an Ed25519 key once on the verifier and independently transfer its public key to the project owner.

```sh
umask 077
openssl genpkey -algorithm Ed25519 -out signer.pem
openssl pkey -in signer.pem -pubout -outform DER | openssl base64 -A
```

Obtain the manufacturer roots independently. The [TCG EK credential profile](https://medias.cdn.trustedcomputinggroup.org/production/TCG_EK_Credential_Profile_for_TPM_Family_2_0_Level_0_Version_2_7_Pub_cafa3d55b0.pdf#page=36) permits optional extended key usage. This implementation deliberately requires EK certificate usage `2.23.133.8.1`, key encipherment, a non-CA certificate and RSA-2048. It verifies the chain, certificate validity and revocation during challenge creation, activation registration and every verdict. An authentic manufacturer key alone is insufficient to identify your machine.

## Maintain manufacturer revocation data

Provide current PEM CRLs from the manufacturer for all issuers. The verifier uses [OpenSSL verification](https://docs.openssl.org/3.5/man1/openssl-verify/) with `-crl_check -crl_check_all` and only the configured manufacturer trust bundle. Missing, invalid, expired or future-dated data fails closed. Use complete CRLs with nextUpdate. Delta CRLs and online OCSP lookups are unsupported. The verifier never follows URLs from an EK certificate.

Refresh through a trusted distribution service, enforce monotonically increasing CRL numbers there and alert before nextUpdate. Validate a replacement bundle and atomically replace the file. The verifier reads it for each request. Preserve the latest good copy until it expires. A revoked EK loses fresh verdicts on the next request. Previously issued tickets live until consumption or expiry. Use silence monitoring and revoke affected service grants for immediate containment.

## Register a device

1. Approve the particular machine and service out of band. Collect its single PEM EK certificate and the binary AK public area from `tpm2_readpublic -c "$AK" -f tss -o ak.tss`. Compare its DER public key to the AK in the owner's policy. Use a restricted, fixed TPM and fixed parent RSA signing key with sensitive data origin, SHA-256 name and RSASSA-SHA256. Pin the Envarin public device fingerprint independently.
2. On the verifier, use a fresh directory and generate a one-use [credential challenge](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_makecredential.1/). Omit `--chain intermediates.pem` when the issuer is a pinned root.

```sh
python3 /opt/envarin/verifier.py challenge --roots roots.pem --chain intermediates.pem --crls current-crls.pem \
  --ek ek.pem --ak ak.tss --pending pending.json --blob challenge.bin
```

3. Send only `challenge.bin` to the approved machine over an authenticated channel. Use the machine's [ActivateCredential](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_activatecredential.1/) procedure with that EK and AK. For example, with an authorized endorsement policy session and a passwordless AK, run `tpm2_activatecredential -c "$AK" -C "$EK" -P "session:$SESSION" -i challenge.bin -o response.bin`. Return the private response over the authenticated channel. Complete registration on the verifier within five minutes. Keep pending state and its used marker private. Discard response material after use.
4. Set `PIN` to the approved base64 Envarin device fingerprint. Set `DIGEST` from the known-good image, using the same ordered PCR selection as the owner. For PCR 7 it is the lower-case SHA-256 hex of the 32 raw PCR bytes.

```sh
python3 /opt/envarin/verifier.py register --roots roots.pem --chain intermediates.pem --crls current-crls.pem \
  --pending pending.json --response response.bin \
  --record device.json --pin "$PIN" --pcrs 7 --digest "$DIGEST"
```

## Local fixed-baseline diagnostic

The [mTLS service](ROLLOUT.md) requires a signed policy and supports measurement changes. The command below uses the original fixed registration digest and is intended for local checks.

Collect the current binary firmware event log for that device through a trusted channel, for example from Linux securityfs `tpm0/binary_bios_measurements`. Use a fixed, verifier-controlled mapping from authenticated requester to record, event log and signer. Refresh the log on boot. The verifier cannot determine file freshness itself. Run this fixed command for each request.

```sh
python3 /opt/envarin/verifier.py verify --roots roots.pem --chain intermediates.pem --crls current-crls.pem \
  --record device.json --log events.bin --signer signer.pem
```

The input JSON contains `nonce`, `receipt`, `pin`, `pcrs`, `quote` and `signature`. It excludes the bearer token and application configuration. The verifier replays the SHA-256 bank of a bounded TCG EFI Spec ID Event03 / Event2 log for selected static PCRs 0–15. It checks recorded digests, including supported startup locality, against the approved composite and uses [tpm2_checkquote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/) to verify the AK signature, nonce and PCRs. It does not authenticate descriptive event text, assess executable safety, detect relays or prove runtime integrity.

Success returns `{"verdict":"BASE64_SIGNATURE"}`. Ed25519 signs a compact UTF-8 JSON string array in this order.

```text
["envarin.poc/attestation-v1",nonce,receipt,pin,ak,pcrs,digest,base64_sha256_of_quote]
```

A rejection returns `{"denied":true}`. A matching measurement without the required signature cannot renew trust. An authentic quote showing drift can still trigger suspension. A stopped relay may prevent evidence reaching the server, so configure silence detection for continuously running services.

## Reproduce the isolated test

Build the [test image](README.md) first. This fixture co-locates a synthetic manufacturer, software TPM and verifier for testing only.

```sh
docker run --rm --network none -v "$PWD/integrations/protection:/tests:ro" envarin-protection-test sh -ec '
  swtpm socket --tpm2 --tpmstate dir=/tmp --ctrl type=unixio,path=/tmp/sim.ctrl --server type=unixio,path=/tmp/sim --flags not-need-init,startup-clear --daemon
  python -B simulator.py init >/dev/null
  python -B simulator.py drift
  python -B test_verifier.py'
```
