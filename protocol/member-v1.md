# Native membership and device binding

The member profile uses independent password-encrypted Unix vaults for each direct or organizational relationship. The [CLI](../apps/cli/lib/connect.dart) signs in once and keeps its access token in memory. Start with the [server lab](../README.md#sign-in-and-switch-relationships) for automatic setup.

For a separate persistent test vault, use a private parent directory and fresh lab passwords.

```sh
mkdir -p .poc
./scripts/identity.sh init member .poc/direct
./scripts/identity.sh add member .poc/direct laptop
./scripts/identity.sh list member .poc/direct
```

Register the returned relationship root fingerprint through a trusted owner channel. The server fixture does this directly for its own temporary vaults. Each membership requires a different root. A Keycloak password reset has no authority to replace these pins. The local device label stays on the client.

Use `./scripts/connect.sh <issuer> <API-origin>` for a configured server. The public CLI client uses [authorization code with PKCE](https://www.rfc-editor.org/rfc/rfc8252.html) and its system browser. The callback validates the local host, port, path, issuer, state and code. Choose only trusted endpoints. HTTP is allowed for 127.0.0.1 in the development lab. The CLI follows no bearer-token redirects.

After sign-in, use `list`, `enroll <number> <directory> <device>`, `switch <number> <directory> <device>`, `devices`, `revoke <device-UUID>` or `quit`. When creating an enrollment, unlock the device and then its relationship root. Switching an enrolled device requires only its own password. Server revocation leaves local files in place. To disable the local copy as well, run `./scripts/identity.sh revoke member .poc/direct laptop`.

## Signed evidence

Use the compact JSON and standard padded Base64 conventions of the [wire profiles](wire.md). The native [vault](../crypto/core/src/scenario/vault.rs) produces a single response per unlock. Both signing keys are required for every signature.

- The profile string is `envarin.poc/member-v1`. The purpose is either `enroll` or `activate`. The relationship is a lowercase UUID. The server issues a random 32-byte nonce scoped to this login, membership and purpose.
- Root and device signing objects have fields `ed25519`, then `ml_dsa_65` in that order. Public keys contain 32 and 1952 bytes respectively. Signatures contain 64 and 3309 bytes. The X-Wing public encryption key contains 1216 bytes.
- The device signs `M = [profile, purpose, relationship, nonce, root, signing, encryption]`. Enrollment also requires the relationship root to sign `[profile, "certify", M]`. Activation requires a JSON null certificate.
- The response has exactly six members, `nonce`, `root`, `signing`, `encryption`, `proof` and `certificate`. The verifier rebuilds M from its stored challenge. Root pin and device fingerprint are respectively `H(root)` and `H([signing, encryption])` using the typed SHA-256 convention.

This proves control of signing keys and binds the advertised encryption key. The server has no independent proof of decryption or device hardware. A selected bearer token does not require another signature for each request. The test delivery profile keeps its own recipient keys. Member enrollment alone cannot decrypt it.
