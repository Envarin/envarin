# Envarin clients and protocol

This monorepo will hold the Flutter web and desktop app, Dart CLI, shared SDK, encryption bindings and public interoperability contracts for Envarin.

| Directory | Responsibility |
|---|---|
| `apps/flutter/`, `apps/cli/` | User interfaces and command-line entry points |
| `packages/` | Shared Dart packages, including the platform-independent encryption API in `packages/crypto/` |
| `crypto/` | Native and WebAssembly bridge to the selected library |
| `protocol/` | Versioned wire formats, OpenAPI definitions and synthetic test vectors |
| `integrations/`, `verify/` | Framework integrations, deployment adapters and independent verification tools |

The workspace is at the planning stage. No provider or protocol is selected yet. Use fabricated test data only. Keep builds independent of private repositories.
