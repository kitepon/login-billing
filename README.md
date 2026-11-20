# login-billing

Shared login and billing library for kitepon products. It implements Mint's public contract (version 1.2) and the "receipt-on-device login with QR passes" mechanism:
Apple/Google sign-in only, App Store / Google Play only, and nothing about login or billing is written on the server except short-lived handoff slots and refused pass ids.

| Part | Path | Form |
|---|---|---|
| server | `js/src/server` | TypeScript ESM, WebCrypto + fetch only (Node >= 22, workerd) |
| web | `js/src/web` | browser / desktop entry of the same npm package |
| apple | `Package.swift`, `apple/` | Swift package (iOS 17, macOS 14) |
| android | `android/core`, `android/android` | Kotlin JVM core + Android library |

Diagrams (the source of truth for structure, updated before code): [function diagram](docs/function-diagram.md), [data flow](docs/data-flow.md), [wire contract v1](docs/wire-v1.md). Test vectors: `vectors/`.

## Using it in a product
Pin one release and its checksum:
- npm: `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`, then check the sha256 in the release notes. Private repo: download with `gh release download` and vendor the tgz.
- Swift: add the package at tag `vX.Y.Z` (exact version).
- Android: the `.aar` / `.jar` assets of the release, verified by sha256.

## Rules for this repository
- No product code, no secrets, no real store data. Recorded store answers in `vectors/` are synthetic shapes.
- The library never logs an id token, a provider subject, an e-mail, a name, an address or an IP address. Errors carry codes only.

## Development
- JS: `cd js && npm ci && npm test` (build + node --test; `npm run test:workerd` runs the handler under workerd).
- Kotlin: `cd android && ./gradlew test` (JDK 21, Android SDK platform 36).
- Swift: `swift build` / `xcodebuild test` on a Mac (no signing).
