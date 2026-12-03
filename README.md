# login-billing

**What is not held cannot leak.** A shared login and billing library for apps: no server keeps, passes or records anything about a customer. Every device signs in by itself with Apple or Google, the paid check happens between the person's own devices, and a product's server keeps nothing but public keys and roles.

Billing goes only through the **App Store** and **Google Play** (no Stripe, no card data, no accounts of ours). The library is embedded in your app: there is no central authentication server to run, trust or breach.

[Screen placement guide (live)](https://login-billing.kitepon.dev/screen-placement/) · [Integration guide](docs/integration.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Releases](https://github.com/kitepon/login-billing/releases) · MIT License

## The zero-PII principle
- **No customer data on any server.** Not encrypted, not hashed for convenience, not "just for a moment": a server that never holds it cannot leak it.
- **Each device signs in itself** (Sign in with Apple or Google, openid only: no e-mail, no name). The identity token is checked on the device that needs it and never sent to your server.
- **Payment proof stays with the stores.** A device reads its own store's signed purchase record; the library keeps no pass, purchase or account on a server.
- **Errors carry codes only.** The library never logs a token, a subject, an e-mail, a name, an address, a key or a signature.

## Architecture at a glance
```
 wanting device                         person's phone (parent)              your server (optional)
 +---------------------+  QR / code    +-------------------------+          +---------------------+
 | signs in itself     | ------------> | signs in itself         |          | keyholes only:      |
 | shows a QR          |  same LAN,    | reads the QR, checks    |  signed  | public keys + roles |
 | checks the store's  | <------------ | its own store purchase, | -------> | (no sign-in, no     |
 | signed proof        |  direct reply | answers directly        |  add     |  payment, no PII)   |
 +---------------------+               +-------------------------+          +---------------------+
```
- **Local form** ([docs/local-form.md](docs/local-form.md)): two devices, no server. The device that wants in shows a QR; the person's phone, signed in with Apple or Google and holding the purchase, reads it and answers directly over the same network (the same LAN). The device verifies the store's own signed proof and opens.
- **Keyholes** ([docs/keyholes.md](docs/keyholes.md)): for a product that has a server. The server knows a device only by its own public key and a role (one parent per entry, any number of children). It checks neither a sign-in nor a payment. Includes browser children, parent handover and recovery of a lost parent.
- **Team model** ([docs/team.md](docs/team.md)): for products where a team shares one data set and one person pays. It departs from the zero-server-data rule in five named, documented ways (D1 to D5) and states its limits.
- **Same-tab web redirect** (0.30.0): the browser part signs in by going to Google or Apple in the same tab and returns with the token in the URL fragment: no popup, no Apple script. The fragment is removed from the address before anything else happens.

Structure and data flow are drawn in [function-diagram.md](docs/function-diagram.md), [data-flow.md](docs/data-flow.md) and [state-diagram.md](docs/state-diagram.md); every part reproduces the shared test vectors in `vectors/`.

## Screen placement and device replacement
Where the sign-in buttons go is part of the contract, because a wrong layout makes people sign in twice or hides the way to join. The short form (full text: [docs/screen-placement.md](docs/screen-placement.md), live demo: https://login-billing.kitepon.dev/screen-placement/):
- **Parent: one layer.** On a phone or tablet, the main login screen shows the device's own vendor button (Apple on Apple devices, Google on Android) beside a "join from another device" button that needs **no sign-in first**. If your product offers a store introductory free period, announce it on this screen, matching the store's offer exactly.
- **Child: two layers.** The join button opens a screen offering **both Apple and Google**; the chosen vendor calls `makeRequest(provider)` once and shows the QR, the join code and the parent-camera guidance. Web, Windows and Linux show only this child path.
- **Device replacement, Option A (mandatory for every product).** If the parent and every child device are lost, the server-side data cannot be recovered; the store subscription stays with the store. A product therefore MUST: (1) warn strongly at purchase time, before the purchase completes, say that this follows from the policy of holding no personally identifiable information on the server, encrypted or not, and recommend registering a child device; (2) offer the QR parent handover `makeRequest(provider, handOver = true)`; (3) offer child-to-parent promotion `recoverParent`.

## Supported platforms and release artifacts
Each release on [GitHub Releases](https://github.com/kitepon/login-billing/releases) carries the artifacts below and their **SHA-256** in the notes (GitHub shows each asset's digest too). Pin one release by tag and verify the checksum before you use it.

| Platform | Artifact | Install |
|---|---|---|
| Server / browser (TypeScript, Node >= 22, workerd) | `kitepon-login-billing-X.Y.Z.tgz` | `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`; imports `@kitepon/login-billing/server`, `/web`, `/window-broker` |
| iOS 17, macOS 14 (Swift) | tag `vX.Y.Z` | Swift Package Manager, exact version `X.Y.Z` of `https://github.com/kitepon/login-billing` |
| Android (Kotlin, minSdk 26) | `login-billing-core-X.Y.Z.jar`, `login-billing-android-X.Y.Z.aar` | add the assets as local dependencies |
| .NET Android (net10.0-android) | `Kitepon.LoginBilling.Android.X.Y.Z.nupkg` | local NuGet feed; see the [integration guide](docs/integration.md) |
| Windows / Linux (.NET 10) | `Kitepon.LoginBilling.Desktop.X.Y.Z.nupkg` | local NuGet feed with the same package source mapping |
| Static pages | `apple-return-X.Y.Z.html` | the Apple return page, served at `https://login-billing.kitepon.dev/apple-return` |

```sh
# verify a download against the SHA-256 in the release notes
sha256sum kitepon-login-billing-X.Y.Z.tgz
```

## Usage and setup
Every part has the same local form and keyholes; the API per language is in [function-diagram.md](docs/function-diagram.md). The [integration guide](docs/integration.md) holds the setup of each flow:
- the local form (Desktop, Apple, Android, phone answers, routing a scanned text, local network duties);
- a browser as a child (the `startRequest` / `finishRequest` redirect flow, `createKeyholes` on your server, CORS for `Login-Billing-Key`);
- the join code and the return link (one iPhone with two apps, no scanner);
- keyholes, parent handover, recovery of a lost parent, the replacement without a scanner;
- the team model (server, master-key window, browser, Swift and Kotlin clients, migration of existing teams);
- .NET Android notes, including the MAUI package pins that stop D8 "defined multiple times" errors, and the HTTPS session for the keyholes.

Your product owns what it sells, its prices, its screens and wording, its own routes, and the keyholes storage adapter. The library owns the mechanism; do not fork, patch or re-implement it.

## Security model and stated limits
Read [SECURITY.md](SECURITY.md) first. The limits are stated next to the rules they belong to: [docs/local-form.md](docs/local-form.md), [docs/keyholes.md](docs/keyholes.md), [docs/team.md](docs/team.md). Report vulnerabilities through GitHub's private vulnerability reporting, never in a public issue.

Releases are development releases until real devices have run them; the release notes say what was and was not tested.

## Development and testing
- JS: `cd js && npm ci && npm test` (build, node tests of keyholes, the web part and the Apple return page); `npm run test:workerd` runs the keyholes handler under workerd.
- Kotlin: `cd android && ./gradlew --no-daemon test` (JDK 21, Android SDK platform 36).
- .NET: `android/dotnet/build.sh` (dotnet 10 with the android workload) and `desktop/build.sh`.
- Swift: `swift test` on a Mac (no signing).

The repository layout: `js/src/server`, `js/src/web`, `apple/`, `android/core`, `android/android`, `android/dotnet`, `desktop/`, `pages/` (the static site), `vectors/`, `docs/`. `docs/architecture/modules/*/module.json` maps each file to a module and its provided and used ports. See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License
[MIT](LICENSE) © 2026 kitepon
