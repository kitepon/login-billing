<p align="center"><img src="https://raw.githubusercontent.com/kitepon/login-billing/main/.github/og.png" width="100%" alt="login-billing — two owls exchanging warm light directly across midnight water beside an empty stone keyhole archway"></p>

*This image represents direct device-to-device trust beside an empty keyhole archway that holds nothing inside — what is not held cannot leak.*

# login-billing

<p align="center">
  <a href="https://github.com/kitepon/login-billing/actions/workflows/ci.yml"><img src="https://github.com/kitepon/login-billing/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/kitepon/login-billing/releases/latest"><img src="https://img.shields.io/github/v/release/kitepon/login-billing?color=2149aa" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://login-billing.kitepon.dev/screen-placement/"><img src="https://img.shields.io/badge/guide-screen--placement-c65300" alt="Live screen placement guide"></a>
</p>

**English** · [日本語](README.ja.md)

[Screen placement guide (live)](https://login-billing.kitepon.dev/screen-placement/) · [Design story (JA)](https://kitepon.dev/blog/post/login-billing-oss/) · [Discussions](https://github.com/kitepon/login-billing/discussions) · [Integration guide](docs/integration.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Releases](https://github.com/kitepon/login-billing/releases) · MIT License

Running in production as the zero-PII multi-OS billing backbone of [BellTeam](https://bellteam.kitepon.dev/).

> **What is not held cannot leak.**
>
> - **Zero PII on your server.** No customer data, no Stripe, no authentication database to breach: a server that never holds it cannot leak it.
> - **Phone as the parent, PC or Web as the child.** A QR over the same network joins them directly, and the App Store and Google Play are the only billing for Patterns 1 to 4 (Pattern 5, a standalone one-time-purchase PC app, uses Steam, the Microsoft Store or a direct `lbp5` license).
> - **One contract across Swift, Kotlin, TypeScript and .NET**, with an interactive [Screen Placement & Device Replacement Guide](https://login-billing.kitepon.dev/screen-placement/).
>
> Built and maintained by [Quo](https://x.com/QLyun35332) at [kitepon.dev](https://kitepon.dev/en).

A shared login and billing library for apps: no server keeps, passes or records anything about a customer. Every device signs in by itself with Apple or Google, the paid check happens between the person's own devices, and a product's server keeps nothing but public keys and roles.

Billing goes only through the **App Store** and **Google Play** (Patterns 1 to 4; a standalone one-time-purchase PC app, Pattern 5, is sold through Steam, the Microsoft Store or direct, and keeps no account; no Stripe, no card data, no accounts of ours). The library is embedded in your app: there is no central authentication server to run, trust or breach.

## Why
The usual way to sell an app is a login system plus Stripe. That forces a `login <-> subscription` table onto **your** server: an e-mail, a name, a payment customer id, a password verifier, and the webhooks that keep them in sync. From that day you own a permanent breach liability, a pile of legal and privacy paperwork, and an authentication service that attackers know how to find.

login-billing takes the customer out of your server altogether. Each device signs in by itself with Apple or Google; the person's own phone holds the store purchase and vouches for the other devices over a QR on the same network; your server, if you have one, keeps only public keys and roles. There is nothing to breach because there is nothing there: **what is not held cannot leak.**

## The zero-PII principle
- **No customer data on any server.** Not encrypted, not hashed for convenience, not "just for a moment": a server that never holds it cannot leak it.
- **Each device signs in itself** (Sign in with Apple or Google, openid only: no e-mail, no name). The identity token is checked on the device that needs it and never sent to your server.
- **Payment proof stays with the stores.** A device reads its own store's signed purchase record; the library keeps no pass, purchase or account on a server.
- **Errors carry codes only.** The library never logs a token, a subject, an e-mail, a name, an address, a key or a signature.

## Architecture at a glance
```mermaid
flowchart LR
  subgraph W["Wanting device (PC / Web / second phone)"]
    W1["Signs in itself<br/>(Apple or Google)"] --> W2["Shows a QR and a copyable code"]
  end
  subgraph P["Parent phone (App Store / Google Play)"]
    P1["Signs in itself"] --> P2["Reads the QR and checks<br/>its own store purchase"]
  end
  W2 -- "QR or its pasted text over the same LAN" --> P2
  P2 -- "direct reply with the store's signed proof" --> W1
  P2 -. "signed add: a public key and a role" .-> S[("Your server (optional)<br/>keyholes only: public keys + roles<br/>zero PII")]
```
- **Local form** ([docs/local-form.md](docs/local-form.md)): two devices, no server. The device that wants in shows a QR; the person's phone, signed in with Apple or Google and holding the purchase, reads it and answers directly over the same network (the same LAN). The device verifies the store's own signed proof and opens.
- **Keyholes** ([docs/keyholes.md](docs/keyholes.md)): for a product that has a server. The server knows a device only by its own public key and a role (one parent per entry, any number of children). It checks neither a sign-in nor a payment. Includes browser children, parent handover and recovery of a lost parent.
- **Team model** ([docs/team.md](docs/team.md)): for products where a team shares one data set and one person pays. It departs from the zero-server-data rule in five named, documented ways (D1 to D5) and states its limits.
- **Same-tab web redirect** (0.30.0): the browser part signs in by going to Google or Apple in the same tab and returns with the token in the URL fragment: no popup, no Apple script. The fragment is removed from the address before anything else happens.

Structure and data flow are drawn in [function-diagram.md](docs/function-diagram.md), [data-flow.md](docs/data-flow.md) and [state-diagram.md](docs/state-diagram.md); every part reproduces the shared test vectors in `vectors/`.

## How it compares
| | **login-billing** | Auth0 / Firebase + Stripe | Custom auth database + Stripe |
|---|---|---|---|
| Customer PII on your server | **Zero**, not even encrypted | E-mail, name, payment ids | E-mail, name, payment ids, password verifiers |
| Central auth server to operate or breach | **None**: an embedded library | Required | Required |
| Billing and webhook sync | App Store and Google Play only; **no Stripe, no webhooks** | Stripe and webhooks to keep subscription state in sync | Stripe and webhooks to keep subscription state in sync |
| Cross-OS login and purchase sharing | **Direct LAN QR + keyholes** across iOS, macOS, Android, Windows, Linux and Web | An account in a central database; purchase state synced by your backend | An account in your database; purchase state synced by your backend |
| Screen placement and device replacement | **Built-in interactive guide**, Option A and 3 mandatory rules | You design it | You design it |

## 5 Product Patterns at a Glance
The [live guide](https://login-billing.kitepon.dev/screen-placement/) shows every pattern on a simulated screen.

| Pattern | Server | Who pays | Shape |
|---|---|---|---|
| **1. Hosted + server billing** | The operator hosts it | The user pays for the server's use, in the app | Local form + keyholes; parent one layer, child two layers |
| **2. Self-hosted + app billing** | The user hosts it for free | The user pays in the app, through the store | The same layout; the user's server never sees billing |
| **3. Hosted + phone-only billing** | The operator hosts it | The parent phone alone | Layer 1 parent button only, no child join; device replacement still mandatory |
| **4. Hosted + team billing** | The operator hosts it | One representative phone pays for the team | [Team model](docs/team.md): invite page and QR, not the personal parent/child QR |
| **5. Standalone PC, one-time purchase** | None: no server, no account | The user pays once, through Steam, the Microsoft Store or direct (`lbp5` license) | `pc/` (`login_billing_pc`, contract 1.72 to 1.76 section 13); no parent/child QR and no store of ours: Patterns 1 to 4 bill only through the App Store and Google Play |

**.NET scope:** the .NET parts (Android and desktop) cover Patterns 1 to 3 (local form and keyholes). The team model of Pattern 4 has a client in the web part, Swift and Kotlin/Android only; there is no .NET `TeamClient`. Pattern 5 is the `pc/` DLL, not a .NET package.

## Quick start
Server (TypeScript; Node >= 22 or workerd). The server knows a device only by its own key:
```ts
import { createKeyholes, MemoryKeyholeStore } from "@kitepon/login-billing/server";

const keyholes = createKeyholes({
  appId: "com.example.app",
  origin: "https://api.example.com",
  store: new MemoryKeyholeStore(), // tests only: give your own KeyholeStore with an atomic write
});

// Mount `handle` for keys/start, keys/accept, keys/admit, keys/me, keys/leave, ... (path exactly as received: the prefix is signed)
// (A team server also passes url and tls to teams.handle: with an https origin, team/key answers only over TLS.)
const response = await keyholes.handle({ method, path, headers, body, url, tls });
// On your own routes: who is calling?
const { entry, key, role } = await keyholes.verify({ method, path, headers, body });
```
Web page as a child (same-tab redirect, no popup):
```ts
import { BrowserDevice, IndexedDbKeyStore } from "@kitepon/login-billing/web";

const appId = "com.example.app";
const device = new BrowserDevice(appId, new IndexedDbKeyStore(appId), { keysUrl: "https://api.example.com/p/keys/" });
const redirect = { provider: "google", clientId: "<web client id>", redirectUri: location.origin + "/login" } as const;

button.onclick = () => device.startRequest(redirect); // the tab goes to Google, then comes back
const request = await device.finishRequest();        // on the return page: { id, qr, svg }, or undefined
if (request) show(request.svg);                        // the parent's phone reads this QR
```
Desktop as the wanting device (C#) and the parent phone (Swift, Kotlin):
```csharp
var local = new DesktopLocal(new LocalConfig(audiences, googleDesktopClientId, appleRules, playRules,
    GoogleClientSecret: googleDesktopClientSecret), LocalStore.ForApp("YourApp"));
using var req = await local.MakeRequestAsync("google"); // one sign-in, then the QR
Show(req.Qr);
var paid = await req.AwaitPaidAsync();                  // the parent's reply, the store proof checked
```
```swift
let answer = try await form.answer(qr: scannedText) { await askThePerson() } // Swift: the parent phone
```
```kotlin
val answered = local.answer(activity, scannedText) { askThePerson() }        // Kotlin (AndroidLocal): the parent phone
```
Every call, option and flow is in the [integration guide](docs/integration.md).

## Screen placement and device replacement

<p align="center"><a href="https://login-billing.kitepon.dev/screen-placement/"><img src="https://raw.githubusercontent.com/kitepon/login-billing/main/.github/simulator-layer1.png" width="100%" alt="The interactive screen placement simulator, contract 1.76: Layer 1 is two buttons, start or resume on this device and join from another device, with no Apple or Google sign-in button and a short footnote below both"></a></p>

Where the sign-in buttons go is part of the contract, because a wrong layout makes people sign in twice or hides the way to join. The short form (full text: [docs/screen-placement.md](docs/screen-placement.md), live demo: https://login-billing.kitepon.dev/screen-placement/):
- **Parent: one layer, no sign-in to start, one tap to the store's purchase sheet (1.73, 1.74, 1.75).** On a phone or tablet, Layer 1 is a pure two-choice screen: "start or resume on this device" (it reads the store first, then opens the App Store / Google Play purchase sheet **directly**, with no app modal or consent checkbox in between, and starts with an unbound device key, `ensureUnboundKey()`) beside "join from another device". **No Apple or Google sign-in button stands on Layer 1.** The parent signs in for the first time later, in Settings, when it adds another device: that sign-in binds the same key in place. Show a spinner during store and network work and put every error beside the button pressed. A footnote of at most two lines strictly **below both buttons**, never between them (zero-personal-information policy, accurate to your pattern, plus Terms and Privacy links) is all the disclaimer Layer 1 carries. Layer 2 is pure child joining (Apple, Google, Back): **no hand-over toggle, checkbox, link or button on Layer 1 or Layer 2**; a replacement phone joins as a child first, and the hand-over and the lost-parent recovery live only in Settings. If your product offers a store introductory free period, announce it in one line directly under the start button, matching the store's offer exactly.
- **Child: two layers.** The join button opens a screen offering **both Apple and Google**; the chosen vendor calls `makeRequest(provider)` once and shows the QR with a copyable code and the parent-camera guidance. Web, Windows and Linux show only this child path.
- **Beside every QR, show a code the person can copy (contract 1.70).** So the step still works where the other device has no camera.
- **Device replacement, Option A (mandatory for every product).** If the parent and every child device are lost, the server-side data cannot be recovered; the store subscription stays with the store. A product therefore MUST: (1) say so in a footnote of at most two lines below the Layer 1 buttons, with Terms and Privacy links, never in a modal or checkbox before the purchase sheet: on Pattern 1 (operator-hosted) that all-devices-lost means the server data cannot be recovered, because of the policy of holding no personally identifiable information on the server, encrypted or not; on Pattern 2 (user-hosted, such as BellTeam) never that warning (the data is on the user's own server and the subscription restores from the store); and recommend a backup child device after set-up, in Settings; (2) offer the QR parent handover `makeRequest(provider, handOver = true)` in Settings only; (3) offer child-to-parent promotion `recoverParent`, on the store-capable parts only (iPhone, iPad, Mac, Android): Windows, Linux and the browser can never be a parent and have no hand-over or recover.
- **A team member's own second device (contract 1.77).** `authorizeReplacement(team)` on a signed-in device gives a one-time, ten-minute reference; the product shows it as a `#lbs1:` link or QR and the new device calls `recover`. It never admits a new member (that stays the `#lbi1:` invite). See the [integration guide](docs/integration.md).

## Supported platforms and release artifacts
Each release on [GitHub Releases](https://github.com/kitepon/login-billing/releases) carries the artifacts below and their **SHA-256** in the notes (GitHub shows each asset's digest too). Pin one release by tag and verify the checksum before you use it.

| Platform | Artifact | Install |
|---|---|---|
| Server / browser (TypeScript, Node >= 22, workerd) | `kitepon-login-billing-X.Y.Z.tgz` | `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`; imports `@kitepon/login-billing/server`, `/web`, `/window-broker` |
| iOS 17, macOS 14 (Swift) | tag `vX.Y.Z` | Swift Package Manager, exact version `X.Y.Z` of `https://github.com/kitepon/login-billing` |
| Android (Kotlin, minSdk 26) | `login-billing-core-X.Y.Z.jar`, `login-billing-android-X.Y.Z.aar` | add the assets as local dependencies, plus the Maven dependencies below |
| .NET Android (net10.0-android) | `Kitepon.LoginBilling.Android.X.Y.Z.nupkg` | local NuGet feed; see the [integration guide](docs/integration.md) |
| Windows / Linux (.NET 10) | `Kitepon.LoginBilling.Desktop.X.Y.Z.nupkg` | local NuGet feed with the same package source mapping |
| Windows x64 standalone PC app (Pattern 5) | `login-billing-pc-win64-X.Y.Z.zip` | `login_billing_pc.dll` with C, C++ and Python wrappers; see [pc/README.md](pc/README.md) |
| Static pages | `apple-return-X.Y.Z.html` | the Apple return page, served at `https://login-billing.kitepon.dev/apple-return` |

A local jar or AAR carries no dependency list, so an Android app that uses them adds these itself:
```kotlin
implementation("androidx.credentials:credentials:1.6.0")
implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
implementation("com.google.android.libraries.identity.googleid:googleid:1.2.1")
implementation("com.android.billingclient:billing-ktx:9.1.0")
implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
implementation("androidx.browser:browser:1.10.0")
implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
implementation("org.jetbrains.kotlin:kotlin-stdlib:2.4.21")
```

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

The repository layout: `js/src/server`, `js/src/web`, `apple/`, `android/core`, `android/android`, `android/dotnet`, `desktop/`, `site/` and `pages/` (the static site: 43-locale templates and the files copied as they are), `vectors/`, `docs/`. `docs/architecture/modules/*/module.json` maps each file to a module and its provided and used ports. See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License
[MIT](LICENSE) © 2026 kitepon
