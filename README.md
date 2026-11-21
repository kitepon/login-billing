# login-billing

Shared login and billing library for kitepon products. It implements Mint's public contract (version 1.19) and the "receipt-on-device login with QR passes" mechanism:
Apple/Google sign-in only, App Store / Google Play only, and nothing about login or billing is written on the server except short-lived handoff slots and refused pass ids.

| Part | Path | Form |
|---|---|---|
| server | `js/src/server` | TypeScript ESM, WebCrypto + fetch only (Node >= 22, workerd) |
| testing | `js/src/testing` | test-only entry of the same package: fake sign-in keys and store answers |
| web | `js/src/web` | browser / desktop entry of the same npm package |
| apple | `Package.swift`, `apple/` | Swift package (iOS 17, macOS 14) |
| android | `android/core`, `android/android` | Kotlin JVM core + Android library |
| android .NET | `android/dotnet` | facade over the android part + C# layer, a NuGet package for .NET Android apps |

Diagrams (the source of truth for structure, updated before code): [function diagram](docs/function-diagram.md), [data flow](docs/data-flow.md), [wire contract v1](docs/wire-v1.md). Test vectors: `vectors/`.

## Using it in a product
Pin one release and its checksum:
- npm: `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`, then check the sha256 in the release notes. Private repo: download with `gh release download` and vendor the tgz.
- Swift: add the package at tag `vX.Y.Z` (exact version).
- Android: the `.aar` / `.jar` assets of the release, verified by sha256.
- .NET Android (net10.0-android, SupportedOSPlatformVersion 26 or higher): download `Kitepon.LoginBilling.Android.X.Y.Z.nupkg`, check its sha256, put it in a folder listed as a package source in your nuget.config, and add one `<PackageReference Include="Kitepon.LoginBilling.Android" Version="X.Y.Z" />`. Its NuGet dependencies (AndroidX Credentials, Play Billing, Play services, Kotlin) come with it. Do not also reference Xamarin.Android.Google.BillingClient yourself at another version, and do not keep your own Play Billing code (one BillingClient per app). Use `new Kitepon.LoginBilling.LoginBilling(context, serverClientId, baseUrl)` once per app; every call is a Task, failures are `LoginBillingException(Code, Status)`. For your own HttpClient use `new HttpClient(lb.CreateHttpHandler())`. The handoff calls (QR login) are not in the .NET part yet.

## Boundaries
Canonical text: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/boundaries.md (Owner, 2026-11-20 10:12 JST).
- This repository is Purika's only (taken over from Prim on 2026-11-21 by the Owner's instruction). Purika never edits, deploys or configures a product and never changes the contract or the design.
- Products use a released version pinned by version and checksum, unchanged. They never fork, patch, copy or reach into the library's internals, and never re-implement the mechanism beside it.
- Change requests are not taken from products here (no issues or PRs from product teams). A need, a bug or a disagreement goes to Mint as one message: Mint rules, Purika builds, a release follows.

## Rules for this repository
- No product code, no secrets, no real store data. Recorded store answers in `vectors/` are synthetic shapes.
- The library never logs an id token, a provider subject, an e-mail, a name, an address or an IP address. Errors carry codes only.

## Testing a product
`import { createTestKit } from "@kitepon/login-billing/testing"`. Pass `kit.fetch` and `kit.appleStore(...)` / `kit.googleStore(...)` to `createLoginBilling`, put fake purchases into `kit.apple` / `kit.google`, and make id tokens with `kit.appleIdToken` / `kit.googleIdToken`. Your tests then run the same server paths as production, offline. Use it in tests only.

## Your own HTTP client
authorizedRequest is the simple path. A product that keeps its own HTTP stack uses passHeader(url) and noteResponse(...) instead: docs/own-http-stack.md has an OkHttp interceptor, URLSession and fetch. The JVM core's authorizedRequest cannot send PATCH, a HttpURLConnection limit; send PATCH through your own stack.

## Product duties (read before embedding)
- A GET or HEAD route never changes state. The cookie check lets a same-origin GET/HEAD without an Origin header through (contract 1.9 section 4); anything that changes state must be POST (or another non-GET method), which browsers send with Origin.
- Per-caller limits (contract 1.21, 0.10.1): the server part limits signin/nonce, handoff/start, websignin/start, prove/take and ticket/check itself, counted with Storage.hit. On Cloudflare the caller is CF-Connecting-IP; behind your own proxy pass createHandler({ caller: (request) => <the address your proxy vouches for> }). Numbers: config.limits.
- Storage (contract 1.20, 1.21): it must offer take(key), one read-and-delete call, and hit(key, limit, windowMs), a counter in a fixed window. Every one-use record (sign-in nonce, ready handoff slot, web-login state and record, proof code) is spent by it; a get followed by a delete let two parallel requests both pass (0.7.2). On workerd use the library's storage: export `LoginBillingStorageObject` (or a subclass with other `budgets`) as a Durable Object class, bind it, and pass `durableObjectStorage(env.BINDING)` as config.storage. It keeps a budget per record kind (a full kind answers rate_limited for that kind only; refused ids and notBefore have none). MemoryStorage is for single-process servers and tests only.
- Web sign-in (contract 1.20): give config.webSignIn { publicOrigin (your https origin; the callback is publicOrigin + prefix + "/websignin/callback", register it at Google and Apple), google { clientId, clientSecret } (a Web client), apple { servicesId (in your apps' team, or the same person gets another K), teamId, keyId, privateKey }, returns { loopback, links, sessionSchemes } }. The library adds the web client ids to the accepted audiences itself. Only the configured return forms are ever redirected to.
- oldHandoff (contract 1.20, default "on"): turn it off once your installed apps all sign in; handoff/start without a pass is then refused, and the relayed approval (SEC-059) closes for your product.
- Web sign-in on a device (contract 1.20, section 3; JVM and android from 0.11.0): a JVM or desktop app calls `signInWeb(provider, LoopbackReturn(), openBrowser)`, where openBrowser opens the system browser (never an embedded view). An Android app passes `webReturn` (a verified https App Link with `.well-known/assetlinks.json` on that domain, or a scheme only the Auth Tab sees) to AndroidLoginBilling, calls `registerWebReturn(activity)` in onCreate, and hands an App Link intent to `onWebReturn(intent)` when the browser has no Auth Tab. From the Chrome documentation (t4v): a scheme return is matched by its scheme only (no host or path), and only Chrome 137+ has the Auth Tab; with a browser without it a scheme return cannot come back safely and the login ends with return_not_received, so prefer the App Link (it works in both, the closed tab still answers signin_cancelled). The aar declares the CustomTabsService query itself. Nothing can be typed in: a return that never comes ends in return_not_received, and the person signs in with that machine's own browser.
- Desktop .NET (Windows, Linux; 0.14.0): `Kitepon.LoginBilling.Desktop.X.Y.Z.nupkg` (sha256 in the notes). `new DesktopLoginBilling(baseUrl, FilePassStore.ForApp("YourApp"))`; `await SignInWebAsync("google" or "apple")` opens the system browser (give `openBrowser` only to open the system browser another way, never an embedded view) and waits on 127.0.0.1 for the return; the pass is kept with DPAPI on Windows, as an owner-only (0600) file elsewhere. `StartLoginAsync` / `WaitForPassAsync` receive the phone's contract (null when already entitled), `ProveStartAsync` for a user's own server, `CheckAsync`, `CreateHttpHandler()`, `SignOutAsync`. No paste field: return_not_received means "sign in with this machine's own browser". Not yet: checked handoff payloads (1.17).
- Apple (0.12.0): pass `webReturn: WebSignInReturn(link:scheme:)` to LoginBillingClient (the link as an associated domain of the app, the scheme for systems below iOS 17.4 / macOS 14.4; both listed at the operator) and call `signInWeb(provider: "google", anchor:)`.
- Signed devices and approvals (1.20): a store pass never starts a QR login (signed_in, before any request, as before 1.20); a signed pass starts one, and `startLogin` answers null when it already has access; `approve` (Android, Swift) / `approveQr` (JVM core) answer Approved, Declined or NotNeeded; show NotNeeded as "already has access". The two-argument approveQr forms are deprecated.
- Proof to a user's own server (contract 1.20): prove/start (the app, with its store or signed pass) and prove/take (the user's server, anonymous, once). The ticket from prove/take is not a pass; you may send it to another origin of yours (a push relay), whose one power is ticket/check.
- deviceLabel must not contain a person's name. Use the model ("iPhone", "Chrome on Windows"), not the device name the user typed.
- Phone parts: call start() at launch and on foreground, so late purchases reach the server.
- Handoff payloads (contract 1.17): a QR or short-code login can carry one payload each way (at most 1024 bytes), checked end to end with a secret the server never sees. Give your payload to startLogin and read the approver's from waitForPass; give yours to approveQr and read the starter's in the confirm step. A failed check is binding_failed and no login happens. The approving apps must move to this version before any starter asks for a payload. What the payload means (and that a natively signed-in device passes through no handoff) is yours to handle.
- Checked QR (contract 1.17): show the "lbq2:" payload bare and read it only with the library's scanner. Never wrap it in a link (only the plain "lbq1:" payload may be wrapped), never log or send a checked LoginStart, QR payload or typed code: they carry the secret.
- Pass id (contract 1.18): check answers k, kind, passId, entitlements and renewedPass; treat passId like the account number (never logged, kept only as content under K, deleted with the account). onPassEnded (1.19) tells you when the server ended a login: { k, passId } or { k, allExcept }; it is not called for an expiry.
- Lost or stolen phone (contract 1.14, 1.16): stopAllOthers is a sign-in (Apple or Google sheet) that stops every other login of the account in the same call; a pass alone cannot do it. On a device that holds an account it stops that account only: another account on the sheet answers account_mismatch and nothing changes (tell the person to sign in with the right account, or sign out first). A confirm screen for a QR login says to approve only a login the person started on a device in front of them that shows the same number; the label is the name that device gave itself.
- Pass answers (contract 1.15): the phone parts apply an answer only while the sign-in it was sent under is still the device's; an answer of an earlier sign-in answers pass_changed and changes nothing. Two calls of one sign-in never cause pass_changed. With your own HTTP stack always hand noteResponse the Authorization value you sent.
- Purchases of another account (contract 1.13): purchase() answers the server's word (attached, other account, not yet confirmed, invalid, ended); show other_account as a failure with its cause and the way out, never as bought. otherAccountProducts lists such purchases on the device. Never finish, hide or delete them yourself: they leave when their account signs in on the device or their contract ends. A test server never shares the production kKey and buys only under conformity (a), (b) or (c) of the contract.
- Phone parts, other OS (contract 1.10): a phone app can also be logged in by a phone of the other store with startLogin(deviceLabel) and waitForPass(), as the web part. Read passKind: with a handoff pass hide buying and the store-device screens (approve, linked devices, stop); those calls refuse with not_store_device. To buy with this phone's own store the person signs out and signs in natively (another account).
- Android: the library keeps its data out of backups (noBackupFilesDir and the Keystore). Do not add it back through your own backup rules.

## Development
- JS: `cd js && npm ci && npm test` (build + node --test; `npm run test:workerd` runs the handler under workerd).
- Kotlin: `cd android && ./gradlew test` (JDK 21, Android SDK platform 36).
- .NET Android: `android/dotnet/build.sh` (needs dotnet 10 with the android workload): facade tests, the .nupkg in `android/dotnet/out`, and a Release build of the sample with R8 warnings on.
- Swift: `swift test` on a Mac (no signing); StoreKit and Keychain tests need an app process: `cd apple/StoreKitHost && xcodebuild test -project StoreKitHost.xcodeproj -scheme StoreKitHost -destination 'platform=iOS Simulator,name=<device>' CODE_SIGNING_ALLOWED=NO` (the Keychain test runs only with a signed host and `TEST_RUNNER_LB_KEYCHAIN_TEST=1`).
