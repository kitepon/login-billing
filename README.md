# login-billing

Purpose (the Owner, 2026-11-24): zero risk of a customer's personal data leaking. 「持っていないものは漏れない」「サーバーで情報は持たない」「顧客に関する情報をサーバーで持たない」 For login and billing, no server keeps, passes or records anything about a customer. Check every change against it.

Shared login and billing library for kitepon products, to Mint's public contract (version 1.55). Every device signs in by itself with Apple or Google; the paid check is settled between the person's own devices by a QR over the same network (the same LAN) (the local form, docs/local-form.md); a product that has a server keeps only keyholes there (public keys and roles, docs/keyholes.md) and never checks a sign-in or a payment. App Store and Google Play only.

0.23.0 removed the operator form (server sign-in, pass, check, store verification, web sign-in, the handoff QR lbq1/lbq2) and the self-hosted home form. 0.22.x keeps them for products that have not moved; a product that still uses them stays on 0.22.x until it has moved.

| Part | Path | Form |
|---|---|---|
| server | `js/src/server` | TypeScript ESM, WebCrypto only (Node >= 22, workerd): keyholes only (npm export `./server`) |
| apple | `Package.swift`, `apple/` | Swift package (iOS 17, macOS 14) |
| android | `android/core`, `android/android` | Kotlin JVM core + Android library |
| android .NET | `android/dotnet` | facade over the android part + C# layer, a NuGet package for .NET Android apps |
| desktop .NET | `desktop/` | C# for Windows and Linux (.NET 10) |
| pages | `pages/` | the static site: the Apple return page, `/join/`, the well-known files |

Diagrams (the source of truth for structure, updated before code): [function diagram](docs/function-diagram.md), [data flow](docs/data-flow.md), [state diagram](docs/state-diagram.md); the wires: [local form](docs/local-form.md), [keyholes](docs/keyholes.md). Test vectors: `vectors/`. The Apple return page: `pages/apple-return.html`, placed at https://login-billing.kitepon.dev/apple-return.

## Using it in a product
Pin one release and its checksum, and use only the local form (below) and keyholes:
- npm: `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`, then check the sha256 in the release notes. Private repo: download with `gh release download` and vendor the tgz.
- Swift: add the package at tag `vX.Y.Z` (exact version).
- Android: the `.aar` / `.jar` assets of the release, verified by sha256.
- .NET Android (net10.0-android, SupportedOSPlatformVersion 26 or higher): download `Kitepon.LoginBilling.Android.X.Y.Z.nupkg`, check its sha256, put it in a folder listed as a package source in your nuget.config, map our ids to that source only (as android/dotnet/sample/nuget.config does; without it NuGet also asks nuget.org for our id), and add one `<PackageReference Include="Kitepon.LoginBilling.Android" Version="X.Y.Z" />`. Its NuGet dependencies (AndroidX Credentials, Play Billing, Play services, Kotlin) come with it. Do not also reference Xamarin.Android.Google.BillingClient yourself at another version, and do not keep your own Play Billing code (one BillingClient per app). Use `new Kitepon.LoginBilling.LocalForm(...)` and the keyholes classes once per app; every call is a Task, failures are `LoginBillingException(Code, Status)`.
- Desktop .NET: `Kitepon.LoginBilling.Desktop.X.Y.Z.nupkg` (sha256 in the notes), restored from your own folder feed with the same packageSourceMapping.
- Every part has the same local form and keyholes; the API per language is in docs/function-diagram.md.
- Phone and own-store purchases are the local form's (`ownPurchases`, `purchase`); the library keeps no server-side purchase, pass or account.

## Boundaries
Canonical text: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/boundaries.md (Owner, 2026-11-20 10:12 JST).
- This repository is Purika's only (taken over from Prim on 2026-11-21 by the Owner's instruction). Purika never edits, deploys or configures a product and never changes the contract or the design.
- Products use a released version pinned by version and checksum, unchanged. They never fork, patch, copy or reach into the library's internals, and never re-implement the mechanism beside it.
- Change requests are not taken from products here (no issues or PRs from product teams). A need, a bug or a disagreement goes to Mint as one message: Mint rules, Purika builds, a release follows.

## Rules for this repository
- No product code, no secrets, no real store data. Recorded store answers in `vectors/` are synthetic shapes.
- The library never logs an id token, a provider subject, an e-mail, a name, an address or an IP address. Errors carry codes only.


## Development
- JS: `cd js && npm ci && npm test` (build + node --test of keyholes and the Apple return page; `npm run test:workerd` runs the keyholes handler under workerd).
- Kotlin: `cd android && ./gradlew test` (JDK 21, Android SDK platform 36).
- .NET: `android/dotnet/build.sh` (needs dotnet 10 with the android workload): facade tests, the .nupkg in `android/dotnet/out`, and a Release build of the sample with R8 warnings on; `desktop/build.sh`: the desktop self-check and the pack.
- Swift: `swift test` on a Mac (no signing).

## The local form (0.20.0, contract 1.36): two devices, no server
For a product whose users keep no account anywhere: the device that wants in (Windows, Linux, a second phone or tablet) shows a QR; the person's phone, signed in with Apple or Google and holding the purchase, reads it and answers directly over the same network (the same LAN); the device checks the store's own signed proof and opens. The rules: docs/local-form.md; the API per language: docs/function-diagram.md, "The local form".
- Desktop (C#): `var local = new DesktopLocal(new LocalConfig(audiences, googleDesktopClientId, appleRules, playRules, GoogleClientSecret: googleDesktopClientSecret), LocalStore.ForApp("YourApp"));` (1.37: a Google client of type Desktop app needs its secret; it is not confidential, but keep it out of logs) `await local.SignInLocalAsync("google")` (or nothing, to let an iPhone sign in for it with Apple); `using var req = await local.MakeRequestAsync("google" or "apple");` show `req.Qr`; `var paid = await req.AwaitPaidAsync();` at every start `local.PaidUntil()` (null: ended or never paid: make a new QR).
- Apple on Windows, Linux or Android (1.46): give the product's Sign in with Apple Services ID (also among the audiences) and the library's return page address (`AppleServicesId`/`AppleReturnUrl` on desktop, `appleWeb` in the JVM and Android `LocalConfig`); register that address as a Return URL on your Services ID. `SignInLocalAsync("apple")` and `MakeRequestAsync("apple")` then sign in through the browser; nothing is logged. **List the Services ID in the audiences of every phone that answers the QR**, as the Google desktop client's id already is: a phone whose audiences hold only its bundle id and its Google ids refuses a child signed in with Apple on Windows, Linux or Android with `request_invalid` (the token's audience).
- Phone: `answer(qr, confirm)` (Kotlin `AndroidLocal`, C# `LocalForm.AnswerAsync`, Swift `LocalForm.answer(qr:confirm:)`). Sign the phone in first (`signInLocal`): a phone that is not signed in answers `signin_required` and opens no sheet itself (1.44).
- Routing a scanned text (1.44 F8, 0.23.0): the join link and the bare `lbq4:` go to `answer`; nothing else is the library's (a scanned `lbq1:` or `lbq2:` is not). The library's scanners (`QRScannerView` on iOS, `QrScanner.scan` on Android) hand on only those two forms. Parts with no scanner of their own: .NET Android (the product brings its scanner) and the Mac (no camera scanner; the Mac never answers a local-form QR: on an Apple account it checks its own store, and children are admitted by an iPhone or iPad).
- Your duties: declare local network access (Apple NSLocalNetworkUsageDescription; Android ACCESS_LOCAL_NETWORK and call `registerLocalNetwork` in onCreate); tell people both devices must be on the same network (the same LAN; a wired device on it counts), marked as a private network on Windows.
- Development release until the one audit; not proven until real devices run it (see the release notes).

## Setting up a product (version 1; from Approval Box's switch, 2026-11-24)
- **Testing paid features:** a purchase inside a TestFlight build is an Apple sandbox purchase and costs nothing. A tester subscribes once in the test build, and the device's own paid check passes. `freeAccounts` is for the public store version only; a test build does not need it.
- **Google sign-in on a desktop (.NET or JVM):**
  - Make a Desktop-type OAuth client in the same Google Cloud project as the product's other clients.
  - Ship its secret as app configuration: kept in the vault, never in git.
  - List that client id in the audiences of the phone that answers the QR.
  - The JVM flow (`googleDesktopTokens`) first ran for real on Approval Box's Linux app on 2026-11-24.
- **Google sign-in on Android:** the client of a debug build carries the SHA-1 of the machine that builds it. Google lets one package and SHA-1 pair live in only one Cloud project, so an old test project that holds the pair blocks a new one.
- **The QR opens from the phone's own camera (0.22.0, contract 1.49 section 11.12):** the QR the library shows is `https://login-billing.kitepon.dev/join/<your app id>#<lbq4 text>`. What a product adds:
  - Give Mint its app id, Apple Team ID and bundle ids, Android package and signing certificate fingerprints. The library's team places them in the site's `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json`.
  - Configure the app id in the local form (Kotlin and .NET `LocalConfig.appId` / `AppId`, Swift `LocalRules.appId`, desktop `LocalConfig.AppId`). A product with keyholes may leave it out: the keyholes' app id is used.
  - Apple: the associated domain `applinks:login-billing.kitepon.dev`. Android: an App Link intent filter (`autoVerify`) for `https://login-billing.kitepon.dev/join/<your app id>`.
  - The confirm screen can tell a hand-over from a child's add (1.54, 0.22.5): use the answer whose confirm is told the hello's role (`parent`: the person is handing the parent role to the wanting device; `child`; none when the hello carried none): Kotlin and android `answerWithRole`, Swift `answer(qr:confirm:)` with a `KeyholeRole?` argument, .NET Android `AnswerAsync(activity, qr, role => ...)`. The no-input confirm still works as before.
  - An in-app reader (1.53): hand every scanned text to the library's `isLibraryQR(text)` first (Kotlin core `isLibraryQR`, Swift `isLibraryQR(_:)`, desktop `DesktopLocal.IsLibraryQR`, .NET Android `LocalForm.IsLibraryQR`) and, when it is true, to answer. Never match the library's forms (`lbq4:`, the join link) yourself: they change with the library.
  - Pass the link the app is opened with to the library's answer (`answer(qr:)`, `answer(activity, qr, confirm)`, `AnswerAsync`), as the scanned text was before. Both the link and the bare text are taken.
  - A phone without the app lands on the library's static `/join/` page. It has no program and keeps no log; it says the QR is read with the product's app on the parent device.
- **Apple sign-in on a device that is not Apple's:** register https://login-billing.kitepon.dev/apple-return and its domain on the product's own Services ID. The page is the library's; a product does not host it. The same Services ID goes in the audiences of every phone that answers the QR.

## Keyholes: a product that has a server (contract 1.47 to 1.49; docs/keyholes.md)
The server knows a device by the device's own key, never by a sign-in or a payment. What a product does:
- Server: `createKeyholes({ appId, origin, store, onEvent })` from `@kitepon/login-billing/server`; mount `handle` for `keys/start`, `keys/accept`, `keys/others`, `keys/leave` (pass the full path as received: the prefix is signed); call `verify(request)` on every own route; give a `KeyholeStore` whose `write` is atomic and whose calls are serialized (`MemoryKeyholeStore` is for tests only: it does not serialize concurrent requests); act on the events (added, removed, joined, emptied), e.g. close a connection a removed key still holds. `joined` moves every key of one entry into another at once (no per-key event); read the role from `verify` at every check, since a role can change inside an entry with no event.
- At your own edge, before `handle` or `verify` (1.48): cap the request body (a few KiB; the largest body, an add, is about 0.5 KiB) and limit calls from one source. The library does not refuse a body for its size.
- One parent per entry (1.49, section 11.12): the device that started the entry, or the one the parent handed the role to. Every other device is a child, an iPad or Mac of the same Apple ID included (it still pays by its own store). The server takes an add and "sign out my other devices" only from the parent. An add with role parent hands the role over; the parent of another entry added as a child brings its devices along (`joined`).
- **The library never starts an entry on sign-in.** Call `start()` only when the person chooses "start here" on the first device. A device in no entry shows its QR from `makeRequest`, which keeps no sign-in (1.37); when the person chooses "start here", first call the request's `keepSignIn()` (C# `KeepSignIn()`, .NET Android `KeepSignInAsync()`; 1.52): it keeps that request's own sign-in with no second Apple or Google sheet and ends the request. Then call `start()`. The texts a person sees are the product's: write them on your own screens following contract 1.50 section 11.12, the guideline (the first sign-in screen, the QR screen, the "start here" choice, and what to show when `sendAdd` answers `signer_not_parent`, a QR read by a device that is not the parent). The library gives no text constants; its only own text is the static `/join/` page.
- Devices: one `DeviceKeys` per app; give the local form the keyhole setting (app id, the `DeviceKeys`, and your `KeyholeClient`'s leave; 0.22.0: no role). The hello asks for child; `makeRequest(provider, handOver = true)` asks for the parent role, on the person's own choice only. From 0.21.1 the local form itself switches the key at each sign-in it makes (another account: it leaves, deletes the key and makes a new one), so the hello always carries the key of the request's own account and a phone signs only with the key of its own sign-in. The app id is 1 to 128 UTF-16 code units. The JVM file key store sets its 0600/0700 permissions on POSIX file systems only; on Windows use the desktop part's CNG store. The first device calls `start()` on the person's choice; every other device, after the parent read its QR, sends the request's `add` with `sendAdd`. Every call to the server carries `header(...)`; "sign out my other devices" is `signOutOthers()` on a parent; account deletion calls `leave()` and deletes the key.
