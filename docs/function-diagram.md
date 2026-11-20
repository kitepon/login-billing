# Function diagram

Source contract: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/library-contract.md (version 1.3) and design-qr-pass.md. This file is the library's own diagram; code follows it.

## Parts
| Part | Runs in | Owns | Never |
|---|---|---|---|
| server (`js/src/server`) | the product's server process (Node >= 22 or workerd) | id-token check, K, store asking, pass issue/check/renew, QR handoff, refused pass ids, per-K memory | writes anything but handoff slots and refused ids; logs anything but error codes |
| web (`js/src/web`) | browser, or a desktop JS client | start a handoff, show QR / short code / check number, wait for the pass, send authorized requests | reads the cookie pass (it is HttpOnly) |
| apple (`apple/`) | iPhone / iPad / Mac app | Sign in with Apple, StoreKit 2 purchase with the mark, receipt, Keychain pass, QR scan or short code, approve, linked devices, stop | offers any other sign-in; logs or puts into an error anything but a wire code |
| android core (`android/core`) | JVM (Android and Linux Kotlin clients) | wire client (HttpURLConnection), pass store and linked devices store interfaces, store device (sign-in, receipts, approve, stop), other device (start, wait, authorized request), QR / short code parsing | uses Android APIs; logs or puts a token, pass, subject, e-mail, name or purchase token into an error |
| android (`android/android`) | Android app | Google sign-in (Credential Manager), Play Billing with the mark, Keystore-backed pass store, linked devices in app storage, QR scanner, facade | offers any other sign-in; acknowledges or consumes a purchase (the server does) |
| product (not in the library) | - | what is sold, prices, screens and wording, content under K, readiness checks, its own routes, the storage adapter, the credit callback for consumables | - |

## Server modules
| Module | Functions | Depends on |
|---|---|---|
| crypto.ts | b64url, hmacSha256, aesGcm seal/open, ES256/RS256 sign and verify, sha256 | WebCrypto |
| k.ts | deriveK(provider, subject) -> K (lowercase UUID), purchaseMark = K | crypto |
| pass.ts | sealPass, openPass (current key, then previous), expiry and renewal rules | crypto |
| idtoken.ts | verifyIdToken(provider, token, audiences, nonce) -> sub only | crypto, fetch (JWKS) |
| googlecode.ts | subjectFromGoogleCode(config, code): token-endpoint exchange, refusal on e-mail scope/claims, revoke of access/refresh tokens (id-only route, off unless signIn.googleCode is set) | idtoken, fetch |
| stores/apple.ts | App Store Server API JWT; subscription statuses; transaction info; state mapping; mark | crypto, fetch |
| stores/google.ts | service-account OAuth token; subscriptionsv2.get; products.get; acknowledge; consume; state mapping; mark | crypto, fetch |
| answers.ts | per-ref store answer cache (10 min), last answer when the store is unreachable, per-K memory (known, onNone) | - |
| storage.ts | Storage interface { get, put(key, value, ttlMs), delete }, MemoryStorage | - |
| handoff.ts | start, approve, confirm, take, attempt counting | storage, crypto |
| core.ts | createLoginBilling(config): signIn, attachReceipt, check, handoffStart, handoffApprove, handoffConfirm, handoffTake, refuse, deriveK, known, onNone | all above |
| handler.ts | handle(request) -> Response or undefined (wire v1 under the prefix); authenticate(request) for the product's own routes; cookie carrier and Origin check | core |

## Server functions (contract section 2)
| Function | Input | Output | Fails with |
|---|---|---|---|
| signIn | provider, idToken, nonce?, receipts[]?, deviceLabel? | pass, k, purchaseMark, entitlements[], credited[] | signin_invalid, receipt_invalid, receipt_other_account |
| attachReceipt | pass, receipts[] | pass, entitlements[], credited[] | pass_*, receipt_invalid, receipt_other_account |
| check | pass | k, entitlements[], renewedPass? | pass_invalid, pass_expired, pass_refused |
| handoffStart | deviceLabel | slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt | - |
| handoffApprove | pass, slotId or shortCode | slotId, deviceLabel, checkNumber | pass_*, no_entitlement, slot_gone, rate_limited |
| handoffConfirm | pass, slotId | issuedPassId | pass_*, no_entitlement, slot_gone |
| handoffTake | slotId, takeSecret | pending, or pass | slot_gone |
| refuse | pass, passId | ok | pass_* |
| signOut | pass | ok (own pass id refused) | pass_* |
| stopAllOthers | pass | own pass re-issued (login start = now); every older pass of the same K refused | pass_* |
| deriveK | provider, subject | K | - |
| known | K | active, none, unknown | - |
| onNone | callback(K) | - | - |

## Configuration
signIn audiences (Apple bundle ids, Google client ids); stores (Apple bundleId, appAppleId, issuerId, keyId, private key; Google packageName, service account); products [{productId, store, kind}]; kKey; passKeys {current, previous?} with key ids; exemptK[] and exempt productIds (default: every subscription and one_time product); billing "store" or "off"; durations (pass 14 d, renew 24 h, store answer 10 min, handoff 5 min); storage; credit callback (consumables only); cookie {name, path "/" by default}, allowed origins; fetch (injectable for tests).

## Apple modules (`apple/Sources/LoginBilling`)
| File | Public API | Depends on |
|---|---|---|
| LoginBillingError.swift | `LoginBillingError(code, status)`: the wire code and HTTP status (status 0 = raised on the device: `network`, `bad_response`, `bad_request`, `not_signed_in`, `signin_cancelled`, `signin_failed`, `product_unknown`, `purchase_unverified`; `keychain` carries the OSStatus). Its text is the code. | - |
| PassStore.swift | `PassStore` (read/write/delete by account), `KeychainPassStore(service:accessGroup:)` (generic password, AfterFirstUnlockThisDeviceOnly), `InMemoryPassStore`, `LinkedDevice {passId, deviceLabel, date}` | Security |
| WireClient.swift (internal) | POST signin, receipt, handoff/approve, handoff/confirm, refuse, stop-all-others, signout; Bearer pass from the store; renewed pass from `Login-Billing-Pass` is stored; `{error}` bodies become `LoginBillingError` | PassStore, URLSession |
| AppleSignIn.swift | `AppleSignIn.authorize(anchor:)` -> (idToken, raw nonce): ASAuthorizationAppleIDRequest, no scopes, nonce = SHA256 hex of a random raw nonce | AuthenticationServices, CryptoKit |
| Purchases.swift (internal) | pending receipts (currentEntitlements + unfinished), buy with `appAccountToken` = K, finish | StoreKit |
| StoreKitHost/ (tests only) | empty host app + StoreKit tests with `LoginBilling.storekit` (monthly, unlock): SKTestSession needs an app process | StoreKitTest |
| QRScannerView.swift (iOS) | `QRScannerView(onPayload:)`: SwiftUI view, VisionKit, QR only | VisionKit |
| LoginBillingClient.swift | the actor `LoginBillingClient(baseURL:store:configuration:)`: functions of the next table; `parseHandoffInput` | all above |

## Client functions (contract section 3)
| Part | Functions |
|---|---|
| apple, android | signIn(), pass, entitlements, purchase(productId), refresh(), approveQr(payload or shortCode, confirm), linkedDevices(), stop(passId), stopAllOthers(), signOut() |
| apple (Swift) | `signIn(anchor:deviceLabel:)` (also `signIn(idToken:nonce:receipts:deviceLabel:)` for after the UI), `pass`, `k`, `entitlements`, `credited`, `purchase(_:) -> PurchaseResult`, `refresh()`, `approveQr(_:confirm:) -> LinkedDevice?`, `linkedDevices()`, `stop(passId:)`, `stopAllOthers()`, `signOut()` |
| web | createWebClient({ baseUrl, carrier: "cookie" (browser) or "bearer" (desktop, with the product's PassStore) }): startLogin(deviceLabel) -> { qrPayload, shortCode, checkNumber, expiresAt }, waitForPass(signal?), pass(), authorizedRequest(input, init), signOut(); qrSvg(payload) renders the QR (qrcode-generator, MIT); slotIdFromQr(payload) |

## Android part (package `dev.kitepon.loginbilling`)
Errors: `LoginBillingException(code, status)`; the message is the code. Codes are the wire codes plus local ones with status 0: `unreachable` (no HTTP answer), `bad_request` (input rejected before sending), `pass_invalid` (no pass stored / not signed in), `signin_cancelled`, `signin_failed`, `billing_unavailable`, `purchase_failed`, `scan_failed`.

| File | Public API |
|---|---|
| core `Wire.kt` | `WireClient(baseUrl)`: `call(path, body, serializer, pass?)` -> `Reply<T>(value, renewedPass?)`; `request(url, method, body, pass?)` -> `HttpResult(status, body, renewedPass?)`; `LoginBillingException`; data classes `Receipt`, `Entitlement`, `Credited`, `SignInResult`, `ReceiptResult` |
| core `Stores.kt` | `PassStore { get, set, delete }`, `LinkedDevicesStore { list, add, remove }`, `LinkedDevice(passId, label, linkedAt)`, `MemoryPassStore`, `MemoryLinkedDevicesStore`, `LinkedDevices.encode/decode` |
| core `Qr.kt` | `Handoff.parse(input)` -> `SlotId(id)` or `ShortCode(code)` (else bad_request); `Handoff.normalizeShortCode` |
| core `Devices.kt` | `StoreDevice(wire, passStore, linked)`: `signIn(provider, idToken, nonce, receipts, deviceLabel)`, `attachReceipts`, `approve(input, confirm)` -> issued pass id or null, `stop(passId)`, `stopAllOthers()`, `signOut()`, `pass`, `entitlements`. `OtherDevice(wire, passStore)`: `startLogin(label)` -> `LoginStart`, `waitForPass()`, `authorizedRequest(url, method, body)`, `signOut()` |
| android `GoogleSignIn.kt` | `GoogleSignIn.idToken(activity, serverClientId, nonce)` -> id token string only |
| android `GoogleAuthCode.kt` | id-only route (switch, off by default): `GoogleAuthCode.authorize(activity, webClientId)` -> `Step.Code` or `Step.Resolution(pendingIntent)`, `codeFrom(activity, data)`; scope "openid" only, previously granted scopes opted out. Facade: `authorizeIdOnly`, `signInIdOnly(code)`; core `StoreDevice.signInWithAuthCode` |
| android `KeystorePassStore.kt` | `KeystorePassStore(context)` (AES/GCM key in AndroidKeyStore, ciphertext in SharedPreferences), `PrefsLinkedDevicesStore(context)` |
| android `PlayBilling.kt` | `PlayBilling(context, device)`: `productDetails`, `purchase(activity, productDetails, k)`, `refresh()`, `receipts()`; `receiptsOf(PurchaseInfo list)` (the app never acknowledges or consumes) |
| android `QrScanner.kt` | `QrScanner.scan(context)` -> raw payload or null (cancelled) |
| android `AndroidLoginBilling.kt` | facade: `signIn`, `pass`, `entitlements`, `purchase`, `refresh`, `scanQr`, `approveQr`, `linkedDevices`, `stop`, `signOut` |

Kept on the device: the pass (Keystore-backed), K (plain app storage; it is the purchase mark, not a secret), the linked devices list (plain app storage). Sign-out is local only after the server answered or said the pass is already dead (`pass_*`); a network failure keeps the pass so the call can be retried.

