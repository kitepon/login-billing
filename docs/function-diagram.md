# Function diagram

Source contract: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/library-contract.md (version 1.2) and design-qr-pass.md. This file is the library's own diagram; code follows it.

## Parts
| Part | Runs in | Owns | Never |
|---|---|---|---|
| server (`js/src/server`) | the product's server process (Node >= 22 or workerd) | id-token check, K, store asking, pass issue/check/renew, QR handoff, refused pass ids, per-K memory | writes anything but handoff slots and refused ids; logs anything but error codes |
| web (`js/src/web`) | browser, or a desktop JS client | start a handoff, show QR / short code / check number, wait for the pass, send authorized requests | reads the cookie pass (it is HttpOnly) |
| apple (`apple/`) | iPhone / iPad / Mac app | Sign in with Apple, StoreKit 2 purchase with the mark, receipt, Keychain pass, QR scan or short code, approve, linked devices, stop | offers any other sign-in |
| android core (`android/core`) | JVM (Android and Linux Kotlin clients) | wire client, pass store interface, handoff approve, linked devices model | uses Android APIs |
| android (`android/android`) | Android app | Google sign-in (Credential Manager), Play Billing with the mark, Keystore-backed pass store, QR scanner | offers any other sign-in |
| product (not in the library) | - | what is sold, prices, screens and wording, content under K, readiness checks, its own routes, the storage adapter, the credit callback for consumables | - |

## Server modules
| Module | Functions | Depends on |
|---|---|---|
| crypto.ts | b64url, hmacSha256, aesGcm seal/open, ES256/RS256 sign and verify, sha256 | WebCrypto |
| k.ts | deriveK(provider, subject) -> K (lowercase UUID), purchaseMark = K | crypto |
| pass.ts | sealPass, openPass (current key, then previous), expiry and renewal rules | crypto |
| idtoken.ts | verifyIdToken(provider, token, audiences, nonce) -> sub only | crypto, fetch (JWKS) |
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
| deriveK | provider, subject | K | - |
| known | K | active, none, unknown | - |
| onNone | callback(K) | - | - |

## Configuration
signIn audiences (Apple bundle ids, Google client ids); stores (Apple bundleId, appAppleId, issuerId, keyId, private key; Google packageName, service account); products [{productId, store, kind}]; kKey; passKeys {current, previous?} with key ids; exemptK[] and exempt productIds (default: every subscription and one_time product); billing "store" or "off"; durations (pass 14 d, renew 24 h, store answer 10 min, handoff 5 min); storage; credit callback (consumables only); cookie {name, path "/" by default}, allowed origins; fetch (injectable for tests).

## Client functions (contract section 3)
| Part | Functions |
|---|---|
| apple, android | signIn(), pass, entitlements, purchase(productId), refresh(), approveQr(payload or shortCode, confirm), linkedDevices(), stop(passId), signOut() |
| web | createWebClient({ baseUrl, carrier: "cookie" (browser) or "bearer" (desktop, with the product's PassStore) }): startLogin(deviceLabel) -> { qrPayload, shortCode, checkNumber, expiresAt }, waitForPass(signal?), pass(), authorizedRequest(input, init), signOut(); qrSvg(payload) renders the QR (qrcode-generator, MIT); slotIdFromQr(payload) |
