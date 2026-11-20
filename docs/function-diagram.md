# Function diagram

Source contract: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/library-contract.md (version 1.5; library 0.2.0) and design-qr-pass.md. This file is the library's own diagram; code follows it.

## Parts
| Part | Runs in | Owns | Never |
|---|---|---|---|
| server (`js/src/server`) | the product's server process (Node >= 22 or workerd) | id-token check, K, store asking, pass issue/check/renew, QR handoff, refused pass ids, per-K memory | writes anything but nonces, handoff slots, refused ids and notBefore records; logs anything (no output at all) |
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
| pass.ts | PassCodec seal/open (compact body: k, kind store/handoff, refs, pid, label, login start ms, renewed ms; current key, then previous; at most 10 refs, under 3500 bytes), newPassId / passIdBelongsTo | crypto |
| idtoken.ts | IdTokens.subject(provider, token, audiences, nonce): Apple claim = sha256hex(nonce), Google claim = nonce; sub only; JWKS refetch at most once a minute | crypto, fetch (JWKS) |
| googlecode.ts | subjectFromGoogleCode(config, code): token-endpoint exchange, refusal on e-mail scope/claims, revoke of access/refresh tokens (id-only route, off unless signIn.googleCode is set) | idtoken, fetch |
| stores/apple.ts | App Store Server API JWT; subscription statuses; transaction info; state mapping; mark | crypto, fetch |
| stores/google.ts | service-account OAuth token; subscriptionsv2.get; products.get; acknowledge; consume; state mapping; mark | crypto, fetch |
| answers.ts | per-ref store answer cache (10 min), last answer when the store is unreachable, per-K memory (known, onNone) | - |
| storage.ts | Storage interface { get, put(key, value, ttlMs), delete }, MemoryStorage(now, maxEntries) throwing StorageFull | - |
| core.ts | createLoginBilling(config): signInNonce, signIn, attachReceipt, check, handoffStart, handoffApprove, handoffConfirm, handoffTake, refuse, stopAllOthers, signOut, deriveK, known, onNone; per-receipt judgement; store-pass rule | all above |
| handler.ts | createHandler(lb, { prefix, cookie, origins }): handle(request) -> Response or undefined (wire v1 under the prefix); authenticate(request) for the product's own routes; errorResponse(code, request?); cookie carrier, Origin check, cookie cleared on pass_* | core |

## Server functions (contract section 2)
| Function | Input | Output | Fails with |
|---|---|---|---|
| signInNonce | - | nonce, expiresAt (5 min, single use) | rate_limited (storage full) |
| signIn | provider, idToken, nonce (required), receipts[]?, deviceLabel?; or provider google + authCode (id-only route) | pass (store), k, purchaseMark, entitlements[], credited[], receiptResults[] | signin_invalid, signin_email_refused, bad_request (> 20 receipts) |
| attachReceipt | store pass, receipts[] | pass, entitlements[], credited[], receiptResults[] | pass_*, not_store_device, bad_request |
| check | pass | k, kind, pid, label, refs, entitlements[], renewedPass? | pass_invalid, pass_expired, pass_refused |
| handoffStart | deviceLabel | slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt | rate_limited (storage full) |
| handoffApprove | store pass, slotId or shortCode | slotId, deviceLabel, checkNumber | pass_*, not_store_device, no_entitlement, slot_gone, rate_limited |
| handoffConfirm | store pass, slotId | issuedPassId (a handoff pass) | pass_*, not_store_device, no_entitlement, slot_gone |
| handoffTake | slotId, takeSecret | pending, or pass | slot_gone |
| refuse | store pass, passId | ok | pass_*, not_store_device, bad_request (other K) |
| stopAllOthers | store pass | ok, own pass re-issued (login start = now); every older pass of the same K refused | pass_*, not_store_device |
| signOut | any pass | ok (own pass id refused) | pass_* |
| deriveK | provider, subject | K | - |
| known | K | active, none, unknown | - |
| onNone | callback(K) | - | - |

## Configuration
signIn audiences (Apple bundle ids, Google client ids); stores (Apple bundleId, appAppleId, issuerId, keyId, private key; Google packageName, service account); products [{productId, store, kind}]; kKey; passKeys {current, previous?} with key ids; exemptK[] and exempt productIds (default: every subscription and one_time product); billing "store" or "off"; durations (pass 14 d, renew 24 h, store answer 10 min, handoff 5 min); storage; credit callback (consumables only); cookie {name, path "/" by default}, allowed origins; fetch (injectable for tests).

## Client functions (contract section 3)
| Part | Functions |
|---|---|
| apple, android | start(), signIn(), pass, entitlements, purchase(productId), refresh(), approveQr(payload or shortCode, confirm), linkedDevices(), stop(passId), stopAllOthers(), signOut() |
| web | createWebClient({ baseUrl (https, localhost excepted), carrier: "cookie" (browser) or "bearer" (desktop, with the product's PassStore) }): startLogin(deviceLabel) -> { qrPayload, shortCode, checkNumber, expiresAt }, waitForPass(signal?), pass(), authorizedRequest(input, init) (base origin only), signOut(); qrSvg(payload) renders the QR (qrcode-generator, MIT); slotIdFromQr(payload) |

The per-part files and APIs of apple and android follow below. They are filled in with the 0.2.0 code.
