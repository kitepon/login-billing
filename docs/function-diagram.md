# Function diagram

Source contract: Mint, /srv/bellteam/bots/bot-137fd092/docs/login-billing/library-contract.md (version 1.17; library 0.8.0) and design-qr-pass.md. This file is the library's own diagram; code follows it.

## Parts
| Part | Runs in | Owns | Never |
|---|---|---|---|
| server (`js/src/server`) | the product's server process (Node >= 22 or workerd) | id-token check, K, store asking, pass issue/check/renew, QR handoff, refused pass ids, per-K memory | writes anything but nonces, handoff slots, refused ids and notBefore records; logs anything (no output at all) |
| testing (`js/src/testing`, npm `@kitepon/login-billing/testing`) | a product's tests only | fake Apple/Google sign-in keys and token maker, fake App Store Server API and Google Play Developer API answers behind one fetch; the library's own tests use it | is loaded by the server or web entry; talks to the network |
| web (`js/src/web`) | browser, or a desktop JS client | start a handoff, show QR / short code / check number, wait for the pass, send authorized requests | reads the cookie pass (it is HttpOnly) |
| apple (`apple/`) | iPhone / iPad / Mac app | Sign in with Apple, StoreKit 2 purchase with the mark, receipt, Keychain pass, QR scan or short code, approve, linked devices, stop; being logged in by a store device of the other store (start, wait, handoff pass) | offers any other sign-in; logs or puts into an error anything but a wire code |
| android core (`android/core`) | JVM (Android and Linux Kotlin clients) | wire client (HttpURLConnection), pass store and linked devices store interfaces, store device (sign-in, receipts, approve, stop), other device (start, wait, authorized request), QR / short code parsing | uses Android APIs; logs or puts a token, pass, subject, e-mail, name or purchase token into an error |
| android (`android/android`) | Android app | Google sign-in (Credential Manager), Play Billing with the mark, Keystore-backed pass store, linked devices in app storage, QR scanner, being logged in by a store device of the other store, facade | offers any other sign-in; acknowledges or consumes a purchase (the server does) |
| product (not in the library) | - | what is sold, prices, screens and wording, content under K, readiness checks, its own routes, the storage adapter, the credit callback for consumables | - |

## Server modules
| Module | Functions | Depends on |
|---|---|---|
| crypto.ts | b64url, hmacSha256, aesGcm seal/open, ES256/RS256 sign and verify, sha256 | WebCrypto |
| k.ts | deriveK(provider, subject) -> K (lowercase UUID), purchaseMark = K | crypto |
| pass.ts | PassCodec seal/open (compact body: k, kind store/handoff, refs, pid, label, login start ms, renewed ms; current key, then previous; at most 10 refs, under 3500 bytes), newPassId / passIdBelongsTo | crypto |
| idtoken.ts | IdTokens.subject(provider, token, audiences, nonce): Apple claim = sha256hex(nonce), Google claim = nonce; sub only; JWKS refetch at most once a minute | crypto, fetch (JWKS) |
| googlecode.ts | subjectFromGoogleCode(config, code): token-endpoint exchange, refusal on e-mail scope/claims, revoke of access/refresh tokens (id-only route, off unless signIn.googleCode is set) | idtoken, fetch |
| stores/apple.ts | App Store Server API JWT; subscription statuses; transaction info; state mapping (alive; ended only on status 2, 5 or a revocation date the store gave); mark | crypto, fetch |
| stores/google.ts | service-account OAuth token; subscriptionsv2.get; products.get; acknowledge; consume; state mapping (alive; ended only on EXPIRED, CANCELED with a stated past expiry, purchaseState 1); mark | crypto, fetch |
| answers.ts | per-ref store answer cache (10 min), last answer when the store is unreachable, per-K memory (known, onNone) | - |
| storage.ts | Storage interface { get, put(key, value, ttlMs), delete }, MemoryStorage(now, maxEntries) throwing StorageFull | - |
| core.ts | createLoginBilling(config): signInNonce, signIn, attachReceipt, check, handoffStart, handoffApprove, handoffConfirm, handoffTake, refuse, signOut, deriveK, known, onNone; per-receipt judgement (ended before the mark, contract 1.13; then other_account, attached, invalid); store-pass rule | all above |
| handler.ts | createHandler(lb, { prefix, cookie, origins }): handle(request) -> Response or undefined (wire v1 under the prefix); authenticate(request) for the product's own routes; errorResponse(code, request?); cookie carrier, Origin check (contract 1.9 section 4: Origin in the allow list; without Origin, GET/HEAD with Sec-Fetch-Site absent, same-origin or none, or a top-level navigation; never reads request.url scheme or host), cookie cleared on pass_* | core |

## Server functions (contract section 2)
| Function | Input | Output | Fails with |
|---|---|---|---|
| signInNonce | - | nonce, expiresAt (5 min, single use) | rate_limited (storage full) |
| signIn | provider, idToken, nonce (required), receipts[]?, deviceLabel?, stopOthers? (notBefore = now in the same call, the returned pass starts now; SEC-058), heldK? (with another account's sign-in: account_mismatch before any write; 1.16), replaces? (that pass id is refused in the same call; never fails the sign-in; SEC-061); or provider google + authCode (id-only route) | pass (store), k, purchaseMark, entitlements[], credited[], receiptResults[] | signin_invalid, signin_email_refused, bad_request (> 20 receipts), account_mismatch |
| attachReceipt | store pass, receipts[] | pass, entitlements[], credited[], receiptResults[] (each attached, ended, other_account, invalid or store_unreachable; docs/wire-v1.md) | pass_*, not_store_device, bad_request |
| check | pass | k, kind, pid, label, refs, entitlements[] (the product the store states now for each contract; unknown products not listed; SEC-060), renewedPass? | pass_invalid, pass_expired, pass_refused |
| handoffStart | deviceLabel, payload?, tag? (1.17, stored, never read) | slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt | rate_limited (storage full) |
| handoffApprove | store pass, slotId or shortCode | slotId, deviceLabel, checkNumber, the starter's payload? and tag? | pass_*, not_store_device, no_entitlement, slot_gone, rate_limited |
| handoffConfirm | store pass, slotId, payload?, tag? (the approver's) | issuedPassId (a handoff pass; its login start is the confirming store pass's, so it dies with that pass at any later stop; contract 1.15) | pass_*, not_store_device, no_entitlement, slot_gone |
| handoffTake | slotId, takeSecret | pending, or pass with the approver's payload? and tag? | slot_gone |
| refuse | store pass, passId | ok | pass_*, not_store_device, bad_request (other K) |
| signOut | any pass | ok (own pass id refused) | pass_* |
| deriveK | provider, subject | K | - |
| known | K | active, none, unknown | - |
| onNone | callback(K) | - | - |

## Handoff payloads (contract 1.17; docs/wire-v1.md "Handoff payloads")
Every part that starts a handoff takes an optional payload in startLogin and returns the approver's from waitForPass; every part that approves takes an optional payload in approveQr and hands the starter's to the confirm step. The secret, the slot and the pass stay inside the part; the secret lives in memory only, never in a request, log, error or description, and is dropped when the handoff ends either way. The check is HMAC-SHA-256 with the platform's crypto (WebCrypto, CryptoKit, javax.crypto) and a constant-time compare; device-side code binding_failed.
| Part | Starts (startLogin / waitForPass) | Approves (approveQr) |
|---|---|---|
| web (browser and desktop) | startLogin(deviceLabel, payload?) -> LoginStart (qrPayload lbq2 and the 24-character shortCode when checked); waitForPass(signal?) -> true, or the approver's payload (Uint8Array) when checked; a failed check signs the taken pass out (cookie mode: the cookie the take set) | - |
| JVM core | OtherDevice.startLogin(label, payload?), waitForPass() -> ByteArray? | StoreDevice.approve(input, payload?, confirm(label, number, starterPayload?)) |
| android | AndroidLoginBilling.startLogin(deviceLabel, payload?), waitForPass() -> ByteArray? | approveQr(input, payload?, confirm(label, number, starterPayload?)) |
| apple | startLogin(deviceLabel:payload:), waitForPass() -> Data? | approveQr(_:payload:confirm:) with confirm(label, number, starterPayload?) |
The starting part ends a checked wait 5 minutes after its start call returned, on its own monotonic clock, whatever expiresAt the server named. The two-argument approve / approveQr of earlier versions stay and approve unchecked handoffs only.

## Configuration
signIn audiences (Apple bundle ids, Google client ids); stores (Apple bundleId, issuerId, keyId, private key; Google packageName, service account); products [{productId, store, kind}]; kKey; passKeys {current, previous?} with key ids; exemptK[] and exempt productIds (default: every subscription and one_time product); billing "store" or "off"; durations (pass 14 d, renew 24 h, store answer 10 min, handoff 5 min); storage; credit callback (consumables only); cookie {name, path "/" by default}, allowed origins; fetch (injectable for tests).

## Client functions (contract section 3)
| Part | Functions |
|---|---|
| apple, android | start(), signIn() (sends the kept pass as replaces; on the answer removes it first, then K and mark, then the new pass), stopAllOthers() (the provider sign-in with stopOthers and the held K, one request; another account on the sheet gets account_mismatch and nothing changes on the device; SEC-058, 1.16), one rule for every answer (contract 1.15): the unit is the sign-in; an answer of an earlier sign-in (a sign-in, sign-out, handoff take or pass_* removal came in between) changes nothing and the call answers pass_changed; an answer of the current sign-in is applied in full; receipts go one call at a time and a receipt answer's pass replaces the current pass; a plain renewal is kept only while the pass it was sent with is still current, startLogin(deviceLabel) and waitForPass() (as the web part: a store device of the other store logs this phone in by QR or short code; contract 1.10), passKind (none, store, handoff), pass, entitlements, purchase(productId), refresh(), purchase answer (the server's word for that purchase: attached, other_account, not yet confirmed, invalid, ended; no error for a refused purchase), otherAccountProducts (product ids answered other_account, contract 1.13), approveQr(payload or shortCode, confirm), linkedDevices(), stop(passId), stopAllOthers(), signOut(), authorizedRequest() (the product's own routes, base origin only, keeps a renewed pass; contract 1.7), passHeader(url) and noteResponse(url, status, headers, errorCode?, sent?) for a product's own HTTP stack (contract 1.8; docs/own-http-stack.md) |
| web | createWebClient({ baseUrl (https, localhost excepted), carrier: "cookie" (browser) or "bearer" (desktop, with the product's PassStore) }): startLogin(deviceLabel) -> { qrPayload, shortCode, checkNumber, expiresAt }, waitForPass(signal?), pass(), authorizedRequest(input, init) (base origin only), signOut(), passHeader(url) and noteResponse(url, status, headers, errorCode?, sent?) (bearer mode; nothing in cookie mode); qrSvg(payload) renders the QR (qrcode-generator, MIT); slotIdFromQr(payload) |

Pass kind on a phone part (contract 1.10, section 3; the pass stays opaque). The part remembers it by what it keeps with the pass: only signIn writes k and the purchase mark, so
- no pass: none;
- a pass with k (Android: the account record): store;
- a pass without them: handoff.
waitForPass removes what an earlier sign-in left (k, purchase mark, that K's linked-device list) right before it keeps the taken pass, so a handoff pass never sits beside a store account. If a pass is kept by then (a sign-in while the QR was open), it drops the slot and refuses with signed_in; nothing kept changes (contract 1.11). signIn writes the account (k, purchase mark) first and the pass last, so an interrupted write leaves no pass, never a store pass that reads as handoff. One pass per device: startLogin refuses with signed_in, before any request, while a pass is kept (it would be overwritten; signOut leaves that state). With a handoff pass:
- purchase(), approveQr, linkedDevices, stop and stopAllOthers refuse with not_store_device before any request;
- start() and refresh() send nothing (refresh answers nothing, Android null);
- receipts are never sent, also not from the purchase listener;
- authorizedRequest, passHeader, noteResponse and signOut work as with a store pass.
signOut clears the kind with the pass (none). signIn over a handoff pass replaces it (store).

## Apple part (Swift package `LoginBilling`, iOS 17 / macOS 14, 0.2.0)
Errors: `LoginBillingError(code, status)`; its text is the code. Device-side codes (status 0): `bad_base_url`, `network`, `bad_response`, `bad_request`, `not_signed_in`, `signed_in` (startLogin while a pass is kept), `account_mismatch` (wire code: stopAllOthers answered with another account), `pass_changed` (an answer of an earlier sign-in: nothing applied; never for another call of the same sign-in), `not_store_device` (a store-only call with a handoff pass), `slot_gone` (waitForPass with no open slot or after expiresAt), `signin_cancelled`, `signin_failed`, `product_unknown`, `purchase_failed`, `purchase_unverified`, `keychain` (carries the OSStatus).

| File | Public API / role |
|---|---|
| LoginBillingClient.swift | `actor LoginBillingClient(baseURL:store:configuration:) throws` (https base only, http for localhost, 127.0.0.1, [::1]):<br>- `start()`: starts the Transaction.updates listener once, then refresh; call at launch and on foreground.<br>- `signIn(anchor:deviceLabel:stopOthers:)`: server nonce, then Sign in with Apple; the kept pass goes as replaces; the first 20 receipts go with the sign-in, the rest by receipt.<br>- `purchase(_:) -> PurchaseResult`: needs a pass and purchaseMark (else not_signed_in); appAccountToken = purchaseMark. `.attached`, `.otherAccount`, `.notConfirmed` (store_unreachable or any word it does not know), `.invalid`, `.ended`: the server's word for that transaction; `.cancelled`, `.pending`: StoreKit's.<br>- `refresh()`.<br>- `otherAccountProducts: [String]`: product ids of transactions answered other_account (sorted, unique).<br>- `approveQr(_:confirm:)`: records the device right after confirm.<br>- `linkedDevices() throws`, `stop(passId:)`, `stopAllOthers(anchor:deviceLabel:)` (Sign in with Apple with stopOthers, then the list for K is cleared).<br>- `signOut()`: removes pass, k, purchaseMark and the linked list; keeps them when the server was not reached.<br>- `passKind: PassKind` (`.none`, `.store`, `.handoff`).<br>- `startLogin(deviceLabel:) -> LoginStart` (`qrPayload`, `shortCode`, `checkNumber`, `expiresAt: Date`; the take secret stays in the actor).<br>- `waitForPass()`: polls handoff/take (carrier bearer) every 2 s until expiresAt; network errors, 5xx and 429 keep polling, any other error forgets the slot; cancelling the task stops at once and keeps nothing.<br>- `passHeader(for: URL) -> String?` and `noteResponse(_ response: HTTPURLResponse, errorCode: String?, sent: String?)`: the same rules for the product's own URLSession.<br>- `authorizedRequest(_ request: URLRequest) -> (Data, HTTPURLResponse)`: the product's own routes on the base origin only, with the pass; keeps a renewed pass and drops a dead one; any status is returned.<br>- `pass`, `k`, `purchaseMark`, `entitlements`, `credited`. |
| WireClient.swift (internal) | POST signin/nonce, signin, receipt, handoff/start, handoff/approve, handoff/confirm, handoff/take, refuse, signout to the base only. Redirects are refused. A renewed pass is written only if the stored pass is still the one the request carried, so a late renewal never overwrites a newer pass or revives a signed-out one. |
| Purchases.swift (internal) | currentEntitlements + unfinished + Transaction.updates. Transactions are finished only on "attached" or "ended"; other_account / invalid are skipped for this run (a sign-in or sign-out clears the skip list); store_unreachable is sent again. Chunks of 20. StoreKit errors are wrapped. |
| AppleSignIn.swift | ASAuthorizationAppleIDRequest, no scopes, nonce = sha256hex(server nonce); cancellation resumes with signin_cancelled |
| PassStore.swift | `PassStore`, `KeychainPassStore(service:accessGroup:)` (AfterFirstUnlockThisDeviceOnly), `InMemoryPassStore`, `LinkedDevice`; a read error throws and never overwrites the list |
| QRScannerView.swift (iOS) | `QRScannerView(onPayload:)`: VisionKit, QR only, ignores codes without lbq1: |
| StoreKitHost/ (tests only) | host app + StoreKit tests (monthly, unlock, consumable coins). SKTestSession needs an app process; runs on the iOS 27.0 simulator. The StoreKitPrime bundle runs first (scheme order, its own launch of the host) and only creates an SKTestSession: storekitd decides at a process's first connection whether it is a StoreKit Testing client, by whether a configuration is already saved, so without it the first process after an install buys from the sandbox store and hangs at a sign-in alert. |

## Android part (package `dev.kitepon.loginbilling`, 0.2.0)
Errors: `LoginBillingException(code, status)`; the message is the code. Codes are the wire codes plus local ones with status 0:
- `unreachable` (no HTTP answer);
- `bad_request` (input refused before sending: a non-https base, another origin, a malformed short code);
- `response_too_large` (over 64 KB);
- `pass_invalid` (no pass or no mark stored);
- `pass_store_unavailable` (Keystore fault, pass kept);
- `pass_changed` (an answer of an earlier sign-in: nothing applied; contract 1.15);
- `signed_in` (startLogin while a pass is kept), `not_store_device` (a store-only call with a handoff pass), `slot_gone` (waitForPass after expiresAt; with no open slot it is bad_request);
- `signin_cancelled`, `signin_failed`, `billing_unavailable`, `purchase_failed`, `scan_failed`.

| File | Public API |
|---|---|
| core `Wire.kt` | `WireClient(baseUrl, timeoutMs)`: https base only (http for localhost, 127.0.0.1, [::1]); `call(path, body, serializer, pass?)`; `request(url, method, body, pass?, contentType)`, which with a pass refuses another origin. Bodies are capped at 64 KB and redirects are never followed. `Receipt`, `Entitlement`, `Credited`, `ReceiptOutcome { ATTACHED, OTHER_ACCOUNT, INVALID, STORE_UNREACHABLE, ENDED }` (an unknown word reads as STORE_UNREACHABLE), `SignInResult(k, purchaseMark, entitlements, credited, receiptResults)`, `ReceiptResult(entitlements, credited, receiptResults)`, `MAX_RECEIPTS_PER_CALL = 20` |
| core `Stores.kt` | `PassStore { get, set, delete }`, `LinkedDevicesStore { list, add, remove, clear }`, `AccountStore { get, set, delete }` holding `Account(k, purchaseMark)`, `LibraryFiles(dir)` (atomic file writes), `FileAccountStore`, `FileLinkedDevicesStore`, `Memory*` versions |
| core `Qr.kt` | `Handoff.parse(input)` -> `SlotId` or `ShortCode` (I, L -> 1, O -> 0; U and others refused), `normalizeShortCode`, `isQr(raw)` (lbq1: only) |
| core `Devices.kt` | `StoreDevice(wire, passStore, linked, clock, account)`: `signInNonce()`, `signIn(provider, idToken, nonce, receipts, deviceLabel, stopOthers)`, `signInWithAuthCode(..., stopOthers)` (both send the kept pass as replaces; on the answer the pass is removed first, then the account, then the new pass; stopOthers clears the linked list), `attachReceipts(receipts)` (chunks of 20), `approve(input, confirm)` (records the device first), `stop(passId)`, `signOut()` (clears pass, account, linked list, only while the pass it sent is current), `authorizedRequest(url, method, body, contentType)` (both devices: base origin only, keeps a renewal; no PATCH, a HttpURLConnection limit), `passHeader(url)` and `noteResponse(url, status, header: (String) -> String?, errorCode?, sent?)` (both devices, in PassSession; without sent it does nothing), `purchaseMark`, `requirePurchaseMark()`, `pass`, `entitlements`, `passKind` (`PassKind.NONE`, `STORE`, `HANDOFF`), `checkStoreDevice()` (not_store_device with a handoff pass), `linkedDevices()`, `startLogin(label)` and `waitForPass()` (an `OtherDevice` on the same pass store; at take time it refuses with signed_in when a pass is kept by then, otherwise it first forgets the account and the linked list; startLogin refuses with signed_in while a pass is kept). signIn writes the account first, the pass last. `approve`, `stop`, `attachReceipts`, `requirePurchaseMark` and `linkedDevices` refuse a handoff pass before any request. Every answer is applied under the pass store's lock only while the sign-in it was sent under is still the device's (an in-memory sign-in counter, raised by sign-in, sign-out, handoff take and pass_* removal), otherwise pass_changed; a plain renewal also needs the pass sent to be current. attachReceipts sends one call at a time and takes a record callback that runs under the same guard (PlayBilling's run memory). `SignInResult`, `Account` and `LinkedDevice` print neither K, the mark nor a pass id. `OtherDevice(wire, passStore, pollMs, clock, beforeKeep)`: `startLogin(label)`, `waitForPass()` (transient errors keep polling until expiresAt; the slot is forgotten, then `beforeKeep` runs right before the taken pass is kept and may refuse by throwing; a plain OtherDevice keeps the taken pass as before), `authorizedRequest(url, method, body)` (base origin only), `signOut()` |
| android `GoogleSignIn.kt` | `GoogleSignIn.idToken(activity, serverClientId, nonce)` -> id token string only |
| android `GoogleAuthCode.kt` | id-only route (switch, off by default): `authorize(activity, webClientId)` -> `Step.Code` or `Step.Resolution`, `codeFrom(activity, data)` |
| android `KeystorePassStore.kt` | `KeystorePassStore(context, alias)`: AES-GCM key in AndroidKeyStore, created once (synchronized); sealed pass in noBackupFilesDir/login_billing; it is deleted only on a missing key or a failed authentication tag |
| android `PlayBilling.kt` | `PlayBilling(context, device, scope)`: `productDetails`, `purchase(activity, productDetails, offerToken?) -> ReceiptOutcome?` (needs a pass; mark = purchaseMark; the server's word for the bought product, null when cancelled or pending), `receipts()`, `refresh()`, `otherAccountProducts`. The purchases listener sends every PURCHASED purchase, also with no purchase in progress. It never acknowledges or consumes. other_account / invalid / ended are not re-sent in this run (a sign-in clears that) |
| android `QrScanner.kt` | `QrScanner.scan(context)` -> an lbq1: payload or null (cancelled); other codes re-open the scanner |
| android `AndroidLoginBilling.kt` | facade `AndroidLoginBilling(context, serverClientId, baseUrl, passStore, linked, account)`: `start()` (launch and foreground; null and nothing sent unless the pass is a store pass), `startLogin(deviceLabel)`, `waitForPass()`, `passKind`, `signIn(activity, deviceLabel, withPurchases)`, `authorizeIdOnly`, `signInIdOnly`, `productDetails`, `purchase(activity, productDetails, offerToken?) -> ReceiptOutcome?`, `otherAccountProducts`, `refresh()` (null and nothing sent with a handoff pass), `scanQr()`, `approveQr(payload, confirm)`, `linkedDevices()`, `stop(passId)`, `stopAllOthers(activity, deviceLabel)` (Google sign-in with stopOthers; the id-only route: `signInIdOnly(code, ..., stopOthers = true)`), `signOut()`, `authorizedRequest(url, method, body, contentType)`, `passHeader(url)`, `noteResponse(...)`, `pass`, `entitlements`. Sign-in goes on without receipts when Play Billing is unavailable |

Kept on the device (Android): the Keystore-sealed pass, plus `account.json` (k, purchaseMark) and `linked.json` under noBackupFilesDir/login_billing, so they are out of Auto Backup and device transfer. Signing in with another K clears the linked list.

## Testing entry (`@kitepon/login-billing/testing`, 0.3.0)
`createTestKit({ now? })` -> TestKit:
- `fetch`: pass it as the server part's config.fetch. It serves the JWKS of both providers, the App Store Server API (transactions, subscriptions) and the Google OAuth token and Play Developer API (subscriptionsv2, products, acknowledge, consume). Unknown hosts answer 404.
- `calls`: the calls made, for assertions.
- State to set per test:
  - `apple.transactions` (by transactionId), `apple.status` and `apple.renewal` (by originalTransactionId);
  - `google.subscriptions` and `google.products` (by purchase token);
  - `down` (both stores answer 503).
- `appleStore(bundleId)`, `googleStore(packageName)`: store configs with fake keys.
- `appleIdToken({ aud, sub, nonce })`: the nonce claim is sha256hex(nonce). `googleIdToken({ aud, sub, nonce })`: the nonce claim is the value. `signIdToken(claims, kid?)`: any claims.
- `reset()`.
Never loaded by the server or web entry (a test asserts it). The library's own server tests use this kit.
