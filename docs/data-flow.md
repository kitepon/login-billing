# Data flow

Each flow names the function, the wire path (docs/wire-v1.md) and everything written. "Written" means the product's Storage; nothing else is ever written by the library.

## 1. Store device signs in (design 4.1)
1. App -> Apple or Google: native sign-in, no scopes (Apple), nonce. Gets the id token.
2. App -> POST signin { provider, idToken, nonce, receipts?, deviceLabel }.
3. server.signIn: verifyIdToken -> sub (every other claim is dropped in memory) -> deriveK. For each receipt: ask the store (flow 4). If the store's mark exists and differs from K: receipt_other_account. Google subscription/one-time not yet acknowledged: acknowledge. Consumable: credit(k, item) is awaited, then the purchase is consumed (Google) or answered (Apple).
4. -> { pass (refs = live subscription/one-time refs), k, purchaseMark = K, entitlements, credited }. Written: nothing.
5. App buys with the mark (appAccountToken / obfuscatedAccountId = K), then POST receipt with its pass -> new pass. Written: nothing.

## 1b. Google id-only sign-in (switch, off by default; Owner 2026-11-20 10:00 JST, tried with real tokens in t15)
1. Android -> Google: AuthorizationClient, scope "openid" only, requestOfflineAccess(dedicated web client), previously granted scopes opted out. One Google sheet when not yet granted. Gets a serverAuthCode.
2. App -> POST signin { provider: "google", authCode, receipts?, deviceLabel }.
3. server: POST oauth2.googleapis.com/token (code + the web client's id and secret). The grant's scope lists email or profile, or the id token carries email/name/picture: signin_email_refused. Otherwise the sub is taken from the id token (JWKS-checked, aud = that web client) -> deriveK("google", sub), the same K as the Credential Manager route. The access and refresh tokens are revoked at oauth2.googleapis.com/revoke and never kept. Then as flow 1 step 3.

## 2. Other device logged in by QR or short code (design 4.2)
1. Other device -> POST handoff/start { deviceLabel } -> { slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt }. Written: slot:<slotId> = { label, checkNumber, takeHash, tries 0, state "open" } and code:<shortCode> = slotId, both expire after 5 min.
2. Store device scans the QR (or types the short code) -> POST handoff/approve { slotId | shortCode } with its pass. The server checks the pass and asks the store (flow 4). No live entitlement and not exempt: no_entitlement. Wrong short code: the counter is raised per approving pass id, and a slot dies after 5 wrong tries. -> { slotId, deviceLabel, checkNumber }. Written: slot state "seen by <pid>".
3. The store device shows "Log in <label>? Number NN". The user confirms -> POST handoff/confirm { slotId }. Written: slot state "ready" with the new pass { same K, same refs, new pid, label }.
4. Store device records { pid, label, date } locally (Keychain / app storage), never on the server.
5. Other device polls POST handoff/take { slotId, takeSecret, carrier }. "ready" -> the pass (bearer), or a Set-Cookie (browser). Written: slot and code deleted on pickup.

## 3. Every request (design 4.3)
1. Device -> product route (or a library path) with the pass: Bearer, or the cookie plus Origin check.
2. server.check: open the pass (current key, then previous) -> refused:<pid> present: pass_refused; now - renewed > 14 d: pass_expired; ask the store for each ref (flow 4); the per-K memory is updated (flow 6).
3. renewed > 24 h ago -> renewedPass (14 days from now) in the Login-Billing-Pass header, or a Set-Cookie. Written: nothing.

## 4. Asking the store (design 4.4)
- Apple: transaction info by transactionId (learns originalTransactionId, productId, appAccountToken, revocation); subscriptions: all subscription statuses by originalTransactionId; alive = status 1 or 4, not revoked. One-time: alive = not revoked. Production first, sandbox on 404 (sandbox only when the config allows it).
- Google: subscriptionsv2.get; alive = ACTIVE, IN_GRACE_PERIOD, or CANCELED with expiry in the future. products.get; alive = purchaseState 0 (purchased). Mark = obfuscatedExternalAccountId.
- The answer is kept in memory 10 minutes per ref. Store unreachable: the last answer in memory, otherwise "unknown" = served and asked again next time.

## 5. Stopping one device (design 4.5)
Store device -> POST refuse { passId } with its own pass. Allowed only when the refused pass has the same K; the store device knows the pid from its local list. Written: refused:<pid> until that pass's longest possible end (14 days).

Pass ids carry their own proof: pid = b64url(12 random bytes + first 8 bytes of HMAC-SHA256(kKey, "pid:" + K + ":" + random)). refuse recomputes the tag with the caller's K, so "same K" needs no record.
Stop all others (contract 1.4; lost or stolen phone): POST stop-all-others with the store device's pass. Written: notbefore:<K> = now (seconds, the larger of old and new) for 14 days. check refuses every pass of K whose login start (iat, unchanged by renewal) is before notBefore. The caller gets its own pass back re-issued with iat = notBefore, so it survives. Its linked-devices list is cleared on the device.
Sign-out (every client part): POST signout with the pass. Written: refused:<own pid> for 14 days; the browser cookie is cleared.

## 8. Apple client local storage
The apple part writes only Keychain items (service configurable, AfterFirstUnlockThisDeviceOnly): the pass, K, and per K the linked-device list { pid, label, date } (flow 2 step 4). StoreKit transactions are finished only after the server answered OK to their receipt; an unfinished one is sent again by refresh(). Nothing is logged.

## Attempt limits
- Wrong takeSecret on handoff/take: counted in the slot; the 5th wrong try deletes the slot (slot_gone).
- Wrong shortCode on handoff/approve: counted in memory per approving pass id; 5 per 5 minutes, then rate_limited.

## 6. Non-device callers (design 9)
check updates per-K memory { active | none } and calls onNone(K) when a device request shows no live entitlement. known(K) -> active, none or unknown (nothing remembered). Memory only, best effort.

## 7. Billing "off" and exempt K
billing "off": no store is asked; every signed-in K gets the exempt entitlements. exemptK: the same entitlements, with no refs needed.
