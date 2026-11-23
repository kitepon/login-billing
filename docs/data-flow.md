# Data flow (library 0.2.0, contract 1.5)

Each flow names the function, the wire path (docs/wire-v1.md) and everything written. "Written" means the product's Storage. The library writes nothing else on the server: only nonce:, slot:, code:, refused: and notbefore: keys, each with an expiry.

## 1. Store device signs in (design 4.1)
1. App -> POST signin/nonce -> { nonce, expiresAt }. Written: nonce:<nonce> for 5 minutes.
2. App -> Apple or Google, native sign-in:
   - Apple: no scopes; the request nonce is sha256hex(nonce).
   - Google: Credential Manager with nonce = the nonce itself.
   The app gets the id token.
3. App -> POST signin { provider, idToken, nonce, receipts?, deviceLabel, stopOthers?, replaces? (the pass this device keeps now, if any) }.
4. server.signIn:
   - The nonce must exist; it is deleted at once (single use).
   - The id token is checked: signature (JWKS), iss, aud, exp. The nonce claim must be sha256hex(nonce) for Apple and the nonce itself for Google.
   - Only sub leaves the check (every other claim is dropped in memory) -> deriveK.
   - Each receipt is judged on its own (flow 4); a receipt never fails the call:
     - ended (first, before the mark; contract 1.13): the store stated the purchase is over (flow 4).
     - attached: the store confirmed it, and its mark is K or absent.
     - other_account: the mark is another K. Nothing attached, acknowledged or credited.
     - invalid: not this app, unknown product, malformed, a consumable with no credit(), billing off; also a contract not alive but not over, or unknown to the store.
     - store_unreachable: the store failed, or credit() failed.
   - A Google subscription or one-time purchase not yet acknowledged is acknowledged after the mark check.
   - A consumable: credit(k, item) is awaited, then consumed at Google.
5. -> { pass (kind "store", refs = attached subscriptions/one-time purchases), k, purchaseMark = K, entitlements, credited, receiptResults }. Written: nonce deleted.
6. App buys with purchaseMark (appAccountToken / obfuscatedAccountId), then POST receipt with its store pass -> new pass + receiptResults. The app finishes only attached and ended transactions (Apple; Android has nothing to finish and stops sending ended ones in this run). It keeps other_account and invalid ones and does not send them again in this run. It sends store_unreachable ones again later. A purchase of another account therefore leaves the device only when its account signs in there (attached) or its contract ends (ended); the library never finishes it otherwise and raises no error for it. purchase() answers the server's word for that one purchase (attached, other_account, not yet confirmed = store_unreachable, invalid, ended); otherAccountProducts lists the product ids of purchases on the device answered other_account (updated by every send, pruned to what the store still holds on a full send, cleared by sign-in and sign-out). At most 20 receipts per call, so clients send in chunks.
7. start() (product calls it at launch and on foreground): the phone parts listen for completed purchases (Transaction.updates / the Play purchases listener, also with no purchase in progress) and run refresh(), so a purchase that completes late or outside the app reaches the server. 1.34 (apple): updates that arrive while a receipt call is queued go out together in the next call, and an update already answered in this run sends nothing; the server counts receipts, not calls (60 a minute per pass id). purchase() refuses to start without a pass.

Dev server (contract 1.25): the same flow against a server part started with the testing entry's fetch on loopback or a private network. In step 2 the product's dev-only route makes the id token for the server's nonce (kit.appleIdToken / kit.googleIdToken, the kit's own fake keys, in the dev server's process) and hands it to the part's test seam in place of the sheet; steps 3 to 7 are unchanged. A deployed server never takes such a token: its keys are the providers' real ones.

## 1b. Google id-only sign-in (switch, off by default; Owner 2026-11-20 10:00 JST, tried with real tokens in t15)
1. Android -> Google: AuthorizationClient, scope "openid" only, requestOfflineAccess(dedicated web client), previously granted scopes opted out. Gets a serverAuthCode.
2. App -> POST signin { provider: "google", authCode, receipts?, deviceLabel } (no nonce: the code is single use at Google).
3. server: POST oauth2.googleapis.com/token with the code and the web client's id and secret.
   - If the grant's scope lists email or profile, or the id token carries email/name/picture: signin_email_refused.
   - Otherwise sub comes from the id token (JWKS-checked, aud = that web client) -> deriveK("google", sub), the same K as the Credential Manager route.
   - The access and refresh tokens are revoked and never kept.
   Then as flow 1 step 4 (receipts).

## 1c. Web sign-in (contract 1.20; design-reading3.md 2.2-2.3)
1. Device -> websignin/start { provider, return, secretHash, stopOthers?, heldK? }. The return is checked against the product's forms; the server writes weblogin:<loginId> { provider, return, secret hash, nonce, PKCE verifier (Google), stopOthers, heldK, callback address } and wstate:<state> -> loginId, 10 minutes. Answer { loginId, providerUrl }.
2. The system browser opens providerUrl; the person signs in at Apple or Google (no scope).
3. Provider -> GET websignin/callback?code&state. The server takes wstate (one use), exchanges the code (Google: client secret and verifier; Apple: a client-secret JWT signed per exchange), checks the id token as signin does (Apple nonce claim = sha256hex(nonce)), derives K, and writes K and the hash of a new result code into the record (60 s). A provider error, a failed exchange or token check deletes the record and redirects with error=signin_cancelled or signin_failed.
4. The callback answers a 302 of that same browser to the stored return with result=<code> (no-referrer, no-store). An unknown or used state gets a plain page.
5. Device -> websignin/take { loginId, secret, resultCode }. The record is taken (one use) before any comparison; all three must fit, constant time. heldK of another account: account_mismatch, nothing written. stopOthers: notBefore = now for K in this step (onPassEnded allExcept). Answer { pass (signed, new pass id), k, entitlements }.
Written: the web-login record and its state (10 minutes or pickup). No identity, no e-mail, no subject.
Client side (0.11.0 for JVM and android): the part makes the secret and the return before step 1. A JVM or desktop app (JVM core, or the C# desktop part from 0.14.0) listens on 127.0.0.1 (LoopbackReturn) and opens the system browser through the product's openBrowser; an Android app launches the Auth Tab registered in onCreate (or a Custom Tab with the verified App Link, handed back through onWebReturn). The part waits for its own return only: result -> step 5; error -> signin_cancelled or signin_failed; nothing before the login's end -> return_not_received. There is no way to enter a result by hand.

## 1d. One-use records (contract 1.20)
Every one-use record is spent by Storage.take, a single read-and-delete call: the sign-in nonce, the ready handoff slot at take, the web-login state and record, the proof code. Of two parallel requests exactly one gets it. A get followed by a delete let both pass across Durable Object calls (BellTeam's Worker on 0.7.2).

## 2. Other device logged in by QR or short code (design 4.2)
1. Other device -> POST handoff/start { deviceLabel } -> { slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt }. Written: slot:<slotId> = { label, checkNumber, takeHash, tries 0, state "open" } and code:<shortCode> = slotId, both for 5 minutes.
2. Store device scans the QR (scanners ignore codes without lbq1:) or types the short code -> POST handoff/approve { slotId | shortCode } with its pass.
   - The pass must be a store pass (not_store_device) with a live entitlement or an exempt K (no_entitlement).
   - A wrong short code raises a per-pass counter (attempt limits below).
   - -> { slotId, deviceLabel, checkNumber }. Written: slot state "seen by <pid>".
3. The store device shows "Log in <label>? Number NN". The user confirms -> POST handoff/confirm { slotId }. Written: slot state "ready" with a new handoff pass { same K, same refs, new pid, label, login start = the confirming store pass's login start }. A pass issued on the authority of a pass never starts later than that pass (contract 1.15), so a stop that comes while a confirm is on its way also ends the pass it issues.
4. The store device records { pid, label, date } locally before anything else can fail (Keychain / app storage), never on the server.
5. The other device polls POST handoff/take { slotId, takeSecret, carrier } every 2 s until expiresAt:
   - transient errors (network, 5xx, 429) keep polling;
   - slot_gone or origin_refused stop;
   - an abort stops at once.
   "ready" -> the pass (bearer, stored in the product's PassStore) or a Set-Cookie (browser). Written: slot and code deleted on pickup.

## 2a. A handoff with payloads (contract 1.17)
1. Starting device: S = 10 random bytes (memory only). tagS = HMAC(S, "lbh1" 0x01 payloadS). POST handoff/start { deviceLabel, payload, tag }. Written on the server: payload and tag in slot:<id> with the rest. The device shows "lbq2:" + slotId + "." + S (16 Crockford characters) as the QR, or the server's code and S as 24 characters to type.
2. Approving device: from the QR it takes slotId and S, from typed input the code and S; it sends only slotId or the code. The approve answer carries the starter's payload and tag. With a QR, an answer naming another slot fails (binding_failed). The part checks tagS; only then the product's confirm screen sees the starter's payload. Nothing is issued on a failed check.
3. On confirm the approver sends its payload and tagA = HMAC(S, "lbh1" 0x02 slotId payloadS payloadA). Written: in the slot with the handoff pass.
4. Starting device: take returns the pass with payloadA and tagA (cookie carrier: first only payloadA and tagA, the slot held; after the check the part sends take with accept: true and only that answer sets the cookie; a failed check sends accept: false, and if that cannot reach the server no cookie exists anyway; contract 1.17 N1). The part checks tagA against its own slotId and payloadS before it keeps the pass; on a failed or missing check it does not keep it and signs it out. After 5 minutes on its own monotonic clock it takes nothing. S is dropped when the handoff ends, either way. Written on the device: the pass only (when the check passed).
5. Guarantee: each device receives exactly the payload the other sent, unless the server saw the screen or the typed characters. A server that routes a typed code to another slot of its own gets only a pass it could mint anyway; the approver still holds the genuine starter payload and the starter refuses an approver's tag that names another slot.

## 2b. A phone of the other OS logged in by QR or short code (contract 1.10, section 3)
The apple or android part runs flow 2 as the other device: startLogin(deviceLabel) -> handoff/start, waitForPass() -> handoff/take with carrier "bearer". Nothing new on the wire or the server.
- startLogin refuses with signed_in, before any request, while the part keeps a pass (one pass per device).
- On "ready" the part forgets the slot. If a pass is kept by then (the person signed in while the QR was open), it refuses with signed_in and the taken pass is dropped; nothing kept changes. Otherwise it first removes what an earlier sign-in left on the device (k, purchase mark, that K's linked-device list), then keeps the handoff pass. Written on the device: the pass only.
- passKind = handoff (a pass without k). From then on the part sends no receipt: purchase refuses, start and refresh send nothing, the purchase listener sends nothing. approveQr, linkedDevices, stop and stopAllOthers refuse with not_store_device before any request (the server would answer the same).
- Every request carries the handoff pass as in flow 3; renewal keeps the kind.
- signOut (flow 5) refuses the pass at the server and removes it: passKind = none. To buy with this phone's own store the person then signs in natively (flow 1), which is another account (no linking).

## 2c. Answers apply only to the sign-in they belong to (phone parts; contract 1.14 SEC-061, restated in 1.15)
- The unit is the sign-in. Each phone part counts its sign-ins in memory: a sign-in, a sign-out, a handoff take and a pass_* removal start a new one. An answer of an earlier sign-in changes nothing on the device and the call answers pass_changed (a device-side code). A sign-out whose answer comes after a sign-in leaves the new sign-in untouched.
- An answer of the current sign-in is applied in full: receipt words, entitlements, credited items, finishing, the run's memory of refused purchases; purchase() answers the server's word, never pass_changed because another call of the same sign-in renewed the pass meanwhile.
- No attached contract is lost through two answers of one sign-in: receipts go one call at a time (each carries the pass the previous answer gave), a pass from a receipt answer replaces the current pass, and a pass from a plain renewal (Login-Billing-Pass, noteResponse) is kept only while the pass it was sent with is still current. noteResponse without the sent header does nothing.
- A sign-in over a kept pass sends it as replaces; on the answer the part removes the kept pass first, then writes K and the purchase mark, then the new pass. An interrupted sign-in leaves no pass. The server refuses the replaced pass id in the same call.

## 2d. Receiving the contract from the phone (contract 1.20; design-reading3.md 3)
1. A signed device -> handoff/start with its pass: the slot records its K and pass id; QR, short code, check number and payloads as in 2 and 2a. 1.22 (F1): written as sslot:<id> and scode:<code> (budget kinds of their own); limited per pass id once the pass opened; a start whose pass did not open (or with an Authorization the route does not read) counts as anonymous and is limited per caller.
2. The phone approves with its store pass: another K -> account_mismatch, nothing written; the starter's K already entitled (exempt, billing off) -> { outcome: "not_needed" }; no live contract -> no_entitlement.
3. The phone shows label and check number; confirm compares the account again and keeps the phone's contract refs in the slot; issuedPassId is the starter's own pass id.
4. The starter takes with its pass and take secret: the pass must be the slot's starter; the slot is taken (one use); the starter's pass is re-issued with its refs plus the phone's: kind signed, same pass id, same login start.
5. The phone records the pass id and label in its device list as today; stop and stop-all-others end it.
While oldHandoff is on, a handoff/start without a pass runs flow 2 unchanged and its confirm issues a handoff pass; when off, it is refused.

## 2e. Proof to a user's own server and the ticket (contract 1.20; design-reading3.md 4.2, 4.6)
1. App -> prove/start { audience, nonce, ticketFor? } with its store or signed pass (a handoff pass: not_store_device). The server keeps proof:<code> with what check answers now (k, pass id, entitlements, refs, login start), the audience, nonce and ticketFor, 60 seconds.
2. The app gives the code to its server; the server -> prove/take { code, audience, nonce }: the code is taken (one use) and compared; a wrong audience or nonce has spent it (proof_gone). Answer { k, passId, entitlements, ticket? }.
Home server side (0.15.0, the home part): the app first gets a nonce from login/nonce, makes the proof code at the operator with audience = the address it connects to, and posts it to login/prove. The home part checks nonce, audience, code form and (unbound) the setup code before it asks the operator once; the owner's account gets a session token (only its hash kept), the entitlement and the ticket. sweep then asks ticket/check for sessions in use every 10 minutes; ended ends the session (a stop from the phone reaches the home server within 10 minutes when the operator is reachable); no answer keeps the session. Stopping one device (selfhosted-form 1.0.3, 0.18.5): GET sessions gives each account session's passId; a store device of the owner sends refuse(passId) to the operator (passIdBelongsTo: only an id of its own account), and the home session ends at its next ticket check (or at once with endSession). The operator still keeps no list of logins.
App side (0.16.0, the home calls): HomeConnection takes the audience from the base URL the product gave it, keeps { base, token, sessionId, ticketFor, provedAt } in the product's store (the token leaves only as the Bearer of a request to that origin), reproves at the product's interval through session/prove, and deletes the record only on a definite 401 or its own end.
3. The ticket (when ticketFor was given) is sealed with its own AAD: k, pass id, login start, refs, value, issue time. ticket/check opens it, ends it when its pass id is refused, notBefore passed its login start or 14 days less one hour after the proof started (1.33: the time proveStart took before it read the refusal records, not the take), else asks the stores for its refs. A server part with ticketDays above passLifetimeDays is refused when it is made. Nothing is stored for it. A ticket never opens where a pass is expected and a pass never as a ticket.

## 3. Every request (design 4.3)
1. Device -> the product's route (or a library path) with the pass: Bearer, or the cookie plus the Origin check (wire-v1: Origin headers, Sec-Fetch-* headers and the method only; the URL the server sees is never trusted, since a proxy rewrites it). Clients send the pass only to the base origin over https (localhost excepted).
2. server.check opens the pass (current key, then previous):
   - refused:<pid> present: pass_refused;
   - the login start is before notbefore:<K>: pass_refused;
   - now - renewed > 14 d less one hour: pass_expired (1.33).
   It then asks the store for each ref (flow 4); refs the store reports dead or carrying another mark are dropped. A ref is one contract, identified by store and id; its entitlement lists the product the store states now (an Apple change of product inside a subscription group replaces the old one), and a product the configuration does not know is not listed (contract 1.14, SEC-060). The per-K memory is updated (flow 6).
3. If renewed > 24 h ago or the refs changed -> renewedPass (14 days less one hour from the time this check took before it read the records; the login start and the kind are kept) in the Login-Billing-Pass header, or a Set-Cookie. A pass_* answer to a cookie-carried pass clears the cookie. Written: nothing.

4. A product with its own HTTP client (contract 1.8) asks passHeader(url) for the Authorization value, which is given only for the base origin. After the answer it calls noteResponse(url, status, headers, errorCode?, sent?), which keeps a renewed pass or drops a dead one, only for the base origin and only while the sent pass is still the current one. Written: nothing on the server.

## 4. Asking the store (design 4.4)
- Apple:
  - Transaction info by transactionId: learns originalTransactionId, productId, appAccountToken, revocation.
  - Subscriptions: all subscription statuses by originalTransactionId; alive = status 1 or 4, not revoked; ended = status 2 or 5, or a revocation date.
  - One-time purchases and consumables: alive = not revoked; ended = a revocation date.
  - Production first, then sandbox on 404 (sandbox stays accepted by default: App Store review buys in the sandbox).
- Google:
  - subscriptionsv2.get: alive = ACTIVE, IN_GRACE_PERIOD, or CANCELED with expiry in the future; ended = EXPIRED, or CANCELED with a stated expiry not in the future.
  - products.get: alive = purchaseState 0; ended = purchaseState 1 (refunded or voided). Pending (2) is neither.
- ended is set only from a state the store stated in its answer. A 404, an item missing from a list, an unparsable or partial body and a timeout never give ended.
  - Mark = obfuscatedExternalAccountId.
- Answers are kept in memory 10 minutes per ref. Store unreachable: the last answer in memory, otherwise "unknown" (served and asked again next time). A store answer that cannot be parsed counts as unreachable. No store text reaches the product.
- The pass holds at most 10 refs (the oldest are dropped) and stays under 3500 bytes sealed.

## 5. Stopping devices (design 4.5)
- Stop one: store device -> POST refuse { passId } with its store pass. Allowed only for a pass id of the same K. Pass ids carry their own proof: pid = b64url(12 random bytes + first 8 bytes of HMAC-SHA256(kKey, "pid:" + K + ":" + random)). Written: refused:<pid> for 14 days.
- Stop all others (lost or stolen phone; contract 1.14, SEC-058): the phone part's stopAllOthers() is a sign-in with the provider sheet and POST signin { ..., stopOthers: true, heldK: the K the device holds (if any) }, one call. A sheet answered with another account than heldK gets account_mismatch before any write, and the device keeps its pass, K, mark and sign-in count (contract 1.16); a device with no account stops the others of the account that signs in (the lost-phone case). Written: notbefore:<K> = now in ms (the larger of old and new) for 14 days; the pass this sign-in returns starts at notBefore, so it is the only survivor. Every older pass of K is refused, a copied one included, and no pass can re-date itself any more (the pass-authenticated route is gone). The phone clears its linked-device list for K.
- 1.34 (0.19.2, the audit of 0.19.1): no storage refuses a refusal record (refused:, notbefore:) because records of another kind filled it (MemoryStorage keeps them outside its cap; the Durable Object storage has no budget for them and drops a full kind's expired records before it refuses). A Google one-time purchase: GET purchases/productsv2/tokens/<token>; the products are the line items Google states; the pass ref keeps the stated product; check asks productsv2 again. Limits written with Storage.hit: receipts per pass id (60 a minute; one hitMany call per request in the library's own storages, one hit per receipt in a product's), proof starts per pass id (10 a minute), auth-code sign-ins per caller (10 a minute), short-code tries per approving pass id (20 per 5 minutes); an IPv6 caller is keyed by its /64. The pass cookie is __Host-lb_pass (Path=/, Secure). The web part's bearer carrier keeps a renewal or a taken pass only from the base origin and a renewal only while the sent pass is current.
- Refusal records and the credentials they stop (1.33, 0.19.1; Airi's t9f question 1): notbefore:<K> (stopOthers sign-in, endAllLogins) and refused:<pid> (refuse, signOut, a replaced pass) live exactly 14 days from their write. Every credential counts its life from a time its issuing call took before it read them: check and a product request (authenticate) renewing, attachReceipt, handoff confirm (the slot's take hands that pass as it is), the signed-handoff take (it reads the starter's records itself), proveStart (the ticket made at proveTake counts from it); a sign-in from its login start. Passes and tickets end one hour before 14 days from that time. So a record written while a call ran outlives what the call issued, and nothing is valid again once a record is gone.
- End all logins of an account (1.32, 0.19.1; server part only, called by the product's own deletion route before it deletes the content): the pass is opened (any kind); written: notbefore:<K> = max(now, the caller's start + 1 ms) (never below a kept value: a valid caller started at or after it) for the pass lifetime, the same record stopOthers writes. Every pass of K whose login began before it is refused at its next check (renewals, receipt passes, handoff and signed-handoff passes and tickets carry their source's start, so they die too); a sign-in after it lives. Nothing returned, onPassEnded { k, all: true }. Not on the wire. Stated: a web sign-in whose provider step finished before the call and whose take comes after starts at the take and lives (it needed the person at the provider and the device's secret); a home server session ends at its next ticket check.
- Sign out (every client part): POST signout with the pass. Written: refused:<own pid> for 14 days; the browser cookie is cleared. On the device, every bit of library data of that account is removed (pass, k, purchaseMark, linked devices). Contract 1.31 (0.18.9): the call goes once and the device data is removed whatever the answer (no connection, a timeout, a 5xx, a 429, any status); only a sign-in that came in meanwhile is left (1.15). The client returns delivered (ok or pass_*, or no pass was kept) or not delivered, never an error for it; only a record that cannot be removed throws pass_store_unavailable, and then the device is still signed in. A not-delivered pass is held by nobody and dies unused within 14 days; the operator learns nothing until then. Exception: the web part in cookie mode cannot remove the HttpOnly cookie itself, so there a sign-out that did not reach the server still throws and nothing changed.

## 6. Non-device callers (design 9)
check updates the per-K memory { active | none } and calls onNone(K) when a device request shows no live entitlement. known(K) -> active, none or unknown (nothing remembered). Memory only, best effort.

## 7. Billing "off" and exempt K
- billing "off": no store is asked; every signed-in K gets the exempt entitlements; receipts answer invalid.
- exemptK: the same entitlements, with no refs needed.

## 8. Device-side storage
- apple: Keychain items only (service configurable, AfterFirstUnlockThisDeviceOnly): the pass, k, purchaseMark, and per K the linked-device list { pid, label, date }. A handoff pass is kept alone (no k, no purchaseMark), which is how the part knows its kind. A read error is reported, never treated as an empty list.
- android: the pass sealed with an AndroidKeyStore AES-GCM key. k, purchaseMark and the linked devices sit in files under noBackupFilesDir, so the library's data is kept out of backups. A handoff pass is kept without account.json.
- web: the browser cookie (HttpOnly), or the desktop product's PassStore.
- 1.29 (0.18.6): beside what an instance keeps, its base origin: apple an `origin` item in the same service; JVM core and android the pass kept as "o1 <origin> <pass>" and `origin` in account.json; desktop `origin` in the pass file. A record of another origin is never sent and is no pass to the instance (1.30): its sign-in replaces it whole, its sign-out removes it without a server call; a record without one (before 0.18.6) is read as before and stamped at its next write.
- 1.24, more than one deployment in one app: each instance keeps all of the above in its own place (apple: its Keychain service; android and the .NET binding: noBackupFilesDir/<storageName> and the key alias <storageName>_pass_key; desktop and JVM core: the stores the product gives). No record, pass, K or mark of one instance is read, written or sent by the other; each pass goes only to its own base origin.
Nothing is logged anywhere: no token, pass, pass id, K, subject, e-mail, name or purchase token.

## 9. A .NET Android app (0.9.0)
The product's C# calls `LoginBilling` (Task) -> `DotnetLoginBilling` (Kotlin, callback) -> `AndroidLoginBilling`: the same flows 1, 3 and 5 as an Android app, nothing new on the wire or the server. Answers come back as JSON strings without purchase mark, pass or purchase token (k and passId only in CheckAsync's answer, 1.39); errors come back as a code and a status only. Everything kept (section 8, android) stays in Kotlin. The pass reaches C# only through `CreateHttpHandler()`: the Authorization value is set on the outgoing request and handed back to noteResponse as `sent` (contract 1.8); no redirect is followed by the default handler, and an answer whose final address is not the base origin is never noted, so a pass neither leaves for nor arrives from another origin (contract section 3); `AuthorizedRequestAsync` keeps it in Kotlin entirely. 1.39 (as desktop): `PassHeader(url)` hands the Authorization value to the product for a base-origin URL only (null elsewhere), for a stack a handler cannot carry (a WebSocket upgrade); a renewal on that path is not noted.

## Attempt limits
- Wrong takeSecret on handoff/take: counted in the slot; the 5th wrong try deletes the slot (slot_gone).
- shortCode on handoff/approve: counted in storage (hit, 1.34) per approving pass id, right and wrong tries alike; 20 per 5 minutes (1.34 as amended) across every place the server part runs, then rate_limited.
- JWKS: refetched at most once a minute per provider; an unknown key id inside that minute is signin_invalid.
- MemoryStorage holds at most maxEntries (100000 by default); when it is full, writes answer rate_limited. The product rate-limits signin/nonce and handoff/start.

## The local form (1.36; docs/local-form.md)
1. Wanting device: makeRequest -> random request id and one-time key; for Google a fresh Google token with nonce SHA-256("lbl2|id"); listens on its private addresses (one port, ≤8 connections, 10 minutes); shows `lbq4:` {id, key, addresses, port, token hash}.
2. Phone: parses the QR (private addresses only), connects, sends sealed open (within 5 s, or dropped); receives the sealed hello (the wanting device's token, checked: signature, issuer, audience, expiry, nonce, and the same provider and subject as the phone's own); the product's confirm; its own store's signed proof (Apple jws, or Play data and signature); a fresh token of the same provider with nonce SHA-256("lbp2|id") (pt), or, when the hello had none, the iPhone's Apple token (at); sends the sealed reply.
3. Wanting device: accepts (its own open request; the proof's signature and chain to the shipped Apple root, or under the app's Play key; app, product, not revoked, not ended; pt's subject its own, or at kept as its sign-in; until = Apple's expiresDate, or pt's iat + 31 days for Play); sends sealed taken; closes. Kept on the device only: provider, subject, the accepted reply. Nothing reaches any server.
4. (1.38) A reply that does not parse or names another request is dropped and the listener waits on; a "none" reply is answered taken and reported not paid; a refused reply gets no taken (the phone reports device_refused). signInLocal, signOutLocal and accept are serialized: a sign-out, or a sign-in that is not the kept account again, ends the open request, and its reply is never written. paidUntil re-checks the kept reply and answers none for a record that does not read, and (1.40) when no sign-in is kept.
