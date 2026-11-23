# Wire contract v1 (library 0.10.0, contract 1.20)

Mounted by the product under one prefix (for example `/auth/v1`). All methods are POST with JSON bodies and answers, except GET websignin/callback (1.20). Status codes are fixed here (contract section 4).

## Carrying the pass
- Native and desktop clients: `Authorization: Bearer <pass>` (scheme matched case-insensitively). A renewed pass comes back in the `Login-Billing-Pass` response header, and the client stores it. Clients send the pass only to the configured base origin, over https (localhost, 127.0.0.1 and [::1] excepted).
- Browsers: cookie `__Host-lb_pass` (1.34, N10: always the __Host- prefix, Path=/, Secure, no Domain, HttpOnly, SameSite=Strict; the product may change only the part after the prefix; the path is not configurable), set on handoff/take and on renewal; a cookie of another name (a plain `lb_pass` a sibling host planted) is never read. Origin check for a cookie-carried pass (contract 1.9 section 4): with an `Origin` header, it must be one of the product's allowed origins (exact match). Without one, only GET or HEAD passes, and only when `Sec-Fetch-Site` is absent, `same-origin` or `none`, or the request is a top-level navigation (`Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`). Anything else gets 403 origin_refused. The check never reads the scheme or host of the URL the server sees: behind a TLS-terminating proxy that is http://, not the public origin. A product's GET or HEAD route never changes state. Whenever the server answers pass_* to a cookie-carried pass, it clears the cookie (Max-Age=0).

## A product that keeps its own HTTP stack (contract 1.8)
Every Bearer-carrying client part (apple, android and the JVM core for StoreDevice and OtherDevice, web in bearer mode) also offers two calls next to authorizedRequest:
- passHeader(url): the Authorization value ("Bearer <pass>"), only for a URL of the configured base origin (which is https, localhost excepted). For any other URL, or with no pass, it gives nothing.
- noteResponse(url, status, headers, errorCode?): for an answer from the base origin, it keeps a renewed pass from Login-Billing-Pass and drops the pass when the answer is a pass_* error. Answers from another origin change nothing. The optional sent value (the header that went out) makes the call change the pass only while it is still that pass, so a late answer cannot overwrite a newer pass.
See docs/own-http-stack.md for an OkHttp interceptor, URLSession and fetch. The library ships no HTTP dependency for this.

## Pass kinds
A pass is "store" (issued by signin; kept through renewal and receipt), "signed" (1.20: issued by websignin/take; re-issued with contracts by a 1.20 handoff) or "handoff" (issued by the old handoff/confirm while oldHandoff is on). Only a store pass may call receipt, handoff/approve, handoff/confirm and refuse; any other pass gets 403 not_store_device. Only a signed pass may start a 1.20 handoff; a store or signed pass may call prove/start; a handoff pass gets 403 not_store_device for both (it never proved its account). Any pass may be checked and may sign itself out. check answers kind "store", "signed" or "handoff"; a server older than 0.10.0 reads a signed pass as handoff.

## Paths
| Path | Pass | Body | Answer |
|---|---|---|---|
| signin/nonce | - | {} | { nonce, expiresAt }: valid 5 minutes, usable once |
| signin | - | { provider: "apple" or "google", idToken, nonce, receipts?: Receipt[], deviceLabel?, stopOthers?: true, replaces?: pass, heldK?: K } (1.14; heldK 1.16). stopOthers: in this call every pass of the same K whose login started before now is refused and the pass returned starts now; it is the only way to stop all others (SEC-058). heldK (1.16): the account number the device holds, sent by the phone parts with stopOthers; when it is present and the sign-in is another account the answer is 409 account_mismatch before any write (no notBefore, the replaced pass not refused, no pass issued; the nonce is spent). A device with no account sends none and stops the others of whoever signs in. replaces: the pass this device kept until now; its pass id is refused in the same call; a replaced pass that cannot be refused (unreadable, expired, storage full) never fails the sign-in (SEC-061). The nonce comes from signin/nonce and is required. Apple: the id token's nonce claim is the SHA-256 hex of it, so the app hands Apple sha256hex(nonce). Google: the claim is the nonce itself. Google id-only route (off unless the server configures googleCode): { provider: "google", authCode, receipts?, deviceLabel?, stopOthers?, replaces?, heldK? }, no nonce | { pass, k, purchaseMark, entitlements, credited, receiptResults } |
| receipt | store | { receipts: Receipt[] } | { pass, entitlements, credited, receiptResults } |
| handoff/start | signed (1.20), or none while oldHandoff is on | { deviceLabel, payload?, tag? } (1.17: both or neither; payload base64url of at most 1024 bytes, tag base64url of 32 bytes, else 400) | { slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt }. With a signed pass the slot records the starter's account and pass id. Without a pass and oldHandoff off: 401 pass_invalid |
| handoff/approve | store | { slotId } or { shortCode } | { slotId, deviceLabel, checkNumber, payload?, tag? } (the starter's, as stored). A 1.20 slot of another account: 409 account_mismatch, nothing written. A 1.20 slot whose starter is already entitled (exempt): { outcome: "not_needed" } (200, an outcome, never an error) |
| handoff/confirm | store | { slotId, payload?, tag? } (the approver's; same bounds) | { issuedPassId }: an old slot's new handoff pass; a 1.20 slot's starter pass id (its own pass is re-issued at take). A 1.20 slot of another account: 409 account_mismatch |
| handoff/take | the starter's signed pass for a 1.20 slot, else none | { slotId, takeSecret, carrier?: "bearer" or "cookie", accept?: boolean (1.17 N1) } | { status: "pending" } or { status: "ready", pass?, payload?, tag? } (no pass in the body when carrier is cookie; payload and tag are the approver's). A checked slot taken with carrier cookie: the first ready answer carries payload and tag, sets no cookie and holds the slot (its end unchanged); accept: true then sets the cookie and drops the slot (400 bad_request on a slot never answered as held; slot_gone once dropped); accept: false drops it and answers { status: "dropped" }. Bearer takes and unchecked slots ignore accept. A 1.20 slot answers the starter's own pass re-issued with the approver's contracts (same pass id and login start, kind signed); its pass must be the slot's starter, else 410 slot_gone. The ready slot is spent by Storage.take, so of two parallel takes one gets the pass |
| refuse | store | { passId } | { ok: true }; a pass id of another K: 400 bad_request |
| signout | any | {} | { ok: true }; the caller's own pass id is refused and the cookie cleared (Max-Age=0) |
| websignin/start (1.20) | - | { provider: "apple" or "google", return, secretHash (hex SHA-256 of a secret of 16 or more bytes only the device holds), stopOthers?: true, heldK?: K } | { loginId, providerUrl }. return must be one of the product's configured forms (below), else 400 return_refused; a provider without a web client: 400 provider_unknown |
| websignin/callback (1.20, GET) | - | ?code&state, or ?error&state, from the provider | 302 to the stored return with `result=<code>` (one use, 60 s), or with `error=signin_cancelled` (the person cancelled) or `error=signin_failed&reason=<r>` (anything else; 0.13.0: r is provider_denied, exchange_failed:<the provider's OAuth error code>, token_invalid:<signature, issuer, audience, expiry or nonce> or internal, and the server writes the same as its one log line); Referrer-Policy: no-referrer, Cache-Control: no-store. An unknown or used state: 400 with a plain page, redirected nowhere |
| websignin/take (1.20) | - | { loginId, secret, resultCode, replaces?: pass (refused in the same step whatever its account, as in signin; never fails the take; 0.10.1 refused only a pass of the same account, corrected in 0.11.0) } | { pass (signed), k, entitlements }. Any wrong part, a used, expired or missing result: 410 login_gone (the record is spent either way). heldK recorded and another account signed in: 409 account_mismatch, nothing written. stopOthers recorded: every older pass of K is refused in this step |
| check (1.20, 0.10.1) | any | {} | { k, kind, passId, entitlements } (contract 1.18's public face; a renewal in the header) |
| prove/start (1.20) | store or signed | { audience (an exact origin: scheme://host[:port], lowercase, default port dropped, no path), nonce (8-256 characters), ticketFor? (at most 64 bytes) } | { code } (128 bits, one use, 60 s) |
| prove/take (1.20) | - | { code, audience, nonce } | { k, passId, entitlements, ticket? }. Unknown, used or expired code, or a wrong audience or nonce: 410 proof_gone (the code is spent either way) |
| ticket/check (1.20) | - | { ticket } | { entitlements, value }. 401 ticket_invalid (not a ticket; a pass is never one), 401 ticket_ended (its login was stopped, or it is older than 14 days) |

Receipt: { store: "apple", transactionId } or { store: "google", productId, purchaseToken }. At most 20 per call (more: 400 bad_request); clients send one per contract and in chunks.
receiptResults: one { result } per receipt, in the order sent. result is one of:
- attached: the store confirmed it for this K. The client finishes the transaction.
- ended (contract 1.13): the store stated the purchase is over for everybody: a subscription expired (Apple status 2, Google EXPIRED or CANCELED with expiry past) or revoked (Apple status 5 or a revocation date), a one-time purchase or consumable refunded or revoked (Apple revocation date, Google purchaseState 1). Judged before the mark, whatever K it carries. The client finishes it (Apple); at Google there is nothing to finish and the client stops sending it. Only a state the store stated: a 404, a subscription missing from the status list, a malformed or partial body or a timeout is never ended. Billing retry, grace, on hold, paused and pending are not ended.
- other_account: it carries another K's mark. It gives this K nothing. The client keeps it and does not send it again in this run.
- invalid: not this app, unknown product, malformed, a consumable with no credit callback, billing "off"; also a contract the store calls not alive but not over (billing retry, on hold, paused, pending) and a purchase the store does not know. The client keeps it and does not send it again in this run.
- store_unreachable: the store could not be asked, or the product's credit() failed. The client keeps it and sends it again later.
A receipt never fails the call. A client of 0.5.1 or older reads ended as store_unreachable (Kotlin's fallback for an unknown word; Swift keeps any other word unfinished).
Entitlement: { productId, kind: "subscription" or "one_time", store: "apple" or "google" or "exempt", expiresAt? (ISO 8601) }.
Credited: { purchaseId, productId, quantity } (consumables the product's credit callback accepted).
qrPayload: `lbq1:<slotId>`. The product may wrap this plain payload in its own link (it carries no secret); scanners ignore codes without the lbq1: prefix (after unwrapping). A checked payload (`lbq2:`, below) is never wrapped: it is shown bare, read only by the app's own scanner, and every part accepts it only as the whole scanned text (contract 1.17, Airi's F1 on 0.8.0).
shortCode: 8 characters, Crockford base32 (no I, L, O, U), shown as XXXX-XXXX; input is case-insensitive and ignores "-" and spaces.
checkNumber: 2 digits, "00"-"99".
k and purchaseMark: lowercase UUID string. Clients put purchaseMark on purchases.
deviceLabel: at most 64 characters; the product must not put a person's name in it (use the model, e.g. "iPhone", "Chrome on Windows").

## Handoff payloads (contract 1.17)
The server stores the two payloads and tags in the slot until pickup or 5 minutes, never logs and never reads them beyond the size bounds. The check is end to end between the two devices; vectors/handoff-tags.json holds fixed cases every part reads.
- Secret S: 10 random bytes (80 bits) made by the starting device, never sent to the server. Written as 16 Crockford base32 characters (big-endian, 5 bits each, alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ).
- QR payload of a checked handoff: "lbq2:" + slotId + "." + the 16 characters, built by the starting part. Never inside a link and never logged: a link is fetched by whatever opens it, which would hand the secret to a server. A handoff without payloads keeps the server's "lbq1:" + slotId.
- Typed form of a checked handoff: the server's code, a space, then the 16 characters in 4 groups of 4: "ABCD-2345 WXYZ-6789-KMNP-QRST". The approving part normalizes (case, I/L -> 1, O -> 0, hyphens and spaces ignored), sends the first 8 characters as shortCode and keeps the other 16.
- Starter's tag: HMAC-SHA-256(S, "lbh1" || 0x01 || payloadS).
- Approver's tag: HMAC-SHA-256(S, "lbh1" || 0x02 || u8(length of slotId) || slotId (ASCII) || u16 big-endian(length of payloadS) || payloadS || payloadA), slotId as the approving part knows it (from the QR, or named by the approve answer when typed).
- The starter chooses a checked handoff by giving a payload (an empty one included); the approver's tag is then required, its payload may be empty.
- binding_failed (device-side): the approving part refuses before the product's confirm screen when the starter's tag is missing or wrong, when the approve answer names another slot than its QR, or when a payload is asked for on an unchecked handoff; the taking part does not keep the pass (and signs it out) when the approver's tag is missing or wrong, or after 5 minutes on its own monotonic clock from the start answer.

## Web sign-in returns (1.20)
The server redirects only to a return the product configured, checked strictly at websignin/start and kept in the record:
- loopback (when on): `http://127.0.0.1:<port>/<path>`, host exactly 127.0.0.1, an explicit port, no user info, one path segment of 16-128 base64url characters made for this login, no query or fragment, written exactly as the URL parser writes it;
- links: one of the configured https addresses, exact match;
- sessionSchemes: a URL whose scheme is one of the configured schemes (seen only by the platform's auth session).
The provider page: Google with scope openid, S256 PKCE and the nonce; Apple with response_mode query, no scope and the SHA-256 hex of the nonce, so the id token check is the one of signin. The callback address is publicOrigin + prefix + "/websignin/callback".

## Errors
Answer body: { error: <code> }. No other text.
| Code | HTTP |
|---|---|
| bad_request | 400 |
| signin_invalid | 401 |
| signin_email_refused | 401 (id-only route: the grant or the id token showed an e-mail or a name) |
| pass_invalid | 401 |
| pass_expired | 401 |
| pass_refused | 401 |
| no_entitlement | 402 |
| origin_refused | 403 |
| not_store_device | 403 |
| account_mismatch | 409 (signin or websignin/take with heldK of another account, 1.16; a 1.20 handoff slot of another account) |
| return_refused | 400 (1.20) |
| provider_unknown | 400 (1.20) |
| slot_gone | 410 |
| login_gone | 410 (1.20) |
| proof_gone | 410 (1.20) |
| ticket_invalid | 401 (1.20) |
| ticket_ended | 401 (1.20) |
| rate_limited | 429 (also: the product's storage is full) |
| internal | 500 |

## Product duties
The server part limits the anonymous paths per caller itself (0.10.1, contract 1.21): signin/nonce, handoff/start without a pass, websignin/start, prove/take and ticket/check, and (1.34, N08) a signin with an authCode, counted with Storage.hit where every isolate sees it (429 rate_limited past the limit); an IPv6 caller counts by its /64 (1.34, N09). Per pass id (1.34): receipt counts receipts, 60 a minute (a call with no receipt counts nothing, N07); prove/start 10 a minute (N02); short-code tries on handoff/approve 20 per 5 minutes (right tries count too). A request body is limited to 64 KiB while it is read, and a Content-Length over it is refused before reading (1.34, N11). The caller is CF-Connecting-IP unless the product gives createHandler a caller function; behind your own proxy give the address it vouches for. The address is never stored: the counter's key is an HMAC under kKey. Storage needs take(key), one read-and-delete call: every one-use record (nonce, ready slot, web-login state and record, proof code) is spent by it, never by get then delete (two parallel requests both passed a get on 0.7.2). On workerd use the library's Durable Object storage (durableObjectStorage, 0.10.0), or one of your own that keeps take atomic. oldHandoff (default "on"): turn it off when the product's installed apps all sign in; then handoff/start without a pass is refused.
