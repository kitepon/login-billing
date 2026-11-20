# Wire contract v1

Mounted by the product under one prefix (for example `/auth/v1`). All methods are POST with JSON bodies and answers. Status codes are fixed here (contract section 4).

## Carrying the pass
- Native and desktop clients: `Authorization: Bearer <pass>`. A renewed pass comes back in the `Login-Billing-Pass` response header; the client stores it.
- Browsers: cookie (default name `lb_pass`, HttpOnly, Secure, SameSite=Strict, Path configurable, default "/"), set on handoff/take and on renewal. Every cookie-authenticated request must carry an `Origin` header listed in the product's allowed origins, or it gets 403 origin_refused. Browsers send no Origin on same-origin GET/HEAD; such a request passes only with `Sec-Fetch-Site: same-origin` and when the request's own origin is an allowed origin.

## Paths
| Path | Pass | Body | Answer |
|---|---|---|---|
| signin | - | { provider: "apple" or "google", idToken, nonce?, receipts?: Receipt[], deviceLabel? }, or the Google id-only route (off unless the server configures googleCode): { provider: "google", authCode, receipts?, deviceLabel? } | { pass, k, purchaseMark, entitlements, credited } |
| receipt | required | { receipts: Receipt[] } | { pass, entitlements, credited } |
| handoff/start | - | { deviceLabel } | { slotId, qrPayload, shortCode, takeSecret, checkNumber, expiresAt } |
| handoff/approve | required | { slotId } or { shortCode } | { slotId, deviceLabel, checkNumber } |
| handoff/confirm | required | { slotId } | { issuedPassId } |
| handoff/take | - | { slotId, takeSecret, carrier?: "bearer" or "cookie" } | { status: "pending" } or { status: "ready", pass? } (no pass in the body when carrier is cookie) |
| refuse | required | { passId } | { ok: true }; a pass id of another K: 400 bad_request |
| stop-all-others | required | {} | { ok: true, pass? }: every other pass of the same K whose login started before now is refused; the caller's own pass comes back renewed (body for bearer, cookie for browsers) |
| signout | required | {} | { ok: true }; the caller's own pass id is refused and the cookie cleared (Max-Age=0) |

Receipt: { store: "apple", transactionId } or { store: "google", productId, purchaseToken }.
Entitlement: { productId, kind: "subscription" or "one_time", store: "apple" or "google" or "exempt", expiresAt? (ISO 8601) }.
Credited: { purchaseId, productId, quantity } (consumables the product's credit callback accepted).
qrPayload: `lbq1:<slotId>`. The product may wrap it in its own link.
shortCode: 8 characters, Crockford base32, shown as XXXX-XXXX; input is case-insensitive and ignores "-" and spaces.
checkNumber: 2 digits, "00"-"99".
k and purchaseMark: lowercase UUID string.

## Errors
Answer body: { error: <code> }. No other text.
| Code | HTTP |
|---|---|
| bad_request | 400 |
| receipt_invalid | 400 |
| signin_invalid | 401 |
| signin_email_refused | 401 (id-only route: the grant or the id token showed an e-mail or a name) |
| pass_invalid | 401 |
| pass_expired | 401 |
| pass_refused | 401 |
| no_entitlement | 402 |
| origin_refused | 403 |
| receipt_other_account | 409 |
| slot_gone | 410 |
| rate_limited | 429 |
| internal | 500 |
