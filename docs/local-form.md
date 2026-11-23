# The local form: the parts' shared rules (contract 1.35 section 10)

No server of the operator, no pass, no account number. The wanting device (Windows, Linux, a second phone) and the paying phone talk through the user's own server, whose home part in local mode carries strings it never reads (docs/home-wire-v1.md, "Local mode"). Every part follows this page and checks every case of `vectors/local/cases.json`.

## Strings
- **request** = `lbl1.` + base64url(JSON `{ "v": 1, "id": <request id>, "p": "apple" | "google", "t": <identity token> }`). The request id is 16 random bytes, base64url (22 characters). Made by makeRequest after a fresh provider sign-in.
- **QR** = `lbq3:` + request id + `.` + base64url(SHA-256(request string)). The QR never carries the request: the paying phone reads it from the server by its id and refuses it unless its hash is the one in the QR (contract 1.35 as ruled: one form).
- **reply** = `lbr1.` + base64url(JSON `{ "v": 1, "kind": "first" | "refresh", "id": <request id or pairing id>, "s": "apple" | "google" | "none", "jws"?: <Apple signed transaction>, "data"?: <Play original JSON>, "sig"?: <Play signature, base64>, "pt"?: <the paying phone's identity token> }`). `pt` is required with `s: "google"` and absent otherwise. `s: "none"`: the phone holds no purchase of the product's.

## Nonces (base64url of SHA-256 of the UTF-8 string)
- the request's token: `lbl1|<request id>|<server origin>`;
- the phone's token in a Google reply: `lbr1|<id>|<server origin>` (id: the request id for a first reply, the pairing id for a refresh).
The prefixes differ so a request's own token (the same account) can never stand as a phone's token. The server origin is `scheme://host[:port]`, lowercase host, default port dropped: the server the device is in.

## Identity token checks (makeRequest's token on the phone; a reply's `pt` on the wanting device)
RS256 only, the key by `kid` from the provider's published keys (Apple https://appleid.apple.com/auth/keys, Google https://www.googleapis.com/oauth2/v3/certs); issuer per provider (Apple `https://appleid.apple.com`; Google `https://accounts.google.com` or `accounts.google.com`); audience among the product's configured client ids; not expired; the nonce as above. Errors: `request_invalid` (format, signature, key, algorithm, issuer, audience), `request_expired`, `other_server` (the nonce is not this request's or this server's), `other_account` (the subject is not the device's own, compared by the caller).

## Store proofs
- **Apple** (the signed transaction, StoreKit `jwsRepresentation`): header alg `ES256` only; `x5c` leaf, intermediate, root; the chain must end in the shipped Apple Root CA - G3 (`vectors/local/apple-root-ca-g3.pem`; tests use the case file's test root), checked at the transaction's `signedDate`, no revocation check (stated limit: a certificate Apple revokes later is not noticed); the leaf carries OID 1.2.840.113635.100.6.11.1 and the intermediate 1.2.840.113635.100.6.2.1; the signature (raw r‖s) under the leaf's key. Then: `bundleId` configured (`not_this_app`), `productId` configured (`product_unknown`), no `revocationDate` (`revoked`), `expiresDate` absent (no end) or after now (`ended`), `environment` `Production`, or `Sandbox` only when the product turns sandbox on (`sandbox_refused`). Answers productId, until (expiresDate or none), original (originalTransactionId).
- **Google** (Play `Purchase.getOriginalJson()` and `getSignature()`): SHA1withRSA over the JSON's UTF-8 bytes under the app's public key (the Base64 key of Play Console; Google's reference names RSASSA-PKCS1-v1_5 and no hash; Google's former device sample used SHA-1; the first real test purchase proves it). Then `packageName` configured (`not_this_app`), the product (`productId`, or the first of `productIds`) configured (`product_unknown`), `purchaseState` 0 (`not_paid`). Answers productId and token (purchaseToken). Errors otherwise `proof_invalid`.

## accept on the wanting device
- **first**: `id` is the device's own open request. Apple: the proof's until. Google: `pt` checked (nonce `lbr1|<request id>|server`, subject = the device's own kept subject), until = `pt`'s iat + the product's days (31 when it sets none). `none`: not paid (the device is in all the same). Accepting a first reply makes a **pairing**: { id = the request id, store, ref = original transaction id (Apple) or purchase token (Google), productId, until }.
- **refresh**: `id` is a pairing the device holds; the proof is the same purchase (same ref); its until reaches further than the pairing's. Google: `pt` checked with nonce `lbr1|<pairing id>|server` and its iat later than the pairing's. Anything else: refused (`refresh_refused`); the device asks for a new request.
- The accepted reply and the pairing are kept on the device (no secret). accept answers { paid, productId, until }.
