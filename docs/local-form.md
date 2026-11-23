# The local form: the parts' shared rules (contract 1.36 section 10)

Exactly two devices: the **wanting device** (Windows, Linux, a second phone or tablet) and the **authenticating phone**. No server of any kind. The phone sends one sealed reply straight to the wanting device over the same local network. Every part follows this page and checks every case of `vectors/local/cases.json` (made by `vectors/local/make.mjs`).

## The exchange
1. **makeRequest** on the wanting device: a random request id and a random one-time key (16 bytes each, base64url). For Google, a fresh Google sign-in whose nonce is `nonce("lbl2", id)`. It listens on each of its private addresses (IPv4 10/8, 172.16/12, 192.168/16; IPv6 fc00::/7; never 0.0.0.0, a global, shared 100.64/10, link-local or loopback address) at one free port; no private address: fails at once with `unreachable_same_wifi`. At most 4 addresses go into the QR.
2. **QR** = `lbq4:` + base64url(JSON `{ "v": 1, "id", "k": key, "a": [addresses], "p": port, "h"?: base64url SHA-256 of the Google token }`). The phone refuses a QR that names any address that is not private, more than four, a key or id that is not 16 bytes, or port 0 (`qr_invalid`).
3. The phone connects to the addresses in turn (short timeout each). None answers: `unreachable_same_wifi` ("put both on the same Wi-Fi, marked as a private network"). The platform refuses local network access: `local_network_denied` ("allow local network access for this app in Settings"; the way out is to allow it and make a new QR).
3b. On connecting, the phone at once sends a sealed **open** `{ "v": 1 }`. The wanting device drops a connection whose first frame does not arrive within 5 seconds or does not open under the key (direction open), and waits on; so a device on the network that does not hold the key cannot hold a connection slot (a phone that does may take minutes for its person to confirm).
4. The wanting device sends a sealed **hello** `{ "v": 1, "t"?: its own identity token, nonce("lbl2", id) }`. A wanting device that is signed in sends one (Google on any device; Apple on Apple's own devices); a device that is not Apple's and chose Apple sends none. The phone checks the token's hash against `h`, then the token (below), and that its provider and subject are the phone's own sign-in (`other_account`).
5. The product's confirm screen on the phone; then the phone's own store; then the sealed **reply** `{ "v": 1, "id", "s": "apple" | "google" | "none", "jws"?, "data"?, "sig"?, "pt"?, "at"? }`.
   - The store proof follows the phone's store: an iPhone sends `s: "apple"` and `jws`; an Android phone `s: "google"`, `data` and `sig`; no purchase `s: "none"`.
   - The token follows the hello: with `t`, the reply carries `pt`, a fresh token of the same provider made on the phone for this request (nonce `nonce("lbp2", id)`); without `t` (a device that is not Apple's and chose Apple), it carries `at`, the iPhone's Apple token made for this request (Sign in with Apple sheet, nonce `nonce("lbp2", id)`).
6. The wanting device **accepts** (below), sends a sealed **taken** `{ "v": 1, "taken": true }`, and closes the listener. A reply that opens under the key ends the request whatever accept decides: a refusal (`other_account`, `product_unknown`, …) sends no taken, the phone reports that the device refused, and the wanting device needs a new QR. A reply that does not parse, or names another request id, is dropped and the listener waits on. It takes one reply only; a connection with no valid open frame within 5 seconds is dropped and the listener waits on; at most 8 connections at once; it closes after 10 minutes anyway.

## Frames and sealing
A frame is a 4-byte big-endian length, then 12-byte random nonce ‖ ciphertext ‖ 16-byte tag. AES-128-GCM under the QR's key, AAD = UTF-8 `lbl2|<request id>|<direction>` (open and reply: phone to wanting device; hello and taken: wanting device to phone). A length over 16 KiB is refused before the body is read (`frame_too_long`); anything that does not open is `sealed_invalid`.

## Nonces
`nonce(prefix, id)` = base64url(SHA-256(UTF-8 `prefix|id`)). `lbl2` for the wanting device's own Google token, `lbp2` for the phone's token in a reply. The prefixes differ so the wanting device's own token can never stand as the phone's.

## Identity token checks
In this order: format; signature (RS256 only, the key by `kid` from the provider's published keys: Apple https://appleid.apple.com/auth/keys, Google https://www.googleapis.com/oauth2/v3/certs); issuer per provider (Apple `https://appleid.apple.com`; Google `https://accounts.google.com` or `accounts.google.com`); audience among the product's configured client ids; not expired (`exp` equal to now is expired); the nonce (a missing one is `other_request`). Errors: `request_invalid`, `request_expired`, `other_request`; `other_account` when the subject is not the expected one (compared by the caller).

## Store proofs
- **Apple** (StoreKit `jwsRepresentation`): header alg `ES256` only; `x5c` of exactly three certificates whose third is a configured root (Apple Root CA - G3, embedded in each part's code; the same certificate as `vectors/local/apple-root-ca-g3.pem`, SHA-256 63343ABF…3E9179; tests use the case file's test root); the chain checked at the transaction's `signedDate`, no revocation call (stated limit); the leaf carries OID 1.2.840.113635.100.6.11.1 and the intermediate 1.2.840.113635.100.6.2.1; the raw r‖s signature under the leaf's key. Then `bundleId` (`not_this_app`), `productId` (`product_unknown`), no `revocationDate` (`revoked`), `expiresDate` absent or after now (`ended`), `environment` `Production`, or `Sandbox` only when the product turns it on (`sandbox_refused`); any other environment is `proof_invalid`. Answers productId, until, original.
- **Google** (Play `getOriginalJson()`, `getSignature()`): SHA1withRSA over the JSON's UTF-8 bytes under the app's Base64 public key (built as agreed; the first real test purchase proves it). Then `packageName` (`not_this_app`), `productId` or the first of `productIds` (`product_unknown`), `purchaseState` 0 (`not_paid`). Answers productId, token.

## accept on the wanting device
The reply's `id` is its own open request (`request_gone` otherwise, also for a second reply). The token: when the hello carried `t`, `pt` is required, checked, and its provider and subject must be this device's own (`other_account`); when it did not, `at` is required, checked (provider apple), and its provider and subject are kept as this device's sign-in. The period: an Apple proof's own until; a Play proof's until = `pt`'s iat + the product's days (31 when none; a Play proof always comes with `pt`, since an Android phone signs in with Google and a request without `t` is answered only by an iPhone). `none`: not paid. Kept on the device in the platform's protected storage: provider and subject, and the accepted reply. **paidUntil** re-checks the kept reply against now at every app opening; once ended, the device makes a new request (a new QR).

## Public API (the names every part uses)
| | Kotlin (JVM core `LocalForm`, android `AndroidLocal`) | Swift (`LocalForm` actor) | C# desktop (`DesktopLocal`) and .NET Android (`LocalForm`) |
|---|---|---|---|
| sign in (Google; Apple natively on Apple devices) | `signInLocal(provider)` | `signInLocal(_:)` | `SignInLocalAsync(provider)` |
| wanting device: request | `makeRequest(provider): LocalRequest` (`qr`, `expiresAt`, `awaitPaid()`, `close()`) | `makeRequest(provider:) -> LocalRequest` | `MakeRequestAsync(provider) -> LocalRequest` (`Qr`, `ExpiresAt`, `AwaitPaidAsync()`, `Dispose()`) |
| wanting device: check a reply | `accept(reply)` (inside awaitPaid; public for tests) | `accept(_:)` | `Accept(reply)` |
| wanting device: paid until | `paidUntil(): LocalPaid?` | `paidUntil() -> LocalPaid?` | `PaidUntil() -> LocalPaid?` |
| phone: answer a QR | `answer(qr, confirm)` (android) | `answer(qr:confirm:)` | `AnswerAsync(qr, confirm)` (.NET Android) |
| phone: own store | `ownPurchases()`, `purchase(...)` (android) | `ownPurchases()`, `purchaseLocal(_:)` | `OwnPurchasesAsync()`, `PurchaseAsync(...)` (.NET Android) |
| sign out | `signOutLocal()` | `signOutLocal()` | `SignOutLocal()` |
`LocalPaid` = { productId, until (none for a one-time purchase), store }.
