# Keyholes: the parts' shared wire (contract 1.47, section 11; 1.48, section 11.9; 1.49, section 11.12)

A product that has a server knows a device by the device's own key. The server keeps only keyholes { public key, role } in entries. It never checks a sign-in or a payment. Every part follows this page and checks every case of `vectors/keyholes/cases.json` (made by `vectors/keyholes/make.mjs`).

## Encodings
- **base64url:** without padding (b64u), and canonical (1.48): a text is taken only when encoding its bytes again gives the same text (the last character's spare bits are zero). This holds for every key, signature and number (the request nonce) in every part; anything else is refused like a malformed value.
- **Public key:** the 65-byte uncompressed P-256 point (0x04 ‖ X ‖ Y), b64u: 87 characters.
- **Signature:** ECDSA P-256 with SHA-256, as 64-byte r ‖ s (not DER), b64u: 86 characters. Platform DER signatures are converted. Low s only (1.48): every part that signs turns s into n − s when s > n/2 (n the order of P-256); every verifier refuses s > n/2, so one signed text has one signature form.
- **Signed text:** UTF-8 lines joined by "\n", with no trailing newline. The first two lines are the tag `lbk1` and the type. The third is the product's app id (a string the product configures on every part and on the server, 1 to 128 UTF-16 code units, no "\n").
- **Times:** milliseconds since 1970 as decimal integers.

## The device's key
- **Creation and reuse:** one key per account on a device. It is made the first time the device signs in to that account, and kept with `account = hex(SHA-256(provider + ":" + subject))`.
- **Signing out:** keeps it; the library does not sign while signed out.
- **Signing in:** the library compares the kept key's account with the sign-in, not the product (1.48). Each sign-in the local form makes (signInLocal, and the fresh token of makeRequest) runs the part's DeviceKeys switch with that provider and subject:
  - The same account goes on with the same key.
  - Another account means **leave** (below), then the key is deleted and a new one made. The leave is the one the product gives with its keyholes setting (its KeyholeClient's leave); with none given, the key is deleted with no server call, as when the server cannot be reached.
  - The key the switch answers is the one the hello carries.
  - A key store that fails at the switch leaves no key: the request carries no k (so no add), and the sign-in and the paid check go on. A failing leave never holds the switch back.
- **Account deletion:** the product's account deletion calls `deleteKey` (after leave).
- **Where it lives:**

| Platform | Store |
|---|---|
| apple | CryptoKit `P256.Signing.PrivateKey`, kept in the part's Keychain service, this-device-only, not synchronizable |
| android | AndroidKeyStore EC P-256, non-exportable (alias per app) |
| JVM and desktop on Linux | a file only its user can read (0600 in a 0700 folder; the JVM sets these permissions on POSIX file systems only). A key file that exists but cannot be read is `key_store_unavailable`, never "no key" (1.48) |
| Windows | a CNG software key, non-exportable, holding only the key (0.23.1, 1.56: the Microsoft Software KSP refuses a custom persisted property for a user who is not elevated); the account hash is in one small file `account` beside the local record (`%LOCALAPPDATA%\app\login-billing`), written after the key is made. A key without its file, or a file without its key, is no key (the orphan is deleted) and is replaced at the next sign-in. A failure is `key_store_unavailable` with the OS error number in `Detail`, and one line (code and number only) goes to the part's log |

- **Tests:** a memory store.
- **Never logged:** the key, a signature, a nonce.
- **Role (1.49, section 11.12):** an entry has exactly one **parent**: the device that started it, or the device the parent handed the role to. Every other device is a **child**, an iPhone, iPad, Mac or Android device of the same account included. Such a child still reads its own store for payment. The server keeps the role; the library sets what a device asks for (below), never the product.
- **Start (1.49):** only on the person's own choice of "start here", on the first device; before it, the product calls the request's `keepSignIn()` (1.52), so the request's own sign-in is kept with no second sheet. The library never starts an entry on sign-in. A device that is not the first signs in and shows its QR for the parent.

## The texts a person sees (contract 1.50, section 11.12: a guideline for products)
The texts are not part of the library (the Owner, 2026-11-24). A product writes them on its own screens, following contract section 11.12: the first sign-in screen, the QR screen (the local form's QR included), the one choice "start here" on the first device, and what it shows when `keys/accept` answers `signer_not_parent` (the QR was read by a device that is not the entry's parent). The library's own static `/join/` page is the only text the library shows.

## Signed request
**Header:**

```
Login-Billing-Key: v1 k=<pub> t=<ms> n=<nonce> s=<sig>
```

The fields are in this order, separated by single spaces. The nonce is exactly 16 random bytes, b64u (22 characters); k is 87 characters, s 86, t a plain decimal. Anything else is `key_invalid`.

**Signed text** (type `req`):

```
lbk1
req
<appId>
<pub>
<METHOD upper case>
<path with query, exactly as sent, starting with "/">
<b64u(SHA-256(body bytes)); an empty body hashes the empty string>
<origin: scheme://host[:port], lower case, no default port, no trailing slash>
<t>
<nonce>
```

**What the server does with it:**
- **Rebuild:** it rebuilds the text from the request it received: method, path with query, body bytes, and its own configured origin. It never reads request.url's scheme or host.
- **Order of checks:**
  1. The header parses. Otherwise `key_invalid` (401).
  2. The signature verifies under k (k, n and s canonical, s low). Otherwise `key_invalid` (401).
  3. |t − now| ≤ 120000. Otherwise `time_off` (401, body `{ "error": "time_off", "now": <server ms> }`).
  4. The pair (k, nonce) is unused. It is then kept until t + 120000. Otherwise `key_replayed` (401).
  5. k is a keyhole: answers `{ entry, key: k, role }`. Otherwise `not_signed_in` (401), except on `keys/start` and `keys/accept`.
- **Client retry:** on `time_off` the client sets its offset = now − its own clock and retries the same call once, signed again with a new nonce. Then it gives up with `time_off`.
- **Other HTTP stacks:** the client part offers `header(method, url, body)` for a product's own HTTP stack. It is given only for the configured origin.
- **The server's time on a product's own call (1.48 11.10):** when such a call is answered 401 with the JSON body `{ "error": "time_off", "now": <server ms> }`, the product reads `now` from it and gives it to `useServerTime(now)` (Kotlin, Swift; `UseServerTime` in C#). Every later header is signed with that clock. The product then signs the same call again with a new header, once, as the part does for its own calls.

## Add statement
The parent signs it after the confirm screen of section 10's exchange. Type `add`:

```
lbk1
add
<appId>
<key: the new device's pub>
<role: parent | child>
<issued: ms, the parent's clock>
<signer: the parent's own pub>
```

**Sent as** `{ "key", "role", "issued", "signer", "s" }`, where s is the signer's signature of that text.

**Section 10 additions:**
- **Hello:** may carry `"k"` (the wanting device's pub) and `"r"` (the role it asks for), always both or neither. A part with keyholes configured always sends them (the key of the request's own account, see "Signing in"). 1.49: `r` is `child`, and `parent` only when the product makes the request with handOver on the person's own choice to hand the parent role to this device.
- **QR hash (1.48 K2):** the QR's `h` covers what the hello carries: `b64u(SHA-256(UTF-8 t))` for a hello with no `k`, and `b64u(SHA-256(UTF-8 (t + "|" + k + "|" + r)))` for a hello with `k` and `r`. Every phone checks `h` over the hello it got, whether it will sign or not; a mismatch, or a hello with only one of `k` and `r`, is `request_invalid` before the confirm. The QR is read from the wanting device's screen, so someone between the devices cannot have the phone sign another key or role.
- **Reply:**
  - A phone whose own keyholes are configured adds `"add"` to its reply after the confirm. It does so whenever the hello carried `k`, a `none` reply included. 1.49: the phone does not know whether it is the entry's parent; any phone signed in to the same account signs, and the server takes the add only from the entry's parent (a child's add: `signer_not_parent`).
  - The signer key is the kept key only when its account is the phone's own kept sign-in (1.48); any other key, or none, signs nothing. The library never makes a key while answering.
  - After the confirm the phone checks its sign-in again (1.48): signed out meanwhile is `signin_required`, another account `other_account`; only then it reads its key and signs.
  - **The add's token (1.48 K1):** a reply that carries an `add` always carries `pt`, a fresh token of the hello's provider made on the phone, with nonce `nonce("lbp2", id + "|" + b64u(SHA-256(the signer's 65 bytes)))`, a `none` reply included (an iPhone shows its Sign in with Apple sheet then too). A reply with no `add` keeps `nonce("lbp2", id)`.
  - A phone without keyholes sends no `add`.
  - A phone that would sign checks the hello first: `k` must be a 65-byte point on P-256 and `r` parent or child, else `request_invalid` before the confirm. A phone that would not sign (no keyholes, no key of its own account) ignores `k` and `r` beyond the hash.
  - The parent keeps nothing.
- **Wanting device:** keeps the reply's `add` only when (1.48 K1) the reply's `pt` verifies as a token of the request's own provider with the add nonce of that add's `signer`, and its subject is this device's own; and the add verifies, names the key and role its hello carried and is for its app id. Any other add is ignored and never changes the paid result:
  - A paid reply: its `pt` is checked with the add nonce when the reply's add has a `signer` that is a canonical 65-byte point, else with `nonce("lbp2", id)`. 1.56 (0.23.1): the add is taken as soon as that `pt` has verified (provider, this device's subject, the add's nonce), before the store proof is judged. A proof the device's own rules refuse (no apple or play rules, `sandbox_refused`, `product_unknown`, `not_this_app`) ends the paid result with its own code and leaves the add on the request. Admission does not depend on payment. Everything else as section 10.
  - A `none` reply: not paid as before; its add is kept only behind a `pt` as above, otherwise there is no add and no error.
  - A reply whose `pt` fails (or is missing, or another account's) exposes no add. It returns the reply's `add` to the product with the request's result. That is `awaitPaid`'s answer plus `add`, or for not_paid the `add` on the error. The product, or the part's `KeyholeClient.sendAdd`, sends it.

## Routes (under the product's prefix, POST, JSON body, every call a signed request)

| Route | Body | Rule | Answer |
|---|---|---|---|
| `keys/start` | `{ "role": "parent" }` | key in no entry; role must be parent; called only on the person's choice of "start here" (1.49), never on sign-in | 200 `{ entry, role }`; key already in an entry: 409 `already_in_entry`; role child: 403 `not_parent` |
| `keys/accept` | `{ "add": {…} }` | see below | 200 `{ entry, role }` |
| `keys/others` | `{}` | caller is a parent | 200 `{ removed: n }`; child: 403 `not_parent` |
| `keys/leave` | `{}` | caller in an entry | 200 `{}` |

**accept, in this order:**
1. `add.key` equals the request's k. Otherwise 403 `add_not_yours`: a stranger cannot move a keyhole.
2. The add's text verifies under `add.signer` (canonical key and signature, low s). Otherwise 403 `add_invalid`.
3. The signer is the parent of an entry now. Otherwise 403 `signer_not_parent`. (1.49: `add.key` equal to `add.signer`, a parent adding itself, is 403 `add_invalid`, whatever the role; checked with step 1.)
4. |issued − now| ≤ 600000. Otherwise 401 `time_off` with now.
5. The add was not taken before: the record is `a:` + b64u(SHA-256(UTF-8 of the add's signed text)), kept until issued + 600000 (1.48 K3: the signed content, not the signature bytes). Otherwise 409 `add_used`.

**Then the key goes into the signer's entry (1.49: one parent per entry):**
- `add.role` parent is a **hand-over**: the key becomes the entry's parent and the signer becomes a child, in the same write. A role change inside an entry has no event; a product reads the role from `verify`.
- Already there as a child, added as a child: nothing changes.
- In no entry: added (event `added`).
- A child elsewhere: it moves alone (`removed` from the old entry, then `added`; `emptied` if the old one is left with nothing).
- The parent of another entry: its whole entry joins, and every device of it is a child of the signer's entry, the key itself too unless the add hands it the parent role (`joined { from, into }`, then the old entry is gone; no `emptied`). This is how entries started apart become one.
- An entry kept from 0.21.x may hold more than one parent; a hand-over leaves it with one.

**others:** removes every other keyhole of the caller's entry (`removed` for each).

**leave:** removes the caller's own keyhole (`removed`; `emptied` when it was the last). The client deletes its key afterwards, also when the server cannot be reached.

**Errors** are `{ "error": code }` with the status above. Bad JSON, a role other than parent or child, or an add with fields of the wrong type is 400 `bad_request`; a malformed signer key or add signature is 403 `add_invalid`. A failing store is 500 `internal`. The handler never echoes input.

## Events (the server part to the product)
`{ type: "added" | "removed", entry, key, role }`, `{ type: "joined", from, into }`, `{ type: "emptied", entry }`. They are called after the write. A handler that throws or rejects never fails the change.
- `joined` is a move of many keys at once: every key of `from` is now in `into`, with no per-key event and no `emptied` for `from`.
- A role can change inside an entry with no event (an add of a key already there): the product reads the role from `verify` at every check, never from what it kept.

## The product's edge (1.48)
Before it calls `handle` or `verify`, the product caps the request body (a few KiB is enough: the largest body the routes take, an add, is about 0.5 KiB) and limits calls from one source at its own edge (a stranger can start one entry per key it makes). The library does not refuse a body for its size.

## The store (the product gives it; `MemoryKeyholeStore` for tests only: it does not serialize concurrent requests)
- `keyhole(key) -> { entry, role } | undefined`
- `keys(entry) -> [{ key, role }]`
- `write(ops)`: one atomic step. ops are `{ set: [[key, { entry, role }]], delete: [key] }`, and the product's storage must apply all or none. The interface has no conditional write, so the product's storage serializes the keyhole calls (one Durable Object, one transaction, or one lock); two parallel starts or accepts must not both pass their reads.
- `useOnce(id, untilMs) -> boolean`: true when id was unused; the id is kept until untilMs.

Entry ids are 16 random bytes, b64u, and never change. The store holds nothing else.

## Server part API (`@kitepon/login-billing/server`)
- `createKeyholes({ appId, origin, store, now?, onEvent? })`. It returns:
  - `verify(request)`: `{ entry, key, role }`, or throws the error above, for the product's own routes.
  - `handle(request)`: answers the four routes. `request.path` is the full path with query as received (the prefix is part of the signed text, so the product never strips it); the route is the path's end `/keys/start`, `/keys/accept`, `/keys/others` or `/keys/leave`. Any other route or method: 404 `not_found`, before any signature check. It answers a web Response (JSON, no-store).
- request = `{ method, path, headers, body: Uint8Array }`.
- WebCrypto only (workerd).
