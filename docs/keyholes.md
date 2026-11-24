# Keyholes: the parts' shared wire (contract 1.47, section 11)

A product that has a server knows a device by the device's own key. The server keeps only keyholes { public key, role } in entries. It never checks a sign-in or a payment. Every part follows this page and checks every case of `vectors/keyholes/cases.json` (made by `vectors/keyholes/make.mjs`).

## Encodings
- **base64url:** without padding (b64u).
- **Public key:** the 65-byte uncompressed P-256 point (0x04 ‖ X ‖ Y), b64u: 87 characters.
- **Signature:** ECDSA P-256 with SHA-256, as 64-byte r ‖ s (not DER), b64u: 86 characters. Platform DER signatures are converted.
- **Signed text:** UTF-8 lines joined by "\n", with no trailing newline. The first two lines are the tag `lbk1` and the type. The third is the product's app id (a string the product configures on every part and on the server, at most 128 characters, no "\n").
- **Times:** milliseconds since 1970 as decimal integers.

## The device's key
- **Creation and reuse:** one key per account on a device. It is made the first time the device signs in to that account, and kept with `account = hex(SHA-256(provider + ":" + subject))`.
- **Signing out:** keeps it; the library does not sign while signed out.
- **Signing in:**
  - The same account goes on with the same key.
  - Another account means **leave** (below), then the key is deleted and a new one made.
- **Account deletion:** the product's account deletion calls `deleteKey` (after leave).
- **Where it lives:**

| Platform | Store |
|---|---|
| apple | CryptoKit `P256.Signing.PrivateKey`, kept in the part's Keychain service, this-device-only, not synchronizable |
| android | AndroidKeyStore EC P-256, non-exportable (alias per app) |
| JVM and desktop on Linux | a file only its user can read (0600 in a 0700 folder) |
| Windows | a CNG software key, non-exportable |

- **Tests:** a memory store.
- **Never logged:** the key, a signature, a nonce.
- **Role:** is what the device's own app states. **parent** is a device signed in with its own store's provider (Apple on iPhone, iPad, Mac; Google on Android). **child** is any other.

## Signed request (replaces the pass)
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
  2. The signature verifies under k. Otherwise `key_invalid` (401).
  3. |t − now| ≤ 120000. Otherwise `time_off` (401, body `{ "error": "time_off", "now": <server ms> }`).
  4. The pair (k, nonce) is unused. It is then kept until t + 120000. Otherwise `key_replayed` (401).
  5. k is a keyhole: answers `{ entry, key: k, role }`. Otherwise `not_signed_in` (401), except on `keys/start` and `keys/accept`.
- **Client retry:** on `time_off` the client sets its offset = now − its own clock and retries the same call once, signed again with a new nonce. Then it gives up with `time_off`.
- **Other HTTP stacks:** the client part offers `header(method, url, body)` for a product's own HTTP stack (as passHeader was). It is given only for the configured origin.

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
- **Hello:** may carry `"k"` (the wanting device's pub) and `"r"` (its role). A part with keyholes configured always sends them.
- **Reply:**
  - A phone whose own keyholes are configured and whose role is parent adds `"add"` to its reply after the confirm. It does so whenever the hello carried `k`, a `none` reply included.
  - A phone without keyholes sends no `add`.
  - A phone that would sign checks the hello first: `k` must be a 65-byte point on P-256 and `r` parent or child, else `request_invalid` before the confirm. A phone that would not sign (no keyholes, a child, no key) ignores `k` and `r`.
  - The parent keeps nothing.
- **Wanting device:** keeps the reply's `add` only when it verifies, names the key and role its hello carried and is for its app id; any other add is ignored and never changes the paid result. A reply refused for another reason exposes no add. It returns the reply's `add` to the product with the request's result. That is `awaitPaid`'s answer plus `add`, or for not_paid the `add` on the error. The product, or the part's `KeyholeClient.sendAdd`, sends it.

## Routes (under the product's prefix, POST, JSON body, every call a signed request)

| Route | Body | Rule | Answer |
|---|---|---|---|
| `keys/start` | `{ "role": "parent" }` | key in no entry; role must be parent | 200 `{ entry, role }`; key already in an entry: 409 `already_in_entry`; role child: 403 `not_parent` |
| `keys/accept` | `{ "add": {…} }` | see below | 200 `{ entry, role }` |
| `keys/others` | `{}` | caller is a parent | 200 `{ removed: n }`; child: 403 `not_parent` |
| `keys/leave` | `{}` | caller in an entry | 200 `{}` |

**accept, in this order:**
1. `add.key` equals the request's k. Otherwise 403 `add_not_yours`: a stranger cannot move a keyhole.
2. The add's text verifies under `add.signer`. Otherwise 403 `add_invalid`.
3. The signer is a parent in an entry now. Otherwise 403 `signer_not_parent`.
4. |issued − now| ≤ 600000. Otherwise 401 `time_off` with now.
5. The add was not taken before: the record is SHA-256 of s, kept until issued + 600000. Otherwise 409 `add_used`.

**Then the key goes into the signer's entry:**
- Already there: nothing changes, and the role is updated to add.role.
- In no entry: added (event `added`).
- A child elsewhere: it moves alone (`removed` from the old entry, then `added`; `emptied` if the old one is left with nothing).
- A parent elsewhere: its whole entry joins (`joined { from, into }`, then the old entry is gone).

**others:** removes every other keyhole of the caller's entry (`removed` for each).

**leave:** removes the caller's own keyhole (`removed`; `emptied` when it was the last). The client deletes its key afterwards, also when the server cannot be reached.

**Errors** are `{ "error": code }` with the status above. Bad JSON, a role other than parent or child, or an add with fields of the wrong type is 400 `bad_request`; a malformed signer key or add signature is 403 `add_invalid`. A failing store is 500 `internal`. The handler never echoes input.

## Events (the server part to the product)
`{ type: "added" | "removed", entry, key, role }`, `{ type: "joined", from, into }`, `{ type: "emptied", entry }`. They are called after the write. A handler that throws or rejects never fails the change.

## The store (the product gives it; `MemoryKeyholeStore` for tests)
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
