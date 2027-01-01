# Keyholes: the parts' shared wire (contract 1.47, section 11; 1.48, section 11.9; 1.49, section 11.12; 1.57, a browser as a child)

A product that has a server knows a device by the device's own key. The server keeps only keyholes { public key, role } in entries. It never checks a sign-in or a payment. Every part follows this page and checks every case of `vectors/keyholes/cases.json` (made by `vectors/keyholes/make.mjs`).

## Encodings
- **base64url:** without padding (b64u), and canonical (1.48): a text is taken only when encoding its bytes again gives the same text (the last character's spare bits are zero). This holds for every key, signature and number (the request nonce) in every part; anything else is refused like a malformed value.
- **Public key:** the 65-byte uncompressed P-256 point (0x04 ‖ X ‖ Y), b64u: 87 characters.
- **Signature:** ECDSA P-256 with SHA-256, as 64-byte r ‖ s (not DER), b64u: 86 characters. Platform DER signatures are converted. Low s only (1.48): every part that signs turns s into n − s when s > n/2 (n the order of P-256); every verifier refuses s > n/2, so one signed text has one signature form.
- **Signed text:** UTF-8 lines joined by "\n", with no trailing newline. The first two lines are the tag `lbk1` and the type. The third is the product's app id (a string the product configures on every part and on the server, 1 to 128 UTF-16 code units, no "\n").
- **Times:** milliseconds since 1970 as decimal integers.

## The device's key
- **Creation and reuse:** one key per account on a device. It is made the first time the device signs in to that account, and kept with `account = hex(SHA-256(provider + ":" + subject))`.
- **The unbound key (1.73, 0.31.1; store-capable parts only: Swift, Android, .NET Android):** a parent that starts on Layer 1 without any Apple or Google sign-in calls `ensureUnboundKey()` (Swift: `DeviceKeys.ensureUnboundKey()`; .NET: `Keyholes.EnsureUnboundKey()`). It makes one P-256 key kept with the account text `unbound` (or gives the kept key, bound or not), and `KeyholeClient.start()` and every signed request use it at once. The first sign-in (`DeviceKeys.use` / `switchTo` / `keyFor`, which `signInLocal` and `makeRequest` run) **binds that same key in place** to the account: the account text becomes `hex(SHA-256(provider + ":" + subject))`; the key is not made again, `leave` does not run, and the server's keyhole, entry id and data do not change. Nothing on the wire changes. A part that cannot be a parent (a plain JVM, Linux, the browser) refuses with `parent_unsupported`.
- **Signing out:** keeps it; the library does not sign while signed out.
- **Signing in:** the library compares the kept key's account with the sign-in, not the product (1.48). Each sign-in the local form makes (signInLocal, and the fresh token of makeRequest) runs the part's DeviceKeys switch with that provider and subject:
  - The same account goes on with the same key.
  - Another account means **leave** (below), then the key is deleted and a new one made. The leave is the one the product gives with its keyholes setting (its KeyholeClient's leave); with none given, the key is deleted with no server call, as when the server cannot be reached. 0.31.13: inside the switch the KeyholeClient leave does not wait for the server: it signs `keys/leave` with the old key while it is there, the keys are switched, and the signed request is sent once in the background (10 s at most; no `time_off` retry, so a request the server refuses leaves the keyhole until a parent signs the device out; a short-lived process may end before it is sent). A leave of the product's own that does not go through KeyholeClient is awaited as before, and so is one moved to a detached task, except on desktop, where the switch mark flows into `Task.Run` and a `LeaveAsync` there is sent in the background too.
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
- **Transport origin (1.76, 11.8):** the origin is `https`, or plain `http` when its host is loopback (`localhost`, `127.0.0.1`, `::1`) or on a private network: IPv4 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local `169.254.0.0/16`; IPv6 `fc00::/7` and `fe80::/10`; a name ending in `.local` (mDNS). The check reads the host text only (no DNS lookup, so `localhost.evil.example` and `x.local.evil.example` are public). Any other `http` origin is `bad_request`. Kotlin core (and so Android; its transport path too since 0.31.11: before, a `WireTransport` base had to be https, so the .NET Android `Keyholes` with a session threw at construction), the .NET Android cookie transport (`KeyholeSessionTransport.cs`, 0.31.10; it was https-only in 0.31.4 to 0.31.9), desktop .NET and Swift `KeyholeClient` all follow it; the browser part keeps its own rule below. The team clients (`TeamClient`, `TeamDevice`, `InvitePage`) do not: their plain http is loopback only (docs/team.md). What can be read on the LAN over plain `http`: keyhole requests carry signatures, no token and no personal data, but the entry, the role and the public keys are readable, and so is any cookie or Authorization value the product's session adds through `KeyholeSessionTransport`; a deployment reachable from the internet uses `https`. A product-supplied transport (the .NET Android `Keyholes` with the product's HTTPS session) follows the same rule as the built-in client since 0.31.11: its base is `https` or private-LAN `http` (11.8 above), and every url it sends keeps the base's scheme, host and port.
- **Other HTTP stacks:** the client part offers `header(method, url, body)` for a product's own HTTP stack. It is given only for the configured origin, and is none while the device has no key; a key store that cannot be read throws its own error in every part (Swift `header` is `throws`). The browser part refuses another origin with `origin_invalid`, and its `keysUrl` and `teamUrl` must be https (http only for localhost, 127.0.0.1 and [::1], no credentials), else `url_invalid` (0.30.1); the Kotlin `WireClient` takes a direct `request(url)` only on its own origin (`bad_request`).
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
  - A paid reply: its `pt` is checked with the add nonce when the reply's add has a `signer` that is a canonical 65-byte point, else with `nonce("lbp2", id)`. 1.56 (0.23.1): the add is taken as soon as that `pt` has verified (provider, this device's subject, the add's nonce), before the store proof is judged. A proof the device's own rules refuse (no apple or play rules, `sandbox_refused`, `product_unknown`, `not_this_app`) ends the paid result with its own code and leaves the add on the request. Admission does not depend on payment. 1.57 (0.24.0): the wanting device also sends `taken` before it fails (the add was taken and the reply was used), so the phone reports sent, not `device_refused`; `awaitPaid` still ends with the proof's own code. A reply that fails before the add is taken (a bad `pt`, another account's) sends nothing: `device_refused`. Everything else as section 10.
  - A `none` reply: not paid as before; its add is kept only behind a `pt` as above, otherwise there is no add and no error.
  - A reply whose `pt` fails (or is missing, or another account's) exposes no add. It returns the reply's `add` to the product with the request's result. That is `awaitPaid`'s answer plus `add`, or for not_paid the `add` on the error. The product, or the part's `KeyholeClient.sendAdd`, sends it.

## Routes (under the product's prefix, POST, JSON body, every call a signed request)

| Route | Body | Rule | Answer |
|---|---|---|---|
| `keys/start` | `{ "role": "parent" }` | key in no entry; role must be parent; called only on the person's choice of "start here" (1.49), never on sign-in; sent by store-capable parts only (0.30.3: the desktop part and the browser have no `start`; 0.30.4: the Kotlin core refuses it, `parent_unsupported`, unless its key store is `AndroidDeviceKeys`) | 200 `{ entry, role }`; key already in an entry: 409 `already_in_entry`; role child: 403 `not_parent` |
| `keys/accept` | `{ "add": {…} }` | see below | 200 `{ entry, role }` |
| `keys/others` | `{}` | caller is a parent | 200 `{ removed: n }`; child: 403 `not_parent` |
| `keys/leave` | `{}` | caller in an entry | 200 `{}` |
| `keys/admit` (1.57) | `{ "add": {…}, "consent": { "id", "exp", "s" } }` | the caller is a parent and signs an add for a browser's key as a child, and carries that browser's own consent (1.59); see "admit" below | 200 `{ entry, role: "child" }` |
| `keys/recovery` (1.66) | `{}` | registered caller | 200 `{ entry, role, parent }` for zero or one parent, or `{ entry, role, parents }` for several |
| `keys/recover` (1.66) | `{ entry, parents }` or legacy `{ entry, parent }` | registered child of this entry, matching the complete parent set | 200 `{ entry, role: "parent" }`; 403 `not_child`; 409 `recovery_changed` |
| `keys/me` (1.57) | `{}` | the caller is a keyhole | 200 `{ entry, role }`; a key in no entry: 401 `not_signed_in` |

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

**admit (1.57), in this order.** A browser cannot listen on the local network, so it is admitted through the server by the phone. The caller is the phone, the add is for the browser's key:
1. The body is JSON `{ "add": {…} }` and the add has the five fields (`key`, `role`, `issued`, `signer`, `s`) of the right types. Otherwise 400 `bad_request`.
2. `add.role` is `child` and `add.key` is not the request's k. Otherwise 403 `add_invalid` (this admission path creates a child; the caller cannot admit itself).
3. `add.signer` equals the request's k (the phone signs the add and sends it with its own key). Otherwise 403 `add_not_yours`. (In accept the add's key is the caller; here the add's signer is.)
4. The caller is the parent of an entry now. Otherwise 403 `signer_not_parent` (a child's key is refused: only the parent admits).
5. (1.59) The browser's consent. `body.consent` is `{ id, exp, s }`: `id` the canonical b64u of 16 bytes, `exp` a safe integer (ms), `s` a signature. It is valid when `exp` is not past (`now ≤ exp`) and not more than 20 minutes ahead (the 10 minutes the browser gives itself and 10 minutes for its clock), and `s` verifies, under `add.key` (the browser's own key, canonical, low s), over the text `lbk1/admit-consent/<appId>/<add.key>/<id>/<exp>` (UTF-8, `/` between the parts; the app id has no `/`, the key and the id are base64url). Missing, malformed, past, too far ahead or wrongly signed: 403 `consent_invalid`, nothing changed and nothing spent. This is accept's `add_not_yours` for a key that cannot send the request: only the key's own holder can say that it wants in, so a stranger who saw the QR once (its public key is reused) cannot admit, move or pre-empt that key after the consent has run out.
6. The add's text verifies under `add.signer` (canonical key and signature, low s). Otherwise 403 `add_invalid`.
7. |issued − now| ≤ 600000. Otherwise 401 `time_off` with now.
8. The add was not taken before: the record is `a:` + b64u(SHA-256(UTF-8 of the add's signed text)), kept until issued + 600000. Otherwise 409 `add_used`.
9. The consent is spent: the record is `c:` + b64u(SHA-256(UTF-8 of `appId`, `add.key` and `id` joined by a newline)), kept until `exp`. Spent before: 403 `consent_invalid`. It is spent after every other check and just before the write, so a refusal above leaves the consent usable until it runs out (the phone retries with the same QR within its time), and a spent one changes nothing.

Then the key goes into the caller's entry by the same last step as accept (one shared tail in the code), with role child: already there as a child, nothing changes; a child elsewhere moves alone (`removed`, `added`, `emptied` for an emptied old entry); the parent of another entry joins as accept says (`joined`). The new key is an `added` child of the caller's entry. The answer is `{ entry, role: "child" }`. Nothing else is written; the server never sees a token, a subject or a provider.

A valid consent keeps 1.57's move and join as documented below. A QR made by 0.24.0 has no consent and is refused with `consent_invalid` (make a new QR). The server learns nothing new about a person: the consent holds the browser's key, a request id and a time.

**me (1.57):** `verify(request)` and the answer `{ entry, role }`; a key that is in no entry is 401 `not_signed_in` (the signed-request check 5). It is how a browser learns it is admitted.

**Errors** are `{ "error": code }` with the status above. Bad JSON, a role other than parent or child, or an add with fields of the wrong type is 400 `bad_request`; a malformed signer key or add signature is 403 `add_invalid`. A failing store is 500 `internal`. The handler never echoes input.

## Recover an unavailable parent (contract 1.66 §11.13)

- `keys/recovery {}` returns the 0.29.0 object `{ entry, role, parent }` when there is at most one parent. Its `parent` is a public point or null. A legacy entry with multiple parents returns `{ entry, role, parents }` with the complete sorted set of parent points.
- `keys/recover { entry, parents }` (or the 0.29.0 single-parent body) is signed with the same key that read the snapshot. The client first verifies a fresh nonce-bound provider sign-in locally and rechecks its original key and account binding. The server verifies key possession, entry and exact parent set. The token and account binding never travel to it.
- A changed entry or parent set returns `recovery_changed` (409); a missing registration returns `not_signed_in`; an already-parent signer cannot promote itself. Success returns `{ entry, role: "parent" }`. A read after a lost response can recognize success. The existing removed event is emitted per deleted parent after commit. The existing children are retained. The product explains that recovery signs out the prior parent devices. The team router requires the separate team recovery path.
- A recovered parent (a store-capable part: Swift, Kotlin, Android, .NET Android; never Windows, Linux or the browser) can authorize a replacement using the existing signed add. For clients without a scanner, paste the replacement's join code and give it back the sealed return link. For key-only answers the reply's store is `none`; the add still requires the provider's token with the existing add nonce.

## A browser as a child (contract 1.57, library 0.24.0; 1.59, library 0.24.1)
A browser is a device with a key and a keyhole like any other, but it cannot listen on the local network, so a phone admits it through the product's server. The server still checks no sign-in and no payment and keeps only keyholes. The browser's part is the web part (`@kitepon/login-billing/web`, `js/src/web`, one dependency: qrcode-generator 2.0.4). Paid state is the product's, not the library's.

### The browser device
- **Key:** an ECDSA P-256 key pair made with WebCrypto, **non-extractable** (the private key can never be read out), kept as a `CryptoKeyPair` with the account hash `hex(SHA-256(provider + ":" + subject))` in IndexedDB of the product's origin. Never synced. Where the tab is cleared or Safari evicts the site's data (after 7 idle days), the key is gone: a new key, admitted again.
- **KeyStore:** an interface `get` / `put` / `delete`; `IndexedDbKeyStore` (the browser) and `MemoryKeyStore` (tests). A product or a test gives the store to `BrowserDevice(appId, store)`; nothing else is global.
- **header(method, url, body):** the signed request of "Signed request" above, exactly: text `lbk1|req|appId|k|METHOD|path+query|b64u(SHA-256 body)|origin|t|n` (one per line), ECDSA P-256 as raw r ‖ s with low s, the header `Login-Billing-Key: v1 k=… t=… n=… s=…`. The origin is the url's. `pub` is the public key (87 characters).
- **One key per account:** `forAccount(account)` gives the kept key when the kept account is that account. The first sign-in makes the key (or, on a store-capable part, binds the unbound key of 1.73 in place); signing in as another account than the kept key's means **leave** (a signed `keys/leave` with the old key, sent in the background since 0.31.13 as in "The device's key" (the browser part with `keepalive: true`, so it outlives the tab's trip to the provider; 10 s at most), never holding anything back when it fails), then the old key is **deleted**, then a **new** key is made, as in "The device's key". `deleteKey` is the product's account deletion (after leave).
- **me() and leave():** helpers over `fetch` that send `keys/me` and `keys/leave` with the signed header (no key kept: `not_signed_in`; the network fails: `request_failed`; a 2xx that does not read: `bad_response`). A browser learns it is admitted by `me()`: its entry and role, or `not_signed_in` while it is not.

### The browser's request and its QR (lbw1)
1.67: two calls on two page loads, because the sign-in is a same-tab redirect (no popup; "The browser's sign-in" below). `startRequest(o)` leaves the page; `finishRequest()` runs on the page the provider returned to and answers `{ id, qr, svg }`, or `undefined` when there is nothing to finish (no request started, the person came back with the Back button, or an account switch sent the tab to the provider a second time):
1. `startRequest` checks the app id, the provider and the redirect address (the page's own origin) and makes a candidate key: the kept one (the pending key is cleared), or a fresh non-extractable one kept in the store's **pending** slot (`getPending`, `putPending`, `deletePending`; IndexedDB key `"p"` of the existing object store, no version change). The pending key is not the active key: `pub()`, `me()` and `header()` report no key until `finishRequest` succeeds. `id` = 16 random bytes, b64u.
2. `nonce` = `b64u(SHA-256("lbw1|" + id + "|" + key))` (UTF-8; `key` is the 87-character text as sent). The tab goes to the provider asking for that nonce; the record kept across the trip is in "The browser's sign-in".
3. `finishRequest` reads the token, checks its nonce and `sub` (`token_invalid`; the phone checks the rest), and takes the account from `sub` (a hash; the subject is not kept). Another account than the kept key's: leave (a failure never stops it), delete the key, clear the pending key, and `startRequest` runs again by itself for a fresh key (`usesKept` false, so it cannot loop); `finishRequest` answers `undefined` and the second return completes the QR. The key and the account are kept once the account is known, and the pending key is cleared.
4. (1.59) The consent: `exp` = now + 600000 (ms, decimal) and `s` = the browser's own key's signature (raw r ‖ s, low s, b64u, 86 characters) over `lbk1/admit-consent/<appId>/<key>/<id>/<exp>`. It is made with the same non-extractable key, so only this browser can make it.
5. `qr` is the text, `svg` the same text as an SVG (qrcode-generator, error correction level L, quiet zone 4).

**Text (join link only; there is no bare form):**

```
https://login-billing.kitepon.dev/join/<appId>#lbw1:<id>.<key>.<provider>.<exp>.<s>.<token>
```

- The link's rules are the lbq4 link's: https, that host, path `/join/<appId>` with the app id `[A-Za-z0-9._-]{1,128}`, no query, no deeper path, a fragment. Anything else is `qr_invalid`.
- The fragment is `lbw1:` and six parts split on `.` **with limit 6**, because the token holds two dots: `id` = canonical b64u of 16 bytes (22 characters); `key` = canonical b64u of a 65-byte uncompressed P-256 point on the curve (87 characters); `provider` = `google` or `apple` (lower case); `exp` (1.59) = the consent's time, 1 to 15 decimal digits with no leading zero; `s` (1.59) = the consent's signature, canonical b64u of 64 bytes (86 characters); `token` = the identity JWT, three non-empty parts. A part that fails is `qr_invalid`. A QR of 0.24.0 (four parts) reads its token's header as `exp` and fails there: `qr_invalid`.
- The role is always child; it is not in the text.
- The token's nonce claim equals the nonce above exactly, for Google and for Apple (as `lbl2` and `lbp2` do).
- Every part's `isLibraryQR` or scanner accepts exactly the cases of `vectors/browser/cases.json` with `ok: true` and refuses the others, and so does its parser. The bare `lbw1:` text is refused; the `lbq4:` cases are unchanged.

### The browser's sign-in: a same-tab redirect (contract 1.67; `js/src/web/signin.ts`)
Popups are gone (iPhone Safari and iPhone Chrome block them after an asynchronous key step). The tab itself goes to the provider and comes back with the identity token in the URL fragment. The token stays in the page; it is never sent to the product's server. It goes to the phone only inside the QR (or a sealed reply), on the screen. Removed from the web part: `signInGoogle`, `signInApple`, `GoogleOptions`, `AppleOptions`, `BrowserSignIn`, `window.open` polling, Sign in with Apple JS, and the single-call `BrowserDevice.makeRequest`, `recoverParent` and `answerCode`; 0.30.2 removes `startRecoverParent`, `finishRecoverParent`, `startAnswerCode`, `finishAnswerCode` and the `identity` option, because a browser key can never be a parent. The wire (lbw1, `keys/*`) is unchanged.
- **`RedirectOptions`** = `{ provider, clientId, redirectUri }`. `redirectUri` must be on the page's own origin: another origin (or none) is `redirect_uri_invalid`, before anything is stored or opened; another provider is `provider_invalid`.
- **Google:** `location.assign` to `https://accounts.google.com/o/oauth2/v2/auth` with `client_id`, `redirect_uri`, `response_type=id_token`, `scope=openid`, `nonce`, `state` (16 random bytes, b64u), `prompt=select_account`. **Never Google Identity Services** (its credential carries e-mail, name and picture, and the token is shown in a QR); with scope openid alone the token holds none of them.
- **Apple:** `location.assign` to `https://appleid.apple.com/auth/authorize` with `client_id` (the Services ID), `redirect_uri`, `response_type=code%20id_token` (the space is `%20`, never `+`), `response_mode=fragment`, `state`, `nonce` and **no `scope`**, as the Swift, Kotlin and desktop web sign-ins. No Apple script is loaded. Apple's `code` in the fragment is never read.
- **The record across the trip:** `sessionStorage` `login-billing:web:<appId>` holds `{ kind, provider, clientId, redirectUri, nonce, state, at }` and the flow's own ids (request id and public key, recovery's entry and expected parents, the add's signer): no token, no subject, no name. Starting a redirect replaces a stale record.
- **The return:** the `id_token` is read from `location.hash` only, never from the query (`error` with `state` may come in the query when the fragment is empty). When a record of the flow's kind exists and `state`, `id_token` or `error` is present: the fragment is removed from the address (`replaceState(pathname + search)`) **before** any asynchronous step or throw, the record is removed at once (single use), then: older than 10 minutes `sign_in_timeout`; a missing or different `state` `state_mismatch`; `access_denied` (Google) or `user_cancelled_authorize` (Apple) `sign_in_cancelled`; another error or no `id_token` `sign_in_failed`. A failure also drops the pending key.
- **Back button (self-exit):** a record exists but the page came back with none of `state`, `id_token`, `error`: the record and the pending key are removed and `finish*` answers `undefined`, no error. The person starts again; nothing waits.
- **`RedirectHost`** = `{ storage, location, replaceUrl, now? }` (`BrowserDeviceOptions.redirect`, `TeamDeviceOptions.redirect`): the page's `sessionStorage`, `location`, `history.replaceState` and `Date.now` by default; a test gives its own.
- The product's web client id (Google) or Services ID (Apple) must be among the audiences of the phone that answers, and `redirectUri` must be registered with the provider.

### What the phone checks and does (`answerBrowser`; `answer` routes an lbw1 link to it)
In this order; each failure ends it with its code and sends nothing:
1. No admit configured (the phone's `LocalKeyholes` has none): `admit_missing`, before anything is asked of the person. (1.59) A link whose app id is not the `LocalKeyholes` app id: `wrong_app`, before anything is asked and before the token is looked at.
2. Parse the link as above: `qr_invalid`.
3. The token (same checks as every identity token: format, signature by the provider's keys, issuer, audience among the phone's audiences, not expired, subject not empty, nonce = the lbw1 nonce of this id and key): `request_invalid`, `request_expired`, `other_request`.
4. The phone's kept sign-in is the same provider and subject: not signed in `signin_required`, another subject `other_account` (the phone checks the person is the same; no sheet).
5. The product's confirm, told the role `child`. Declined: nothing is sent.
6. The kept sign-in again (signed out meanwhile `signin_required`, another account `other_account`), then its own key for that account (none: `no_key`; a key is never made while answering).
7. It signs an add (`appId`, the browser's key, `child`, now, the phone's own key as signer) and sends `POST keys/admit { add, consent: { id, exp, s } }` (1.59: the consent exactly as the QR carried it; the phone does not check it, the server does) through the product's `KeyholeClient` (that client's origin and signed header, signed with the phone's own key). The product's answers keep their codes (`signer_not_parent` when the phone is a child, `add_used`, `time_off` and the others above).
The result is Taken (admitted) or Declined (step 5). The phone keeps nothing. The phone gets the product's client through the keyholes setting: Kotlin `LocalKeyholes(appId, keys, admit, leave)` (`admit` is a `BrowserAdmit`, which `KeyholeClient` implements; a plain interface, so a trailing lambda still binds to `leave`), Swift `LocalKeyholes(appId:keys:leave:admit:)` (`admit` is the client's `admit`).

### Stated limits
- **QR density:** the token is about 0.9 to 1.3 KB, a QR of versions 23 to 28 at level L. The product shows the SVG at **700 px or larger**; a smaller QR is not readable.
- **The token on the screen:** anyone who sees the screen sees the token for its lifetime (Google about 1 hour, Apple about 10 minutes). The QR is read within the token's life.
- **The token never goes to the server.** Only the add (the browser's key, the role child, the phone's key, a time, a signature) does.
- **CORS:** the product's server must allow the `Login-Billing-Key` request header for the page's origin (and the `POST` method), or the browser's signed calls fail.
- **Browser profile:** cleared site data, another browser or Safari's 7-day eviction means a new key, admitted again by a parent's phone.
- **The phone must be online** (it calls the product's server); it need not be on the browser's network.
- **Paid state is the product's.** The library adds nothing for it.

## Events (the server part to the product)
`{ type: "added" | "removed", entry, key, role }`, `{ type: "joined", from, into }`, `{ type: "emptied", entry }`. They are called after the write. A handler that throws or rejects never fails the change.
- `joined` is a move of many keys at once: every key of `from` is now in `into`, with no per-key event and no `emptied` for `from`.
- A role can change inside an entry with no event (an add of a key already there): the product reads the role from `verify` at every check, never from what it kept.

## The product's edge (1.48)
Before it calls `handle` or `verify`, the product caps the request body (a few KiB is enough: the largest body the routes take, an add, is about 0.5 KiB) and limits calls from one source at its own edge, on `keys/start` and `keys/accept` alike (a stranger can start one entry per key it makes, and can then add any number of keys to an entry it started: the library sets no limit on keys per entry). The library does not refuse a body for its size.

## The store (the product gives it; `MemoryKeyholeStore` for tests only)
- `keyhole(key) -> { entry, role } | undefined`
- `keys(entry) -> [{ key, role }]`
- `write(ops)`: one atomic step. ops are `{ set: [[key, { entry, role }]], delete: [key] }`, and the product's storage must apply all or none. The library serializes keyhole mutations sharing the same store object. The interface has no conditional write, so a product with multiple instances over the same storage must serialize those calls at its edge as well. The check and write of a recovery, start or accept must run under that serialization.
- `useOnce(id, untilMs) -> boolean`: true when id was unused; the id is kept until untilMs.

Entry ids are 16 random bytes, b64u, and never change. The store holds nothing else.

## Server part API (`@kitepon/login-billing/server`)
- `createKeyholes({ appId, origin, store, now?, onEvent? })`. It returns:
  - `verify(request)`: `{ entry, key, role }`, or throws the error above, for the product's own routes.
  - `handle(request)`: answers the eight routes. `request.path` is the full path with query as received (the prefix is part of the signed text, so the product never strips it); the route is the path's end `/keys/start`, `/keys/accept`, `/keys/admit`, `/keys/me`, `/keys/others`, `/keys/leave`, `/keys/recovery` or `/keys/recover`. Any other route or method: 404 `not_found`, before any signature check. It answers a web Response (JSON, no-store).
- request = `{ method, path, headers, body: Uint8Array, url?, tls? }` (`url` and `tls` are read only by the team route `team/key`, docs/team.md; never by the signature).
- `origin`: the configured origin, normalised (`createTeams` requires the same one).
- WebCrypto only (workerd).

## Web part API (`@kitepon/login-billing/web`, 1.57)
- `BrowserDevice(appId, store, options)`: `header(method, url, body)`, `pub`, `forAccount`, `deleteKey` (the active and the pending key), `startRequest(o)` / `finishRequest()` -> `{ id, qr, svg }` | `undefined`, `me()`, `leave()` (`o` is `RedirectOptions`). `KeyStore` (`get`, `put`, `delete`, `getPending`, `putPending`, `deletePending`), `IndexedDbKeyStore`, `MemoryKeyStore`. `qrSvg(text)` (level L, quiet zone 4). `RedirectOptions` and `RedirectHost`: the sign-in above.
- WebCrypto, IndexedDB, `sessionStorage` and `fetch` only; one dependency, qrcode-generator 2.0.4. Nothing here sends a token to a server.

### Android .NET HTTPS session (contract 1.66)

The `Keyholes` overload accepts a product-owned `CookieContainer` and an optional callback returning the current HTTP Authorization value. A product can share cookie state with its own HTTP client, or supply a credential managed elsewhere by the product. The library's sender uses standard TLS validation and disallows redirects. It accepts only the configured origin's scheme, host and port (https, or plain http as 11.8 allows; over plain http the cookie and Authorization value are readable on the LAN). The library generates and transfers the same signed method, path, UTF-8 body and Login-Billing-Key. The callback runs only for the validated URI. A callback exception returns `authorization_failed` with status 0 and the request is discarded before sending. If the session needs to be obtained or renewed, the product does so before retrying the operation.

Use the same `Keyholes` instance for lookup, start, accept, both recovery calls, and leave. Create it before the `LocalForm` bound to the same storage name and app id so admission and local-form leave also use it. Provider verification stays inside the local form. The ordinary constructor and the wire protocol are unchanged.
