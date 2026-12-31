# State diagram (library 0.33.0, contract 1.79)

Purpose (the Owner, 2026-11-24): zero risk of a customer's personal data leaking. 「持っていないものは漏れない」「サーバーで情報は持たない」「顧客に関する情報をサーバーで持たない」 For login and billing, no server keeps, passes or records anything about a customer. Check every change against it.

The states and transitions of the library, read from the code of every part (t10p, 2026-11-24). Function structure: docs/function-diagram.md; data written: docs/data-flow.md; local-form rules: docs/local-form.md.

Every guard names what it protects and the transition by which the system leaves it on its own (common rule guards.self-exit). F1, F2 and F4 to F8 were ruled in contract 1.44 and repaired in 0.20.5; the rows say the rule now held, marked 1.44. F8 is a product duty: a scanned join link or bare `lbq4:` goes to answer; .NET Android brings the product's scanner; the Mac never answers a local-form QR.

Part names: JVM = JVM core (`android/core`, also used by android and .NET Android); Swift = apple; C# = desktop (`desktop/`).

## 1. Local form: one request on the wanting device

| State | Meaning |
|---|---|
| MAKING | `makeRequest`: addresses found and bound, and the provider's sign-in open (token nonce `lbl2|id`): Google's, or Apple's (natively on Apple's devices, else the browser, Apple's web sign-in, the library's return page and 127.0.0.1; 1.46; on Android 1.76: Chrome's Auth Tab first (its fragment is the return; closed by the person: `signin_cancelled`; a wrong or missing state: `return_not_received`), the Custom Tab and 127.0.0.1 only where there is no Auth Tab before it opens; once opened, a failed or timed-out verification is `return_not_received` at once, 0.31.6). Not registered yet. |
| LISTENING | Registered; the QR (`lbq4:`) is shown; at most 8 connections; the 10-minute clock runs. |
| CHECKING | One reply of this request claimed; accept runs. |
| TAKEN | Accepted: the record written, `taken` sent, the listener closed. `awaitPaid` answers the period; `awaitOutcome` (1.63) answers `{ joined, add, paid, refused: null }`. With an add that counts the request's own sign-in is kept in the same step (1.71). |
| NOT_PAID | A `none` reply: `taken` sent, the listener closed, not paid. `awaitOutcome` (1.63) answers `{ joined: add taken, add, paid: null, refused: null }`. When the add counts, the request's own sign-in is kept in the same step as the add (1.71); with no counted add nothing is kept (1.37). |
| REFUSED(code) | accept refused the reply: no `taken`, the listener closed (the phone reports `device_refused`). 1.57: when the reply's add had been taken before the proof was refused, `taken` is sent first and the phone reports sent; `awaitPaid` still ends with the proof's own code, and `awaitOutcome` and `take` (1.63) answer `{ joined: true, add, paid: null, refused: code }`. A refused proof with no add answers `{ joined: false, add: null, paid: null, refused: code }` there too (no `taken` is sent). Only a refusal before the add was taken is an error. A taken add keeps the request's own sign-in here too (1.71). |
| EXPIRED | 10 minutes passed with no claim: `request_expired`. |
| CLOSED | The product closed it (`close()`, `Dispose`). |
| ENDED | A sign-out, or a sign-in that is not the kept account again, ended it: `request_gone`. |

| From | Trigger (guard) | Writes / sends | To |
|---|---|---|---|
| (none) | `makeRequest(p)`, p not google or apple | `provider_unsupported` | (none) |
| (none) | `makeRequest(..., wantingAppId)` (1.62), the value is no app id | `bad_request` (C#: ArgumentException), before any sheet | (none) |
| (none) | no private address | `unreachable_same_wifi` | (none) |
| MAKING | the sheet or its token check fails (Apple's web return: `signin_cancelled`, `signin_failed` with Apple's code shown, never kept) | the listener closed, the error passed up | (none) |
| MAKING | a sign-out, or a sign-in of another account, during the sheet (1.44 F6) | the listener closed, `request_gone`, nothing registered | (none) |
| MAKING, or recoverParent waiting | the sheet returns after a sign-out or another account's sign-in | `request_gone` before the device key is switched; nothing kept, no `keys/recover` | (none) |
| MAKING | the sheet done | registered, the 10 minutes start; JVM ends any earlier open request (`request_gone`) | LISTENING |
| LISTENING | the last listening socket fails (1.44 F1) | `request_expired` | EXPIRED |
| LISTENING | the first reply naming this request id | claimed | CHECKING |
| LISTENING, CHECKING | Swift wait task is cancelled before its delivery | detach only that waiter; a new wait or return link can continue | same request state |
| LISTENING | 10 minutes | `request_expired` | EXPIRED |
| LISTENING | `close()` / `Dispose` | JVM and Swift `request_gone`; C# ObjectDisposedException | CLOSED |
| LISTENING, CHECKING | `signOutLocal`, or `signInLocal` of another account or with nothing kept (serialized; JVM and Swift raise an epoch, C# settles the request) | nothing written | ENDED |
| CHECKING | reply `s: "none"` | `taken`; JVM and C# `awaitPaid` throws `not_paid`, Swift answers nil; `awaitOutcome` answers (1.63) | NOT_PAID |
| CHECKING | a check fails before the add is taken (token, `pt`, `other_account`, …) | no `taken` | REFUSED |
| CHECKING | the add was taken (pt verified with this device's subject, the add valid) and the proof is then refused (`not_this_app`, `product_unknown`, `sandbox_refused`, `ended`, …) (1.57) | the add left on the request, `taken` sent, the listener closed; `awaitPaid` throws the proof's code, `awaitOutcome` answers `refused` (1.63) | REFUSED |
| CHECKING | the 10 minutes end, a close, a sign-out or another account's sign-in (JVM: also a new request), before the add, the outcome or the write is recorded (1.44 F2; SEC-152, 0.30.1: the reply is already out of the open requests, and the end reaches it there) | nothing written, no add, no outcome, no `taken`; `awaitPaid` / `awaitOutcome` throw `request_gone` or `request_expired` | EXPIRED / CLOSED / ENDED |
| CHECKING | every check passes and the request is still open, checked in the same step as the write | sign-in and paid record written, then `taken` | TAKEN |

Rules every part holds (1.44), and the differences left within docs/local-form.md:
- SEC-152 (0.30.1): a reply that has left the open requests (JVM `current`, Swift `book`) to be checked stays reachable by the end of its request (JVM `inFlight`, Swift `RequestBook.flying`): `signOutLocal`, another account's `signInLocal`, a close and the lifetime end it, and its add, its outcome and its `taken` are recorded only while it stands, each as one step with that check (JVM `LocalListener.commitIfOpen` under the form's lock, Swift `LocalServer.settle`); a reply that meets the end discards its add and refusal and throws `request_gone` or `request_expired`. C# already settles its request.
- 1.44 F6: the 10 minutes start when listening starts, after any sign-in sheet (JVM binds before the sheet, so no address still fails before any sheet, but counts from serve; Swift and C# bind after it). A sign-out, or a sign-in of another account, while the sheet is open ends the request with `request_gone` and nothing is registered (JVM and Swift by the epoch, C# by its generation counter).
- 1.44 F1: when the last listening socket fails, the request ends at once with `request_expired` (JVM counts its live accept loops; Swift's lifetime task and C#'s loop continue on their own), so `awaitPaid` always ends without the product's `close()`.
- 1.44 F2: a reply is written as paid only while the request is open, the check and the write in one step: JVM `LocalListener.settle` under the listener's monitor (its expiry and close take the same monitor and do nothing once settled); Swift the server's recorded end checked in the write step; C# `TryClaim` before the write. An accept that finishes after the 10 minutes, or after a close or a sign-out, writes nothing.
- Open requests: JVM keeps one (a new one ends the old); Swift and C# keep several. Swift's accept of another account ends the others; C# does not (moot with one).
- 1.57, the taken rule: the wanting device sends `taken` also on a refusal once its add is taken: Kotlin `LocalListener.serve(…, takenOnRefusal = { open.add != null })` (`handle` sends `taken` before it fails), Swift `LocalRequest.awaitPaid` (sends in the catch when add is set, then rethrows), desktop `LocalRequest.Serve` (sends Taken in the catch when Add is not null, then settles). A failure before the add (a bad `pt`, another account) sends nothing.
- `taken` against the write: JVM writes then sends `taken` (a send failure ignored); C# completes then sends `taken` with 5 s (ignored); Swift writes then sends `taken` inside `awaitPaid`, and a failed send throws `connection_closed` after the record was written.

## 2. Local form: one connection on the wanting device

| From | Trigger | Action | To |
|---|---|---|---|
| ACCEPTED | more than 8 at once | closed at once | DROPPED |
| ACCEPTED | — | one wall-clock 5 s deadline for the open frame (1.38 L1) | OPEN_PENDING |
| OPEN_PENDING | deadline, a frame that does not open under the key, `v` not 1 | dropped; the listener waits on | DROPPED |
| OPEN_PENDING | a valid open | sealed hello `{ v, t? }` sent; the read timeout becomes the request's remaining life | HELLO_SENT |
| HELLO_SENT | `sealed_invalid`, `frame_too_long` (over 16 KiB, before the body), the peer left | dropped; the listener waits on | DROPPED |
| HELLO_SENT | a reply that does not parse or names another id | dropped; the listener waits on (1.38) | DROPPED |
| HELLO_SENT | a reply of this id, but another connection claimed first or the request expired | dropped | DROPPED |
| HELLO_SENT | the first reply of this id | claimed (Swift and C# shut the other connections) | request CHECKING |

An error accepting one connection ends that connection only (1.38 L2): C# pauses 50 ms and goes on; JVM ends that socket's loop, and the last one ending ends the request (1.44 F1). A phone that declines `confirm` sends nothing and closes; the request stays LISTENING. 1.44 F5: every part drops an open whose `v` is not 1 and a reply with a wrong or missing `v` or a missing `s`, before any claim, and waits on.

## 3. Local form: what the wanting device keeps

| State | JVM / C# (one record) | Swift (two Keychain items) |
|---|---|---|
| NOTHING | no record | no `local.signin` |
| SIGNED_IN | { provider, subject } | `local.signin` |
| PAID(until) | the same record + the accepted reply (+ iat) | `local.signin` + `local.paid` |
| PAID_ENDED | the record stays; paidUntil answers none | the same |
| FREE (1.43) | SIGNED_IN whose SHA-256(provider:subject) is in freeAccounts: paidUntil answers store "free", no end, whatever paid record exists; leaves only by sign-out or another account's sign-in | the same |
| UNREADABLE | read as NOTHING; paidUntil none, never fails (1.44 F4; 1.56: a part with no store configured is built all the same) | read as NOTHING |

| Operation | Transition |
|---|---|
| `signInLocal` (Google; Apple only on Apple devices) | same account: unchanged; another account or NOTHING: open requests ENDED, SIGNED_IN (the old paid record gone) |
| accept (TAKEN) | -> PAID(until), the reply's subject replacing the kept one |
| `paidUntil` | re-checks the kept reply against now at every call; none for PAID_ENDED, and (1.40) none without SIGNED_IN whatever paid record stays |
| `signOutLocal` | open requests ENDED, then delete -> NOTHING. A record that cannot be removed throws and the device stays SIGNED_IN or PAID (contract section 6, 1.31 tests: never reported as signed out). Swift deletes the sign-in first, so a failed paid-record delete already leaves NOTHING paid (1.40). |

Serialization: JVM one `synchronized(lock)` plus `epoch`; Swift the actor plus `epoch`; C# `lock(gate)` plus `IsSettled`. Keys are fetched outside the lock.

## 4. Local form: the phone's `answer(qr, confirm)`

PARSE (`qr_invalid`; a QR without a token hash or a hello without `t`: `request_invalid`, 1.46; android permission: `local_network_denied`) -> CONNECT (0.31.8: the first connection ends once the hello is read, before the confirm and any sign-in sheet; the reply is sent on a new connection whose hello must equal the first, else `request_invalid`) (each address in turn; JVM 3 s, Swift 4 s; none: `unreachable_same_wifi`; refused by the platform: `local_network_denied`) -> OPEN_SENT -> HELLO (JVM 60 s, Swift 10 s; the peer gone after the connect, here or at REPLY: `connection_closed`, 1.44 F7) -> CHECK (hash over t, or t|k|r with keyholes (1.48 K2), token, provider and subject the phone's own: `other_account`; a hash mismatch, only one of k and r, or a missing `t` with a hash: `request_invalid`; not signed in: `signin_required`, no sheet; 1.44 F7) -> CONFIRM (false: DECLINED, nothing sent) -> RECHECK (1.48: the sign-in again; signed out: `signin_required`, another account: `other_account`; exit for both: sign in, a new QR) -> REPLY (with an add: `pt` with the add nonce, `none` included, 1.48 K1) (the store's proof or `none`; `pt` or `at`) -> WAIT_TAKEN (JVM 60 s, Swift 20 s; anything else: `device_refused`) -> TAKEN or NO_PURCHASE. 1.57: TAKEN also when the wanting device took the add and then refused the store proof (the phone reports sent); a refusal before the add is taken is still `device_refused`. A scanned lbw1 link takes none of these steps: `answer` routes it to `answerBrowser` (section 6).

1.44 F7, one code per step in every part: hash mismatch `request_invalid`; missing `pt` (and `jws`, `data`, `sig`) `proof_invalid`; peer gone `connection_closed`; phone not signed in `signin_required`.

## 5. Keyholes (contract 1.47 section 11)
- Device key: NONE -> MADE (first sign-in to an account; 1.48: the local form's own sign-ins switch it; Windows 1.56: key first, then the account file; a key without its file or a file without its key reads as NONE and is deleted) -> KEYHOLE (start, or add accepted) -> REMOVED (others, leave) -> KEYHOLE again by a new add, or DELETED (leave at another account's sign-in, account deletion). Signing out keeps the key unused.
- Entry: STARTED (only on the person's choice of "start here", never on sign-in; 1.49) -> keyholes added, removed, another entry joined into it (its devices as children), the parent role handed over -> EMPTIED when the last keyhole goes. Always one parent (an entry kept from 0.21.x may hold more until a hand-over).
- Device role (1.49): CHILD <-> PARENT only by a hand-over add (the new device PARENT, the signer CHILD); a parent added to another entry as a child becomes CHILD with its devices.
- Signed request guards: key_invalid, time_off (exit: one retry with the server's now), key_replayed (exit: a new nonce), not_signed_in (exit: start, or a parent's QR). accept guards: add_not_yours, add_invalid (1.49: also a self-add), signer_not_parent (1.49: also a child's add; exit: the product says so on its screen, the QR read by the parent), time_off, add_used (exit for each: a new QR read by the parent). others by a child: not_parent (exit: a parent). Every guard protects against a stranger or a replay moving or adding a keyhole; each leaves by a new signed call. 1.48: high-s or non-canonical signatures and keys are key_invalid / add_invalid (exit: the part signs again, always low s); the wanting device's add without the phone's same-account pt is no add (exit: a new QR read by the person's own phone).

- 1.57: `keys/admit` and `keys/me` guards and the browser device: section 6. A browser's key is always a child; it reaches PARENT only by a hand-over add like any child, never by admit.

### 5a. Recover an unavailable parent (1.66)
| From | Trigger and writes | To |
|---|---|---|
| Registered child | Explicit recovery reads entry and full parent set under the existing signed key; ordinary sign-in and calls never start this transition. | Checking identity |
| Checking identity | Cancellation, invalid token, different account, or changed local key: write nothing. | Previous local state; choose recovery again |
| Checking identity | Fresh verified account matches original key binding; sign request for the read entry and parent set. | Pending server result |
| Pending server result | Key removed or entry or parent set changed: no keyhole write. | Refresh entry and role before a new choice; use another registered device if this key is gone |
| Pending server result | Still a child of the expected entry with the expected parent set: promote this child and delete that set in a single write. Emit one removal per old parent after commit. | Parent, same key and entry |
| Pending server result | Response lost: read current role with the same key. | Parent if the write committed; otherwise retry explicitly |
| Parent | Confirm a same-account device's QR or pasted code; replacement takes the signed add. | Replacement admitted or handed the parent role by existing `keys/accept` |

Team keyhole routes use one transition from verified signed request to current membership policy to operation, under the same serialization. A denied policy changes no keyhole. A new eligible call uses a fresh signed nonce.

The same serialization orders member removal, leave and team deletion with keyhole decisions and recovery. Removal first leaves no registered signer or target entry for recovery. Recovery first can admit the replacement, which is then deleted with the rest of the removed entry. Ordinary entries keep the section 11 operations.

## 6. A browser as a child (contract 1.57; docs/keyholes.md)

### 6a. The browser device (js/src/web)
| State | Meaning |
|---|---|
| LEAVING | The old account's `keys/leave` is signed with its key and that key is deleted; the request goes on with a new key without waiting for the server (0.31.13). |
| PENDING_TRIP | 1.67: a new key waits in the KeyStore's pending slot while the tab is at the provider (it is not the active key: `pub()`, `me()`, `header()` report none); the non-PII record is in `sessionStorage`. |
| KEY_TRIP(account) | 1.67: the kept key is used; the tab is at the provider; the record is in `sessionStorage`. |
| NONE | No kept key (a new profile, cleared site data, Safari's 7-day eviction, or after DELETE). |
| KEY(account) | A non-extractable P-256 key and the account hash kept in IndexedDB of the product's origin. |
| ADMITTED(entry, role) | `keys/me` answered entry and role: the key is a keyhole (child). |
| NOT_ADMITTED | `keys/me` answered `not_signed_in`: the key is in no entry. |

| From | Trigger (guard) | Writes / sends | To |
|---|---|---|---|
| NONE | `startRequest`: a fresh key kept PENDING, the record in `sessionStorage`, the tab goes to the provider (nonce lbw1 + id + key) | pending key; record | PENDING_TRIP |
| PENDING_TRIP | back with a token (`finishRequest`): the fragment and the record are removed first; state, age (10 minutes) and nonce checked; its sub is the account | pending key becomes the key, account written; the QR shown | KEY(account) |
| PENDING_TRIP | back with Back (no `state`, `id_token`, `error`) | record and pending key removed; `finishRequest` answers undefined | NONE |
| PENDING_TRIP | back with a wrong or missing `state` (`state_mismatch`), an old record (`sign_in_timeout`), the provider's refusal (`sign_in_cancelled`, `sign_in_failed`) or a bad token (`token_invalid`) | record and pending key removed; the code thrown | NONE |
| KEY(a) | `startRequest`: the kept key is used, the tab goes to the provider | record only | KEY_TRIP(a) |
| KEY_TRIP(a) | `finishRequest` and the token's account is a | nothing new written; the QR shown | KEY(a) |
| KEY_TRIP(a) | `finishRequest` and the token's account is another | LEAVE: `keys/leave` (body `{}`) signed with the old key while it is in hand (a failure never holds anything back) | LEAVING |
| KEY_TRIP(a) | Back, or a refused return | record removed; the kept key stays | KEY(a) |
| LEAVING | at once, no answer awaited | DELETE: the old key and its account deleted, any pending key cleared; the signed leave is then started once with `keepalive: true`, 10 s at most, before the tab navigates (no retry; a failure leaves the keyhole until a parent signs the device out) | NONE |
| NONE | the same `finishRequest` starts again by itself (`usesKept` false, so it cannot loop): a NEW pending key, the tab goes to the provider again (the nonce is bound to the key) | pending key; record; `finishRequest` answers undefined | PENDING_TRIP |
| KEY(a) | `deleteKey` (the product's account deletion, after `leave()`) | key and account deleted | NONE |
| KEY(a) | `me()` and the server knows the key | nothing | ADMITTED |
| KEY(a) | `me()` and the server answers `not_signed_in` | nothing (exit: a new QR read by a parent's phone) | NOT_ADMITTED |
| NOT_ADMITTED | a parent's phone admits the key | none on the browser | the next `me()`: ADMITTED |
| ADMITTED | `leave()` (`keys/leave`) | keyhole removed on the server; the key stays | NOT_ADMITTED |
| any | cleared site data, eviction | the key gone | NONE (a new key, admitted again) |
A KeyStore that fails at the switch leaves no key and no QR (the error is the store's code). The token is never written anywhere in the browser: it is in the URL fragment for the moment of the return (removed from the address before anything else), then in memory until the QR is built.
The same trip (record in `sessionStorage`, pending key, return, Back self-exit) serves `startRequest` / `finishRequest` and the team's `start*` / `finishRedirect` (TEAM_TRIP: the new device key waits in the team store's `pending` slot; Back or any failure clears it).

### 6b. The phone's `answerBrowser` (`answer` routes an lbw1 link to it)
CONFIG (no admit: `admit_missing`) -> PARSE (`qr_invalid`; the shared cases of vectors/browser/cases.json, 1.59: with the browser's consent `exp` and `s`) -> APP (1.59: the link's app id is the `LocalKeyholes` app id: `wrong_app`) -> TOKEN (provider's keys, issuer, audience among the phone's audiences, expiry, a non-empty subject, nonce = the lbw1 nonce: `request_invalid`, `request_expired`, `other_request`) -> SAME_ACCOUNT (not signed in: `signin_required`; another subject or provider: `other_account`) -> CONFIRM (role child; false: DECLINED, nothing sent) -> RECHECK (the sign-in again: `signin_required`, `other_account`) -> KEY (the phone's own key for that account; none: `no_key`) -> SIGN (the add: appId, the browser's key, child, now, signer = its key) -> ADMIT (`POST keys/admit { add, consent }` through the product's `KeyholeClient` with the phone's own signed header, the consent carried unchanged from the QR; the server's code is the error) -> ADMITTED (Taken) or DECLINED. Every refusal sends nothing to the browser (there is no connection) and nothing is kept. Exit for every refusal: the person fixes the cause on the phone (sign in, configure, the right account), and the browser shows a new QR (the old token may be spent: Apple about 10 minutes).

### 6c. The server's `keys/admit`
Guards, in order: `bad_request`; `add_invalid` (role not child, or the add's key is the caller's); `add_not_yours` (signer is not the caller); `signer_not_parent` (a child's key; exit: the parent's phone); `consent_invalid` (1.59: the browser's own signed consent is missing, malformed, past its `exp`, more than 20 minutes ahead, or not verified under the add's key; exit: a new QR from the browser); `add_invalid` (signature, canonical, low s); `time_off` (|issued − now| > 10 minutes; exit: a new QR and a fresh add); `add_used` (the same add again; exit: a new QR); then the consent is spent once per (appId, key, id) (`consent_invalid` when it was spent; exit: a new QR). A consent refusal protects the entry against a stranger who saw the QR once: only the browser's own key can say it wants in. Each protects an entry against a stranger or a replay adding a keyhole, and each leaves by a new call. On success: the key is a child of the caller's entry (`added`; already a child there: nothing; a child elsewhere: it moves; the parent of another entry: `joined`), the used-add record is kept until issued + 10 minutes. `keys/me`: a keyhole answers entry and role; any other signed key answers `not_signed_in` (exit: admission).

## 7. The join code and the return link (contract 1.60; docs/local-form.md)

### 7a. The wanting device's request, with a code
State 1's request (OPEN) gains one more way to end: `take(text)`. From OPEN: a reply opened under the one-time key by `take` is the same claim as a reply from a connection (one claim per request: `claimed`), so OPEN -> CLAIMED -> TAKEN or REFUSED exactly as a LAN reply; a second reply by either way finds no open request: `request_gone`. `take` guards, in order: `qr_invalid` (not a return link: the shared cases of vectors/code/cases.json), `request_gone` (no open request of that id, closed, or past the 10 minutes), `sealed_invalid` (does not open under the key and `lbl2|id|reply`), then the reply guards of step 6 (a reply that does not parse or names another id: `request_invalid`, `request_gone`). Each protects the request against a reply it did not ask for; each leaves by a new code. The request is in memory only: an ended app is `request_gone`.

### 7b. The phone's `answer` on a code
PARSE (`qr_invalid`) -> TOKEN (provider's keys, issuer, audience, expiry, nonce = `lbl2|id`: `request_invalid`, `request_expired`, `other_request`; the token is checked with its own provider's keys and the configured audiences (iOS bundle ids, Services ID); a phone signed in with another provider: `other_account`) -> SAME_ACCOUNT (`signin_required`, `other_account`) -> KEYS (`dk` a point and `r` a role, both or neither: `request_invalid`) -> CONFIRM (role; false: DECLINED, nothing sent) -> RECHECK (`signin_required`, `other_account`) -> STORE -> REPLY (`pt`, add) -> OWN (1.61, 0.25.1: an address of the code is one of this phone's own interface addresses: RETURN_LINK at once with no cause, no connect; no `w`: `qr_invalid`) -> LAN: CONNECT (a failure goes on to LINK) -> HELLO (at most 5 s; none goes on to LINK) -> SEND -> TAKEN (at most 5 s): Taken | NoPurchase; a close with no `taken` after the send: `device_refused`; no `taken` in time: LINK -> RETURN_LINK (`<w>` present) or the LAN's cause as the error (`local_network_denied`, `not_answering`, `unreachable_same_wifi`). The exit of every refusal: the person fixes the cause and the wanting device makes a new code. Nothing is kept on the phone.

For a keyed code, TOKEN first verifies a fresh proof with the nonce for the presented request id, key and role. A missing or mismatched binding exits before confirmation or signing. The wanting device obtains a new bound code while the request remains open, or opens a fresh request.

### 7c. Why the phone's LAN try did not answer (contract 1.61; docs/local-form.md)
0.28.2: every exit to `not_answering` or `unreachable_same_wifi` also carries the counts-only line (error detail for a QR, the app's log for a QR and a code); no state changes.
On the phone, from CONNECT (a QR's step 3, or a code's LAN try) when no address answers. Guards, in order: DENIED (the platform refuses this app's local network access: Apple's DNS-SD -65570, or the connect waiting with the path's reason `localNetworkDenied`; Android's SecurityException or EPERM): `local_network_denied` (exit: the person turns the permission on in Settings; the wanting device makes a new QR); IN_NETWORK (an address of the QR is inside an interface address and prefix of the phone): `not_answering` (refused or timed out; with a code also a connection that was made and then said nothing or sent no taken in 5 seconds; exit: the other device lets the app through its firewall or security software, or its network is made private; then a new QR); else `unreachable_same_wifi` (exit: both devices on the same network (the same LAN); a new QR). Each names what it tells the person: the first is the phone's own permission, the second the other device's blocking, the third the networks. A QR ends with the code as the error; a code (1.60) ends with RETURN_LINK and the same code beside it (`ReturnLink.cause`), and the product shows the button, logs the code and leaves its text out; a code with no wanting app id ends with the code as the error. Every transition leaves by a new QR or code.

## 8. The team model (contract 1.64 section 12; docs/team.md)
States of one member entry: NONE (no entry), MEMBER (R parent, devices children), RECOVERING (an open note: newKey added, the delay runs), REMOVED.
| From | Trigger (guard) | Writes / sends | To |
|---|---|---|---|
| NONE | `team/create` (add, proof, free name) | the team, entry, member (representative), secret, DK_1 | MEMBER |
| NONE | `team/join` with a live q of a live invite whose maker still has the right, a paid team (when `inviteNeedsPaid`), a free name, a valid add and proof | the entry, member, name, secret | MEMBER |
| NONE | `team/join` refused: `qr_expired`, `invite_invalid`, `team_not_paid`, `name_taken`, `add_invalid`, `add_used`, `token_invalid` | nothing | NONE (exit: a new QR, another name, a new add) |
| MEMBER with a surviving device | The registered child key signs `team/recover/authorize` for the replacement public key | A hashed reference for the same membership, valid for ten minutes | REPLACEMENT AUTHORIZED |
| MEMBER with a surviving device | (1.77) The registered child key signs `team/recover/authorize` with no `key` | A hashed unbound reference (the `#lbs1:` link), ten minutes; states below | REPLACEMENT AUTHORIZED |
| REPLACEMENT AUTHORIZED | The replacement signs begin and recover, the reference is valid and the original member proof passes | Atomically remove the reference and write the existing recovery note | RECOVERING |
| REPLACEMENT AUTHORIZED | Recovery note write fails before commit | Reference and note state stay as before the attempted write | REPLACEMENT AUTHORIZED; retry with a fresh signed request |
| REPLACEMENT AUTHORIZED | Expired, spent, different membership or key, or the sponsoring device was removed | No admission or role change | MEMBER; a still-registered device can authorize another reference |
| MEMBER | `team/recover` with a right proof | a note {newKey, olderKeys}; rblob and Rpub answered | RECOVERING |
| NONE (a new device) | `team/recover` refused: `recover_failed` (counts a failure; 5 failures lock 15 min, doubling to 24 h: 429 with Retry-After) | nothing | NONE (exit: the lock ends by itself, or an older device resets nothing) |
| RECOVERING | `team/cancel-recovery` by an older device key (not the note's newKey) | the new key removed, notes deleted, pending removal dropped, parent replaced (re-key) | MEMBER (exit of every recovery) |
| RECOVERING | 30 days pass | the note is swept | MEMBER |
| RECOVERING | `keys/others` by R (0.27.1: the recovering device asks for it in `recover(..., removeOthers)` before R is wiped) | `pendingOthers` recorded; becomes due at the recovery note's creation time plus `recoveryHoldHours`, even if the removal was requested later. The next team call or `sweep()` at or after that deadline executes it, removing every key but R's and the recovered device's; a device removed gets `not_signed_in` at once | RECOVERING, then MEMBER |
| any | `keys/leave` by R, `keys/accept` by a key already in a team entry, `keys/admit` naming such a key | 403 `team_entry`, nothing changed | same |
| any | a `dataKeys` answer arrives after `wipe`, leave, delete or `forget` (client) | zeroed, not kept, no version answered | same |
| MEMBER | `team/rekey` by a device key that is no note's newKey | the parent and the secret replaced | MEMBER |
| MEMBER | `team/remove` (representative: anyone but itself; administrator: members) or `team/leave` (not the last representative: `last_representative`, exit: `team/role` hand-over) | member, name, every keyhole of the entry deleted and `dk.rotatePending` set in one write; then the DK rotated (a failed rotation still answers 200; table below) | REMOVED |
| MEMBER | `team/delete` (representative), the last member's `team/leave`, or `sweep()` when `rules.inactiveDays` have passed since both the last signed request and the writable-until date (0.28.1) | the whole team, its entries, invites, notes, counters and wrapped keys deleted in one write; event `team-deleted` | ENDED (nothing is kept) |
| (none) | `teams.migrate` on the switch day | the team and unclaimed members in one write; the migration date | UNCLAIMED (one state per member) |
| UNCLAIMED | `team/claim` with a live ticket of this member, a valid add and proof (the ticket spent once) | the entry (R parent, D child), the wrapped secret; event `member-claimed` | MEMBER |
| UNCLAIMED | `team/claim` refused: `ticket_invalid`, `already_claimed`, `add_invalid`, `token_invalid`, `too_many_attempts` | nothing (a ticket stays usable until it is spent or its 10 minutes end) | UNCLAIMED (exit: a new ticket from the product, or `team/remove`) |
| MEMBER | `team/role` by the representative | role changed (hand-over: the former representative becomes administrator) | MEMBER |
The data key after a removal (`rotatePending` is kept in the `team:` record, so it survives a restart):
| State | Event | Does | Next |
|---|---|---|---|
| CURRENT | `team/remove` or `team/leave` (not the last member) | removal and `rotatePending` in one write; rotation tried at once | CURRENT (version n+1), or PENDING when the window fails |
| PENDING | `team/key`, `withDataKey`, `seal`, `open`, `reseal` | rotates first, once (due is checked again under the set's or team's lock); window down: `window_unavailable`, the old key is not used | CURRENT, or PENDING |
| PENDING | `sweep()` | rotates without waiting for `rotateDays` | CURRENT, or PENDING |
| PENDING | `team/delete`, the last member's `team/leave` | the team and its keys are deleted | ENDED |

PENDING protects against using a removed member's key; exit: the next of those calls once the window answers.

Guards and what each protects, each with its exit: `team_entry` (a team entry takes no other parent and no outside key through keys/accept or keys/admit; no keys route moves one of its keys out, and `keys/leave` by its parent R changes nothing; exit: `team/join`, `team/leave`, `team/remove`, `team/rekey`, `team/recover`); `not_allowed`, `not_member` (rights; exit: ask a representative); `until_signer`, `until_invalid` (only the representative's device writes the date, never shortened; exit: the representative opens the app); `team_not_paid` (no new invitation while unpaid; exit: the representative renews); the 72 h hold measured from recovery-note creation (a stolen password cannot lock the owner out at once; exit: the hold ends, or an older device cancels). The 5-minute q renewal and the 10-minute q lifetime end by themselves.

### Android team sign-in with Apple (1.78; `TeamProof.apple`, the same Auth Tab wait as `AndroidLocal`'s)
| State | Event | Does | Next |
|---|---|---|---|
| IDLE | `signIn(nonce)`, an Auth Tab | a wait with its own id, `AuthTabActivity` opens the tab | WAITING |
| IDLE | `signIn(nonce)`, no Auth Tab (seen before anything opens) | Custom Tab and the loopback return | BROWSER |
| WAITING | the return (its `state` checked) | the token to the team call | IDLE |
| WAITING | the person closes the tab | `signin_cancelled` | IDLE |
| WAITING | the screen is destroyed while finishing (a `singleTask` host opened again) | `signin_cancelled` | IDLE |
| WAITING | a newer sign-in starts | the replaced one ends `signin_cancelled`, it opens no Custom Tab; the newer one has its own wait | WAITING (the newer) |
| WAITING | the screen is recreated by the system | nothing: the new screen finds its wait by the id | WAITING |
| WAITING | Chrome's verification fails | `return_not_received`, `reason` = the result code | IDLE |
| WAITING, BROWSER | 10 minutes | `return_not_received` | IDLE |
| any | the process dies | the wait is gone; a later result is dropped, no membership changed | IDLE |

### 8a. The keys of one team on one device (contract 1.79)
```mermaid
stateDiagram-v2
  [*] --> None
  None --> One: entry succeeds
  One --> One: entry succeeds (old key deleted)
  Several --> One: entry succeeds
  One --> None: forget, or leave / deleteTeam accepted
  Several --> None: forget, or leave / deleteTeam accepted
  One --> One: a deletion throws (call again)
  Several --> Several: a deletion throws (forget again)
  One --> One: leave / deleteTeam refused, restart
```
| Keys of the team on the device | Event | Next state | On failure |
|---|---|---|---|
| none, one or several (several: Web only, left by 0.32.1 and earlier) | `forget` (no server call) | none; pending slot emptied (Web: only when it is this team's; Swift: always, its slot names no team); data keys zeroed; a `dataKeys` answer on its way is dropped | throws; data keys zeroed all the same; Web tries every deletion and throws the first error; calling again finishes |
| one or several | `leave` / `deleteTeam` accepted by the server | none; data keys zeroed; `leave` ends only the membership of the key that signed | throws after the server's acceptance; data keys zeroed; `forget` finishes. Web deletes the signing key last, only after all others went, so a repeated `leave` is `not_signed_in` and ends no other membership |
| one or several | `leave` / `deleteTeam` refused or unanswered | unchanged | - |
| none, one or several | an entry (create, join, claim, recover) succeeds, the redirect path included | the new key only: stored first, then every other key of the team deleted | new key not stored: the call fails, older keys stay. Older key or pending slot not deleted: the entry still succeeds. Web: the next `forget` deletes it. Swift: it stays in the Keychain, unused |
| none, one or several | an entry begun before `forget` (or `leave`) of that team succeeds after it | the new key only: the later act stands | - |
| several | app restart | unchanged; calls use the key `find(team)` answers | - |

Server (1.79): `keys/accept` of a recovery marks its note accepted in the same turn of the queue that admits the key; a rotation owed after `team/remove` / `team/leave` or found by `sweep()` is skipped when another call has made it.

## 9. Standalone PC (contract 1.72 §13; pc/)
The entitlement of one app on one PC through the direct channel. States are decided at each `check`; the only thing kept is the DPAPI state file.
| State | Event | Does | Next |
|---|---|---|---|
| (no file) | `check` | writes `trial_started_at = last_seen_at = now` (atomic) | TRIAL |
| (file unreadable: another user, damaged) | `check` | counts as no file; the old bytes are replaced by the atomic write | TRIAL |
| TRIAL | `check` while `max(now, last_seen_at) < trial_started_at + trial_days` | answers days left (ceil); moves `last_seen_at` forward | TRIAL |
| TRIAL | `check` at or after the end | answers `expired` | EXPIRED |
| any | `check` with a saved `lbp5` that verifies | answers `owned` (no clock, no network) | OWNED |
| TRIAL, EXPIRED | `activate` with a verifying `lbp5` (raw, or returned by the server for a code) | saves it atomically; 0.31.13: an activation that a later `clear_license` or activation overtook while it waited for the server saves nothing (it still answers OWNED; the next `check` shows what the later call left) | OWNED, or unchanged when overtaken |
| TRIAL, EXPIRED, OWNED | `activate` that fails (`license_invalid`, `code_invalid`, `code_revoked`, `rate_limited`, `network_error`, `server_unavailable`, `invalid_arg`, `bad_config`) | nothing is written | unchanged |
| OWNED | `clear_license` | removes the license, keeps the trial dates | TRIAL or EXPIRED by the dates |
| any | the clock set back | `last_seen_at` is kept; no time is given back | unchanged |
Guards and what each protects, each with its exit: `storage_error` (the state folder cannot be written when the first state is made; protects against a trial that restarts at every launch; exit: the next call tries again, and nothing was overwritten); a failed `activate` keeps the state (protects an owned or running trial from a server fault; exit: enter the code again, no device count). steam and msstore keep no state of ours: the platform's answer is the state; `store_unavailable` leaves on its own when Steam or the Store answers again.

## 10. The device key's account (contract 11.2, 1.73; Swift `DeviceKeys`, Kotlin `SlotDeviceKeys`, desktop C# `DeviceKeys`; the browser part is 6a)
| State | Event | Does | Next |
|---|---|---|---|
| NONE (no key) | `ensureUnboundKey` (store-capable part) | makes one key, account text `unbound` | UNBOUND |
| NONE | first sign-in (`use` / `switchTo` / `keyFor`) | makes a key for the account | BOUND(account) |
| UNBOUND | `ensureUnboundKey` | gives the same key | UNBOUND |
| UNBOUND | first sign-in as any account | the same key's account text becomes the account hash; no `leave`, no new key | BOUND(account) |
| BOUND(a) | sign-in as `a`, `ensureUnboundKey` | the same key | BOUND(a) |
| BOUND(a) | sign-in as another account | `leave` (0.31.13: the library's KeyholeClient leave, `LeaveAsync` on desktop, signs `keys/leave` with the old key and sends it in the background, 10 s at most, no `time_off` retry; a failure never holds the switch back), the key is deleted, a new key is made | BOUND(b) |
| any | `deleteKey` | the key goes (nothing kept is no error) | NONE |
Guards and what each protects, each with its exit: `parent_unsupported` (a key store that cannot be a parent makes no unbound key; protects a Linux or browser key from becoming a parent; exit: it is never asked, the child path is open); `account_changed` (a bound key is never silently rebound to another account; protects the entry of the first account; exit: `switchTo` leaves first); `key_store_unavailable` (the key file or Keystore cannot be read or written; protects the old keyhole from being orphaned by a new key; exit: `deleteKey`, then start again). A stop between the three writes of the Swift bind is safe: before the pointer is written the key is still read as unbound and the next `use` binds it again; after it, the key is bound and `deleteKey` also removes a leftover old item.

## Contract 1.77

### A device-add reference (`replacement:<hash>`, self-only or key-bound)

| State | Event | Guard | Action | Next state |
|---|---|---|---|---|
| NONE | `recover/authorize` `{ team }` or `{ team, key }` | caller is a current child of its entry; a present `key` is a valid unused public key | store `{ team, entry, sponsor, key?, exp: now+10m }` | ACTIVE |
| ACTIVE | `recover/begin` or `recover` | live, this team, key unbound or equal, under 30 requests | count once (`rateq`); then sponsor still a child and the name hash is the member's | ACTIVE |
| ACTIVE | `recover` with a good proof | the same | one write: delete the reference and write the recovery note | SPENT |
| ACTIVE | wrong proof, or the write fails | | nothing spent (retry with a fresh signed request) | ACTIVE |
| ACTIVE | 30 requests taken | | 429 `too_many_attempts` | RATE LIMITED (exit: a new link) |
| ACTIVE | 10 minutes, sponsor gone, member removed or left, team deleted | | `replacement_invalid`; record swept or deleted | GONE (exit: a new link from a surviving device, or an invite) |
| ACTIVE | the browser comes back from the provider with Back | | drop the pending key and the flow record | ACTIVE |
| SPENT | any further use; the answer was lost or `keys/accept` failed | | `replacement_invalid`; the unaccepted note is swept in 30 days | SPENT (exit: a new link) |
| any | server restart | | record and counter are in the TeamStore | unchanged |

### `teams.grantUntil(team, until)`

| Kept date | Guard | Action | Next |
|---|---|---|---|
| none or earlier than `until` | team exists, `now < until <= now+400d` | write `{ until, source: "migration" }`, event `until-written` | `until` |
| `until` or later | the same | nothing | unchanged |
| any | a guard fails (`bad_request`, `not_member`, `until_invalid`) | nothing | unchanged |

### A cached data key (`keyCacheSeconds > 0`)

| State | Event | Action | Next state |
|---|---|---|---|
| EMPTY | a use unwraps, nothing overtook it | keep the keys with their time and an unreffed timer | CACHED |
| CACHED | a use in time, same version and items, no rotation owed | the call gets its own copy | CACHED |
| CACHED | the timer fires (Node; a finished request's timer on workerd does not) | zero, drop | EMPTY |
| CACHED | drop (rotate, retire, delete, removal) or a use after its time | clear the timer, zero, drop | EMPTY |
