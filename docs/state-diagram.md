# State diagram (library 0.22.5, contract 1.54)

Purpose (the Owner, 2026-11-24): zero risk of a customer's personal data leaking. 「持っていないものは漏れない」「サーバーで情報は持たない」「顧客に関する情報をサーバーで持たない」 For login and billing, no server keeps, passes or records anything about a customer. Check every change against it.

The states and transitions of the library, read from the code of every part (t10p, 2026-11-24). Function structure: docs/function-diagram.md; data written: docs/data-flow.md; local-form rules: docs/local-form.md.

Every guard names what it protects and the transition by which the system leaves it on its own (common rule guards.self-exit). Rows marked **OPEN** are gaps found while drawing this diagram and not repaired (section 8). F1, F2 and F4 to F8 were ruled in contract 1.44 and repaired in 0.20.5; the rows say the rule now held, marked 1.44.

Part names: JVM = JVM core (`android/core`, also used by android and .NET Android); Swift = apple; C# = desktop (`desktop/`).

## 1. Local form: one request on the wanting device

| State | Meaning |
|---|---|
| MAKING | `makeRequest`: addresses found and bound, and the provider's sign-in open (token nonce `lbl2|id`): Google's, or Apple's (natively on Apple's devices, else the browser, Apple's web sign-in, the library's return page and 127.0.0.1; 1.46). Not registered yet. |
| LISTENING | Registered; the QR (`lbq4:`) is shown; at most 8 connections; the 10-minute clock runs. |
| CHECKING | One reply of this request claimed; accept runs. |
| TAKEN | Accepted: the record written, `taken` sent, the listener closed. `awaitPaid` answers the period. |
| NOT_PAID | A `none` reply: `taken` sent, the listener closed, not paid. |
| REFUSED(code) | accept refused the reply: no `taken`, the listener closed (the phone reports `device_refused`). |
| EXPIRED | 10 minutes passed with no claim: `request_expired`. |
| CLOSED | The product closed it (`close()`, `Dispose`). |
| ENDED | A sign-out, or a sign-in that is not the kept account again, ended it: `request_gone`. |

| From | Trigger (guard) | Writes / sends | To |
|---|---|---|---|
| (none) | `makeRequest(p)`, p not google or apple | `bad_request` (C#: ArgumentException) | (none) |
| (none) | no private address | `unreachable_same_wifi` | (none) |
| MAKING | the sheet or its token check fails (Apple's web return: `signin_cancelled`, `signin_failed` with Apple's code shown, never kept) | the listener closed, the error passed up | (none) |
| MAKING | a sign-out, or a sign-in of another account, during the sheet (1.44 F6) | the listener closed, `request_gone`, nothing registered | (none) |
| MAKING | the sheet done | registered, the 10 minutes start; JVM ends any earlier open request (`request_gone`) | LISTENING |
| LISTENING | the last listening socket fails (1.44 F1) | `request_expired` | EXPIRED |
| LISTENING | the first reply naming this request id | claimed | CHECKING |
| LISTENING | 10 minutes | `request_expired` | EXPIRED |
| LISTENING | `close()` / `Dispose` | JVM and Swift `request_gone`; C# ObjectDisposedException | CLOSED |
| LISTENING, CHECKING | `signOutLocal`, or `signInLocal` of another account or with nothing kept (serialized; JVM and Swift raise an epoch, C# settles the request) | nothing written | ENDED |
| CHECKING | reply `s: "none"` | `taken`; JVM and C# `awaitPaid` throws `not_paid`, Swift answers nil | NOT_PAID |
| CHECKING | a check fails (token, proof, `other_account`, `product_unknown`, `ended`, …) | no `taken` | REFUSED |
| CHECKING | the 10 minutes end, a close or a sign-out, before the write step (1.44 F2) | nothing written | EXPIRED / CLOSED / ENDED |
| CHECKING | every check passes and the request is still open, checked in the same step as the write | sign-in and paid record written, then `taken` | TAKEN |

Rules every part holds (1.44), and the differences left within docs/local-form.md:
- 1.44 F6: the 10 minutes start when listening starts, after any sign-in sheet (JVM binds before the sheet, so no address still fails before any sheet, but counts from serve; Swift and C# bind after it). A sign-out, or a sign-in of another account, while the sheet is open ends the request with `request_gone` and nothing is registered (JVM and Swift by the epoch, C# by its generation counter).
- 1.44 F1: when the last listening socket fails, the request ends at once with `request_expired` (JVM counts its live accept loops; Swift's lifetime task and C#'s loop continue on their own), so `awaitPaid` always ends without the product's `close()`.
- 1.44 F2: a reply is written as paid only while the request is open, the check and the write in one step: JVM `LocalListener.settle` under the listener's monitor (its expiry and close take the same monitor and do nothing once settled); Swift the server's recorded end checked in the write step; C# `TryClaim` before the write. An accept that finishes after the 10 minutes, or after a close or a sign-out, writes nothing.
- Open requests: JVM keeps one (a new one ends the old); Swift and C# keep several. Swift's accept of another account ends the others; C# does not (moot with one).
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
| UNREADABLE | read as NOTHING; paidUntil none, never fails (1.44 F4; a desktop part with no store configured fails at construction) | read as NOTHING |

| Operation | Transition |
|---|---|
| `signInLocal` (Google; Apple only on Apple devices) | same account: unchanged; another account or NOTHING: open requests ENDED, SIGNED_IN (the old paid record gone) |
| accept (TAKEN) | -> PAID(until), the reply's subject replacing the kept one |
| `paidUntil` | re-checks the kept reply against now at every call; none for PAID_ENDED, and (1.40) none without SIGNED_IN whatever paid record stays |
| `signOutLocal` | open requests ENDED, then delete -> NOTHING. A record that cannot be removed throws and the device stays SIGNED_IN or PAID (contract section 6, 1.31 tests: never reported as signed out). Swift deletes the sign-in first, so a failed paid-record delete already leaves NOTHING paid (1.40). |

Serialization: JVM one `synchronized(lock)` plus `epoch`; Swift the actor plus `epoch`; C# `lock(gate)` plus `IsSettled`. Keys are fetched outside the lock.

## 4. Local form: the phone's `answer(qr, confirm)`

PARSE (`qr_invalid`; a QR without a token hash or a hello without `t`: `request_invalid`, 1.46; android permission: `local_network_denied`) -> CONNECT (each address in turn; JVM 3 s, Swift 4 s; none: `unreachable_same_wifi`; refused by the platform: `local_network_denied`) -> OPEN_SENT -> HELLO (JVM 60 s, Swift 10 s; the peer gone after the connect, here or at REPLY: `connection_closed`, 1.44 F7) -> CHECK (hash over t, or t|k|r with keyholes (1.48 K2), token, provider and subject the phone's own: `other_account`; a hash mismatch, only one of k and r, or a missing `t` with a hash: `request_invalid`; not signed in: `signin_required`, no sheet; 1.44 F7) -> CONFIRM (false: DECLINED, nothing sent) -> RECHECK (1.48: the sign-in again; signed out: `signin_required`, another account: `other_account`; exit for both: sign in, a new QR) -> REPLY (with an add: `pt` with the add nonce, `none` included, 1.48 K1) (the store's proof or `none`; `pt` or `at`) -> WAIT_TAKEN (JVM 60 s, Swift 20 s; anything else: `device_refused`) -> TAKEN or NO_PURCHASE.

1.44 F7, one code per step in every part: hash mismatch `request_invalid`; missing `pt` (and `jws`, `data`, `sig`) `proof_invalid`; peer gone `connection_closed`; phone not signed in `signin_required`.

## 5. Handoff slot on the server

Records: `slot:<id>` + `code:<CODE>` (anonymous start) or `sslot:<id>` + `scode:<CODE>` (signed start, 1.20), both for handoffMinutes (5). A slot past its `until` reads as missing (`slot_gone`).

| From | Route (guard) | Writes | To |
|---|---|---|---|
| — | start, no pass (oldHandoff on; 10 a minute per caller) | slot, code (payload and tag when given) | OPEN |
| — | start, signed pass (a handoff pass `not_store_device`, a store pass `bad_request`; 10 a minute per pass id) | sslot, scode with the starter's K and pass id | OPEN |
| OPEN, SEEN | approve with a live store pass (a code try counts 20 per 5 minutes per approver, right or wrong; signed slot: another K `account_mismatch`, starter already entitled `not_needed`; `no_entitlement`) | state seen, seenBy = approver | SEEN |
| SEEN | confirm by the same approver (else `slot_gone`) | anonymous: a new handoff pass in the slot; signed: the phone's refs | READY |
| any | take, wrong take secret | tries + 1, `slot_gone`; the 5th deletes slot and code | same / GONE |
| OPEN, SEEN | take, right secret | nothing | `pending` |
| READY | take (bearer, or unchecked) — signed slot only with the starter's own pass | one-use take; slot and code deleted | TAKEN |
| READY, checked, cookie | first take | held = true; only the approver's payload and tag | HELD |
| HELD | take accept: true / accept: false | the cookie set, slot deleted / slot deleted (`dropped`) | TAKEN / GONE |
| any | `until` passes | storage expiry | GONE |

A second entitled approver can re-approve a SEEN slot and take it over; the first approver's confirm then gets `slot_gone` (one approver per slot holds). Every state leaves on its own by the 5-minute expiry.

## 6. A pass and its kind on a device

| Kind | How the part knows it |
|---|---|
| NONE | no pass kept (or a record of another origin, 1.30) |
| STORE | a pass with K (native or id-only sign-in) |
| HANDOFF | a pass without K (unsigned handoff take) |
| SIGNED | K with kind "signed" (web sign-in, signed handoff take) |

| Event | Transition |
|---|---|
| native / id-only sign-in | the kept pass sent as `replaces` (refused at the server), then K and the mark, then the new pass -> STORE; sign-in counter + 1 |
| web sign-in take | -> SIGNED (Swift deletes the mark; JVM writes mark = K; C# StoredPass(pass, "signed", k)) |
| unsigned handoff take | only from NONE (else `signed_in`, the taken pass dropped; Swift also signs it out) -> HANDOFF |
| signed handoff take | SIGNED -> SIGNED, same pass id, while the same sign-in is current (else `pass_changed`) |
| receipt answer, renewal | the pass replaced only while the pass it was sent with is current; kind unchanged |
| a server `pass_invalid` / `pass_expired` / `pass_refused` | JVM and C#: the pass dropped -> NONE (K and the device list kept), counter + 1. **OPEN F3**: Swift and the web part drop it only through `authorizedRequest` / `noteResponse`, not on the library's own calls, and Swift raises no counter. |
| sign-out (also unreachable, 1.31) | -> NONE; delivered or not delivered, never an error; only a record that cannot be removed throws (**OPEN F3**: Swift throws `keychain`, not `pass_store_unavailable`) |
| expiry | no device timer; the server answers `pass_expired` -> as above |

Guards: `signed_in` (one pass per device; exit: sign out), `pass_changed` (a late answer; exit: repeat the call), `binding_failed` (exit: a new QR), `not_store_device` (exit: sign in natively), `store_in_use` (a second instance of another origin on one store: a construction error of the product, no run-time state to leave).

## 7. A pass id on the server

ISSUED (sign-in, web take, handoff confirm; signed take keeps the id) -> RENEWED (check after renewAfterHours or changed refs; same id and login start) -> one of: REFUSED (`refused:<pid>` from refuse, signOut, a replaced pass; passLifetimeDays), BEFORE_NOTBEFORE (`notbefore:<K>` from stopOthers, endAllLogins; passLifetimeDays), EXPIRED (renewed more than the lifetime less one hour ago). A refusal record outlives every credential issued from a time read before it (1.33). Exit for the person: sign in again (a new login start).

## 8. Findings of t10p
F1, F2 and F4 to F7 are repaired in 0.20.5 (contract 1.44; sections 1 to 4 state the rules); F8 is documentation and a product duty (README, function-diagram.md entry table: a scanned `lbq4:` goes to answer, `lbq1:`/`lbq2:` to approve; .NET Android brings the product's scanner; the Mac never answers a local-form QR).
Not repaired (1.44: the operator form is retired after Approval Box's move, 1.42), recorded here only:
| | Where | What |
|---|---|---|
| F3 | Swift, web | a dead pass is not dropped on library calls; Swift raises no counter; Swift's sign-out throws `keychain`, not `pass_store_unavailable` |
| — | server | handoffStart answers `bad_request` for a store pass; a second entitled approver can take over a SEEN slot |
| — | JVM, Swift | a failed check on a signed slot signs out the re-issued pass, which is the starter's own: the starter signs in again |

## 9. Keyholes (contract 1.47 section 11)
- Device key: NONE -> MADE (first sign-in to an account; 1.48: the local form's own sign-ins switch it) -> KEYHOLE (start, or add accepted) -> REMOVED (others, leave) -> KEYHOLE again by a new add, or DELETED (leave at another account's sign-in, account deletion). Signing out keeps the key unused.
- Entry: STARTED (only on the person's choice of "start here", never on sign-in; 1.49) -> keyholes added, removed, another entry joined into it (its devices as children), the parent role handed over -> EMPTIED when the last keyhole goes. Always one parent (an entry kept from 0.21.x may hold more until a hand-over).
- Device role (1.49): CHILD <-> PARENT only by a hand-over add (the new device PARENT, the signer CHILD); a parent added to another entry as a child becomes CHILD with its devices.
- Signed request guards: key_invalid, time_off (exit: one retry with the server's now), key_replayed (exit: a new nonce), not_signed_in (exit: start, or a parent's QR). accept guards: add_not_yours, add_invalid (1.49: also a self-add), signer_not_parent (1.49: also a child's add; exit: the product says so on its screen, the QR read by the parent), time_off, add_used (exit for each: a new QR read by the parent). others by a child: not_parent (exit: a parent). Every guard protects against a stranger or a replay moving or adding a keyhole; each leaves by a new signed call. 1.48: high-s or non-canonical signatures and keys are key_invalid / add_invalid (exit: the part signs again, always low s); the wanting device's add without the phone's same-account pt is no add (exit: a new QR read by the person's own phone).
