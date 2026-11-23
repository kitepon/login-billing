# Home wire v1 (library 0.15.0, contract 1.21 section 9 = selfhosted-form.md 1.0)

Between an app and its user's home server. The home part ships the handler: `handle({ method, path, headers, body, peer })` -> `{ status, headers, body, events }`, a pure function (no socket, request or process object). The product mounts it under its own prefix and gives the bearer header and the network peer. Bodies are JSON, at most 16 KB. The session token travels as `Authorization: Bearer <token>`; it is in a body once, when issued.

## Paths
| Path | Session | Body | Answer |
|---|---|---|---|
| GET session | optional | - | the probe: { capability: "login-billing-home/1", bound, enforced, session?: { id, kind, state, entitlements } } |
| POST login/nonce | optional (with a valid session: never counted against the peer cap) | {} | { nonce } (stateless, 120 s) |
| POST login/prove | - (a console session: binds an account on a console-owned server) | { code, audience, nonce, kind, setupCode?, ticketFor? (the value the app gave the operator for its ticket, at most 64 bytes, so the product's push sender can find the session by it) } | { token (once), sessionId, state, entitlements }; the first proof of an unbound server binds it (setupCode required) |
| POST login/console | - | { code } (from consoleIssue on the host) | { token (once), sessionId } (a console session) |
| POST session/prove | account | { code, audience, nonce, ticketFor? } | { sessionId, state, entitlements } (reprove; never capped) |
| GET sessions | any | - | { sessions: [{ id, kind, appKind, passId? (account sessions, 1.0.3), state, created, lastUse, current }] } |
| DELETE sessions/{id} | any | - | { ok: true } (one's own id is the sign-out) |
| GET addresses | any | - | { addresses } |
| POST addresses | owner's account session ("the address I am connected through") or console | { address } | { addresses } |
| DELETE addresses | console | { address } | { addresses } |

A proof's audience is the address the app itself connects to: scheme://host[:port], lowercase host, default port dropped, no path. It must be in the list (an unbound server with the right setup code registers it first).

## Errors
Body { error: CODE }. A first proof whose setup code was spent with no binding (operator unreachable, proof refused) also returns the event setup.needed: the product calls setupCode and shows the new code. "Cannot judge" (503) is never 401; only 401 lets an app delete its token.
| Code | HTTP |
|---|---|
| LOGIN_INPUT_INVALID | 400 |
| NONCE_INVALID | 400 |
| UNAUTHORIZED | 401 |
| AUDIENCE_UNKNOWN | 403 |
| SETUP_CODE_REQUIRED | 403 |
| LOGIN_CODE_INVALID | 403 (a wrong setup or console code) |
| PROOF_REFUSED | 403 (the operator refused the proof code: unknown, used, expired, another audience or nonce) |
| NOT_OWNER_ACCOUNT | 403 |
| FORBIDDEN | 403 (a valid session asking for what it may not do: an account session's DELETE addresses, a console session's session/prove; the app keeps its token) |
| SESSION_NOT_FOUND | 404 |
| LOGIN_RATE_LIMITED | 429 |
| LOGIN_OPERATOR_UNREACHABLE | 503 |
| SESSION_STORE_UNAVAILABLE | 503 |

Vectors: vectors/home/sequence.json is one real run (a first binding, a later login, a stranger refused, a reprove, a stop ending the session at the next ticket check, the 401 after it).

## The client side (0.16.0)
The client parts' HomeConnection speaks this wire: audience = the origin of the base URL the app connects to (never an answer's), ticketFor always sent (the product's value or a random one kept), session/prove at the product's interval (default 7 days), DELETE sessions/{own id} to end, the record deleted only on 401 (and on 404 at the end). A product sends its own requests to the home server with homeHeader(url).

## The guard set
The part publishes `{ v: 1, hashes: { <sha256 hex of a token>: <session id> } }` (publishedSet; 1.34: `{ v: 0, hashes: {} }` while it has no state loaded, which the guard answers cannot judge) for the stateless guard (`home-guard`) on the product's request path: `guard(set, headers)` answers { sessionId }, { none: true }, or { cannotJudge: true } for a set version it does not know.
