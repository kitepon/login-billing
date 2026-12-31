# Changelog

Release dates are the GitHub release dates (UTC). The public contract number is in parentheses. Every release is a development release; the releases page marks which one is accepted. Checksums are in each release's notes. Older entries are summarised from the tags and their pull requests.

## 0.33.0 (contract 1.79)
- Web: a device holds one key per team, as Swift and Kotlin do. A successful entry deletes the team's older key; `forget`, `leave` and `deleteTeam` delete every key of the team, including two left by an earlier version. `TeamKeyStore` gains `labels(team)`: **a store of your own must add it.**
- Swift: `TeamClient.forget(_ team: String) throws`, local sign-out of one team with no server call. **Call it before the team leaves your app's list.**
- Web and Swift: data keys are zeroed even when deleting a key fails.
- Server: a recovery's one admission is marked used in the same queue turn; `claimTicket` and `team/invite/list` run in one turn; a removal's rotation is not made twice. `handle()` and `sweep()` no longer need a product's own queue around them (docs/integration.md).
- Server: a rate counter written while `sweep()` was dropping the old ones could be lost; that step now runs in one turn of the library's queue, and `team/qr` takes the same queue. A product no longer needs its own lock around `sweep()` (docs/integration.md). PostgreSQL index guidance for `records` (docs/team.md).
- Guidance only (no API or text change): with a return link, a product leaves the `cause` text out and logs the code; without one it shows the text as it is (docs/integration.md). The doc comments and the .NET Android sample say the same.

## 0.32.1 (contract 1.78)
Android:
- `TeamProof.apple` opens in Chrome's Auth Tab, as `AndroidLocal` does: closing the Apple page ends the call with `signin_cancelled` at once (before, it waited 10 minutes).
- A tab cleared with no result (a `singleTask` host opened again) is `signin_cancelled`; each sign-in has its own wait, and a newer one ends the older with `signin_cancelled`.
- A failed Auth Tab (`return_not_received`) now carries the result code in `LoginBillingException.reason`.
- Product duty (team sign-in): offer a cancel while the browser trip is on (docs/integration.md).

## 0.32.0 (contract 1.77)
- A member's own second device or browser with one link: `authorizeReplacement(team)` without a key, `#lbs1:<team>.<replacement>`, `parseSelfDeviceLink`, `recover` / `startRecover` take it, `join` refuses it. Swift and Kotlin: `isSelfDeviceQR`, part of `isLibraryQR` and the scanners. **A product that routes scanned texts must send `isSelfDeviceQR` to `recover` before `isTeamQR`.**
- Server: a device-add reference now takes 30 requests (key-bound ones too), then 429 `too_many_attempts`.
- Server: `teams.grantUntil(team, until)`; `keyVersions` on `Teams` and `DataSets`; `TeamError.errno` from `brokerWindow`; an idle cached data key is now zeroed by a timer at `keyCacheSeconds` (on Node; on workerd it is cleared at the next use).

## 0.31.14 (contract 1.76)
43 languages (the 43 left-to-right locales of the kitepon products):
- `LocalWords.text(code, locale)` (Swift, Kotlin; .NET Android `LocalWords.Text`): the three local-network texts in the language of a BCP-47 tag, else English. `ja` / `Ja` are unchanged.
- The page the loopback return shows in the browser (Swift, Kotlin, desktop) follows the browser's `Accept-Language` (else English) and is readable on a phone. Swift now shows "signed in" after a successful return, as the other parts do.
- The site's join page holds all 43 languages (Japanese and English open); the site's root and screen-placement pages are in 43 languages. No script was added to the join page.

## 0.31.13 (contract 1.76)
Security:
- Server: a team member's recovery key can no longer leave, or be moved out of, its team entry through `keys/leave`, `keys/accept` or `keys/admit` (403 `team_entry`); in earlier releases this could end cancel-recovery, re-key and later recovery.
- Swift and Kotlin `TeamClient`: plain `http` is taken only for a loopback host; a private-LAN `http` origin is now `bad_request`.
- A sign-out, wipe or forget that overtakes a waiting call is no longer undone by its answer (`dataKeys` then answers no version; `recoverParent` and `makeRequest` answer `request_gone` before switching the device key).

Fixes (performance and concurrency):
- Server: Apple and Google key fetches have a 10 s limit (503 `token_unavailable`), are shared by concurrent calls, refetch an unknown `kid` at most every 30 s, and run before the team queue; `team/recover` never fetches inside the queue.
- Android and JVM: `TeamClient` runs its key store calls and device-key signatures on the IO dispatcher; the synchronous `header()` is to be called off the UI thread.
- Server: a team request reads the team record once; `team/me`, leave and delete find members through the team's name records; a due data key rotation runs once; a key in use is never zeroed by the cache.
- Server: `rewrapAll` no longer writes back a member record read before the window answered, so a remove, role change, rekey or team delete meanwhile is kept; a team deleted during the pass is skipped. A cached data key is not used after a rotation that overtook its load or ran on another instance, nor for a data set deleted and made again under the same id (with `keyCacheSeconds`, 0.28.0 to 0.31.11 could seal records that never open again).
- Android and JVM: the loopback socket closes as soon as the Auth Tab ends; the Google token exchange and the key store reads and signatures of suspend calls run on the IO dispatcher.
- Account switch (Swift, Kotlin, .NET Android, desktop, browser): the leave of the library's keyholes client no longer waits for the server; it is signed with the old key and sent in the background (10 s at most, no `time_off` retry), and `leave` returns before the server answers (desktop `LeaveAsync` answers `Delivered` then). The browser sends it with `keepalive: true`.
- Local form (Kotlin): the reply's connection tries the address that answered the hello first.
- PC core: `steam_api64.dll` is loaded only when the program already loaded it or from the program's own folder, never from the current directory or `PATH`.
- PC core: activation no longer holds the handle's lock during the network call; an activation overtaken by a later clear or activation saves nothing.

Behaviour changes:
- Server: the member list of `team/me` is in no promised order; `withDataKey` zeroes the key copy it gave after the callback ends.

Documentation: `provider_unsupported` for Kotlin Google without a token source, the real time limits of the same-network try, and calling `header()` / `paidUntil()` off the UI thread.

## 0.31.12 (release candidate, not yet tagged or published; contract 1.76)
Fixes:
- Swift: a Keychain read failure is reported, never taken for signed out, and no longer deletes the paid record. Desktop: a failed write of the joined device's sign-in is reported.
- Server: a removal or leave whose data key rotation fails keeps the rotation owed (`rotatePending`); identity-key and window timeouts answer 503, not 500.
- Swift `TeamClient` refuses a public http origin, as `KeyholeClient` does.
- Android: `credentials-play-services-auth` is a dependency again; a refused Play acknowledge is tried again by the next call; key and pass store file failures carry their store codes.
- Desktop and Kotlin loopback sign-in: the return page says the person is signed in for a Google or Apple success.

Behaviour and API changes:
- Swift `keptSignIn()`, `KeyholeClient.header` and `TeamClient.header` now throw: a key store that cannot be read is reported, never answered as no key (a parent phone no longer answers without the add either).
- Error codes: a network failure of a keyholes, team or browser-device call is `request_failed` (the provider sign-in and key fetches of the desktop, JVM and Swift parts keep their codes); a signed call with no device key is `not_signed_in` (Swift `signAdd` too); an answer that does not read is `bad_response`; a missing data key is `no_data_key`; a provider that is not configured or known is `provider_unsupported`; a browser store failure carries `store_failed`.
- Desktop: `StoredPass` loses `K`, `FilePassStore.ForApp` is removed, and provider errors are `LoginBillingException`.
- Android and JVM: the `WebReturn` interface is removed, `LoopbackReturn.await` requires a state, and `teamAppAccountToken` is removed.
- QR routing: `isLocalFormQR` (Kotlin) and `isTeamQR` (Swift) are added; `isTeamQR` takes the team link (also bare) and the invite; .NET `IsLibraryQR` takes the local form's texts only.
- Server: `team/key` refuses a non-TLS request on an https origin (pass `url` / `tls` to `handle`); `createTeams` requires its `origin` to equal the keyholes' origin; `team/remove` and `team/leave` answer 200 with the rotation pending.

Documentation and static site (#149 to #152):
- Contract 1.76 wording across docs, README and the screen-placement page; Pattern 5 (`pc/`) named beside Patterns 1 to 4.
- New static `/` and `/404.html` pages; the join page tells a browser visitor to open the product's app on the parent device first.
- Screen-placement simulator: no no-op buttons, a Pattern 5 tab, tab ARIA, a 160 px layout; brand header and palette.

## 0.31.11 (2026-12-19, contract 1.76)
- Kotlin `WireClient`: the transport path takes the same origin rule as the direct path (https, or http on loopback and private-LAN hosts), so the .NET Android `Keyholes` with a product session no longer throws at construction.
- `Keyholes` and `LocalForm` constructors throw this library's C# `LoginBillingException` with the Kotlin code; no Kotlin exception reaches the app (#148).

## 0.31.x (2026-12-07 to 2026-12-19)
- 0.31.10: the .NET Android cookie keyhole transport accepts http on loopback and private-LAN hosts (1.76, 11.8) (#147).
- 0.31.9: web `TeamDevice.forget(team)` drops the local key and data keys with no server call (#146).
- 0.31.8: the phone closes the hello connection before the confirm and replies on a new one (#145).
- 0.31.7: an Apple-signed Android phone answers with `none` and an Apple web token, never a Google token (#144).
- 0.31.6 and 0.31.5: Apple web sign-in on Android through Chrome's Auth Tab; a failed verification ends the sign-in (1.76) (#141, #143).
- 0.31.4: keyhole clients take plain http on private-LAN hosts (1.76, 11.8) (#139).
- 0.31.3: scanners accept the team invite URL (12.2 as amended) (#138).
- 0.31.2: Android answers with the token's own provider (#137).
- 0.31.1: unbound parent key and in-place bind at the first sign-in (1.73) (#133).
- 0.31.0: the standalone PC part `login_billing_pc` (1.72, section 13; Pattern 5) (#132).

## 0.30.x (2026-12-03 to 2026-12-06)
- 0.30.7 to 0.30.5: Android reply-token fallback to the chooser; Swift declined Google consent is `signin_cancelled`; a joined device keeps its own sign-in (1.71).
- 0.30.4 to 0.30.2: Windows, Linux, plain JVM and the browser can never be a parent.
- 0.30.1: repairs for SEC-150, SEC-151 and SEC-152.
- 0.30.0: the web part's OAuth popups become a same-tab fragment redirect (1.67). The screen-placement guideline (1.68 to 1.70) and its live page were published in the same weeks.

## 0.29.x (2026-11-29)
- 0.29.0 to 0.29.2: recover a lost parent on an existing device (1.65); legacy parents; replacement codes.
- 0.29.3 to 0.29.5: recovery ordering, a product HTTPS session for Android .NET keyholes, sanitised Authorization callback errors.

## 0.25.x (2026-11-27)
- 0.25.0: the join code and the return link; the phone tells three causes apart (1.60, 1.61).
- 0.25.1 to 0.25.3: a join code of this very phone is a return link at once; `makeRequest` takes `wantingAppId` (1.62).

## 0.20.x (2026-11-23 to 2026-11-24)
- 0.20.0: the local form, two devices and no server (1.36).
- 0.20.1 to 0.20.5: desktop Google token request, local-form repairs after audit (1.37 to 1.40, 1.44), phone scanners pass the QR (`lbq4:`).

## 0.1.0 to 0.19.x (2026-11-20 to 2026-11-23)
Early development releases; see the releases page.
