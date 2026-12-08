# Screen placement and device replacement for products (contract 1.73, sections 11.2, 11.12 and 11.13)

The canonical guideline for where a product puts "start here", sign-in and "join from another device". It is a guideline for products: the library ships no screens, no styling and no text constants (contract 1.50). Its only own text is the static `/join/` page. A product owns visual design, wording in its own voice, and calling the public contract.

Why this exists: a first screen that gated joining behind a parent sign-in, and a join path that signed in twice, left people unable to add a second device. The rule is therefore fixed in the contract: the parent is one layer, the child is two layers, and no sign-in stands before either start button. Since 1.73 (the Owner's decision, 2026-12-08) the parent needs **no Apple or Google sign-in at all to start**: the store is the check, and the first sign-in happens later in Settings.

## Layer 1: the first-launch start screen (store-capable devices: iPhone, iPad, Mac, Android)
A pure two-choice screen with **no gate before it**. No Apple or Google sign-in button, and no `signInLocal` / `KeptSignIn()`, may stand on it.
1. **Primary button, the parent (one layer):** for example 「この端末で始める・再開」 / "Start or resume on this device".
   - If the product has a store introductory free period (for example "first month free"), say so in **one line beside or under this button**, matching the store's actual offer. Never add a product-side trial state.
   - Tapping it first reads the store (StoreKit 2 `currentEntitlements`, Play Billing purchases). With an active entitlement it resumes at once with no new purchase: `ensureUnboundKey()`, then `start()` if the device is not in an entry yet.
   - With no active entitlement it opens the **compact purchase confirmation modal or sheet** (see the device replacement section, rule 1) and goes straight to the native store purchase sheet. The purchase returned by `purchaseLocal` is verified at once (never thrown away), and the parent entry starts at once with the unbound key (`ensureUnboundKey()`, then `start()`).
2. **Secondary button, the child (the way into Layer 2):** for example 「他の端末から参加する」 / "Join from another device". It needs **no earlier sign-in**.

## Layer 2: the child join screen (after the child button)
1. Offer **both Apple and Google**, so a device of either OS can join an existing parent on Apple or Google.
2. Tapping the chosen vendor calls `makeRequest(provider)` **once**, directly. Never call `signInLocal` first: `makeRequest` makes the one fresh sign-in itself and then shows the QR, and a copyable code beside it. Every child key is bound to its account at `makeRequest` (11.2).
3. **Beside the QR, always show a copyable code** (below), and the guidance: 「親となる端末（課金操作をするカメラのあるスマートフォンがお勧め）のカメラでQRコードを読んでください。」 / "Scan this QR code with the camera of your parent device (we recommend the smartphone you use for purchases)." The same line stands on the local form's QR (contract section 10).
4. When the parent approves and the reply carries an `add`, the child hands it on with `sendAdd` and is in the entry.
5. To hand the parent role from a working parent to a new store-capable phone (iPhone, iPad, Mac, Android; the desktop part has no `handOver`), offer `makeRequest(provider, handOver = true)` on the join or hand-over path (the current parent reads it; the old phone becomes a child, every other child stays).

## Settings: device and subscription management (never on Layer 1)
- **Parent device:** "Add another device" (scan the child's QR, or paste its join code), hand-over of the parent role, sign out other devices, the store's subscription management. **If the parent key is still unbound, "Add another device" is where the parent signs in with Apple or Google for the first time:** `signInLocal` (through `DeviceKeys.use` / `switchTo`) binds the existing unbound key in place to `hex(SHA-256(provider + ":" + subject))`. The key, the keyhole on the server, the entry and the data stay as they were; then `answer()` signs the add with that key. Docs: keyholes.md "The unbound key".
- **Registered child device:** lost-parent recovery (`recoverParent`, store-capable children only: iPhone, iPad, Mac, Android) and device leave.

```
Layer 1 (start)                          Layer 2 (child join)
+--------------------------------+       +--------------------------------+
| [ Start or resume here ]       |       | [ Apple ]   [ Google ]         |
|   store check -> (modal ->     |       |   one tap = makeRequest(p) once |
|   purchase) -> ensureUnbound-  |       |   QR + copyable code + guidance |
|   Key() -> start()             |       |   approval -> sendAdd           |
| [ Join from another device ] --+-----> |                                |
|   no sign-in anywhere here     |       +--------------------------------+
+--------------------------------+
Settings: Add another device -> first Apple/Google sign-in binds the unbound key in place -> answer()
```

## Showing state and errors (contract 1.73, a blocking audit rule)
- Show a clear in-progress spinner or indicator during store checks, purchases, sign-in and network calls.
- Show every status or error message **immediately beside the button the person pressed, inside the visible card or viewport**: never off-screen above the fold, and never swallow a verification or store error silently.

## A copyable code beside every QR (contract 1.70)
The Owner, 2026-12-04: 「QRコードを出す時、文字列コードもコピーできるように必ず出すようにガイドラインを更新してくれ。カメラがない時とかへの対応だ。」 The rule is one sentence: **QRの横に、コピーできるコードを出す。** / Beside every QR, show a code the person can copy. No library change: this is a guideline for products.

## Clients that are not store devices (Web, Windows, Linux)
These can never be a parent (Linux on the Kotlin JVM core too, 0.30.4: the parent calls refuse with `parent_unsupported`, and so does `ensureUnboundKey`; 0.30.2: no recover, no hand-over, no pasted-code answer exist in the Web and desktop parts). Leave out the Layer 1 parent button and show only the child path: choose Apple or Google, one sign-in, the QR with a copyable code (Web: `startRequest` / `finishRequest`, docs/keyholes.md; desktop: `MakeRequestAsync`).

## Products with no child devices
A product whose approved form has no child devices (for example a phone-only billing app) shows only the Layer 1 parent button and leaves out the child button and Layer 2. Device replacement (below) is still mandatory.

## Configuration both layers need across operating systems
- **Android** signing in with Apple: set `LocalConfig.AppleWeb` (the Services ID and the return page `https://login-billing.kitepon.dev/apple-return`) wherever the device makes an Apple request; register that address as a Return URL on the Services ID.
- **iPhone, iPad, Mac** signing in with Google: set `LocalRules.googleClientId`.
- **Every phone that answers QRs** lists both the Services ID and the Google client IDs in its `audiences`, so a token from the other OS's vendor is accepted instead of refused.
- Without these a child of the other OS has no way in; Layer 2 then offers a vendor that cannot work. Hiding the vendor is the wrong answer: fix the configuration.

## Layouts the guideline prohibits (each is a blocking FAIL in the login-billing compliance audit and the UX audit)
1. An Apple or Google sign-in button, or `signInLocal` / `KeptSignIn()`, on the Layer 1 start screen before the person can start, purchase or see the child join button.
2. Burying the primary start or purchase button under an inline wall of text (multi-paragraph device-replacement, cancellation or disclaimer text on Layer 1).
3. Child-to-parent recovery (`recoverParent`), parent QR scanning or device management on Layer 1 instead of Settings.
4. No spinner during store or network work, error or status text off-screen above the fold, or a verification or store error swallowed silently.
5. Signing in twice to show a join QR (`signInLocal` and then `makeRequest`), or hardcoding Android to Google only or iOS to Apple only on Layer 2.
6. A QR with no copyable code beside it (1.70).

## Device replacement: three mandatory rules and Option A (contract 1.69 and 1.73, section 11.13)
**Option A is the policy** (contract 1.69). The servers keep zero personal information and zero account identifiers, so when the parent device **and every registered child device** are lost, the server-side entry data cannot be recovered. A replacement phone starts a new entry. The store subscription itself stays with the App Store or Google Play and is not lost.

Every product that adopts the library MUST implement all three:
1. **Warning, strong disclaimer, privacy-policy reason and child-registration recommendation, in a compact confirmation modal or sheet opened when the person taps to start a new purchase** (1.73). **Never as an inline multi-paragraph wall on Layer 1**, and not when resuming an existing active subscription. Say plainly that if the parent and all child devices are lost, the server-side data cannot be recovered, and **say why: this is our privacy protection policy of holding zero personally identifiable information on our servers, whether it is encrypted or unencrypted** (「運営サーバーに個人を特定できる情報を、暗号化の有無にかかわらず一切持たないという個人情報保護の方針のため」). Then strongly recommend registering at least one child device in Settings so that it can be promoted to parent if the parent is lost or broken. A product whose server the user hosts (such as BellTeam) keeps the wording short and accurate: the user's data stays on the user's own server, and the store subscription restores on a new phone.
2. **QR parent handover**, `makeRequest(provider, handOver = true)` (store-capable phones only), for a replacement while the old parent still works: the new phone shows its QR with a copyable code, the old parent reads it or takes the pasted text, the same entry and all other children stay.
3. **Child-to-parent promotion**, `recoverParent` (11.13), on iPhone, iPad, Mac and Android only: a registered child on one of those signs in again with its bound Apple or Google account and takes the parent role when the old parent is lost or broken, then admits or hands over to the replacement phone. Tell the person that this signs out the former parent devices.

Where a product differs: a team-model product (section 12) uses section 12's member recovery plus the purchase-time notice. The wording and layout are the product's; the three duties are not optional.

## What stays as it is
- `keepSignIn()` (1.52) is kept in every part for a product that also offers "make this device the parent (first use)" (store-capable devices only) beside an open request QR: `keepSignIn()` keeps that request's own sign-in with no second sheet and ends the request, then the product calls `start()`. The library itself never calls `start()` inside `signInLocal`.
- A device that started its own entry on Layer 1 by mistake merges cleanly when the real parent reads its join QR (`joined`).
- `signer_not_parent` (a QR read by a device that is not the parent) is shown as: read the QR with the parent device.
- `other_account`: the two devices are signed in to different accounts; ask the person to sign in on this device with the parent's account (Apple or Google) and show the QR again.
- `unreachable_same_wifi`: say the two devices must be on the same network (the same LAN), never "the same Wi-Fi".
- If a join or return link opens in a browser, the library's static `/join/` page tells the person where to open it (contract 11.12). It has no QR, script, form or tracking.

## The boundary
The library gives the calls and the rules above. The product draws the screens, picks its own styling, and writes the words in its own voice (translating the same meaning for other languages).

Canonical text: the library's public contract, section 11.2 (keys), section 11.12 (screen placement) and section 11.13 (device replacement).
