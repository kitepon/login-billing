# Screen placement and device replacement for products (contract 1.76, sections 11.2, 11.12 and 11.13)

The canonical guideline for where a product puts "start here", sign-in and "join from another device". It is a guideline for products: the library ships no screens, no styling and no text constants (contract 1.50). Its only own text is the static `/join/` page. A product owns visual design, wording in its own voice, and calling the public contract.

Why this exists: a first screen that gated joining behind a parent sign-in, and a join path that signed in twice, left people unable to add a second device. The rule is therefore fixed in the contract: the parent is one layer, the child is two layers, and no sign-in stands before either start button. Since 1.73, 1.74 and 1.75 (the Owner's decisions, 2026-12-08) the parent needs **no Apple or Google sign-in at all to start**, and the purchase is **one tap into the store's own purchase sheet**: the store is the check, no app screen stands between the tap and the sheet, and the first sign-in happens later in Settings.

## Layer 1: the first-launch start screen (store-capable devices: iPhone, iPad, Mac, Android)
A pure two-choice screen with **no gate before it**. No Apple or Google sign-in button, and no `signInLocal` / `KeptSignIn()`, may stand on it.
1. **Primary button, the parent (one layer):** for example 「この端末で始める・再開」 / "Start or resume on this device".
   - If the product has a store introductory free period (for example "first month free"), say so in **at most one price or trial line directly under this button**, matching the store's actual offer. Never add a product-side trial state.
   - Tapping it first reads the store (StoreKit 2 `currentEntitlements`, Play Billing purchases). With an active entitlement it resumes at once with no new purchase: `ensureUnboundKey()`, then `start()` if the device is not in an entry yet.
   - With no active entitlement it **opens the native App Store (StoreKit 2 `purchaseLocal`) or Google Play purchase sheet directly, in that one tap, with no app confirmation modal or sheet and no consent checkbox in between** (1.74). The purchase returned by `purchaseLocal` is verified at once (never thrown away), and the parent entry starts at once with the unbound key (`ensureUnboundKey()`, then `start()`).
2. **Secondary button, the child (the way into Layer 2):** for example 「他の端末から参加する」 / "Join from another device". It sits together with the primary button, **never separated from it by a footnote or a legal link**. It needs **no earlier sign-in**.
3. **An optional footnote strictly below both buttons, at most two short lines** (never above them, **never between button 1 and button 2** (1.75), never burying them): the zero-personal-information policy as it is true for the product's pattern, and links to the Terms and the Privacy Policy. See the device replacement section, rule 1. A recommendation to register a backup child device belongs after set-up, in Settings, not here.

## Layer 2: the child join screen (after the child button)
1. Offer **both Apple and Google**, so a device of either OS can join an existing parent on Apple or Google.
2. Tapping the chosen vendor calls `makeRequest(provider)` **once**, directly. Never call `signInLocal` first: `makeRequest` makes the one fresh sign-in itself and then shows the QR, and a copyable code beside it. Every child key is bound to its account at `makeRequest` (11.2).
3. **Beside the QR, always show a copyable code** (below), and the guidance: 「親となる端末（課金操作をするカメラのあるスマートフォンがお勧め）のカメラでQRコードを読んでください。」 / "Scan this QR code with the camera of your parent device (we recommend the smartphone you use for purchases)." The same line stands on the local form's QR (contract section 10). A second line beside it says that both devices must be on the same network (the same LAN), never "the same Wi-Fi". A browser child does not get this second line: it is admitted through the product's server.
4. When the parent approves and the reply carries an `add`, the child hands it on with `sendAdd` and is in the entry.
5. **Layer 2 is pure child joining: Apple, Google, Back.** There is **no `handOver` toggle, checkbox, link or button on Layer 1 or Layer 2, not even a small footer link** (1.75: someone could take over the parent by mistake). A replacement phone first joins as a child through Layer 2. Handing the parent role from a working parent to it (iPhone, iPad, Mac, Android; the desktop part has no `handOver`) then happens **only in Settings**: the new phone shows `makeRequest(provider, handOver = true)` with its QR and copyable code, and the working parent reads it or takes the pasted code under "Add another device" and approves (the old phone becomes a child, every other child stays).

## Settings: device and subscription management (never on Layer 1)
- **Parent device:** a recommendation to register a backup child device, "Add another device" (scan the child's QR, or paste its join code; this is also where a working parent approves a hand-over request), sign out other devices. **If the parent key is still unbound, "Add another device" is where the parent signs in with Apple or Google for the first time:** `signInLocal` (through `DeviceKeys.use` / `switchTo`) binds the existing unbound key in place to `hex(SHA-256(provider + ":" + subject))`. The key, the keyhole on the server, the entry and the data stay as they were; then `answer()` signs the add with that key. Docs: keyholes.md "The unbound key".
- **Registered child device (store-capable children: iPhone, iPad, Mac, Android):** working-parent hand-over (`makeRequest(provider, handOver = true)`, its QR and code, when the old parent still works), lost-parent recovery (`recoverParent`) and device leave. Other children offer device leave only.
- **The store's subscription management** follows the store, not the role: every device whose own store lists the plan offers it, a child included. After a hand-over the old parent goes on paying as a child, and only its store can cancel the plan. A child never gets the price or a buy button, paid or unpaid: it takes the contract from the parent again, or becomes the parent (`recoverParent`, hand-over) and buys as the parent. Reading, restoring and managing a purchase its own store already lists stays allowed.

```
Layer 1 (start)                          Layer 2 (child join)
+--------------------------------+       +--------------------------------+
| [ Start or resume here ]       |       | [ Apple ]   [ Google ]         |
|   store check -> the store's   |       |   one tap = makeRequest(p) once |
|   own purchase sheet (1 tap)   |       |   QR + copyable code + guidance |
|   -> ensureUnboundKey()        |       |   approval -> sendAdd           |
|   -> start()                   |       | [ Back ]                       |
| [ Join from another device ] --+-----> |   (join only: no handover)     |
| (footnote: below BOTH buttons) |       +--------------------------------+
+--------------------------------+
Settings: Add another device -> first Apple/Google sign-in binds the unbound key in place -> answer()
Settings (child): hand over the parent role (QR + code) / recover a lost parent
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
2. Burying the primary start or purchase button under an inline wall of text (multi-paragraph device-replacement, cancellation or disclaimer text on Layer 1), **or putting an app confirmation modal/sheet or a consent checkbox between the tap and the store's purchase sheet** (1.74), **or putting the footnote or the Terms and Privacy links between button 1 and button 2** instead of strictly below both (1.75; only one price or trial line may sit directly under button 1).
3. Child-to-parent recovery (`recoverParent`), parent QR scanning or device management on Layer 1 or Layer 2 instead of Settings, **or any `handOver` toggle, checkbox, link or button on Layer 1 or Layer 2** (1.75: Settings only).
4. No spinner during store or network work, error or status text off-screen above the fold, or a verification or store error swallowed silently.
5. Signing in twice to show a join QR (`signInLocal` and then `makeRequest`), or hardcoding Android to Google only or iOS to Apple only on Layer 2.
6. A QR with no copyable code beside it (1.70).
7. **Pattern 2 (a user-hosted server, such as BellTeam): a "server data cannot be recovered if every device is lost" warning** (1.74): it is false there. See rule 1 below.

## Device replacement: three mandatory rules and Option A (contract 1.69 and 1.73, section 11.13)
**Option A is the policy** (contract 1.69). The servers keep zero personal information and zero account identifiers, so when the parent device **and every registered child device** are lost, the server-side entry data cannot be recovered. A replacement phone starts a new entry. The store subscription itself stays with the App Store or Google Play and is not lost.

Every product that adopts the library MUST implement all three:
1. **A concise footnote, at most two short lines, below the Layer 1 buttons, plus Terms and Privacy Policy links** (1.74). **No intermediate modal or sheet and no consent checkbox may stand in the way of the one-tap purchase sheet.** Say it accurately for the product's pattern:
   - **Pattern 1 (the operator hosts the keyholes):** because of our privacy protection policy of holding zero personally identifiable information on our servers, whether encrypted or not (「運営サーバーに個人を特定できる情報を、暗号化の有無にかかわらず一切持たないという個人情報保護の方針のため」), the server-side entry data cannot be recovered when every registered device is lost.
   - **Pattern 2 (the user hosts the server, such as BellTeam):** **never** say that server data cannot be recovered: the data stays on the user's own server and the store subscription restores on a new phone. Keep the footnote to the zero-personal-information policy and the links.
   Recommending a backup child device so that it can be promoted to parent belongs **after set-up, in Settings**, never as a wall of text or a modal before the purchase.
2. **QR parent handover**, `makeRequest(provider, handOver = true)` (store-capable phones only), for a replacement while the old parent still works: the new phone first joins as a child through Layer 2, then shows this QR with a copyable code **in Settings**, the old parent reads it or takes the pasted text in its Settings, the same entry and all other children stay.
3. **Child-to-parent promotion**, `recoverParent` (11.13), in Settings, on iPhone, iPad, Mac and Android only: a registered child on one of those signs in again with its bound Apple or Google account and takes the parent role when the old parent is lost or broken, then admits or hands over to the replacement phone. Tell the person that this signs out the former parent devices.

Where a product differs: a user-hosted product (Pattern 2, such as BellTeam) still ships rules 2 and 3 for device roles and explains how local server access and store restoration work; a team-model product (section 12) uses section 12's member recovery plus the purchase-time notice. The wording and layout are the product's; the three duties are not optional.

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
