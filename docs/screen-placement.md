# Screen placement and device replacement for products (contract 1.70, sections 11.12 and 11.13)

The canonical guideline for where a product puts sign-in, "start here" and "join from another device". It is a guideline for products: the library ships no screens, no styling and no text constants (contract 1.50). Its only own text is the static `/join/` page. A product owns visual design, wording in its own voice, and calling the public contract.

Why this exists: a first screen that gated joining behind a parent sign-in, and a join path that signed in twice, left people unable to add a second device. The rule is therefore fixed in the contract: the parent is one layer, the child is two layers, and no sign-in stands before the child button (「メインのログオン画面には 親になるベンダー（Appleなり Google） と 子になるためのボタンを置く。そのボタンを押したらAppleかGoogleを選んでQRコードを出せる。つまり 親は一層 子は二層」).

## Layer 1: the main login screen (store-capable devices: iPhone, iPad, Mac, Android)
Two direct choices side by side, with **no gate before them**. `KeptSignIn()` or `signInLocal` must not stand between the person and the child join button.
1. **Parent vendor button (one layer).** The device's own store vendor only: Apple on iPhone, iPad and Mac; Google on Android. It is for starting here, the first use. Tapping it signs in (`signInLocal`) and, when the device key is not yet in an entry, starts the entry (`start()`). The library never starts an entry by itself.
   **Free introductory period (contract 1.69 addendum):** if the product offers a store introductory free period (for example "first month free" on the App Store or Google Play), announce it clearly right here on the Layer 1 main login screen. It must match the store's actual introductory offer; never add a product-side trial state (the store owns the offer, the library keeps no trial).
2. **Child join button (the way into Layer 2).** For example 「別の端末から参加する」 / "Join from another device". Tapping it needs **no earlier sign-in**. Put a short line of guidance on Layer 1 so that a person who already uses another device chooses this button instead of starting a second entry.

## Layer 2: the child join screen (after the child button)
1. Offer **both Apple and Google**, so a device of either OS can join an existing parent on Apple or Google.
2. Tapping the chosen vendor calls `makeRequest(provider)` **once**, directly. Never call `signInLocal` first: `makeRequest` makes the one fresh sign-in itself and then shows the QR, and its own copyable text beside it.
3. **Beside the QR, always show its copyable text code** (the next section), and the guidance: 「親となる端末（課金操作をするカメラのあるスマートフォンがお勧め）のカメラでQRコードを読んでください。」 / "Scan this QR code with the camera of your parent device (we recommend the smartphone you use for purchases)." The same line stands on the local form's QR (contract section 10).
4. When the parent approves and the reply carries an `add`, the child hands it on with `sendAdd` and is in the entry.
5. To hand the parent role from a working parent to a new phone, offer `makeRequest(provider, handOver = true)` on the join or hand-over path (the current parent reads it; the old phone becomes a child, every other child stays).

```
Layer 1 (main login)                     Layer 2 (child join)
+--------------------------------+       +--------------------------------+
| [ Sign in with <own vendor> ]  |       | [ Apple ]   [ Google ]         |
|   signInLocal -> start()       |       |   one tap = makeRequest(p) once |
| [ Join from another device ] --+-----> |   QR + copyable text + guidance |
|   no sign-in before it         |       |   approval -> sendAdd           |
+--------------------------------+       +--------------------------------+
```

## Every QR comes with its copyable text (contract 1.70)
The Owner, 2026-12-04: 「QRコードを出す時、文字列コードもコピーできるように必ず出すようにガイドラインを更新してくれ。カメラがない時とかへの対応だ。」 Wherever a product shows a QR from the library, it always shows beside it a text code the person can copy (selectable text and a copy button), so the step still works where the other device has no camera.
- **The QR's own text is enough.** The text the QR carries, copyable, always meets this rule, for a keyed or a keyless request and for every other library QR (a browser's `lbw1` link, a team invite): pasted into the reading app, `answer` takes it exactly as the scan (the same network applies, as for the scan).
- **The join code is optional, never required.** A keyless request may show `LocalRequest.code`; a product with keyholes may offer a button that makes `boundCode()` (`BoundCodeAsync` in .NET) on the person's tap and then shows it as selectable text with a copy button. (A keyed request's `code` is nil, and `boundCode()` costs a second sign-in, so the library does not show it by itself; a keyed code made at the same sign-in as the QR was considered and withdrawn, the QR's text being enough.)
- **The reading side** offers, beside its scanner, a field where the person pastes that text, and hands the pasted text to `isLibraryQR` and then to the library's `answer`, which already takes the pasted link, the bare text and `lbc1:` codes.
- No library change: this is a guideline for products.

## Clients that are not store devices (Web, Windows, Linux)
These cannot be the paying parent. Leave out the Layer 1 parent button and show only the child path: choose Apple or Google, one sign-in, the QR with its copyable text (Web: `startRequest` / `finishRequest`, docs/keyholes.md; desktop: `MakeRequestAsync`).

## Configuration both layers need across operating systems
- **Android** signing in with Apple: set `LocalConfig.AppleWeb` (the Services ID and the return page `https://login-billing.kitepon.dev/apple-return`) wherever the device makes an Apple request; register that address as a Return URL on the Services ID.
- **iPhone, iPad, Mac** signing in with Google: set `LocalRules.googleClientId`.
- **Every phone that answers QRs** lists both the Services ID and the Google client IDs in its `audiences`, so a token from the other OS's vendor is accepted instead of refused.
- Without these a child of the other OS has no way in; Layer 2 then offers a vendor that cannot work. Hiding the vendor is the wrong answer: fix the configuration.

## Layouts the guideline prohibits
1. Gating the first screen with `signInLocal` or `KeptSignIn()` before the child join button is visible.
2. Signing in twice to show a join QR (`signInLocal` and then `makeRequest`): two sheets, and the person quits at the first.
3. Hardcoding Android to Google only or iOS to Apple only, so cross-OS users see no way to join their existing account.
4. A QR without its own text, copyable, beside it (1.70), or a scanner with no place to paste the text: a device with no camera is then shut out.

## Device replacement: three mandatory rules and Option A (contract 1.69, section 11.13)
**Option A is the policy** (contract 1.69). The servers keep zero personal information and zero account identifiers, so when the parent device **and every registered child device** are lost, the server-side entry data cannot be recovered. A replacement phone starts a new entry. The store subscription itself stays with the App Store or Google Play and is not lost.

Every product that adopts the library MUST implement all three:
1. **Warning, strong disclaimer, privacy-policy reason and child-registration recommendation at purchase time**, before the store purchase or subscription is completed. Say plainly that if the parent and all child devices are lost, the server-side data cannot be recovered, and **say why: this is our privacy protection policy of holding zero personally identifiable information on our servers, whether it is encrypted or unencrypted** (「運営サーバーに個人を特定できる情報を、暗号化の有無にかかわらず一切持たないという個人情報保護の方針のため」). Then strongly recommend registering at least one child device so that it can be promoted to parent if the parent is lost or broken.
2. **QR parent handover**, `makeRequest(provider, handOver = true)`, for a replacement while the old parent still works: the new phone shows its QR with its copyable text, the old parent reads it or takes the pasted text, the same entry and all other children stay.
3. **Child-to-parent promotion**, `recoverParent` (11.13): any registered child signs in again with its bound Apple or Google account and takes the parent role when the old parent is lost or broken, then admits or hands over to the replacement phone. Tell the person that this signs out the former parent devices.

Where a product differs: a product whose server the user hosts (such as BellTeam) still ships rules 2 and 3 for device roles and explains how local server access and store restoration work; a team-model product (section 12) uses section 12's member recovery plus the purchase-time notice. The wording and layout are the product's; the three duties are not optional.

## What stays as it is
- `keepSignIn()` (1.52) is kept in every part for a product that also offers "make this device the parent (first use)" beside an open request QR: `keepSignIn()` keeps that request's own sign-in with no second sheet and ends the request, then the product calls `start()`.
- A device that started its own entry on Layer 1 by mistake merges cleanly when the real parent reads its join QR (`joined`).
- `signer_not_parent` (a QR read by a device that is not the parent) is shown as: read the QR with the parent device.
- `other_account`: the two devices are signed in to different accounts; ask the person to sign in on this device with the parent's account (Apple or Google) and show the QR again.
- `unreachable_same_wifi`: say the two devices must be on the same network (the same LAN), never "the same Wi-Fi".
- If a join or return link opens in a browser, the library's static `/join/` page tells the person where to open it (contract 11.12). It has no QR, script, form or tracking.

## The boundary
The library gives the calls and the rules above. The product draws the screens, picks its own styling, and writes the words in its own voice (translating the same meaning for other languages).

Canonical text: the library's public contract, section 11.12 (screen placement) and section 11.13 (device replacement).
