# Pages (static site)

Canonical files: `module.json` (scope, provides, uses, source). Diagrams: [function](../../../function-diagram.md), [data flow](../../../data-flow.md), [state](../../../state-diagram.md); wires: [local form](../../../local-form.md), [keyholes](../../../keyholes.md), [team](../../../team.md).

Owner: Mint's site, files placed by Purika. `site/`: templates, `catalog/<locale>.json` (43), `locales.mjs`, `build.mjs` for `/` and `/screen-placement/` in every locale and the one `/join/` page with all of them; a contract change that alters a string changes every catalog. `pages/` (copied as is): `404.html`, `assets/`, `apple-return.html`, `.well-known/assetlinks.json` (every product carries both relations: `handle_all_urls` for join links and, 1.76, `get_login_creds` for Chrome's Auth Tab redirect check), `apple-app-site-association`. Tests: `js/src/pages/apple-return.test.ts`, `site/build.test.mjs`.
