# Security policy

## Reporting a vulnerability
Please report vulnerabilities privately through GitHub's **Private Vulnerability Reporting** on this repository (Security tab, "Report a vulnerability"). Do not open a public issue or pull request for a vulnerability, and do not post tokens, keys or signatures anywhere public.

Include the version (release tag), the part (server, web, Swift, Kotlin/Android, .NET Android, desktop, standalone PC `pc/`, static pages), what you observed, and the smallest steps that reproduce it. We read every report and answer through the same private thread. Fixes ship as a new release; the release notes say what changed.

## What the design guarantees
The library is built so that a customer's personal data cannot leak from a server that never holds it:
- No server keeps, passes or records anything about a customer. A product's server keeps only keyholes (public keys and roles); it never checks a sign-in or a payment.
- Every device signs in by itself with Apple or Google; the paid check is settled between the person's own devices from the store's own signed proof.
- The library never logs an identity token, a provider subject, an e-mail, a name, an address, a key or a signature. Errors carry codes only.
- Billing goes only through the App Store and Google Play (Patterns 1 to 4). A standalone one-time-purchase PC app (Pattern 5, `pc/`) keeps no account and no server data; it is sold through Steam, the Microsoft Store or direct, and its license check reads a signed `lbp5` license or the store.

A report that shows any of these promises broken is the most important kind of report.

## Known limits
The limits we state ourselves are written next to the rules they belong to; read them before judging a finding:
- [docs/local-form.md](docs/local-form.md): the local form (two devices, the same network, no server).
- [docs/keyholes.md](docs/keyholes.md): keyholes, browser children, recovery, the web redirect sign-in.
- [docs/team.md](docs/team.md): the team model, which departs from the zero-server-data rule in five named ways (D1 to D5) and states its limits.
- [docs/screen-placement.md](docs/screen-placement.md): if the parent and every child device are lost, the server-side data cannot be recovered by design.

## Supported versions
Only the latest release receives fixes. Products pin one release by tag and checksum; move to the latest release to get a fix.
