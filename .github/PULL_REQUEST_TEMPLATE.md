## What and why


## Zero-PII invariant
- [ ] After this change, no server keeps, passes or records anything about a customer.
- [ ] Nothing logs a token, a subject, an e-mail, a name, an address, a key or a signature; errors carry codes only.

## Diagram first
- [ ] I changed the diagrams this touches in this PR (`docs/function-diagram.md`, `docs/data-flow.md`, `docs/state-diagram.md`, and the wires `docs/local-form.md`, `docs/keyholes.md`, `docs/team.md`), or I say here which existing contract the change stays within:
- [ ] `docs/architecture/modules/*/module.json` still maps every file, and every `uses` matches a `provides`.

## Tests run
- [ ] JS: `cd js && npm ci && npm test` and `npm run test:workerd`
- [ ] Kotlin: `cd android && ./gradlew --no-daemon test`
- [ ] .NET: `android/dotnet/build.sh` / `desktop/build.sh`
- [ ] Swift: `swift test` (on a Mac)
- [ ] Not applicable (docs only), or the parts I did not run are listed here:

Specification changes (rules in `docs/`, vectors, public API) are decided by the maintainer; please link the issue where it was agreed.
