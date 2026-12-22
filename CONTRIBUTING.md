# Contributing

Thank you for helping. This library handles login and billing, so its first rule is strict: **no server may keep, pass or record anything about a customer.** Every change is checked against it.

## Bug reports and questions
Open an issue with the release tag, the part, the platform, what you expected and what happened (codes only: never paste a token, subject, e-mail, key or signature). For a vulnerability, use private reporting instead (see [SECURITY.md](SECURITY.md)).

## Pull requests
1. Open an issue first for anything that changes behavior, a wire, a public API or a platform. Changes to the specification (the rules in `docs/`, the vectors in `vectors/`, the public API) are decided by the maintainer; a pull request that only implements an agreed change merges faster.
2. **Diagrams first.** Read and change, in the same pull request, the diagrams the change touches: [docs/function-diagram.md](docs/function-diagram.md), [docs/data-flow.md](docs/data-flow.md), [docs/state-diagram.md](docs/state-diagram.md), and the shared wires [docs/local-form.md](docs/local-form.md), [docs/keyholes.md](docs/keyholes.md), [docs/team.md](docs/team.md). If no diagram needs to change, say in the pull request which existing contract the change stays within.
3. **The zero-PII check.** State in the pull request whether any server keeps, passes or records anything about a customer after the change. If yes, it does not go in. Never log a token, a subject, an e-mail, a name, an address, a key or a signature; errors carry codes only.
4. **Owners.** `docs/architecture/modules/*/module.json` maps every file to a module and its ports. Run `node <assign-owner>/who-owns.mjs --repo . --all --check` if you have the tool, or keep new files inside an existing module's `source` paths and keep each `uses` matched by a `provides`.
5. Keep it small: no new dependency for a few lines, no abstraction nobody asked for, no behavior change that is not in the issue.
6. Tests: a new rule or branch comes with its test. Shared facts live in `vectors/`; every part reads the same files.

## Running the tests
- **JS (server, web, pages):** `cd js && npm ci && npm test`; `npm run test:workerd` runs the keyholes handler under workerd.
- **Kotlin (core, Android):** `cd android && ./gradlew --no-daemon test` (JDK 21, Android SDK platform 36; the team e2e test needs Node and `cd js && npm run build`).
- **.NET Android:** `android/dotnet/build.sh` (dotnet 10 with the android workload): facade tests, the `.nupkg`, and a Release build of the sample with R8 warnings on.
- **Desktop .NET:** `desktop/build.sh`.
- **Standalone PC (`pc/`, Pattern 5; Windows):** `pwsh pc/build.ps1; pwsh pc/tests/run.ps1` (CI builds the zip `login-billing-pc-win64-X.Y.Z.zip`); the portable core also builds on Linux: `gcc -shared -fPIC -o libpc_core.so pc/src/lbpc_core.c && python pc/tests/core_vectors.py ./libpc_core.so`.
- **Swift:** `swift test` on a Mac (no signing). The real-Keychain test (`KeychainPassStoreTests`) skips there: it needs a signed test host and is run by hand.

The team model (Pattern 4) has a client in the web part, Swift and Kotlin/Android only; .NET (Android and desktop) covers Patterns 1 to 3, with no `TeamClient`.

CI runs the JS and Kotlin suites, the `pc/` build and, in the same Windows job, the desktop self-check (`dotnet run --project desktop/tests -warnaserror`) on every pull request. Say in the pull request which other parts you ran.

## Releases
Releases are cut by the maintainer: one tag per release, the artifacts and their SHA-256 in the release notes. Products pin a release by tag and checksum. Improvements are batched into one release rather than shipped piecemeal.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
