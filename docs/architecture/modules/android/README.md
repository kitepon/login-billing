# Android part

Canonical files: `module.json` (scope, provides, uses, source). Diagrams: [function](../../../function-diagram.md), [data flow](../../../data-flow.md), [state](../../../state-diagram.md); wires: [local form](../../../local-form.md), [keyholes](../../../keyholes.md), [team](../../../team.md).

Owner: Purika. Android glue over kotlin-core. Apple's web sign-in on Android (1.76): `AuthTabActivity.kt` registers Chrome's Auth Tab launcher from the library manifest and hands the result to core's `AuthTabOpener`; `androidAppleTokens` is the one source of `AndroidLocal` and `TeamProof.apple` (1.78).
