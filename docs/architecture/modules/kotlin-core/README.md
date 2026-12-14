# Kotlin JVM core

Canonical files: `module.json` (scope, provides, uses, source). Diagrams: [function](../../../function-diagram.md), [data flow](../../../data-flow.md), [state](../../../state-diagram.md); wires: [local form](../../../local-form.md), [keyholes](../../../keyholes.md), [team](../../../team.md).

Owner: Purika. No Android APIs. Apple's web sign-in (1.46, 1.76): `AppleWeb.kt` (`appleWebTokens`, `AuthTabOpener`, `AuthTabResult`) with the loopback return in `WebSignIn.kt`.
