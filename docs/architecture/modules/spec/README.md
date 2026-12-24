# Wire documents, vectors and repository rules

Canonical files: `module.json` (scope, provides, uses, source). Diagrams: [function](../../../function-diagram.md), [data flow](../../../data-flow.md), [state](../../../state-diagram.md); wires: [local form](../../../local-form.md), [keyholes](../../../keyholes.md), [team](../../../team.md).

Owner: Purika. Texts in 43 locales: `vectors/{words,return-page,locales}.json` are the source; `node vectors/words-gen.mjs` writes `Words.kt`, `Words.swift`, `Words.cs`; `vectors/words.test.mjs` (CI) refuses drift, missing or untranslated texts.
