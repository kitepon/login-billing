# JS server part

Canonical files: `module.json` (scope, provides, uses, source). Diagrams: [function](../../../function-diagram.md), [data flow](../../../data-flow.md), [state](../../../state-diagram.md); wires: [keyholes](../../../keyholes.md), [team](../../../team.md).

Owner: Purika. One in-process queue per store object (`serializeKeyholes` in `keyholes.ts`) orders every write of keyholes and team records.
