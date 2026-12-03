# login-billing: read this first

Purpose: zero risk of a customer's personal data leaking. 「持っていないものは漏れない」 For login and billing, no server keeps, passes or records anything about a customer. Check every change against it.

## What this repository is
The shared login and billing library of kitepon products. The form for every product is the local form (docs/local-form.md): every device signs in by itself with Apple or Google, the paid check is settled between the person's own devices by a QR over the same network (the same LAN), and a product that has a server keeps only keyholes there (docs/keyholes.md). The operator form and the self-hosted form were removed in 0.23.0; 0.22.x keeps them for products that have not moved.

## Before any change
- Read the diagrams first and change them in the same diff: docs/function-diagram.md, docs/data-flow.md, docs/state-diagram.md; the shared wires: docs/local-form.md, docs/keyholes.md, docs/team.md.
- Check the change against the purpose above: does any server keep, pass or record anything about a customer after it? If yes, it does not go in.
- Never log a token, a subject, an e-mail, a name, an address, a key or a signature. Errors carry codes only.
- Keep docs/architecture/modules/*/module.json true: every file belongs to one module, and every `uses` matches a `provides`.
- Tests and the contribution rules: CONTRIBUTING.md. Setup per flow: docs/integration.md.
