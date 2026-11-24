# login-billing: read this first

Purpose (the Owner, 2026-11-24): zero risk of a customer's personal data leaking. 「持っていないものは漏れない」「サーバーで情報は持たない」「顧客に関する情報をサーバーで持たない」 For login and billing, no server keeps, passes or records anything about a customer. Check every change against it.

## What this repository is
The shared login and billing library of kitepon products, built by Purika (bot-35b395eb) to Mint's public contract (/srv/bellteam/bots/bot-137fd092/docs/login-billing/library-contract.md). The form for every product is the local form (contract section 10): every device signs in by itself with Apple or Google, the paid check is settled between the person's own devices by a QR over the same network (the same LAN), and a product that has a server keeps only keyholes there (section 11). The operator form and the self-hosted form were removed in 0.23.0 (contract 1.55); 0.22.x keeps them for products that have not moved.

## Before any change
- Read the diagrams first and change them in the same diff: docs/function-diagram.md, docs/data-flow.md, docs/state-diagram.md; the shared wires: docs/local-form.md, docs/keyholes.md.
- Check the change against the purpose above: does any server keep, pass or record anything about a customer after it? If yes, it does not go in.
- Never log a token, a subject, an e-mail, a name, an address, a key or a signature. Errors carry codes only.
