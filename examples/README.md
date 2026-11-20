# Examples

- `server/server.mjs`: a Node server that mounts the wire paths under `/auth/v1` and protects `/api/me`. Billing is "off" and the keys are random per start. It listens on the port of `ORIGIN` (default http://localhost:8787).
- `web/index.html`: the browser side. It shows the QR, the short code and the check number, waits for the phone, then calls `/api/me` with the cookie pass.
- `device/approve.mjs`: plays the phone. It needs a phone pass, which the server prints when started with `DEMO_PHONE=1` (localhost only; the server then trusts a key it made itself, so no real Apple sign-in is needed). Real store devices use the apple or android part.

Run:
1. `cd js && npm ci && npm run build && cd ..`
2. `DEMO_PHONE=1 node examples/server/server.mjs` (note the printed "demo phone pass")
3. Open http://localhost:8787 and read the short code.
4. `PHONE_PASS=<printed pass> node examples/device/approve.mjs <short code>`. The page then shows "Logged in."
