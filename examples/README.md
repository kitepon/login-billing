# Examples

- `server/server.mjs`: a Node server that mounts the wire paths under `/auth/v1` and protects `/api/me`. Billing is "off" and the keys are random per start.
- `web/index.html`: the browser side. It shows the QR, the short code and the check number, waits for the phone, then calls `/api/me` with the cookie pass.
- `device/approve.mjs`: a scripted store device. It signs in through the library (test keys) and approves a short code. Real store devices use the apple or android part.

Run: `cd js && npm ci && npm run build && cd .. && node examples/server/server.mjs`, then open http://localhost:8787.
