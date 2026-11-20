// A scripted store device for the examples: approves a short code shown by examples/web.
// Usage: PHONE_PASS=<printed by the server with DEMO_PHONE=1> node examples/device/approve.mjs ABCD-EFGH [http://localhost:8787]
const [code, base = "http://localhost:8787"] = process.argv.slice(2);
const pass = process.env.PHONE_PASS;
if (!code || !pass) { console.error("usage: PHONE_PASS=... node examples/device/approve.mjs <short code> [server]"); process.exit(2); }
const post = async (path, body) => {
  const r = await fetch(base + "/auth/v1/" + path, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + pass }, body: JSON.stringify(body) });
  const json = await r.json();
  if (!r.ok) throw new Error(path + ": " + json.error);
  return json;
};
const seen = await post("handoff/approve", { shortCode: code });
console.log("Log in " + JSON.stringify(seen.deviceLabel) + "? Number " + seen.checkNumber + " (confirming)");
const done = await post("handoff/confirm", { slotId: seen.slotId });
console.log("issued pass id " + done.issuedPassId);
