// Makes vectors/team/cases.json (docs/team.md): every value is fixed except the ECDSA signatures (node signs with a random k), which are made once here and kept in the file; the checks verify them, never rebuild them.
// Usage: node vectors/team/make.mjs > vectors/team/cases.json
import { createCipheriv, createECDH, createHash, createPrivateKey, pbkdf2Sync, sign } from "node:crypto";

const b64u = (b) => Buffer.from(b).toString("base64url");
const sha = (...parts) => createHash("sha256").update(Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p, "utf8") : Buffer.from(p))))).digest();
const fill = (n, v) => Buffer.alloc(n, v);
const APP = "dev.example.app";
const TEAM = b64u(fill(16, 0x11));
const Q = b64u(fill(16, 0x22));
const SECRET = b64u(fill(16, 0x33));
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

const pubOf = (d) => { const e = createECDH("prime256v1"); e.setPrivateKey(d); return e.getPublicKey(); };
const priv = (d) => createPrivateKey({ key: Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), d]), format: "der", type: "pkcs8" });
const lowS = (b) => { const s = BigInt("0x" + b.subarray(32).toString("hex")); return s > N / 2n ? Buffer.concat([b.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]) : b; };
const sig = (d, text) => b64u(lowS(sign("sha256", Buffer.from(text), { key: priv(d), dsaEncoding: "ieee-p1363" })));
const gcm = (key, nonce, aad, plain) => { const c = createCipheriv("aes-256-gcm", key, nonce); c.setAAD(Buffer.from(aad, "utf8")); const ct = Buffer.concat([c.update(plain), c.final()]); return Buffer.concat([nonce, ct, c.getAuthTag()]); };

const ws = [[0x09, 0x0d], [0x20, 0x20], [0x85, 0x85], [0xa0, 0xa0], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000]];
const isWs = (c) => ws.some(([a, b]) => c >= a && c <= b);
const isCtl = (c) => c <= 0x1f || (c >= 0x7f && c <= 0x9f);
function norm(name) {
  const out = []; let space = false;
  for (const ch of name.normalize("NFKC")) {
    const c = ch.codePointAt(0);
    if (isWs(c)) { space = true; continue; }
    if (space && out.length) out.push(" ");
    space = false;
    out.push(ch);
  }
  const s = out.join("");
  for (const ch of s) if (isCtl(ch.codePointAt(0))) return null;
  const t = s.replace(/[A-Z]/g, (m) => m.toLowerCase());
  const n = [...t].length;
  return n >= 1 && n <= 32 ? t : null;
}
const nameHash = (norm_) => b64u(sha("lbt1/name|" + APP + "|" + TEAM + "|" + norm_));

const names = [["Alice", "alice"], ["  Alice   B  ", "alice b"], ["ＡＢＣ　１２３", "abc 123"], ["Ünï", "Ünï"], ["a\tb", "a b"], ["", null], ["   ", null], ["a\u0001b", null], ["x".repeat(32), "x".repeat(32)], ["x".repeat(33), null], ["日本語ＡＢ", "日本語ab"]]
  .map(([input, expected]) => { const n = norm(input); if (n !== expected) throw new Error("norm " + JSON.stringify(input) + " " + n); return { input, norm: n, nameHash: n === null ? null : nameHash(n) }; });

// password path
const v = b64u(fill(32, 0x44));
const pwd = "correct horse battery";
const pwNameHash = nameHash("alice");
const salt = "lbt1/pw|" + APP + "|" + TEAM + "|" + pwNameHash + "|" + v;
const M = pbkdf2Sync(Buffer.from(pwd.normalize("NFKC"), "utf8"), Buffer.from(salt, "utf8"), 600000, 32, "sha256");
const Kenc = sha("lbt1/enc|", M), Kauth = sha("lbt1/auth|", M);
const password = { password: pwd, v, salt, M: b64u(M), Kenc: b64u(Kenc), Kauth: b64u(Kauth), check: b64u(sha(Kauth)) };
// the same password in decomposed form gives the same bytes (NFKC)
const pwdNfd = "Cafe\u0301 pass";
const nfkc = { password: pwdNfd, salt, M: b64u(pbkdf2Sync(Buffer.from(pwdNfd.normalize("NFKC"), "utf8"), Buffer.from(salt, "utf8"), 600000, 32, "sha256")), nfkc: pwdNfd.normalize("NFKC") };

// provider path
const provider = { provider: "google", sub: "1234567890", v, check: b64u(sha("lbt1/id|" + APP + "|" + v + "|google:1234567890")), Kenc: b64u(sha("lbt1/k|" + APP + "|" + v + "|google:1234567890")) };

// R
const dR = fill(32, 0x51); dR[0] = 0x01; // a valid scalar, tests only
const Rpub = b64u(pubOf(dR));
const rblobNonce = fill(12, 0x61);
const rblob = b64u(gcm(Kenc, rblobNonce, "lbt1/r|" + APP + "|" + TEAM + "|" + Rpub, dR));
const R = { d: b64u(dR), pub: Rpub, rblobNonce: b64u(rblobNonce), rblobKey: b64u(Kenc), aad: "lbt1/r|" + APP + "|" + TEAM + "|" + Rpub, rblob };

// the add signed by R for a device key D (docs/keyholes.md add text)
const dD = fill(32, 0x52); dD[0] = 0x02;
const Dpub = b64u(pubOf(dD));
const issued = 1795000000000;
const addTextOf = (key, role, at, signer) => ["lbk1", "add", APP, key, role, String(at), signer].join("\n");
const addText = addTextOf(Dpub, "child", issued, Rpub);
const add = { key: Dpub, role: "child", issued, signer: Rpub, text: addText, s: sig(dR, addText) };

// until
const until = 1797000000000;
const untilText = ["lbk1", "until", APP, TEAM, String(until), String(issued), Dpub].join("\n");
const untilVec = { team: TEAM, until, issued, signer: Dpub, text: untilText, s: sig(dD, untilText), device: { d: b64u(dD) } };

// lbd1
const DK = fill(32, 0x71);
const dataNonce = fill(12, 0x72);
const dataAad = "lbt1/data|" + APP + "|" + TEAM + "|1|rec-1";
const nBytes = Buffer.from([0, 0, 0, 1]);
const lbd1 = { dk: b64u(DK), n: 1, context: "rec-1", aad: dataAad, nonce: b64u(dataNonce), plain: "hello team", record: b64u(Buffer.concat([Buffer.from("lbd1"), nBytes, gcm(DK, dataNonce, dataAad, Buffer.from("hello team"))])) };

// window blob
const master = fill(32, 0x81);
const winNonce = fill(12, 0x82);
const winAad = "lbt1/dk|" + APP + "|" + TEAM + "|1";
const winData = fill(32, 0x83);
const windowVec = { key: b64u(master), keyName: "k1", nonce: b64u(winNonce), aad: winAad, data: b64u(winData), blob: b64u(gcm(master, winNonce, winAad, winData)) };

// the team token (0.27.2, 12.5): which purchase pays which team; kept in the person's own store records
const slot = sha("lbt1/slot|" + APP + "|" + TEAM);
const uuidBytes = Buffer.from(slot.subarray(0, 16)); uuidBytes[6] = (uuidBytes[6] & 0x0f) | 0x50; uuidBytes[8] = (uuidBytes[8] & 0x3f) | 0x80;
const hex = uuidBytes.toString("hex");
const teamToken = { team: TEAM, hash: b64u(slot), appleAppAccountToken: [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-"), playObfuscatedProfileId: b64u(slot) };

// links
const L = "https://login-billing.kitepon.dev/join/" + APP + "#lbt1:";
const links = {
  lbt1: [
    { text: L + TEAM + "." + Q, ok: true, team: TEAM, q: Q },
    { text: "lbt1:" + TEAM + "." + Q, ok: true, team: TEAM, q: Q },
    { text: L + TEAM, ok: false }, { text: L + TEAM + "." + Q + ".x", ok: false }, { text: L + "AA." + Q, ok: false },
    { text: L + TEAM + "." + Q + "=", ok: false }, { text: "https://login-billing.kitepon.dev/join/" + APP + "#lbi1:" + TEAM + "." + Q, ok: false },
  ],
  lbi1: [
    { text: "https://app.example.com/join#lbi1:" + TEAM + "." + SECRET, ok: true, team: TEAM, secret: SECRET },
    { text: "#lbi1:" + TEAM + "." + SECRET, ok: true, team: TEAM, secret: SECRET },
    { text: "lbi1:" + TEAM + "." + SECRET, ok: true, team: TEAM, secret: SECRET },
    { text: "#lbi1:" + TEAM, ok: false }, { text: "#lbi1:" + TEAM + "." + SECRET + "." + SECRET, ok: false }, { text: "#lbt1:" + TEAM + "." + SECRET, ok: false },
    { text: "#lbi1:" + TEAM + "." + SECRET.slice(0, 21) + "B", ok: false },
  ],
  lbs1: [
    { text: "https://app.example.com/add#lbs1:" + TEAM + "." + SECRET, ok: true, team: TEAM, replacement: SECRET },
    { text: "https://login-billing.kitepon.dev/join/" + APP + "#lbs1:" + TEAM + "." + SECRET, ok: true, team: TEAM, replacement: SECRET },
    { text: "https://other.example.net/#lbs1:" + TEAM + "." + SECRET, ok: true, team: TEAM, replacement: SECRET },
    { text: "#lbs1:" + TEAM + "." + SECRET, ok: true, team: TEAM, replacement: SECRET },
    { text: "lbs1:" + TEAM + "." + SECRET, ok: true, team: TEAM, replacement: SECRET },
    { text: "#lbs1:" + TEAM, ok: false }, { text: "#lbs1:" + TEAM + "." + SECRET + "." + SECRET, ok: false }, { text: "#lbs1:AA." + SECRET, ok: false },
    { text: "#lbs1:" + TEAM + "." + SECRET + "=", ok: false }, { text: "#lbs1:" + TEAM + "." + SECRET.slice(0, 21) + "B", ok: false },
    { text: "#lbi1:" + TEAM + "." + SECRET, ok: false }, { text: "lbt1:" + TEAM + "." + SECRET, ok: false },
  ],
};

// token nonces
const tokenNonces = ["create", "join", "recover", "cancel", "rekey"].map((op) => ({ op, q: Q, D: Dpub, nonce: b64u(sha("lbt1|" + op + "|" + Q + "|" + Dpub)) }));

console.log(JSON.stringify({
  note: "docs/team.md. Every part: normalise each name, derive M/Kenc/Kauth and the provider keys, open and make the R blob (nonce given), rebuild the add and until texts byte for byte and verify s under the key, seal and open the lbd1 record and the window blob with the given nonces, parse every link as ok or refused, rebuild every token nonce. d is a private scalar (b64u, tests only). The ECDSA signatures are kept as made once; verify them, do not rebuild them.",
  appId: APP, team: TEAM, q: Q, iterations: 600000, names, password, nfkc, provider, R, add, until: untilVec, lbd1, window: windowVec, teamToken, links, tokenNonces,
}, null, 2));
