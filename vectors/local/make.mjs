// Makes vectors/local/cases.json for the local form (contract 1.35 section 10): every part checks every case.
// Run: node vectors/local/make.mjs  (needs openssl 3.4+ for the fixed certificate dates). The outputs are committed; a new run makes new keys.
import { execFileSync } from "node:child_process";
import { createHash, createSign, generateKeyPairSync, randomBytes, sign as edSign, createPrivateKey } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const here = new URL(".", import.meta.url).pathname;
const tmp = mkdtempSync(join(tmpdir(), "lbl-"));
const b64u = (b) => Buffer.from(b).toString("base64url");
const ossl = (...a) => execFileSync("openssl", a, { cwd: tmp, stdio: ["ignore", "pipe", "pipe"] });
const NOW = Date.parse("2026-11-23T00:00:00Z");
const DAY = 86_400_000;

// ---- a test chain shaped like Apple's: root, intermediate (OID 1.2.840.113635.100.6.2.1), leaf (OID 1.2.840.113635.100.6.11.1) ----
function ext(name, body) { writeFileSync(join(tmp, name), body); return name; }
ext("root.cnf", "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n");
ext("int.cnf", "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n1.2.840.113635.100.6.2.1=ASN1:NULL\n");
ext("int-nooid.cnf", "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n");
ext("leaf.cnf", "[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\n1.2.840.113635.100.6.11.1=ASN1:NULL\n");
ext("leaf-nooid.cnf", "[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\n");

function eckey(name) { ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", name + ".key"); return name; }
function selfSigned(name, cn) {
  eckey(name);
  ossl("req", "-x509", "-new", "-key", name + ".key", "-subj", "/CN=" + cn, "-not_before", "20200101000000Z", "-not_after", "20450101000000Z", "-extensions", "v3", "-config", ext(name + ".req.cnf", "[req]\ndistinguished_name=dn\n[dn]\n" + readFileSync(join(tmp, "root.cnf"), "utf8")), "-out", name + ".pem");
}
function issued(name, cn, ca, cnf, from, to) {
  eckey(name);
  ossl("req", "-new", "-key", name + ".key", "-subj", "/CN=" + cn, "-out", name + ".csr");
  ossl("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-set_serial", "0x" + randomBytes(8).toString("hex"), "-not_before", from, "-not_after", to, "-extfile", cnf, "-extensions", "v3", "-out", name + ".pem");
}
const der = (name) => b64u(ossl("x509", "-in", name + ".pem", "-outform", "DER")).replace(/-/g, "+").replace(/_/g, "/").padEnd(0); // x5c is standard base64
const x5c = (name) => Buffer.from(ossl("x509", "-in", name + ".pem", "-outform", "DER")).toString("base64");

selfSigned("root", "Test Root CA - not Apple");
selfSigned("other", "Another Root CA");
issued("int", "Test WWDR Intermediate", "root", "int.cnf", "20200101000000Z", "20400101000000Z");
issued("int-nooid", "Intermediate without OID", "root", "int-nooid.cnf", "20200101000000Z", "20400101000000Z");
issued("leaf", "Test StoreKit Signing", "int", "leaf.cnf", "20250101000000Z", "20270101000000Z");
issued("leaf-old", "Old StoreKit Signing", "int", "leaf.cnf", "20240101000000Z", "20250601000000Z");
issued("leaf-nooid", "Leaf without OID", "int", "leaf-nooid.cnf", "20250101000000Z", "20270101000000Z");
issued("leaf-under-nooid", "Leaf under an intermediate without OID", "int-nooid", "leaf.cnf", "20250101000000Z", "20270101000000Z");
issued("other-int", "Other Intermediate", "other", "int.cnf", "20200101000000Z", "20400101000000Z");
issued("other-leaf", "Other Signing", "other-int", "leaf.cnf", "20250101000000Z", "20270101000000Z");
void der;

const pem = (name) => readFileSync(join(tmp, name + ".pem"), "utf8");
const key = (name) => createPrivateKey(readFileSync(join(tmp, name + ".key")));

function jws(payload, { leaf = "leaf", chain = ["leaf", "int", "root"], alg = "ES256", tamper = false, signer } = {}) {
  const head = b64u(JSON.stringify({ alg, x5c: chain.map(x5c) }));
  const body = b64u(JSON.stringify(payload));
  const input = head + "." + body;
  const sig = alg === "none" ? "" : b64u(edSign("sha256", Buffer.from(input), { key: key(signer ?? leaf), dsaEncoding: "ieee-p1363" }));
  const token = input + "." + sig;
  if (!tamper) return token;
  const p = JSON.parse(Buffer.from(body, "base64url").toString());
  p.productId = p.productId + "x";
  return head + "." + b64u(JSON.stringify(p)) + "." + sig;
}
const tx = (o = {}) => ({
  transactionId: "2000000001", originalTransactionId: "2000000000", bundleId: "dev.example.app", productId: "monthly",
  purchaseDate: NOW - 5 * DAY, originalPurchaseDate: NOW - 35 * DAY, expiresDate: NOW + 25 * DAY, type: "Auto-Renewable Subscription",
  environment: "Production", signedDate: NOW - DAY, ...o,
});

const apple = {
  config: { bundleIds: ["dev.example.app"], products: ["monthly", "unlock"], sandbox: false },
  now: NOW,
  testRoot: pem("root"),
  cases: [
    { name: "a subscription, paid until its expiresDate", jws: jws(tx()), expect: { ok: true, productId: "monthly", until: NOW + 25 * DAY, original: "2000000000" } },
    { name: "a one-time purchase, paid with no end", jws: jws(tx({ productId: "unlock", type: "Non-Consumable", expiresDate: undefined })), expect: { ok: true, productId: "unlock", until: null, original: "2000000000" } },
    { name: "a leaf expired now but valid when the transaction was signed", jws: jws(tx({ signedDate: Date.parse("2025-03-01T00:00:00Z") }), { leaf: "leaf-old", chain: ["leaf-old", "int", "root"] }), expect: { ok: true, productId: "monthly", until: NOW + 25 * DAY, original: "2000000000" } },
    { name: "a changed byte in the payload", jws: jws(tx(), { tamper: true }), expect: { error: "proof_invalid" } },
    { name: "signed by another key than the leaf's", jws: jws(tx(), { signer: "other-leaf" }), expect: { error: "proof_invalid" } },
    { name: "a chain to another root", jws: jws(tx(), { leaf: "other-leaf", chain: ["other-leaf", "other-int", "other"] }), expect: { error: "proof_invalid" } },
    { name: "the intermediate is missing", jws: jws(tx(), { chain: ["leaf", "root"] }), expect: { error: "proof_invalid" } },
    { name: "a leaf without Apple's leaf OID", jws: jws(tx(), { leaf: "leaf-nooid", chain: ["leaf-nooid", "int", "root"] }), expect: { error: "proof_invalid" } },
    { name: "an intermediate without Apple's intermediate OID", jws: jws(tx(), { leaf: "leaf-under-nooid", chain: ["leaf-under-nooid", "int-nooid", "root"] }), expect: { error: "proof_invalid" } },
    { name: "a leaf not valid when the transaction was signed", jws: jws(tx({ signedDate: Date.parse("2024-06-01T00:00:00Z") })), expect: { error: "proof_invalid" } },
    { name: "the algorithm none", jws: jws(tx(), { alg: "none" }), expect: { error: "proof_invalid" } },
    { name: "the algorithm ES384 named in the header", jws: jws(tx(), { alg: "ES384" }), expect: { error: "proof_invalid" } },
    { name: "another app", jws: jws(tx({ bundleId: "dev.other.app" })), expect: { error: "not_this_app" } },
    { name: "a product the configuration does not name", jws: jws(tx({ productId: "yearly" })), expect: { error: "product_unknown" } },
    { name: "revoked", jws: jws(tx({ revocationDate: NOW - DAY })), expect: { error: "revoked" } },
    { name: "a period that has ended", jws: jws(tx({ expiresDate: NOW - 1 })), expect: { error: "ended" } },
    { name: "a sandbox transaction while sandbox is off", jws: jws(tx({ environment: "Sandbox" })), expect: { error: "sandbox_refused" } },
    { name: "not a JWS", jws: "not.a.jws", expect: { error: "proof_invalid" } },
  ],
  sandboxOn: { name: "a sandbox transaction while sandbox is on", jws: jws(tx({ environment: "Sandbox" })), expect: { ok: true, productId: "monthly", until: NOW + 25 * DAY, original: "2000000000" } },
};

// ---- Play: the original JSON and its signature, SHA1withRSA under the app's public key (as Google's former Security.java sample did) ----
const play = generateKeyPairSync("rsa", { modulusLength: 2048 });
const playOther = generateKeyPairSync("rsa", { modulusLength: 2048 });
const spki = play.publicKey.export({ type: "spki", format: "der" }).toString("base64");
const purchase = (o = {}) => JSON.stringify({ orderId: "GPA.3300-0000-0000-00000", packageName: "dev.example.app", productId: "monthly", purchaseTime: NOW - 5 * DAY, purchaseState: 0, purchaseToken: "tok-1", quantity: 1, autoRenewing: true, acknowledged: true, ...o });
const sigOf = (data, k = play.privateKey, h = "SHA1") => createSign(h).update(Buffer.from(data, "utf8")).sign(k).toString("base64");
const good = purchase();
const playCases = {
  config: { packageName: "dev.example.app", products: ["monthly", "unlock"], publicKey: spki },
  cases: [
    { name: "a subscription purchase", data: good, sig: sigOf(good), expect: { ok: true, productId: "monthly", token: "tok-1" } },
    { name: "a one-time purchase named in productIds", data: purchase({ productId: undefined, productIds: ["unlock"], autoRenewing: false }), sig: null, expect: { ok: true, productId: "unlock", token: "tok-1" } },
    { name: "a changed byte in the data", data: good.replace("monthly", "monthlx"), sig: sigOf(good), expect: { error: "proof_invalid" } },
    { name: "signed by another key", data: good, sig: sigOf(good, playOther.privateKey), expect: { error: "proof_invalid" } },
    { name: "SHA256withRSA, not the fixed algorithm", data: good, sig: sigOf(good, play.privateKey, "SHA256"), expect: { error: "proof_invalid" } },
    { name: "another app", data: purchase({ packageName: "dev.other.app" }), sig: null, expect: { error: "not_this_app" } },
    { name: "a product the configuration does not name", data: purchase({ productId: "yearly" }), sig: null, expect: { error: "product_unknown" } },
    { name: "not purchased (purchaseState 1)", data: purchase({ purchaseState: 1 }), sig: null, expect: { error: "not_paid" } },
    { name: "pending (purchaseState 4)", data: purchase({ purchaseState: 4 }), sig: null, expect: { error: "not_paid" } },
    { name: "a signature that is not base64", data: good, sig: "%%%", expect: { error: "proof_invalid" } },
  ],
};
for (const c of playCases.cases) if (c.sig === null) c.sig = sigOf(c.data);

// ---- identity tokens: RS256 under a test JWKS, for the request and for the phone's token in a Google reply ----
const idk = generateKeyPairSync("rsa", { modulusLength: 2048 });
const idOther = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...idk.publicKey.export({ format: "jwk" }), kid: "test-kid", alg: "RS256", use: "sig" };
const SERVER = "https://home.example:8443";
const REQ = b64u(Buffer.alloc(16, 7));
const nonceOf = (prefix, id, server) => b64u(createHash("sha256").update(prefix + "|" + id + "|" + server).digest());
const jwt = (claims, { k = idk.privateKey, kid = "test-kid", alg = "RS256", tamper = false } = {}) => {
  const input = b64u(JSON.stringify({ alg, kid, typ: "JWT" })) + "." + b64u(JSON.stringify(claims));
  const sig = alg === "none" ? "" : createSign("SHA256").update(input).sign(k).toString("base64url");
  if (!tamper) return input + "." + sig;
  return input.slice(0, -2) + (input.slice(-2) === "AA" ? "AB" : "AA") + "." + sig;
};
const claims = (o = {}) => ({ iss: "https://accounts.google.com", aud: "desktop-client.apps.googleusercontent.com", sub: "subject-A", iat: Math.floor(NOW / 1000) - 60, exp: Math.floor(NOW / 1000) + 3000, nonce: nonceOf("lbl1", REQ, SERVER), ...o });
const tokens = {
  jwks: { keys: [jwk] },
  config: { audiences: ["desktop-client.apps.googleusercontent.com", "android-web.apps.googleusercontent.com", "dev.example.app"], issuers: { google: ["https://accounts.google.com", "accounts.google.com"], apple: ["https://appleid.apple.com"] } },
  now: NOW,
  server: SERVER,
  requestId: REQ,
  nonceRule: "nonce = base64url(SHA-256(prefix + '|' + id + '|' + serverOrigin)); prefix lbl1 for a request's token, lbr1 for a phone's token in a Google reply (id = the request id or the pairing id). The two prefixes differ so a request's own token can never stand as a phone's token.",
  requestNonce: nonceOf("lbl1", REQ, SERVER),
  replyNonce: nonceOf("lbr1", REQ, SERVER),
  cases: [
    { name: "a request token", use: "request", provider: "google", token: jwt(claims()), expect: { ok: true, sub: "subject-A", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "an Apple request token", use: "request", provider: "apple", token: jwt(claims({ iss: "https://appleid.apple.com", aud: "dev.example.app", sub: "apple-subject" })), expect: { ok: true, sub: "apple-subject", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "a phone's token in a Google reply", use: "reply", provider: "google", token: jwt(claims({ aud: "android-web.apps.googleusercontent.com", nonce: nonceOf("lbr1", REQ, SERVER) })), expect: { ok: true, sub: "subject-A", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "a request's own token used as a phone's token", use: "reply", provider: "google", token: jwt(claims()), expect: { error: "other_server" } },
    { name: "a changed byte", use: "request", provider: "google", token: jwt(claims(), { tamper: true }), expect: { error: "request_invalid" } },
    { name: "signed by another key", use: "request", provider: "google", token: jwt(claims(), { k: idOther.privateKey }), expect: { error: "request_invalid" } },
    { name: "a key id the provider does not publish", use: "request", provider: "google", token: jwt(claims(), { kid: "unknown" }), expect: { error: "request_invalid" } },
    { name: "the algorithm none", use: "request", provider: "google", token: jwt(claims(), { alg: "none" }), expect: { error: "request_invalid" } },
    { name: "the algorithm HS256", use: "request", provider: "google", token: jwt(claims(), { alg: "HS256" }), expect: { error: "request_invalid" } },
    { name: "another issuer", use: "request", provider: "google", token: jwt(claims({ iss: "https://evil.example" })), expect: { error: "request_invalid" } },
    { name: "Google's issuer on an Apple request", use: "request", provider: "apple", token: jwt(claims()), expect: { error: "request_invalid" } },
    { name: "an audience the product does not configure", use: "request", provider: "google", token: jwt(claims({ aud: "someone-else.apps.googleusercontent.com" })), expect: { error: "request_invalid" } },
    { name: "expired", use: "request", provider: "google", token: jwt(claims({ exp: Math.floor(NOW / 1000) - 1 })), expect: { error: "request_expired" } },
    { name: "a request for another server", use: "request", provider: "google", token: jwt(claims({ nonce: nonceOf("lbl1", REQ, "https://other.example") })), expect: { error: "other_server" } },
    { name: "a token of another request", use: "request", provider: "google", token: jwt(claims({ nonce: nonceOf("lbl1", b64u(Buffer.alloc(16, 8)), SERVER) })), expect: { error: "other_server" } },
    { name: "no nonce", use: "request", provider: "google", token: jwt(claims({ nonce: undefined })), expect: { error: "other_server" } },
  ],
};

const out = { about: "contract 1.35 section 10; made by vectors/local/make.mjs; the test root stands in for Apple Root CA - G3 (apple-root-ca-g3.pem), which no test can sign under", apple, play: playCases, tokens };
writeFileSync(join(here, "cases.json"), JSON.stringify(out, null, 2) + "\n");
rmSync(tmp, { recursive: true, force: true });
console.log("vectors/local/cases.json:", apple.cases.length + 1, "apple,", playCases.cases.length, "play,", tokens.cases.length, "token cases");
