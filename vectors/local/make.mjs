// Makes vectors/local/cases.json for the local form (contract 1.36 section 10, the direct path): every part checks every case.
// Run: node vectors/local/make.mjs  (needs openssl 3.4+ for the fixed certificate dates). The outputs are committed; a new run makes new keys.
import { execFileSync } from "node:child_process";
import { createCipheriv, createHash, createSign, generateKeyPairSync, randomBytes, sign as edSign, createPrivateKey } from "node:crypto";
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

// The REAL Apple chain (leaf "Prod ECC Mac App Store and iTunes Store Receipt Signing", WWDR G6 intermediate, Apple Root CA - G3), as Apple's own
// app-store-server-library-java ChainVerifierTest (MIT) carries it (REAL_APPLE_*), checked there at EFFECTIVE_DATE 1761962975000. No payload is signed
// by it here: it proves only that each part's DEFAULT roots (Roots unset) accept Apple's real chain.
const REAL_LEAF = "MIIEMTCCA7agAwIBAgIQR8KHzdn554Z/UoradNx9tzAKBggqhkjOPQQDAzB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMB4XDTI1MDkxOTE5NDQ1MVoXDTI3MTAxMzE3NDcyM1owgZIxQDA+BgNVBAMMN1Byb2QgRUNDIE1hYyBBcHAgU3RvcmUgYW5kIGlUdW5lcyBTdG9yZSBSZWNlaXB0IFNpZ25pbmcxLDAqBgNVBAsMI0FwcGxlIFdvcmxkd2lkZSBEZXZlbG9wZXIgUmVsYXRpb25zMRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNnVvhcv7iT+7Ex5tBMBgrQspHzIsXRi0Yxfek7lv8wEmj/bHiWtNwJqc2BoHzsQiEjP7KFIIKg4Y8y0/nynuAmjggIIMIICBDAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFD8vlCNR01DJmig97bB85c+lkGKZMHAGCCsGAQUFBwEBBGQwYjAtBggrBgEFBQcwAoYhaHR0cDovL2NlcnRzLmFwcGxlLmNvbS93d2RyZzYuZGVyMDEGCCsGAQUFBzABhiVodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLXd3ZHJnNjAyMIIBHgYDVR0gBIIBFTCCAREwggENBgoqhkiG92NkBQYBMIH+MIHDBggrBgEFBQcCAjCBtgyBs1JlbGlhbmNlIG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBjb25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZpY2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMDYGCCsGAQUFBwIBFipodHRwOi8vd3d3LmFwcGxlLmNvbS9jZXJ0aWZpY2F0ZWF1dGhvcml0eS8wHQYDVR0OBBYEFIFioG4wMMVA1ku9zJmGNPAVn3eqMA4GA1UdDwEB/wQEAwIHgDAQBgoqhkiG92NkBgsBBAIFADAKBggqhkjOPQQDAwNpADBmAjEA+qXnREC7hXIWVLsLxznjRpIzPf7VHz9V/CTm8+LJlrQepnmcPvGLNcX6XPnlcgLAAjEA5IjNZKgg5pQ79knF4IbTXdKv8vutIDMXDmjPVT3dGvFtsGRwXOywR2kZCdSrfeot";
const REAL_INTERMEDIATE = "MIIDFjCCApygAwIBAgIUIsGhRwp0c2nvU4YSycafPTjzbNcwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjEwMzE3MjAzNzEwWhcNMzYwMzE5MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEbsQKC94PrlWmZXnXgtxzdVJL8T0SGYngDRGpngn3N6PT8JMEb7FDi4bBmPhCnZ3/sq6PF/cGcKXWsL5vOteRhyJ45x3ASP7cOB+aao90fcpxSv/EZFbniAbNgZGhIhpIo4H6MIH3MBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAUu7DeoVgziJqkipnevr3rr9rLJKswRgYIKwYBBQUHAQEEOjA4MDYGCCsGAQUFBzABhipodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhZzMwNwYDVR0fBDAwLjAsoCqgKIYmaHR0cDovL2NybC5hcHBsZS5jb20vYXBwbGVyb290Y2FnMy5jcmwwHQYDVR0OBBYEFD8vlCNR01DJmig97bB85c+lkGKZMA4GA1UdDwEB/wQEAwIBBjAQBgoqhkiG92NkBgIBBAIFADAKBggqhkjOPQQDAwNoADBlAjBAXhSq5IyKogMCPtw490BaB677CaEGJXufQB/EqZGd6CSjiCtOnuMTbXVXmxxcxfkCMQDTSPxarZXvNrkxU3TkUMI33yzvFVVRT4wxWJC994OsdcZ4+RGNsYDyR5gmdr0nDGg=";
const g3 = Buffer.from(readFileSync(join(here, "apple-root-ca-g3.pem"), "utf8").replace(/-----[^-]+-----|\s/g, ""), "base64").toString("base64");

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
    { name: "an environment other than Production or Sandbox (Xcode)", jws: jws(tx({ environment: "Xcode" })), expect: { error: "proof_invalid" } },
    { name: "not a JWS", jws: "not.a.jws", expect: { error: "proof_invalid" } },
  ],
  realChain: {
    source: "apple/app-store-server-library-java src/test/java/com/apple/itunes/storekit/verification/ChainVerifierTest.java (MIT), REAL_APPLE_SIGNING_CERTIFICATE, REAL_APPLE_INTERMEDIATE, REAL_APPLE_ROOT",
    x5c: [REAL_LEAF, REAL_INTERMEDIATE, g3],
    at: 1761962975000,
    expect: { defaultRoots: "ok", beforeTheLeaf: { at: Date.parse("2025-01-01T00:00:00Z"), error: "proof_invalid" }, testRootOnly: "proof_invalid" },
  },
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
const REQ = b64u(Buffer.alloc(16, 7));
// 1.36: a nonce binds to the request id only (no server takes part); lbl2 for the wanting device's token, lbp2 for the phone's token.
const nonceOf = (prefix, id) => b64u(createHash("sha256").update(prefix + "|" + id).digest());
const jwt = (claims, { k = idk.privateKey, kid = "test-kid", alg = "RS256", tamper = false } = {}) => {
  const input = b64u(JSON.stringify({ alg, kid, typ: "JWT" })) + "." + b64u(JSON.stringify(claims));
  const sig = alg === "none" ? "" : createSign("SHA256").update(input).sign(k).toString("base64url");
  if (!tamper) return input + "." + sig;
  return input.slice(0, -2) + (input.slice(-2) === "AA" ? "AB" : "AA") + "." + sig;
};
const claims = (o = {}) => ({ iss: "https://accounts.google.com", aud: "desktop-client.apps.googleusercontent.com", sub: "subject-A", iat: Math.floor(NOW / 1000) - 60, exp: Math.floor(NOW / 1000) + 3000, nonce: nonceOf("lbl2", REQ), ...o });
const tokens = {
  jwks: { keys: [jwk] },
  config: { audiences: ["desktop-client.apps.googleusercontent.com", "android-web.apps.googleusercontent.com", "dev.example.app"], issuers: { google: ["https://accounts.google.com", "accounts.google.com"], apple: ["https://appleid.apple.com"] } },
  now: NOW,
  requestId: REQ,
  nonceRule: "nonce = base64url(SHA-256(prefix + '|' + request id)); prefix lbl2 for the wanting device's own token (Google), lbp2 for the phone's token in a reply (Google pt, Apple at). The prefixes differ so the wanting device's own token can never stand as the phone's.",
  requestNonce: nonceOf("lbl2", REQ),
  replyNonce: nonceOf("lbp2", REQ),
  cases: [
    { name: "a request token", use: "request", provider: "google", token: jwt(claims()), expect: { ok: true, sub: "subject-A", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "an Apple request token", use: "request", provider: "apple", token: jwt(claims({ iss: "https://appleid.apple.com", aud: "dev.example.app", sub: "apple-subject" })), expect: { ok: true, sub: "apple-subject", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "a phone's Google token in a reply", use: "reply", provider: "google", token: jwt(claims({ aud: "android-web.apps.googleusercontent.com", nonce: nonceOf("lbp2", REQ) })), expect: { ok: true, sub: "subject-A", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "the wanting device's own token used as a phone's token", use: "reply", provider: "google", token: jwt(claims()), expect: { error: "other_request" } },
    { name: "an iPhone's Apple token in a reply (a non-Apple wanting device)", use: "reply", provider: "apple", token: jwt(claims({ iss: "https://appleid.apple.com", aud: "dev.example.app", sub: "apple-subject", nonce: nonceOf("lbp2", REQ) })), expect: { ok: true, sub: "apple-subject", iat: Math.floor(NOW / 1000) - 60 } },
    { name: "a changed byte", use: "request", provider: "google", token: jwt(claims(), { tamper: true }), expect: { error: "request_invalid" } },
    { name: "signed by another key", use: "request", provider: "google", token: jwt(claims(), { k: idOther.privateKey }), expect: { error: "request_invalid" } },
    { name: "a key id the provider does not publish", use: "request", provider: "google", token: jwt(claims(), { kid: "unknown" }), expect: { error: "request_invalid" } },
    { name: "the algorithm none", use: "request", provider: "google", token: jwt(claims(), { alg: "none" }), expect: { error: "request_invalid" } },
    { name: "the algorithm HS256", use: "request", provider: "google", token: jwt(claims(), { alg: "HS256" }), expect: { error: "request_invalid" } },
    { name: "another issuer", use: "request", provider: "google", token: jwt(claims({ iss: "https://evil.example" })), expect: { error: "request_invalid" } },
    { name: "Google's issuer on an Apple request", use: "request", provider: "apple", token: jwt(claims()), expect: { error: "request_invalid" } },
    { name: "an audience the product does not configure", use: "request", provider: "google", token: jwt(claims({ aud: "someone-else.apps.googleusercontent.com" })), expect: { error: "request_invalid" } },
    { name: "expired", use: "request", provider: "google", token: jwt(claims({ exp: Math.floor(NOW / 1000) - 1 })), expect: { error: "request_expired" } },
    { name: "a token of another request", use: "request", provider: "google", token: jwt(claims({ nonce: nonceOf("lbl2", b64u(Buffer.alloc(16, 8))) })), expect: { error: "other_request" } },
    { name: "a 1.35 nonce (bound to a server)", use: "request", provider: "google", token: jwt(claims({ nonce: b64u(createHash("sha256").update("lbl1|" + REQ + "|https://home.example:8443").digest()) })), expect: { error: "other_request" } },
    { name: "no nonce", use: "request", provider: "google", token: jwt(claims({ nonce: undefined })), expect: { error: "other_request" } },
  ],
};

// ---- the sealed frames of the direct path: AES-128-GCM under the QR's one-time key; AAD "lbl2|<request id>|<direction>" ----
const KEY = Buffer.alloc(16, 3);
const seal = (plain, { key = KEY, id = REQ, dir = "reply", iv = randomBytes(12) } = {}) => {
  const c = createCipheriv("aes-128-gcm", key, iv);
  c.setAAD(Buffer.from("lbl2|" + id + "|" + dir));
  const body = Buffer.concat([iv, c.update(Buffer.from(plain)), c.final(), c.getAuthTag()]);
  const len = Buffer.alloc(4); len.writeUInt32BE(body.length);
  return Buffer.concat([len, body]).toString("base64");
};
const reply = JSON.stringify({ v: 1, id: REQ, s: "apple", jws: apple.cases[0].jws });
const goodFrame = seal(reply);
const changed = Buffer.from(goodFrame, "base64"); changed[20] ^= 1;
const tooLong = Buffer.alloc(4); tooLong.writeUInt32BE(16 * 1024 + 1);
const hello = JSON.stringify({ v: 1, t: tokens.cases[0].token });
const frames = {
  key: KEY.toString("base64url"),
  requestId: REQ,
  rule: "a frame = 4-byte big-endian length + (12-byte random nonce || ciphertext || 16-byte tag); AES-128-GCM under the QR's key; AAD = UTF-8 'lbl2|' + request id + '|' + direction (open and reply: phone to wanting device; hello and taken: wanting device to phone); a length over 16 KiB is refused before the body is read",
  cases: [
    { name: "a reply", dir: "reply", frame: goodFrame, expect: { ok: true, plain: reply } },
    { name: "a hello with a Google token", dir: "hello", frame: seal(hello, { dir: "hello" }), expect: { ok: true, plain: hello } },
    { name: "taken", dir: "taken", frame: seal(JSON.stringify({ v: 1, taken: true }), { dir: "taken" }), expect: { ok: true, plain: JSON.stringify({ v: 1, taken: true }) } },
    { name: "open (the phone's first frame)", dir: "open", frame: seal(JSON.stringify({ v: 1 }), { dir: "open" }), expect: { ok: true, plain: JSON.stringify({ v: 1 }) } },
    { name: "a reply opened as open (another direction)", dir: "open", frame: seal(reply), expect: { error: "sealed_invalid" } },
    { name: "sealed with another key", dir: "reply", frame: seal(reply, { key: Buffer.alloc(16, 4) }), expect: { error: "sealed_invalid" } },
    { name: "sealed for another request", dir: "reply", frame: seal(reply, { id: b64u(Buffer.alloc(16, 8)) }), expect: { error: "sealed_invalid" } },
    { name: "a hello opened as a reply (another direction)", dir: "reply", frame: seal(reply, { dir: "hello" }), expect: { error: "sealed_invalid" } },
    { name: "a changed byte", dir: "reply", frame: changed.toString("base64"), expect: { error: "sealed_invalid" } },
    { name: "shorter than a nonce and a tag", dir: "reply", frame: Buffer.concat([Buffer.from([0, 0, 0, 10]), Buffer.alloc(10)]).toString("base64"), expect: { error: "sealed_invalid" } },
    { name: "a length over 16 KiB", dir: "reply", frame: tooLong.toString("base64"), expect: { error: "frame_too_long" } },
  ],
};

// ---- the QR: lbq4: + base64url(JSON { v, id, k, a, p, h? }); the phone connects only to private addresses (1.36, rulings before the build, 5) ----
const JOIN = "https://login-billing.kitepon.dev/join/";
const qrOf = (o) => "lbq4:" + b64u(JSON.stringify({ v: 1, id: REQ, k: KEY.toString("base64url"), a: ["192.168.1.20"], p: 51234, ...o }));
const tokenHash = b64u(createHash("sha256").update(tokens.cases[0].token).digest());
const qr = {
  rule: "lbq4: + base64url(JSON { v: 1, id: request id (16 bytes), k: one-time key (16 bytes), a: 1 to 4 private addresses, p: port 1..65535, h?: base64url SHA-256 of the Google token sent in the hello }); private = IPv4 10/8, 172.16/12, 192.168/16 and IPv6 fc00::/7, nothing else",
  cases: [
    { name: "an Apple-style request (no token hash)", qr: qrOf({}), expect: { ok: true, id: REQ, addresses: ["192.168.1.20"], port: 51234, hash: null } },
    { name: "a Google request with the token's hash, two addresses", qr: qrOf({ a: ["10.0.0.5", "fd12:3456:789a::5"], h: tokenHash }), expect: { ok: true, id: REQ, addresses: ["10.0.0.5", "fd12:3456:789a::5"], port: 51234, hash: tokenHash } },
    { name: "172.31 is private", qr: qrOf({ a: ["172.31.255.1"] }), expect: { ok: true, id: REQ, addresses: ["172.31.255.1"], port: 51234, hash: null } },
    { name: "a public IPv4 address", qr: qrOf({ a: ["203.0.113.5"] }), expect: { error: "qr_invalid" } },
    { name: "172.32 is not private", qr: qrOf({ a: ["172.32.0.1"] }), expect: { error: "qr_invalid" } },
    { name: "a shared (CGNAT) address", qr: qrOf({ a: ["100.64.0.1"] }), expect: { error: "qr_invalid" } },
    { name: "a global IPv6 address", qr: qrOf({ a: ["2001:db8::5"] }), expect: { error: "qr_invalid" } },
    { name: "a link-local address", qr: qrOf({ a: ["169.254.1.1"] }), expect: { error: "qr_invalid" } },
    { name: "loopback", qr: qrOf({ a: ["127.0.0.1"] }), expect: { error: "qr_invalid" } },
    { name: "a host name, not an address", qr: qrOf({ a: ["pc.local"] }), expect: { error: "qr_invalid" } },
    { name: "one public among private addresses", qr: qrOf({ a: ["192.168.1.20", "8.8.8.8"] }), expect: { error: "qr_invalid" } },
    { name: "five addresses", qr: qrOf({ a: ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"] }), expect: { error: "qr_invalid" } },
    { name: "a key of 8 bytes", qr: qrOf({ k: b64u(Buffer.alloc(8, 1)) }), expect: { error: "qr_invalid" } },
    { name: "an id of 8 bytes", qr: qrOf({ id: b64u(Buffer.alloc(8, 1)) }), expect: { error: "qr_invalid" } },
    { name: "port 0", qr: qrOf({ p: 0 }), expect: { error: "qr_invalid" } },
    { name: "the 1.35 QR", qr: "lbq3:" + REQ + ".abc", expect: { error: "qr_invalid" } },
    // 1.49 (11.12): the QR is the library's link, the lbq4 text in its fragment; the bare text is still taken
    { name: "the join link", qr: JOIN + "dev.example.app#" + qrOf({}), expect: { ok: true, id: REQ, addresses: ["192.168.1.20"], port: 51234, hash: null } },
    { name: "the join link with a token hash", qr: JOIN + "dev.example.app#" + qrOf({ h: tokenHash }), expect: { ok: true, id: REQ, addresses: ["192.168.1.20"], port: 51234, hash: tokenHash } },
    { name: "a join link on another host", qr: "https://login-billing.example.com/join/dev.example.app#" + qrOf({}), expect: { error: "qr_invalid" } },
    { name: "a join link over http", qr: "http://login-billing.kitepon.dev/join/dev.example.app#" + qrOf({}), expect: { error: "qr_invalid" } },
    { name: "a join link with no fragment", qr: JOIN + "dev.example.app", expect: { error: "qr_invalid" } },
    { name: "a join link with a query", qr: JOIN + "dev.example.app?x=1#" + qrOf({}), expect: { error: "qr_invalid" } },
    { name: "a join link with no app id", qr: JOIN + "#" + qrOf({}), expect: { error: "qr_invalid" } },
    { name: "a join link with a deeper path", qr: JOIN + "dev.example.app/x#" + qrOf({}), expect: { error: "qr_invalid" } },
    { name: "a join link whose fragment is not lbq4", qr: JOIN + "dev.example.app#lbq3:" + REQ, expect: { error: "qr_invalid" } },
    { name: "a join link whose fragment carries a public address", qr: JOIN + "dev.example.app#" + qrOf({ a: ["8.8.8.8"] }), expect: { error: "qr_invalid" } },
  ],
};
// 1.49: how a part makes the link: JOIN + the app id (only [A-Za-z0-9._-], 1 to 128 characters; anything else gives the bare lbq4 text) + "#" + the lbq4 text
const link = { prefix: JOIN, appIdPattern: "^[A-Za-z0-9._-]{1,128}$", example: { appId: "dev.example.app", qr: JOIN + "dev.example.app#" + qrOf({}) } };

const out = { about: "contract 1.36 section 10; made by vectors/local/make.mjs; the test root stands in for Apple Root CA - G3 (apple-root-ca-g3.pem), which no test can sign under", apple, play: playCases, tokens, frames, qr, link };
writeFileSync(join(here, "cases.json"), JSON.stringify(out, null, 2) + "\n");
rmSync(tmp, { recursive: true, force: true });
console.log("vectors/local/cases.json:", apple.cases.length + 1, "apple,", playCases.cases.length, "play,", tokens.cases.length, "token,", frames.cases.length, "frame,", qr.cases.length, "qr cases");
