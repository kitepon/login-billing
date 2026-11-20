// Test helpers: keys, signed id tokens, a fake store/JWKS server. Synthetic data only.
import { b64u, b64uJson, utf8 } from "../server/crypto.js";

export const SUB = "000999.secret-subject-value.0001";
export const EMAIL = "someone.private@example.com";
export const NAME = "Private Person Name";

const toPem = (der: ArrayBuffer, label: string) => "-----BEGIN " + label + "-----\n" + (btoa(String.fromCharCode(...new Uint8Array(der))).match(/.{1,64}/g) ?? []).join("\n") + "\n-----END " + label + "-----\n";

export async function rsaKeys() {
  const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const pem = toPem(await crypto.subtle.exportKey("pkcs8", pair.privateKey), "PRIVATE KEY");
  return { pair, jwk, pem };
}

export async function ecPem() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  return toPem(await crypto.subtle.exportKey("pkcs8", pair.privateKey), "PRIVATE KEY");
}

export async function idToken(key: CryptoKey, claims: Record<string, unknown>, kid = "kid1") {
  const input = b64uJson({ alg: "RS256", kid, typ: "JWT" }) + "." + b64uJson(claims);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, utf8(input) as BufferSource));
  return input + "." + b64u(sig);
}

/** A JWS as the App Store Server API returns it; the library trusts the TLS channel, so the signature is not checked. */
export const appleJws = (payload: Record<string, unknown>) => b64uJson({ alg: "ES256", x5c: [] }) + "." + b64uJson(payload) + ".c2ln";

export type Route = (url: URL, init: RequestInit | undefined) => Response | Promise<Response> | undefined;

export function fakeFetch(routes: Route[], calls: string[] = []) {
  const f = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    calls.push((init?.method ?? "GET") + " " + url.host + url.pathname);
    for (const r of routes) {
      const res = await r(url, init);
      if (res) return res;
    }
    return new Response("{}", { status: 404 });
  };
  return { fetch: f as typeof fetch, calls };
}

export const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
