// The stateless guard (contract 1.21 section 9, R5): for the product's request path, which may be another process and another release
// than the home part. Given the set the part publishes and a request's headers: the session, none, or "cannot judge" for a set version
// it does not know (never "no"). No storage, no network, no state of its own. Bundled as its own ESM file.

export type PublishedSet = { v: number; hashes: Record<string, string> };
export type GuardAnswer = { sessionId: string } | { none: true } | { cannotJudge: true };

export async function guard(set: PublishedSet, headers: Record<string, string | undefined>): Promise<GuardAnswer> {
  if (!set || set.v !== 1 || typeof set.hashes !== "object" || set.hashes === null) return { cannotJudge: true };
  const auth = headers["authorization"] ?? headers["Authorization"];
  if (!auth || !/^bearer /i.test(auth)) return { none: true };
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(auth.slice(7).trim())));
  const th = Array.from(digest, (x) => x.toString(16).padStart(2, "0")).join("");
  const id = Object.hasOwn(set.hashes, th) ? set.hashes[th] : undefined;
  return id ? { sessionId: id } : { none: true };
}
