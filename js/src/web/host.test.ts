// Test support (not a test): a page's sessionStorage, location and address bar for the same-tab redirect (contract 1.67), and the provider's answer to it.
export function fakeHost(origin = "https://app.example.com", pathname = "/login") {
  const store = new Map<string, string>();
  const h = {
    store,
    assigned: [] as string[],
    replaced: [] as string[],
    t: 1_700_000_000_000,
    storage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => { store.set(k, v); }, removeItem: (k: string) => { store.delete(k); } },
    location: { origin, pathname, search: "", hash: "", assign: (u: string | URL) => { h.assigned.push(String(u)); } },
    replaceUrl: (url: string) => { h.replaced.push(url); h.location.hash = ""; const i = url.indexOf("?"); h.location.search = i < 0 ? "" : url.slice(i); },
    now: () => h.t,
  };
  return h;
}
export type FakeHost = ReturnType<typeof fakeHost>;

/** The query of the address the page last left for. */
export const asked = (h: FakeHost): URLSearchParams => new URL(h.assigned.at(-1)!).searchParams;

/** The provider sends the person back with this token (the fragment, the state the page asked with). */
export function giveToken(h: FakeHost, token: string, extra = ""): void {
  h.location.hash = "#id_token=" + token + "&state=" + asked(h).get("state") + extra;
}
