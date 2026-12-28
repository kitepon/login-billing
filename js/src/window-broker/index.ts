// The master-key window over a unix socket (contract 1.64 section 12.7): the product's deploy layer connects it to the auth module that holds the master key.
// Node only (node:net); the server part stays WebCrypto-only and runs on workerd. One JSON line each way per call; the connection is made per call.
import { createConnection } from "node:net";
import { TeamError } from "../server/errors.js";
import type { KeyWindow } from "../server/window.js";

export interface BrokerOptions {
  /** The caller socket's path. */
  socket: string;
  /** The master key's name (the grant the deploy layer holds), which current() answers. */
  name: string;
  /** Milliseconds one call may take. Default 5000. */
  timeoutMs?: number;
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");

export function brokerWindow(o: BrokerOptions): KeyWindow {
  function call(op: "wrap" | "unwrap", name: string, data: Uint8Array, aad: string): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      const fail = (code: "window_denied" | "window_unavailable", errno?: string) => reject(new TeamError(code, undefined, errno));
      const sock = createConnection(o.socket);
      let buf = "", done = false;
      const end = (f: () => void) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); f(); };
      const timer = setTimeout(() => end(() => fail("window_unavailable", "ETIMEDOUT")), o.timeoutMs ?? 5000);
      sock.setEncoding("utf8");
      sock.on("connect", () => sock.write(JSON.stringify({ op, name, data: b64(data), aad }) + "\n"));
      sock.on("error", (e: Error & { code?: unknown }) => end(() => fail("window_unavailable", typeof e.code === "string" && /^[A-Z0-9_]{1,32}$/.test(e.code) ? e.code : undefined)));
      sock.on("close", () => end(() => fail("window_unavailable")));
      sock.on("data", (chunk: string) => {
        buf += chunk;
        const nl = buf.indexOf("\n");
        if (nl < 0) return;
        end(() => {
          try {
            const r = JSON.parse(buf.slice(0, nl)) as { outcome?: string; data?: string };
            if (r.outcome === "granted" && typeof r.data === "string") return resolve(new Uint8Array(Buffer.from(r.data, "base64")));
            fail(r.outcome === "denied" ? "window_denied" : "window_unavailable");
          } catch { fail("window_unavailable"); }
        });
      });
    });
  }
  return {
    current: () => o.name,
    wrap: (name, data, aad) => call("wrap", name, data, aad),
    unwrap: (name, blob, aad) => call("unwrap", name, blob, aad),
  };
}
