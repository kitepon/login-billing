import { mkdir, readFile, rename, writeFile, chmod } from "node:fs/promises";
import { dirname } from "node:path";
import type { HomeState, HomeStore } from "./home.js";

/**
 * The durable document in one file for a Node home server: written to a temporary file and renamed into place (atomic), readable by the
 * server's own user only (0600 in a 0700 folder). A file that cannot be read or parsed throws: it is never read as "no state".
 */
export function fileHomeStore(path: string): HomeStore {
  return {
    async load() {
      let text: string;
      try { text = await readFile(path, "utf8"); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw e; }
      return JSON.parse(text) as HomeState;
    },
    async save(state) {
      await mkdir(dirname(path), { recursive: true, mode: 0o700 });
      const tmp = path + ".tmp";
      await writeFile(tmp, JSON.stringify(state), { mode: 0o600 });
      await chmod(tmp, 0o600);
      await rename(tmp, path);
    },
  };
}
