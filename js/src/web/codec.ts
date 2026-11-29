export { b64u, fromB64u, randomBytes, sha256, utf8 } from "../crypto.js";

/** The codes of this part; a server's own code (docs/keyholes.md) is passed through as it came. */
export class BrowserError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.name = "BrowserError";
    this.code = code;
  }
}
