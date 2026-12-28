import type { KeyholeErrorCode } from "./keyholes.js";

const STATUS = {
  bad_request: 400, name_invalid: 400, password_too_short: 400,
  token_invalid: 401, key_invalid: 401, time_off: 401, key_replayed: 401, not_signed_in: 401,
  invite_invalid: 403, replacement_invalid: 403, ticket_invalid: 403, qr_expired: 403, team_not_paid: 403, secret_invalid: 403, recover_failed: 403, not_allowed: 403, not_member: 403,
  last_representative: 403, until_invalid: 403, until_signer: 403, team_entry: 403, add_invalid: 403, add_not_yours: 403, not_parent: 403, signer_not_parent: 403, consent_invalid: 403,
  not_found: 404,
  name_taken: 409, already_in_entry: 409, add_used: 409, already_claimed: 409,
  too_many_attempts: 429,
  internal: 500, window_denied: 500,
  window_unavailable: 503, token_unavailable: 503,
} as const;
export type TeamErrorCode = keyof typeof STATUS | KeyholeErrorCode;

/** The team routes' refusals: a code only; nothing of the input is echoed. */
export class TeamError extends Error {
  readonly code: TeamErrorCode;
  readonly status: number;
  /** Seconds, on too_many_attempts. */
  readonly retryAfter?: number;
  /** The OS error code (or "ETIMEDOUT") behind a window_unavailable from brokerWindow (12.7); in-process only, never in an HTTP answer. */
  readonly errno?: string;
  constructor(code: TeamErrorCode, retryAfter?: number, errno?: string) {
    super(code);
    this.name = "TeamError";
    this.code = code;
    this.status = (STATUS as Record<string, number>)[code] ?? 500;
    if (retryAfter !== undefined) this.retryAfter = retryAfter;
    if (errno !== undefined) this.errno = errno;
  }
}
export const refuse = (code: TeamErrorCode, retryAfter?: number): never => { throw new TeamError(code, retryAfter); };
