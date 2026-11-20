/** Error codes of the wire contract (docs/wire-v1.md). The message is the code itself: no person data ever goes into an error. */
export const STATUS = {
  bad_request: 400,
  receipt_invalid: 400,
  signin_invalid: 401,
  signin_email_refused: 401,
  pass_invalid: 401,
  pass_expired: 401,
  pass_refused: 401,
  no_entitlement: 402,
  origin_refused: 403,
  receipt_other_account: 409,
  slot_gone: 410,
  rate_limited: 429,
  internal: 500,
} as const;

export type ErrorCode = keyof typeof STATUS;

export class LoginBillingError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode) {
    super(code);
    this.name = "LoginBillingError";
    this.code = code;
  }
}

export const fail = (code: ErrorCode): never => { throw new LoginBillingError(code); };
