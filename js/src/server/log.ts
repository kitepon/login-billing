/**
 * The server part's only output (1.21, Mint's ruling on the web way's reasons): one line per failed web sign-in, so an operator finds in the
 * log what the device was told. The line is built only from fixed words: "login-billing websignin signin_failed <reason>", where reason is
 * provider_denied, exchange_failed:<OAuth error code>, token_invalid:<check> or internal. Never a code, a token, a subject, an address or K.
 */
export type LogLine = (line: string) => void;

export const REASONS = /^(provider_denied|internal|exchange_failed:[a-z_]{1,40}|token_invalid:(signature|issuer|audience|expiry|nonce))$/;

export function webFailureLine(reason: string): string {
  return "login-billing websignin signin_failed " + (REASONS.test(reason) ? reason : "internal");
}

export const defaultLog: LogLine = (line) => console.warn(line);
