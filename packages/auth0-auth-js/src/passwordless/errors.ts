import { extractHttpMetadata } from '../errors.js';
import type { OAuth2Error, TokenFailureDetails, TokenFailureReason } from '../errors.js';

/**
 * Interface to represent a Passwordless API error response (wire format).
 *
 * Optional HTTP metadata fields (`statusCode`, `headers`, `body`) may be supplied
 * so the thrown error can surface HTTP response context.
 *
 * @category Errors
 */
export interface PasswordlessApiErrorResponse {
  /** The error code returned by Auth0, for example `invalid_grant`. */
  error: string;
  /** A human-readable description of the error, as returned by Auth0. */
  error_description: string;
  /** An alternative error message, when the response carries one. */
  message?: string;
  /**
   * HTTP status code from the error response, when available.
   */
  statusCode?: number;
  /**
   * Response headers from the error response, when available. Native Fetch `Headers`.
   */
  headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  body?: string;
}

/**
 * Base class for Passwordless-related errors.
 *
 * Not exported: consumers branch on the concrete subclasses
 * ({@link PasswordlessStartError}, {@link PasswordlessVerifyError}) or on `err.code`.
 *
 * `cause` is typed as {@link OAuth2Error} so that a `403 mfa_required` token
 * response — carried on a {@link PasswordlessVerifyError} with `mfa_token` /
 * `mfa_requirements` — can be narrowed with `isMfaRequiredError`.
 */
abstract class PasswordlessError extends Error {
  /** The error response from Auth0 that caused this error, when there is one. */
  public cause?: OAuth2Error;
  /** A stable, machine-readable error code. */
  public code: string;
  /**
   * HTTP status code from the error response, when available.
   */
  public statusCode?: number;
  /**
   * Response headers from the error response, when available. Native Fetch `Headers`.
   */
  // TODO: add body?: string once async-at-throw-site pattern is resolved in a future minor.
  public headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  public body?: string;

  constructor(code: string, message: string, cause?: OAuth2Error) {
    super(message);

    // Restore the prototype chain so `instanceof` works when this class is
    // down-compiled to ES5 (Error breaks the chain under that target).
    Object.setPrototypeOf(this, new.target.prototype);

    this.code = code;
    // Only populate `cause` when the wire body carried real OAuth2 fields. A cause
    // constructed solely to ferry HTTP metadata (opaque / 204 responses) must NOT
    // set `cause`, so callers can still distinguish an OAuth-style error from an
    // opaque one. HTTP metadata is lifted separately below regardless.
    this.cause =
      cause && (cause.error || cause.error_description)
        ? {
            error: cause.error,
            error_description: cause.error_description,
            message: cause.message,
            mfa_token: cause.mfa_token,
            mfa_requirements: cause.mfa_requirements,
          }
        : undefined;

    // Additive, non-breaking: surface HTTP metadata from the cause when present.
    const meta = extractHttpMetadata(cause);
    this.statusCode = meta.statusCode;
    this.headers = meta.headers;
    this.body = meta.body;
  }
}

/**
 * Error thrown when initiating a passwordless flow via `/passwordless/start` fails
 * (e.g. bad connection, invalid email/phone, sms provider error, rate limited).
 *
 * @category Errors
 */
export class PasswordlessStartError extends PasswordlessError {
  /**
   * `'network'` when the request did not complete (connection failure, timeout, abort), so no
   * response came back. Absent for every other failure, including a phone number refused before
   * any request is sent. Branch on this instead of matching the message text.
   */
  public readonly reason?: 'network';

  constructor(message: string, cause?: OAuth2Error, reason?: 'network') {
    super('passwordless_start_error', message, cause);
    this.name = 'PasswordlessStartError';
    this.reason = reason;
  }
}

/**
 * Error thrown when exchanging a passwordless OTP code for a token fails
 * (e.g. invalid/expired code, too many requests).
 *
 * A `403 mfa_required` response is also surfaced as this error, carrying
 * `cause.error === 'mfa_required'` with the server's `mfa_token`. Narrow it with
 * `isMfaRequiredError` to drive the MFA challenge via `authClient.mfa`.
 *
 * @category Errors
 */
export class PasswordlessVerifyError extends PasswordlessError {
  constructor(message: string, cause?: OAuth2Error) {
    super('passwordless_verify_error', message, cause);
    this.name = 'PasswordlessVerifyError';
  }
}

/**
 * Error thrown when exchanging a database-connection OTP for tokens fails
 * (via `getTokenByPasswordlessDbConnection`): invalid/expired OTP, rate limiting,
 * a missing grant-request delegate, or a failed token exchange.
 *
 * This is distinct from {@link PasswordlessVerifyError} (the classic
 * email/SMS `verify()` flow) so callers can tell the two flows apart — mirroring
 * how the passkey SDK throws its own `PasskeyGetTokenError` for token exchange.
 *
 * A `403 mfa_required` response is surfaced as this error, carrying
 * `cause.error === 'mfa_required'` with the server's `mfa_token`. Narrow it with
 * `isMfaRequiredError` to drive the MFA challenge via `authClient.mfa`.
 *
 * @category Errors
 */
export class PasswordlessDbGetTokenError extends PasswordlessError {
  // No manual `cause` re-copy needed: the base PasswordlessError constructor
  // already preserves `mfa_token`/`mfa_requirements` (unlike the passkey base,
  // which drops them and forces PasskeyGetTokenError to re-copy). Do not "align"
  // this with PasskeyGetTokenError by adding a cause override — it would be redundant.
  /**
   * Why the exchange failed when the failure is not an error reply from Auth0: `discovery`,
   * `mtls_endpoint_aliases_missing`, `claim_mismatch` (see `claim`) or `network`. Absent otherwise.
   * Branch on this instead of matching the message text.
   */
  public readonly reason?: TokenFailureReason;

  /**
   * The ID token claim (`iss` or `aud`) that did not match, when `reason` is `claim_mismatch`.
   */
  public readonly claim?: string;

  constructor(message: string, cause?: OAuth2Error, details?: TokenFailureDetails) {
    super('passwordless_db_get_token_error', message, cause);
    this.name = 'PasswordlessDbGetTokenError';
    this.reason = details?.reason;
    this.claim = details?.claim;
  }
}

/**
 * Wire format for `/otp/challenge` error response with optional validation_errors.
 * @internal
 */
export interface ChallengeApiErrorResponse extends PasswordlessApiErrorResponse {
  validation_errors?: Array<{ field: string; message: string }>;
}

/**
 * Error thrown when an OTP challenge request fails.
 *
 * Extends the base PasswordlessError with HTTP status code and structured
 * field-level validation errors when present.
 *
 * Thrown by `challengeWithEmail` and `challengeWithPhoneNumber` on network
 * failures, server errors, or response validation failures.
 *
 * @category Errors
 */
export class PasswordlessChallengeError extends PasswordlessError {
  /**
   * HTTP status code of the failed response. Set to 0 for network errors.
   *
   * @remarks This field is `number` (never `undefined`) on `PasswordlessChallengeError`,
   * narrowing the `statusCode?: number` declared on the base `PasswordlessError`. The
   * narrowing is intentional: the constructor always receives a status and uses `0` as the
   * network-error sentinel, so callers can rely on this field being defined.
   */
  public override statusCode: number;

  /**
   * Field-level validation errors from the server, if present in the response.
   * Format: `[{ field: string, message: string }, ...]`
   */
  public validationErrors?: Array<{ field: string; message: string }>;

  /**
   * `'network'` when the request did not complete (connection failure, timeout, abort), so no
   * response came back. Absent for every other failure, including a phone number refused before
   * any request is sent (which also has `statusCode` 0). Branch on this, not on `statusCode`, to
   * tell the two apart.
   */
  public readonly reason?: 'network';

  /**
   * Constructs a PasswordlessChallengeError.
   *
   * @param message - Human-readable error description
   * @param statusCode - HTTP response status, or 0 for network errors
   * @param cause - Optional structured error from server (OAuth2Error)
   * @param validationErrors - Optional field-level validation errors
   * @param headers - Optional HTTP headers from the failed response
   * @param reason - `'network'` when the request did not complete
   */
  constructor(
    message: string,
    statusCode: number,
    cause?: OAuth2Error,
    validationErrors?: Array<{ field: string; message: string }>,
    headers?: Headers,
    reason?: 'network'
  ) {
    super('passwordless_challenge_error', message, cause);
    this.name = 'PasswordlessChallengeError';
    this.reason = reason;
    this.statusCode = statusCode;
    this.validationErrors = validationErrors;
    this.headers = headers ?? this.headers;
  }
}
