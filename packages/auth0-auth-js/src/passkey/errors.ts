import { extractHttpMetadata } from '../errors.js';
import type { MfaRequirements, TokenFailureDetails, TokenFailureReason } from '../errors.js';

/**
 * Interface to represent a Passkey API error response.
 *
 * Optional HTTP metadata fields (`statusCode`, `headers`, `body`) may be supplied
 * so the thrown error can surface HTTP response context.
 *
 * @category Errors
 */
export interface PasskeyApiErrorResponse {
  /** The OAuth 2.0 error code returned by Auth0, for example `invalid_grant`. */
  error: string;
  /** A human-readable description of the error. */
  error_description: string;
  /** An additional message returned by Auth0, when there is one. */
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
 * Passkey token exchange (`getTokenByPasskey`) error response.
 *
 * In addition to the common fields, an `mfa_required` response carries
 * `mfa_token` and `mfa_requirements` (mirroring `OAuth2Error`). Only the
 * token exchange can require MFA; the signup/login challenge requests cannot.
 * Use {@link isMfaRequiredError} to detect this case and continue with the MFA APIs.
 *
 * @category Errors
 */
export interface PasskeyGetTokenApiErrorResponse extends PasskeyApiErrorResponse {
  /** The MFA token to continue with the MFA APIs. Present on an `mfa_required` response. */
  mfa_token?: string;
  /** The factors the user must challenge or enroll. Present on an `mfa_required` response. */
  mfa_requirements?: MfaRequirements;
  /**
   * Identifiers that still require a valid OTP code. Present on retryable
   * `invalid_grant` (wrong code) responses. Absent on terminal failures.
   */
  verification_required?: Array<'email' | 'phone'>;
  /**
   * The auth session token. Present when the session is still alive and the
   * caller may retry the token exchange with corrected OTP codes. Absent when
   * the session is terminal (exhausted, expired, or unknown).
   */
  auth_session?: string;
}

/**
 * Base class for Passkey-related errors (extends `Error`, not `ApiError`).
 * Optionally surfaces HTTP metadata (`statusCode`, `headers`, `body`) from the error response.
 *
 * @category Errors
 */
export abstract class PasskeyError extends Error {
  /** The error response from Auth0 that caused this error, when there is one. */
  public cause?: PasskeyApiErrorResponse;
  /** A stable, machine-readable error code. */
  public code: string;
  /**
   * HTTP status code from the error response, when available.
   */
  public statusCode?: number;
  /**
   * Response headers from the error response, when available. Native Fetch `Headers`.
   */
  public headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  public body?: string;

  constructor(code: string, message: string, cause?: PasskeyApiErrorResponse) {
    super(message);

    this.code = code;
    this.cause = cause && {
      error: cause.error,
      error_description: cause.error_description,
      message: cause.message,
    };

    // Additive, non-breaking: surface HTTP metadata from the cause when present.
    const meta = extractHttpMetadata(cause);
    this.statusCode = meta.statusCode;
    this.headers = meta.headers;
    this.body = meta.body;
  }
}

/**
 * Error thrown when requesting a passkey register challenge fails.
 *
 * @category Errors
 */
export class PasskeyRegisterError extends PasskeyError {
  constructor(message: string, cause?: PasskeyApiErrorResponse) {
    super('passkey_register_error', message, cause);
    this.name = 'PasskeyRegisterError';
  }
}

/**
 * Error thrown when requesting a passkey login challenge fails.
 *
 * @category Errors
 */
export class PasskeyChallengeError extends PasskeyError {
  constructor(message: string, cause?: PasskeyApiErrorResponse) {
    super('passkey_challenge_error', message, cause);
    this.name = 'PasskeyChallengeError';
  }
}

/**
 * Error thrown when exchanging a passkey credential for tokens fails.
 *
 * Unlike the challenge errors, this carries `mfa_token` / `mfa_requirements` on
 * its `cause` when the server responds with `mfa_required`.
 *
 * When identifier verification is required, `isRetryable` indicates whether the
 * user entered a wrong OTP code. A retryable error means the caller should re-collect OTP
 * codes for the identifiers in `verificationRequired` and retry `getTokenByPasskey`
 * with the same credential and `authSession`. A non-retryable error is any other error,
 * so check the error (for example with `isMfaRequiredError`) before starting a new flow.
 *
 * @category Errors
 */
export class PasskeyGetTokenError extends PasskeyError {
  declare public cause?: PasskeyGetTokenApiErrorResponse;

  /**
   * `true` when Auth0 returned `invalid_grant` with an `auth_session`, meaning
   * the session is still alive and the user can retry with corrected OTP codes.
   * `false` for every other error, so check the error (for example with
   * `isMfaRequiredError`) before starting a new flow.
   *
   * Branch on this field — never on HTTP status code or `error_description` text,
   * which are intentionally identical on retryable and terminal `invalid_grant` paths.
   */
  public readonly isRetryable: boolean;

  /**
   * Identifiers that still require a valid OTP code. Only present when `isRetryable`
   * is `true` and the failure was due to a wrong OTP code.
   */
  public readonly verificationRequired?: Array<'email' | 'phone'>;

  /**
   * The auth session token to use when retrying. Only present when `isRetryable`
   * is `true`.
   */
  public readonly authSession?: string;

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

  constructor(message: string, cause?: PasskeyGetTokenApiErrorResponse, details?: TokenFailureDetails) {
    super('passkey_get_token_error', message, cause);
    this.name = 'PasskeyGetTokenError';
    this.reason = details?.reason;
    this.claim = details?.claim;

    // The base constructor intentionally drops `mfa_token` / `mfa_requirements`
    // (the challenge errors must not expose them). This error is the only one
    // that can carry them, so set the full cause here rather than relying on
    // the base's narrowed copy.
    this.cause = cause && {
      error: cause.error,
      error_description: cause.error_description,
      message: cause.message,
      mfa_token: cause.mfa_token,
      mfa_requirements: cause.mfa_requirements,
      verification_required: cause.verification_required,
      auth_session: cause.auth_session,
    };

    // A session is retryable only when Auth0 returns invalid_grant with an
    // auth_session, meaning the session is still alive and the user can retry
    // with corrected OTP codes.
    this.isRetryable =
      cause?.error === 'invalid_grant' && cause?.auth_session != null;
    this.verificationRequired = cause?.verification_required;
    this.authSession = cause?.auth_session;
  }
}
