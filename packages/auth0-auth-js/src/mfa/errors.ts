import { extractHttpMetadata, type MfaRequirements } from '../errors.js';

/**
 * Interface to represent an MFA API error response.
 *
 * Optional HTTP metadata fields (`statusCode`, `headers`, `body`) may be supplied
 * so the thrown error can surface HTTP response context.
 *
 * @category Errors
 */
export interface MfaApiErrorResponse {
  /** The error code returned by Auth0, for example `invalid_grant`. */
  error: string;
  /** A human-readable description of the error, as returned by Auth0. */
  error_description: string;
  /** An alternative error message, when the response carries one. */
  message?: string;
  /**
   * Present when the error is itself an `mfa_required` (a chained challenge): the
   * fresh ticket the caller uses to continue the MFA chain.
   *
   * This is a credential: treat it as a secret. It is printed by `console.error(err)` and
   * `JSON.stringify(err)`, so do not log the whole `cause`.
   */
  mfa_token?: string;
  /**
   * Present when the error is itself an `mfa_required` (a chained challenge): the
   * outstanding factors to challenge or enroll.
   */
  mfa_requirements?: MfaRequirements;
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
 * Base class for MFA-related errors (extends `Error`, not `ApiError`).
 * Optionally surfaces HTTP metadata (`statusCode`, `headers`, `body`) from the error response.
 */
abstract class MfaError extends Error {
  /** The error response from Auth0 that caused this error, when there is one. */
  public cause?: MfaApiErrorResponse;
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

  constructor(code: string, message: string, cause?: MfaApiErrorResponse) {
    super(message);

    this.code = code;
    this.cause = cause && {
      error: cause.error,
      error_description: cause.error_description,
      message: cause.message,
      mfa_token: cause.mfa_token,
      mfa_requirements: cause.mfa_requirements,
    };

    // Additive, non-breaking: surface HTTP metadata from the cause when present.
    const meta = extractHttpMetadata(cause);
    this.statusCode = meta.statusCode;
    this.headers = meta.headers;
    this.body = meta.body;
  }
}

/**
 * Error thrown when listing authenticators fails.
 *
 * @category Errors
 */
export class MfaListAuthenticatorsError extends MfaError {
  constructor(message: string, cause?: MfaApiErrorResponse) {
    super('mfa_list_authenticators_error', message, cause);
    this.name = 'MfaListAuthenticatorsError';
  }
}

/**
 * Error thrown when enrolling an authenticator fails.
 *
 * @category Errors
 */
export class MfaEnrollmentError extends MfaError {
  constructor(message: string, cause?: MfaApiErrorResponse) {
    super('mfa_enrollment_error', message, cause);
    this.name = 'MfaEnrollmentError';
  }
}

/**
 * Error thrown when deleting an authenticator fails.
 *
 * @category Errors
 */
export class MfaDeleteAuthenticatorError extends MfaError {
  constructor(message: string, cause?: MfaApiErrorResponse) {
    super('mfa_delete_authenticator_error', message, cause);
    this.name = 'MfaDeleteAuthenticatorError';
  }
}

/**
 * Error thrown when initiating an MFA challenge fails.
 *
 * @category Errors
 */
export class MfaChallengeError extends MfaError {
  constructor(message: string, cause?: MfaApiErrorResponse) {
    super('mfa_challenge_error', message, cause);
    this.name = 'MfaChallengeError';
  }
}

/**
 * Error thrown when MFA verification fails (e.g., invalid OTP, invalid MFA token).
 *
 * @category Errors
 */
export class MfaVerifyError extends MfaError {
  constructor(message: string, cause?: MfaApiErrorResponse) {
    super('mfa_verify_error', message, cause);
    this.name = 'MfaVerifyError';
  }
}
