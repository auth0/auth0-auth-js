import type { OAuth2Error } from '../errors.js';

/**
 * What an {@link EmbeddedAuthorizeError} is built from.
 *
 * @category Errors
 */
export interface EmbeddedAuthorizeErrorDetails {
  /**
   * The server's `error` value (for example `access_denied` or `invalid_request`), or one of
   * `network_error`, `feature_disabled`, `server_error`, `invalid_response`, `unknown_error` when
   * the SDK has to name the failure itself.
   */
  error: string;
  /**
   * The server's `error_description`, for example `too_many_wrong_otp_attempts`. For a
   * `network_error` it is a short code such as `ENOTFOUND` or `ERR_INVALID_URL`, when the runtime
   * gives one.
   */
  reason?: string;
  /** HTTP status code, when a response was received. */
  statusCode?: number;
  /** Response headers, when a response was received. `Set-Cookie` is removed. */
  headers?: Headers;
  /** `custom_error_code` from a post-login or pre-user-registration Action that denied the flow. */
  customErrorCode?: string;
  /** `custom_error_message` from a post-login or pre-user-registration Action that denied the flow. */
  customErrorMessage?: string;
  /** Whether trying the same call again later can succeed. */
  isRetryable: boolean;
}

/**
 * Error thrown when a call to `POST /e/authorize` fails.
 *
 * Auth0 answers a step that needs more input with a normal `next` result, not an error. This
 * error means the flow cannot continue as it is. Read `error`, `reason` and `isRetryable`:
 *
 * - `isRetryable` is `true` for server errors (5xx), a tenant-wide rate limit (a 429 that is not
 *   `too_many_requests`; wait for `Retry-After`) and network failures. Show the same screen again
 *   with a message and let the user retry.
 * - `isRetryable` is `false` for everything else, for example `access_denied` (the user is
 *   blocked), `too_many_requests` (attack protection blocked this user or IP, so calling again
 *   does not help), `invalid_request` (the call was wrong) or `invalid_grant` (the session expired
 *   or was already used). Start again, or fall back to a redirect login.
 *
 * `isRetryable` is about the failure, not a promise that the same request is safe to send again.
 * Auth0 accepts each `auth_session` once, so after a network error whose request may have
 * arrived (a response that was cut off), the next call can fail with `invalid_grant`. Then start
 * again.
 *
 * The message, `cause` and every other field never contain the `auth_session`, a password, a
 * code or the client secret. `error`, `reason` and the custom fields hold what the server sent,
 * so show them as text and do not build markup, queries or log lines from them. The message has
 * control characters removed and its length capped.
 *
 * It extends `Error`, not the package's internal API error base, in the same way as
 * `PasskeyError`.
 *
 * @category Errors
 */
export class EmbeddedAuthorizeError extends Error {
  public code = 'embedded_authorize_error';
  /**
   * The server's `error` value, or `network_error`, `feature_disabled`, `server_error`,
   * `invalid_response` or `unknown_error` when the SDK names the failure itself.
   * `feature_disabled` is a 404: the tenant does not have Embedded Authorize turned on.
   */
  public error: string;
  /**
   * The server's `error_description`. A machine-readable value such as
   * `too_many_wrong_otp_attempts`, `challenge_expired` or `no_eligible_factors`. The server adds
   * values over time and some are free text, so do not treat the list as closed. For a
   * `network_error` it is a short code such as `ENOTFOUND` or `ERR_INVALID_URL`, when the
   * runtime gives one.
   */
  public reason?: string;
  /** HTTP status code, when a response was received. */
  public statusCode?: number;
  /**
   * Response headers, when a response was received. Native Fetch `Headers`. `Set-Cookie` is
   * removed. Read `Retry-After` from here on a rate limit.
   */
  public headers?: Headers;
  /** `custom_error_code` set by a post-login or pre-user-registration Action that denied the flow. */
  public customErrorCode?: string;
  /** `custom_error_message` set by a post-login or pre-user-registration Action that denied the flow. */
  public customErrorMessage?: string;
  /**
   * `true` when the same call can succeed later: a server error (5xx), a tenant-wide rate limit
   * (429 other than `too_many_requests`) or a network failure. `false` otherwise, including for
   * `too_many_requests` and for an invalid `domain`.
   */
  public isRetryable: boolean;
  public cause?: OAuth2Error;

  constructor(message: string, details: EmbeddedAuthorizeErrorDetails) {
    super(message);
    this.name = 'EmbeddedAuthorizeError';
    this.error = details.error;
    this.reason = details.reason;
    this.statusCode = details.statusCode;
    this.headers = details.headers;
    this.customErrorCode = details.customErrorCode;
    this.customErrorMessage = details.customErrorMessage;
    this.isRetryable = details.isRetryable;
    // A snapshot of the two server fields only. The raw response body is deliberately not kept,
    // so a field the server may add later cannot leak through the error.
    this.cause = { error: details.error, error_description: details.reason ?? '' };
  }
}
