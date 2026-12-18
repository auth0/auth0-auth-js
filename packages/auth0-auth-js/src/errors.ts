/**
 * Factor types that can appear in an `mfa_required` error's `mfa_requirements` payload.
 *
 * @category MFA
 */
export type MfaRequiredFactorType =
  | 'otp'
  | 'oob'
  | 'email'
  | 'webauthn-roaming'
  | 'webauthn-platform'
  | 'push-notification'
  | 'phone';

/**
 * Describes which MFA factors the user must challenge or enroll.
 *
 * @category MFA
 */
export interface MfaRequirements {
  /** The factors the user can challenge, because they are already enrolled. */
  challenge?: Array<{ type: MfaRequiredFactorType }>;
  /** The factors the user can enroll. */
  enroll?: Array<{ type: MfaRequiredFactorType }>;
}

/**
 * Interface to represent an OAuth2 error.
 * When the error is `mfa_required`, `mfa_token` and `mfa_requirements` will be populated.
 *
 * HTTP metadata fields (`statusCode`, `headers`, `body`) are optional and, when present,
 * are surfaced on the thrown error instance for parity with `node-auth0`'s `AuthApiError`.
 *
 * @category Errors
 */
export interface OAuth2Error {
  /** The error code returned by Auth0, for example `invalid_grant`. */
  error: string;
  /** A human-readable description of the error, as returned by Auth0. */
  error_description: string;
  /** An alternative error message, when the response carries one. */
  message?: string;
  /** The token to pass to the `mfa` methods, set when the error is `mfa_required`. */
  mfa_token?: string;
  /** The factors the user must challenge or enroll, set when the error is `mfa_required`. */
  mfa_requirements?: MfaRequirements;
  /**
   * HTTP status code from the token endpoint response, when available.
   */
  statusCode?: number;
  /**
   * Response headers from the token endpoint response, when available. Native Fetch
   * `Headers` — read individual values with `.get('retry-after')` / `.get('x-request-id')`.
   */
  headers?: Headers;
  /**
   * Raw response body text, when available.
   */
  body?: string;
}

/**
 * Extracts optional HTTP metadata (`statusCode`, `headers`, `body`) from an error
 * `cause` via duck typing. Used by {@link ApiError} and the sub-client error bases
 * to surface HTTP response context on the thrown error instance.
 *
 * @internal
 */
export function extractHttpMetadata(cause: unknown): { statusCode?: number; headers?: Headers; body?: string } {
  if (typeof cause !== 'object' || cause === null) {
    return {};
  }
  const c = cause as { statusCode?: unknown; headers?: unknown; body?: unknown };
  return {
    statusCode: typeof c.statusCode === 'number' ? c.statusCode : undefined,
    headers: c.headers instanceof Headers ? c.headers : undefined,
    body: typeof c.body === 'string' ? c.body : undefined,
  };
}

/**
 * Normalizes an unknown error (typically thrown by `openid-client`) into an
 * {@link OAuth2Error}.
 *
 * On an `mfa_required` response, `openid-client` nests the server's `mfa_token`
 * and `mfa_requirements` under `error.cause`; this lifts them to the top level
 * so {@link isMfaRequiredError} can detect the error and callers can continue
 * with the MFA APIs.
 *
 * Also reads the HTTP `status` off the openid-client error and the response
 * `headers` off its `Response` (when present), storing them as optional
 * `statusCode` / `headers` fields.
 *
 * The structured error types (`WWWAuthenticateChallengeError`, `ResponseBodyError`) carry
 * `status` and `response` directly on the thrown value, so both are captured. An
 * `OperationProcessingError` (raised when a non-2xx response has no `WWW-Authenticate` header,
 * e.g. HTTP 429 or a gateway 5xx) carries neither on the thrown value. Its raw `Response` is in
 * `cause`, which this synchronous function does not read, so `statusCode` / `headers` are left unset
 * in that case. {@link toOAuth2ErrorAsync} recovers them (and the `{error, error_description}` body)
 * from that `Response`.
 *
 * Response headers are copied with `set-cookie` removed so a session cookie can never leak onto
 * a thrown error. (Filtering is inlined rather than importing `utils.filterSensitiveHeaders`,
 * because `utils.ts` imports from this module and importing back would create a cycle.)
 *
 * @internal
 */
export function toOAuth2Error(e: unknown): OAuth2Error {
  if (typeof e !== 'object' || e === null) {
    return { error: 'unknown_error', error_description: String(e) };
  }
  const err = e as {
    error?: string;
    error_description?: string;
    cause?: Record<string, unknown>;
    message?: string;
    status?: number;
    response?: unknown;
  };
  let headers: Headers | undefined;
  if (err.response instanceof Response) {
    try {
      headers = new Headers(err.response.headers);
      headers.delete('set-cookie');
    } catch {
      headers = undefined;
    }
  }
  const base: OAuth2Error = {
    error: err.error ?? '',
    error_description: err.error_description ?? '',
    message: err.message,
    statusCode: typeof err.status === 'number' ? err.status : undefined,
    headers,
  };
  if (err.error === 'mfa_required' && err.cause) {
    base.mfa_token = typeof err.cause.mfa_token === 'string' ? err.cause.mfa_token : undefined;
    const req = err.cause.mfa_requirements;
    if (typeof req === 'object' && req !== null) {
      base.mfa_requirements = req as OAuth2Error['mfa_requirements'];
    }
  }
  return base;
}

/**
 * What {@link toOAuth2ErrorAsync} recovers from an `invalid_grant` body when asked for `retryFields`.
 * @internal
 */
export interface RecoveredRetryFields {
  auth_session?: string;
  verification_required?: Array<'email' | 'phone'>;
}

/**
 * Reads the text of a response body, giving up (and returning `undefined`) when the body is longer than
 * `maxBytes`, takes longer than `timeoutMs`, is already used, or cannot be read. Cancels the stream when it
 * stops reading, so the connection is released.
 */
async function readBodyBounded(response: Response, maxBytes = 64 * 1024, timeoutMs = 1000): Promise<string | undefined> {
  if (!response.body || response.bodyUsed) {
    return undefined;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<undefined>((resolve) => {
    timer = setTimeout(resolve, timeoutMs, undefined);
  });

  try {
    for (;;) {
      const res = await Promise.race([reader.read(), timeout]);
      if (!res) {
        return undefined; // timed out
      }
      if (res.done) {
        return text + decoder.decode();
      }
      size += res.value.byteLength;
      if (size > maxBytes) {
        return undefined; // too large: treat as not JSON
      }
      text += decoder.decode(res.value, { stream: true });
    }
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
    reader.cancel().catch(() => {});
  }
}

/**
 * Like {@link toOAuth2Error}, but also recovers what a non-conforming error reply carries.
 *
 * When the token endpoint answers with a status that is not 4xx, or a 4xx whose content type is not
 * JSON, `oauth4webapi` rejects before it reads the body, and `openid-client` rewraps the failure as a
 * `ClientError` whose `cause` is the raw `Response`. {@link toOAuth2Error} then yields an empty
 * `error`. This reads `{ error, error_description }` from the body of that response, and the HTTP status
 * and headers from the response, so an Auth0 error such as `access_denied` (an Action that denies a
 * request) and a gateway 429 are not lost. For an `mfa_required` body it also lifts `mfa_token` and
 * `mfa_requirements`, as {@link toOAuth2Error} does for a reply it could read.
 *
 * With `retryFields`, an `invalid_grant` body also yields `auth_session` and `verification_required`, which the
 * passkey exchange needs to tell a wrong one-time code (retryable) from a terminal failure.
 *
 * The body is read at most up to 64 KiB, within about 1 second, and is consumed by the read (the response
 * is not usable afterwards). A body that is longer or slower than that is treated as not an error body.
 *
 * Only fills what {@link toOAuth2Error} left empty, so errors it already read are returned unchanged.
 * Never throws: a body that is missing, already consumed, not JSON or without a string `error` leaves
 * the result as {@link toOAuth2Error} returned it.
 *
 * @internal
 */
export async function toOAuth2ErrorAsync(
  e: unknown,
  options?: { retryFields?: boolean }
): Promise<OAuth2Error & RecoveredRetryFields> {
  const base: OAuth2Error & RecoveredRetryFields = toOAuth2Error(e);
  const response = typeof e === 'object' && e !== null ? (e as { cause?: unknown }).cause : undefined;
  if (!(response instanceof Response)) {
    return base;
  }

  if (base.statusCode === undefined) {
    base.statusCode = response.status;
  }
  if (base.headers === undefined) {
    try {
      const headers = new Headers(response.headers);
      headers.delete('set-cookie');
      base.headers = headers;
    } catch {
      // leave the headers unset
    }
  }

  if (base.error === '' && !response.bodyUsed) {
    try {
      const raw = await readBodyBounded(response);
      const parsed: unknown = raw === undefined ? undefined : JSON.parse(raw);
      if (typeof parsed === 'object' && parsed !== null) {
        const { error, error_description, mfa_token, mfa_requirements, auth_session, verification_required } =
          parsed as {
            error?: unknown;
            error_description?: unknown;
            mfa_token?: unknown;
            mfa_requirements?: unknown;
            auth_session?: unknown;
            verification_required?: unknown;
          };
        if (typeof error === 'string' && error !== '') {
          base.error = error;
          base.error_description = typeof error_description === 'string' ? error_description : '';
          // Same lift as `toOAuth2Error` does for an `mfa_required` reply it could read, so
          // `isMfaRequiredError` can narrow the error and the caller can continue with the MFA APIs.
          if (options?.retryFields && error === 'invalid_grant') {
            if (typeof auth_session === 'string') {
              base.auth_session = auth_session;
            }
            if (Array.isArray(verification_required)) {
              base.verification_required = verification_required.filter(
                (identifier): identifier is 'email' | 'phone' => identifier === 'email' || identifier === 'phone'
              );
            }
          }
          if (error === 'mfa_required') {
            base.mfa_token = typeof mfa_token === 'string' ? mfa_token : undefined;
            if (typeof mfa_requirements === 'object' && mfa_requirements !== null) {
              base.mfa_requirements = mfa_requirements as OAuth2Error['mfa_requirements'];
            }
          }
        }
      }
    } catch {
      // not JSON, or the body could not be read: keep the empty error
    }
  }

  return base;
}

/**
 * Why a token request failed before or around the HTTP exchange, when it is not an error reply from Auth0.
 *
 * - `discovery`: the OIDC discovery document could not be fetched or read.
 * - `mtls_endpoint_aliases_missing`: `useMtls` is set but the tenant advertises no `mtls_endpoint_aliases.token_endpoint`.
 * - `claim_mismatch`: the ID token's `iss` or `aud` is not the expected value (the claim is in `claim`).
 * - `network`: the request did not complete (connection failure, timeout, abort).
 *
 * @category Errors
 */
export type TokenFailureReason = 'discovery' | 'mtls_endpoint_aliases_missing' | 'claim_mismatch' | 'network';

/**
 * The classified reason of a token request failure, and the claim for `claim_mismatch`.
 *
 * @category Errors
 */
export interface TokenFailureDetails {
  /** The classified reason of the failure. */
  reason: TokenFailureReason;
  /** The name of the ID token claim that did not match, for `claim_mismatch` (for example `iss` or `aud`). */
  claim?: string;
}

const taggedTokenFailures = new WeakMap<object, TokenFailureReason>();

/**
 * Marks a thrown value with the reason it failed, without changing it. Used where the reason is known
 * from the place that failed (for example discovery) and cannot be read from the error itself.
 * @internal
 */
export function tagTokenFailure(e: unknown, reason: TokenFailureReason): void {
  if (typeof e === 'object' && e !== null) {
    taggedTokenFailures.set(e, reason);
  }
}

/**
 * Classifies a failure of a token request that is not an error reply from Auth0, so callers can tell
 * these apart without matching message text. Returns `undefined` when the failure is none of them.
 * @internal
 */
export function classifyTokenFailure(e: unknown): TokenFailureDetails | undefined {
  if (typeof e !== 'object' || e === null) {
    return undefined;
  }
  if (e instanceof NotSupportedError && e.code === NotSupportedErrorCode.MTLS_ENDPOINT_ALIASES_MISSING) {
    return { reason: 'mtls_endpoint_aliases_missing' };
  }
  const tagged = taggedTokenFailures.get(e);
  if (tagged) {
    return { reason: tagged };
  }
  const err = e as { code?: unknown; cause?: unknown };
  if (err.code === 'OAUTH_JWT_CLAIM_COMPARISON_FAILED') {
    // openid-client wraps the oauth4webapi error, which holds the claim name in its own `cause`.
    const inner = err.cause as { claim?: unknown; cause?: { claim?: unknown } } | undefined;
    const claim = inner?.cause?.claim ?? inner?.claim;
    return typeof claim === 'string' ? { reason: 'claim_mismatch', claim } : { reason: 'claim_mismatch' };
  }
  if (err.code === 'OAUTH_TIMEOUT' || err.code === 'OAUTH_ABORT') {
    return { reason: 'network' };
  }
  return undefined;
}

/**
 * Error codes used for {@link NotSupportedError}
 *
 * @category Errors
 */
export enum NotSupportedErrorCode {
  PAR_NOT_SUPPORTED = 'par_not_supported_error',
  MTLS_WITHOUT_CUSTOMFETCH_NOT_SUPPORT = 'mtls_without_custom_fetch_not_supported',
  RP_INITIATED_LOGOUT_NOT_SUPPORTED = 'rp_initiated_logout_not_supported_error',
  MTLS_ENDPOINT_ALIASES_MISSING = 'mtls_endpoint_aliases_missing',
}

/**
 * Error thrown when a feature is not supported.
 * For example, when trying to use Pushed Authorization Requests (PAR) but the Auth0 tenant was not configured to support it.
 *
 * @category Errors
 */
export class NotSupportedError extends Error {
  /** A stable, machine-readable error code. */
  public code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'NotSupportedError';
    this.code = code;
  }
}

/**
 * Base class for API errors, containing the error, error_description and message (if available).
 *
 * Optionally surfaces HTTP metadata (`statusCode`, `headers`, `body`) captured from the
 * error response, for parity with `node-auth0`'s `AuthApiError`. These are additive
 * optional fields — existing `catch` / `instanceof` handling is unaffected.
 */
abstract class ApiError extends Error {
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
 * Error thrown when trying to get an access token.
 *
 * @category Errors
 */
export class TokenByCodeError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_by_code_error', message, cause);
    this.name = 'TokenByCodeError';
  }
}

/**
 * Error thrown when trying to get an access token.
 *
 * @category Errors
 */
export class TokenByClientCredentialsError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_by_client_credentials_error', message, cause);
    this.name = 'TokenByClientCredentialsError';
  }
}

/**
 * Error thrown when trying to get an access token.
 *
 * @category Errors
 */
export class TokenByRefreshTokenError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_by_refresh_token_error', message, cause);
    this.name = 'TokenByRefreshTokenError';
  }
}

/**
 * Error thrown when trying to get an access token using Resource Owner Password Grant.
 *
 * @category Errors
 */
export class TokenByPasswordError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_by_password_error', message, cause);
    this.name = 'TokenByPasswordError';
  }
}

/**
 * Error thrown when trying to get an access token for a connection.
 *
 * @deprecated Since v1.2.0, using {@link AuthClient#getTokenForConnection} is deprecated and we recommend to use {@link AuthClient#exchangeToken}.
 * When doing so, use {@link TokenExchangeError} instead of {@link TokenForConnectionError}.
 * This error class remains for backward compatibility and is planned for removal in v2.0.
 *
 * @category Errors
 */
export class TokenForConnectionError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_for_connection_error', message, cause);
    // NOTE: The name is 'TokenForConnectionErrorCode' (not 'TokenForConnectionError')
    // for backward compatibility. Consumers may branch on err.name in their error handling.
    this.name = 'TokenForConnectionErrorCode';
  }
}

/**
 * Error thrown when a Token Exchange flow fails. This can occur due to misconfiguration,
 * an invalid subject_token, or if the exchange is denied by the server.
 *
 * @category Errors
 */
export class TokenExchangeError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_exchange_error', message, cause);
    this.name = 'TokenExchangeError';
  }
}

/**
 * Error thrown when revoking a token fails.
 *
 * @category Errors
 */
export class TokenRevocationError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('token_revocation_error', message, cause);
    this.name = 'TokenRevocationError';
  }
}

/**
 * Error thrown when retrieving user information from the /userinfo endpoint fails.
 *
 * @category Errors
 */
export class UserInfoError extends ApiError {
  constructor(message: string, cause?: OAuth2Error) {
    super('user_info_error', message, cause);
    this.name = 'UserInfoError';
  }
}

/**
 * Error thrown when verifying the logout token.
 *
 * @category Errors
 */
export class VerifyLogoutTokenError extends Error {
  /** The machine-readable error code, `'verify_logout_token_error'`. */
  public code: string = 'verify_logout_token_error';

  constructor(message: string) {
    super(message);
    this.name = 'VerifyLogoutTokenError';
  }
}

/**
 * Error thrown when trying to use Client-Initiated Backchannel Authentication.
 *
 * @category Errors
 */
export class BackchannelAuthenticationError extends ApiError {
  /** The machine-readable error code, `'backchannel_authentication_error'`. */
  public code: string = 'backchannel_authentication_error';

  constructor(cause?: OAuth2Error) {
    super(
      'backchannel_authentication_error',
      'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause
    );
    this.name = 'BackchannelAuthenticationError';
  }
}

/**
 * Error thrown when trying to build the authorization URL.
 *
 * @category Errors
 */
export class BuildAuthorizationUrlError extends ApiError {
  constructor(cause?: OAuth2Error) {
    super('build_authorization_url_error', 'There was an error when trying to build the authorization URL.', cause);
    this.name = 'BuildAuthorizationUrlError';
  }
}

/**
 * Error thrown when trying to build the Link User URL.
 *
 * @category Errors
 */
export class BuildLinkUserUrlError extends ApiError {
  constructor(cause?: OAuth2Error) {
    super('build_link_user_url_error', 'There was an error when trying to build the Link User URL.', cause);
    this.name = 'BuildLinkUserUrlError';
  }
}

/**
 * Error thrown when trying to build the Unlink User URL.
 *
 * @category Errors
 */
export class BuildUnlinkUserUrlError extends ApiError {
  constructor(cause?: OAuth2Error) {
    super('build_unlink_user_url_error', 'There was an error when trying to build the Unlink User URL.', cause);
    this.name = 'BuildUnlinkUserUrlError';
  }
}

/**
 * Narrows an error thrown by a token request method to one caused by an `mfa_required` response.
 *
 * When the Auth0 server requires multi-factor authentication, token request methods
 * (`getTokenByPassword`, `getTokenByRefreshToken`, `exchangeToken`, `passkey.getTokenByPasskey`,
 * `getTokenByPasswordlessEmail`, `getTokenByPasswordlessSms`) throw their usual error
 * (e.g. `TokenByPasswordError`, `PasswordlessVerifyError`) with `cause.error` set to `'mfa_required'`.
 * The `cause` will also contain:
 * - `mfa_token` — the token needed to proceed with enrollment or challenge MFA APIs
 * - `mfa_requirements` — (optional) describes which factors to challenge or enroll
 *
 * `mfa.verify()` can also answer with a chained `mfa_required` when the user must complete another
 * factor. It then throws an `MfaVerifyError` for which this guard is also `true`, and
 * `error.cause.mfa_token` is the token for the next step.
 *
 * This type guard checks whether an error was caused by an `mfa_required` response and
 * narrows the type so that `cause` and `cause.mfa_token` are guaranteed to be defined.
 *
 * @param error - The error caught from a token request method
 * @returns `true` if the error was caused by an `mfa_required` server response
 *
 * @example
 * ```typescript
 * import { AuthClient, isMfaRequiredError } from '@auth0/auth0-auth-js';
 *
 * try {
 *   await authClient.getTokenByPassword({ username, password });
 * } catch (error) {
 *   if (isMfaRequiredError(error)) {
 *     // error.cause.mfa_token is guaranteed to be defined here
 *     const challenge = await authClient.mfa.challengeAuthenticator({
 *       mfaToken: error.cause.mfa_token,
 *       challengeType: 'otp',
 *     });
 *   }
 * }
 * ```
 *
 * @category Errors
 */
export interface MfaRequiredError extends Error {
  /** The error code of the SDK error that wraps the `mfa_required` response. */
  code: string;
  /** The `mfa_required` response from Auth0, with the `mfa_token` to use for the MFA flow. */
  cause: OAuth2Error & { error: 'mfa_required'; mfa_token: string; mfa_requirements?: MfaRequirements };
}

/**
 * Returns `true` if the error was caused by an `mfa_required` response.
 *
 * @param error The value to check, usually an error caught from a token request.
 * @returns `true` when `error` is an `MfaRequiredError`. TypeScript then narrows it, so `error.cause.mfa_token` can be read.
 *
 * @category Utilities
 */
export function isMfaRequiredError(error: unknown): error is MfaRequiredError {
  return (
    error instanceof Error &&
    (error as { cause?: OAuth2Error }).cause?.error === 'mfa_required' &&
    typeof (error as { cause?: OAuth2Error }).cause?.mfa_token === 'string'
  );
}

/**
 * Error thrown when calling a method that is not supported in Enterprise Connect mode.
 * Enterprise Connect uses Auth0 as a pure SSO relay — no Auth0 session or refresh token
 * is created, so session-dependent operations are invalid.
 *
 * @category Errors
 */
export class EnterpriseConnectNotSupportedError extends Error {
  /** The machine-readable error code, `'enterprise_connect_not_supported'`. */
  public code: string = 'enterprise_connect_not_supported';

  constructor(methodName: string) {
    super(
      `"${methodName}" is not supported in Enterprise Connect mode. ` +
        'Auth0 acts as a pure SSO relay and does not manage a session or issue refresh tokens.'
    );
    this.name = 'EnterpriseConnectNotSupportedError';
  }
}

/**
 * Error thrown when `domain` cannot be used: a URL with a scheme other than
 * `https` (or `http` with `allowInsecureRequests`), a query, a fragment or credentials, or a value that
 * cannot be parsed as a host or URL.
 *
 * Thrown by the constructor, before any request is made.
 *
 * @category Errors
 */
export class DomainValidationError extends ApiError {
  constructor(message: string) {
    super('domain_validation_error', message);
    this.name = 'DomainValidationError';
  }
}

/**
 * Error thrown when Client Secret or Client Assertion Signing Key is missing.
 *
 * @category Errors
 */
export class MissingClientAuthError extends Error {
  /** The machine-readable error code, `'missing_client_auth_error'`. */
  public code: string = 'missing_client_auth_error';

  constructor() {
    super('The client secret or client assertion signing key must be provided.');
    this.name = 'MissingClientAuthError';
  }
}

/**
 * Error thrown when the organization claim (`org_id` or `org_name`) in the
 * returned ID token does not match the organization requested at login.
 *
 * This is a post-exchange claim-validation failure — the token request itself
 * succeeded. It therefore extends plain `Error` and does not carry an OAuth2
 * error cause.
 *
 * @category Errors
 */
export class OrganizationValidationError extends Error {
  /** The machine-readable error code, `'organization_validation_error'`. */
  public code: string = 'organization_validation_error';

  constructor(message: string) {
    super(message);
    this.name = 'OrganizationValidationError';
  }
}

/**
 * Error thrown when `fullResponse: true` was requested but the HTTP Response
 * was not captured by the capturing fetch wrapper. This indicates an internal
 * bug in the SDK's response-capture mechanism.
 *
 * @category Errors
 */
export class MissingCapturedResponseError extends Error {
  /** The machine-readable error code, `'missing_captured_response_error'`. */
  public code: string = 'missing_captured_response_error';

  constructor(message?: string) {
    super(
      message || 'fullResponse: true requested but no HTTP Response was captured. This is a bug in CapturingFetch.'
    );
    this.name = 'MissingCapturedResponseError';
  }
}

/**
 * Error thrown when the `scope` option of `getTokenByClientCredentials` is
 * present but blank (empty or whitespace only) or is a non-string value other
 * than `null`.
 *
 * Auth0 treats an empty `scope` like an omitted one and returns the client's
 * full grant for the audience, so a blank value is rejected up front instead of
 * silently widening the request. Omit the option to get the default grant.
 *
 * `null` and `undefined` are not errors: both are treated as omitted, so the token
 * request proceeds without a `scope` parameter and gets the default grant. This
 * error cannot be relied on to reject `null`.
 *
 * @category Errors
 */
export class InvalidScopeError extends Error {
  /** The machine-readable error code, `'invalid_scope_error'`. */
  public code: string = 'invalid_scope_error';

  constructor(message?: string) {
    super(
      message ||
        'The scope option must be a non-empty string of space-separated scopes. Omit it to request the default grant.'
    );
    this.name = 'InvalidScopeError';
  }
}
