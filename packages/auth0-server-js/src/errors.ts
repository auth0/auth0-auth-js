/**
 * Codes carried on the `code` field of a `TokenExchangeError` raised by the Session
 * Transfer Token (STT) flow. These are specific to Custom Token Exchange Impersonation
 * via Session Transfer:
 *
 * - `actor_unavailable` — raised client-side when a Session Transfer Token is requested
 *   but no actor could be resolved. This happens before any network call when there is
 *   no explicit actor and no usable session ID token (no logged-in agent, a session for a
 *   different domain in resolver mode, or an expired ID token with no refresh token). It
 *   also happens after the refresh of an expired session ID token fails or returns no ID
 *   token; when that refresh fails at the token endpoint, `cause` carries the server's
 *   error and `statusCode` / `headers` are set, as with `getAccessToken`.
 * - `unexpected_issued_token_type` — raised client-side when the exchange succeeds but
 *   the response's `issued_token_type` is missing or is not the session transfer token
 *   type, so the token is not returned.
 * - `setactor_required` — the server rejected the exchange because the Action did not
 *   call `setActor` (an actor is mandatory for a Session Transfer Token).
 * - `session_transfer_disabled` — the server rejected the exchange because the tenant
 *   feature flag is off.
 *
 * Only `actor_unavailable` and `unexpected_issued_token_type` are raised by the SDK
 * itself. `setactor_required` and
 * `session_transfer_disabled` are surfaced from the raw server response via the
 * error's `cause.error` / `cause.error_description`; they are defined here as named
 * constants for documentation and for the day the platform returns a machine-readable
 * code.
 *
 * @category Errors
 */
export const TokenExchangeErrorCode = {
  ACTOR_UNAVAILABLE: 'actor_unavailable',
  SETACTOR_REQUIRED: 'setactor_required',
  SESSION_TRANSFER_DISABLED: 'session_transfer_disabled',
  UNEXPECTED_ISSUED_TOKEN_TYPE: 'unexpected_issued_token_type',
} as const;

/**
 * The union of the values of {@link TokenExchangeErrorCode}.
 *
 * @category Errors
 */
export type TokenExchangeErrorCode = (typeof TokenExchangeErrorCode)[keyof typeof TokenExchangeErrorCode];

/**
 * Error thrown when there is no transaction available.
 *
 * @category Errors
 */
export class MissingTransactionError extends Error {
  /** The machine-readable error code, `'missing_transaction_error'`. */
  public code: string = 'missing_transaction_error';

  constructor(message?: string) {
    super(message ?? 'The transaction is missing.');
    this.name = 'MissingTransactionError';
  }
}


/**
 * Error thrown when backchannel logout fails.
 *
 * @category Errors
 */
export class BackchannelLogoutError extends Error {
  /** The machine-readable error code, `'backchannel_logout_error'`. */
  public code: string = 'backchannel_logout_error';

  constructor(message: string) {
    super(message);
    this.name = 'BackchannelLogoutError';
  }
}

/**
 * Error thrown when starting the user-linking failed.
 *
 * @category Errors
 */
export class StartLinkUserError extends Error {
  /** The machine-readable error code, `'start_link_user_error'`. */
  public code: string = 'start_link_user_error';

  constructor(message: string) {
    super(message);
    this.name = 'StartLinkUserError';
  }
}

/**
 * Error thrown when a required argument is missing.
 *
 * @category Errors
 */
export class MissingRequiredArgumentError extends Error {
  /** The machine-readable error code, `'missing_required_argument_error'`. */
  public code: string = 'missing_required_argument_error';

  constructor(argument: string) {
    super(`The argument '${argument}' is required but was not provided.`);
    this.name = 'MissingRequiredArgumentError';
  }
}

/**
 * Error thrown when a session is missing.
 *
 * @category Errors
 */
export class MissingSessionError extends Error {
  /** The machine-readable error code, `'missing_session_error'`. */
  public code: string = 'missing_session_error';

  constructor(message: string) {
    super(message);
    this.name = 'MissingSessionError';
  }
}

/**
 * Error thrown when a configuration is invalid.
 *
 * @category Errors
 */
export class InvalidConfigurationError extends Error {
  /** The machine-readable error code, `'invalid_configuration_error'`. */
  public code: string = 'invalid_configuration_error';

  constructor(message: string) {
    super(message);
    this.name = 'InvalidConfigurationError';
  }
}

/**
 * Error thrown when the issuer validation fails.
 *
 * @category Errors
 */
export class IssuerValidationError extends Error {
  /** The machine-readable error code, `'issuer_validation_error'`. */
  public code: string = 'issuer_validation_error';

  constructor(message: string) {
    super(message);
    this.name = 'IssuerValidationError';
  }
}

/**
 * Error thrown when an anonymous session is required but none is stored for this visitor.
 *
 * Anonymous sessions are never created implicitly. Call
 * `serverClient.anonymous.createSession()` first, and use
 * `serverClient.anonymous.getSession()` to check whether a visitor already has one.
 *
 * @category Errors
 */
export class MissingAnonymousSessionError extends Error {
  /** The machine-readable error code, `'missing_anonymous_session_error'`. */
  public code: string = 'missing_anonymous_session_error';

  constructor(message?: string) {
    super(message ?? 'There is no anonymous session. Call `anonymous.createSession()` first.');
    this.name = 'MissingAnonymousSessionError';
  }
}

/**
 * Error thrown when the anonymous session has expired or was rejected by Auth0, so no new
 * anonymous access token can be minted for it.
 *
 * The stored anonymous session is deleted before this is thrown. Call
 * `serverClient.anonymous.createSession()` to start a new one. Any metadata attached to
 * the previous anonymous identity is gone: metadata is set once, at creation.
 *
 * Recovering from this is not free. `@auth0/auth0-auth-js` answers an expired session token
 * by creating a replacement anonymous identity rather than reporting the expiry, so by the
 * time this error is raised Auth0 has already minted an identity the SDK deliberately
 * discards (storing it would move the visitor onto an identity they never asked for, without
 * their metadata). The `createSession()` that recovers is therefore a second call to Auth0,
 * and under concurrency every in-flight request pays it. Handle this once, on a path the
 * visitor actually needs a token on, rather than in a retry loop.
 *
 * @category Errors
 */
export class AnonymousSessionExpiredError extends Error {
  /** The machine-readable error code, `'anonymous_session_expired'`. */
  public code: string = 'anonymous_session_expired';

  constructor(message?: string) {
    super(
      message ??
        'The anonymous session has expired or is no longer valid. Call `anonymous.createSession()` to start a new one.'
    );
    this.name = 'AnonymousSessionExpiredError';
  }
}

/**
 * Error thrown when the session has passed its upstream IdP-asserted
 * `session_expiry` ceiling (IPSIE SL1). The user must re-authenticate.
 *
 * @category Errors
 */
export class SessionExpiredError extends Error {
  /** The machine-readable error code, `'session_expired'`. */
  public code: string = 'session_expired';

  constructor(message?: string) {
    super(
      message ??
        'The session has expired because the upstream identity provider session ceiling was reached. The user needs to re-authenticate.'
    );
    this.name = 'SessionExpiredError';
  }
}
