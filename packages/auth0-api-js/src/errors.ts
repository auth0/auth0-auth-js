import { TokenExchangeError } from '@auth0/auth0-auth-js';
/**
 * Error thrown when a required argument is missing.
 * @category Errors
 */
export class MissingRequiredArgumentError extends Error {
  public code: string = 'missing_required_argument_error';

  constructor(argument: string) {
    super(`The argument '${argument}' is required but was not provided.`);
    this.name = 'MissingRequiredArgumentError';
  }
}

/**
 * Error thrown when the SDK is misconfigured at instantiation time.
 * @category Errors
 */
export class InvalidConfigurationError extends Error {
  public code: string = 'invalid_configuration_error';
  constructor(message: string) {
    super(message);
    this.name = 'InvalidConfigurationError';
  }
}

/**
 * Base authentication error shape used across the SDK.
 * @category Errors
 */
export class AuthError extends Error {
  public code: string;
  public statusCode?: number;
  public headers?: Record<string, string | string[]>;
  public declare cause?: AuthErrorCause;

  constructor(message: string, code: string, statusCode?: number, headers?: Record<string, string | string[]>) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
    this.statusCode = statusCode;
    this.headers = headers;
  }
}

/** @category Errors */
export type AuthErrorCause = {
  code: string;
};

/**
 * Error thrown when the transaction is missing.
 * @category Errors
 */
export class MissingTransactionError extends AuthError {
  constructor(message?: string) {
    super(message ?? 'The transaction is missing.', 'missing_transaction_error');
  }
}

/**
 * Error thrown when verifying the access token.
 * @category Errors
 */
export class VerifyAccessTokenError extends AuthError {
  constructor(message: string, headers?: Record<string, string | string[]>) {
    super(message, 'verify_access_token_error', 401, headers);
  }
}

/**
 * Error thrown when the authorization server's discovery document or JWKS
 * cannot be reached while verifying an access token: a network error, a
 * timeout, or an HTTP 5xx or 429 response. Anything thrown by a configured
 * `customFetch` also counts as an outage. `code` is `auth_server_unavailable`
 * and `statusCode` is 503.
 *
 * The token was not judged. Respond with 503 and retry later instead of telling
 * the client its token is invalid. The error extends {@link VerifyAccessTokenError}
 * so existing `instanceof` checks still match it; check for this class first
 * when you need to tell an outage from a rejected token. It carries empty
 * `headers`, so no `WWW-Authenticate` challenge and no `Retry-After` header, because an outage
 * is not a credential problem and the library has no safe retry interval.
 *
 * @category Errors
 */
export class AuthServerUnavailableError extends VerifyAccessTokenError {
  constructor(message?: string) {
    super(message ?? 'The authorization server is unavailable.');
    this.name = 'AuthServerUnavailableError';
    this.code = 'auth_server_unavailable';
    this.statusCode = 503;
    this.headers = {};
  }
}

/**
 * Error thrown when `organizationPolicy` is 'required' but the verified access
 * token carries no `org_id` claim. `code` is `missing_organization`.
 *
 * The `WWW-Authenticate` challenge on this error reports `error="invalid_token"`,
 * because RFC 6750 section 3.1 defines no organization-specific value for that
 * parameter. `code` is an SDK-level discriminator for application logic and is
 * never written to the challenge; branch on the class or on `code`, and pass
 * `headers` through to the response untouched.
 */
export class MissingOrganizationError extends VerifyAccessTokenError {
  constructor(message?: string, headers?: Record<string, string | string[]>) {
    super(message ?? 'The access token does not contain an organization (org_id) claim.', headers);
    this.name = 'MissingOrganizationError';
    this.code = 'missing_organization';
  }
}

/**
 * Error thrown when `organizationPolicy` is 'required' with an `organizationId`
 * allowlist and the verified `org_id` claim is not in that allowlist. `code` is
 * `organization_not_allowed`.
 *
 * As with {@link MissingOrganizationError}, the `WWW-Authenticate` challenge
 * reports `error="invalid_token"` per RFC 6750 section 3.1, and the message
 * deliberately omits the rejected organization id.
 */
export class OrganizationNotAllowedError extends VerifyAccessTokenError {
  constructor(message?: string, headers?: Record<string, string | string[]>) {
    super(message ?? 'The organization (org_id) claim in the access token is not allowed.', headers);
    this.name = 'OrganizationNotAllowedError';
    this.code = 'organization_not_allowed';
  }
}

/**
 * Error thrown when a `dpopKeyPair` was supplied to a token exchange but Auth0 did not return a
 * DPoP-bound token. Auth0 binds the token only when the target API has
 * `proof_of_possession.mechanism` set to `dpop`. The issued token is discarded. `code` is
 * `dpop_token_not_bound`, which tells it apart from a server rejection.
 * @category Errors
 */
export class DpopTokenNotBoundError extends TokenExchangeError {
  constructor(tokenType: string | undefined) {
    super(
      `A DPoP key pair was supplied but the token endpoint returned token_type ${
        tokenType === undefined || tokenType === '' ? '(missing)' : `"${tokenType}"`
      } instead of "DPoP". The target API must allow DPoP-bound tokens (proof_of_possession.mechanism set to dpop). The issued token was discarded.`
    );
    this.code = 'dpop_token_not_bound';
    this.name = 'DpopTokenNotBoundError';
  }
}

/**
 * Error thrown when the DPoP proof fails validation.
 * @category Errors
 */
export class InvalidDpopProofError extends AuthError {
  constructor(message = '', headers?: Record<string, string>) {
    super(message, 'invalid_dpop_proof', 400, headers);
  }
}

/**
 * Error thrown when request is missing a valid token or
 * multiple auth methods used.
 * @category Errors
 */
export class InvalidRequestError extends AuthError {
  constructor(message: string, headers?: Record<string, string>) {
    super(message, 'invalid_request', 400, headers);
  }
}
