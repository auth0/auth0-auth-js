import type { StateData, StateStore } from '../types.js';
<<<<<<< origin/beta
import type { AuthClient, TokenResponse } from '@auth0/auth0-auth-js';
=======
import type { AuthClient, MfaVerifyOptions } from '@auth0/auth0-auth-js';

/**
 * Options for {@link ServerMfaClient.verify}: the MFA token, factor type and code, plus the scope that was
 * asked for.
 */
export type ServerMfaVerifyOptions = MfaVerifyOptions & {
  /**
   * The `scope` passed to the `getAccessToken()` call that Auth0 answered with `mfa_required`. Not sent to
   * Auth0: the MFA token carries the request. The SDK merges it with the configured scope, as
   * `getAccessToken()` does, and saves it with the new token, so the next `getAccessToken()` for the same
   * scope finds the token even when Auth0 granted fewer scopes. When omitted, the token is matched on its
   * granted scope.
   */
  scope?: string;
  /**
   * What Auth0 answered with `mfa_required`, so the SDK saves the result the right way. The MFA token is sealed, so
   * the SDK cannot tell this itself; the code that caught the error knows.
   *
   * - `'login'`: a login method (`completePasswordless`, `completePasswordlessMagicLink`, `passkey.getToken`,
   *   `passkey.complete` or `loginWithCustomTokenExchange`) answered with `mfa_required`. Verifying completes that
   *   login, and Auth0 issues a new refresh token family for it. The session is saved as after any login: the token
   *   set of this login goes first, and `user`, `internal.sid` and `internal.createdAt` come from its ID token. A
   *   change of organization starts a fresh session.
   * - `'refresh'`: `getAccessToken()` answered with `mfa_required`, which is a step-up of the session that already
   *   exists. Auth0 continues the refresh token family of that session, so the session keeps its `user`,
   *   `internal.sid`, `internal.createdAt` and `session_expiry` ceiling (`sessionExpiresAt`). The new token set
   *   replaces the one saved for the same audience and scope, or is added after the others when there is none. Without an
   *   `audience`, the token is stored under the audience of the latest login, as `getAccessToken()` stores a refresh:
   *   the refresh was for that login's grant. Pass the `audience` of the `getAccessToken()` call when it had one.
   *
   * When omitted, `verify()` behaves as `'refresh'`. A login completed that way, for a user who still has a session,
   * keeps the old identity, and a bare `getAccessToken()` can then store a token under the wrong audience, so pass
   * `'login'` after a login method. Pass `'refresh'` explicitly after a step-up too: without `origin` the step-up is
   * only assumed, so the recorded audience of the session's refresh token is not carried over to the rotated one.
   */
  origin?: 'login' | 'refresh';
  /**
   * The `mergeScopes` passed to that same `getAccessToken()` call. Pass `false` when that call used
   * `mergeScopes: false`, so the token is saved for `scope` alone and not also for the configured scope, which Auth0
   * did not issue it for. Not sent to Auth0.
   *
   * @default true
   */
  mergeScopes?: boolean;
};
>>>>>>> origin/main

/**
 * Response from a successful MFA verification.
 */
export interface MfaVerifyResponse {
  /** The access token */
  accessToken: string;
  /** The ID token (if openid scope was requested) */
  idToken?: string;
  /** The refresh token (if offline_access scope was requested) */
  refreshToken?: string;
  /** The token type (typically "bearer") */
  tokenType: string;
  /** Unix timestamp (seconds) at which the access token expires */
  expiresAt: number;
  /** The granted scopes */
  scope?: string;
  /** A new recovery code (only returned when verifying with a recovery code) */
  recoveryCode?: string;
}

/**
 * @internal
 * Options for constructing a ServerMfaClient.
 *
 * The MFA client resolves the domain per call (like the passkey and database
 * clients), so it keeps working in resolver (multi-tenant) mode. It therefore
 * receives the parent client's `resolveDomain` and `getAuthClient` helpers
 * instead of a fixed domain/authClient.
 */
export interface ServerMfaClientOptions<TStoreOptions = unknown> {
  resolveDomain: (storeOptions?: TStoreOptions) => Promise<string>;
  getAuthClient: (domain: string) => AuthClient;
  stateStore: StateStore<TStoreOptions>;
  stateStoreIdentifier: string;
  defaultAudience: string;
  /** The configured scope, merged with the `scope` of `verify` as `getAccessToken()` merges it. */
  defaultScope?: string;
  /**
   * Whether a stored session may be merged with a login at `domain`. In resolver mode the store
   * can hold another tenant's session; `verify` starts a fresh session instead of merging into it.
   */
  isSessionForDomain: (stateData: StateData, domain: string) => boolean;
  /**
   * Called after a successful verification has written the user session, so the parent client
   * can clear the anonymous session. Must never throw: a login has already succeeded by the
   * time it runs.
   */
  onUserSessionEstablished?: (storeOptions?: TStoreOptions) => Promise<void>;
  /**
   * Gives the stored session that a verification builds on. The parent client gives `undefined` for a session that a
   * login must not build on (an agent session, with the `poppy` option), so the verification starts a new session.
   * When it is not given, the stored session is used as it is.
   */
  existingForLogin?: (stored: StateData | undefined) => StateData | undefined;
  /**
   * The guard of the `poppy` option. It is called with the tokens of the verification before anything is written. It
   * throws when the login is refused. It gives a value when the login was an agent's and has been saved, and the
   * verification then writes no session of its own. It gives `undefined` for a person's login, and the verification goes on
   * as usual. When it is not given, nothing is checked.
   */
  completePoppyLogin?: (
    response: TokenResponse,
    input: { audience: string; domain: string },
    storeOptions?: TStoreOptions
  ) => Promise<unknown>;
}
