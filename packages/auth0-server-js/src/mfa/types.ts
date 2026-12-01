import type { StateStore } from '../types.js';
import type { AuthClient } from '@auth0/auth0-auth-js';

/**
 * Response from a successful MFA verification.
 *
 * @category MFA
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
 */
export interface ServerMfaClientOptions<TStoreOptions = unknown> {
  authClient: AuthClient;
  domain: string;
  stateStore: StateStore<TStoreOptions>;
  stateStoreIdentifier: string;
  defaultAudience: string;
  /**
   * Called after a successful verification has written the user session, so the parent client
   * can clear the anonymous session. Must never throw: a login has already succeeded by the
   * time it runs.
   */
  onUserSessionEstablished?: (storeOptions?: TStoreOptions) => Promise<void>;
}
