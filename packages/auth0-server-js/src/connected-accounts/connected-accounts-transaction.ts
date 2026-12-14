import type { TransactionData } from '../types.js';
import type { TransactionSlotEntry } from '../store/transaction-slot.js';

/**
 * The longest a connect flow is kept: the lifetime of the redirect-login transaction cookie. The flow is also dropped
 * when the connect session Auth0 issued for it expires, if that is sooner.
 */
export const MAX_CONNECTED_ACCOUNTS_TRANSACTION_LIFETIME = 60 * 60;

/**
 * @internal
 * What `connectedAccounts.start()` keeps in the transaction store for `connectedAccounts.complete()`.
 */
export interface ConnectedAccountsTransactionData extends TransactionSlotEntry {
  /**
   * The Auth0 connect session. The SDK never hands it to the application.
   */
  authSession: string;
  /**
   * The PKCE code verifier of the flow.
   */
  codeVerifier: string;
  /**
   * The `state` of the flow. The callback must carry the same one.
   */
  state: string;
  /**
   * The Auth0 domain the flow was started on.
   */
  domain: string;
  /**
   * The redirect URI of the flow. `complete()` sends it again.
   */
  redirectUri: string;
  /**
   * The `sub` of the user that started the flow, so another user's session cannot complete it.
   */
  sub?: string;
  /**
   * The `appState` given to `start()`, returned by `complete()`.
   */
  appState?: unknown;
}

const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;

/**
 * @internal
 */
export const isConnectedAccountsTransactionData = (data: TransactionData): data is ConnectedAccountsTransactionData =>
  isNonEmptyString(data.authSession) &&
  isNonEmptyString(data.codeVerifier) &&
  isNonEmptyString(data.state) &&
  isNonEmptyString(data.domain) &&
  isNonEmptyString(data.redirectUri) &&
  (data.sub === undefined || typeof data.sub === 'string') &&
  typeof data.expiresAt === 'number' &&
  Number.isFinite(data.expiresAt);
