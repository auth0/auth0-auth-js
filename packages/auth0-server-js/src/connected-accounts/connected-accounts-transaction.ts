import type { StateData, TransactionData } from '../types.js';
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
   * Who started the flow, so another user's session cannot complete it: the `sub` of the user, or, for a session that
   * has none, the identity of the session itself (see `getConnectedAccountsSubject`).
   */
  subject: string;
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
  isNonEmptyString(data.subject) &&
  typeof data.expiresAt === 'number' &&
  Number.isFinite(data.expiresAt);

/**
 * @internal
 * Who a session belongs to, for a connect flow: the `sub` of its user. A session can have no user (a login without the
 * `openid` scope has no claims), and the flow must still not be completable by another session, so it is then the
 * identity of the session itself: the `sid` and the start time of the session, which every login sets.
 */
export const getConnectedAccountsSubject = (stateData: StateData): string =>
  stateData.user?.sub !== undefined
    ? `sub:${stateData.user.sub}`
    : `session:${stateData.internal.sid}:${stateData.internal.createdAt}`;
