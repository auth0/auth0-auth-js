import type { AuthClient, RequestOptions } from '@auth0/auth0-auth-js';
import type { StateData, TokenSet } from '../types.js';
import type { TransactionSlot } from '../store/transaction-slot.js';
import type { ConnectedAccountsTransactionData } from './connected-accounts-transaction.js';

/**
 * @internal
 * Options for constructing a ServerConnectedAccountsClient.
 */
export interface ServerConnectedAccountsClientOptions<TStoreOptions = unknown> {
  getAuthClient: (domain: string) => AuthClient;
  /**
   * Where `start()` keeps the connect session for `complete()`.
   */
  transaction: TransactionSlot<ConnectedAccountsTransactionData, TStoreOptions>;
  /**
   * The session of the user, and the domain it belongs to. Throws `MissingSessionError` when there is none, or it
   * belongs to another domain than the one resolved for this request (resolver mode), and `SessionExpiredError` when
   * its `session_expiry` ceiling has been reached.
   */
  requireSession: (storeOptions?: TStoreOptions) => Promise<{ stateData: StateData; domain: string }>;
  /**
   * `ServerClient.getAccessToken()`: refreshes the session's tokens and keeps the token sets.
   */
  getAccessToken: (
    options: { audience: string; scope: string; mergeScopes: false },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ) => Promise<TokenSet>;
  /**
   * The `redirect_uri` of the client, used when `start()` is not given one.
   */
  defaultRedirectUri?: string;
}
