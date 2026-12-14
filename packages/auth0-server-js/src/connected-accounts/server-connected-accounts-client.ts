import { ConnectedAccountsCompleteError } from '@auth0/auth0-auth-js';
import type { ConnectedAccount, RequestOptions } from '@auth0/auth0-auth-js';
import { MissingRequiredArgumentError, MissingSessionError, MissingTransactionError } from '../errors.js';
import type {
  CompleteConnectAccountResult,
  DeleteConnectedAccountOptions,
  StartConnectAccountOptions,
  TokenSet,
} from '../types.js';
import {
  getConnectedAccountsSubject,
  MAX_CONNECTED_ACCOUNTS_TRANSACTION_LIFETIME,
  type ConnectedAccountsTransactionData,
} from './connected-accounts-transaction.js';
import type { ServerConnectedAccountsClientOptions } from './types.js';

const CREATE_SCOPE = 'create:me:connected_accounts';
const READ_SCOPE = 'read:me:connected_accounts';
const DELETE_SCOPE = 'delete:me:connected_accounts';

/**
 * Sub-client for the connected accounts of the user of the session: connect an account of an external identity
 * provider, list the connected accounts and delete one, using the Auth0 My Account API.
 *
 * Every method needs a logged in user, and a refresh token that can get a token for the My Account API
 * (`https://<domain>/me/`): that is Multi-Resource Refresh Token (MRRT) policy of your application in Auth0.
 *
 * @see https://auth0.com/docs/manage-users/my-account-api
 * @category Connected Accounts
 */
export class ServerConnectedAccountsClient<TStoreOptions = unknown> {
  readonly #options: ServerConnectedAccountsClientOptions<TStoreOptions>;

  /**
   * @internal
   */
  constructor(options: ServerConnectedAccountsClientOptions<TStoreOptions>) {
    this.#options = options;
  }

  /**
   * Gets an access token for the My Account API, with only the scope the call needs (the configured scope is not
   * merged in), and the request options for a call to that API: `dpopKeyPair` only goes along for a DPoP-bound token,
   * as a Bearer token sent with a DPoP proof is rejected.
   */
  async #getMyAccountToken(
    domain: string,
    scope: string,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<{ accessToken: string; apiRequestOptions?: RequestOptions }> {
    const tokenSet: TokenSet = await this.#options.getAccessToken(
      { audience: this.#options.getAuthClient(domain).connectedAccounts.audience, scope, mergeScopes: false },
      storeOptions,
      requestOptions
    );

    const apiRequestOptions =
      requestOptions?.dpopKeyPair && tokenSet.tokenType?.toLowerCase() !== 'dpop'
        ? { ...requestOptions, dpopKeyPair: undefined }
        : requestOptions;

    return { accessToken: tokenSet.accessToken, apiRequestOptions };
  }

  /**
   * Starts connecting an account to the user of the session, and returns the URL to redirect the user to.
   *
   * The connect session and the PKCE code verifier are kept in the transaction store, in a slot of their own
   * (`connectedAccountsTransactionIdentifier`), until {@link ServerConnectedAccountsClient.complete}. Only one flow is
   * kept: starting another replaces the first.
   *
   * @param options Options to connect the account.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token request and to the My Account API request; `dpopKeyPair` only to the latter when the token is DPoP-bound.
   *
   * @throws {MissingSessionError} When there is no logged in user.
   * @throws {SessionExpiredError} When the `session_expiry` ceiling of the session has been reached.
   * @throws {MissingRequiredArgumentError} When there is no `redirectUri`, in the call or in the client.
   * @throws {InvalidConfigurationError} When `connectedAccountsTransactionIdentifier` collides with another identifier.
   * @throws {TokenByRefreshTokenError} When no token for the My Account API can be got.
   * @throws {ConnectedAccountsConnectError} When Auth0 rejects the request.
   *
   * @returns The URL to redirect the user to.
   */
  async start<TAppState = unknown>(
    options: StartConnectAccountOptions<TAppState>,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<URL> {
    // Before anything is asked of Auth0.
    this.#options.transaction.assertPrefixFree();

    const redirectUri = options.redirectUri ?? this.#options.defaultRedirectUri;
    if (!redirectUri) {
      throw new MissingRequiredArgumentError('redirectUri');
    }

    const { stateData, domain } = await this.#options.requireSession(storeOptions);
    const { accessToken, apiRequestOptions } = await this.#getMyAccountToken(
      domain,
      CREATE_SCOPE,
      storeOptions,
      requestOptions
    );

    const result = await this.#options.getAuthClient(domain).connectedAccounts.connect(
      {
        accessToken,
        connection: options.connection,
        redirectUri,
        scopes: options.scopes,
        authorizationParams: options.authorizationParams,
      },
      apiRequestOptions
    );

    // Auth0 may send no lifetime for the connect session: the flow is then kept for the longest it ever is.
    const lifetime =
      result.expiresIn !== undefined && Number.isFinite(result.expiresIn) && result.expiresIn > 0
        ? Math.min(result.expiresIn, MAX_CONNECTED_ACCOUNTS_TRANSACTION_LIFETIME)
        : MAX_CONNECTED_ACCOUNTS_TRANSACTION_LIFETIME;

    await this.#options.transaction.write(
      {
        authSession: result.authSession,
        codeVerifier: result.codeVerifier,
        state: result.state,
        domain,
        redirectUri,
        subject: getConnectedAccountsSubject(stateData),
        ...(options.appState !== undefined && { appState: options.appState }),
        expiresAt: Math.floor(Date.now() / 1000) + lifetime,
      },
      storeOptions
    );

    return result.connectUrl;
  }

  /**
   * Completes connecting an account, from the URL Auth0 redirected the user to.
   *
   * The flow is single-use: it is spent as soon as the callback is recognised as its own, also when completing fails,
   * so the SDK does not send the same `connect_code` twice for it. That is not atomic: the transaction store has no
   * compare-and-delete, so two requests that carry the same callback at the same moment can both read the flow, and
   * Auth0 is what rejects the second `connect_code`. A callback with another `state` than the flow's is not its own,
   * and does not spend it.
   *
   * @param url The URL the user was redirected to. It carries the `state` and the `connect_code`, or an `error`.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair), as for {@link ServerConnectedAccountsClient.start}.
   *
   * @throws {InvalidConfigurationError} When `connectedAccountsTransactionIdentifier` collides with another identifier.
   * @throws {MissingTransactionError} When there is no flow, it has expired, or the callback's `state` is not the flow's.
   * @throws {ConnectedAccountsCompleteError} When the callback carries an `error` or no `connect_code`, or Auth0 rejects the request.
   * @throws {MissingSessionError} When there is no logged in user, or the session belongs to another user or domain than the one that started the flow.
   * @throws {SessionExpiredError} When the `session_expiry` ceiling of the session has been reached.
   * @throws {TokenByRefreshTokenError} When no token for the My Account API can be got.
   *
   * @returns The connected account, and the `appState` given to `start()`.
   */
  async complete<TAppState = unknown>(
    url: URL,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<CompleteConnectAccountResult<TAppState>> {
    const transaction: ConnectedAccountsTransactionData | undefined =
      await this.#options.transaction.read(storeOptions);

    if (!transaction || url.searchParams.get('state') !== transaction.state) {
      throw new MissingTransactionError();
    }

    // The callback is the flow's own: it is spent from here on.
    await this.#options.transaction.clear(storeOptions);

    const error = url.searchParams.get('error');
    if (error) {
      const description = url.searchParams.get('error_description') ?? undefined;
      throw new ConnectedAccountsCompleteError(description || error, {
        error,
        error_description: description,
      });
    }

    const connectCode = url.searchParams.get('connect_code');
    if (!connectCode) {
      throw new ConnectedAccountsCompleteError('The callback has no connect_code.');
    }

    const { stateData, domain } = await this.#options.requireSession(storeOptions);
    if (domain !== transaction.domain) {
      throw new MissingSessionError('The session belongs to another domain than the one that started connecting the account.');
    }
    if (getConnectedAccountsSubject(stateData) !== transaction.subject) {
      throw new MissingSessionError('The session belongs to another user than the one that started connecting the account.');
    }

    const { accessToken, apiRequestOptions } = await this.#getMyAccountToken(
      domain,
      CREATE_SCOPE,
      storeOptions,
      requestOptions
    );

    const connectedAccount = await this.#options.getAuthClient(domain).connectedAccounts.complete(
      {
        accessToken,
        authSession: transaction.authSession,
        connectCode,
        redirectUri: transaction.redirectUri,
        codeVerifier: transaction.codeVerifier,
      },
      apiRequestOptions
    );

    return {
      connectedAccount,
      ...(transaction.appState !== undefined && { appState: transaction.appState as TAppState }),
    };
  }

  /**
   * Lists the connected accounts of the user of the session.
   *
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair), as for {@link ServerConnectedAccountsClient.start}.
   *
   * @throws {MissingSessionError} When there is no logged in user.
   * @throws {SessionExpiredError} When the `session_expiry` ceiling of the session has been reached.
   * @throws {TokenByRefreshTokenError} When no token for the My Account API can be got.
   * @throws {ConnectedAccountsListError} When Auth0 rejects the request.
   */
  async list(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<ConnectedAccount[]> {
    const { domain } = await this.#options.requireSession(storeOptions);
    const { accessToken, apiRequestOptions } = await this.#getMyAccountToken(
      domain,
      READ_SCOPE,
      storeOptions,
      requestOptions
    );

    return this.#options.getAuthClient(domain).connectedAccounts.list({ accessToken }, apiRequestOptions);
  }

  /**
   * Deletes a connected account of the user of the session.
   *
   * @param options The `id` of the connected account.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair), as for {@link ServerConnectedAccountsClient.start}.
   *
   * @throws {MissingSessionError} When there is no logged in user.
   * @throws {SessionExpiredError} When the `session_expiry` ceiling of the session has been reached.
   * @throws {TokenByRefreshTokenError} When no token for the My Account API can be got.
   * @throws {ConnectedAccountsDeleteError} When the id is blank, or Auth0 rejects the request.
   */
  async delete(options: DeleteConnectedAccountOptions, storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<void> {
    const { domain } = await this.#options.requireSession(storeOptions);
    const { accessToken, apiRequestOptions } = await this.#getMyAccountToken(
      domain,
      DELETE_SCOPE,
      storeOptions,
      requestOptions
    );

    await this.#options.getAuthClient(domain).connectedAccounts.delete({ accessToken, id: options.id }, apiRequestOptions);
  }
}
