import * as client from 'openid-client';
import type {
  ConnectedAccountsClientOptions,
  ConnectAccountOptions,
  ConnectAccountResult,
  ConnectAccountApiResponse,
  CompleteConnectAccountOptions,
  ConnectedAccount,
  ConnectedAccountApiResponse,
  DeleteConnectedAccountOptions,
  ListConnectedAccountsOptions,
} from './types.js';
import {
  ConnectedAccountsCompleteError,
  ConnectedAccountsConnectError,
  ConnectedAccountsDeleteError,
  ConnectedAccountsListError,
} from './errors.js';
import {
  MAX_LIST_PAGES,
  readErrorResponse,
  readListResponse,
  toConnectedAccount,
  toConnectedAccountsError,
  type ErrorClass,
} from './utils.js';
import type { RequestOptions } from '../types.js';

const MY_ACCOUNT_PATH = '/me/v1/connected-accounts';

/**
 * Sub-client for the Auth0 My Account API's connected accounts: connect an account, complete the connection, list the
 * connected accounts and delete one.
 *
 * Each call takes an access token for the My Account API (see {@link ConnectedAccountsClient.audience}). Pass a
 * `dpopKeyPair` in the {@link RequestOptions} when that token is DPoP-bound: the request then carries a DPoP proof
 * and the `DPoP` authorization scheme, as with `getUserInfo`.
 *
 * @see https://auth0.com/docs/manage-users/my-account-api
 * @category Sub-clients
 */
export class ConnectedAccountsClient {
  readonly #baseUrl: string;
  readonly #getConfiguration: (requestOptions?: RequestOptions) => Promise<client.Configuration>;

  /**
   * @internal
   */
  constructor(options: ConnectedAccountsClientOptions) {
    this.#baseUrl = options.baseUrl ?? `https://${options.domain}`;
    this.#getConfiguration = options.getConfiguration;
  }

  /**
   * The audience of the My Account API of the tenant, to request the access token for.
   */
  get audience(): string {
    return this.#url('/me/').href;
  }

  /**
   * An absolute path of the authorization server, as a normalised URL. `baseUrl` is an origin, but `AuthClient` hands
   * a bare domain over as it is written, with a trailing slash, a default port or upper case.
   */
  #url(path: string): URL {
    return new URL(path, this.#baseUrl);
  }

  /**
   * Builds the DPoP option for a request, when the caller supplied a key pair (RFC 9449). Returns `{}` for the
   * bearer-token case. The handle must bind to the SAME configuration that performs the request.
   */
  #dpopOption(
    configuration: client.Configuration,
    requestOptions?: RequestOptions
  ): { DPoP?: client.DPoPHandle } {
    if (!requestOptions?.dpopKeyPair) {
      return {};
    }
    return { DPoP: client.getDPoPHandle(configuration, requestOptions.dpopKeyPair) };
  }

  /**
   * Sends a request to the My Account API and returns the successful response. A failure, an error response or a
   * request that could not be made, is thrown as `ErrorClass`.
   */
  async #send(
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    accessToken: string,
    body: string | undefined,
    requestOptions: RequestOptions | undefined,
    ErrorClass: ErrorClass,
    failureMessage: string
  ): Promise<Response> {
    const configuration = await this.#getConfiguration(requestOptions);
    const headers = new Headers({ accept: 'application/json' });
    if (body !== undefined) {
      headers.set('content-type', 'application/json');
    }

    let response: Response;
    try {
      response = await client.fetchProtectedResource(
        configuration,
        accessToken,
        this.#url(`${MY_ACCOUNT_PATH}${path}`),
        method,
        body,
        headers,
        this.#dpopOption(configuration, requestOptions)
      );
    } catch (e) {
      throw await toConnectedAccountsError(e, ErrorClass, failureMessage);
    }

    if (!response.ok) {
      const cause = await readErrorResponse(response);
      throw new ErrorClass(cause.detail || cause.title || failureMessage, cause);
    }

    return response;
  }

  /**
   * Starts connecting an account of a user to a connection.
   *
   * Always generates the PKCE code verifier (its challenge is `S256`) and the `state`, and returns them with the URL to
   * redirect the user to. Keep the `authSession` and the `codeVerifier` until the callback, then call
   * {@link ConnectedAccountsClient.complete}.
   *
   * @param options Options to connect the account.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the request carries a DPoP proof.
   *
   * @throws {ConnectedAccountsConnectError} When the request fails or Auth0 rejects it.
   *
   * @returns A promise resolving to the URL to redirect the user to, and the values to keep for the callback.
   */
  async connect(options: ConnectAccountOptions, requestOptions?: RequestOptions): Promise<ConnectAccountResult> {
    // Always generated here, never taken from the caller: the verifier must have the entropy RFC 7636 asks for.
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();

    const response = await this.#send(
      'POST',
      '/connect',
      options.accessToken,
      JSON.stringify({
        connection: options.connection,
        redirect_uri: options.redirectUri,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        scopes: options.scopes,
        authorization_params: options.authorizationParams,
      }),
      requestOptions,
      ConnectedAccountsConnectError,
      'Failed to start connecting the account.'
    );

    const { auth_session, connect_uri, connect_params, expires_in } = (await response.json()) as ConnectAccountApiResponse;
    if (!auth_session || !connect_uri || !connect_params?.ticket) {
      throw new ConnectedAccountsConnectError('Auth0 returned an unexpected response when starting to connect the account.');
    }

    // The user is sent to this URL, so it must be one that is safe to send them to: an `https:` URL, also for a tenant
    // that is reached over `http` for development (that tenant's `connect_uri` is not trusted any more than another's).
    let connectUrl: URL;
    try {
      connectUrl = new URL(connect_uri);
    } catch (e) {
      throw new ConnectedAccountsConnectError('Auth0 returned a connect_uri that is not an https URL.', undefined, e);
    }
    if (connectUrl.protocol !== 'https:') {
      throw new ConnectedAccountsConnectError('Auth0 returned a connect_uri that is not an https URL.');
    }
    connectUrl.searchParams.set('ticket', connect_params.ticket);

    return {
      connectUrl,
      authSession: auth_session,
      // `expires_in` is not guaranteed to be there, or to be a number: `expiresIn` is then left out.
      expiresIn: typeof expires_in === 'number' && Number.isFinite(expires_in) ? expires_in : undefined,
      state,
      codeVerifier,
    };
  }

  /**
   * Completes connecting an account, once the user is back on the `redirectUri` with a `connect_code`.
   *
   * @param options Options to complete the connection.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the request carries a DPoP proof.
   *
   * @throws {ConnectedAccountsCompleteError} When the request fails or Auth0 rejects it.
   *
   * @returns A promise resolving to the connected account.
   */
  async complete(options: CompleteConnectAccountOptions, requestOptions?: RequestOptions): Promise<ConnectedAccount> {
    const response = await this.#send(
      'POST',
      '/complete',
      options.accessToken,
      JSON.stringify({
        auth_session: options.authSession,
        connect_code: options.connectCode,
        redirect_uri: options.redirectUri,
        code_verifier: options.codeVerifier,
      }),
      requestOptions,
      ConnectedAccountsCompleteError,
      'Failed to complete connecting the account.'
    );

    return toConnectedAccount((await response.json()) as ConnectedAccountApiResponse);
  }

  /**
   * Lists the connected accounts of the user. Follows the pagination of the My Account API, so every account is
   * returned.
   *
   * @param options Options to list the connected accounts.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, every request carries a DPoP proof.
   *
   * @throws {ConnectedAccountsListError} When a request fails or Auth0 rejects it, or when the server does not end the
   * pagination (it repeats a `next` token, or returns more than 100 pages).
   *
   * @returns A promise resolving to the connected accounts of every page.
   */
  async list(options: ListConnectedAccountsOptions, requestOptions?: RequestOptions): Promise<ConnectedAccount[]> {
    const accounts: ConnectedAccount[] = [];
    const seenNext = new Set<string>();
    let next: string | undefined;
    let pages = 0;

    do {
      // A partial list returned as a success would be wrong for a caller that acts on what is missing from it.
      if (++pages > MAX_LIST_PAGES || (next !== undefined && seenNext.has(next))) {
        throw new ConnectedAccountsListError('The pagination of the connected accounts did not end.');
      }
      if (next !== undefined) {
        seenNext.add(next);
      }

      const response = await this.#send(
        'GET',
        next === undefined ? '/accounts' : `/accounts?next=${encodeURIComponent(next)}`,
        options.accessToken,
        undefined,
        requestOptions,
        ConnectedAccountsListError,
        'Failed to list the connected accounts.'
      );

      const body = await readListResponse(response);
      for (const account of body.accounts ?? []) {
        accounts.push(toConnectedAccount(account));
      }
      next = body.next || undefined;
    } while (next);

    return accounts;
  }

  /**
   * Deletes a connected account of the user.
   *
   * @param options Options to delete the connected account.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the request carries a DPoP proof.
   *
   * @throws {ConnectedAccountsDeleteError} When the id is blank, or the request fails or Auth0 rejects it.
   */
  async delete(options: DeleteConnectedAccountOptions, requestOptions?: RequestOptions): Promise<void> {
    if (!options.id || !options.id.trim()) {
      // A blank id would make the request a DELETE on the whole collection.
      throw new ConnectedAccountsDeleteError('The id of the connected account is required.');
    }

    await this.#send(
      'DELETE',
      `/accounts/${encodeURIComponent(options.id)}`,
      options.accessToken,
      undefined,
      requestOptions,
      ConnectedAccountsDeleteError,
      'Failed to delete the connected account.'
    );
  }
}
