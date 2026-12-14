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
} from './types.js';
import {
  ConnectedAccountsCompleteError,
  ConnectedAccountsConnectError,
  ConnectedAccountsDeleteError,
  type ConnectedAccountsApiErrorResponse,
} from './errors.js';
import { filterSensitiveHeaders } from '../utils.js';
import type { RequestOptions } from '../types.js';

type ErrorClass = new (message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) => Error;

const MY_ACCOUNT_PATH = '/me/v1/connected-accounts';

/**
 * Reads the problem details (RFC 9457) and the HTTP metadata of an error response.
 */
async function readErrorResponse(response: Response): Promise<ConnectedAccountsApiErrorResponse> {
  const body = await response.clone().text();
  const cause: ConnectedAccountsApiErrorResponse = {
    statusCode: response.status,
    headers: filterSensitiveHeaders(response.headers),
    body,
  };
  try {
    const parsed: unknown = JSON.parse(body);
    if (typeof parsed === 'object' && parsed !== null) {
      const { type, title, detail, status, validation_errors } = parsed as ConnectedAccountsApiErrorResponse;
      return { ...cause, type, title, detail, status, validation_errors };
    }
  } catch {
    // Not JSON: keep the status, headers and body.
  }
  return cause;
}

/**
 * Builds the error of a request that failed before an error response of the API could be read.
 *
 * - A response with a `WWW-Authenticate` challenge (an invalid or expired token, a missing scope, a DPoP nonce) is
 *   thrown by `openid-client` as a `WWWAuthenticateChallengeError`. It still carries the response, so the problem
 *   details of the body are read from it, next to the `error` of the challenge.
 * - Anything else (an aborted request, a timeout, a network failure, an access token that is not usable) has no
 *   response: its name and message are kept on `cause`, and the error itself is kept as `originalError`.
 */
async function toConnectedAccountsError(
  e: unknown,
  ErrorClass: ErrorClass,
  failureMessage: string
): Promise<Error> {
  if (e instanceof client.WWWAuthenticateChallengeError) {
    const parameters = e.cause.find((challenge) => challenge.parameters.error)?.parameters ?? e.cause[0]?.parameters;
    const details = await readErrorResponse(e.response);
    return new ErrorClass(details.detail || details.title || parameters?.error_description || failureMessage, {
      ...details,
      error: parameters?.error,
      error_description: parameters?.error_description,
    });
  }

  const original = e instanceof Error ? e : undefined;
  const message = original?.message || failureMessage;
  return new ErrorClass(message, { error: original?.name ?? 'unknown_error', error_description: message }, e);
}

/**
 * Sub-client for the Auth0 My Account API's connected accounts: connect an account, complete the connection and
 * delete a connected account.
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
    method: 'POST' | 'DELETE',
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
   * Generates the PKCE code verifier (`S256`) and the `state`, unless they are supplied, and returns them with the
   * URL to redirect the user to. Keep the `authSession` and the `codeVerifier` until the callback, then call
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
    const codeVerifier = options.codeVerifier ?? client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = options.state ?? client.randomState();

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

    const connectUrl = new URL(connect_uri);
    connectUrl.searchParams.set('ticket', connect_params.ticket);

    return { connectUrl, authSession: auth_session, expiresIn: expires_in, state, codeVerifier };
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

    const { id, connection, access_type, scopes, created_at, expires_at } =
      (await response.json()) as ConnectedAccountApiResponse;

    return { id, connection, accessType: access_type, scopes, createdAt: created_at, expiresAt: expires_at };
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
