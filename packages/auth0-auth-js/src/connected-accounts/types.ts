import type * as client from 'openid-client';
import type { RequestOptions } from '../types.js';

/**
 * Configuration options for the Connected Accounts client.
 */
export interface ConnectedAccountsClientOptions {
  /**
   * The Auth0 domain of the tenant.
   * @example 'example.auth0.com' (without https://)
   */
  domain: string;
  /**
   * Base URL of the authorization server (scheme, host and port). Set by `AuthClient`; defaults to
   * `https://${domain}`.
   * @internal
   */
  baseUrl?: string;
  /**
   * Resolves the `openid-client` configuration that performs a request. `AuthClient` returns one that carries the
   * request-scoped fetch (signal, headers, telemetry), so the My Account API calls behave like its other requests.
   * @internal
   */
  getConfiguration: (requestOptions?: RequestOptions) => Promise<client.Configuration>;
}

/**
 * Options to start connecting an account with the My Account API.
 *
 * @see https://auth0.com/docs/manage-users/my-account-api
 * @category Connected Accounts
 */
export interface ConnectAccountOptions {
  /**
   * An access token for the My Account API: the audience of the My Account API (see `ConnectedAccountsClient.audience`, `https://<domain>/me/`) with the
   * `create:me:connected_accounts` scope.
   */
  accessToken: string;
  /**
   * The name of the connection to connect the account with, for example `google-oauth2`.
   */
  connection: string;
  /**
   * The URI Auth0 redirects the user to once the connection is made. The same URI is needed to complete the flow.
   */
  redirectUri: string;
  /**
   * Scopes to request from the identity provider.
   */
  scopes?: string[];
  /**
   * Parameters passed on to the identity provider.
   */
  authorizationParams?: Record<string, unknown>;
  /**
   * The `state` of the flow. Defaults to a random value, which is returned.
   */
  state?: string;
  /**
   * The PKCE code verifier. Defaults to a random one, which is returned. The code challenge is always its `S256`
   * derivation.
   */
  codeVerifier?: string;
}

/**
 * The result of starting to connect an account.
 *
 * @category Connected Accounts
 */
export interface ConnectAccountResult {
  /**
   * The URL to redirect the user to, with the ticket of the flow.
   */
  connectUrl: URL;
  /**
   * The identifier of the connect session. Pass it to `complete()`.
   */
  authSession: string;
  /**
   * The lifetime of the connect session, in seconds. Absent when Auth0 does not send a number.
   */
  expiresIn?: number;
  /**
   * The `state` sent with the request. Check it on the callback.
   */
  state: string;
  /**
   * The PKCE code verifier. Keep it with the `authSession`: `complete()` needs it.
   */
  codeVerifier: string;
}

/**
 * Options to complete connecting an account.
 *
 * @category Connected Accounts
 */
export interface CompleteConnectAccountOptions {
  /**
   * An access token for the My Account API, as for `connect()`.
   */
  accessToken: string;
  /**
   * The `authSession` returned by `connect()`.
   */
  authSession: string;
  /**
   * The `connect_code` query parameter of the callback.
   */
  connectCode: string;
  /**
   * The `redirectUri` given to `connect()`.
   */
  redirectUri: string;
  /**
   * The `codeVerifier` returned by `connect()`.
   */
  codeVerifier: string;
}

/**
 * A connected account.
 *
 * Only `id` and `connection` are always present: the My Account API does not guarantee the other fields. `list()` checks
 * that every account has them. `complete()` returns the account as Auth0 sent it, without that check.
 *
 * @category Connected Accounts
 */
export interface ConnectedAccount {
  /**
   * The identifier of the connected account.
   */
  id: string;
  /**
   * The name of the connection.
   */
  connection: string;
  /**
   * The access type. Always `'offline'` for an account that was just connected.
   */
  accessType?: string;
  /**
   * The scopes granted.
   */
  scopes?: string[];
  /**
   * When the account was connected, as an ISO date string.
   */
  createdAt?: string;
  /**
   * When the refresh token expires, as an ISO date string, if it does.
   */
  expiresAt?: string;
  /**
   * The organization the account is bound to, for an account that is.
   */
  orgId?: string;
}

/**
 * Options to list the connected accounts of the user.
 *
 * @category Connected Accounts
 */
export interface ListConnectedAccountsOptions {
  /**
   * An access token for the My Account API: the audience of the My Account API (`ConnectedAccountsClient.audience`) with the `read:me:connected_accounts` scope.
   */
  accessToken: string;
}

/**
 * Options to delete a connected account.
 *
 * @category Connected Accounts
 */
export interface DeleteConnectedAccountOptions {
  /**
   * An access token for the My Account API: the audience of the My Account API (`ConnectedAccountsClient.audience`) with the `delete:me:connected_accounts` scope.
   */
  accessToken: string;
  /**
   * The identifier of the connected account.
   */
  id: string;
}

/** @internal */
export interface ConnectAccountApiResponse {
  auth_session: string;
  connect_uri: string;
  connect_params: { ticket: string };
  expires_in: number;
}

/** @internal */
export interface ConnectedAccountApiResponse {
  id: string;
  connection: string;
  access_type?: string;
  scopes?: string[];
  created_at?: string;
  expires_at?: string;
  org_id?: string;
}

/** @internal */
export interface ListConnectedAccountsApiResponse {
  accounts?: ConnectedAccountApiResponse[];
  next?: string;
}
