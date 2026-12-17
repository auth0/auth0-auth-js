import { IDToken, TokenEndpointResponse, TokenEndpointResponseHelpers } from 'openid-client';

import type { TelemetryConfig } from './telemetry.js';
export type { TelemetryConfig } from './telemetry.js';

/**
 * Options for creating an {@link AuthClient}.
 *
 * @category Configuration
 */
export interface AuthClientOptions {
  /**
   * The Auth0 domain to use for authentication.
   *
   * Either a host, or an issuer URL. A URL keeps its port and path, for an issuer that is not at the root
   * of its host (for example an Okta custom authorization server). It must use `https`, unless
   * `allowInsecureRequests` is set. Surrounding whitespace is trimmed. It cannot contain a query, a fragment
   * or credentials, and must be the issuer itself, not a `/.well-known/` metadata URL.
   *
   * @example 'example.auth0.com'
   * @example 'https://myorg.okta.com/oauth2/default'
   */
  domain: string;
  /**
   * Allows `http` for the authorization server, for local development and tests against a mock server
   * (for example `domain: 'http://localhost:3000'`). Every request to the authorization server is then
   * allowed over `http`, including the JWKS fetch for logout-token verification (`verifyLogoutToken`), whose
   * `jwks_uri` must otherwise use `https`. Do not enable it in production.
   *
   * @default false
   */
  allowInsecureRequests?: boolean;
  /**
   * The client ID of the application.
   */
  clientId: string;
  /**
   * The client secret of the application.
   */
  clientSecret?: string;
  /**
   * The client assertion signing key to use.
   */
  clientAssertionSigningKey?: string | CryptoKey;
  /**
   * The client assertion signing algorithm to use.
   */
  clientAssertionSigningAlg?: string;
  /**
   * Authorization Parameters to be sent with the authorization request.
   */
  authorizationParams?: AuthorizationParameters;
  /**
   * Optional, custom Fetch implementation to use.
   */
  customFetch?: typeof fetch;

  /**
   * Optional time limit, in milliseconds, for each HTTP request the client makes to Auth0: discovery, token
   * endpoint and other API requests, and the JWKS fetch used to verify logout tokens.
   *
   * When not set, this library adds no limit and the underlying libraries keep their own behavior.
   * The limit applies to every individual request, not to a whole operation, so a retried request (for
   * example a DPoP nonce retry) gets a new limit. A per-request `customFetch` gets it only on token endpoint and
   * other openid-client requests, as `init.signal`, so it applies only if that fetch passes the signal on; other
   * API requests made with a per-request `customFetch` get no limit. For the openid-client requests on that
   * path the limit is rounded up to whole seconds, so `500` becomes 1000 ms there, while the client's default fetch
   * applies the exact value. Must be a positive integer.
   *
   * On runtimes without `AbortSignal.any` (Node before 18.17 or 20.3), the limit covers the time until the
   * response headers arrive, not reading the body.
   */
  httpTimeout?: number;

  /**
   * Optional offset, in seconds, between this server's clock and Auth0's (positive when this clock is
   * behind). Applied when `openid-client` checks the `exp`, `nbf` and, when `maxAge` is set, `auth_time`
   * claims of ID tokens in token responses. Defaults to `0`. Must be a finite number.
   */
  clockSkew?: number;

  /**
   * Optional tolerance, in seconds, for the `exp`, `nbf` and, when `maxAge` is set, `auth_time` claims of ID
   * tokens in token responses. Defaults to 30 (`openid-client`'s default). `maxAge` is a security setting: a
   * larger tolerance widens the accepted login age by the same amount. Must be a finite, non-negative number.
   */
  clockTolerance?: number;

  /**
   * Optional cache configuration for discovery and JWKS lookups.
   *
   * Allows:
   * - Configuring TTL and entry limits
   *
   * @example
   * ```typescript
   * // Custom cache with longer TTL (per-instance)
   * { discoveryCache: { ttl: 1800, maxEntries: 200 } }
   * ```
   */
  discoveryCache?: DiscoveryCacheOptions;

  /**
   * Indicates whether the SDK should use the mTLS endpoints.
   *
   * When set to `true`, using a `customFetch` is required, and the discovery document must advertise
   * `mtls_endpoint_aliases.token_endpoint` (the alias must use `https` for anonymous sessions). Otherwise the client throws a
   * `NotSupportedError` with the code `mtls_endpoint_aliases_missing` and sends nothing to the token endpoint.
   * The exception is `anonymous.mintTransferToken()`, which returns `null` instead of throwing.
   */
  useMtls?: boolean;

  /**
   * Optional telemetry configuration.
   * Telemetry is enabled by default and sends the Auth0-Client header with package name and version.
   */
  telemetry?: TelemetryConfig;
}

/**
 * Per-request options accepted as an optional trailing argument by the
 * network-performing methods on `AuthClient` and its sub-clients
 * (`mfa`, `passkey`, `passwordless`, `database`) whose signatures declare it.
 *
 * Methods that do not accept `RequestOptions`: `getServerMetadata`, `verifyLogoutToken`, and every method of
 * the `anonymous` sub-client (`AnonymousSessionClient`), which takes its own `customFetch` at construction.
 *
 * These apply to a single call only and never mutate the client's shared
 * configuration, so they are safe to use across concurrent requests.
 *
 * This shape is intended to grow. Additional optional fields (for example a
 * per-request timeout) may be added later without a breaking change; treat it
 * as an open, additive object rather than exactly these keys.
 *
 * Note: the URL builders (`buildAuthorizationUrl`, `buildLinkUserUrl`,
 * `buildUnlinkUserUrl`, `buildLogoutUrl`) do not perform a token-endpoint request
 * and therefore do not accept `RequestOptions`. (They may still trigger a one-time
 * OIDC discovery fetch on a cold cache.)
 *
 * @category Configuration
 */
export interface RequestOptions {
  /**
   * An `AbortSignal` to cancel the underlying HTTP request.
   *
   * The signal is composed with (not substituted for) any signal the SDK's
   * transport already applies (openid-client sets its own timeout signal), so
   * the request is aborted if *either* fires.
   *
   * Note: on a cold discovery cache the first network call for an operation is
   * OIDC discovery, performed with the client's configured fetch, and is not
   * cancelled by this signal. The signal applies to the token-endpoint (or other
   * API) request that follows.
   */
  signal?: AbortSignal;
  /**
   * Extra headers to merge into the outgoing request for this call only. They are
   * merged into (not a replacement for) the request the SDK builds.
   *
   * Values are single-valued (`Record<string, string>`); multi-value headers are
   * not expressible here.
   *
   * Reserved headers set by the SDK — `Authorization` and the telemetry
   * `Auth0-Client` header — take precedence and cannot be overridden.
   */
  headers?: Record<string, string>;
  /**
   * A one-off `fetch` implementation used for this request only.
   *
   * It replaces the base transport for this call and is re-wrapped with the SDK's
   * telemetry wrapper, so the `Auth0-Client` header is still sent. It does NOT
   * inherit mTLS: if you rely on mTLS, the supplied fetch must itself be
   * mTLS-capable.
   */
  customFetch?: typeof fetch;
  /**
   * A DPoP key pair (RFC 9449). When supplied to a method that uses it, this call requests a
   * sender-constrained token: the SDK builds a DPoP handle against the
   * configuration used for the request, attaches the proof, and retries once
   * when the server answers `use_dpop_nonce`. Omit for bearer tokens.
   *
   * Only the methods that send a token-endpoint grant (for example `getTokenByCode`,
   * `getTokenByMagicLinkCode`, `getTokenByRefreshToken`, `getTokenByPassword`,
   * `getTokenByPasswordlessEmail`, `getTokenByPasswordlessSms`, `getTokenByClientCredentials`,
   * `exchangeToken`, `backchannelAuthentication`, and `mfa.verify`) and `getUserInfo` use it.
   * Other methods that accept `RequestOptions`, such as `revokeToken`, ignore it and send no DPoP proof.
   *
   * Reuse the same key pair for the code exchange and every later refresh or
   * token exchange, so the tokens stay bound to one key. One key pair for the
   * whole application is enough; a per-session key is not required.
   *
   * Use an ES256 (P-256) key, for example from `openid-client`'s
   * `randomDPoPKeyPair()` or
   * `crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])`.
   * Auth0 accepts ES256 keys only and the SDK does not check the algorithm, so
   * a key of another algorithm is rejected by the server with
   * `invalid_dpop_proof`. Keys are non-extractable by default; to store a key
   * outside the process, generate it as extractable (for example
   * `randomDPoPKeyPair('ES256', { extractable: true })`).
   *
   * Note: this binds the token at the token endpoint. `getUserInfo` also sends
   * a proof (with the `ath` claim) to `/userinfo` when it is given a key pair,
   * and then always uses the `DPoP` authorization scheme. The server may still
   * issue a Bearer token (for example when the API/audience does not have DPoP
   * enabled), and a Bearer token sent with the `DPoP` scheme is rejected (401).
   * So check `tokenType` on the token response and pass `dpopKeyPair` to
   * `getUserInfo` only when it is `'dpop'`. The matching `dpop_jkt` (JWK
   * thumbprint) on the authorize request is passed via `authorizationParams`,
   * and proofs for your own resource servers remain the caller's responsibility.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9449 RFC 9449 - OAuth 2.0 DPoP}
   */
  dpopKeyPair?: CryptoKeyPair;
}

/**
 * Options for the in-memory cache of OIDC discovery metadata.
 *
 * @category Configuration
 */
export interface DiscoveryCacheOptions {
  /**
   * Cache time-to-live in seconds.
   * Each cached entry expires after this duration.
   *
   * @default 600
   */
  ttl?: number;

  /**
   * Maximum number of cache entries to keep.
   * When exceeded, oldest entries (LRU) are evicted.
   *
   * @default 100
   */
  maxEntries?: number;
}

/**
 * Parameters sent with the authorization request. A parameter set to `undefined` is not sent.
 * Set in the parameters of a call, it also removes the value set in the client's `authorizationParams`.
 * This applies to the parameters you provide only: the SDK adds its own, such as `client_id`, afterwards, so
 * they cannot be removed this way. At runtime `null` has the same effect as `undefined`, but the type of the
 * named properties, such as `scope`, accepts `undefined` only.
 *
 * The named properties below are declared as optional `string`s, so in TypeScript an explicit `undefined`
 * clears a value (for example `{ audience: undefined }`), unless `exactOptionalPropertyTypes` is on: then an
 * explicit `undefined` does not type-check either, and clearing a value from TypeScript needs a type assertion.
 * `null` is handled the same way at runtime, which matters for JavaScript callers, but it does not type-check
 * under `strictNullChecks` for `scope`, `audience`, `redirect_uri` and `anon_transfer_token`.
 *
 * The exception is `scope`. Without one, the SDK sends its default, `openid profile email offline_access`, which
 * includes `offline_access`. Setting `scope` to `undefined` (or, at runtime, `null`) therefore does not leave it
 * out, and in a call it replaces the client's `scope` with that default.
 *
 * @category Login & Logout
 */
export interface AuthorizationParameters {
  /**
   * The scope to use for the authentication request.
   */
  scope?: string;
  /**
   * The audience to use for the authentication request.
   */
  audience?: string;
  /**
   * The redirect URI to use for the authentication request, to which Auth0 will redirect the browser after the user has authenticated.
   * @example 'https://example.com/callback'
   */
  redirect_uri?: string;
  /**
   * A short-lived (30 s) single-use JWE that links an active anonymous session to the
   * login flow. Minted via `POST /anonymous/token` with
   * `audience: "urn:auth0:anon_transfer"` and appended to the `/authorize` URL so the
   * platform can associate the anonymous identity with the authenticated user.
   *
   * SDKs that support anonymous sessions set this automatically — you do not need to
   * pass it manually.
   */
  anon_transfer_token?: string;

  [key: string]: unknown;
}

/**
 * Options for `AuthClient.buildAuthorizationUrl()`: the authorization parameters, an anti-forgery `state`, and whether to send the request as a Pushed Authorization Request.
 *
 * @category Login & Logout
 */
export interface BuildAuthorizationUrlOptions {
  /**
   * Indicates whether the authorization request should be done using a Pushed Authorization Request.
   */
  pushedAuthorizationRequests?: boolean;
  /**
   * Authorization Parameters to be sent with the authorization request.
   */
  authorizationParams?: AuthorizationParameters;
  /**
   * An optional anti-forgery `state` value to embed in the authorization request, as a check in
   * addition to PKCE. Use an unpredictable value that is new for every login, for example
   * `crypto.randomUUID()`, and keep it for the browser that started the login, together with the
   * `codeVerifier`. A fixed or guessable `state` gives no protection. Auth0 sends it back on the
   * callback; pass the same value as {@link TokenByCodeOptions.expectedState} to `getTokenByCode`,
   * which then rejects a callback that carries another `state`.
   *
   * When both this and `authorizationParams.state` are set, this one is sent. When this is omitted or
   * an empty string, it adds no `state`: a `state` in `authorizationParams` is then sent as is, and
   * without one no `state` is sent and PKCE alone binds the callback to the request, as before.
   */
  state?: string;
}

/**
 * The result of `AuthClient.buildAuthorizationUrl()`: the URL to send the user to, and the PKCE code verifier. Keep the code verifier for the browser that started the login, because `getTokenByCode()` needs it.
 *
 * @category Login & Logout
 */
export interface BuildAuthorizationUrlResult {
  /**
   * The URL to use to authenticate the user, including the query parameters.
   * Redirect the user to this URL to authenticate.
   * @example 'https://example.auth0.com/authorize?client_id=...&scope=...'
   */
  authorizationUrl: URL;
  /**
   * The code verifier that is used for the authorization request.
   */
  codeVerifier: string;
}

/**
 * Options for `AuthClient.buildLinkUserUrl()`: the connection to link, its scope, and the ID token of the user who starts the link.
 *
 * @category Account Linking
 */
export interface BuildLinkUserUrlOptions {
  /**
   * The connection for the user to link.
   */
  connection: string;
  /**
   * The scope for the connection.
   */
  connectionScope: string;
  /**
   * The id token of the user initiating the link.
   */
  idToken: string;
  /**
   * Additional authorization parameters to be sent with the link user request.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * The result of `AuthClient.buildLinkUserUrl()`: the URL to send the user to, and the code verifier of the request.
 *
 * @category Account Linking
 */
export interface BuildLinkUserUrlResult {
  /**
   * The URL to use to link the user, including the query parameters.
   * Redirect the user to this URL to link the user.
   * @example 'https://example.auth0.com/authorize?request_uri=urn:ietf:params:oauth:request_uri&client_id=...'
   */
  linkUserUrl: URL;
  /**
   * The code verifier that is used for the link user request.
   */
  codeVerifier: string;
}

/**
 * Options for `AuthClient.buildUnlinkUserUrl()`: the connection to unlink, and the ID token of the user who starts the unlink.
 *
 * @category Account Linking
 */
export interface BuildUnlinkUserUrlOptions {
  /**
   * The connection for the user to unlink.
   */
  connection: string;
  /**
   * The id token of the user initiating the unlink.
   */
  idToken: string;
  /**
   * Additional authorization parameters to be sent with the unlink user request.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * The result of `AuthClient.buildUnlinkUserUrl()`: the URL to send the user to, and the code verifier of the request.
 *
 * @category Account Linking
 */
export interface BuildUnlinkUserUrlResult {
  /**
   * The URL to use to unlink the user, including the query parameters.
   * Redirect the user to this URL to unlink the user.
   * @example 'https://example.auth0.com/authorize?request_uri=urn:ietf:params:oauth:request_uri&client_id=...'
   */
  unlinkUserUrl: URL;
  /**
   * The code verifier that is used for the unlink user request.
   */
  codeVerifier: string;
}

/**
 * Options for `AuthClient.getTokenByClientCredentials()`: the audience to request a token for, and optionally an organization and scopes.
 *
 * @category Access Tokens
 */
export interface TokenByClientCredentialsOptions {
  /**
   * The audience for which the token should be requested.
   */
  audience: string;
  /**
   * The organization for which the token should be requested.
   */
  organization?: string;
  /**
   * Space-separated list of OAuth 2.0 scopes to request.
   *
   * In Auth0 this is checked against the scopes granted to the client for the
   * audience. If any requested scope is not granted, the token endpoint
   * responds with `403 access_denied`. It does not narrow the token: a
   * successful response still carries the client's full grant for the
   * audience, so do not rely on this option for least privilege. Check
   * `TokenResponse.scope` for what was actually granted.
   *
   * Omit the property to send no `scope` parameter. `null` is treated as
   * omitted: it does not throw, and the request proceeds without a `scope`
   * parameter. The value is split on whitespace and rejoined with single
   * spaces before sending. A blank (empty or whitespace only) or non-string
   * value other than `null` throws an `InvalidScopeError`, because Auth0 treats
   * an empty `scope` as omitted and would silently return the full grant.
   *
   * @example "read:data write:data"
   */
  scope?: string | null;
}

/**
 * Options for `AuthClient.getTokenByRefreshToken()`: the refresh token, and optionally an audience and scopes, to request a token for another API with a multi-resource refresh token.
 *
 * @category Access Tokens
 */
export interface TokenByRefreshTokenOptions {
  /**
   * The refresh token to use to get a token.
   */
  refreshToken: string;

  /**
   * Optional audience for multi-resource refresh token support.
   * When specified, requests an access token for this audience.
   *
   * @example 'https://api.example.com'
   */
  audience?: string;

  /**
   * When specified, requests an access token with these scopes.
   * Space-separated scope string.
   *
   * @example 'read:data write:data'
   */
  scope?: string;
}

/**
 * Options for `AuthClient.getTokenByPassword()`, which uses the Resource Owner Password grant: the username and password, plus an optional audience, scope and realm.
 *
 * @category Access Tokens
 */
export interface TokenByPasswordOptions {
  /**
   * The username of the user.
   */
  username: string;
  /**
   * The password of the user.
   */
  password: string;
  /**
   * The audience for which the token should be requested.
   */
  audience?: string;
  /**
   * The scope for which the token should be requested.
   */
  scope?: string;
  /**
   * The realm to use for the authentication request.
   * 
   * Specifies which database connection or identity provider to authenticate against.
   * This is useful when your tenant has multiple database connections and you need to
   * authenticate against a specific one instead of using the tenant's default directory.
   *
   * When set, the SDK sends the `http://auth0.com/oauth/grant-type/password-realm` grant type,
   * so the application must have that grant type enabled. When omitted (or empty), the plain
   * `password` grant type is sent and Auth0 authenticates against the tenant's default directory.
   * 
   * @see {@link https://auth0.com/docs/api/authentication/resource-owner-password-flow/get-token Resource Owner Password Flow}
   * @see {@link https://auth0.com/docs/authenticate/database-connections Database Connections}
   * @example 'Username-Password-Authentication'
   */
  realm?: string;
  /**
   * The end-user's IP address.
   * 
   * When provided, Auth0 uses this IP address for rate limiting and anomaly detection
   * instead of the IP address of your server. This is particularly useful when your
   * application acts as a proxy between the end-user and Auth0.
   * 
   * @see {@link https://auth0.com/docs/api/authentication/resource-owner-password-flow/get-token Authentication API Reference}
   * @example '203.0.113.42'
   */
  auth0ForwardedFor?: string;
}

/**
 * Options for exchanging a passwordless email OTP code for a token.
 *
 * @category Passwordless
 */
export interface TokenByPasswordlessEmailOptions {
  /**
   * The email address the one-time code was sent to.
   */
  email: string;
  /**
   * The one-time code received by email.
   */
  code: string;
  /**
   * The audience for which the token should be requested.
   */
  audience?: string;
  /**
   * The scope for which the token should be requested.
   *
   * Optional and never injected at this layer: include `openid` to receive an id_token,
   * and `offline_access` to receive a refresh_token. (The server-js session layer
   * always ensures `openid` via its own login methods.)
   */
  scope?: string;
}

/**
 * Options for exchanging a passwordless SMS OTP code for a token.
 *
 * @category Passwordless
 */
export interface TokenByPasswordlessSmsOptions {
  /**
   * The phone number (E.164 format, e.g. `+14155550100`) the one-time code was sent to.
   */
  phoneNumber: string;
  /**
   * The one-time code received by SMS.
   */
  code: string;
  /**
   * The audience for which the token should be requested.
   */
  audience?: string;
  /**
   * The scope for which the token should be requested.
   *
   * Optional and never injected at this layer: include `openid` to receive an id_token,
   * and `offline_access` to receive a refresh_token. (The server-js session layer
   * always ensures `openid` via its own login methods.)
   */
  scope?: string;
}

/**
 * Options for `AuthClient.getTokenByCode()`: the code verifier of the authorization request, and the values to check the callback and the ID token against (`expectedState`, `organization` and `maxAge`).
 *
 * @category Login & Logout
 */
export interface TokenByCodeOptions {
  /**
   * The code verifier that is used for the authorization request.
   */
  codeVerifier: string;
  /**
   * The organization that was requested at login, if any.
   * When set, {@link AuthClient#getTokenByCode} validates the returned ID token's
   * organization claim against it:
   * - a value with the `org_` prefix is matched exactly (case-sensitive) against `org_id`;
   * - any other value is matched case-insensitively against `org_name`.
   * A mismatch (or a missing claim) throws {@link OrganizationValidationError}.
   */
  organization?: string;
  /**
   * The `max_age` (in seconds) that was sent on the authorization request, if any. When provided,
   * the ID token's `auth_time` claim must be present and no older than `maxAge` seconds, or the
   * exchange is rejected with {@link TokenByCodeError}. Must be provided whenever `max_age` was sent.
   *
   * The check allows the same clock tolerance as the other time claims of the ID token (the configured
   * `clockTolerance`, default 30 seconds), so that a small difference between this server's clock and the
   * authorization server's does not reject a login that just happened, `maxAge: 0` included. An
   * authentication up to `maxAge` + `clockTolerance` seconds old is therefore accepted.
   *
   * When this check fails, the error message names `auth_time` and `max_age` (too old, or the claim
   * is missing). `cause` holds the normalized error: `cause.message` is openid-client's original
   * message, and `cause.error` and `cause.error_description` are empty because the check runs
   * locally.
   */
  maxAge?: number;
  /**
   * The expected `state` value, originally generated and embedded in the authorization URL when
   * login was started. When provided, it is validated against the `state` returned on the callback
   * URL (anti-forgery binding). When omitted, `openid-client` expects no `state` on the response —
   * this is the default and matches flows that send no `state`. If a `state` was sent on the
   * request, this MUST be provided, or the exchange is rejected. An empty string counts as omitted,
   * matching {@link BuildAuthorizationUrlOptions.state}, which sends no `state` for it.
   */
  expectedState?: string;
}

/**
 * Options for exchanging a magic-link authorization code for tokens, without PKCE.
 *
 * Used by {@link AuthClient#getTokenByMagicLinkCode}: magic links carry no `code_verifier`,
 * so anti-forgery is enforced via `state` binding instead of PKCE.
 *
 * @category Passwordless
 */
export interface TokenByMagicLinkCodeOptions {
  /**
   * The expected `state` value, originally generated and persisted by the SDK when the
   * magic link was sent. It is validated against the `state` returned on the callback URL
   * to bind the callback to the start request. Pass the `state` persisted when the magic link was sent, whenever
   * that request had one, even if the callback arrives without a `state`. When this is omitted the SDK expects
   * no `state`: a callback that carries one is rejected, and a callback with the `state` stripped is accepted.
   * Omit it only for a link that was sent without a `state`.
   */
  expectedState?: string;
}

/**
 * Options for `AuthClient.getTokenForConnection()`: the connection, and the refresh token or access token to exchange for a token for it.
 *
 * @deprecated Since v1.2.0. Use {@link TokenVaultExchangeOptions} with {@link AuthClient#exchangeToken}.
 * This interface remains for backward compatibility and is planned for removal in v2.0.
 *
 * @category Access Tokens
 */
export interface TokenForConnectionOptions {
  /**
   * The connection for which a token should be requested.
   */
  connection: string;
  /**
   * Login hint to inform which connection account to use, can be useful when multiple accounts for the connection exist for the same user.
   */
  loginHint?: string;
  /**
   * The refresh token to use to get an access token for the connection.
   */
  refreshToken?: string;
  /**
   * The access token to use to get an access token for the connection.
   */
  accessToken?: string;
}

/**
 * Configuration options for Token Exchange via Token Exchange Profile (RFC 8693).
 *
 * Token Exchange Profiles enable first-party on-behalf-of flows where you exchange
 * a custom token for Auth0 tokens targeting a different API, while preserving user identity.
 *
 * **Requirements:**
 * - Requires a confidential client (client_secret or client_assertion must be configured)
 * - Requires a Token Exchange Profile to be created in Auth0 via the Management API
 * - The subject_token_type must match a profile configured in your tenant
 * - Reserved namespaces are validated by the Auth0 platform; the SDK does not pre-validate
 * - The organization parameter is not supported during Early Access
 *
 * @see {@link https://auth0.com/docs/authenticate/custom-token-exchange Custom Token Exchange Documentation}
 * @see {@link https://auth0.com/docs/api/management/v2/token-exchange-profiles Token Exchange Profiles API}
 * @see {@link https://www.rfc-editor.org/rfc/rfc8693 RFC 8693: OAuth 2.0 Token Exchange}
 *
 * @example Basic usage
 * ```typescript
 * const response = await authClient.exchangeToken({
 *   subjectTokenType: 'urn:acme:custom-token',
 *   subjectToken: userProvidedToken,
 *   audience: 'https://api.example.com',
 *   scope: 'openid profile read:data'
 * });
 * ```
 *
 * @example With custom parameters for Action validation
 * ```typescript
 * const response = await authClient.exchangeToken({
 *   subjectTokenType: 'urn:acme:legacy-token',
 *   subjectToken: legacyToken,
 *   audience: 'https://api.example.com',
 *   scope: 'openid offline_access',
 *   extra: {
 *     device_id: 'device-12345',
 *     session_token: 'sess-abc'
 *   }
 * });
 * ```
 *
 * @category Token Exchange
 */
export interface ExchangeProfileOptions {
  /**
   * A URI that identifies the type of the subject token being exchanged.
   * Must match a subject_token_type configured in a Token Exchange Profile.
   *
   * For custom token types, this must be a URI scoped under your own ownership.
   *
   * **Reserved namespaces** (validated by Auth0 platform):
   * - http://auth0.com, https://auth0.com
   * - http://okta.com, https://okta.com
   * - urn:ietf, urn:auth0, urn:okta
   *
   * The SDK throws a {@link TokenExchangeError} before any request, discovery included, when it is
   * blank or not an absolute URI (a scheme, a colon, no whitespace, and parseable as a URL). This is
   * a format check only; Auth0 applies its own rules.
   *
   * @example "urn:acme:legacy-token"
   * @example "http://acme.com/mcp-token"
   */
  subjectTokenType: string;

  /**
   * The token to be exchanged.
   */
  subjectToken: string;

  /**
   * The unique identifier (audience) of the target API.
   * Must match an API identifier configured in your Auth0 tenant.
   *
   * @example "https://api.example.com"
   */
  audience?: string;

  /**
   * Space-separated list of OAuth 2.0 scopes to request.
   * Scopes must be allowed by the target API and token exchange profile configuration.
   *
   * @example "openid profile email"
   * @example "openid profile read:data write:data"
   */
  scope?: string;

  /**
   * Type of token being requested (RFC 8693).
   * Defaults to access_token if not specified.
   *
   * @see {@link https://datatracker.ietf.org/doc/html/rfc8693#section-2.1 RFC 8693 Section 2.1}
   * @example "urn:ietf:params:oauth:token-type:access_token"
   * @example "urn:ietf:params:oauth:token-type:refresh_token"
   */
  requestedTokenType?: string;

  /**
   * ID or name of the organization to use when authenticating a user.
   * When provided, the user will be authenticated within the organization context,
   * and the organization ID will be present in the access token payload.
   *
   * @see https://auth0.com/docs/manage-users/organizations
   */
  organization?: string;

  /**
   * The actor token to include in the delegation exchange (RFC 8693).
   *
   * When provided, identifies the acting party (the intermediate service or agent)
   * on whose behalf the exchange is being performed. The resulting token will carry
   * an `act` claim describing the actor.
   *
   * Must be used together with `actorTokenType`.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8693#section-2.1 RFC 8693 Section 2.1}
   */
  actorToken?: string;

  /**
   * A URI that identifies the type of the actor token (RFC 8693).
   *
   * When `actorToken` is set, it must be an absolute URI (a scheme, a colon, no whitespace, and
   * parseable as a URL), or the SDK throws a {@link TokenExchangeError} before any request. This is
   * a format check only: reserved namespaces are validated by the Auth0 platform, not the SDK.
   *
   * Required when `actorToken` is set. Sent only together with `actorToken`: without an
   * actor token (or with an empty one) it is not sent, as RFC 8693 section 2.1 requires.
   *
   * @example "urn:acme:actor-token"
   * @example "http://acme.com/service-token"
   */
  actorTokenType?: string;

  /**
   * Additional custom parameters accessible in Auth0 Actions via event.request.body.
   *
   * Use for context like device fingerprints, session IDs, or business metadata.
   * Cannot override reserved OAuth parameters.
   *
   * Array values are limited to 20 items per key to prevent DoS attacks.
   *
   * **Security Warning**: Never include PII (Personally Identifiable Information),
   * secrets, passwords, or sensitive data in extra parameters. These values may be
   * logged by Auth0, stored in audit trails, or visible in network traces. Use only
   * for non-sensitive metadata like device IDs, session identifiers, or request context.
   *
   * @example
   * ```typescript
   * {
   *   device_fingerprint: 'a3d8f7b2c1e4...',
   *   session_id: 'sess_abc123',
   *   risk_score: '0.95'
   * }
   * ```
   */
  extra?: Record<string, string | string[]>;
}

/**
 * Configuration options for Access Token Exchange with Token Vault.
 *
 * Access Token Exchange with Token Vault enables secure access to third-party APIs (e.g., Google Calendar, Salesforce)
 * by exchanging an Auth0 token for an external provider's access token without the client handling
 * the external provider's refresh tokens.
 *
 * **Requirements:**
 * - Requires a confidential client (client credentials must be configured)
 * - Token Vault must be enabled for the specified connection
 * - The connection must support the requested token type
 *
 * @see {@link https://auth0.com/docs/secure/tokens/token-vault Token Vault Documentation}
 * @see {@link https://auth0.com/docs/secure/tokens/token-vault/configure-token-vault Configure Token Vault}
 *
 * @example Using an access token
 * ```typescript
 * const response = await authClient.exchangeToken({
 *   connection: 'google-oauth2',
 *   subjectToken: auth0AccessToken,
 *   subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
 *   loginHint: 'user@example.com'
 * });
 * ```
 *
 * @example Using a refresh token
 * ```typescript
 * const response = await authClient.exchangeToken({
 *   connection: 'google-oauth2',
 *   subjectToken: auth0RefreshToken,
 *   subjectTokenType: 'urn:ietf:params:oauth:token-type:refresh_token'
 * });
 * ```
 *
 * @category Token Exchange
 */
export interface TokenVaultExchangeOptions {
  /**
   * The name of the connection configured in Auth0 with Token Vault enabled.
   *
   * @example "google-oauth2"
   * @example "salesforce"
   */
  connection: string;

  /**
   * The Auth0 token to exchange (access token or refresh token).
   */
  subjectToken: string;

  /**
   * Type of the Auth0 token being exchanged.
   *
   * **Important**: Defaults to `urn:ietf:params:oauth:token-type:access_token` if not specified.
   * If you're passing a refresh token, you MUST explicitly set this to
   * `urn:ietf:params:oauth:token-type:refresh_token` to avoid token type mismatch errors.
   *
   * @default 'urn:ietf:params:oauth:token-type:access_token'
   */
  subjectTokenType?: 'urn:ietf:params:oauth:token-type:access_token' | 'urn:ietf:params:oauth:token-type:refresh_token';

  /**
   * Type of token being requested from the external provider.
   * Typically defaults to the external provider's access token type.
   */
  requestedTokenType?: string;

  /**
   * Hint about which external provider account to use.
   * Useful when multiple accounts for the connection exist for the same user.
   *
   * @example "user@example.com"
   * @example "external_user_id_123"
   */
  loginHint?: string;

  /**
   * Space-separated list of scopes to request from the external provider.
   *
   * @example "https://www.googleapis.com/auth/calendar.readonly"
   */
  scope?: string;

  /**
   * Additional custom parameters.
   * Cannot override reserved OAuth parameters.
   *
   * Array values are limited to 20 items per key to prevent DoS attacks.
   */
  extra?: Record<string, string | string[]>;
}

/**
 * Options for `AuthClient.revokeToken()`: the token to revoke, and optionally a hint about its type (RFC 7009).
 *
 * @category Access Tokens
 */
export interface RevokeTokenOptions {
  /** The token to revoke. */
  token: string;
  /** Hint about the token type. Per RFC 7009. */
  tokenTypeHint?: 'refresh_token' | 'access_token';
}

/**
 * Options for `AuthClient.buildLogoutUrl()`: where to return the user, an optional hint, `state` and `federated` flag, and the logout endpoint to use (`strategy`).
 *
 * @category Login & Logout
 */
export interface BuildLogoutUrlOptions {
  /**
   * The URL to which the user should be redirected after the logout.
   * @example 'https://example.com'
   */
  returnTo: string;
  /**
   * When true, the logout URL will include the `federated` parameter to terminate
   * the upstream identity provider session in addition to the Auth0 session.
   * Used by Enterprise Connect to terminate the enterprise IdP session.
   */
  federated?: boolean;
  /**
   * The user's ID token, sent as `id_token_hint`, so Auth0 can skip the logout confirmation prompt.
   * When the ID token has a `sid` claim that belongs to the browser's current Auth0 session, Auth0 ends it
   * without asking the user, and a `sid` of another session still shows the confirmation prompt. An ID token
   * without a `sid`, as after a passkey or passwordless login, is accepted too, and Auth0 skips the prompt.
   * Make sure only the user can trigger the route that redirects to this URL.
   * Ignored for the `/v2/logout` endpoint.
   *
   * @see {@link https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/logout.md#skipping-the-logout-confirmation-prompt Skipping the logout confirmation prompt}
   */
  idTokenHint?: string;
  /**
   * The `sid` of the user's Auth0 session, sent as `logout_hint`. Use it instead of `idTokenHint` to
   * keep the ID token out of the URL. Auth0 skips the confirmation prompt only when it equals the `sid` of the
   * browser's current session, and asks the user otherwise. Ignored for the `/v2/logout` endpoint.
   *
   * @see {@link https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-auth-js/examples/logout.md#skipping-the-logout-confirmation-prompt Skipping the logout confirmation prompt}
   */
  logoutHint?: string;
  /**
   * Opaque value returned by Auth0 to `returnTo` after logout. It is part of the URL, so don't put
   * secrets in it. Ignored for the `/v2/logout` endpoint.
   */
  state?: string;
  /**
   * Which Auth0 logout endpoint to use.
   * - `'auto'` (default): `end_session_endpoint` when the tenant offers it, else `/v2/logout`
   * - `'oidc'`: always `end_session_endpoint`; throws `NotSupportedError` when the tenant does not offer it
   * - `'v2'`: always `/v2/logout`
   *
   * Any other value is treated as `'auto'`.
   */
  strategy?: 'auto' | 'oidc' | 'v2';
}

/**
 * Options for `AuthClient.verifyLogoutToken()`: the logout token to verify.
 *
 * @category Backchannel Logout
 */
export interface VerifyLogoutTokenOptions {
  /**
   * The logout token to verify.
   */
  logoutToken: string;
}

/**
 * The claims of a verified logout token: `sid`, `sub` and `iss`.
 *
 * @category Backchannel Logout
 */
export interface VerifyLogoutTokenResult {
  /**
   * The sid claim of the logout token.
   *
   * A logout token must carry `sid`, `sub` or both. This is declared as `string` for backward
   * compatibility, but it is `undefined` at runtime when the token has only `sub`, so check it
   * before use. It will be typed as optional in the next major version.
   */
  sid: string;
  /**
   * The sub claim of the logout token.
   *
   * A logout token must carry `sid`, `sub` or both. This is declared as `string` for backward
   * compatibility, but it is `undefined` at runtime when the token has only `sid`, so check it
   * before use. It will be typed as optional in the next major version.
   */
  sub: string;
  /**
   * The verified iss claim of the logout token.
   */
  iss?: string;
}

/**
 * An authorization detail of a Rich Authorization Request (RAR): an object with a `type` and any further fields that type defines.
 *
 * @see {@link https://auth0.com/docs/get-started/apis/configure-rich-authorization-requests Configure Rich Authorization Requests}
 *
 * @category Access Tokens
 */
export interface AuthorizationDetails {
  /** The type of the authorization detail, which defines the other fields it carries. */
  readonly type: string;
  readonly [parameter: string]: unknown;
}

/**
 * Represents the `act` (actor) claim in a token response (RFC 8693).
 *
 * Present when a token was issued via a delegation exchange, identifying the
 * acting party (e.g., an intermediate service) that performed the exchange on
 * behalf of the subject.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8693#section-4.1 RFC 8693 Section 4.1}
 * @category Token Exchange
 */
export interface ActClaim {
  /**
   * The subject identifier of the actor.
   */
  sub: string;
  [key: string]: unknown;
}

/**
 * The decoded claims of an ID token issued by Auth0.
 *
 * Extends the base `IDToken` (which carries the standard OIDC claims plus an index signature for
 * arbitrary claims) with explicit typings for Auth0-specific claims, so consumers get IntelliSense
 * without casting.
 *
 * @category Session
 */
export interface IDTokenClaims extends IDToken {
  /**
   * IPSIE SL1 `session_expiry` claim: the absolute Unix timestamp (seconds) at which the upstream
   * identity provider session expires. Present only for enterprise connections configured with
   * `id_token_session_expiry_supported: true`. Absent for other connections.
   */
  session_expiry?: number;
}

/**
 * Represents a successful token response from Auth0.
 *
 * Contains all tokens and metadata returned from Auth0 token endpoints,
 * including standard OAuth 2.0 tokens and optional OIDC tokens.
 *
 * @category Token Exchange
 */
export class TokenResponse {
  /**
   * The access token retrieved from Auth0.
   */
  accessToken: string;
  /**
   * The id token retrieved from Auth0.
   */
  idToken?: string;
  /**
   * The refresh token retrieved from Auth0.
   */
  refreshToken?: string;
  /**
   * The time at which the access token expires (Unix timestamp in seconds).
   */
  expiresAt: number;
  /**
   * The token lifetime in seconds, exactly as the server sent it in `expires_in`.
   * Undefined when the server did not send it. Prefer it over `expiresAt - now` when
   * you need the lifetime itself: `expiresAt` is rounded down to the second.
   */
  expiresIn?: number;
  /**
   * The scope of the access token.
   */
  scope?: string;
  /**
   * The claims of the id token.
   */
  claims?: IDTokenClaims;
  /**
   * The authorization details of the token response.
   */
  authorizationDetails?: AuthorizationDetails[];

  /**
   * The type of the token, lowercased: typically `'bearer'` or `'dpop'`. A session transfer token exchange returns `'n_a'`.
   */
  tokenType?: string;

  /**
   * A URI that identifies the type of the issued token (RFC 8693).
   *
   * @see {@link https://datatracker.ietf.org/doc/html/rfc8693#section-3 RFC 8693 Section 3}
   * @example "urn:ietf:params:oauth:token-type:access_token"
   */
  issuedTokenType?: string;

  /**
   * A new recovery code returned after verifying with a recovery code.
   * Only present when using the recovery-code MFA factor.
   */
  recoveryCode?: string;

  /**
   * The actor claim from a delegation token exchange (RFC 8693).
   *
   * Present when an `actorToken` was provided. Sourced from the ID token when
   * one is issued, or from the JWT access token in M2M flows where no ID token
   * is returned. Identifies the acting party on whose behalf the subject token
   * was exchanged.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8693#section-4.1 RFC 8693 Section 4.1}
   */
  act?: ActClaim;

  constructor(
    accessToken: string,
    expiresAt: number,
    idToken?: string,
    refreshToken?: string,
    scope?: string,
    claims?: IDTokenClaims,
    authorizationDetails?: AuthorizationDetails[]
  ) {
    this.accessToken = accessToken;
    this.idToken = idToken;
    this.refreshToken = refreshToken;
    this.expiresAt = expiresAt;
    this.scope = scope;
    this.claims = claims;
    this.authorizationDetails = authorizationDetails;
  }

  /**
   * Create a TokenResponse from a TokenEndpointResponse (openid-client).
   *
   * Populates all standard OAuth 2.0 token response fields plus RFC 8693 extensions.
   * Safely handles responses that may not include all optional fields (e.g., ID token,
   * refresh token, issued_token_type).
   *
   * @param response The TokenEndpointResponse from the token endpoint.
   * @returns A TokenResponse instance with all available token data.
   */
  static fromTokenEndpointResponse(response: TokenEndpointResponse & TokenEndpointResponseHelpers): TokenResponse {
    const claims = response.id_token ? response.claims() : undefined;

    const tokenResponse = new TokenResponse(
      response.access_token,
      Math.floor(Date.now() / 1000) + Number(response.expires_in),
      response.id_token,
      response.refresh_token,
      response.scope,
      claims,
      response.authorization_details
    );

    tokenResponse.tokenType = response.token_type;
    if (response.expires_in !== undefined && Number.isFinite(Number(response.expires_in))) {
      tokenResponse.expiresIn = Number(response.expires_in);
    }
    tokenResponse.issuedTokenType = (response as typeof response & { issued_token_type?: string }).issued_token_type;

    return tokenResponse;
  }
}

/**
 * Options for `AuthClient.backchannelAuthentication()`, which uses Client-Initiated Backchannel Authentication (CIBA): the binding message and the user to authenticate, and optionally an expiry, authorization details and authorization parameters.
 *
 * @category Backchannel Authentication
 */
export interface BackchannelAuthenticationOptions {
  /**
   * Human-readable message to be displayed at the consumption device and authentication device.
   * This allows the user to ensure the transaction initiated by the consumption device is the same that triggers the action on the authentication device.
   */
  bindingMessage: string;
  /**
   * The login hint to inform which user to use.
   */
  loginHint: {
    /**
     * The `sub` claim of the user that is trying to login using Client-Initiated Backchannel Authentication, and to which a push notification to authorize the login will be sent.
     */
    sub: string;
  };
  /**
   * Set a custom expiry time for the CIBA flow in seconds. Defaults to 300 seconds (5 minutes) if not set.
   */
  requestedExpiry?: number;
  /**
   * Optional authorization details to use Rich Authorization Requests (RAR).
   * @see https://auth0.com/docs/get-started/apis/configure-rich-authorization-requests
   */
  authorizationDetails?: AuthorizationDetails[];
  /**
   * Authorization Parameters to be sent with the authorization request.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Envelope returned when a method is called with `fullResponse: true`.
 * Contains the operation result alongside the raw HTTP `Response` of the
 * request, enabling callers to inspect status, headers, and body. The result
 * is token data for the token methods, the created user for `signUp`, a
 * confirmation message for `changePassword`, and `undefined` for the
 * passwordless send methods.
 *
 * The `response` field is a clone of the `Response` object the runtime
 * produced — so callers can read headers, clone the body, or check `ok` via
 * the native `Response` API.
 *
 * @see {@link FullResponseOption}
 * @category Configuration
 */
// Must stay in sync with @auth0/auth0-server-js types.ts ApiResponse<T> — same name chosen for Option-B rename-free evolution.
export interface ApiResponse<T> {
  /** The result of the operation, parsed from the response. */
  data: T;
  /** The raw HTTP response of the request. */
  response: Response;
}

/**
 * Mixin intersected into overload signatures for methods that support the
 * opt-in response envelope. NOT added as a field to individual option
 * interfaces; intersected at the call site only.
 *
 * @remarks
 * Pass `fullResponse: true` as a literal, not a variable. Using spread —
 * `{ ...opts, fullResponse: true }` — widens `true` to `boolean`, causing
 * TypeScript overload resolution to fall back to the bare return type. Fix:
 * pass `{ ...opts, fullResponse: true as const }` or include `fullResponse`
 * as an inline literal in the options object.
 *
 * **Performance consideration:** When `fullResponse: true` is requested and
 * a cached token is still valid, the cache is bypassed to force a token-endpoint
 * round-trip. The HTTP `Response` can only come from a live network call,
 * so repeated calls with this flag on a hot cache will trigger repeated exchanges.
 *
 * @see {@link ApiResponse}
 * @category Configuration
 */
export interface FullResponseOption {
  /** Set to `true` to get an {@link ApiResponse} envelope, with the raw HTTP response, instead of the bare result. */
  fullResponse?: true;
}

/**
 * Options for retrieving user information from the /userinfo endpoint.
 *
 * @category Session
 */
export interface GetUserInfoOptions {
  /** The access token to send to the /userinfo endpoint. */
  accessToken: string;
  /**
   * Expected `sub` claim. When provided, the returned subject is validated
   * against it (OIDC subject-consistency check). Omit to skip the check
   * (default, matching node-auth0 behavior).
   *
   * If you have a known `sub` from a session or ID token, it is recommended
   * to pass it here to guard against token substitution.
   */
  expectedSubject?: string;
}

/**
 * OIDC standard user information claims returned from the /userinfo endpoint.
 * This is an auth0-owned interface (NOT a re-export of openid-client's UserInfoResponse)
 * to ensure stability across openid-client version upgrades.
 *
 * The `sub` claim is always present (required by OIDC when `openid` scope is used).
 * All other standard claims are optional and presence depends on requested scopes and
 * user profile data.
 *
 * @category Session
 */
export interface UserInfoResponse {
  // OIDC Required Claim
  /** The unique identifier of the user. */
  sub: string;

  // OIDC Standard Optional Claims (scope-dependent)
  /** The full name of the user. */
  name?: string;
  /** The nickname of the user. */
  nickname?: string;
  /** The email address of the user. */
  email?: string;
  /** Whether the email address of the user has been verified. */
  email_verified?: boolean;
  /** Unix timestamp (seconds) of the last update of the profile of the user. */
  updated_at?: number;
  /** The given (first) name of the user. */
  given_name?: string;
  /** The family (last) name of the user. */
  family_name?: string;
  /** The middle name of the user. */
  middle_name?: string;
  /** The preferred username of the user. */
  preferred_username?: string;
  /** The URL of the profile page of the user. */
  profile?: string;
  /** The URL of the profile picture of the user. */
  picture?: string;
  /** The URL of the website of the user. */
  website?: string;
  /** The gender of the user. */
  gender?: string;
  /** The birthdate of the user, as `YYYY-MM-DD`. The year can be `0000` when unknown, and `YYYY` alone is also valid (OpenID Connect Core 1.0). */
  birthdate?: string;
  /** The time zone of the user, for example `Europe/Paris`. */
  zoneinfo?: string;
  /** The locale of the user, for example `en-US`. */
  locale?: string;
  /** The phone number of the user. */
  phone_number?: string;
  /** Whether the phone number of the user has been verified. */
  phone_number_verified?: boolean;
  /** The postal address of the user. */
  address?: {
    formatted?: string;
    street_address?: string;
    locality?: string;
    region?: string;
    postal_code?: string;
    country?: string;
  };

  // Catch-all for Auth0-custom claims and future standard extensions
  [key: string]: unknown;
}
