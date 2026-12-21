import type {
  ActClaim,
  AuthorizationDetails,
  BuildLogoutUrlOptions,
  DiscoveryCacheOptions,
  ExchangeProfileOptions,
  GetTokenByPasskeyOptions,
  PasskeyLoginChallengeOptions,
  PasskeyLoginChallengeResponse,
  PasskeySignupChallengeOptions,
  PasskeySignupChallengeResponse,
  TelemetryConfig,
} from '@auth0/auth0-auth-js';
export type { ApiResponse, FullResponseOption } from '@auth0/auth0-auth-js';

export type {
  DiscoveryCacheOptions,
  PasskeyCredentialResponse,
  PasskeyCreationOptions,
  PasskeyRequestOptions,
  SignUpOptions,
  ChangePasswordOptions,
  SignUpResult,
} from '@auth0/auth0-auth-js';

// The passkey types below are declared here instead of re-exported under another name, so that the
// method signatures in the type declarations use names that can be imported from this package.
// `@interface` makes TypeDoc list their fields, because the auth-js types they point to are not in this reference.

/**
 * Options for `passkey.startSignup()` and `passkey.register()`: at least one of `email`, `phoneNumber` or
 * `username`, and optionally `name`, `givenName`, `familyName`, `nickname`, `picture`, `userMetadata`,
 * `realm`, `organization` and `deliveryMethod`.
 *
 * @category Passkeys
 */
export type PasskeyRegisterOptions = PasskeySignupChallengeOptions;

/**
 * Result of `passkey.register()`.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyRegisterResponse = PasskeySignupChallengeResponse;

/**
 * Options for `passkey.startLogin()` and `passkey.challenge()`.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyChallengeOptions = PasskeyLoginChallengeOptions;

/**
 * Result of `passkey.challenge()`.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyChallengeResponse = PasskeyLoginChallengeResponse;

/**
 * Options for `passkey.getToken()`.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyGetTokenOptions = GetTokenByPasskeyOptions;

/**
 * Resolves the Auth0 custom domain at runtime using request-specific context.
 *
 * Should return a custom domain hostname (for example,
 * `brand-1.custom-domain.com`) without protocol.
 *
 * The resolver receives a context object from SDK method calls (typically
 * the same `storeOptions` object passed by the application).
 * Resolved custom domains must be trusted and must belong to the same Auth0 tenant.
 * Do not derive the returned domain directly from untrusted request input.
 *
 * The resolver must return a non-empty domain string. If it returns `null`,
 * `undefined`, or an empty string at runtime, the SDK throws
 * `InvalidConfigurationError`.
 *
 * @category Configuration
 */
export type DomainResolver<TStoreOptions> = (context?: TStoreOptions) => Promise<string> | string;

export type { TelemetryConfig } from '@auth0/auth0-auth-js';

/**
 * Options for creating a {@link ServerClient}.
 *
 * `domain`, `clientId` and `transactionStore` are required. Add a `clientSecret` or a
 * `clientAssertionSigningKey` to authenticate the client, and a `stateStore` to keep user sessions.
 *
 * @category Configuration
 */
export interface ServerClientOptions<TStoreOptions = unknown> {
  /**
   * The Auth0 domain of your tenant or custom domain, for example `example.us.auth0.com`, or a {@link DomainResolver}
   * to resolve the domain per request, for multiple custom domains.
   *
   * Either a host, or a URL. The path of a URL is ignored, unless `keepDomainPath` is set. Discovery uses
   * `https`, except for an `http` URL in static mode with `allowInsecureRequests`; see `allowInsecureRequests`
   * for the endpoints listed in the discovery document.
   */
  domain: string | DomainResolver<TStoreOptions>;
  /**
   * The client ID of your Auth0 application.
   */
  clientId: string;
  /**
   * The client secret of your Auth0 application. Use it, or `clientAssertionSigningKey`, to authenticate
   * the client at the token endpoint.
   */
  clientSecret?: string;
  /**
   * The private key used to sign the client assertion for `private_key_jwt` client authentication.
   * Use it instead of `clientSecret`.
   */
  clientAssertionSigningKey?: string | CryptoKey;
  /**
   * The algorithm used to sign the client assertion, for example `RS256`. Used with `clientAssertionSigningKey`.
   */
  clientAssertionSigningAlg?: string;
  /**
   * Default authorization parameters, such as `audience`, `scope` and `redirect_uri`, sent with every login.
   * Parameters passed to a single login override these. Not every flow reads all of them: `completePasswordless()`
   * uses only `audience` and `scope`, and a passwordless magic link needs its own `redirectUri`.
   */
  authorizationParams?: AuthorizationParameters;
  /**
   * Default organization for all interactive login flows from this client.
   * Can be an organization ID (e.g. `org_abc123`) or an organization name (e.g. `acme-corp`).
   * A per-login value in {@link StartInteractiveLoginOptions} overrides this.
   */
  organization?: string;
  /**
   * Options for caching the OpenID Connect discovery document and JWKS.
   */
  discoveryCache?: DiscoveryCacheOptions;
  /**
   * Identifier (and cookie name, for cookie-backed stores) under which the login transaction is kept
   * between the redirect to Auth0 and the callback.
   *
   * @default '__a0_tx'
   */
  transactionIdentifier?: string;
  /**
   * Identifier (and cookie name, for cookie-backed stores) under which the user session is kept.
   *
   * @default '__a0_session'
   */
  stateIdentifier?: string;
  /**
   * When `true`, each interactive login and passwordless magic link keeps its transaction under
   * `${transactionIdentifier}${state}` (the identifier owns its separator), so concurrent logins, for
   * example in several browser tabs, don't overwrite one another. The link-user and unlink-user flows
   * carry no `state` and keep using `transactionIdentifier` as is.
   *
   * With the flag on, every interactive login sends a random `state`, which replaces any
   * `authorizationParams.state`, and checks it on the callback. `CookieTransactionStore` deletes the
   * oldest state-scoped cookies of one `transactionIdentifier` first, until their total with the new cookie is
   * under 3,500 bytes. That is a threshold, not a limit: the cookie being written is never deleted, so the total
   * can stay above it when that cookie alone is larger. A failed callback deletes its transaction. A transaction
   * started before the flag was turned on still completes. With the flag off, logins behave as before: no `state` is generated, and a failed callback
   * leaves its transaction.
   *
   * @default false
   */
  enableParallelTransactions?: boolean;
  /**
   * Identifier (and cookie name, for cookie-backed stores) used for the anonymous session.
   *
   * Default: `__a0_anon`. This is the SDK's own store on your application's domain. It is
   * unrelated to the `auth0_anon` cookie Auth0 sets on the Auth0 domain.
   */
  anonymousSessionIdentifier?: string;
  /**
   * Identifier (and cookie name, for cookie-backed stores) used for the passkey transaction that
   * `passkey.startSignup()` and `passkey.startLogin()` keep in the `transactionStore` until
   * `passkey.complete()`.
   *
   * Default: `__a0_passkey_tx`. It must not be a prefix of `transactionIdentifier`, `stateIdentifier` or
   * (when an `anonymousStore` is configured) `anonymousSessionIdentifier`, and none of them may be a prefix
   * of it; the passkey methods that use it throw `InvalidConfigurationError` otherwise.
   */
  passkeyTransactionIdentifier?: string;
  /**
   * Optional, custom Fetch implementation to use.
   */
  customFetch?: typeof fetch;
  /**
   * Seconds before `expiresAt` at which a cached access token counts as expired and is
   * refreshed. Default `0` (served until it expires). Must be a finite number >= 0.
   *
   * Applies to the cached tokens served by `getAccessToken`, `getAccessTokenForConnection` and
   * `anonymous.getAccessToken`. Use it so a token does not expire between being served and
   * reaching the API (latency, clock skew). It only moves a renewal earlier, so it applies when the method can renew:
   * - `getAccessToken`: when the session has a refresh token that this call may use. Otherwise a cached token is
   *   served until it expires.
   * - `getAccessTokenForConnection`: when there is a token to exchange. Otherwise a cached connection token is served
   *   until it expires.
   * - `anonymous.getAccessToken`: always; it renews with the anonymous session token.
   */
  tokenRefreshBuffer?: number;
  /**
   * Allows `http` for the authorization server, for local development and tests against a mock server (for
   * example `domain: 'http://localhost:3000'`). Every request to the authorization server is then allowed over
   * `http`. This includes `http` endpoints listed in the discovery document, even when `domain` uses `https`.
   * Static mode only: a value returned by a {@link DomainResolver} always uses `https`. The Enterprise Connect
   * domain lookup (WebFinger) always uses `https`. Do not enable it in production.
   *
   * @default false
   */
  allowInsecureRequests?: boolean;
  /**
   * Keeps the path of a `domain` URL (static or returned by a {@link DomainResolver}), for an issuer that is
   * not at the root of its host, such as `https://myorg.okta.com/oauth2/default`. Discovery then uses
   * `<issuer>/.well-known/openid-configuration`, and the path is part of the session's domain, so two issuers
   * on one host keep separate sessions.
   *
   * When not set, the path is ignored and the host is used, as before.
   *
   * @default false
   */
  keepDomainPath?: boolean;
  /**
   * Optional time limit, in milliseconds, for each HTTP request the client makes to Auth0: discovery, token
   * endpoint and other API requests, the JWKS fetch used to verify logout tokens, and the Enterprise Connect
   * domain lookup.
   *
   * When not set, this library adds no limit and the underlying libraries keep their own behavior.
   * The limit applies to every individual request, not to a whole operation, so a retried request (for
   * example a DPoP nonce retry) gets a new limit. A per-request `customFetch` gets it only on token endpoint and
   * other openid-client requests, as `init.signal`, so it applies only if that fetch passes the signal on; other
   * API requests (MFA list/enroll/challenge, passkey register/challenge, passwordless start, database sign-up and
   * change-password) made with a per-request `customFetch` get no limit. Must be a positive integer.
   */
  httpTimeout?: number;
  /**
   * Optional offset, in seconds, between this server's clock and Auth0's (positive when this clock is behind).
   * Passed to the underlying `AuthClient`: it shifts the `iat` of the DPoP proofs this client creates, and is
   * applied when the `exp`, `nbf` and, when `maxAge` is set, `auth_time` claims of ID tokens in token responses
   * are checked. Defaults to `0`. Must be a finite number.
   */
  clockSkew?: number;
  /**
   * Optional tolerance, in seconds, for the `exp`, `nbf` and, when `maxAge` is set, `auth_time` claims of ID
   * tokens in token responses. Passed to the underlying `AuthClient`. Defaults to 30. `maxAge` is a security
   * setting: a larger tolerance widens the accepted login age by the same amount. Must be a finite,
   * non-negative number.
   */
  clockTolerance?: number;
  /**
   * The store for login transactions, which live from the redirect to Auth0 until the callback.
   * Use {@link CookieTransactionStore} for the cookie-backed default.
   */
  transactionStore: TransactionStore<TStoreOptions>;
  /**
   * The state store for persisting session state. Required for non-Enterprise Connect mode.
   * When `enterpriseConnect: true`, the state store is not needed (Auth0 does not manage a session).
   */
  stateStore?: StateStore<TStoreOptions>;
  /**
   * Store for anonymous sessions. Required to use the `anonymous` sub-client; accessing
   * `serverClient.anonymous` without it throws `InvalidConfigurationError`.
   *
   * Pass a {@link StatelessAnonymousStore} for the cookie-backed default.
   */
  anonymousStore?: AnonymousStore<TStoreOptions>;

  /**
   * Whether the anonymous session is discarded once the visitor logs in. Default: `true`.
   *
   * An anonymous session holds a bearer credential for the anonymous identity that stays
   * valid for 30 days by default. Once the visitor has authenticated, that credential has
   * no purpose: leaving it behind keeps a cookie on every request and lets
   * `anonymous.getAccessToken()` keep minting anonymous tokens for someone who is logged
   * in. So every method that establishes a user session drops the anonymous session
   * afterwards.
   *
   * The drop is best-effort and happens after the user session is written, so it can never
   * fail a login.
   *
   * Set this to `false` when you need the anonymous identity on a later request — for
   * example to merge a guest cart in a background job — and call
   * `serverClient.anonymous.logout()` yourself once you are done with it. With the default
   * `true`, read `serverClient.anonymous.getSession()` **before** completing the login:
   *
   * ```typescript
   * const anonymousSession = await serverClient.anonymous.getSession(storeOptions);
   * await serverClient.completeInteractiveLogin(url, storeOptions);
   * if (anonymousSession?.sub) {
   *   await mergeGuestCart(anonymousSession.sub);
   * }
   * ```
   *
   * `anonymousSessionLinked` in the result of `completeInteractiveLogin` tells whether that anonymous
   * session is the one the login was started with.
   *
   * Has no effect when no `anonymousStore` is configured. `serverClient.logout()` clears the
   * anonymous session regardless of this setting; see {@link ServerClient.logout} for the one
   * resolver-mode exception.
   */
  clearAnonymousSessionOnLogin?: boolean;

  /**
   * Indicates whether the SDK should use the mTLS endpoints.
   *
   * When set to `true`, using a `customFetch` is required, and the discovery document must advertise
   * `mtls_endpoint_aliases.token_endpoint`. Otherwise the underlying `AuthClient` throws a `NotSupportedError`
   * with the code `mtls_endpoint_aliases_missing` and sends nothing to the token endpoint; for example,
   * `completeInteractiveLogin()` rejects with that error and saves no session.
   */
  useMtls?: boolean;

  /**
   * Optional telemetry configuration.
   * Telemetry is enabled by default and sends the Auth0-Client header with package name and version.
   */
  telemetry?: TelemetryConfig;

  /**
   * Set to true when using Enterprise Connect.
   *
   * Auth0 acts as a pure SSO relay — it authenticates the user via the enterprise
   * IdP and hands back an ID token, but holds no session and issues no refresh
   * tokens. Any method that depends on an Auth0-managed session or refresh token
   * throws a clear error instead of returning null silently.
   *
   * Works with a static `domain` or a `DomainResolver`. With a resolver, the domain is
   * resolved per request (WebFinger discovery, `/authorize`, logout); the `authClient`
   * getter remains static-domain only.
   */
  enterpriseConnect?: true;
}

/**
 * The claims of the logged-in user, taken from the ID token.
 *
 * Besides the standard claims below, it carries any other claim of the ID token, including custom claims.
 *
 * @category Session
 */
export interface UserClaims {
  /** The unique identifier of the user, as issued by Auth0. */
  sub: string;
  /** The full name of the user. */
  name?: string;
  /** The nickname of the user. */
  nickname?: string;
  /** The given (first) name of the user. */
  given_name?: string;
  /** The family (last) name of the user. */
  family_name?: string;
  /** The URL of the profile picture of the user. */
  picture?: string;
  /** The email address of the user. */
  email?: string;
  /** Whether the email address of the user has been verified. */
  email_verified?: boolean;
  /** The ID of the organization the user logged in to, when the login used an organization. */
  org_id?: string;
  /** The name of the organization the user logged in to, when the login used an organization. */
  org_name?: string;

  /**
   * The actor (`act`) claim, present when the session was established via impersonation
   * (e.g. Custom Token Exchange Session Transfer). Identifies the acting party — read it
   * to drive UI such as an impersonation banner.
   */
  act?: ActClaim;

  [key: string]: unknown;
}

/**
 * Parameters sent to Auth0's `/authorize` endpoint. Any other parameter you add is sent as is, except those the
 * SDK sets itself: `client_id`, `code_challenge` and `code_challenge_method`, and `state` when
 * `enableParallelTransactions` is on, which replaces `state` here.
 * To carry your own data through the login, use `appState`.
 *
 * @category Login & Logout
 */
export interface AuthorizationParameters {
  /**
   * The space-separated scopes to request, for example `openid profile email offline_access`.
   */
  scope?: string;
  /**
   * The API audience of the access token. A call that passes the `audience` key as `undefined` requests no audience,
   * and the audience set on the client is not used.
   */
  audience?: string;
  /**
   * The URL Auth0 redirects back to after login. Must be one of the application's Allowed Callback URLs.
   */
  redirect_uri?: string;
  /**
   * The organization to log the user into. Prefer the first-class `organization`
   * option on {@link StartInteractiveLoginOptions} / {@link ServerClientOptions};
   * this is supported for backwards compatibility.
   */
  organization?: string;
  /**
   * Selects the Experiment Center experiment to override for this authorization
   * request, bypassing the server-side deterministic assignment. Use together
   * with `variation_id` to force a specific variant.
   *
   * Pass per-call via `startInteractiveLogin` rather than at client construction
   * time, so the override does not apply to every login.
   */
  experiment_id?: string;
  /**
   * The variation to assign the user to within the experiment identified by
   * `experiment_id`. The override applies to this request only — the next login
   * without these params reverts to normal server-side assignment.
   * Requires `experiment_id`.
   */
  variation_id?: string;
  /**
   * Scopes the experiment override to a specific segment for this authorization
   * request. Requires `experiment_id`. Only needed when the experiment uses
   * segment targeting.
   */
  segment_id?: string;

  [key: string]: unknown;
}

/**
 * An access token for an API, with the audience, scope and expiry it was issued for.
 *
 * @category Access Tokens
 */
export interface TokenSet {
  /** The identifier of the API the access token is for. */
  audience: string;
  /** The access token. */
  accessToken: string;
  /**
   * The scope Auth0 granted. It can lack a scope that was asked for: Auth0 narrows a grant without
   * an error, so check it before using the token.
   */
  scope: string | undefined;
  /** Unix timestamp (seconds) at which the access token expires. */
  expiresAt: number;
  /**
   * @internal Cache key only, on token sets held in the session. The scope that was asked for when the
   * token was saved, present when it differs from the granted `scope`. Never set on the token set that
   * `getAccessToken()` returns, but `getSession()` returns the token sets as they are stored, so it shows this field
   * there; it is not part of the typed API. `scope` is authoritative for what the token actually carries.
   */
  requestedScope?: string;

  /**
   * The token type returned by the authorization server, lowercased by the underlying OAuth
   * client: `"bearer"` or `"dpop"`. Use it to choose the `Authorization` scheme; compare it
   * case-insensitively. With DPoP the server can still decline to bind and return a Bearer token.
   *
   * `undefined` for tokens stored before this field existed, until their next refresh.
   * Never set on tokens returned by `anonymous.createSession()` or `anonymous.getAccessToken()`;
   * anonymous tokens are always Bearer.
   */
  tokenType?: string;
}

/**
 * An access token issued for a connection of the user, such as a social or enterprise connection,
 * with the connection it was issued for.
 *
 * @category Access Tokens
 */
export interface ConnectionTokenSet {
  /** The access token for the connection. */
  accessToken: string;
  /** The space-separated scopes the access token was granted, if any. */
  scope: string | undefined;
  /** Unix timestamp (seconds) at which the access token expires. */
  expiresAt: number;
  /** The name of the connection the access token is for. */
  connection: string;
  /** The login hint the access token was requested with, if any. */
  loginHint?: string;
}

/**
 * An anonymous access token as held in the anonymous store.
 *
 * Auth0 may grant fewer scopes than requested for an anonymous caller. `scope` is what
 * was actually granted — always check it before using the token. `requestedScope` is
 * an internal cache key and is not meaningful to application code.
 *
 * @category Anonymous Sessions
 */
export interface AnonymousTokenSet extends TokenSet {
  /**
   * @internal Cache key only. Present when Auth0 granted fewer scopes than were requested.
   * `scope` is authoritative for what the token actually carries.
   */
  requestedScope?: string;
}

/**
 * An anonymous session, as exposed to the application by
 * {@link ServerAnonymousClient.getSession}.
 *
 * Deliberately does NOT carry the anonymous session token. That token is a long-lived
 * bearer credential for the anonymous identity and is kept inside the SDK's anonymous
 * store, in the same way the refresh token of a user session is never handed to
 * application code by `getAccessToken()`.
 *
 * @category Anonymous Sessions
 */
export interface AnonymousSessionData {
  /**
   * The anonymous identity, in the form `anon@<uuid>`. This is the `sub` claim of every
   * anonymous access token minted for this session, so it is the key to use for anything
   * you store for the visitor before they log in (a guest cart, for instance).
   *
   * Captured from the first anonymous access token at creation. `undefined` when that token
   * could not be read, which happens when the resource server has token encryption
   * (`token_encryption`) enabled: the access token is then an encrypted JWE and nothing
   * outside the API can read its claims. For such an audience the anonymous `sub` is not
   * obtainable through this SDK, so treat it as optional in any merge path.
   */
  sub?: string;
  /**
   * The metadata attached to the anonymous identity at creation, as it was sent to Auth0.
   *
   * Kept here so the application does not have to shadow what it just supplied. Metadata is
   * write-once, so this value cannot go stale.
   */
  metadata?: Record<string, string>;
  /**
   * Unix timestamp (seconds) at which this anonymous session was created by the SDK.
   *
   * The cookie lifetime is anchored to this value, so renewing an access token never
   * extends the anonymous session.
   */
  createdAt: number;
  /**
   * Unix timestamp (seconds) at which the anonymous session itself expires (30 days by
   * default, tenant-configurable).
   *
   * When Auth0 sends `session_expires_in` on the anonymous token response, this is the absolute
   * expiry computed from it, and the store caps the session lifetime at it. When the response
   * omits it, this is `undefined` and the store uses its configured lifetime, measured from
   * {@link AnonymousSessionData.createdAt}.
   */
  sessionTokenExpiresAt?: number;
  /**
   * Anonymous access tokens held for this session, cached per audience and requested scope.
   */
  tokenSets: AnonymousTokenSet[];
  /**
   * The Auth0 domain the anonymous session was created against. Used in resolver
   * (multi-tenant) mode to make sure a session is never reused across tenants.
   */
  domain?: string;
  [key: string]: unknown;
}

/**
 * The anonymous session as persisted by an {@link AnonymousStore}. Adds the session
 * token, which never leaves the SDK.
 *
 * @category Anonymous Sessions
 */
export interface AnonymousStateData extends AnonymousSessionData {
  /**
   * The opaque handle for the anonymous identity, returned once by Auth0 at creation
   * and never reissued. Used to re-mint anonymous access tokens.
   */
  sessionToken: string;
}

/**
 * Bookkeeping the SDK keeps next to the session, never handed to application code by `getSession()`.
 *
 * @category Session
 */
export interface InternalStateData {
  /** The ID of the session, taken from the `sid` claim of the ID token. */
  sid: string;
  /** Unix timestamp (seconds) at which the session was created. */
  createdAt: number;
  /**
   * The audience label of the session's refresh token: the audience the login that issued it was stored under. Auth0
   * issues a refresh that sends no audience for this audience, and rotation does not change it. Set only when it is
   * known, so it is absent on sessions from before it existed and after a write that could not tell.
   */
  refreshTokenAudience?: string;
  /**
   * A fingerprint of the refresh token `refreshTokenAudience` describes. When it no longer matches `refreshToken`,
   * something replaced the token without updating the audience, and the audience is ignored.
   */
  refreshTokenFingerprint?: string;
}

/**
 * The session as persisted by a {@link StateStore}: the {@link SessionData} plus the internal bookkeeping.
 *
 * @category Session
 */
export interface StateData extends SessionData {
  /** The internal bookkeeping of the SDK, such as the session ID and its creation time. */
  internal: InternalStateData;
}

/**
 * The session of a logged-in user, as returned by `getSession()`.
 *
 * It never carries the internal bookkeeping of the SDK. See {@link StateData} for what the store persists.
 *
 * @category Session
 */
export interface SessionData {
  /** The claims of the logged-in user, or `undefined` when the session has none. */
  user: UserClaims | undefined;
  /** The ID token of the user, if it was kept. */
  idToken: string | undefined;
  /** The refresh token of the user, if one was issued, for example with the `offline_access` scope. */
  refreshToken: string | undefined;
  /** The access tokens held for this session, one per audience and scope. */
  tokenSets: TokenSet[];
  /** The access tokens held for this session for connections, such as social connections. */
  connectionTokenSets?: ConnectionTokenSet[];
  /** The Auth0 domain the session was created against, which keeps a session from being reused across domains. */
  domain?: string;
  /**
   * IPSIE SL1 `session_expiry` ceiling for this session, as an absolute Unix timestamp in
   * seconds. Present only when the user logged in through an enterprise connection configured
   * with `id_token_session_expiry_supported: true`. When set, the SDK treats the session as
   * expired once this time is reached (minus a small leeway) and forces re-authentication.
   * Absent for database/social logins, connections without the option, and sessions created
   * before this feature — those behave unchanged.
   */
  sessionExpiresAt?: number;
  [key: string]: unknown;
}

/**
 * The state kept for a login or other flow between the request that starts it and the request that
 * completes it. See {@link TransactionStore}.
 *
 * @category Session Stores & Cookies
 */
export interface TransactionData {
  /** The audience of the access token requested by the flow, if any. */
  audience?: string;
  /**
   * PKCE code verifier for interactive (authorization-code) logins. Optional because
   * magic-link transactions are bound by anti-forgery `state` only and register no PKCE
   * challenge, so they persist no verifier.
   */
  codeVerifier?: string;
  /** The Auth0 domain the flow was started against. */
  domain?: string;
  /**
   * The organization requested at login, carried across the redirect so the
   * returned ID token's organization claim can be validated at callback.
   */
  organization?: string;
  /**
   * The scope sent in the authorize request (interactive login and magic link). Saved with the token at the
   * callback as the scope that was asked for, so the token is found again when Auth0 granted fewer scopes.
   * Absent on transactions started before this field existed; the token is then matched on its granted scope.
   */
  scope?: string;
  /**
   * OAuth `state` for this transaction, sent in the authorize request and checked as the `expectedState` of
   * the token exchange. A passwordless magic link always has one. An interactive login has one only with
   * `enableParallelTransactions`, which also scopes the identifier with it (`${transactionIdentifier}${state}`).
   * Absent on link-user and unlink-user transactions.
   */
  state?: string;
  /**
   * Unix timestamp (seconds) after which the entry can no longer be used. Set on passkey
   * transactions, which live only as long as the Auth0 auth session. `CookieTransactionStore`
   * lets the cookie expire at this time (never later than its usual hour), and a custom store
   * should not keep the entry longer either. With `enableParallelTransactions`, also set on login and
   * magic-link transactions (an hour after they start), so a custom store can drop abandoned ones.
   * Otherwise absent on redirect-login transactions.
   */
  expiresAt?: number;
  /**
   * SHA-256 digest, hex encoded, of the anonymous session token that `startInteractiveLogin` sent a
   * transfer ticket for. Present only when a ticket was sent; the token itself is never stored. Checked
   * at callback to report `anonymousSessionLinked`.
   */
  anonymousSessionRef?: string;
  /**
   * The effective `max_age` (in seconds) sent on the authorization request, if any. Carried across
   * the redirect so the ID token's `auth_time` can be checked against it (plus the clock tolerance: 30
   * seconds unless `clockTolerance` is set) at callback. Set only for a usable `max_age`: a non-negative whole number, or a string
   * of digits. Any other value (blank, fractional, negative, non-numeric) is still sent but not enforced
   * at callback.
   */
  maxAge?: number;
  [key: string]: unknown;
}

/**
 * The base contract of every store: save, read and remove one entry by identifier.
 *
 * @category Session Stores & Cookies
 */
export interface AbstractDataStore<TData, TStoreOptions = unknown> {
  /**
   * Saves the entry under `identifier`, replacing an existing one.
   *
   * @param identifier The key of the entry, which is the cookie name for cookie-backed stores.
   * @param state The data to save.
   * @param removeIfExists Whether to remove an existing entry with the same identifier first.
   * @param options Framework-specific options, for example the request and response objects.
   */
  set(identifier: string, state: TData, removeIfExists?: boolean, options?: TStoreOptions): Promise<void>;

  /**
   * Reads the entry saved under `identifier`.
   *
   * @param identifier The key of the entry.
   * @param options Framework-specific options, for example the request and response objects.
   * @returns The entry, or `undefined` when there is none.
   */
  get(identifier: string, options?: TStoreOptions): Promise<TData | undefined>;

  /**
   * Removes the entry saved under `identifier`.
   *
   * @param identifier The key of the entry.
   * @param options Framework-specific options, for example the request and response objects.
   */
  delete(identifier: string, options?: TStoreOptions): Promise<void>;
}

/**
 * Claims used to identify sessions for Backchannel Logout.
 *
 * `iss` is the verified issuer of the logout token, passed in both static and resolver mode
 * so a store can delete only the sessions of the issuer that sent the logout. It is the full
 * issuer URL, `https://<domain>/` (the same form as `user.iss`), not the bare host kept in a
 * session's `domain`: a store that compares `iss` with `domain` must normalise one of them,
 * otherwise nothing matches and no session is deleted. It is optional for backward
 * compatibility: static mode only gets it from an `@auth0/auth0-auth-js` whose
 * `verifyLogoutToken` returns it.
 *
 * @category Backchannel Logout
 */
export type LogoutTokenClaims = { sub?: string; sid?: string; iss?: string };

/**
 * Store for user sessions. Use {@link StatelessStateStore} for the cookie-backed default or
 * {@link StatefulStateStore} to keep sessions in your own backend.
 *
 * @category Session Stores & Cookies
 */
export interface StateStore<TStoreOptions = unknown> extends AbstractDataStore<StateData, TStoreOptions> {
  /**
   * Removes the sessions that match the claims of a Backchannel Logout token.
   *
   * @param claims The `sub`, `sid` and `iss` claims of the logout token.
   * @param options Framework-specific options, for example the request and response objects.
   */
  deleteByLogoutToken(claims: LogoutTokenClaims, options?: TStoreOptions): Promise<void>;
}

/**
 * Store for transactions: the short-lived state kept from the request that starts a flow until the
 * request that completes it.
 *
 * Implementations must key entries by `identifier` and keep every property of the `TransactionData`
 * they receive. The passkey methods keep their own entry, under `passkeyTransactionIdentifier`, next to
 * the redirect-login one, so a store that ignores `identifier` lets one flow replace or read the other's
 * entry. A passkey entry carries an `expiresAt` and should not be kept past it.
 *
 * Entries hold secrets, such as the passkey `authSession`, and the domain that the SDK sends the client
 * credentials to when it completes the flow. Keep them on the server, or encrypt and authenticate them, as
 * `AbstractTransactionStore` does.
 *
 * After the token exchange, `passkey.complete()` deletes or updates its entry on a best-effort basis and
 * does not report a store error: after a success, Auth0 has already issued the tokens, so the login still
 * succeeds; after a failed exchange, the original error is thrown. Log or monitor failures inside the
 * store. A used entry left behind is harmless: Auth0 rejects its auth session if it is sent again, the
 * next passkey start replaces it, and it expires at its `expiresAt`. An update that fails after a wrong
 * one-time code keeps the earlier list of identifiers, so the next `complete()` call also needs the codes
 * Auth0 has already accepted.
 *
 * @category Session Stores & Cookies
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface TransactionStore<TStoreOptions = unknown> extends AbstractDataStore<TransactionData, TStoreOptions> {}

/**
 * Store for anonymous sessions.
 *
 * Separate from the state store on purpose: an anonymous session is not a user session.
 * Writing one into the state store would make `getSession()` and `getUser()` return
 * something for a visitor who has not logged in, which every framework integration reads
 * as "authenticated".
 *
 * Use {@link StatelessAnonymousStore} for the cookie-backed default, or implement this
 * interface to keep anonymous sessions in your own backend.
 *
 * @category Anonymous Sessions
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface AnonymousStore<TStoreOptions = unknown>
  extends AbstractDataStore<AnonymousStateData, TStoreOptions> {}

/**
 * Options for the stores that encrypt what they keep.
 *
 * @category Session Stores & Cookies
 */
export interface EncryptedStoreOptions {
  /**
   * The secret(s) to use for encryption and decryption. Can be a single string or an array of strings for secret rotation support.
   * When using an array of secrets, the first one is used for encryption, while all secrets are tried, in-order, for decryption.
   */
  secret: string | string[];
}

/**
 * Options for `ServerClient.startInteractiveLogin()`.
 *
 * @category Login & Logout
 */
export interface StartInteractiveLoginOptions<TAppState = unknown> {
  /**
   * Whether to use Pushed Authorization Requests (PAR), which send the authorization parameters to Auth0
   * in a back-channel request instead of the browser URL.
   */
  pushedAuthorizationRequests?: boolean;
  /**
   * Application state to keep across the login redirect. It is returned by `completeInteractiveLogin()`,
   * so you can, for example, send the user back to the page they came from.
   */
  appState?: TAppState;
  /**
   * Authorization parameters for this login. They override the ones set on the client.
   */
  authorizationParams?: AuthorizationParameters;
  /**
   * The organization to log the user into. Overrides the client-level
   * `organization` default. Can be an organization ID (`org_abc123`) or name
   * (`acme-corp`). Also passable via `authorizationParams.organization`.
   */
  organization?: string;
  /**
   * The organization invitation ticket, when handling an invitation-acceptance flow.
   * Forward it together with `organization`, as the invitation link carries both. When only
   * `invitation` is given, it is sent as is. An organization that resolves from another source
   * (the per-login `authorizationParams.organization`, or the client-wide `organization` or
   * `authorizationParams.organization`) is still sent and validated in `completeInteractiveLogin`;
   * when none resolves, no organization claim is validated.
   */
  invitation?: string;
}

/**
 * Options for `ServerClient.loginBackchannel()`, which logs a user in with Client-Initiated Backchannel
 * Authentication (CIBA).
 *
 * @category Login & Logout
 */
export interface LoginBackchannelOptions {
  /**
   * A human-readable message shown on the user's device, so the user can tell the request apart from others.
   */
  bindingMessage: string;
  /**
   * Identifies the user to authenticate.
   */
  loginHint: {
    /** The user ID (`sub`) of the user. */
    sub: string;
  };
  /**
   * Authorization parameters for this login, such as `audience` and `scope`.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Result of `ServerClient.loginBackchannel()`.
 *
 * @category Login & Logout
 */
export interface LoginBackchannelResult {
  /**
   * The authorization details granted to the application, when Rich Authorization Requests were used.
   */
  authorizationDetails?: AuthorizationDetails[];
}

/**
 * Context passed to {@link CompleteInteractiveLoginOptions.beforeSessionSaved}.
 *
 * @category Login & Logout
 */
export interface BeforeSessionSavedContext<TAppState = unknown> {
  /** The application state that was stored with the login transaction, when there is one. */
  appState?: TAppState;
  /** The claims of the ID token that Auth0 returned, when it returned one. */
  idTokenClaims?: Record<string, unknown>;
  /** The authorization details granted to the application, when Rich Authorization Requests were used. */
  authorizationDetails?: AuthorizationDetails[];
  /**
   * Set by `completeInteractiveLogin` when an `anonymousStore` is configured: `true` when
   * `startInteractiveLogin` sent a transfer ticket for the anonymous session and the anonymous session at
   * the callback is still that one; `false` when no ticket was sent, or when the anonymous session is
   * missing, unreadable or a different one. It means the ticket was sent, not that Auth0 linked the
   * session: Auth0 can discard an expired or replayed ticket. Not set by the other logins.
   */
  anonymousSessionLinked?: boolean;
  /**
   * The session as it was stored before this update, read just before the tokens were merged into it.
   * Set only when an existing session is updated by a refresh (`getAccessToken()` and
   * `requestSessionTransferToken()`) or continued by an MFA step-up (`mfa.verify()` with `origin: 'refresh'` for
   * the same session); `undefined` on every login, which builds a new session.
   *
   * A copy: changing it changes nothing. Use it to compare with the new state, or to carry over values
   * the new state should keep.
   */
  previousStateData?: StateData;
}

/**
 * Options for `ServerClient.completeInteractiveLogin`.
 *
 * @category Login & Logout
 */
export interface CompleteInteractiveLoginOptions<TAppState = unknown> {
  /**
   * Called once the session has been built, before it is saved.
   *
   * Runs after the code exchange, the ID token and organization checks, the transaction delete and
   * the `session_expiry` stamp; and before the session is written and the anonymous session is
   * cleared. The returned state is saved exactly as returned.
   *
   * If the hook throws, the error reaches the caller unchanged and nothing is saved: no session is
   * written and the anonymous session is kept. The transaction has already been deleted at that
   * point (its code verifier is spent), so the user has to start a new login.
   *
   * Not called in Enterprise Connect mode (no session is saved), or when the login is rejected
   * with `SessionExpiredError` for a born-expired session.
   */
  beforeSessionSaved?: (
    stateData: StateData,
    context: BeforeSessionSavedContext<TAppState>
  ) => StateData | Promise<StateData>;
}

/**
 * Options for the logins that save a session without a redirect callback: `completePasswordless`,
 * `completePasswordlessMagicLink`, `completePasswordlessDbConnection`, `loginBackchannel`, `loginWithCustomTokenExchange`, `passkey.getToken`,
 * `passkey.complete` and `mfa.verify`. `completeLinkUser` and `completeUnlinkUser` take
 * {@link CompleteInteractiveLoginOptions}, as `completeInteractiveLogin` does.
 *
 * @category Login & Logout
 */
export interface CompleteLoginOptions {
  /**
   * Called once the session has been built, before it is saved. The same hook as
   * {@link CompleteInteractiveLoginOptions.beforeSessionSaved}, without `appState`: the context carries
   * `idTokenClaims` and `authorizationDetails`.
   *
   * Runs after the token request and the `session_expiry` stamp (where the method stamps it), and before
   * the session is written and the anonymous session is cleared. The returned state is saved exactly as
   * returned.
   *
   * If the hook throws, the error reaches the caller unchanged and nothing is saved: no session is
   * written and the anonymous session is kept. The credential (code, OTP, passkey assertion, MFA
   * token, backchannel request or subject token) has already been spent at that point, so the user has to
   * start a new login.
   *
   * Not called when the login is rejected before the session is built, for example with
   * `SessionExpiredError` for a born-expired session.
   */
  beforeSessionSaved?: (stateData: StateData, context: BeforeSessionSavedContext) => StateData | Promise<StateData>;
}

/**
 *  Result of completing a passkey authentication flow (signup or login).
 *
 * @category Passkeys
 */
export interface PasskeyGetTokenResult {
  /** The authorization details granted to the application, when Rich Authorization Requests were used. */
  authorizationDetails?: AuthorizationDetails[];
}

/**
 * An identifier that Auth0 can ask the user to verify with a one-time code during passkey signup,
 * as listed in `verificationRequired`. The phone identifier is `'phone'`, not `'phoneNumber'`.
 *
 * @category Passkeys
 */
export type PasskeyVerificationIdentifier = NonNullable<PasskeySignupChallengeResponse['verificationRequired']>[number];

/**
 * How Auth0 delivers the one-time code for the phone number during passkey signup: `'text'` (SMS) or `'voice'`.
 *
 * @category Passkeys
 */
export type PasskeyDeliveryMethod = NonNullable<PasskeySignupChallengeOptions['deliveryMethod']>;

/**
 * The one-time codes the user entered during passkey signup, keyed by identifier, for example
 * `{ email: '123456' }`. Pass them to `passkey.complete()` or `passkey.getToken()` as `verification`.
 *
 * @category Passkeys
 */
export type PasskeyVerificationCodes = NonNullable<GetTokenByPasskeyOptions['verification']>;

/**
 * Result of `passkey.startSignup()`: what the browser needs for `navigator.credentials.create()`.
 * The `authSession` stays in the transaction store.
 *
 * The binary fields of `authnParamsPublicKey` (`challenge` and `user.id`) are base64url strings. Decode them to
 * `ArrayBuffer`s before `navigator.credentials.create()`, or use `PublicKeyCredential.parseCreationOptionsFromJSON()`
 * where the browser supports it.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyStartSignupResult = Omit<PasskeySignupChallengeResponse, 'authSession'>;

/**
 * Result of `passkey.startLogin()`: what the browser needs for `navigator.credentials.get()`.
 * The `authSession` stays in the transaction store.
 *
 * The `challenge` in `authnParamsPublicKey` is a base64url string. Decode it to an `ArrayBuffer` before
 * `navigator.credentials.get()`, or use `PublicKeyCredential.parseRequestOptionsFromJSON()` where the browser
 * supports it.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyStartLoginResult = Omit<PasskeyLoginChallengeResponse, 'authSession'>;

/**
 * Options for `passkey.complete()`. The `authSession`, `realm` and `organization` come from the
 * transaction stored by `passkey.startSignup()` or `passkey.startLogin()`.
 *
 * @interface
 * @category Passkeys
 */
export type PasskeyCompleteOptions = Pick<GetTokenByPasskeyOptions, 'credential' | 'verification' | 'scope' | 'audience'>;

/**
 * Options for starting an email passwordless flow by sending a one-time code (OTP).
 *
 * Complete it with {@link ServerClient#completePasswordless}.
 *
 * @category Passwordless
 */
export interface StartPasswordlessEmailCodeOptions {
  /** Discriminator: email connection. */
  connection: 'email';
  /** The destination email address. */
  email: string;
  /** Send a one-time code. Optional; this is the default for the email connection. */
  send?: 'code';
  /**
   * BCP-47 language tag forwarded as `x-request-language` to localize the email template.
   */
  language?: string;
}

/**
 * Options for starting an email passwordless magic-link flow.
 *
 * The SDK generates and persists an anti-forgery `state`, sends the link, and validates
 * `state` on the callback. No PKCE is used. Complete it with
 * {@link ServerClient#completePasswordlessMagicLink}.
 *
 * @category Passwordless
 */
export interface StartPasswordlessEmailLinkOptions {
  /** Discriminator: email connection. */
  connection: 'email';
  /** The destination email address. */
  email: string;
  /** Send a magic link. Required literal to select link mode. */
  send: 'link';
  /**
   * The callback URL Auth0 redirects to after the magic link is clicked. Embedded in the link
   * as `redirect_uri`; must be registered on the application.
   */
  redirectUri: string;
  /**
   * Additional OAuth authorization parameters merged into the link. `client_id`, `response_type`,
   * and `state` are set by the SDK and cannot be overridden.
   */
  authParams?: Record<string, unknown>;
  /**
   * Scope for the resulting tokens. `openid` is ensured. Include `offline_access` for a refresh token.
   */
  scope?: string;
  /**
   * Audience for the resulting access token. Defaults to `authorizationParams.audience` on the `ServerClient`.
   * Passing the `audience` key as `undefined` requests no audience instead.
   */
  audience?: string;
  /**
   * BCP-47 language tag forwarded as `x-request-language` to localize the email template.
   */
  language?: string;
}

/**
 * Options for starting an SMS passwordless flow (one-time code only; SMS has no magic link).
 *
 * Complete it with {@link ServerClient#completePasswordless}.
 *
 * @category Passwordless
 */
export interface StartPasswordlessSmsOptions {
  /** Discriminator: sms connection. */
  connection: 'sms';
  /** Phone number in E.164 format, e.g. `+14155550100`. */
  phoneNumber: string;
  /**
   * BCP-47 language tag forwarded as `x-request-language` to localize the SMS template.
   */
  language?: string;
}

/**
 * Options for starting a passwordless flow. Discriminated on `connection` (and, for email,
 * on `send`) to mirror the `@auth0/nextjs-auth0` `passwordless.start()` surface.
 *
 * - `{ connection: 'email', send?: 'code' }` — email OTP (default)
 * - `{ connection: 'email', send: 'link', redirectUri }` — email magic link
 * - `{ connection: 'sms' }` — SMS OTP
 *
 * @category Passwordless
 */
export type StartPasswordlessOptions =
  | StartPasswordlessEmailCodeOptions
  | StartPasswordlessEmailLinkOptions
  | StartPasswordlessSmsOptions;

/**
 * Options for completing an email passwordless OTP login and establishing a session.
 *
 * @category Passwordless
 */
export interface CompletePasswordlessEmailOptions {
  /** Discriminator: email connection. */
  connection: 'email';
  /** The email address the code was sent to. */
  email: string;
  /** The one-time code entered by the user. */
  verificationCode: string;
  /**
   * Authorization parameters for this login. They override the ones set on the client.
   * Only `audience` and `scope` are used here, any other parameter is ignored.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Options for completing an SMS passwordless OTP login and establishing a session.
 *
 * @category Passwordless
 */
export interface CompletePasswordlessSmsOptions {
  /** Discriminator: sms connection. */
  connection: 'sms';
  /** The phone number the code was sent to, in E.164 format. */
  phoneNumber: string;
  /** The one-time code entered by the user. */
  verificationCode: string;
  /**
   * Authorization parameters for this login. They override the ones set on the client.
   * Only `audience` and `scope` are used here, any other parameter is ignored.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Options for completing a passwordless OTP login. Discriminated on `connection` to mirror the
 * `@auth0/nextjs-auth0` `passwordless.verify()` surface.
 *
 * @category Passwordless
 */
export type CompletePasswordlessOptions =
  | CompletePasswordlessEmailOptions
  | CompletePasswordlessSmsOptions;

/**
 * Result of a passwordless login (OTP or magic link). The session is persisted to the state
 * store; `authorizationDetails` is included when Rich Authorization Requests (RAR) were used.
 *
 * @category Passwordless
 */
export interface CompletePasswordlessResult {
  /** The authorization details granted to the application, when Rich Authorization Requests were used. */
  authorizationDetails?: AuthorizationDetails[];
}

/**
 * Options for `ServerClient.getAccessTokenForConnection()`.
 *
 * @category Access Tokens
 */
export interface AccessTokenForConnectionOptions {
  /** The name of the connection to get an access token for, for example `google-oauth2`. */
  connection: string;
  /** A login hint that selects the account of the connection, when the user has linked several. */
  loginHint?: string;
  /**
   * The session token exchanged for the connection's access token:
   * - `urn:ietf:params:oauth:token-type:refresh_token` (default): the session refresh token.
   * - `urn:ietf:params:oauth:token-type:access_token`: a valid session access token for the configured
   *   audience. No refresh token is needed. Auth0 accepts it only when the configured client is the one
   *   linked to that token's API; otherwise it answers with `invalid_request`.
   */
  subjectTokenType?: 'urn:ietf:params:oauth:token-type:refresh_token' | 'urn:ietf:params:oauth:token-type:access_token';
}

/**
 * Options for retrieving an access token with MRRT support.
 * Allows requesting tokens for specific audiences and scopes at runtime.
 *
 * @category Access Tokens
 */
export interface GetAccessTokenOptions {
  /**
   * Optional audience for the requested access token. It is sent to Auth0 when a refresh is needed.
   *
   * If not provided, the token is looked up under the audience of the latest login, and it must still cover the asked
   * (or configured) scope: a token that does not is refreshed, as one that has expired is. That refresh requests no
   * audience, so Auth0 issues the token for the audience of the session's refresh token. When that is known to belong
   * to an earlier login (the latest login returned no refresh token), the latest login's token cannot be refreshed, and
   * a `TokenByRefreshTokenError` is thrown without sending a refresh.
   * @example 'https://api.example.com'
   */
  audience?: string;

  /**
   * Optional scope for the requested access token.
   * Merged with the configured scope (`authorizationParams.scope`), without duplicates, unless
   * `mergeScopes` is `false`. If not provided, the cached token is looked up by the configured scope, and a
   * refresh sends no scope, so Auth0 answers with the scope of the grant.
   * Space-separated scope string.
   * @example 'read:data write:data'
   */
  scope?: string;

  /**
   * Set to `false` to ask for `scope` alone, without the configured scope. Defaults to `true`.
   * Has no effect when `scope` is not provided.
   */
  mergeScopes?: boolean;

  /**
   * When `true`, skip the cached token and exchange the refresh token, even if the
   * cached token is still valid. Default `false`.
   *
   * Use it after an API rejects a token (revoked, permissions changed), or to pick up new claims.
   */
  refresh?: boolean;
}

/**
 * Hooks for `ServerClient.getAccessToken`.
 *
 * @category Access Tokens
 */
export interface GetAccessTokenHooks {
  /**
   * Called only when a refresh happened, after the new tokens are merged into the state and
   * before it is saved. The returned state is saved exactly as returned. Not called when a cached
   * token is served.
   *
   * The context carries `idTokenClaims`: the claims of the new ID token, or `undefined` when the
   * refresh returned no ID token; and `previousStateData`: the session as it was stored before the
   * refresh. When the hook runs, the state already has the claims of the
   * new ID token written to `user`, and the claims it does not carry kept as they were; change it
   * here if you want something else, for example to repeat what a login hook did to `user`.
   *
   * If the hook throws, the error reaches the caller unchanged and nothing is saved. With refresh
   * token rotation, Auth0 has already issued a new refresh token at that point, and it is lost;
   * the next refresh uses the old one, which Auth0 can reject, so the user may have to log in again.
   *
   * If the session changes while the hook runs (a logout, a login, or another refresh that rotated
   * the refresh token), the state the hook returned is not saved, so it cannot undo the logout or
   * replace the newer session. The refreshed token is still returned.
   *
   * This holds for a state store that reads the current session, such as `StatefulStateStore`. With
   * `StatelessStateStore` the check reads the cookies of the request that started the refresh, so it
   * cannot see a logout, login or refresh that another response applied meanwhile, and the refreshed
   * state is saved after it.
   */
  beforeSessionSaved?: (stateData: StateData, context: BeforeSessionSavedContext) => StateData | Promise<StateData>;
}

/**
 * Options for `ServerClient.revokeRefreshToken()`.
 *
 * @category Access Tokens
 */
export interface RevokeRefreshTokenOptions {
  /**
   * Explicitly provide a refresh token to revoke.
   * If omitted, the token stored in the current session is used.
   */
  token?: string;
}

/**
 * Options for `ServerClient.logout()`: `returnTo`, plus the optional `federated`, `hint`, `state` and `strategy`.
 * `state` and `strategy` work as in `BuildLogoutUrlOptions` from `@auth0/auth0-auth-js`. The SDK takes the hint from
 * the session, so `idTokenHint` and `logoutHint` can't be passed; choose which one it sends with `hint`.
 *
 * @category Login & Logout
 */
export interface LogoutOptions extends Pick<BuildLogoutUrlOptions, 'returnTo' | 'state' | 'strategy'> {
  /**
   * When true, terminates the upstream identity provider session via federated logout.
   * Required for Enterprise Connect to end the enterprise IdP session.
   */
  federated?: boolean;
  /**
   * The hint that the SDK takes from the session and adds to the logout URL, so Auth0 can skip the logout
   * confirmation prompt.
   *
   * - `'none'` (default): sends no hint, so Auth0 asks the user to confirm the logout. Any other value does the same.
   * - `'id_token_hint'`: sends the session's ID token as `id_token_hint` when it was issued to this application,
   *   also when it has no `sid` claim. Otherwise the SDK sends the session's `sid` as `logout_hint`, when it knows it.
   * - `'logout_hint'`: sends the session's `sid` as `logout_hint`. Use it to keep the ID token, which carries the
   *   user's profile claims, out of the URL. It also keeps the URL short.
   *
   * The SDK sends one hint at most, because Auth0 refuses an `id_token_hint` and a `logout_hint` that do not match.
   * It sends none when there is no session, or when the session belongs to another Auth0 domain. With
   * `'logout_hint'`, it also sends none when it knows no `sid`: a passkey or passwordless login gives an ID token
   * without one, so use `'id_token_hint'` for those.
   *
   * Only pass a hint when your own route has checked that the user triggered the logout. Code that can't check, like a
   * logout route built into a framework, should keep the default.
   *
   * Hints are only used by the RP-Initiated Logout endpoint (`/oidc/logout`), not by `/v2/logout`. Enterprise
   * Connect keeps no session in the SDK, so it sends no hint either.
   *
   * When the hint belongs to the browser's current Auth0 session, Auth0 ends it without asking the user. A hint for
   * another session still shows the confirmation prompt. Make sure only the user can trigger the route that
   * redirects to the logout URL.
   *
   * @see {@link https://github.com/auth0/auth0-auth-js/blob/main/packages/auth0-server-js/EXAMPLES.md#skipping-the-logout-confirmation-prompt Skipping the logout confirmation prompt}
   * @default 'none'
   */
  hint?: 'id_token_hint' | 'logout_hint' | 'none';
}

/**
 * Options for `ServerClient.startEnterpriseLogin()`, which starts a login for an Enterprise Connect user.
 *
 * @category Login & Logout
 */
export interface StartEnterpriseLoginOptions {
  /**
   * The user's email address. The domain part is used for WebFinger discovery
   * and the full email is forwarded as `login_hint` to Auth0's /authorize.
   */
  email: string;
  /**
   * The URL to redirect to after login completes.
   */
  returnTo?: string;
  /**
   * Authorization parameters for this login, as in `startInteractiveLogin`. In resolver mode, pass the
   * `redirect_uri` of the current host here, so the callback reaches the host that holds the transaction.
   *
   * `login_hint` is always set to `email`. Avoid `connection`, `organization`, `show_organization_prompt`,
   * `prompt: 'login'` and `invitation`: they skip or change the routing of the email to its enterprise connection.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Options for `ServerClient.startLinkUser()`, which links an account of another connection to the user.
 *
 * @category Account Linking
 */
export interface StartLinkUserOptions<TAppState = unknown> {
  /** The name of the connection of the account to link. */
  connection: string;
  /** The scopes to request from the connection of the account to link. */
  connectionScope: string;
  /** Application state to keep across the redirect. It is returned when the flow completes. */
  appState?: TAppState;
  /**
   * Authorization parameters for this request. They override the ones set on the client, except `scope`,
   * `requested_connection`, `requested_connection_scope` and `id_token_hint`, which the SDK sets.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Options for `ServerClient.startUnlinkUser()`, which unlinks an account of another connection from the user.
 *
 * @category Account Linking
 */
export interface StartUnlinkUserOptions<TAppState = unknown> {
  /** The name of the connection of the account to unlink. */
  connection: string;
  /** Application state to keep across the redirect. It is returned when the flow completes. */
  appState?: TAppState;
  /**
   * Authorization parameters for this request. They override the ones set on the client, except `scope`,
   * `requested_connection` and `id_token_hint`, which the SDK sets.
   */
  authorizationParams?: AuthorizationParameters;
}

/**
 * Settings for how long a session lasts and how its cookie is set. Used by the session stores.
 *
 * @category Configuration
 */
export interface SessionConfiguration {
  /**
   * A boolean indicating whether rolling sessions should be used or not.
   *
   * When enabled, the session will continue to be extended as long as it is used within the inactivity duration.
   * Once the upper bound, set via the `absoluteDuration`, has been reached, the session will no longer be extended.
   *
   * Default: `true`, when `rolling` is `undefined`. Set it to `false` to turn rolling sessions off. A `null` from a caller that is not type-checked also turns them off.
   */
  rolling?: boolean;
  /**
   * The absolute duration after which the session will expire. The value must be specified in seconds..
   *
   * Once the absolute duration has been reached, the session will no longer be extended.
   *
   * Default: 3 days.
   */
  absoluteDuration?: number;
  /**
   * The duration of inactivity after which the session will expire. The value must be specified in seconds.
   *
   * The session will be extended as long as it was active before the inactivity duration has been reached.
   *
   * Default: 1 day.
   */
  inactivityDuration?: number;

  /**
   * The options for the session cookie.
   */
  cookie?: SessionCookieOptions;
}

/**
 * The storage backend of a {@link StatefulStateStore}: keeps sessions in your own database or cache, keyed by
 * session identifier.
 *
 * @category Session Stores & Cookies
 */
export interface SessionStore<TStoreOptions> {
  /**
   * Removes the session saved under `identifier`.
   *
   * @param identifier The identifier of the session.
   */
  delete(identifier: string): Promise<void>;
  /**
   * Saves the session under `identifier`, replacing an existing one. It must renew the expiry of the session.
   *
   * @param identifier The identifier of the session.
   * @param stateData The session to save.
   */
  set(identifier: string, stateData: StateData): Promise<void>;
  /**
   * Reads the session saved under `identifier`.
   *
   * @param identifier The identifier of the session.
   * @returns The session, or `undefined` when there is none.
   */
  get(identifier: string): Promise<StateData | undefined>;
  /**
   * Removes the sessions that match the claims of a Backchannel Logout token.
   *
   * @param claims The `sub`, `sid` and `iss` claims of the logout token.
   * @param options Framework-specific options, for example the request and response objects.
   */
  deleteByLogoutToken(claims: LogoutTokenClaims, options?: TStoreOptions | undefined): Promise<void>;
  /**
   * Atomic check-and-update: write `stateData` only when a row for `identifier` already exists.
   * Resolves `true` when the row was updated, `false` when no matching row was found.
   *
   * The SDK calls any `update` method it finds on the store, and treats a falsy result (`false`,
   * `undefined`, `0`) as "no row": it then skips the cookie write, so the session cookie is not extended.
   * A store that already has an `update` method with another meaning must rename that method.
   *
   * It must not create the row. That is what lets the SDK skip a rolling-session write when a
   * logout (or a back-channel logout) has already deleted the session, instead of bringing it back.
   * Implement it as one conditional write, for example `UPDATE ... WHERE id = ?` and a check of the
   * matched row count, or Redis `SET key value XX EX <seconds>`. A `get()` followed by a `set()` inside
   * `update()` leaves the gap described below.
   *
   * Like `set()`, it must renew the session's expiry, or an active session expires in the store while
   * its cookie is still extended. Plain Redis `SET key value XX` removes the key's TTL, so pass the new
   * one with `EX`. Resolve `true` for a matched row even when its data did not change:
   * with MongoDB, check `matchedCount`, not `modifiedCount`, which is `0` for an unchanged document.
   *
   * The SDK calls it only when it saves an existing session, such as after a token refresh. A new
   * login always uses `set()`.
   *
   * When omitted, the SDK reads the row with `get()` and writes it with `set()` only if it is still
   * there. That skips the write when the logout came before the read. The two calls are not atomic,
   * so a logout that lands between them can still be undone.
   *
   * @param identifier The identifier of the session.
   * @param stateData The session to save.
   * @returns `true` when an existing session was updated, `false` when there is none.
   */
  update?(identifier: string, stateData: StateData): Promise<boolean>;
}

/**
 * Options for exchanging a custom token and persisting the resulting session (RFC 8693).
 *
 * Mirrors `ExchangeProfileOptions` from `auth0-auth-js`. The `audience` field is
 * also used to key the token set stored in the session.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8693 RFC 8693: OAuth 2.0 Token Exchange}
 * @category Token Exchange
 */
export type LoginWithCustomTokenExchangeOptions = ExchangeProfileOptions;

/**
 * Options for performing a custom token exchange without any session side effects (RFC 8693).
 *
 * Use this when you need delegated tokens for downstream service calls but do not want
 * to establish a user session (e.g. impersonation, service-to-service delegation).
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8693 RFC 8693: OAuth 2.0 Token Exchange}
 * @category Token Exchange
 */
export type CustomTokenExchangeOptions = ExchangeProfileOptions;

/**
 * Result of a successful custom token exchange with session persistence.
 *
 * @category Token Exchange
 */
export interface LoginWithCustomTokenExchangeResult {
  /**
   * Authorization details returned by the token endpoint when RAR was used.
   */
  authorizationDetails?: AuthorizationDetails[];
}

/**
 * An explicit actor (the acting party) for a Session Transfer Token request.
 *
 * Supplying this overrides the default behaviour of sourcing the actor from the
 * current agent session's ID token. The session is not read at all when this is
 * given, so it also works where there is no logged-in agent.
 *
 * @category Token Exchange
 */
export interface SessionTransferActor {
  /**
   * The actor token — for the default flow this is the agent's ID token.
   *
   * When {@link SessionTransferActor.type} is the ID token URN (the default), Auth0
   * validates this token and requires an unexpired, asymmetrically-signed Auth0 ID
   * token: signed with `RS256` or `PS256` (`HS256` is rejected, as it uses a shared
   * secret), carrying `sub`, `iss`, `exp` and `iat`, issued to the same client making
   * the exchange, and belonging to a user who still exists and is not blocked. A token
   * failing any of these fails the exchange with a `TokenExchangeError`.
   */
  token: string;
  /**
   * The actor token type URI. Defaults to the ID token URN when omitted
   * (`urn:ietf:params:oauth:token-type:id_token`).
   */
  type?: string;
}

/**
 * Options for requesting a Session Transfer Token (STT) for impersonation via
 * session transfer (Custom Token Exchange Release 2).
 *
 * The SDK fills in the protocol plumbing (audience, grant type, and the actor token
 * pair). The `subjectToken` is always developer-supplied — it is your own proof of
 * which customer to impersonate, validated only by your Action.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8693 RFC 8693: OAuth 2.0 Token Exchange}
 * @category Token Exchange
 */
export interface RequestSessionTransferTokenOptions {
  /**
   * Your proof of which customer to impersonate — opaque to Auth0 and validated by
   * your Action (which then calls `setUserById`). The SDK never produces it.
   */
  subjectToken: string;
  /**
   * A URI identifying the type of the subject token, routing the request to your
   * Token Exchange Profile / Action.
   */
  subjectTokenType: string;
  /**
   * An explicit actor to override the default (the agent session's ID token).
   *
   * Resolution order: this explicit `actor` wins, and the session is not read at all;
   * otherwise the agent session's ID token is used (refreshed when expired); if neither
   * is available the request fails client-side with a `TokenExchangeError` whose code is
   * `actor_unavailable`, before any network call.
   */
  actor?: SessionTransferActor;
  /**
   * Space-separated list of OAuth 2.0 scopes to request for the session's tokens.
   */
  scope?: string;
  /**
   * The organization (ID or name) to mint the STT in the context of.
   *
   * Sending it here has the tenant validate the organization against the client's
   * organization settings while minting, so an organization the client is not allowed
   * to use fails at this call instead of the STT being issued without it.
   *
   * This is a separate parameter from {@link BuildSessionTransferRedirectOptions.organization},
   * which is forwarded to the target's `/authorize` on the redirect. They are sent on
   * different requests and neither implies the other. The one on the redirect is what
   * org-scopes the session the target establishes, so setting only this one validates the
   * organization without scoping that session.
   */
  organization?: string;
  /**
   * Why the session transfer is requested, sent as `reason` and readable by your Action at
   * `event.request.body.reason`. To have it appear as `act.reason` on the target session's
   * tokens, your Action must include it in `setActor(...)`. When set, it wins over a `reason`
   * passed in `extra`.
   *
   * Keep it short: at most 64 characters if your Action puts it in `setActor(...)`. Auth0
   * allows at most 64 characters for each custom property value there, so a longer `reason`
   * makes the exchange fail with `invalid_request`.
   */
  reason?: string;
  /**
   * Additional custom parameters forwarded to the token endpoint (and thus to your
   * Action via `event.request.body`). Cannot override reserved OAuth parameters.
   */
  extra?: Record<string, string | string[]>;
  /**
   * Called only when the agent session's ID token had expired and was refreshed to be used as
   * the actor, after the new tokens are merged into the session and before it is saved. The same
   * hook as {@link GetAccessTokenHooks.beforeSessionSaved}: the returned state is saved exactly as
   * returned, and the context carries the new ID token's `idTokenClaims`. The state already has
   * the claims of the new ID token written to `user` when the hook runs; change it here if you
   * want something else. Not called when no refresh happens.
   *
   * If the hook throws, the error reaches the caller unchanged, nothing is saved, and no session
   * transfer token is requested. With refresh token rotation, Auth0 has already issued a new refresh
   * token at that point, and it is lost; the next refresh uses the old one, which Auth0 can reject, so
   * the agent may have to log in again.
   *
   * If the session changes while the hook runs (a logout, a login, or another refresh that rotated
   * the refresh token), the state the hook returned is not saved, as for
   * {@link GetAccessTokenHooks.beforeSessionSaved}, including its limit for `StatelessStateStore`, which cannot see
   * a change that another response applied meanwhile. The refreshed ID token is still used as the actor.
   */
  beforeSessionSaved?: GetAccessTokenHooks['beforeSessionSaved'];
}

/**
 * Options for {@link ServerClient.buildSessionTransferRedirect}.
 *
 * @category Token Exchange
 */
export interface BuildSessionTransferRedirectOptions {
  /**
   * The organization identifier to forward to the target's `/authorize` (as the
   * `organization` query parameter). Required only when the STT was issued in an
   * organization context.
   */
  organization?: string;
}

/**
 * The result of requesting a Session Transfer Token (STT) for impersonation via
 * session transfer (Custom Token Exchange).
 *
 * The STT is opaque, single-use, and short-lived (~60s). Hand it to
 * {@link ServerClient.buildSessionTransferRedirect} and do not decode, cache, or persist
 * it. The `act` claim is deliberately not on this result — it only appears on the tokens
 * of the session established after the STT is redeemed at `/authorize`.
 *
 * @category Token Exchange
 */
export interface SessionTransferTokenResult {
  /**
   * The opaque, single-use Session Transfer Token. Never decode, cache, or persist it.
   */
  sessionTransferToken: string;
  /**
   * The issued token type URI: always the session-transfer URN
   * (`urn:auth0:params:oauth:token-type:session_transfer_token`). Any other response throws a
   * `TokenExchangeError` with code `unexpected_issued_token_type` instead of being returned.
   */
  issuedTokenType: string;
  /**
   * The token lifetime in seconds (typically ~60), as the server sent it in `expires_in`;
   * 0 when the server did not send it.
   */
  expiresIn: number;
  /**
   * The token type as returned by the server (typically `"N_A"`). Informational only —
   * never branch on it.
   */
  tokenType?: string;
  /**
   * The granted scopes, when returned by the server.
   */
  scope?: string;
}

/**
 * Attributes of the session cookie.
 *
 * @category Session Stores & Cookies
 */
export interface SessionCookieOptions {
  /**
   * The name of the session cookie.
   *
   * Default: `__a0_session`.
   */
  name?: string;
  /**
   * The sameSite attribute of the session cookie.
   *
   * Default: `lax`.
   */
  sameSite?: 'strict' | 'lax' | 'none';
  /**
   * The secure attribute of the session cookie.
   *
   * Default: depends on the protocol of the application's base URL. If the protocol is `https`, then `true`, otherwise `false`.
   */
  secure?: boolean;

  /**
   * The path attribute of the session cookie.
   *
   * Default: `/`.
   *
   * @remarks
   * Changing the cookie path will cause existing cookies to behave differently:
   *
   * - If the cookie path is currently "/" (which is the default) and you change it to "/something", existing cookies (using "/" as the path) will be picked up when using "/something", but also for anything outside of "/something", additionally logout will not correctly delete the cookie.
   * - If the cookiepath is "/something" and you change it to "/", the existing cookie will not be picked up by anything other than "/something".
   *
   *  In general, changing the cookie path affects existing cookies and needs to be done with extra care around existing cookie implications.
   */
  path?: string;
}

// ApiResponse<T> and FullResponseOption are re-exported from @auth0/auth0-auth-js (see top of file).
// server-js uses the canonical definitions from auth-js rather than maintaining duplicates.
