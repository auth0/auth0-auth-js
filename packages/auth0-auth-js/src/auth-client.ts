import * as client from 'openid-client';
import { createRemoteJWKSet, importPKCS8, jwtVerify, customFetch, jwksCache, decodeJwt } from 'jose';
import type { JWKSCacheInput } from 'jose';
import {
  BackchannelAuthenticationError,
  BuildAuthorizationUrlError,
  BuildLinkUserUrlError,
  BuildUnlinkUserUrlError,
  TokenExchangeError,
  TokenRevocationError,
  UserInfoError,
  MissingClientAuthError,
  MissingCapturedResponseError,
  NotSupportedError,
  NotSupportedErrorCode,
  OAuth2Error,
  toOAuth2ErrorAsync,
  tagTokenFailure,
  TokenByClientCredentialsError,
  InvalidScopeError,
  TokenByCodeError,
  TokenByPasswordError,
  TokenByRefreshTokenError,
  TokenForConnectionError,
  VerifyLogoutTokenError,
} from './errors.js';
import { stripNullishProperties, assertValidOrganization, validateOrganizationClaim, filterSensitiveHeaders, attachHttpMetadata } from './utils.js';
import { MfaClient } from './mfa/mfa-client.js';
import { PasskeyClient, PASSKEY_GRANT_TYPE } from './passkey/passkey-client.js';
import type { GrantRequestFn } from './passkey/types.js';
import { PasswordlessClient } from './passwordless/passwordless-client.js';
import { PasswordlessVerifyError } from './passwordless/errors.js';
import { isE164PhoneNumber } from './passwordless/utils.js';
import { DatabaseClient } from './database/database-client.js';
import { AnonymousSessionClient } from './anonymous-session/anonymous-session-client.js';
import { createTelemetryFetch, getTelemetryConfig, type TelemetryConfig } from './telemetry.js';
import {
  MAX_TIMER_MS,
  composeRequestFetch,
  createCapturingFetch,
  createTimeoutFetch,
  tagNetworkFailures,
} from './request-fetch.js';
import {
  AuthClientOptions,
  BackchannelAuthenticationOptions,
  BuildAuthorizationUrlOptions,
  BuildAuthorizationUrlResult,
  BuildLinkUserUrlOptions,
  BuildLinkUserUrlResult,
  BuildLogoutUrlOptions,
  BuildUnlinkUserUrlOptions,
  BuildUnlinkUserUrlResult,
  ExchangeProfileOptions,
  TokenVaultExchangeOptions,
  TokenByClientCredentialsOptions,
  TokenByCodeOptions,
  TokenByMagicLinkCodeOptions,
  TokenByPasswordOptions,
  TokenByPasswordlessEmailOptions,
  TokenByPasswordlessSmsOptions,
  TokenByRefreshTokenOptions,
  RevokeTokenOptions,
  TokenForConnectionOptions,
  TokenResponse,
  ActClaim,
  VerifyLogoutTokenOptions,
  VerifyLogoutTokenResult,
  RequestOptions,
  ApiResponse,
  FullResponseOption,
  GetUserInfoOptions,
  UserInfoResponse,
} from './types.js';
import { resolveCacheConfig, DiscoveryCacheFactory } from './cache-provider.js';
import type { DiscoveryCache } from './cache-provider.js';
import { resolveAuthorizationServer, type AuthorizationServer } from './authorization-server.js';

const DEFAULT_SCOPES = 'openid profile email offline_access';

type DiscoveryCacheEntry = {
  serverMetadata: client.ServerMetadata;
};

/**
 * Maximum number of values allowed per parameter key in extras.
 *
 * This limit prevents potential DoS attacks from maliciously large arrays and ensures
 * reasonable payload sizes. If you have a legitimate use case requiring more than 20
 * values for a single parameter, consider:
 * - Aggregating the data into a single structured value (e.g., JSON string)
 * - Splitting the request across multiple token exchanges
 * - Using a different parameter design that doesn't require arrays
 *
 * This limit is not currently configurable. If you need a higher limit, please open
 * an issue describing your use case.
 */
const MAX_ARRAY_VALUES_PER_KEY = 20;

/**
 * OAuth parameter denylist - parameters that cannot be overridden via extras.
 *
 * These parameters are denied to prevent security issues and maintain API contract clarity:
 *
 * - grant_type: Core protocol parameter, modifying breaks OAuth flow integrity
 * - client_id, client_secret, client_assertion, client_assertion_type: Client authentication
 *   credentials must be managed through configuration, not request parameters
 * - subject_token, subject_token_type: Core token exchange parameters, overriding creates
 *   ambiguity about which token is being exchanged
 * - actor_token, actor_token_type: Actor token parameters for delegation exchanges, must use
 *   explicit typed parameters to ensure correct delegation semantics
 * - requested_token_type: Determines the type of token returned, must be explicit
 * - audience, aud, resource, resources, resource_indicator: Target API parameters must use
 *   explicit API parameters to prevent confusion about precedence and ensure correct routing
 * - scope: Overriding via extras bypasses the explicit scope parameter and creates ambiguity
 *   about which scope takes precedence, potentially granting unintended permissions
 * - connection: Determines token source for Token Vault, must be explicit
 * - login_hint: Affects user identity resolution, must be explicit
 * - organization: Affects tenant context, must be explicit
 * - assertion: SAML assertion parameter, must be managed separately
 *
 * These restrictions ensure that security-critical and routing parameters are always
 * set through explicit, typed API parameters rather than untyped extras.
 */
const PARAM_DENYLIST = Object.freeze(
  new Set([
    'grant_type',
    'client_id',
    'client_secret',
    'client_assertion',
    'client_assertion_type',
    'subject_token',
    'subject_token_type',
    'requested_token_type',
    'actor_token',
    'actor_token_type',
    'audience',
    'aud',
    'resource',
    'resources',
    'resource_indicator',
    'scope',
    'connection',
    'login_hint',
    'organization',
    'assertion',
  ])
);

/**
 * The `timeout` handed to openid-client, in seconds, when `httpTimeout` is set. openid-client puts its own limit
 * on every request it makes (30 s by default; from 6.8.8 on all of them, before only discovery), which would cut a
 * larger `httpTimeout` short. So it gets `httpTimeout` rounded up to whole seconds: our own timer fires first and
 * `httpTimeout` is the limit. Only above `floor(MAX_TIMER_MS / 1000) * 1000` ms (about 24.85 days) is it capped at
 * the largest timer, where openid-client may fire up to 647 ms earlier.
 * Not the largest timer for every value: each request joins both timers with `AbortSignal.any`, and Node keeps the
 * joined signal until the longer one fires, so memory grows per request.
 * Not `httpTimeout / 1000`: openid-client multiplies it by 1000 again, and for values such as 1001 the result is
 * not an integer, which `AbortSignal.timeout` rejects.
 *
 * @internal Not exported from package index.
 */
export function openidClientTimeoutSeconds(httpTimeout: number): number {
  return Math.min(Math.ceil(httpTimeout / 1000), Math.floor(MAX_TIMER_MS / 1000));
}

/**
 * Normalizes the `scope` option of the client credentials grant.
 *
 * Returns `undefined` for `null` or `undefined` so no `scope` parameter is
 * sent. Otherwise splits on whitespace, drops empty parts and joins with a
 * single space, because Auth0 splits `scope` on one space and does not trim.
 * A blank or non-string value throws, since Auth0 would treat it as omitted
 * and return the full grant.
 */
function normalizeClientCredentialsScope(scope: unknown): string | undefined {
  if (scope == null) {
    return undefined;
  }

  const scopes = typeof scope === 'string' ? scope.split(/\s+/).filter(Boolean) : [];
  if (scopes.length === 0) {
    throw new InvalidScopeError();
  }

  return scopes.join(' ');
}

/**
 * The algorithms a logout token may be signed with: the asymmetric ones the authorization server advertises
 * for ID tokens (`id_token_signing_alg_values_supported`), or `RS256` when it advertises none.
 * `none` and the symmetric `HS*` algorithms are never accepted, and entries that are not strings are ignored.
 */
function logoutTokenAlgorithms(advertised: unknown): string[] {
  const algorithms = Array.isArray(advertised)
    ? advertised.filter((alg): alg is string => typeof alg === 'string' && alg !== '')
    : [];
  const asymmetric = [
    ...new Set(algorithms.filter((alg) => !alg.toUpperCase().startsWith('HS') && alg.toUpperCase() !== 'NONE')),
  ];

  return asymmetric.length > 0 ? asymmetric : ['RS256'];
}

/**
 * Validates subject token input to fail fast with clear error messages.
 * Detects common footguns like whitespace, Bearer prefix, and empty values.
 */
function validateSubjectToken(token: string): void {
  if (token == null) {
    throw new TokenExchangeError('subject_token is required');
  }
  if (typeof token !== 'string') {
    throw new TokenExchangeError('subject_token must be a string');
  }
  // Fail fast on blank or whitespace-only
  if (token.trim().length === 0) {
    throw new TokenExchangeError('subject_token cannot be blank or whitespace');
  }
  // Be explicit about surrounding spaces
  if (token !== token.trim()) {
    throw new TokenExchangeError('subject_token must not include leading or trailing whitespace');
  }
  // Very common copy paste mistake (case-insensitive check)
  if (/^bearer\s+/i.test(token)) {
    throw new TokenExchangeError("subject_token must not include the 'Bearer ' prefix");
  }
}

/** Returns whether `value` parses as a URL (the WHATWG URL parser, available in every runtime). */
function parsesAsUrl(value: string): boolean {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Validates a token type input (`subject_token_type`, `actor_token_type`): RFC 8693 section 3
 * defines token types as URIs, so it must be a non-blank absolute URI such as `urn:acme:token`
 * or `https://acme.com/token` (a fragment is allowed): a scheme, a colon, no whitespace, and
 * parseable as a URL. This is a format check only; Auth0 applies its own rules (reserved
 * namespaces, matching a Token Exchange Profile).
 */
function validateTokenType(name: 'subject_token_type' | 'actor_token_type', type: unknown): void {
  if (typeof type !== 'string' || type.trim().length === 0) {
    throw new TokenExchangeError(`${name} is required and cannot be blank or whitespace`);
  }
  if (type !== type.trim()) {
    throw new TokenExchangeError(`${name} must not include leading or trailing whitespace`);
  }
  // RFC 3986 URI: a scheme, a colon, then the rest (no whitespace), and parseable as a URL, which
  // rejects malformed values such as `http://[bad` or `https://`. A fragment is allowed, as in
  // `urn:acme:token#v1`: RFC 8693 section 3 says token types are URIs, and Auth0 accepts it.
  if (!/^[a-z][a-z0-9+.-]*:\S+$/i.test(type) || !parsesAsUrl(type)) {
    throw new TokenExchangeError(`${name} must be an absolute URI, such as 'urn:acme:legacy-token'`);
  }
}

/**
 * Returns a clear message when `e`, thrown by openid-client's `authorizationCodeGrant`, comes from
 * the `maxAge` check of the ID token `auth_time`, and `undefined` for any other error.
 */
function maxAgeErrorMessage(e: unknown, maxAge: number | undefined, clockTolerance: number): string | undefined {
  if (maxAge === undefined || !(e instanceof client.ClientError)) return undefined;
  const inner = e.cause as { message?: unknown; cause?: { claim?: unknown } } | undefined;
  if (e.code === 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED' && inner?.cause?.claim === 'auth_time') {
    return (
      `The ID token auth_time is older than max_age (${maxAge} seconds, plus ${clockTolerance} seconds of clock tolerance). ` +
      'The user must log in again.'
    );
  }
  if (
    e.code === 'OAUTH_INVALID_RESPONSE' &&
    typeof inner?.message === 'string' &&
    inner.message.includes('"auth_time"')
  ) {
    return 'The ID token has no valid auth_time claim, which is required when max_age is set.';
  }
  return undefined;
}

/**
 * Appends extra parameters to URLSearchParams while enforcing security constraints.
 */
function appendExtraParams(params: URLSearchParams, extra?: Record<string, string | string[]>): void {
  if (!extra) return;

  for (const [parameterKey, parameterValue] of Object.entries(extra)) {
    if (PARAM_DENYLIST.has(parameterKey)) continue;

    if (Array.isArray(parameterValue)) {
      if (parameterValue.length > MAX_ARRAY_VALUES_PER_KEY) {
        throw new TokenExchangeError(
          `Parameter '${parameterKey}' exceeds maximum array size of ${MAX_ARRAY_VALUES_PER_KEY}`
        );
      }
      parameterValue.forEach((arrayItem) => {
        params.append(parameterKey, arrayItem);
      });
    } else {
      params.append(parameterKey, parameterValue);
    }
  }
}

/**
 * A constant representing the grant type for federated connection access token exchange.
 *
 * This grant type is used in OAuth token exchange scenarios where a federated connection
 * access token is required. It is specific to Auth0's implementation and follows the
 * "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token" format.
 */
const GRANT_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN =
  'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token' as const;

/**
 * RFC 8693 grant type for OAuth 2.0 Token Exchange.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc8693 RFC 8693: OAuth 2.0 Token Exchange}
 */
const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange' as const;

/**
 * Auth0 grant type for the Resource Owner Password Grant against a specific realm (connection).
 * With the plain `password` grant, `realm` does not select the connection: Auth0 uses the tenant's Default Directory.
 *
 * @see {@link https://auth0.com/docs/api/authentication/resource-owner-password-flow/get-token Resource Owner Password Flow}
 */
const PASSWORD_REALM_GRANT_TYPE = 'http://auth0.com/oauth/grant-type/password-realm' as const;

/**
 * Constant representing the subject type for a refresh token.
 * This is used in OAuth 2.0 token exchange to specify that the token being exchanged is a refresh token.
 *
 * @see {@link https://tools.ietf.org/html/rfc8693#section-3.1 RFC 8693 Section 3.1}
 */
const SUBJECT_TYPE_REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';

/**
 * Constant representing the subject type for an access token.
 * This is used in OAuth 2.0 token exchange to specify that the token being exchanged is an access token.
 *
 * @see {@link https://tools.ietf.org/html/rfc8693#section-3.1 RFC 8693 Section 3.1}
 */
const SUBJECT_TYPE_ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

/**
 * A constant representing the token type for federated connection access tokens.
 * This is used to specify the type of token being requested from Auth0.
 *
 * @constant
 * @type {string}
 */
const REQUESTED_TOKEN_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN =
  'http://auth0.com/oauth/token-type/federated-connection-access-token';

/**
 * Wraps a fetch implementation so that the passkey (WebAuthn) token request is
 * sent as `application/json` with `authn_response` as a nested object.
 *
 * `openid-client`/`oauth4webapi` always serialize token requests as
 * `application/x-www-form-urlencoded`, which would stringify `authn_response`
 * and cause Auth0 to reject it (`"authn_response" must be of type object`).
 * This shim runs after client authentication has been applied to the body, so
 * any injected `client_secret`/`client_assertion` fields are preserved.
 *
 * For any other grant type — or if the body is not the expected
 * `URLSearchParams` — the request is passed through unchanged.
 */
function createPasskeyFetch(customFetch: typeof fetch, grantType: string): typeof fetch {
  return (input, init) => {
    const body = init?.body;

    if (grantType !== PASSKEY_GRANT_TYPE || !(body instanceof URLSearchParams)) {
      return customFetch(input, init);
    }

    const jsonBody: Record<string, unknown> = {};
    for (const [key, value] of body) {
      // `authn_response` and `verification` are serialized by PasskeyClient
      // (JSON.stringify) to fit through URLSearchParams; restore them to nested
      // objects for the JSON body.
      jsonBody[key] = (key === 'authn_response' || key === 'verification') ? JSON.parse(value) : value;
    }

    const headers = new Headers(init?.headers);
    headers.set('Content-Type', 'application/json');

    return customFetch(input, {
      ...init,
      headers,
      body: JSON.stringify(jsonBody),
    });
  };
}

/**
 * Auth0 authentication client for handling OAuth 2.0 and OIDC flows.
 *
 * Provides methods for authorization, token exchange, token refresh, and verification
 * of tokens issued by Auth0. Supports multiple authentication methods including
 * client_secret_post, private_key_jwt, and mTLS.
 *
 * @category Getting Started
 */
export class AuthClient {
  #configuration: client.Configuration | undefined;
  // Instance-level cache for the optional-auth (public-client) discovery path.
  // The auth-bearing `#configuration` must never be shared with optional callers
  // (a `None()`-based configuration could poison a confidential call), but the
  // optional path still deserves the same instance-level caching so apps that
  // disable `#discoveryCache` (ttl 0) do not re-discover on every call.
  #optionalConfiguration: client.Configuration | undefined;
  #serverMetadata: client.ServerMetadata | undefined;
  #clientAuthPromise: Promise<client.ClientAuth> | undefined;
  readonly #options: AuthClientOptions;
  readonly #server: AuthorizationServer;
  readonly #customFetch: typeof fetch;
  readonly #telemetryConfig: TelemetryConfig;
  #jwks?: ReturnType<typeof createRemoteJWKSet>;
  readonly #discoveryCache: DiscoveryCache<string, DiscoveryCacheEntry>;
  readonly #inFlightDiscovery: Map<string, Promise<DiscoveryCacheEntry>>;
  readonly #jwksCache: JWKSCacheInput;
  /**
   * Sub-client for the Auth0 MFA API.
   *
   * @category MFA
   */
  public mfa: MfaClient;
  /**
   * Sub-client for passkey sign-up and login.
   *
   * @category Passkeys
   */
  public passkey: PasskeyClient;
  /**
   * Sub-client for the Auth0 Passwordless `/passwordless/start` endpoint
   * (`sendEmail`, `sendSms`). Token exchange for the codes it sends is done via
   * {@link AuthClient#getTokenByPasswordlessEmail} / {@link AuthClient#getTokenByPasswordlessSms}.
   *
   * @category Passwordless
   */
  public passwordless: PasswordlessClient;
  /**
   * Sub-client for database connection sign-up and password changes.
   *
   * @category Database
   */
  public database: DatabaseClient;
  /**
   * Sub-client for Auth0 Anonymous Sessions.
   *
   * Use `authClient.anonymous.createSession()` to establish an anonymous identity,
   * `authClient.anonymous.getAccessToken({ sessionToken: session.sessionToken })` to obtain (and renew) access tokens,
   * and `authClient.anonymous.logout()` to end the session.
   *
   * Requires the tenant and client to be configured for anonymous sessions.
   *
   * @category Anonymous Sessions
   */
  public anonymous: AnonymousSessionClient;

  /** @category Getting Started */
  constructor(options: AuthClientOptions) {
    this.#options = options;
    if (options.clockSkew !== undefined && !Number.isFinite(options.clockSkew)) {
      throw new TypeError('clockSkew must be a finite number of seconds.');
    }
    if (options.clockTolerance !== undefined && !(Number.isFinite(options.clockTolerance) && options.clockTolerance >= 0)) {
      throw new TypeError('clockTolerance must be a finite, non-negative number of seconds.');
    }
    // Validated first, so an unusable `domain` throws before anything else is set up.
    this.#server = resolveAuthorizationServer(options.domain, options.allowInsecureRequests);

    // When mTLS is being used, a custom fetch implementation is required.
    if (options.useMtls && !options.customFetch) {
      throw new NotSupportedError(
        NotSupportedErrorCode.MTLS_WITHOUT_CUSTOMFETCH_NOT_SUPPORT,
        'Using mTLS without a custom fetch implementation is not supported'
      );
    }

    this.#telemetryConfig = getTelemetryConfig(options.telemetry);
    const telemetryFetch = createTelemetryFetch(
      tagNetworkFailures(options.customFetch ?? ((...args) => fetch(...args))),
      this.#telemetryConfig
    );
    // Every request (openid-client, jose, discovery and the sub-clients) goes through this one fetch,
    // so wrapping it here bounds them all. Not set: no wrapper, today's behavior. `createTimeoutFetch`
    // validates `httpTimeout` and throws a TypeError for an invalid value, before anything below reads it.
    this.#customFetch =
      options.httpTimeout === undefined ? telemetryFetch : createTimeoutFetch(telemetryFetch, options.httpTimeout);

    // Use factory to create appropriate cache implementations
    const cacheConfig = resolveCacheConfig(options.discoveryCache);
    this.#discoveryCache = DiscoveryCacheFactory.createDiscoveryCache<string, DiscoveryCacheEntry>(cacheConfig);
    this.#inFlightDiscovery = new Map<string, Promise<DiscoveryCacheEntry>>();
    this.#jwksCache = DiscoveryCacheFactory.createJwksCache();

    this.mfa = new MfaClient({
      domain: this.#options.domain,
      baseUrl: this.#server.baseUrl,
      clientId: this.#options.clientId,
      clientSecret: this.#options.clientSecret,
      customFetch: this.#customFetch,
      telemetryConfig: this.#telemetryConfig,
      getConfiguration: async (requestOptions?: RequestOptions) =>
        (await this.#discoverForRequest(requestOptions)).configuration,
      createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
        const { serverMetadata } = await this.#discover();
        return this.#createConfiguration(serverMetadata, capturingFetch);
      },
    });

    // `/passkey/register` and `/passkey/challenge` require body-level client
    // authentication for confidential clients, so the sub-client receives the
    // client secret and the mTLS flag. Those endpoints accept `client_secret`
    // only, so no `clientAssertionSigningKey` is passed: they reject
    // `client_assertion`. The passkey token exchange is a standard OAuth grant
    // and authenticates via `grantRequest` instead, which supports every
    // client-authentication method.
    this.passkey = new PasskeyClient({
      domain: this.#options.domain,
      baseUrl: this.#server.baseUrl,
      clientId: this.#options.clientId,
      clientSecret: this.#options.clientSecret,
      useMtls: this.#options.useMtls,
      customFetch: this.#customFetch,
      telemetryConfig: this.#telemetryConfig,
      grantRequest: (async (grantType, params, requestOptions?: RequestOptions, capture?: boolean) => {
        // The passkey token exchange authenticates the client like any other
        // grant; `#discover()` throws `MissingClientAuthError` for public
        // clients that have no credentials configured.
        const { serverMetadata } = await this.#discover();

        // Build a dedicated configuration so the passkey JSON fetch shim is not
        // applied to the shared configuration used by other grants. The passkey
        // token endpoint requires a JSON body with `authn_response` as a nested
        // object; the shim rewrites the form-encoded request accordingly.
        // The per-request fetch (signal/headers/customFetch) is composed under
        // the shim so those behaviors are preserved for this call only.
        const requestFetch = this.#buildRequestFetch(requestOptions);

        if (capture) {
          // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
          const capturingFetch = createCapturingFetch(requestFetch);
          const configuration = await this.#createConfiguration(serverMetadata, capturingFetch);
          configuration[client.customFetch] = createPasskeyFetch(capturingFetch, grantType);
          const tokenEndpointResponse = await client.genericGrantRequest(
            configuration,
            grantType,
            params,
            this.#dpopOption(configuration, requestOptions)
          );
          const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
          const capturedResponse = capturingFetch.getCapturedResponse();
          if (!capturedResponse) {
            throw new MissingCapturedResponseError();
          }
          return { data, response: capturedResponse };
        }

        const configuration = await this.#createConfiguration(serverMetadata);
        configuration[client.customFetch] = createPasskeyFetch(requestFetch, grantType);

        const tokenEndpointResponse = await client.genericGrantRequest(
          configuration,
          grantType,
          params,
          this.#dpopOption(configuration, requestOptions)
        );
        return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
      }) as GrantRequestFn,
    });

    // `/passwordless/start` and `/otp/challenge` require body-level client authentication,
    // so the sub-client receives the client-auth options in addition to the MFA-style trio.
    // The OTP token exchange is a standard OAuth grant, so it runs through `grantRequest`
    // (the shared `openid-client` configuration) like the passkey token exchange — but
    // without the passkey JSON fetch shim, since this is a normal form-encoded grant.
    this.passwordless = new PasswordlessClient({
      domain: this.#options.domain,
      baseUrl: this.#server.baseUrl,
      clientId: this.#options.clientId,
      customFetch: this.#customFetch,
      telemetryConfig: this.#telemetryConfig,
      clientSecret: this.#options.clientSecret,
      clientAssertionSigningKey: this.#options.clientAssertionSigningKey,
      clientAssertionSigningAlg: this.#options.clientAssertionSigningAlg,
      useMtls: this.#options.useMtls,
      grantRequest: (async (grantType, params, requestOptions?: RequestOptions, capture?: boolean) => {
        // `#discoverForRequest()` throws `MissingClientAuthError` for public
        // clients that have no credentials configured; the OTP grant requires a
        // confidential client. When request options are supplied it returns a
        // per-call configuration carrying a request-scoped fetch.
        const { configuration } = await this.#discoverForRequest(requestOptions);

        if (capture) {
          // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
          const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
          const capturingFetch = createCapturingFetch(baseFetch);
          const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
          const tokenEndpointResponse = await client.genericGrantRequest(
            captureConfig,
            grantType,
            params,
            this.#dpopOption(captureConfig, requestOptions)
          );
          const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
          const capturedResponse = capturingFetch.getCapturedResponse();
          if (!capturedResponse) {
            throw new MissingCapturedResponseError();
          }
          return { data, response: capturedResponse };
        }

        // Bare path: no fullResponse wrapping needed. The callers read HTTP metadata from the
        // thrown error's own `.response` field (set by oauth4webapi) via attachHttpMetadata.
        const tokenEndpointResponse = await client.genericGrantRequest(
          configuration,
          grantType,
          params,
          this.#dpopOption(configuration, requestOptions)
        );
        return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
      }) as GrantRequestFn,
    });

    this.database = new DatabaseClient({
      domain: this.#options.domain,
      baseUrl: this.#server.baseUrl,
      clientId: this.#options.clientId,
      customFetch: this.#customFetch,
      telemetryConfig: this.#telemetryConfig,
    });

    this.anonymous = new AnonymousSessionClient({
      domain: this.#options.domain,
      baseUrl: this.#server.baseUrl,
      // Under mTLS the anonymous endpoints are reached through the origin of the mTLS token endpoint alias,
      // which only discovery knows. `#discover()` throws the missing-alias error when none is advertised.
      ...(this.#options.useMtls && {
        resolveBaseUrl: async () => {
          const alias = new URL((await this.#discover()).serverMetadata.mtls_endpoint_aliases!.token_endpoint!);
          // The session token goes to this origin, so it must not be sent over plain http.
          if (alias.protocol !== 'https:') {
            throw new NotSupportedError(
              NotSupportedErrorCode.MTLS_ENDPOINT_ALIASES_MISSING,
              'The mtls_endpoint_aliases.token_endpoint of the discovery document must use https.'
            );
          }
          return alias.origin;
        },
      }),
      clientId: this.#options.clientId,
      clientSecret: this.#options.clientSecret,
      clientAssertionSigningKey: this.#options.clientAssertionSigningKey,
      clientAssertionSigningAlg: this.#options.clientAssertionSigningAlg,
      useMtls: this.#options.useMtls,
      customFetch: this.#customFetch,
    });
  }

  #getDiscoveryCacheKey(): string {
    return `${this.#server.cacheKey}|mtls:${this.#options.useMtls ? '1' : '0'}`;
  }

  async #createConfiguration(
    serverMetadata: client.ServerMetadata,
    fetchImpl?: typeof fetch,
    clientAuthOptional = false
  ): Promise<client.Configuration> {
    // With mTLS the token requests must go to the mTLS alias, but the HTTP library falls back to the plain
    // token endpoint when none is advertised. Every configuration is built here from the server metadata,
    // so checking here stops every grant before it reaches the token endpoint.
    if (this.#options.useMtls && !serverMetadata.mtls_endpoint_aliases?.token_endpoint) {
      throw new NotSupportedError(
        NotSupportedErrorCode.MTLS_ENDPOINT_ALIASES_MISSING,
        'useMtls is enabled, but the discovery document does not advertise mtls_endpoint_aliases.token_endpoint. Ensure mTLS is enabled on the Auth0 tenant and that requests use its custom domain.'
      );
    }
    const clientAuth = await this.#getClientAuth(clientAuthOptional);
    const configuration = new client.Configuration(
      serverMetadata,
      this.#options.clientId,
      {
        client_secret: this.#options.clientSecret,
        use_mtls_endpoint_aliases: this.#options.useMtls,
        // Only set when configured, so openid-client keeps its own defaults otherwise.
        ...(this.#options.clockSkew !== undefined && { [client.clockSkew]: this.#options.clockSkew }),
        ...(this.#options.clockTolerance !== undefined && { [client.clockTolerance]: this.#options.clockTolerance }),
      },
      clientAuth
    );
    configuration[client.customFetch] = fetchImpl ?? this.#customFetch;
    if (this.#options.allowInsecureRequests) {
      client.allowInsecureRequests(configuration);
    }
    if (this.#options.httpTimeout !== undefined) {
      configuration.timeout = openidClientTimeoutSeconds(this.#options.httpTimeout);
    }
    return configuration;
  }

  /**
   * Builds a request-scoped `fetch` from {@link RequestOptions} for a single
   * call. Composes over the client's telemetry/mTLS-wrapped fetch so those
   * behaviors are preserved. Returns the shared client fetch untouched when no
   * request options are supplied.
   *
   * Reserved headers set by the SDK win: the telemetry `Auth0-Client` header is
   * applied last by the telemetry wrapper, and `Authorization` supplied by the
   * caller is ignored.
   */
  #buildRequestFetch(requestOptions?: RequestOptions): typeof fetch {
    return composeRequestFetch(this.#customFetch, requestOptions, this.#telemetryConfig);
  }

  /**
   * Builds the DPoP option to pass into an `openid-client` grant call, when the
   * caller supplied a key pair (RFC 9449). Returns `{}` for the bearer-token case
   * so existing behavior is unchanged.
   *
   * The handle MUST bind to the SAME {@link client.Configuration} that performs
   * the request — the per-invocation capture config, not the shared one. The
   * handle keeps the server's DPoP nonce for the retry on `use_dpop_nonce`,
   * which `openid-client` (6.9.1 and later) performs once, in its dedicated
   * grant functions and in `genericGrantRequest`.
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
   * Resolves discovery like {@link AuthClient.#discover}, but when
   * {@link RequestOptions} are supplied returns a per-call {@link client.Configuration}
   * carrying a request-scoped fetch. The per-call configuration reuses cached
   * server metadata and client authentication (no extra discovery) and never
   * mutates the shared configuration, so it is safe under concurrency.
   */
  async #discoverForRequest(
    requestOptions?: RequestOptions,
    clientAuthOptional = false
  ): Promise<{ configuration: client.Configuration; serverMetadata: client.ServerMetadata }> {
    const { configuration, serverMetadata } = await this.#discover(clientAuthOptional);
    if (!requestOptions) {
      return { configuration, serverMetadata };
    }
    const requestFetch = this.#buildRequestFetch(requestOptions);
    const requestConfiguration = await this.#createConfiguration(
      serverMetadata,
      requestFetch,
      clientAuthOptional
    );
    return { configuration: requestConfiguration, serverMetadata };
  }

  /**
   * Initializes the SDK by performing Metadata Discovery.
   *
   * Discovers and caches the OAuth 2.0 Authorization Server metadata from the
   * Auth0 tenant's well-known endpoint. This metadata is required for subsequent
   * operations and is cached for the lifetime of the AuthClient instance.
   *
   * @private
   * @returns Promise resolving to the cached configuration and server metadata
   */
  async #discover(clientAuthOptional = false) {
    // Two instance caches: `#configuration` is built with real client auth and
    // only satisfies strict callers; `#optionalConfiguration` is the `None()`-based
    // configuration used by optional-auth callers (currently `getUserInfo`). They
    // are kept separate so a public-client configuration can never poison a
    // confidential call, while both paths still get instance-level caching (which
    // matters when `#discoveryCache` is disabled, e.g. ttl 0).
    const instanceConfiguration = clientAuthOptional ? this.#optionalConfiguration : this.#configuration;
    if (instanceConfiguration && this.#serverMetadata) {
      return { configuration: instanceConfiguration, serverMetadata: this.#serverMetadata };
    }

    const cacheKey = this.#getDiscoveryCacheKey();
    // Metadata is independent of client authentication, so `#discoveryCache` (and
    // the in-flight fetch below) are keyed by `cacheKey` alone and shared across
    // strict and optional callers. Only the auth-bearing Configuration is built
    // per caller, so a strict-auth failure never denies a public-client call and
    // two concurrent callers on a cold cache trigger a single discovery request.
    // Strict callers must fail fast on missing/invalid client credentials before
    // any discovery network request (e.g. an unparseable private key). Priming
    // client auth here preserves that behavior even though the discovery fetch
    // itself no longer carries client auth. Optional callers skip this and never
    // require credentials.
    if (!clientAuthOptional) {
      await this.#getClientAuth(false);
    }

    const cached = this.#discoveryCache.get(cacheKey);
    if (cached) {
      return this.#configurationFromMetadata(cached.serverMetadata, clientAuthOptional);
    }

    const inFlight = this.#inFlightDiscovery.get(cacheKey);
    if (inFlight) {
      const entry = await inFlight;
      return this.#configurationFromMetadata(entry.serverMetadata, clientAuthOptional);
    }

    // Fetch metadata with no client auth: discovery only reads the well-known
    // document and never authenticates, so `None()` is sufficient and keeps this
    // fetch shareable between strict and optional callers.
    const discoveryPromise = (async () => {
      let configuration: client.Configuration;
      try {
        configuration = await client.discovery(
          this.#server.issuer,
          this.#options.clientId,
          { use_mtls_endpoint_aliases: this.#options.useMtls },
          client.None(),
          {
            [client.customFetch]: this.#customFetch,
            ...(this.#options.allowInsecureRequests && { execute: [client.allowInsecureRequests] }),
            ...(this.#options.httpTimeout !== undefined && {
              timeout: openidClientTimeoutSeconds(this.#options.httpTimeout),
            }),
          }
        );
      } catch (e) {
        // Marked here, around the fetch of the discovery document only, so that a failure of client
        // authentication setup (an unreadable signing key) is not reported as a discovery failure.
        tagTokenFailure(e, 'discovery');
        throw e;
      }

      const serverMetadata = configuration.serverMetadata();
      this.#discoveryCache.set(cacheKey, { serverMetadata });
      return { serverMetadata };
    })();

    // Prevent unhandled rejection warnings when discovery fails.
    void discoveryPromise.catch(() => undefined);
    this.#inFlightDiscovery.set(cacheKey, discoveryPromise);

    try {
      const { serverMetadata } = await discoveryPromise;
      return this.#configurationFromMetadata(serverMetadata, clientAuthOptional);
    } finally {
      this.#inFlightDiscovery.delete(cacheKey);
    }
  }

  /**
   * Builds a {@link client.Configuration} for the caller's auth mode from shared
   * server metadata and persists it to the matching instance cache. For strict
   * callers this constructs the auth-bearing configuration (and throws
   * `MissingClientAuthError` for public clients); for optional callers it builds
   * the `None()`-based configuration used by bearer-protected endpoints.
   */
  async #configurationFromMetadata(serverMetadata: client.ServerMetadata, clientAuthOptional: boolean) {
    const configuration = await this.#createConfiguration(serverMetadata, undefined, clientAuthOptional);
    this.#serverMetadata = serverMetadata;
    if (clientAuthOptional) {
      this.#optionalConfiguration = configuration;
    } else {
      this.#configuration = configuration;
    }
    return { configuration, serverMetadata };
  }

  /**
   * Returns the discovered server metadata for the configured domain.
   *
   * This does not accept `RequestOptions`: its only network call is OIDC
   * discovery, which runs through the client's configured fetch and is cached,
   * so a per-request `signal`/`headers`/`customFetch` could not take effect here.
   *
   * @returns A promise resolving to the server metadata of the Auth0 tenant (`issuer`, endpoints and supported features).
   *
   * @category Getting Started
   */
  public async getServerMetadata(): Promise<client.ServerMetadata> {
    const { serverMetadata } = await this.#discover();
    return serverMetadata;
  }

  /**
   * Builds the URL to redirect the user-agent to to request authorization at Auth0.
   * @param options Options used to configure the authorization URL.
   *
   * @throws {BuildAuthorizationUrlError} If there was an issue when building the Authorization URL.
   *
   * @returns A promise resolving to an object, containing the authorizationUrl and codeVerifier.
   *
   * @category Login & Logout
   */
  async buildAuthorizationUrl(options?: BuildAuthorizationUrlOptions): Promise<BuildAuthorizationUrlResult> {
    const { serverMetadata } = await this.#discover();

    if (options?.pushedAuthorizationRequests && !serverMetadata.pushed_authorization_request_endpoint) {
      throw new NotSupportedError(
        NotSupportedErrorCode.PAR_NOT_SUPPORTED,
        'The Auth0 tenant does not have pushed authorization requests enabled. Learn how to enable it here: https://auth0.com/docs/get-started/applications/configure-par'
      );
    }

    try {
      return await this.#buildAuthorizationUrl(options);
    } catch (e) {
      throw new BuildAuthorizationUrlError(e as OAuth2Error);
    }
  }

  /**
   * Builds the URL to redirect the user-agent to to link a user account at Auth0.
   * @param options Options used to configure the link user URL.
   *
   * @throws {BuildLinkUserUrlError} If there was an issue when building the Link User URL.
   *
   * @returns A promise resolving to an object, containing the linkUserUrl and codeVerifier.
   *
   * @category Account Linking
   */
  public async buildLinkUserUrl(options: BuildLinkUserUrlOptions): Promise<BuildLinkUserUrlResult> {
    try {
      const result = await this.#buildAuthorizationUrl({
        authorizationParams: {
          ...options.authorizationParams,
          requested_connection: options.connection,
          requested_connection_scope: options.connectionScope,
          scope: 'openid link_account offline_access',
          id_token_hint: options.idToken,
        },
      });

      return {
        linkUserUrl: result.authorizationUrl,
        codeVerifier: result.codeVerifier,
      };
    } catch (e) {
      throw new BuildLinkUserUrlError(e as OAuth2Error);
    }
  }

  /**
   * Builds the URL to redirect the user-agent to to unlink a user account at Auth0.
   * @param options Options used to configure the unlink user URL.
   *
   * @throws {BuildUnlinkUserUrlError} If there was an issue when building the Unlink User URL.
   *
   * @returns A promise resolving to an object, containing the unlinkUserUrl and codeVerifier.
   *
   * @category Account Linking
   */
  public async buildUnlinkUserUrl(options: BuildUnlinkUserUrlOptions): Promise<BuildUnlinkUserUrlResult> {
    try {
      const result = await this.#buildAuthorizationUrl({
        authorizationParams: {
          ...options.authorizationParams,
          requested_connection: options.connection,
          scope: 'openid unlink_account',
          id_token_hint: options.idToken,
        },
      });

      return {
        unlinkUserUrl: result.authorizationUrl,
        codeVerifier: result.codeVerifier,
      };
    } catch (e) {
      throw new BuildUnlinkUserUrlError(e as OAuth2Error);
    }
  }

  /**
   * Authenticates using Client-Initiated Backchannel Authentication.
   *
   * This method will initialize the backchannel authentication process with Auth0, and poll the token endpoint until the authentication is complete.
   *
   * Using Client-Initiated Backchannel Authentication requires the feature to be enabled in the Auth0 dashboard.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @see https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow
   * @param options Options used to configure the backchannel authentication process.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @throws {BackchannelAuthenticationError} If there was an issue when doing backchannel authentication.
   * @remarks
   * `statusCode` and `headers` on a thrown {@link BackchannelAuthenticationError} describe the HTTP
   * response that caused the failure, when there is one. That is the `/bc-authorize` response if
   * initiation failed, or the token-endpoint response if polling failed. They are `undefined` when the
   * failure has no HTTP response, for example a network error.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Backchannel Authentication
   */
  async backchannelAuthentication(
    options: BackchannelAuthenticationOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Authenticates using Client-Initiated Backchannel Authentication.
   *
   * This method will initialize the backchannel authentication process with Auth0, and poll the token endpoint until the authentication is complete.
   *
   * Using Client-Initiated Backchannel Authentication requires the feature to be enabled in the Auth0 dashboard.
   * @see https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow
   * @param options Options used to configure the backchannel authentication process.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {BackchannelAuthenticationError} If there was an issue when doing backchannel authentication.
   *
   * @remarks
   * `statusCode` and `headers` on a thrown {@link BackchannelAuthenticationError} describe the HTTP
   * response that caused the failure, when there is one. That is the `/bc-authorize` response if
   * initiation failed, or the token-endpoint response if polling failed. They are `undefined` when the
   * failure has no HTTP response, for example a network error.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @category Backchannel Authentication
   */
  async backchannelAuthentication(
    options: BackchannelAuthenticationOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  async backchannelAuthentication(
    options: BackchannelAuthenticationOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration, serverMetadata } = await this.#discoverForRequest(requestOptions);

    const additionalParams = stripNullishProperties({
      ...this.#options.authorizationParams,
      ...options?.authorizationParams,
    });

    const params = new URLSearchParams({
      scope: DEFAULT_SCOPES,
      ...additionalParams,
      client_id: this.#options.clientId,
      binding_message: options.bindingMessage,
      login_hint: JSON.stringify({
        format: 'iss_sub',
        iss: serverMetadata.issuer,
        sub: options.loginHint.sub,
      }),
    });

    if (options.requestedExpiry) {
      params.append('requested_expiry', options.requestedExpiry.toString());
    }

    if (options.authorizationDetails) {
      params.append('authorization_details', JSON.stringify(options.authorizationDetails));
    }

    if (options.fullResponse) {
      const capturingFetch = createCapturingFetch(
        (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch
      );
      const captureConfig = await this.#createConfiguration(
        configuration.serverMetadata(),
        capturingFetch
      );
      try {
        // initiateBackchannelAuthentication uses the request-scoped config (not captureConfig) intentionally:
        // the capture must wrap the token-issuing call (polling) so capturedResponse holds the token response.
        // BC-authorize is not the token endpoint and its response is not part of ApiResponse<T>.
        const backchannelAuthenticationResponse = await client.initiateBackchannelAuthentication(configuration, params);
        const tokenEndpointResponse = await client.pollBackchannelAuthenticationGrant(
          captureConfig,
          backchannelAuthenticationResponse,
          undefined,
          this.#dpopOption(captureConfig, requestOptions)
        );
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data: TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse), response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new BackchannelAuthenticationError(await toOAuth2ErrorAsync(e));
        attachHttpMetadata(err, e, capturingFetch.getCapturedResponse());
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const backchannelAuthenticationResponse = await client.initiateBackchannelAuthentication(configuration, params);

      const tokenEndpointResponse = await client.pollBackchannelAuthenticationGrant(
        captureConfig,
        backchannelAuthenticationResponse,
        undefined,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new BackchannelAuthenticationError(await toOAuth2ErrorAsync(e));
      attachHttpMetadata(err, e, capturingFetch.getCapturedResponse());
      throw err;
    }
  }

  /**
   * Initiates Client-Initiated Backchannel Authentication flow by calling the `/bc-authorize` endpoint.
   * This method only initiates the authentication request and returns the `auth_req_id` to be used in subsequent calls to `backchannelAuthenticationGrant`.
   *
   * Typically, you would call this method to start the authentication process, then use the returned `auth_req_id` to poll for the token using `backchannelAuthenticationGrant`.
   *
   * @param options Options used to configure the backchannel authentication initiation.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {BackchannelAuthenticationError} If there was an issue when initiating backchannel authentication.
   *
   * @returns An object containing `authReqId`, `expiresIn`, and `interval` for polling.
   *
   * @category Backchannel Authentication
   */
  async initiateBackchannelAuthentication(options: BackchannelAuthenticationOptions, requestOptions?: RequestOptions) {
    const { configuration, serverMetadata } = await this.#discoverForRequest(requestOptions);

    const additionalParams = stripNullishProperties({
      ...this.#options.authorizationParams,
      ...options?.authorizationParams,
    });

    const params = new URLSearchParams({
      scope: DEFAULT_SCOPES,
      ...additionalParams,
      client_id: this.#options.clientId,
      binding_message: options.bindingMessage,
      login_hint: JSON.stringify({
        format: 'iss_sub',
        iss: serverMetadata.issuer,
        sub: options.loginHint.sub,
      }),
    });

    if (options.requestedExpiry) {
      params.append('requested_expiry', options.requestedExpiry.toString());
    }

    if (options.authorizationDetails) {
      params.append('authorization_details', JSON.stringify(options.authorizationDetails));
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const backchannelAuthenticationResponse = await client.initiateBackchannelAuthentication(captureConfig, params);

      return {
        authReqId: backchannelAuthenticationResponse.auth_req_id,
        expiresIn: backchannelAuthenticationResponse.expires_in,
        interval: backchannelAuthenticationResponse.interval,
      };
    } catch (e) {
      const err = new BackchannelAuthenticationError(await toOAuth2ErrorAsync(e));
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Exchanges the `auth_req_id` obtained from `initiateBackchannelAuthentication` for tokens.
   *
   * @param authReqId The `auth_req_id` obtained from `initiateBackchannelAuthentication`.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {BackchannelAuthenticationError} If there was an issue when exchanging the `auth_req_id` for tokens.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @remarks
   * This method does not support the `fullResponse` opt-in in v1. It accepts
   * only `{ authReqId }` with no general options object; adding `fullResponse`
   * would require introducing a new options type and is deferred to a later
   * revision.
   * TODO(#<issue-number>): add fullResponse overload to backchannelAuthenticationGrant in a future minor.
   *
   * @category Backchannel Authentication
   */
  async backchannelAuthenticationGrant({ authReqId }: { authReqId: string }, requestOptions?: RequestOptions) {
    const { configuration } = await this.#discoverForRequest(requestOptions);
    const params = new URLSearchParams({
      auth_req_id: authReqId,
    });

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.genericGrantRequest(
        captureConfig,
        'urn:openid:params:grant-type:ciba',
        params,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new BackchannelAuthenticationError(await toOAuth2ErrorAsync(e));
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Retrieves a token for a connection using Token Vault.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @deprecated Since v1.2.0. Use {@link exchangeToken} with a Token Vault payload:
   *   `exchangeToken({ connection, subjectToken, subjectTokenType, loginHint?, scope?, extra? })`.
   * This method remains for backward compatibility and is planned for removal in v2.0.
   *
   * This is a convenience wrapper around exchangeToken() for Token Vault scenarios,
   * providing a simpler API for the common use case of exchanging Auth0 tokens for
   * federated access tokens.
   *
   * Either a refresh token or access token must be provided, but not both. The method
   * automatically determines the correct subject_token_type based on which token is provided.
   * @param options Options for retrieving an access token for a connection.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @throws {TokenForConnectionError} If there was an issue requesting the access token,
   *                                    or if both/neither token types are provided.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   * @see {@link exchangeToken} for the unified token exchange method with more options
   *
   * @category Access Tokens
   */
  public async getTokenForConnection(
    options: TokenForConnectionOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Retrieves a token for a connection using Token Vault.
   *
   * @deprecated Since v1.2.0. Use {@link exchangeToken} with a Token Vault payload:
   *   `exchangeToken({ connection, subjectToken, subjectTokenType, loginHint?, scope?, extra? })`.
   * This method remains for backward compatibility and is planned for removal in v2.0.
   *
   * This is a convenience wrapper around exchangeToken() for Token Vault scenarios,
   * providing a simpler API for the common use case of exchanging Auth0 tokens for
   * federated access tokens.
   *
   * Either a refresh token or access token must be provided, but not both. The method
   * automatically determines the correct subject_token_type based on which token is provided.
   *
   * @param options Options for retrieving an access token for a connection.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {TokenForConnectionError} If there was an issue requesting the access token,
   *                                    or if both/neither token types are provided.
   *
   * @returns The access token for the connection
   *
   * @see {@link exchangeToken} for the unified token exchange method with more options
   *
   * @example Using an access token (deprecated, use exchangeToken instead)
   * ```typescript
   * const response = await authClient.getTokenForConnection({
   *   connection: 'google-oauth2',
   *   accessToken: auth0AccessToken,
   *   loginHint: 'user@example.com'
   * });
   * ```
   *
   * @example Using a refresh token (deprecated, use exchangeToken instead)
   * ```typescript
   * const response = await authClient.getTokenForConnection({
   *   connection: 'salesforce',
   *   refreshToken: auth0RefreshToken
   * });
   * ```
   *
   * @category Access Tokens
   */
  public async getTokenForConnection(
    options: TokenForConnectionOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenForConnection(
    options: TokenForConnectionOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    if (options.refreshToken && options.accessToken) {
      throw new TokenForConnectionError('Either a refresh or access token should be specified, but not both.');
    }

    const subjectTokenValue = options.accessToken ?? options.refreshToken;
    if (!subjectTokenValue) {
      throw new TokenForConnectionError('Either a refresh or access token must be specified.');
    }

    try {
      return await this.exchangeToken(
        {
          connection: options.connection,
          subjectToken: subjectTokenValue,
          subjectTokenType: options.accessToken ? SUBJECT_TYPE_ACCESS_TOKEN : SUBJECT_TYPE_REFRESH_TOKEN,
          loginHint: options.loginHint,
          ...(options.fullResponse ? { fullResponse: true as const } : {}),
        } as TokenVaultExchangeOptions & FullResponseOption,
        requestOptions
      );
    } catch (e) {
      // Wrap TokenExchangeError in TokenForConnectionError for backward compatibility
      if (e instanceof TokenExchangeError) {
        const fce = new TokenForConnectionError(e.message, e.cause);
        fce.statusCode = e.statusCode;
        fce.headers = e.headers;
        throw fce;
      }
      throw e;
    }
  }

  /**
   * Internal implementation for Access Token Exchange with Token Vault.
   *
   * Exchanges an Auth0 token (access token or refresh token) for an external provider's access token
   * from a third-party provider configured in Token Vault. The external provider's refresh token
   * is securely stored in Auth0 and never exposed to the client.
   *
   * This method constructs the appropriate request for Auth0's proprietary Token Vault
   * grant type and handles the exchange with proper validation and error handling.
   *
   * @private
   * @param options Access Token Exchange with Token Vault configuration including connection and optional hints
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to TokenResponse containing the external provider's access token
   * @throws {TokenExchangeError} When validation fails, audience/resource are provided,
   *                               or the exchange operation fails
   */
  async #exchangeTokenVaultToken(
    options: TokenVaultExchangeOptions,
    requestOptions?: RequestOptions,
    capture?: boolean
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    if ('audience' in options || 'resource' in options) {
      throw new TokenExchangeError('audience and resource parameters are not supported for Token Vault exchanges');
    }

    validateSubjectToken(options.subjectToken);

    const tokenRequestParams = new URLSearchParams({
      connection: options.connection,
      subject_token: options.subjectToken,
      subject_token_type: options.subjectTokenType ?? SUBJECT_TYPE_ACCESS_TOKEN,
      requested_token_type: options.requestedTokenType ?? REQUESTED_TOKEN_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN,
    });

    if (options.loginHint) {
      tokenRequestParams.append('login_hint', options.loginHint);
    }
    if (options.scope) {
      tokenRequestParams.append('scope', options.scope);
    }

    appendExtraParams(tokenRequestParams, options.extra);

    if (capture) {
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
      try {
        const tokenEndpointResponse = await client.genericGrantRequest(
              captureConfig,
              GRANT_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN,
              tokenRequestParams,
              this.#dpopOption(captureConfig, requestOptions)
            );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenExchangeError(
          `Failed to exchange token for connection '${options.connection}'.`,
          await toOAuth2ErrorAsync(e)
        );
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.genericGrantRequest(
          captureConfig,
          GRANT_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN,
          tokenRequestParams,
          this.#dpopOption(captureConfig, requestOptions)
        );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenExchangeError(
        `Failed to exchange token for connection '${options.connection}'.`,
        await toOAuth2ErrorAsync(e)
      );
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Finalizes post-processing for profile token exchange: act-claim population.
   * Called by both capture and non-capture paths in #exchangeProfileToken.
   *
   * The organization is not checked against the ID token here: the ID token's organization claim can be
   * absent or differ from the requested organization, so the SDK does not require it to match.
   *
   * @private
   * @param tokenResponse The token response to finalize (mutated in place)
   * @param tokenEndpointResponse The raw token endpoint response
   * @param options Exchange options containing actorToken
   * @returns The finalized tokenResponse (same reference)
   */
  #finalizeProfileToken(
    tokenResponse: TokenResponse,
    tokenEndpointResponse: Awaited<ReturnType<typeof client.genericGrantRequest>>,
    options: ExchangeProfileOptions
  ): TokenResponse {
    if (options.actorToken) {
      if (tokenResponse.claims?.act) {
        tokenResponse.act = tokenResponse.claims.act as ActClaim;
      } else {
        try {
          tokenResponse.act = decodeJwt(tokenEndpointResponse.access_token).act as ActClaim | undefined;
        } catch {
          // opaque access token — act claim not available
        }
      }
    }
    return tokenResponse;
  }

  /**
   * Internal implementation for Token Exchange via Token Exchange Profile (RFC 8693).
   *
   * Exchanges a custom token for Auth0 tokens targeting a specific API audience,
   * preserving user identity. This enables first-party on-behalf-of flows where
   * a custom token (e.g., from an MCP server, legacy system, or partner service)
   * is exchanged for Auth0 tokens.
   *
   * Requires a Token Exchange Profile configured in Auth0 that defines the
   * subject_token_type, validation logic, and user mapping.
   *
   * @private
   * @param options Token Exchange Profile configuration including token type and target API
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to TokenResponse containing Auth0 tokens
   * @throws {TokenExchangeError} When validation fails or the exchange operation fails
   */
  async #exchangeProfileToken(
    options: ExchangeProfileOptions,
    requestOptions?: RequestOptions,
    capture?: boolean
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    // Validate the input first, so invalid input fails before any request, discovery included.
    validateSubjectToken(options.subjectToken);
    validateTokenType('subject_token_type', options.subjectTokenType);

    if (options.organization !== undefined) {
      assertValidOrganization(options.organization);
    }

    if (options.actorToken !== undefined && typeof options.actorToken !== 'string') {
      throw new TokenExchangeError('actorToken must be a string');
    }
    // RFC 8693 section 2.1: actor_token_type is required with actor_token and must not be sent
    // without it. An empty actor token counts as no actor token, so its type is dropped as well.
    const hasActorToken = typeof options.actorToken === 'string' && options.actorToken.length > 0;
    if (hasActorToken) {
      if (options.actorTokenType === undefined || options.actorTokenType === '') {
        throw new TokenExchangeError('actorTokenType is required when actorToken is provided');
      }
      validateTokenType('actor_token_type', options.actorTokenType);
    }

    const { configuration } = await this.#discoverForRequest(requestOptions);

    const tokenRequestParams = new URLSearchParams({
      subject_token_type: options.subjectTokenType,
      subject_token: options.subjectToken,
    });

    if (options.audience) {
      tokenRequestParams.append('audience', options.audience);
    }
    if (options.scope) {
      tokenRequestParams.append('scope', options.scope);
    }
    if (options.requestedTokenType) {
      tokenRequestParams.append('requested_token_type', options.requestedTokenType);
    }
    if (options.organization) {
      tokenRequestParams.append('organization', options.organization);
    }
    if (hasActorToken) {
      tokenRequestParams.append('actor_token', options.actorToken!);
      tokenRequestParams.append('actor_token_type', options.actorTokenType!);
    }

    appendExtraParams(tokenRequestParams, options.extra);

    if (capture) {
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
      let data, tokenEndpointResponse, capturedResponse;
      try {
        tokenEndpointResponse = await client.genericGrantRequest(
          captureConfig,
          TOKEN_EXCHANGE_GRANT_TYPE,
          tokenRequestParams,
          this.#dpopOption(captureConfig, requestOptions)
        );
        data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenExchangeError(
          `Failed to exchange token of type '${options.subjectTokenType}'${options.audience ? ` for audience '${options.audience}'` : ''}.`,
          await toOAuth2ErrorAsync(e)
        );
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
      this.#finalizeProfileToken(data, tokenEndpointResponse, options);
      return { data, response: capturedResponse };
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    let tokenResponse: TokenResponse;
    let tokenEndpointResponse: Awaited<ReturnType<typeof client.genericGrantRequest>>;
    try {
      tokenEndpointResponse = await client.genericGrantRequest(
        captureConfig,
        TOKEN_EXCHANGE_GRANT_TYPE,
        tokenRequestParams,
        this.#dpopOption(captureConfig, requestOptions)
      );

      tokenResponse = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenExchangeError(
        `Failed to exchange token of type '${options.subjectTokenType}'${options.audience ? ` for audience '${options.audience}'` : ''}.`,
        await toOAuth2ErrorAsync(e)
      );
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }

    this.#finalizeProfileToken(tokenResponse, tokenEndpointResponse, options);

    return tokenResponse;
  }

  /**
   * @overload
   * Exchanges a custom token for Auth0 tokens using RFC 8693 Token Exchange via Token Exchange Profile.
   *
   * This overload is used when you DON'T provide a `connection` parameter.
   * It enables exchanging custom tokens (from MCP servers, legacy systems, or partner
   * services) for Auth0 tokens targeting a specific API audience. Requires a Token
   * Exchange Profile configured in Auth0.
   *
   * When `organization` is provided, it is sent with the exchange. The ID token is not checked against
   * it: its organization claim can be absent or differ from the requested organization.
   *
   * @param options Token Exchange Profile configuration (without `connection` parameter)
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to TokenResponse with Auth0 tokens
   * @throws {TokenExchangeError} When the token exchange or non-organization option validation fails
   * @throws {MissingClientAuthError} When client authentication is not configured
   * @throws {OrganizationValidationError} When `organization` is blank
   *
   * @example
   * ```typescript
   * // Exchange custom token (organization is optional)
   * const response = await authClient.exchangeToken({
   *   subjectTokenType: 'urn:acme:mcp-token',
   *   subjectToken: mcpServerToken,
   *   audience: 'https://api.example.com',
   *   organization: 'org_abc123', // Optional - Organization ID or name
   *   scope: 'openid profile read:data'
   * });
   * // The resulting access token will include the organization ID in its payload
   * ```
   *
   * @example Token Exchange with validation context
   * ```typescript
   * const response = await authClient.exchangeToken({
   *   subjectTokenType: 'urn:acme:legacy-token',
   *   subjectToken: legacySystemToken,
   *   audience: 'https://api.acme.com',
   *   scope: 'openid offline_access',
   *   extra: {
   *     device_id: 'device-12345',
   *     session_id: 'sess-abc',
   *     migration_context: 'legacy-system-v1'
   *   }
   * });
   * ```
   *
   * @category Token Exchange
   */
  public exchangeToken(options: ExchangeProfileOptions, requestOptions?: RequestOptions): Promise<TokenResponse>;

  /**
   * @overload
   * Exchanges an Auth0 token for an external provider's access token using Token Vault.
   *
   * This overload is used when you DO provide a `connection` parameter.
   * It exchanges Auth0 tokens (access or refresh) for external provider's access tokens
   * (Google, Facebook, etc.). The external provider's refresh token is securely stored in
   * Auth0's Token Vault.
   *
   * @param options Token Vault exchange configuration (with `connection` parameter)
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to TokenResponse with external provider's access token
   * @throws {TokenExchangeError} When exchange fails or validation errors occur
   * @throws {MissingClientAuthError} When client authentication is not configured
   *
   * @example
   * ```typescript
   * const response = await authClient.exchangeToken({
   *   connection: 'google-oauth2',
   *   subjectToken: auth0AccessToken,
   *   loginHint: 'user@example.com'
   * });
   * ```
   */
  public exchangeToken(options: TokenVaultExchangeOptions, requestOptions?: RequestOptions): Promise<TokenResponse>;

  /**
   * @overload
   * Exchanges a custom token for Auth0 tokens using RFC 8693 Token Exchange via Token Exchange Profile.
   *
   * This overload is used when you DON'T provide a `connection` parameter and pass `fullResponse: true`.
   * It does not perform the Token Vault exchange. Both flows require a confidential client (client
   * credentials must be configured).
   *
   * When `organization` is provided, it is sent with the exchange. The ID token is not checked against
   * it: its organization claim can be absent or differ from the requested organization.
   *
   * This form resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Token Exchange Profile configuration (without `connection` parameter)
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   * @throws {TokenExchangeError} When the token exchange or non-organization option validation fails
   * @throws {MissingClientAuthError} When client authentication is not configured
   * @throws {OrganizationValidationError} When `organization` is blank
   * @see {@link ExchangeProfileOptions} for Token Exchange Profile parameters
   * @see {@link TokenVaultExchangeOptions} for Token Vault parameters
   * @see {@link https://auth0.com/docs/authenticate/custom-token-exchange Custom Token Exchange Docs}
   * @see {@link https://auth0.com/docs/secure/tokens/token-vault Token Vault Docs}
   *
   * @category Token Exchange
   */
  public async exchangeToken(
    options: ExchangeProfileOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * @overload
   * Exchanges an Auth0 token for an external provider's access token using Token Vault.
   *
   * This overload is used when you DO provide a `connection` parameter and `fullResponse: true`.
   * It does not perform the custom token (profile) exchange described above.
   *
   * @param options Token Vault exchange configuration (with `connection` parameter)
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to ApiResponse<TokenResponse> with the external provider's access token
   * @throws {TokenExchangeError} When exchange fails or validation errors occur
   * @throws {MissingClientAuthError} When client authentication is not configured
   */
  public async exchangeToken(
    options: TokenVaultExchangeOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  public async exchangeToken(
    options: ExchangeProfileOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  /**
   * @overload
   * Exchanges an Auth0 token for an external provider's access token using Token Vault.
   *
   * This overload is used when you DO provide a `connection` parameter.
   * It does not perform the custom token (profile) exchange described above.
   *
   * @param options Token Vault exchange configuration (with `connection` parameter)
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to TokenResponse with the external provider's access token
   * @throws {TokenExchangeError} When exchange fails or validation errors occur
   * @throws {MissingClientAuthError} When client authentication is not configured
   */
  public async exchangeToken(
    options: TokenVaultExchangeOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async exchangeToken(
    options: (ExchangeProfileOptions | TokenVaultExchangeOptions) & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    if (options.fullResponse) {
      return 'connection' in options
        ? this.#exchangeTokenVaultToken(options, requestOptions, true)
        : this.#exchangeProfileToken(options, requestOptions, true);
    }
    return 'connection' in options
      ? this.#exchangeTokenVaultToken(options, requestOptions)
      : this.#exchangeProfileToken(options, requestOptions);
  }

  /**
   * Retrieves a token by exchanging an authorization code.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param url The URL containing the authorization code.
   * @param options Options for exchanging the authorization code, containing the expected code verifier.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @throws {TokenByCodeError} If there was an issue requesting the access token.
   * @throws {OrganizationValidationError} If `organization` is blank, or if an ID token is returned whose organization claim is missing or does not match.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Login & Logout
   */
  public async getTokenByCode(
    url: URL,
    options: TokenByCodeOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Retrieves a token by exchanging an authorization code.
   * @param url The URL containing the authorization code.
   * @param options Options for exchanging the authorization code, containing the expected code verifier.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {TokenByCodeError} If there was an issue requesting the access token.
   * @throws {OrganizationValidationError} If `organization` is blank, or if an ID token is returned whose organization claim is missing or does not match.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @category Login & Logout
   */
  public async getTokenByCode(
    url: URL,
    options: TokenByCodeOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByCode(
    url: URL,
    options: TokenByCodeOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    if (options.organization !== undefined) {
      assertValidOrganization(options.organization);
    }

    if (options.fullResponse) {
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
      let data, capturedResponse;
      try {
        const tokenEndpointResponse = await client.authorizationCodeGrant(
          captureConfig,
          url,
          {
            pkceCodeVerifier: options.codeVerifier,
            maxAge: options.maxAge,
            // An empty string is unset, as on the authorize side, which sends no `state` for it.
            expectedState: options.expectedState || undefined,
          },
          undefined,
          this.#dpopOption(captureConfig, requestOptions)
        );
        data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenByCodeError(
          maxAgeErrorMessage(e, options.maxAge, this.#options.clockTolerance ?? 30) ??
            'There was an error while trying to request a token.',
          await toOAuth2ErrorAsync(e)
        );
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }

      if (options.organization) {
        validateOrganizationClaim(data.claims, options.organization);
      }

      return { data, response: capturedResponse };
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const bareBaseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const bareCapturingFetch = createCapturingFetch(bareBaseFetch);
    const bareCaptureConfig = await this.#createConfiguration(configuration.serverMetadata(), bareCapturingFetch);
    let tokenResponse: TokenResponse;
    try {
      const tokenEndpointResponse = await client.authorizationCodeGrant(
        bareCaptureConfig,
        url,
        {
          pkceCodeVerifier: options.codeVerifier,
          maxAge: options.maxAge,
          // An empty string is unset, as on the authorize side, which sends no `state` for it.
          expectedState: options.expectedState || undefined,
        },
        undefined,
        this.#dpopOption(bareCaptureConfig, requestOptions)
      );

      tokenResponse = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenByCodeError(
        maxAgeErrorMessage(e, options.maxAge, this.#options.clockTolerance ?? 30) ??
          'There was an error while trying to request a token.',
        await toOAuth2ErrorAsync(e)
      );
      const _bareCap = bareCapturingFetch.getCapturedResponse();
      err.statusCode = _bareCap?.status;
      err.headers = _bareCap ? filterSensitiveHeaders(_bareCap.headers) : undefined;
      throw err;
    }

    if (options.organization) {
      validateOrganizationClaim(tokenResponse.claims, options.organization);
    }

    return tokenResponse;
  }

  /**
   * Completes a magic-link sign-in by exchanging the authorization code on the callback URL
   * for tokens, WITHOUT PKCE.
   *
   * Unlike {@link AuthClient#getTokenByCode}, this method does not present a `code_verifier`:
   * `/passwordless/start` delivers the link but never registers a `code_challenge`, so presenting
   * a verifier at the exchange would be rejected with `invalid_grant`. The `pkceCodeVerifier` option
   * is intentionally omitted, which makes the underlying `openid-client` use its no-PKCE sentinel.
   * The returned `state` is validated against `options.expectedState` (anti-forgery binding). Pass the
   * `state` that was persisted when the magic link was sent, whenever that request had one, even if the
   * callback arrives without a `state`: omitting `expectedState` makes the SDK expect no `state`, so a
   * callback that carries one is rejected and a callback with the `state` stripped is accepted.
   *
   * This is the token-layer primitive used by the session layer's `completePasswordlessMagicLink`.
   * The PKCE-bound {@link AuthClient#getTokenByCode} remains the path for interactive logins.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param url The callback URL containing the authorization `code` and `state`.
   * @param options Options for the exchange, including the expected `state`. Pass
   * `options.expectedState` with the `state` persisted when the magic link was sent, whenever that
   * request had one. Omit it only for a link that was sent without a `state`: the callback must then
   * carry no `state`, otherwise the exchange fails with a `TokenByCodeError` before the token
   * request is sent.
   * @throws {TokenByCodeError} If state validation fails or the token exchange fails.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code exchange; with `dpopKeyPair` the exchange carries a DPoP proof.
   *
   * @category Passwordless
   */
  public async getTokenByMagicLinkCode(
    url: URL,
    options: TokenByMagicLinkCodeOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Completes a magic-link sign-in by exchanging the authorization code on the callback URL
   * for tokens, WITHOUT PKCE.
   *
   * Unlike {@link AuthClient#getTokenByCode}, this method does not present a `code_verifier`:
   * `/passwordless/start` delivers the link but never registers a `code_challenge`, so presenting
   * a verifier at the exchange would be rejected with `invalid_grant`. The `pkceCodeVerifier` option
   * is intentionally omitted, which makes the underlying `openid-client` use its no-PKCE sentinel.
   * The returned `state` is validated against `options.expectedState` (anti-forgery binding). Pass the
   * `state` that was persisted when the magic link was sent, whenever that request had one, even if the
   * callback arrives without a `state`: omitting `expectedState` makes the SDK expect no `state`, so a
   * callback that carries one is rejected and a callback with the `state` stripped is accepted.
   *
   * This is the token-layer primitive used by the session layer's `completePasswordlessMagicLink`.
   * The PKCE-bound {@link AuthClient#getTokenByCode} remains the path for interactive logins.
   *
   * @param url The callback URL containing the authorization `code` and `state`.
   * @param options Options for the exchange, including the expected `state`. Pass
   * `options.expectedState` with the `state` persisted when the magic link was sent, whenever that
   * request had one. Omit it only for a link that was sent without a `state`: the callback must then
   * carry no `state`, otherwise the exchange fails with a `TokenByCodeError` before the token
   * request is sent.
   *
   * @throws {TokenByCodeError} If state validation fails or the token exchange fails.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @example
   * const tokenResponse = await authClient.getTokenByMagicLinkCode(callbackUrl, {
   *   expectedState: persistedState,
   * });
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code exchange; with `dpopKeyPair` the exchange carries a DPoP proof.
   *
   * @category Passwordless
   */
  public async getTokenByMagicLinkCode(
    url: URL,
    options?: TokenByMagicLinkCodeOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByMagicLinkCode(
    url: URL,
    options?: TokenByMagicLinkCodeOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    if (options?.fullResponse) {
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
      try {
        const tokenEndpointResponse = await client.authorizationCodeGrant(
          captureConfig,
          url,
          { expectedState: options?.expectedState },
          undefined,
          this.#dpopOption(captureConfig, requestOptions)
        );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const message = e instanceof Error && e.message ? e.message : 'There was an error while trying to request a token.';
        const err = new TokenByCodeError(message, await toOAuth2ErrorAsync(e));
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.authorizationCodeGrant(
        captureConfig,
        url,
        {
          // `pkceCodeVerifier` intentionally omitted: openid-client substitutes its no-PKCE sentinel
          // (oauth.nopkce). `expectedState` drives oauth.validateAuthResponse for anti-forgery binding.
          expectedState: options?.expectedState,
        },
        undefined,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      // Surface the underlying message (e.g. openid-client state-mismatch) instead of a
      // generic string, so a non-token-endpoint failure is not mislabeled as one.
      const message = e instanceof Error && e.message ? e.message : 'There was an error while trying to request a token.';
      const err = new TokenByCodeError(message, await toOAuth2ErrorAsync(e));
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Retrieves a token by exchanging a refresh token.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Options for exchanging the refresh token.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @throws {TokenByRefreshTokenError} If there was an issue requesting the access token.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Access Tokens
   */
  public async getTokenByRefreshToken(
    options: TokenByRefreshTokenOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Retrieves a token by exchanging a refresh token.
   * @param options Options for exchanging the refresh token.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {TokenByRefreshTokenError} If there was an issue requesting the access token.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @category Access Tokens
   */
  public async getTokenByRefreshToken(
    options: TokenByRefreshTokenOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByRefreshToken(
    options: TokenByRefreshTokenOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    const additionalParameters = new URLSearchParams();

    if (options.audience) {
      additionalParameters.append('audience', options.audience);
    }

    if (options.scope) {
      additionalParameters.append('scope', options.scope);
    }

    if (options.fullResponse) {
      // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(
        configuration.serverMetadata(),
        capturingFetch
      );
      try {
        const tokenEndpointResponse = await client.refreshTokenGrant(
          captureConfig,
          options.refreshToken,
          additionalParameters,
          this.#dpopOption(captureConfig, requestOptions)
        );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenByRefreshTokenError(
          'The access token has expired and there was an error while trying to refresh it.',
          await toOAuth2ErrorAsync(e)
        );
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.refreshTokenGrant(
        captureConfig,
        options.refreshToken,
        additionalParameters,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenByRefreshTokenError(
        'The access token has expired and there was an error while trying to refresh it.',
        await toOAuth2ErrorAsync(e)
      );
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Revokes a token at the Auth0 /oauth/revoke endpoint.
   *
   * @param options Options for revoking the token.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {TokenRevocationError} If the revocation request fails.
   *
   * @category Access Tokens
   */
  public async revokeToken(options: RevokeTokenOptions, requestOptions?: RequestOptions): Promise<void> {
    const { configuration } = await this.#discoverForRequest(requestOptions);
    const params: Record<string, string> = {};
    if (options.tokenTypeHint) {
      params['token_type_hint'] = options.tokenTypeHint;
    }
    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      await client.tokenRevocation(captureConfig, options.token, params);
    } catch (e) {
      const err = new TokenRevocationError(
        'An error occurred while trying to revoke the token.',
        await toOAuth2ErrorAsync(e)
      );
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Retrieves the user's profile information from the OIDC /userinfo endpoint.
   *
   * Makes a live network call to fetch fresh user claims. Does NOT cache results.
   * Uses the provided access token for authorization via Authorization Bearer header.
   *
   * @param options Options including the access token and optional expected subject
   *                for OIDC subject-consistency validation.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the `/userinfo` request carries a DPoP proof, for a DPoP-bound access token.
   * @returns A Promise resolving to the user's profile claims.
   * @throws {UserInfoError} If the /userinfo request fails (HTTP 401/403, network error,
   *         subject mismatch if expectedSubject provided, or missing userinfo_endpoint).
   *
   * @remarks
   * `/userinfo` is a bearer-protected resource and requires no client authentication, so this
   * method works for public clients (no client secret, assertion, or mTLS): the supplied access
   * token is the only credential used. This is currently the only `AuthClient` method that
   * relaxes the client-auth requirement for discovery. Other discovery-only methods
   * (`buildAuthorizationUrl`, `buildLogoutUrl`, `getServerMetadata`) still require client
   * authentication on public clients today; relaxing those is tracked as a follow-up.
   *
   * When the `/userinfo` response carries no `WWW-Authenticate` header (for example an HTTP 429
   * or a gateway 5xx), the underlying client raises an `OperationProcessingError` that exposes
   * neither a status code nor response headers; in that case the resulting `UserInfoError` has
   * `statusCode` and `headers` unset. Responses that do include the header (the typical Auth0
   * 401/403 case) populate both.
   *
   * The access token must be accepted by the `/userinfo` endpoint, which depends on how it
   * was obtained. Without Multi-Resource Refresh Tokens (MRRT), use a default OIDC access
   * token — one issued without an explicit `audience` parameter. With MRRT, access tokens are
   * audience-bound, so request the userinfo endpoint as the audience (e.g.
   * `https://<domain>/userinfo`) when obtaining the token; a token bound to a different
   * resource-server audience is rejected by `/userinfo`, typically resulting in a
   * `UserInfoError` (HTTP 401 or 403).
   *
   * @example
   * ```typescript
   * const userInfo = await authClient.getUserInfo({
   *   accessToken: myAccessToken
   * });
   * console.log(userInfo.email, userInfo.sub);
   * ```
   *
   * @example With subject validation
   * ```typescript
   * const userInfo = await authClient.getUserInfo({
   *   accessToken: myAccessToken,
   *   expectedSubject: knownSubjectId
   * });
   * ```
   *
   * @category Session
   */
  public async getUserInfo(
    options: GetUserInfoOptions,
    requestOptions?: RequestOptions
  ): Promise<UserInfoResponse> {
    // `/userinfo` is a bearer-protected resource: the supplied access token is
    // the only credential required. Pass `clientAuthOptional` so a public client
    // (no client secret / assertion / mTLS) can still discover the endpoint
    // instead of failing with `MissingClientAuthError`.
    const { configuration } = await this.#discoverForRequest(requestOptions, true);
    try {
      return await client.fetchUserInfo(
        configuration,
        options.accessToken,
        options.expectedSubject ?? client.skipSubjectCheck,
        this.#dpopOption(configuration, requestOptions)
      );
    } catch (e) {
      throw new UserInfoError(
        'There was an error while trying to retrieve the user info.',
        await toOAuth2ErrorAsync(e)
      );
    }
  }

  /**
   * Retrieves a token using Resource Owner Password Grant.
   *
   * When `options.realm` is set, the `http://auth0.com/oauth/grant-type/password-realm` grant type is used
   * and the application must have it enabled. Otherwise the `password` grant type is used.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Options for authenticating with username and password.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the token request carries a DPoP proof.
   * @throws {TokenByPasswordError} If there was an issue requesting the access token.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Access Tokens
   */
  public async getTokenByPassword(
    options: TokenByPasswordOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Retrieves a token using Resource Owner Password Grant.
   *
   * When `options.realm` is set, the `http://auth0.com/oauth/grant-type/password-realm` grant type is used
   * and the application must have it enabled. Otherwise the `password` grant type is used.
   * @param options Options for authenticating with username and password.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the token request carries a DPoP proof.
   *
   * @throws {TokenByPasswordError} If there was an issue requesting the access token.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @category Access Tokens
   */
  public async getTokenByPassword(
    options: TokenByPasswordOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByPassword(
    options: TokenByPasswordOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    const params = new URLSearchParams({
      username: options.username,
      password: options.password,
    });

    if (options.audience) {
      params.append('audience', options.audience);
    }

    if (options.scope) {
      params.append('scope', options.scope);
    }

    // `realm` is only honoured by the password-realm grant, so switch to it when a realm is given.
    const grantType = options.realm ? PASSWORD_REALM_GRANT_TYPE : 'password';

    if (options.realm) {
      params.append('realm', options.realm);
    }

    // When auth0ForwardedFor is needed, create a separate configuration with a
    // wrapped fetch so we never mutate the shared cached configuration.
    let requestConfig = configuration;

    if (options.auth0ForwardedFor) {
      const clientAuth = await this.#getClientAuth();
      requestConfig = new client.Configuration(
        configuration.serverMetadata(),
        this.#options.clientId,
        {
          client_secret: this.#options.clientSecret,
          use_mtls_endpoint_aliases: this.#options.useMtls,
        },
        clientAuth,
      );

      // Reuse the request-scoped fetch already attached to `configuration` by
      // #discoverForRequest so per-request options (signal, headers, customFetch)
      // are preserved when auth0ForwardedFor is also set.
      const baseFetch = configuration[client.customFetch] as client.CustomFetch;
      requestConfig[client.customFetch] = ((url: string, init: client.CustomFetchOptions) => {
        return baseFetch(url, {
          ...init,
          headers: {
            ...init.headers,
            'auth0-forwarded-for': options.auth0ForwardedFor!,
          },
        } as client.CustomFetchOptions);
      }) as client.CustomFetch;
    }

    if (options.fullResponse) {
      const baseFetch = (requestConfig[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(requestConfig.serverMetadata(), capturingFetch);
      try {
        const tokenEndpointResponse = await client.genericGrantRequest(
          captureConfig,
          grantType,
          params,
          this.#dpopOption(captureConfig, requestOptions)
        );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenByPasswordError('There was an error while trying to request a token.', await toOAuth2ErrorAsync(e));
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (requestConfig[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(requestConfig.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.genericGrantRequest(
        captureConfig,
        grantType,
        params,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenByPasswordError(
        'There was an error while trying to request a token.',
        await toOAuth2ErrorAsync(e)
      );
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Exchanges a passwordless email one-time code for a token (OTP grant).
   *
   * For the `send: 'code'` flow only. Magic links are completed on the redirect callback with
   * {@link AuthClient#getTokenByMagicLinkCode}, not through this method. Pass it the `expectedState`
   * persisted when the link was sent; `getTokenByCode` does not apply, because a magic link carries no
   * PKCE challenge.
   *
   * Tenant prerequisites: a confidential application with the Passwordless OTP grant
   * enabled and an Identifier-First authentication profile.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Options containing the email, code, and optional audience/scope.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair).
   * @throws {PasswordlessVerifyError} If the code is invalid, expired, or rate-limited.
   * @throws {PasswordlessVerifyError} On a failed exchange. When the connection requires MFA the
   *   server responds with `403 mfa_required`; narrow the error with `isMfaRequiredError` and
   *   complete the challenge via `authClient.mfa`.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Passwordless
   */
  public async getTokenByPasswordlessEmail(
    options: TokenByPasswordlessEmailOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Exchanges a passwordless email one-time code for a token (OTP grant).
   *
   * For the `send: 'code'` flow only. Magic links are completed on the redirect callback with
   * {@link AuthClient#getTokenByMagicLinkCode}, not through this method. Pass it the `expectedState`
   * persisted when the link was sent; `getTokenByCode` does not apply, because a magic link carries no
   * PKCE challenge.
   *
   * Tenant prerequisites: a confidential application with the Passwordless OTP grant
   * enabled and an Identifier-First authentication profile.
   *
   * @param options Options containing the email, code, and optional audience/scope.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair).
   *
   * @throws {PasswordlessVerifyError} If the code is invalid, expired, or rate-limited.
   * @throws {PasswordlessVerifyError} On a failed exchange. When the connection requires MFA the
   *   server responds with `403 mfa_required`; narrow the error with `isMfaRequiredError` and
   *   complete the challenge via `authClient.mfa`.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @example
   * ```typescript
   * const tokens = await authClient.getTokenByPasswordlessEmail({
   *   email: 'user@example.com',
   *   code: '123456',
   *   scope: 'openid profile', // include 'openid' for an id_token; SDK does not inject it
   * });
   * ```
   *
   * @category Passwordless
   */
  public async getTokenByPasswordlessEmail(
    options: TokenByPasswordlessEmailOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByPasswordlessEmail(
    options: TokenByPasswordlessEmailOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const params = new URLSearchParams({
      username: options.email,
      otp: options.code,
      realm: 'email',
    });

    if (options.audience) {
      params.append('audience', options.audience);
    }

    if (options.scope) {
      params.append('scope', options.scope);
    }

    return this.#getTokenByPasswordlessOtp(params, requestOptions, options.fullResponse);
  }

  /**
   * Exchanges a passwordless SMS one-time code for a token (OTP grant).
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Options containing the phone number (E.164), code, and optional audience/scope.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair).
   * @throws {PasswordlessVerifyError} If the phone number is invalid, or the code is invalid,
   *   expired, or rate-limited.
   * @throws {PasswordlessVerifyError} On a failed exchange. When the connection requires MFA the
   *   server responds with `403 mfa_required`; narrow the error with `isMfaRequiredError` and
   *   complete the challenge via `authClient.mfa`.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Passwordless
   */
  public async getTokenByPasswordlessSms(
    options: TokenByPasswordlessSmsOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Exchanges a passwordless SMS one-time code for a token (OTP grant).
   *
   * @param options Options containing the phone number (E.164), code, and optional audience/scope.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair).
   *
   * @throws {PasswordlessVerifyError} If the phone number is invalid, or the code is invalid,
   *   expired, or rate-limited.
   * @throws {PasswordlessVerifyError} On a failed exchange. When the connection requires MFA the
   *   server responds with `403 mfa_required`; narrow the error with `isMfaRequiredError` and
   *   complete the challenge via `authClient.mfa`.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @example
   * ```typescript
   * const tokens = await authClient.getTokenByPasswordlessSms({
   *   phoneNumber: '+14155550100',
   *   code: '123456',
   * });
   * ```
   *
   * @category Passwordless
   */
  public async getTokenByPasswordlessSms(
    options: TokenByPasswordlessSmsOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByPasswordlessSms(
    options: TokenByPasswordlessSmsOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    if (!isE164PhoneNumber(options.phoneNumber)) {
      throw new PasswordlessVerifyError('Phone number must be in E.164 format (e.g. +14155550100).');
    }

    const params = new URLSearchParams({
      username: options.phoneNumber,
      otp: options.code,
      realm: 'sms',
    });

    if (options.audience) {
      params.append('audience', options.audience);
    }

    if (options.scope) {
      params.append('scope', options.scope);
    }

    return this.#getTokenByPasswordlessOtp(params, requestOptions, options.fullResponse);
  }

  /**
   * Executes the passwordless OTP grant and maps errors to {@link PasswordlessVerifyError}.
   *
   * A `403 mfa_required` response is not a distinct error type: like the other token
   * methods (`getTokenByPassword`, `passkey.getTokenByPasskey`), the thrown
   * `PasswordlessVerifyError` carries `cause.error === 'mfa_required'` with the
   * server's `mfa_token` lifted onto `cause`. Callers narrow with {@link isMfaRequiredError}
   * and drive the challenge via `authClient.mfa`.
   */
  async #getTokenByPasswordlessOtp(
    params: URLSearchParams,
    requestOptions?: RequestOptions,
    capture?: boolean
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const { configuration } = await this.#discoverForRequest(requestOptions);

    if (capture) {
      // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(
        configuration.serverMetadata(),
        capturingFetch
      );
      try {
        const tokenEndpointResponse = await client.genericGrantRequest(
              captureConfig,
              'http://auth0.com/oauth/grant-type/passwordless/otp',
              params,
              this.#dpopOption(captureConfig, requestOptions)
            );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new PasswordlessVerifyError('There was an error while trying to request a token.', await toOAuth2ErrorAsync(e));
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const tokenEndpointResponse = await client.genericGrantRequest(
        captureConfig,
        'http://auth0.com/oauth/grant-type/passwordless/otp',
        params,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      // `toOAuth2Error` lifts `mfa_token` / `mfa_requirements` from the nested
      // openid-client `cause` so `isMfaRequiredError` can detect an MFA requirement.
      const err = new PasswordlessVerifyError('There was an error while trying to request a token.', await toOAuth2ErrorAsync(e));
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Retrieves a token by exchanging client credentials.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options Options for retrieving the token.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the token request carries a DPoP proof.
   * @throws {TokenByClientCredentialsError} If there was an issue requesting the access token.
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   *
   * @category Access Tokens
   */
  public async getTokenByClientCredentials(
    options: TokenByClientCredentialsOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Retrieves a token by exchanging client credentials.
   * @param options Options for retrieving the token.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). With `dpopKeyPair`, the token request carries a DPoP proof.
   *
   * @throws {TokenByClientCredentialsError} If there was an issue requesting the access token.
   *
   * @returns A Promise, resolving to the TokenResponse as returned from Auth0.
   *
   * @category Access Tokens
   */
  public async getTokenByClientCredentials(
    options: TokenByClientCredentialsOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async getTokenByClientCredentials(
    options: TokenByClientCredentialsOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const scope = normalizeClientCredentialsScope(options.scope);
    const { configuration } = await this.#discoverForRequest(requestOptions);

    if (options.fullResponse) {
      const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
      const capturingFetch = createCapturingFetch(baseFetch);
      const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
      const params = new URLSearchParams({
        audience: options.audience,
      });

      if (options.organization) {
        params.append('organization', options.organization);
      }

      if (scope !== undefined) {
        params.append('scope', scope);
      }

      try {
        const tokenEndpointResponse = await client.clientCredentialsGrant(
          captureConfig,
          params,
          this.#dpopOption(captureConfig, requestOptions)
        );
        const data = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        const err = new TokenByClientCredentialsError('There was an error while trying to request a token.', await toOAuth2ErrorAsync(e));
        const _cap = capturingFetch.getCapturedResponse();
        err.statusCode = _cap?.status;
        err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
        throw err;
      }
    }

    // Per-invocation only — NEVER hoist to class field (concurrent calls would share capturedResponse).
    const baseFetch = (configuration[client.customFetch] as typeof fetch) ?? this.#customFetch;
    const capturingFetch = createCapturingFetch(baseFetch);
    const captureConfig = await this.#createConfiguration(configuration.serverMetadata(), capturingFetch);
    try {
      const params = new URLSearchParams({
        audience: options.audience,
      });

      if (options.organization) {
        params.append('organization', options.organization);
      }

      if (scope !== undefined) {
        params.append('scope', scope);
      }

      const tokenEndpointResponse = await client.clientCredentialsGrant(
        captureConfig,
        params,
        this.#dpopOption(captureConfig, requestOptions)
      );

      return TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);
    } catch (e) {
      const err = new TokenByClientCredentialsError('There was an error while trying to request a token.', await toOAuth2ErrorAsync(e));
      const _cap = capturingFetch.getCapturedResponse();
      err.statusCode = _cap?.status;
      err.headers = _cap ? filterSensitiveHeaders(_cap.headers) : undefined;
      throw err;
    }
  }

  /**
   * Builds the URL to redirect the user-agent to to request logout at Auth0.
   *
   * Uses the OIDC `end_session_endpoint` when the tenant offers it, else `/v2/logout`; set
   * `options.strategy` to choose. `idTokenHint`, `logoutHint` and `state` are sent only to the
   * OIDC endpoint, and only when they are non-empty strings.
   *
   * @param options Options used to configure the logout URL.
   * @returns A promise resolving to the URL to redirect the user-agent to.
   * @throws {NotSupportedError} With code `rp_initiated_logout_not_supported_error` when `strategy` is `'oidc'` and the tenant does not offer an `end_session_endpoint`.
   *
   * @category Login & Logout
   */
  public async buildLogoutUrl(options: BuildLogoutUrlOptions): Promise<URL> {
    const { configuration, serverMetadata } = await this.#discover();
    const strategy = options.strategy ?? 'auto';

    if (strategy === 'oidc' && !serverMetadata.end_session_endpoint) {
      throw new NotSupportedError(
        NotSupportedErrorCode.RP_INITIATED_LOGOUT_NOT_SUPPORTED,
        'RP-Initiated Logout is not supported by the authorization server. Enable it on the tenant or use a different logout strategy.'
      );
    }

    // We should not call `client.buildEndSessionUrl` when we do not have an `end_session_endpoint`
    // In that case, we rely on the v2 logout endpoint.
    // This can happen for tenants that do not have RP-Initiated Logout enabled.
    // The v2 endpoint takes none of `id_token_hint`, `logout_hint` or `state`.
    if (strategy === 'v2' || !serverMetadata.end_session_endpoint) {
      const url = new URL(`${this.#server.baseUrl}/v2/logout`);
      url.searchParams.set('returnTo', options.returnTo);
      url.searchParams.set('client_id', this.#options.clientId);
      if (options.federated) {
        url.searchParams.set('federated', '');
      }
      return url;
    }

    const params: Record<string, string> = {
      post_logout_redirect_uri: options.returnTo,
    };
    if (options.federated) {
      params.federated = '';
    }
    if (options.idTokenHint) {
      params.id_token_hint = options.idTokenHint;
    }
    if (options.logoutHint) {
      params.logout_hint = options.logoutHint;
    }
    if (options.state) {
      params.state = options.state;
    }

    return client.buildEndSessionUrl(configuration, params);
  }

  /**
   * Verifies whether a logout token is valid.
   * @param options Options used to verify the logout token.
   *
   * The keys are fetched from the `jwks_uri` in the discovery document, which must use `https`
   * (`http` is accepted only with `allowInsecureRequests`).
   *
   * The logout token must be signed with one of the asymmetric algorithms the discovery document advertises in
   * `id_token_signing_alg_values_supported`, or with `RS256` when it advertises none.
   *
   * @throws {VerifyLogoutTokenError} If there was an issue verifying the logout token, or if the `jwks_uri`
   *   does not use `https` and `allowInsecureRequests` is not set.
   *
   * @returns An object containing the `sid` and `sub` claims from the logout token, and `iss`, the verified issuer of the logout token.
   *   A logout token needs at least one of `sid` and `sub`, so the other is `undefined` at runtime even though
   *   both are typed as `string`; check which one is present.
   *
   * @category Backchannel Logout
   */
  async verifyLogoutToken(options: VerifyLogoutTokenOptions): Promise<VerifyLogoutTokenResult> {
    const { serverMetadata } = await this.#discover();
    const cacheConfig = resolveCacheConfig(this.#options.discoveryCache);
    const jwksUri = new URL(serverMetadata!.jwks_uri!);
    // jose fetches `jwks_uri` as given, so apply the https rule openid-client applies to the other endpoints.
    if (jwksUri.protocol !== 'https:' && !(this.#options.allowInsecureRequests && jwksUri.protocol === 'http:')) {
      throw new VerifyLogoutTokenError('jwks_uri must use https, unless allowInsecureRequests is set.');
    }

    this.#jwks ||= createRemoteJWKSet(jwksUri, {
      cacheMaxAge: cacheConfig.ttlMs,
      // jose puts its own signal (5 s by default) on the key fetch; `undefined` keeps that default.
      timeoutDuration:
        this.#options.httpTimeout === undefined ? undefined : Math.min(this.#options.httpTimeout, MAX_TIMER_MS),
      [customFetch]: this.#customFetch,
      [jwksCache]: this.#jwksCache,
    });

    const { payload } = await jwtVerify(options.logoutToken, this.#jwks, {
      issuer: serverMetadata!.issuer,
      audience: this.#options.clientId,
      algorithms: logoutTokenAlgorithms(serverMetadata!.id_token_signing_alg_values_supported),
      requiredClaims: ['iat'],
    });

    if (!('sid' in payload) && !('sub' in payload)) {
      throw new VerifyLogoutTokenError('either "sid" or "sub" (or both) claims must be present');
    }

    if ('sid' in payload && typeof payload.sid !== 'string') {
      throw new VerifyLogoutTokenError('"sid" claim must be a string');
    }

    if ('sub' in payload && typeof payload.sub !== 'string') {
      throw new VerifyLogoutTokenError('"sub" claim must be a string');
    }

    if ('nonce' in payload) {
      throw new VerifyLogoutTokenError('"nonce" claim is prohibited');
    }

    if (!('events' in payload)) {
      throw new VerifyLogoutTokenError('"events" claim is missing');
    }

    if (typeof payload.events !== 'object' || payload.events === null) {
      throw new VerifyLogoutTokenError('"events" claim must be an object');
    }

    if (!('http://schemas.openid.net/event/backchannel-logout' in payload.events)) {
      throw new VerifyLogoutTokenError(
        '"http://schemas.openid.net/event/backchannel-logout" member is missing in the "events" claim'
      );
    }

    if (typeof payload.events['http://schemas.openid.net/event/backchannel-logout'] !== 'object') {
      throw new VerifyLogoutTokenError(
        '"http://schemas.openid.net/event/backchannel-logout" member in the "events" claim must be an object'
      );
    }

    return {
      sid: payload.sid as string,
      sub: payload.sub as string,
      iss: payload.iss as string,
    };
  }

  /**
   * Gets the client authentication method based on the provided options.
   *
   * Supports three authentication methods in order of preference:
   * 1. mTLS (mutual TLS) - requires customFetch with client certificate
   * 2. private_key_jwt - requires clientAssertionSigningKey
   * 3. client_secret_post - requires clientSecret
   *
   * @private
   * @returns The ClientAuth object to use for client authentication.
   * @throws {MissingClientAuthError} When no valid authentication method is configured
   */
  async #getClientAuth(optional = false): Promise<client.ClientAuth> {
    const hasCredentials =
      !!this.#options.clientSecret || !!this.#options.clientAssertionSigningKey || !!this.#options.useMtls;

    // Endpoints such as OIDC `/userinfo` are bearer-protected and require no
    // client authentication. When `optional` and no credentials are configured,
    // return `None()` WITHOUT touching `#clientAuthPromise`, so this public path
    // never memoizes a value that a confidential (strict) caller could read.
    if (optional && !hasCredentials) {
      return client.None();
    }

    if (!this.#clientAuthPromise) {
      this.#clientAuthPromise = (async () => {
        if (!this.#options.clientSecret && !this.#options.clientAssertionSigningKey && !this.#options.useMtls) {
          throw new MissingClientAuthError();
        }

        if (this.#options.useMtls) {
          return client.TlsClientAuth();
        }

        let clientPrivateKey = this.#options.clientAssertionSigningKey as CryptoKey | undefined;

        if (clientPrivateKey && !(clientPrivateKey instanceof CryptoKey)) {
          clientPrivateKey = await importPKCS8(
            clientPrivateKey,
            this.#options.clientAssertionSigningAlg || 'RS256'
          );
        }

        return clientPrivateKey
          ? client.PrivateKeyJwt(clientPrivateKey)
          : client.ClientSecretPost(this.#options.clientSecret!);
      })().catch((error) => {
        this.#clientAuthPromise = undefined;
        throw error;
      });
    }

    return this.#clientAuthPromise;
  }

  /**
   * Builds the URL to redirect the user-agent to to request authorization at Auth0.
   * @param options Options used to configure the authorization URL.
   * @returns A promise resolving to an object, containing the authorizationUrl and codeVerifier.
   */
  async #buildAuthorizationUrl(options?: BuildAuthorizationUrlOptions): Promise<BuildAuthorizationUrlResult> {
    const { configuration } = await this.#discover();

    const codeChallengeMethod = 'S256';
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);

    const additionalParams = stripNullishProperties({
      ...this.#options.authorizationParams,
      ...options?.authorizationParams,
    });

    const params = new URLSearchParams({
      scope: DEFAULT_SCOPES,
      ...additionalParams,
      client_id: this.#options.clientId,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
    });

    // Optional anti-forgery `state`, in addition to PKCE. It overrides `authorizationParams.state`, and the caller must
    // pass it back as `expectedState` to `getTokenByCode`. An empty string sends no `state`.
    if (options?.state) {
      params.set('state', options.state);
    }

    const authorizationUrl = options?.pushedAuthorizationRequests
      ? await client.buildAuthorizationUrlWithPAR(configuration, params)
      : await client.buildAuthorizationUrl(configuration, params);

    return {
      authorizationUrl,
      codeVerifier,
    };
  }
}
