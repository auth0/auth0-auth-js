import { AnonymousSessionError, type AnonymousSessionApiErrorResponse } from './errors.js';
import { buildClientAuthBody } from './utils.js';
import type {
  AnonymousSessionClientOptions,
  AnonymousSession,
  AnonymousTokens,
  AnonymousTokenApiResponse,
  CreateAnonymousSessionOptions,
  GetAnonymousAccessTokenOptions,
} from './types.js';

/**
 * Upper bound (seconds) for `expires_in` in an anonymous token response: 30 days, the maximum
 * access token lifetime Auth0 allows for an API.
 */
const MAX_EXPIRES_IN = 2592000;

/**
 * Parses an Auth0 token API response into an {@link AnonymousTokens} object.
 */
function parseTokenResponse(apiResponse: AnonymousTokenApiResponse): AnonymousTokens {
  const now = Math.floor(Date.now() / 1000);
  if (typeof apiResponse.access_token !== 'string' || !apiResponse.access_token) {
    throw new AnonymousSessionError('server_error', 'access_token missing or invalid in anonymous token response');
  }
  const expiresIn = apiResponse.expires_in;
  if (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn)) {
    throw new AnonymousSessionError('server_error', 'expires_in missing or invalid in anonymous token response');
  }
  // A zero or negative lifetime would hand out a token that is already expired (and make every
  // cached read renew it); an oversized one (e.g. milliseconds sent as seconds) would keep serving
  // the token long after the JWT itself has expired.
  if (expiresIn <= 0 || expiresIn > MAX_EXPIRES_IN) {
    throw new AnonymousSessionError('server_error', `expires_in out of bounds in anonymous token response: ${expiresIn}`);
  }
  return {
    accessToken: apiResponse.access_token,
    expiresAt: now + expiresIn,
    scope: apiResponse.scope,
    sessionToken: apiResponse.session_token,
    sessionTokenExpiresAt:
      typeof apiResponse.session_expires_in === 'number' && Number.isFinite(apiResponse.session_expires_in)
        ? now + apiResponse.session_expires_in
        : undefined,
  };
}

/**
 * Reads and parses an error response body, falling back to a generic error shape
 * if the body cannot be parsed as JSON or is not a JSON object (for example `null`).
 */
async function parseErrorResponse(response: Response): Promise<AnonymousSessionApiErrorResponse> {
  const fallback = `Request failed with status ${response.status}`;
  let parsed: Record<string, unknown> = {};
  try {
    const body: unknown = await response.json();
    if (typeof body === 'object' && body !== null) {
      parsed = body as Record<string, unknown>;
    }
  } catch {
    // ignore
  }
  return {
    error: typeof parsed.error === 'string' ? parsed.error : 'server_error',
    error_description: typeof parsed.error_description === 'string' ? parsed.error_description : fallback,
  };
}

/**
 * Client for anonymous session operations.
 *
 * Provides low-level HTTP calls to the Auth0 anonymous session endpoints as well
 * as a higher-level {@link getAccessToken} method that implements the renewal
 * logic: if the access token is expired it re-mints it from the session token;
 * if the session token itself has expired an {@link AnonymousSessionError} with
 * code `session_expired` or `invalid_session_token` is thrown so the calling SDK
 * can recover with its own stored state.
 *
 * This client is exposed on {@link AuthClient} as `authClient.anonymous`.
 *
 * **Prerequisites:**
 * - The tenant must have the `anonymous_sessions_enabled` feature flag enabled.
 * - The client ID must be configured for anonymous sessions via the Management API.
 * - Any resource server you want to call with an anonymous token must have
 *   `allow_anonymous_access: true` and a `subject_type_authorization` policy set.
 *
 * @example
 * ```typescript
 * // Create a session
 * const session = await authClient.anonymous.createSession({
 *   audience: 'https://api.example.com',
 *   metadata: { referral: 'homepage' },
 * });
 *
 * // Later, get a valid access token (renews automatically if expired)
 * const updatedSession = await authClient.anonymous.getAccessToken({
 *   sessionToken: session.sessionToken,
 *   audience: 'https://api.example.com',
 * });
 *
 * // End the session
 * await authClient.anonymous.logout();
 * ```
 *
 * @category Sub-clients
 */
export class AnonymousSessionClient {
  readonly #baseUrl: string;
  readonly #resolveBaseUrl?: () => Promise<string>;
  readonly #clientId: string;
  readonly #clientSecret?: string;
  readonly #clientAssertionSigningKey?: string | CryptoKey;
  readonly #clientAssertionSigningAlg?: string;
  readonly #useMtls?: boolean;
  readonly #customFetch: typeof fetch;

  /**
   * @internal
   */
  constructor(options: AnonymousSessionClientOptions) {
    this.#baseUrl = options.baseUrl ?? `https://${options.domain}`;
    this.#resolveBaseUrl = options.resolveBaseUrl;
    this.#clientId = options.clientId;
    this.#clientSecret = options.clientSecret;
    this.#clientAssertionSigningKey = options.clientAssertionSigningKey;
    this.#clientAssertionSigningAlg = options.clientAssertionSigningAlg;
    this.#useMtls = options.useMtls;
    this.#customFetch = options.customFetch ?? ((...args) => fetch(...args));
  }

  /**
   * Creates a new anonymous session.
   *
   * Calls `POST /anonymous/token` without a session token to establish a fresh
   * anonymous identity. Returns a session containing both the session token (for
   * future renewal) and an access token (for calling APIs).
   *
   * Optionally accepts up to 1 KB of metadata that is attached to the anonymous
   * identity at creation time. Metadata is **set once** and cannot be changed
   * after the session is created.
   *
   * **Browser caveat — metadata and existing sessions.**
   * This method sends `credentials: 'include'`, so the `auth0_anon` cookie is
   * sent automatically in a browser. If that cookie is already set when `metadata`
   * is supplied, Auth0 treats the request as a renewal (not a fresh create) and
   * rejects `metadata` with `invalid_request: metadata cannot be provided when
   * session_token is present`. This happens because the cookie overrides the body
   * on the server side — the caller never sees the cookie and has no way to clear it.
   * To recover, catch the `invalid_request` error and call `getAccessToken()`
   * without `metadata` to renew the existing session instead.
   *
   * @param options - Options for the new session
   * @param options.audience - The API audience to scope the access token to
   * @param options.scope - Space-separated list of scopes to request
   * @param options.metadata - Up to 1 KB of key-value metadata (set-once)
   * @returns The newly created anonymous session
   * @throws {AnonymousSessionError} When the token endpoint returns an error response
   * @throws The rejection of the configured `fetch`, unchanged, when the request fails before a response is received
   *
   * @example
   * ```typescript
   * const session = await authClient.anonymous.createSession({
   *   audience: 'https://api.example.com',
   *   metadata: { source: 'landing-page' },
   * });
   * ```
   */
  async createSession(options?: CreateAnonymousSessionOptions): Promise<AnonymousSession> {
    const body: Record<string, unknown> = {
      client_id: this.#clientId,
    };

    if (options?.audience) {
      body.audience = options.audience;
    }
    if (options?.scope) {
      body.scope = options.scope;
    }
    if (options?.metadata) {
      body.metadata = options.metadata;
    }

    const tokens = await this.#postAnonymousToken(body);

    if (!tokens.sessionToken) {
      throw new AnonymousSessionError('server_error', 'session_token missing from create session response');
    }

    return {
      sessionToken: tokens.sessionToken,
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      sessionTokenExpiresAt: tokens.sessionTokenExpiresAt,
      scope: tokens.scope,
    };
  }

  /**
   * Returns a valid anonymous session, creating or renewing it as needed.
   *
   * This is the primary entry point for obtaining an anonymous access token.
   * The calling SDK (auth0-spa-js, auth0-server-js) is responsible for checking
   * token expiry and deciding when to call this method.
   *
   * Behaviour:
   * 1. No `sessionToken` — requests a new anonymous session. The request sends
   *    `credentials: 'include'`. In a browser, Auth0 treats the request as a renewal of an
   *    existing session only when the browser sends the `auth0_anon` cookie. When the browser
   *    omits the cookie, Auth0 creates a fresh session. That happens, for example, when the
   *    request is cross-site and the browser blocks the cookie; an app and its Auth0 custom
   *    domain that are same-site still send it, even with third-party cookies blocked.
   * 2. `sessionToken` provided — re-mints the access token for the existing session.
   * 3. If the session token has expired (`session_expired` or `invalid_session_token`)
   *    — throws an {@link AnonymousSessionError} so the calling SDK can recover using
   *    its own stored state (e.g. re-create with the original metadata).
   * 4. For all other error responses from the token endpoint — throws an
   *    {@link AnonymousSessionError}.
   * 5. A request that fails before a response is received (for example a network error)
   *    is not wrapped: the rejection from the configured `fetch` propagates unchanged.
   *
   * @param options - Options for the token request
   * @param options.sessionToken - The session token from an existing anonymous session.
   *   Omit to request a new session (or, in a browser with an `auth0_anon` cookie, to renew it).
   * @param options.audience - The API audience to scope the access token to
   * @param options.scope - Space-separated list of scopes to request
   * @returns A valid anonymous session (newly created or renewed).
   * @throws {AnonymousSessionError} When the token endpoint returns an error response, including session expiry
   * @throws The rejection of the configured `fetch`, unchanged, when the request fails before a response is received
   *
   * @example
   * ```typescript
   * // First visit — no session yet
   * const session = await authClient.anonymous.getAccessToken({
   *   audience: 'https://api.example.com',
   * });
   *
   * // Subsequent visit — renew existing session token
   * const renewed = await authClient.anonymous.getAccessToken({
   *   sessionToken: storedSessionToken,
   *   audience: 'https://api.example.com',
   * });
   * ```
   */
  async getAccessToken(options?: GetAnonymousAccessTokenOptions): Promise<AnonymousSession> {
    if (!options?.sessionToken) {
      return this.createSession({ audience: options?.audience, scope: options?.scope });
    }

    return this.#mintToken(options.sessionToken, options);
  }

  /**
   * Re-mints an access token for an existing anonymous session.
   * Internal — callers use {@link getAccessToken} instead.
   */
  async #mintToken(sessionToken: string, options?: GetAnonymousAccessTokenOptions): Promise<AnonymousSession> {
    const body: Record<string, unknown> = {
      client_id: this.#clientId,
      session_token: sessionToken,
    };

    if (options?.audience) {
      body.audience = options.audience;
    }
    if (options?.scope) {
      body.scope = options.scope;
    }

    const tokens = await this.#postAnonymousToken(body);

    return {
      sessionToken,
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      sessionTokenExpiresAt: tokens.sessionTokenExpiresAt,
      scope: tokens.scope,
    };
  }

  /**
   * Ends an anonymous session.
   *
   * Calls `POST /anonymous/logout`. Auth0 identifies the session via the
   * `auth0_anon` cookie (sent automatically through `credentials: 'include'`)
   * and clears it in the response. If the cookie is not cleared, it is sent to
   * `/authorize` on the next login, re-attaching the anonymous identity to the
   * authenticated user.
   *
   * When called server-side (e.g. via auth0-server-js), the user's browser
   * cookie is not forwarded to Auth0 and the `Set-Cookie` clear response does
   * not reach the browser — the higher-level SDK must handle cookie proxying.
   *
   * Issued access tokens are not revoked and remain valid until natural expiry.
   *
   * @returns Promise that resolves when the logout request succeeds
   * @throws {AnonymousSessionError} When the logout endpoint returns an error response
   * @throws The rejection of the configured `fetch`, unchanged, when the request fails before a response is received
   *
   * @example
   * ```typescript
   * await authClient.anonymous.logout();
   * ```
   */
  async logout(): Promise<void> {
    const url = `${await this.#getBaseUrl()}/anonymous/logout`;

    const body: Record<string, unknown> = {
      client_id: this.#clientId,
    };

    const response = await this.#customFetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      credentials: 'include',
      redirect: 'error',
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const errorBody = await parseErrorResponse(response);
      throw new AnonymousSessionError(
        errorBody.error,
        errorBody.error_description || 'Failed to end anonymous session',
        errorBody
      );
    }
  }

  /**
   * Mints a short-lived session transfer ticket for linking an anonymous session
   * during an interactive login flow.
   *
   * Calls `POST /anonymous/token` with `audience: "urn:auth0:anon_transfer"` and
   * returns the resulting `anon_transfer_token` — a single-use JWE valid for 30
   * seconds. The upper-layer SDK (auth0-spa-js, auth0-server-js) appends it to the
   * `/authorize` URL so the platform can associate the anonymous identity with the
   * authenticated user.
   *
   * Returns `null` on any failure so callers can proceed with login unblocked.
   *
   * @param sessionToken - The active anonymous session token
   * @returns The transfer ticket JWE, or `null` if the request fails
   *
   * @example
   * ```typescript
   * const token = await authClient.anonymous.mintTransferToken(session.sessionToken);
   * if (token) {
   *   authorizationParams.anon_transfer_token = token;
   * }
   * ```
   */
  async mintTransferToken(sessionToken: string): Promise<string | null> {
    const body: Record<string, unknown> = {
      client_id: this.#clientId,
      session_token: sessionToken,
      audience: 'urn:auth0:anon_transfer',
    };

    try {
      // Inside the `try`, so a base URL that cannot be resolved also returns `null`.
      const url = `${await this.#getBaseUrl()}/anonymous/token`;
      const authFields = await buildClientAuthBody(
        {
          clientSecret: this.#clientSecret,
          clientAssertionSigningKey: this.#clientAssertionSigningKey,
          clientAssertionSigningAlg: this.#clientAssertionSigningAlg,
          useMtls: this.#useMtls,
        },
        this.#clientId,
        this.#baseUrl
      );
      Object.assign(body, authFields);

      const response = await this.#customFetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        redirect: 'error',
        body: JSON.stringify(body),
      });

      if (!response.ok) return null;

      const data = (await response.json()) as Record<string, unknown>;
      return typeof data.anon_transfer_token === 'string' ? data.anon_transfer_token : null;
    } catch {
      return null;
    }
  }

  /**
   * The base URL for a request: resolved per request when a resolver is set (under mTLS, the origin of the
   * mTLS token endpoint alias), otherwise the fixed one.
   */
  #getBaseUrl(): Promise<string> {
    return this.#resolveBaseUrl ? this.#resolveBaseUrl() : Promise.resolve(this.#baseUrl);
  }

  /**
   * Shared helper that calls `POST /anonymous/token` and returns parsed tokens.
   */
  async #postAnonymousToken(body: Record<string, unknown>): Promise<AnonymousTokens> {
    const url = `${await this.#getBaseUrl()}/anonymous/token`;

    const authFields = await buildClientAuthBody(
      {
        clientSecret: this.#clientSecret,
        clientAssertionSigningKey: this.#clientAssertionSigningKey,
        clientAssertionSigningAlg: this.#clientAssertionSigningAlg,
        useMtls: this.#useMtls,
      },
      this.#clientId,
      this.#baseUrl
    );
    Object.assign(body, authFields);

    const response = await this.#customFetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      credentials: 'include',
      redirect: 'error',
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const errorBody = await parseErrorResponse(response);
      throw new AnonymousSessionError(
        errorBody.error,
        errorBody.error_description || 'Anonymous token request failed',
        errorBody
      );
    }

    let apiResponse: AnonymousTokenApiResponse;
    try {
      apiResponse = (await response.json()) as AnonymousTokenApiResponse;
    } catch {
      throw new AnonymousSessionError('server_error', 'Invalid response from anonymous token endpoint');
    }
    return parseTokenResponse(apiResponse);
  }
}
