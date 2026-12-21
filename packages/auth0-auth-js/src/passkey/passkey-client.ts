import type {
  PasskeyClientOptions,
  PasskeySignupChallengeOptions,
  PasskeySignupChallengeResponse,
  PasskeySignupChallengeApiResponse,
  PasskeyLoginChallengeOptions,
  PasskeyLoginChallengeResponse,
  PasskeyLoginChallengeApiResponse,
  GetTokenByPasskeyOptions,
  GrantRequestFn,
} from './types.js';
import type { TokenResponse, RequestOptions, ApiResponse, FullResponseOption } from '../types.js';
import { composeRequestFetch } from '../request-fetch.js';
import { getTelemetryConfig, type TelemetryConfig } from '../telemetry.js';
import { toOAuth2ErrorAsync, classifyTokenFailure, MissingCapturedResponseError } from '../errors.js';
import { assertValidOrganization, validateOrganizationClaim, filterSensitiveHeaders, attachHttpMetadata } from '../utils.js';
import {
  PasskeyRegisterError,
  PasskeyChallengeError,
  PasskeyGetTokenError,
  type PasskeyApiErrorResponse,
} from './errors.js';
import {
  buildClientAuthBody,
  transformSignupChallengeResponse,
  transformLoginChallengeResponse,
  type ClientAuthOptions,
} from './utils.js';

/**
 * Grant type for the Auth0 native passkey (WebAuthn) token exchange.
 *
 * @internal
 */
export const PASSKEY_GRANT_TYPE = 'urn:okta:params:oauth:grant-type:webauthn';

/**
 * Sub-client for passkeys: register a new user, request a login challenge and exchange the credential for tokens.
 *
 * @category Sub-clients
 */
export class PasskeyClient {
  #baseUrl: string;
  #clientId: string;
  #clientAuthOptions: ClientAuthOptions;
  #customFetch: typeof fetch;
  #telemetryConfig: TelemetryConfig;
  #grantRequest: GrantRequestFn;

  /**
   * @internal
   */
  constructor(options: PasskeyClientOptions) {
    this.#baseUrl = options.baseUrl ?? `https://${options.domain}`;
    this.#clientId = options.clientId;
    this.#clientAuthOptions = {
      clientSecret: options.clientSecret,
      useMtls: options.useMtls,
    };
    this.#customFetch = options.customFetch ?? ((...args) => fetch(...args));
    this.#telemetryConfig = options.telemetryConfig ?? getTelemetryConfig();
    this.#grantRequest = options.grantRequest;
  }

  /**
   * Builds the fetch used for a raw (non-`openid-client`) request, composing the
   * caller's {@link RequestOptions} over the sub-client's base fetch.
   */
  #fetchFor(requestOptions?: RequestOptions): typeof fetch {
    return composeRequestFetch(this.#customFetch, requestOptions, this.#telemetryConfig);
  }

  async #parseErrorResponse(response: Response): Promise<PasskeyApiErrorResponse> {
    const bodyText = await response.clone().text();
    try {
      const parsed = JSON.parse(bodyText) as PasskeyApiErrorResponse;
      return {
        ...parsed,
        statusCode: response.status,
        headers: response.headers,
        body: bodyText,
      };
    } catch {
      return {
        error: 'unknown_error',
        error_description: response.status === 429
          ? 'Too many requests. Please try again later.'
          : `HTTP ${response.status} ${response.statusText}`,
        statusCode: response.status,
        headers: response.headers,
        body: bodyText,
      };
    }
  }

  /**
   * Requests a passkey signup challenge for a new user.
   *
   * Returns the WebAuthn public key creation options that should be passed to
   * the platform's credential manager (e.g., `navigator.credentials.create()`)
   * to register a new passkey.
   *
   * @param options - User profile data and optional realm
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to the signup challenge with auth session and public key creation options
   * @throws {PasskeyRegisterError} When the challenge request fails
   *
   * @example
   * ```typescript
   * const challenge = await authClient.passkey.register({
   *   email: 'user@example.com',
   *   name: 'Jane Doe',
   *   realm: 'Username-Password-Authentication'
   * });
   * ```
   */
  async register(
    options: PasskeySignupChallengeOptions,
    requestOptions?: RequestOptions
  ): Promise<PasskeySignupChallengeResponse> {
    const url = `${this.#baseUrl}/passkey/register`;

    const userProfile: Record<string, unknown> = {
      ...(options.email && { email: options.email }),
      ...(options.name && { name: options.name }),
      ...(options.phoneNumber && { phone_number: options.phoneNumber }),
      ...(options.username && { username: options.username }),
      ...(options.givenName && { given_name: options.givenName }),
      ...(options.familyName && { family_name: options.familyName }),
      ...(options.nickname && { nickname: options.nickname }),
      ...(options.picture && { picture: options.picture }),
    };

    const body: Record<string, unknown> = {
      client_id: this.#clientId,
      ...buildClientAuthBody(this.#clientAuthOptions),
      user_profile: userProfile,
    };

    if (options.realm) body.realm = options.realm;
    if (options.organization) body.organization = options.organization;
    if (options.userMetadata) body.user_metadata = options.userMetadata;
    if (options.deliveryMethod) body.delivery_method = options.deliveryMethod;

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const error = await this.#parseErrorResponse(response);
      const err = new PasskeyRegisterError(
        error.error_description || 'Failed to request signup challenge',
        error,
      );
      err.statusCode = response.status;
      err.headers = filterSensitiveHeaders(response.headers);
      throw err;
    }

    const apiResponse = (await response.json()) as PasskeySignupChallengeApiResponse;
    return transformSignupChallengeResponse(apiResponse);
  }

  /**
   * Requests a passkey login challenge for an existing user.
   *
   * Returns the WebAuthn public key request options that should be passed to
   * the platform's credential manager (e.g., `navigator.credentials.get()`)
   * to retrieve an existing passkey.
   *
   * @param options - Optional realm configuration
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to the login challenge with auth session and public key request options
   * @throws {PasskeyChallengeError} When the challenge request fails
   *
   * @example
   * ```typescript
   * const challenge = await authClient.passkey.challenge({
   *   realm: 'Username-Password-Authentication'
   * });
   * ```
   */
  async challenge(
    options?: PasskeyLoginChallengeOptions,
    requestOptions?: RequestOptions
  ): Promise<PasskeyLoginChallengeResponse> {
    const url = `${this.#baseUrl}/passkey/challenge`;

    const body: Record<string, unknown> = {
      client_id: this.#clientId,
      ...buildClientAuthBody(this.#clientAuthOptions),
    };

    if (options?.realm) body.realm = options.realm;
    if (options?.organization) body.organization = options.organization;

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const error = await this.#parseErrorResponse(response);
      const err = new PasskeyChallengeError(error.error_description || 'Failed to request login challenge', error);
      err.statusCode = response.status;
      err.headers = filterSensitiveHeaders(response.headers);
      throw err;
    }

    const apiResponse = (await response.json()) as PasskeyLoginChallengeApiResponse;
    return transformLoginChallengeResponse(apiResponse);
  }

  /**
   * Exchanges a passkey credential for tokens using the WebAuthn grant type.
   *
   * This method should be called after obtaining a credential response from the
   * platform's WebAuthn API (via `navigator.credentials.create()` for signup or
   * `navigator.credentials.get()` for login), using the challenge obtained from
   * `register()` or `challenge()`.
   *
   * Unlike `register()` and `challenge()` (which also work with public clients),
   * this token exchange requires a **confidential client**. The `AuthClient` must
   * be configured with a `clientSecret`, a `clientAssertionSigningKey`, or mTLS.
   * Without client credentials it throws a `PasskeyGetTokenError` whose `cause`
   * reports that a client secret or client assertion signing key is required.
   *
   * This exchange runs through the token endpoint, so it supports every
   * client-authentication method, including `private_key_jwt`, which the
   * `register()` / `challenge()` endpoints do not accept.
   *
   * When `organization` is provided, the returned ID token's organization claim is
   * validated against it (an `org_` prefix is matched exactly against `org_id`,
   * otherwise the value is matched case-insensitively against `org_name`).
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options - The auth session and serialized credential response
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   * @throws {PasskeyGetTokenError} When the token exchange fails, or when no client credentials are configured
   * @throws {OrganizationValidationError} When `organization` is blank, or when an ID token is returned whose organization claim is missing or does not match
   */
  async getTokenByPasskey(
    options: GetTokenByPasskeyOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Exchanges a passkey credential for tokens using the WebAuthn grant type.
   *
   * This method should be called after obtaining a credential response from the
   * platform's WebAuthn API (via `navigator.credentials.create()` for signup or
   * `navigator.credentials.get()` for login), using the challenge obtained from
   * `register()` or `challenge()`.
   *
   * Unlike `register()` and `challenge()` (which also work with public clients),
   * this token exchange requires a **confidential client**. The `AuthClient` must
   * be configured with a `clientSecret`, a `clientAssertionSigningKey`, or mTLS.
   * Without client credentials it throws a `PasskeyGetTokenError` whose `cause`
   * reports that a client secret or client assertion signing key is required.
   *
   * This exchange runs through the token endpoint, so it supports every
   * client-authentication method, including `private_key_jwt`, which the
   * `register()` / `challenge()` endpoints do not accept.
   *
   * When `organization` is provided, the returned ID token's organization claim is
   * validated against it (an `org_` prefix is matched exactly against `org_id`,
   * otherwise the value is matched case-insensitively against `org_name`).
   *
   * @param options - The auth session and serialized credential response
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to a TokenResponse with access token, ID token, and optional refresh token
   * @throws {PasskeyGetTokenError} When the token exchange fails, or when no client credentials are configured
   * @throws {OrganizationValidationError} When `organization` is blank, or when an ID token is returned whose organization claim is missing or does not match
   *
   * @example
   * ```typescript
   * const challenge = await authClient.passkey.challenge();
   * // Pass challenge.authnParamsPublicKey to navigator.credentials.get()
   * // Then serialize the credential response and exchange for tokens:
   * const tokens = await authClient.passkey.getTokenByPasskey({
   *   authSession: challenge.authSession,
   *   credential: serializedCredential,
   *   scope: 'openid profile email',
   *   audience: 'https://api.example.com',
   * });
   * ```
   */
  async getTokenByPasskey(
    options: GetTokenByPasskeyOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  async getTokenByPasskey(
    options: GetTokenByPasskeyOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    if (options.organization !== undefined) {
      assertValidOrganization(options.organization);
    }

    const params = new URLSearchParams({
      auth_session: options.authSession,
      authn_response: JSON.stringify(options.credential),
    });

    if (options.realm) params.append('realm', options.realm);
    if (options.scope) params.append('scope', options.scope);
    if (options.audience) params.append('audience', options.audience);
    if (options.organization) params.append('organization', options.organization);
    if (options.verification) {
      const filtered = Object.fromEntries(Object.entries(options.verification).filter(([, v]) => v));
      if (Object.keys(filtered).length > 0) params.append('verification', JSON.stringify(filtered));
    }

    let tokenResponse: TokenResponse | ApiResponse<TokenResponse>;
    try {
      tokenResponse = await this.#grantRequest(PASSKEY_GRANT_TYPE, params, requestOptions, options.fullResponse);
    } catch (e) {
      if (e instanceof MissingCapturedResponseError) throw e;
      const rawCause = (e as { cause?: Record<string, unknown> } | null)?.cause;
      // `retryFields`: a reply the HTTP library did not read as JSON can still carry `auth_session` and
      // `verification_required`, and without them a wrong one-time code would look terminal.
      const apiError = await toOAuth2ErrorAsync(e, { retryFields: true });
      const err = new PasskeyGetTokenError(
        apiError.error_description || 'Failed to exchange passkey credential for tokens.',
        {
          ...apiError,
          verification_required:
            (rawCause?.verification_required as Array<'email' | 'phone'> | undefined) ?? apiError.verification_required,
          auth_session: (rawCause?.auth_session as string | undefined) ?? apiError.auth_session,
        },
        classifyTokenFailure(e),
      );
      attachHttpMetadata(err, e);
      throw err;
    }

    if (options.fullResponse) {
      const envelope = tokenResponse as ApiResponse<TokenResponse>;
      if (options.organization) {
        validateOrganizationClaim(envelope.data.claims, options.organization);
      }
      return envelope;
    }

    const bare = tokenResponse as TokenResponse;
    if (options.organization) {
      validateOrganizationClaim(bare.claims, options.organization);
    }

    return bare;
  }
}
