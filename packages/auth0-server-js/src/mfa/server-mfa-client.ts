import { updateStateData, applySessionExpiryAtLogin } from '../state/utils.js';
import type { ServerMfaClientOptions, MfaVerifyResponse } from './types.js';
import type {
  ListAuthenticatorsOptions,
  AuthenticatorResponse,
  EnrollAuthenticatorOptions,
  EnrollmentResponse,
  ChallengeOptions,
  ChallengeResponse,
  MfaVerifyOptions,
  RequestOptions,
} from '@auth0/auth0-auth-js';

/**
 * Sub-client for multi-factor authentication, available as `serverClient.mfa`: list, enroll and challenge
 * authenticators and verify a challenge, using the MFA token of an `mfa_required` error.
 *
 * @category Sub-clients
 */
export class ServerMfaClient<TStoreOptions = unknown> {
  readonly #options: ServerMfaClientOptions<TStoreOptions>;

  /**
   * @internal
   */
  constructor(options: ServerMfaClientOptions<TStoreOptions>) {
    this.#options = options;
  }

  /**
   * Lists all MFA authenticators enrolled by the user.
   *
   * @param options - Options for listing authenticators
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to an array of enrolled authenticators
   * @throws {MfaListAuthenticatorsError} When the request fails
   */
  async listAuthenticators(options: ListAuthenticatorsOptions, requestOptions?: RequestOptions): Promise<AuthenticatorResponse[]> {
    return this.#options.authClient.mfa.listAuthenticators(options, requestOptions);
  }

  /**
   * Enrolls a new MFA authenticator for the user.
   *
   * @param options - Enrollment options
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to enrollment response with authenticator details
   * @throws {MfaEnrollmentError} When enrollment fails
   */
  async enrollAuthenticator(options: EnrollAuthenticatorOptions, requestOptions?: RequestOptions): Promise<EnrollmentResponse> {
    return this.#options.authClient.mfa.enrollAuthenticator(options, requestOptions);
  }

  /**
   * Initiates an MFA challenge for user verification.
   *
   * @param options - Challenge options
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to challenge response with challenge details
   * @throws {MfaChallengeError} When the challenge fails
   */
  async challengeAuthenticator(options: ChallengeOptions, requestOptions?: RequestOptions): Promise<ChallengeResponse> {
    return this.#options.authClient.mfa.challengeAuthenticator(options, requestOptions);
  }

  /**
   * Verifies an MFA challenge and completes the authentication flow.
   *
   * Exchanges the MFA token and verification code for access, ID, and refresh tokens,
   * then saves them into the user's session automatically.
   *
   * @param options - The MFA token, factor type (otp / oob / recovery-code), and the code to verify
   * @param storeOptions - Optional options forwarded to the session store. Can be omitted when
   *   using the built-in stores; required if your custom store needs extra context (e.g. a request object).
   * @param requestOptions - Optional per-request options (signal, headers, customFetch)
   * @returns The tokens returned by Auth0 after successful verification
   * @throws {MfaVerifyError} When verification fails (e.g. invalid token, wrong code)
   */
  async verify(options: MfaVerifyOptions, storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<MfaVerifyResponse> {
    const tokenResponse = await this.#options.authClient.mfa.verify(options, requestOptions);

    const audience = options.audience ?? this.#options.defaultAudience;
    const existingStateData = await this.#options.stateStore.get(
      this.#options.stateStoreIdentifier,
      storeOptions
    );

    const updatedStateData = applySessionExpiryAtLogin(
      updateStateData(audience, existingStateData, tokenResponse, {
        domain: this.#options.domain,
      }),
      tokenResponse.claims
    );

    await this.#options.stateStore.set(
      this.#options.stateStoreIdentifier,
      updatedStateData,
      true,
      storeOptions
    );

    // Verification is the point at which the login completes, so the anonymous session the
    // visitor may have had is over.
    await this.#options.onUserSessionEstablished?.(storeOptions);

    const result: MfaVerifyResponse = {
      accessToken: tokenResponse.accessToken,
      tokenType: tokenResponse.tokenType ?? 'bearer',
      expiresAt: tokenResponse.expiresAt,
      scope: tokenResponse.scope,
    };

    if (tokenResponse.idToken) result.idToken = tokenResponse.idToken;
    if (tokenResponse.refreshToken) result.refreshToken = tokenResponse.refreshToken;
    if (tokenResponse.recoveryCode) result.recoveryCode = tokenResponse.recoveryCode;

    return result;
  }
}
