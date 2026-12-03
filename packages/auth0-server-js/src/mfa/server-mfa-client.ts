import { updateStateData, applySessionExpiryAtLogin, runBeforeSessionSaved } from '../state/utils.js';
import type { CompleteLoginOptions } from '../types.js';
import { audienceLabel, mergeScopes, resolveAudienceOption } from '../utils.js';
import type { ServerMfaClientOptions, MfaVerifyResponse, ServerMfaVerifyOptions } from './types.js';
import type {
  ListAuthenticatorsOptions,
  AuthenticatorResponse,
  EnrollAuthenticatorOptions,
  EnrollmentResponse,
  ChallengeOptions,
  ChallengeResponse,
  RequestOptions,
} from '@auth0/auth0-auth-js';

/** @category Sub-clients */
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
   * What it saves depends on `options.origin`, which tells what Auth0 answered with `mfa_required`:
   * - `'login'`: this completes a login (`completePasswordless`, `passkey.getToken`, ...), so the session is saved as
   *   after any login: this token set goes first, `user`, `sid` and the session start time come from its ID token,
   *   and a different user or organization starts a fresh session.
   * - `'refresh'` (the default): this completes the step-up of a session that already exists (`getAccessToken()`), so
   *   the `user`, `sid` and session start time of that session are kept, like on a refresh.
   *
   * @param options - The MFA token, factor type (otp / oob / recovery-code), and the code to verify. Pass `origin`
   *   (see {@link ServerMfaVerifyOptions}), and the `scope` of the `getAccessToken()` call that Auth0 answered with
   *   `mfa_required`, so the new token is found again for it.
   * @param storeOptions - Optional options forwarded to the session store. Can be omitted when
   *   using the built-in stores; required if your custom store needs extra context (e.g. a request object).
   * @param requestOptions - Optional per-request options (signal, headers, customFetch).
   * @param loginOptions - Optional options. `beforeSessionSaved` runs once the session is built, before it is saved;
   *   see {@link CompleteLoginOptions}.
   * @returns The tokens returned by Auth0 after successful verification
   * @throws {MfaVerifyError} When verification fails (e.g. invalid token, wrong code)
   * Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   */
  async verify(
    options: ServerMfaVerifyOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<MfaVerifyResponse> {
    const tokenResponse = await this.#options.authClient.mfa.verify(options, requestOptions);

    // Aligned with the logins: an `audience` key in the call wins, also when it is `''` or `undefined` (no audience).
    const audience = audienceLabel(resolveAudienceOption(options, this.#options.defaultAudience));
    const existingStateData = await this.#options.stateStore.get(
      this.#options.stateStoreIdentifier,
      storeOptions
    );

    const updatedStateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audience, existingStateData, tokenResponse, {
          domain: this.#options.domain,
          login: options.origin === 'login',
          requestedScope: options.scope ? mergeScopes(this.#options.defaultScope, options.scope) : undefined,
        }),
        tokenResponse.claims
      ),
      tokenResponse,
      loginOptions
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
