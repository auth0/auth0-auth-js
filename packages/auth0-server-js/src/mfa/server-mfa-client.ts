<<<<<<< origin/beta
import { updateStateData, applySessionExpiryAtLogin } from '../state/utils.js';
import type { ServerMfaClientOptions, MfaVerifyResponse } from './types.js';
import type { TokenResponse } from '@auth0/auth0-auth-js';
=======
import {
  updateStateData,
  applySessionExpiryAtLogin,
  runBeforeSessionSaved,
  getRefreshTokenAudience,
} from '../state/utils.js';
import type { CompleteLoginOptions } from '../types.js';
import { audienceLabel, mergeScopes, resolveAudienceOption } from '../utils.js';
import type { ServerMfaClientOptions, MfaVerifyResponse, ServerMfaVerifyOptions } from './types.js';
>>>>>>> origin/main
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
   * @param requestOptions - Optional per-request options (signal, headers, customFetch).
   * @param storeOptions - Optional options used to resolve the domain in resolver (multi-tenant) mode.
   *   It comes after `requestOptions`, so a resolver-mode call that sets no per-request options passes
   *   `undefined` before it. Unlike `verify` and the other sub-clients, this method has always taken
   *   `requestOptions` second, and that order is kept so existing callers do not break.
   * @returns Promise resolving to an array of enrolled authenticators
   * @throws {MfaListAuthenticatorsError} When the request fails
   */
  async listAuthenticators(
    options: ListAuthenticatorsOptions,
    requestOptions?: RequestOptions,
    storeOptions?: TStoreOptions
  ): Promise<AuthenticatorResponse[]> {
    const domain = await this.#options.resolveDomain(storeOptions);
    const authClient = this.#options.getAuthClient(domain);
    return authClient.mfa.listAuthenticators(options, requestOptions);
  }

  /**
   * Enrolls a new MFA authenticator for the user.
   *
   * @param options - Enrollment options
   * @param requestOptions - Optional per-request options (signal, headers, customFetch).
   * @param storeOptions - Optional options used to resolve the domain in resolver (multi-tenant) mode.
   *   It comes after `requestOptions`, so a resolver-mode call that sets no per-request options passes
   *   `undefined` before it. Unlike `verify` and the other sub-clients, this method has always taken
   *   `requestOptions` second, and that order is kept so existing callers do not break.
   * @returns Promise resolving to enrollment response with authenticator details
   * @throws {MfaEnrollmentError} When enrollment fails
   */
  async enrollAuthenticator(
    options: EnrollAuthenticatorOptions,
    requestOptions?: RequestOptions,
    storeOptions?: TStoreOptions
  ): Promise<EnrollmentResponse> {
    const domain = await this.#options.resolveDomain(storeOptions);
    const authClient = this.#options.getAuthClient(domain);
    return authClient.mfa.enrollAuthenticator(options, requestOptions);
  }

  /**
   * Initiates an MFA challenge for user verification.
   *
   * @param options - Challenge options
   * @param requestOptions - Optional per-request options (signal, headers, customFetch).
   * @param storeOptions - Optional options used to resolve the domain in resolver (multi-tenant) mode.
   *   It comes after `requestOptions`, so a resolver-mode call that sets no per-request options passes
   *   `undefined` before it. Unlike `verify` and the other sub-clients, this method has always taken
   *   `requestOptions` second, and that order is kept so existing callers do not break.
   * @returns Promise resolving to challenge response with challenge details
   * @throws {MfaChallengeError} When the challenge fails
   */
  async challengeAuthenticator(
    options: ChallengeOptions,
    requestOptions?: RequestOptions,
    storeOptions?: TStoreOptions
  ): Promise<ChallengeResponse> {
    const domain = await this.#options.resolveDomain(storeOptions);
    const authClient = this.#options.getAuthClient(domain);
    return authClient.mfa.challengeAuthenticator(options, requestOptions);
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
   *   the `user`, `sid`, session start time and `session_expiry` ceiling of that session are kept, like on a refresh.
   *
   * @param options - The MFA token, factor type (otp / oob / recovery-code), and the code to verify. Pass `origin`
   *   (see {@link ServerMfaVerifyOptions}), and the `scope` of the `getAccessToken()` call that Auth0 answered with
   *   `mfa_required`, so the new token is found again for it.
   * @param storeOptions - Optional options forwarded to the session store (and used to resolve the
   *   domain in resolver mode). Can be omitted when using the built-in stores in static mode; required
   *   if your custom store needs extra context (e.g. a request object) or you are in resolver mode.
   * @param requestOptions - Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token request; with `dpopKeyPair` the token request carries a DPoP proof.
   * @param loginOptions - Optional options. `beforeSessionSaved` runs once the session is built, before it is saved;
   *   see {@link CompleteLoginOptions}.
   * @returns The tokens returned by Auth0 after successful verification
   * @throws {MfaVerifyError} When verification fails (e.g. invalid token, wrong code)
<<<<<<< origin/beta
   * @throws {PoppyError} With the `poppy` option, when the login is refused: `invalid_poppy_guest`, `invalid_poppy_agent`, `poppy_guest_not_supported` or `poppy_sign_in_required` (a guest is in the browser and the login is not a signed-in agent's). Nothing is persisted. A signed-in agent gets a session with the same deadline as the callback gives, and no refresh token.
=======
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
>>>>>>> origin/main
   */
  async verify(
    options: ServerMfaVerifyOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<MfaVerifyResponse> {
    const domain = await this.#options.resolveDomain(storeOptions);
    const authClient = this.#options.getAuthClient(domain);

<<<<<<< origin/beta
    const audience = options.audience ?? this.#options.defaultAudience;

    // With the `poppy` option, the guard runs before anything is written. A login that it refuses throws, and a signed-in
    // agent is saved there, so there is no session to write here.
    const poppy = await this.#options.completePoppyLogin?.(
      tokenResponse,
      { audience, domain: this.#options.domain },
      storeOptions
    );

    if (!poppy) {
      await this.#saveSession(tokenResponse, audience, storeOptions);
    }

    const result: MfaVerifyResponse = {
      accessToken: tokenResponse.accessToken,
      tokenType: tokenResponse.tokenType ?? 'bearer',
      expiresAt: tokenResponse.expiresAt,
      scope: tokenResponse.scope,
    };

    if (tokenResponse.idToken) result.idToken = tokenResponse.idToken;
    // A signed-in agent session has no refresh token, so the caller gets none either.
    if (tokenResponse.refreshToken && !poppy) result.refreshToken = tokenResponse.refreshToken;
    if (tokenResponse.recoveryCode) result.recoveryCode = tokenResponse.recoveryCode;

    return result;
  }

  async #saveSession(tokenResponse: TokenResponse, audience: string, storeOptions?: TStoreOptions): Promise<void> {
    const existingStateData = await this.#options.stateStore.get(
      this.#options.stateStoreIdentifier,
      storeOptions
    );

    // The parent client can decide that the stored session is not built on, and then this login starts a new one.
    const baseStateData = this.#options.existingForLogin
      ? this.#options.existingForLogin(existingStateData)
      : existingStateData;

    const updatedStateData = applySessionExpiryAtLogin(
      updateStateData(audience, baseStateData, tokenResponse, {
        domain: this.#options.domain,
      }),
      tokenResponse.claims
=======
    const tokenResponse = await authClient.mfa.verify(options, requestOptions);

    const storedStateData = await this.#options.stateStore.get(this.#options.stateStoreIdentifier, storeOptions);
    // A response without an ID token gives `updateStateData` no `iss`/`sub` to compare, so it would
    // keep the stored user. If that session belongs to another tenant, start a fresh one instead of
    // stamping this tenant's domain on the other tenant's user and tokens.
    const existingStateData =
      storedStateData && this.#options.isSessionForDomain(storedStateData, domain) ? storedStateData : undefined;

    // The audience the new token is stored under, by the rule of what Auth0 answered with `mfa_required`. An `audience`
    // key in the call wins, also when it is `''` or `undefined`, which mean no audience.
    // - A login uses the audience of the client, as the logins do.
    // - A refresh (a step-up of `getAccessToken()`) uses the rule of `getAccessToken()`: a refresh without an audience is
    //   for the grant of the session's refresh token, which is the latest login's, so it is stored under that login's
    //   audience (`tokenSets[0]`), and the audience of the client is only the fallback for a session without token sets.
    const audience =
      options.origin === 'login'
        ? audienceLabel(resolveAudienceOption(options, this.#options.defaultAudience))
        : (resolveAudienceOption(options, undefined) ??
          existingStateData?.tokenSets[0]?.audience ??
          this.#options.defaultAudience);

    const builtStateData = updateStateData(audience, existingStateData, tokenResponse, {
      domain,
      login: options.origin === 'login',
      // Keyed on the scope the call that raised `mfa_required` asked for, as `getAccessToken()` computes it:
      // merged with the configured scope, or alone with `mergeScopes: false`, so the key never claims a scope the
      // token lacks.
      requestedScope: options.scope
        ? options.mergeScopes === false
          ? options.scope
          : mergeScopes(this.#options.defaultScope, options.scope)
        : undefined,
      // A step-up refresh keeps the grant of the refresh token it was raised for, so the audience recorded for it
      // stays. A login records its own audience. Without `origin`, the step-up is only assumed, so the record is not
      // carried over: it is never a guess.
      refreshTokenAudience: options.origin === 'refresh' ? getRefreshTokenAudience(existingStateData) : undefined,
    });

    // A step-up continues the session it was raised for, so it keeps that session's `session_expiry` ceiling, as a
    // refresh does: the ceiling is set once, at login. Only a login, or a response that starts a fresh session (no
    // session before, or another user), sets it from the new ID token.
    const continuesSession =
      options.origin !== 'login' &&
      !!existingStateData &&
      builtStateData.internal.sid === existingStateData.internal.sid &&
      builtStateData.internal.createdAt === existingStateData.internal.createdAt;

    // A step-up continues the session, as a refresh does, so the hook gets the session as stored before it, as on a
    // refresh. A copy: changing it changes nothing.
    const updatedStateData = await runBeforeSessionSaved(
      continuesSession ? builtStateData : applySessionExpiryAtLogin(builtStateData, tokenResponse.claims),
      tokenResponse,
      loginOptions,
      continuesSession ? structuredClone(existingStateData) : undefined
>>>>>>> origin/main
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
  }
}
