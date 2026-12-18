import * as client from 'openid-client';
import type {
  MfaClientOptions,
  AuthenticatorResponse,
  AuthenticatorApiResponse,
  ListAuthenticatorsOptions,
  DeleteAuthenticatorOptions,
  EnrollAuthenticatorOptions,
  EnrollmentResponse,
  EnrollmentApiResponse,
  ChallengeOptions,
  ChallengeResponse,
  ChallengeApiResponse,
  MfaVerifyOptions,
} from './types.js';
import {
  MfaListAuthenticatorsError,
  MfaEnrollmentError,
  MfaDeleteAuthenticatorError,
  MfaChallengeError,
  MfaVerifyError,
  type MfaApiErrorResponse,
} from './errors.js';
import { MissingCapturedResponseError, toOAuth2ErrorAsync } from '../errors.js';
import { transformAuthenticatorResponse, transformEnrollmentResponse, transformChallengeResponse } from './utils.js';
import { TokenResponse, type RequestOptions, type ApiResponse, type FullResponseOption } from '../types.js';
import { composeRequestFetch, createCapturingFetch } from '../request-fetch.js';
import { filterSensitiveHeaders, attachHttpMetadata } from '../utils.js';
import { getTelemetryConfig, type TelemetryConfig } from '../telemetry.js';

const GRANT_TYPE_MAP = {
  otp: 'http://auth0.com/oauth/grant-type/mfa-otp',
  oob: 'http://auth0.com/oauth/grant-type/mfa-oob',
  'recovery-code': 'http://auth0.com/oauth/grant-type/mfa-recovery-code',
} as const;

/**
 * Sub-client for the Auth0 MFA API: list, enroll, challenge, verify and delete authenticators.
 *
 * @category Sub-clients
 */
export class MfaClient {
  #baseUrl: string;
  #clientId: string;
  #clientSecret?: string;
  #customFetch: typeof fetch;
  #telemetryConfig: TelemetryConfig;
  #getConfiguration?: (requestOptions?: RequestOptions) => Promise<client.Configuration>;
  #createCaptureConfiguration?: (capturingFetch: typeof fetch) => Promise<client.Configuration>;

  /**
   * @internal
   */
  constructor(options: MfaClientOptions) {
    this.#baseUrl = options.baseUrl ?? `https://${options.domain}`;
    this.#clientId = options.clientId;
    this.#clientSecret = options.clientSecret;
    this.#customFetch = options.customFetch ?? ((...args) => fetch(...args));
    this.#telemetryConfig = options.telemetryConfig ?? getTelemetryConfig();
    this.#getConfiguration = options.getConfiguration;
    this.#createCaptureConfiguration = options.createCaptureConfiguration;
  }

  /**
   * Builds the fetch used for a raw (non-`openid-client`) request, composing the
   * caller's {@link RequestOptions} over the sub-client's base fetch. Returns the
   * base fetch unchanged when no options are supplied.
   */
  #fetchFor(requestOptions?: RequestOptions): typeof fetch {
    return composeRequestFetch(this.#customFetch, requestOptions, this.#telemetryConfig);
  }

  /**
   * Builds the DPoP option to pass into the `openid-client` MFA-verify grant when
   * the caller supplied a key pair (RFC 9449). Returns `{}` for the bearer-token
   * case. The handle must bind to the SAME configuration performing the request.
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
   * Lists all MFA authenticators enrolled by the user.
   *
   * Retrieves a list of all multi-factor authentication methods that have been
   * enrolled for the user, including OTP (TOTP), SMS, voice, email, and recovery codes.
   *
   * @param options - Options for listing authenticators
   * @param options.mfaToken - MFA token obtained from an MFA challenge response
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to an array of enrolled authenticators
   * @throws {MfaListAuthenticatorsError} When the request fails (e.g., invalid token, network error)
   *
   * @example
   * ```typescript
   * const authenticators = await authClient.mfa.listAuthenticators({
   *   mfaToken: 'your_mfa_token_here'
   * });
   *
   * // authenticators is an array of enrolled authenticators
   * // Each has: id, authenticatorType, active, name, oobChannel (for OOB types), type
   * ```
   */
  async listAuthenticators(
    options: ListAuthenticatorsOptions,
    requestOptions?: RequestOptions
  ): Promise<AuthenticatorResponse[]> {
    const url = `${this.#baseUrl}/mfa/authenticators`;
    const { mfaToken } = options;

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${mfaToken}`,
        'Content-Type': 'application/json',
      },
    });

    if (!response.ok) {
      const bodyText = await response.clone().text();
      const statusCode = response.status;
      const headers = filterSensitiveHeaders(response.headers);
      let error: MfaApiErrorResponse;
      try {
        error = JSON.parse(bodyText) as MfaApiErrorResponse;
      } catch {
        throw new MfaListAuthenticatorsError('Failed to list authenticators', {
          error: 'unknown_error',
          error_description: 'Failed to list authenticators',
          statusCode,
          headers,
          body: bodyText,
        });
      }
      throw new MfaListAuthenticatorsError(error.error_description || 'Failed to list authenticators', {
        ...error,
        statusCode,
        headers,
        body: bodyText,
      });
    }

    const apiResponse = (await response.json()) as AuthenticatorApiResponse[];
    return apiResponse.map(transformAuthenticatorResponse);
  }

  /**
   * Enrolls a new MFA authenticator for the user.
   *
   * Initiates the enrollment process for a new multi-factor authentication method.
   * Supports OTP (TOTP apps like Google Authenticator), SMS, voice, and email authenticators.
   *
   * For OTP enrollment, the response includes a secret and QR code URI that the user
   * can scan with their authenticator app. For SMS/voice enrollment, a phone number
   * must be provided. For email enrollment, an optional email address can be specified.
   *
   * @param options - Enrollment options, which depend on the authenticator being enrolled:
   *   {@link EnrollOtpOptions} for an authenticator app, {@link EnrollOobOptions} for SMS, voice or push,
   *   or {@link EnrollEmailOptions} for email. All of them carry the `mfaToken` from the MFA challenge
   *   response, and each type documents its own fields.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to enrollment response with authenticator details
   * @throws {MfaEnrollmentError} When enrollment fails (e.g., invalid parameters, network error)
   *
   * @example
   * ```typescript
   * // Enroll OTP authenticator (Google Authenticator, etc.)
   * const otpEnrollment = await authClient.mfa.enrollAuthenticator({
   *   authenticatorTypes: ['otp'],
   *   mfaToken: 'your_mfa_token_here'
   * });
   * // otpEnrollment.secret - Base32-encoded secret for TOTP
   * // otpEnrollment.barcodeUri - URI for generating QR code
   *
   * // Enroll SMS authenticator
   * const smsEnrollment = await authClient.mfa.enrollAuthenticator({
   *   authenticatorTypes: ['oob'],
   *   oobChannels: ['sms'],
   *   phoneNumber: '+1234567890',
   *   mfaToken: 'your_mfa_token_here'
   * });
   * ```
   */
  async enrollAuthenticator(
    options: EnrollAuthenticatorOptions,
    requestOptions?: RequestOptions
  ): Promise<EnrollmentResponse> {
    const url = `${this.#baseUrl}/mfa/associate`;
    const { mfaToken, ...sdkParams } = options;

    // Transform camelCase SDK params to snake_case for API
    const apiParams: Record<string, unknown> = {
      authenticator_types: sdkParams.authenticatorTypes,
    };

    if ('oobChannels' in sdkParams) {
      apiParams.oob_channels = sdkParams.oobChannels;
    }

    if ('phoneNumber' in sdkParams && sdkParams.phoneNumber) {
      apiParams.phone_number = sdkParams.phoneNumber;
    }

    if ('email' in sdkParams && sdkParams.email) {
      apiParams.email = sdkParams.email;
    }

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mfaToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(apiParams),
    });

    if (!response.ok) {
      const bodyText = await response.clone().text();
      const statusCode = response.status;
      const headers = filterSensitiveHeaders(response.headers);
      let error: MfaApiErrorResponse;
      try {
        error = JSON.parse(bodyText) as MfaApiErrorResponse;
      } catch {
        throw new MfaEnrollmentError('Failed to enroll authenticator', {
          error: 'unknown_error',
          error_description: 'Failed to enroll authenticator',
          statusCode,
          headers,
          body: bodyText,
        });
      }
      throw new MfaEnrollmentError(error.error_description || 'Failed to enroll authenticator', {
        ...error,
        statusCode,
        headers,
        body: bodyText,
      });
    }

    const apiResponse = (await response.json()) as EnrollmentApiResponse;
    return transformEnrollmentResponse(apiResponse);
  }

  /**
   * Deletes an enrolled MFA authenticator.
   *
   * Removes a previously enrolled multi-factor authentication method from the user's account.
   * The authenticator ID can be obtained from the listAuthenticators() method.
   *
   * @param options - Options for deleting an authenticator
   * @param options.authenticatorId - ID of the authenticator to delete (e.g., 'totp|dev_abc123')
   * @param options.mfaToken - MFA token obtained from an MFA challenge response
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise that resolves when the authenticator is successfully deleted
   * @throws {MfaDeleteAuthenticatorError} When deletion fails (e.g., invalid ID, network error)
   *
   * @example
   * ```typescript
   * // First, list authenticators to get the ID
   * const authenticators = await authClient.mfa.listAuthenticators({
   *   mfaToken: 'your_mfa_token_here'
   * });
   *
   * // Delete a specific authenticator
   * await authClient.mfa.deleteAuthenticator({
   *   authenticatorId: authenticators[0].id,
   *   mfaToken: 'your_mfa_token_here'
   * });
   * ```
   */
  async deleteAuthenticator(
    options: DeleteAuthenticatorOptions,
    requestOptions?: RequestOptions
  ): Promise<void> {
    const { authenticatorId, mfaToken } = options;
    const url = `${this.#baseUrl}/mfa/authenticators/${encodeURIComponent(authenticatorId)}`;

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${mfaToken}`,
        'Content-Type': 'application/json',
      },
    });

    if (!response.ok) {
      const bodyText = await response.clone().text();
      const statusCode = response.status;
      const headers = filterSensitiveHeaders(response.headers);
      let error: MfaApiErrorResponse;
      try {
        error = JSON.parse(bodyText) as MfaApiErrorResponse;
      } catch {
        throw new MfaDeleteAuthenticatorError('Failed to delete authenticator', {
          error: 'unknown_error',
          error_description: 'Failed to delete authenticator',
          statusCode,
          headers,
          body: bodyText,
        });
      }
      throw new MfaDeleteAuthenticatorError(error.error_description || 'Failed to delete authenticator', {
        ...error,
        statusCode,
        headers,
        body: bodyText,
      });
    }
  }

  /**
   * Initiates an MFA challenge for user verification.
   *
   * Creates a challenge that the user must complete to verify their identity using
   * one of their enrolled MFA factors. For OTP challenges, the user enters a code
   * from their authenticator app. For OOB (out-of-band) challenges like SMS, a code
   * is sent to the user's device.
   *
   * @param options - Challenge options
   * @param options.mfaToken - MFA token obtained from an MFA challenge response
   * @param options.challengeType - Type of challenge: 'otp' for TOTP apps, 'oob' for SMS/voice/push
   * @param options.authenticatorId - (Optional) Specific authenticator to challenge
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to challenge response with challenge details
   * @throws {MfaChallengeError} When the challenge fails (e.g., invalid parameters, network error)
   *
   * @example
   * ```typescript
   * // Challenge with OTP (user enters code from their app)
   * const otpChallenge = await authClient.mfa.challengeAuthenticator({
   *   challengeType: 'otp',
   *   mfaToken: 'your_mfa_token_here'
   * });
   *
   * // Challenge with SMS (code sent to user's phone)
   * const smsChallenge = await authClient.mfa.challengeAuthenticator({
   *   challengeType: 'oob',
   *   authenticatorId: 'sms|dev_abc123',
   *   mfaToken: 'your_mfa_token_here'
   * });
   * // smsChallenge.oobCode - Out-of-band code for verification
   * ```
   */
  async challengeAuthenticator(
    options: ChallengeOptions,
    requestOptions?: RequestOptions
  ): Promise<ChallengeResponse> {
    const url = `${this.#baseUrl}/mfa/challenge`;
    const { mfaToken, ...challengeParams } = options;

    const body: Record<string, string | undefined> = {
      mfa_token: mfaToken,
      client_id: this.#clientId,
      challenge_type: challengeParams.challengeType,
    };

    if (this.#clientSecret) {
      body.client_secret = this.#clientSecret;
    }

    if (challengeParams.authenticatorId) {
      body.authenticator_id = challengeParams.authenticatorId;
    }

    const response = await this.#fetchFor(requestOptions)(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const bodyText = await response.clone().text();
      const statusCode = response.status;
      const headers = filterSensitiveHeaders(response.headers);
      let error: MfaApiErrorResponse;
      try {
        error = JSON.parse(bodyText) as MfaApiErrorResponse;
      } catch {
        throw new MfaChallengeError('Failed to challenge authenticator', {
          error: 'unknown_error',
          error_description: 'Failed to challenge authenticator',
          statusCode,
          headers,
          body: bodyText,
        });
      }
      throw new MfaChallengeError(error.error_description || 'Failed to challenge authenticator', {
        ...error,
        statusCode,
        headers,
        body: bodyText,
      });
    }

    const apiResponse = (await response.json()) as ChallengeApiResponse;
    return transformChallengeResponse(apiResponse);
  }

  /**
   * Verifies an MFA challenge by exchanging the MFA token and code for access tokens.
   *
   * This form takes `fullResponse: true` and resolves to an {@link ApiResponse}: the result together with the raw HTTP `Response`.
   *
   * @param options - The MFA token, factor type (otp / oob / recovery-code), and the code to verify
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns A promise resolving to an {@link ApiResponse} with the `TokenResponse` and the raw HTTP response.
   * @throws {MfaVerifyError} When verification fails (e.g. invalid token, wrong code, malformed response).
   *   When the user must complete another factor, the error is a chained `mfa_required`:
   *   `isMfaRequiredError(err)` is `true` and `err.cause.mfa_token` is the token for the next step.
   */
  async verify(
    options: MfaVerifyOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  /**
   * Verifies an MFA challenge by exchanging the MFA token and code for access tokens.
   *
   * @param options - The MFA token, factor type (otp / oob / recovery-code), and the code to verify
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   * @returns Promise resolving to a TokenResponse containing the issued tokens
   * @throws {MfaVerifyError} When verification fails (e.g. invalid token, wrong code, malformed response).
   *   When the user must complete another factor, the error is a chained `mfa_required`:
   *   `isMfaRequiredError(err)` is `true` and `err.cause.mfa_token` is the token for the next step.
   */
  async verify(
    options: MfaVerifyOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  async verify(
    options: MfaVerifyOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    if (!this.#getConfiguration) {
      throw new Error('MFA verify requires a configuration provider (getConfiguration was not set)');
    }


    const params: Record<string, string> = {
      mfa_token: options.mfaToken,
    };

    if (options.audience) {
      params.audience = options.audience;
    }

    if (options.factorType === 'otp') {
      params.otp = options.otp;
    } else if (options.factorType === 'oob') {
      params.oob_code = options.oobCode;
      if (options.bindingCode) {
        params.binding_code = options.bindingCode;
      }
    } else if (options.factorType === 'recovery-code') {
      params.recovery_code = options.recoveryCode;
    }

    if (options.fullResponse) {
      if (!this.#createCaptureConfiguration) {
        throw new Error('MFA verify fullResponse requires a capture-config factory (createCaptureConfiguration was not set)');
      }
      // Extract baseFetch from a request-scoped config to preserve caller signal/headers/customFetch.
      // The config itself is DISCARDED; we build a FRESH capture config via the factory below and
      // never mutate shared state. Do NOT "optimize" by reusing baseConfiguration — that reintroduces
      // the shared-config mutation bug (Finding #1). Double build is cheap: #getClientAuth is memoized.
      const baseConfiguration = await this.#getConfiguration!(requestOptions);
      const baseFetch = (baseConfiguration[client.customFetch] as typeof fetch) ?? fetch;
      const capturingFetch = createCapturingFetch(baseFetch);           // per-invocation only
      const captureConfiguration = await this.#createCaptureConfiguration(capturingFetch);
      try {
        const tokenEndpointResponse = await client.genericGrantRequest(
          captureConfiguration,
          GRANT_TYPE_MAP[options.factorType],
          params,
          this.#dpopOption(captureConfiguration, requestOptions)
        );
        const tokenResponse = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);

        if ((tokenEndpointResponse as Record<string, unknown>).recovery_code) {
          tokenResponse.recoveryCode = (tokenEndpointResponse as Record<string, unknown>).recovery_code as string;
        }

        const capturedResponse = capturingFetch.getCapturedResponse();
        if (!capturedResponse) {
          throw new MissingCapturedResponseError();
        }
        return { data: tokenResponse, response: capturedResponse };
      } catch (e) {
        if (e instanceof MissingCapturedResponseError) throw e;
        if (e instanceof MfaVerifyError) throw e;
        const oauthErr = await toOAuth2ErrorAsync(e);
        const mfaErr = new MfaVerifyError(
          oauthErr.error_description || oauthErr.message || 'Failed to verify MFA challenge',
          {
            error: oauthErr.error || 'mfa_verify_error',
            error_description: oauthErr.error_description || oauthErr.message || 'Failed to verify MFA challenge',
            mfa_token: oauthErr.mfa_token,
            mfa_requirements: oauthErr.mfa_requirements,
          }
        );
        attachHttpMetadata(mfaErr, e, capturingFetch.getCapturedResponse());
        throw mfaErr;
      }
    }

    const configuration = await this.#getConfiguration(requestOptions);
    try {
      const tokenEndpointResponse = await client.genericGrantRequest(
        configuration,
        GRANT_TYPE_MAP[options.factorType],
        params,
        this.#dpopOption(configuration, requestOptions)
      );

      const tokenResponse = TokenResponse.fromTokenEndpointResponse(tokenEndpointResponse);

      if ((tokenEndpointResponse as Record<string, unknown>).recovery_code) {
        tokenResponse.recoveryCode = (tokenEndpointResponse as Record<string, unknown>).recovery_code as string;
      }

      return tokenResponse;
    } catch (e) {
      if (e instanceof MfaVerifyError) {
        throw e;
      }
      const oauthErr = await toOAuth2ErrorAsync(e);
      const mfaErr = new MfaVerifyError(
        oauthErr.error_description || oauthErr.message || 'Failed to verify MFA challenge',
        {
          error: oauthErr.error || 'mfa_verify_error',
          error_description: oauthErr.error_description || oauthErr.message || 'Failed to verify MFA challenge',
          mfa_token: oauthErr.mfa_token,
          mfa_requirements: oauthErr.mfa_requirements,
        }
      );
      attachHttpMetadata(mfaErr, e);
      throw mfaErr;
    }
  }
}
