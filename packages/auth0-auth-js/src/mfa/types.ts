import type { Configuration } from 'openid-client';
import type { RequestOptions } from '../types.js';
import type { TelemetryConfig } from '../telemetry.js';

/**
 * Configuration options for the MFA client.
 */
export interface MfaClientOptions {
  /**
   * The Auth0 domain to use for MFA operations.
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
   * The client ID of the application.
   */
  clientId: string;
  /**
   * The client secret of the application (confidential clients only).
   * When provided, it is included in the challenge request body.
   */
  clientSecret?: string;
  /**
   * Optional, custom Fetch implementation to use.
   */
  customFetch?: typeof fetch;
  /**
   * @internal
   * Telemetry config used to re-wrap a per-request `customFetch` so the
   * `Auth0-Client` header is preserved. Provided by `AuthClient`.
   */
  telemetryConfig?: TelemetryConfig;
  /**
   * @internal
   * Callback to retrieve the openid-client Configuration for token endpoint requests.
   * Accepts per-request options so `verify` can use a request-scoped fetch.
   */
  getConfiguration?: (requestOptions?: RequestOptions) => Promise<Configuration>;
  /**
   * @internal
   * Factory returning a FRESH Configuration carrying the supplied capturing
   * fetch, for fullResponse capture. Never mutates shared state. Provided by AuthClient.
   */
  createCaptureConfiguration?: (capturingFetch: typeof fetch) => Promise<Configuration>;
}

/**
 * Supported authenticator types returned by Auth0 API.
 * Note: Email authenticators use 'oob' type with oob_channel: 'email'
 *
 * @category MFA
 */
export type AuthenticatorType = 'otp' | 'oob' | 'recovery-code';

/**
 * Out-of-band delivery channels.
 * Includes 'email' which is also delivered out-of-band.
 *
 * @category MFA
 */
export type OobChannel = 'sms' | 'voice' | 'auth0' | 'email';

/**
 * Represents an MFA authenticator enrolled by a user.
 *
 * @category MFA
 */
export interface AuthenticatorResponse {
  /** Unique identifier for the authenticator */
  id: string;
  /** Type of authenticator */
  authenticatorType: AuthenticatorType;
  /** Whether the authenticator is active */
  active: boolean;
  /** Optional friendly name */
  name?: string;
  /**
   * Raw `oob_channels` value from the response, passed through as-is when present. The server can send an
   * array or a single channel string, so check with `Array.isArray` before treating it as an array.
   *
   * @deprecated Use {@link AuthenticatorResponse.oobChannel} instead.
   */
  oobChannels?: OobChannel[] | OobChannel;
  /**
   * The single delivery channel of an OOB authenticator (for example `'auth0'` for a Guardian push
   * authenticator). Filled from `oob_channel`, or, when that is absent, from the first of `oob_channels`.
   */
  oobChannel?: OobChannel;
  /** Additional type information */
  type?: string;
  /**
   * The masked phone number of an SMS or voice authenticator (for example `+XXXXXXXX1234`). Optional: copied from
   * `phone_number` only when the `/mfa/authenticators` response includes it, otherwise `undefined`.
   */
  phoneNumber?: string;
  /**
   * When the authenticator was created, as an ISO 8601 string. Optional: copied from `created_at` only when the
   * `/mfa/authenticators` response includes it, otherwise `undefined`.
   */
  createdAt?: string;
  /**
   * When the authenticator was last used to authenticate, as an ISO 8601 string. Optional: copied from `last_auth`
   * only when the `/mfa/authenticators` response includes it, otherwise `undefined`.
   */
  lastAuthenticatedAt?: string;
}

/**
 * Options for listing MFA authenticators.
 *
 * @category MFA
 */
export interface ListAuthenticatorsOptions {
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Options for deleting an MFA authenticator.
 *
 * @category MFA
 */
export interface DeleteAuthenticatorOptions {
  /** ID of the authenticator to delete */
  authenticatorId: string;
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Options for enrolling an OTP authenticator (TOTP apps like Google Authenticator).
 * * Refer - https://auth0.com/docs/secure/multi-factor-authentication/authenticate-using-ropg-flow-with-mfa/enroll-and-challenge-otp-authenticators
 *
 * @category MFA
 */
export interface EnrollOtpOptions {
  /** Must be ['otp'] for OTP enrollment */
  authenticatorTypes: ['otp'];
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Options for enrolling an out-of-band authenticator (SMS, Voice, Push).
 *
 * @category MFA
 */
export interface EnrollOobOptions {
  /** Must be ['oob'] for OOB enrollment */
  authenticatorTypes: ['oob'];
  /** Delivery channels to enable */
  oobChannels: OobChannel[];
  /** Phone number for SMS/Voice (E.164 format: +1234567890) */
  phoneNumber?: string;
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Options for enrolling an email authenticator.
 * Refer - https://auth0.com/docs/secure/multi-factor-authentication/authenticate-using-ropg-flow-with-mfa/enroll-and-challenge-email-authenticators
 *
 * @category MFA
 */
export interface EnrollEmailOptions {
  /** Must be ['oob'] for email enrollment */
  authenticatorTypes: ['oob'];
  /** Must be ['email'] for email delivery channel */
  oobChannels: ['email'];
  /** Email address (optional, uses user's email if not provided) */
  email?: string;
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Union type for all enrollment options types.
 *
 * @category MFA
 */
export type EnrollAuthenticatorOptions = EnrollOtpOptions | EnrollOobOptions | EnrollEmailOptions;

/**
 * Response when enrolling an OTP authenticator.
 *
 * @category MFA
 */
export interface OtpEnrollmentResponse {
  /** Authenticator type */
  authenticatorType: 'otp';
  /** Base32-encoded secret for TOTP generation */
  secret: string;
  /** URI for generating QR code (otpauth://...) */
  barcodeUri: string;
  /** Recovery codes for account recovery */
  recoveryCodes?: string[];
  /** Authenticator ID */
  id?: string;
}

/**
 * Response when enrolling an OOB authenticator.
 *
 * @category MFA
 */
export interface OobEnrollmentResponse {
  /** Authenticator type */
  authenticatorType: 'oob';
  /** Delivery channel used */
  oobChannel: OobChannel;
  /** Out-of-band code for verification */
  oobCode?: string;
  /** Binding method (e.g., 'prompt' for user code entry) */
  bindingMethod?: string;
  /** Authenticator ID */
  id?: string;
  /** URI for generating QR code (otpauth://...) */
  barcodeUri?: string;
  /** Recovery codes for account recovery */
  recoveryCodes?: string[];
}

/**
 * Union type for all enrollment response types.
 * Note: Email enrollments return OobEnrollmentResponse with oobChannel: 'email'
 *
 * @category MFA
 */
export type EnrollmentResponse = OtpEnrollmentResponse | OobEnrollmentResponse;

/**
 * Options for initiating an MFA challenge.
 *
 * @category MFA
 */
export interface ChallengeOptions {
  /** Type of challenge to initiate */
  challengeType: 'otp' | 'oob';
  /** Specific authenticator to challenge (optional) */
  authenticatorId?: string;
  /** MFA token from authentication response */
  mfaToken: string;
}

/**
 * Response from initiating an MFA challenge.
 *
 * @category MFA
 */
export interface ChallengeResponse {
  /** Type of challenge created */
  challengeType: 'otp' | 'oob';
  /** Out-of-band code (for OOB challenges) */
  oobCode?: string;
  /** Binding method for OOB (e.g., 'prompt') */
  bindingMethod?: string;
}

/**
 * MFA factor types for verifying MFA challenges.
 *
 * @category MFA
 */
export type MfaFactorType = 'otp' | 'oob' | 'recovery-code';

/**
 * Options for verifying an MFA challenge with an OTP code.
 *
 * @category MFA
 */
export interface MfaVerifyOtpOptions {
  /** MFA token from authentication response */
  mfaToken: string;
  /** Must be the OTP factor type */
  factorType: 'otp';
  /** The OTP code from the user's authenticator app */
  otp: string;
  /** Optional audience for the requested access token */
  audience?: string;
}

/**
 * Options for verifying an MFA challenge with an out-of-band code.
 *
 * @category MFA
 */
export interface MfaVerifyOobOptions {
  /** MFA token from authentication response */
  mfaToken: string;
  /** Must be the OOB factor type */
  factorType: 'oob';
  /** The out-of-band code received from the MFA challenge */
  oobCode: string;
  /** Optional binding code entered by the user (for prompt-based OOB) */
  bindingCode?: string;
  /** Optional audience for the requested access token */
  audience?: string;
}

/**
 * Options for verifying an MFA challenge with a recovery code.
 *
 * @category MFA
 */
export interface MfaVerifyRecoveryCodeOptions {
  /** MFA token from authentication response */
  mfaToken: string;
  /** Must be the recovery-code factor type */
  factorType: 'recovery-code';
  /** The recovery code */
  recoveryCode: string;
  /** Optional audience for the requested access token */
  audience?: string;
}

/**
 * Union type for all MFA verify options.
 *
 * @category MFA
 */
export type MfaVerifyOptions = MfaVerifyOtpOptions | MfaVerifyOobOptions | MfaVerifyRecoveryCodeOptions;


// Internal API Response Types (snake_case - matches Auth0 API)
/**
 * @internal
 * Internal API response for an authenticator (snake_case).
 */
export interface AuthenticatorApiResponse {
  id: string;
  authenticator_type: AuthenticatorType;
  active: boolean;
  name?: string;
  oob_channels?: OobChannel[] | OobChannel;
  oob_channel?: OobChannel;
  type?: string;
  phone_number?: string;
  created_at?: string;
  last_auth?: string;
}

/**
 * @internal
 * API response when enrolling an OTP authenticator (snake_case).
 */
export interface OtpEnrollmentApiResponse {
  authenticator_type: 'otp';
  secret: string;
  barcode_uri: string;
  recovery_codes?: string[];
  id?: string;
}

/**
 * @internal
 * API response when enrolling an OOB authenticator (snake_case).
 */
export interface OobEnrollmentApiResponse {
  authenticator_type: 'oob';
  oob_channel: OobChannel;
  oob_code?: string;
  binding_method?: string;
  id?: string;
  barcode_uri?: string;
  recovery_codes?: string[];
}

/**
 * @internal
 * Union type for all enrollment API response types.
 * Note: Email enrollments return OobEnrollmentApiResponse with oob_channel: 'email'
 */
export type EnrollmentApiResponse = OtpEnrollmentApiResponse | OobEnrollmentApiResponse;

/**
 * @internal
 * API response from initiating an MFA challenge (snake_case).
 */
export interface ChallengeApiResponse {
  challenge_type: 'otp' | 'oob';
  oob_code?: string;
  binding_method?: string;
}
