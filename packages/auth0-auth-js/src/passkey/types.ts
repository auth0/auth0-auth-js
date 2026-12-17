import type { TokenResponse, RequestOptions, ApiResponse } from '../types.js';
import type { TelemetryConfig } from '../telemetry.js';

/**
 * Function signature for performing an OAuth grant request and returning a typed TokenResponse.
 * Injected by AuthClient to allow PasskeyClient to exchange credentials for tokens
 * via the token endpoint with proper client authentication and DPoP support.
 * Accepts per-request options so the token exchange can use a request-scoped fetch.
 * @internal
 */
export type GrantRequestFn = (
  grantType: string,
  params: URLSearchParams,
  requestOptions?: RequestOptions,
  capture?: boolean
) => Promise<TokenResponse | ApiResponse<TokenResponse>>;

/**
 * Configuration options for the Passkey client.
 */
export interface PasskeyClientOptions {
  /**
   * The Auth0 domain to use for passkey operations.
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
   * Client secret, used to authenticate confidential clients on `/passkey/register`
   * and `/passkey/challenge` via `client_secret_post`.
   *
   * Omitted for public clients (e.g. SPAs / native apps), which authenticate with
   * `client_id` alone. Ignored when {@link PasskeyClientOptions.useMtls} is set.
   */
  clientSecret?: string;
  /**
   * Whether the client authenticates with mTLS. When set, no body-level client
   * credential is sent, because Auth0 rejects a request that carries both a
   * certificate and a body credential. This takes precedence over
   * {@link PasskeyClientOptions.clientSecret}, which is not used when both are set.
   *
   * `/passkey/register` and `/passkey/challenge` are not served on the mTLS
   * endpoint aliases, so a client relying on mTLS has no credential for them and
   * is rejected once the certificate headers turn out to be absent. Only a
   * `clientSecret` authenticates a confidential client here.
   */
  useMtls?: boolean;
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
   * Delegate function for performing OAuth grant requests via the token endpoint.
   * Provided by AuthClient to enable proper client authentication and DPoP support.
   * @internal
   */
  grantRequest: GrantRequestFn;
}

// ---------------------------------------------------------------------------
// Shared WebAuthn types
// ---------------------------------------------------------------------------

/**
 * Public key credential creation options returned by signup challenges.
 *
 * `challenge` and `user.id` are base64url strings. Convert them to buffers before calling
 * `navigator.credentials.create()`, for example with `PublicKeyCredential.parseCreationOptionsFromJSON()`.
 *
 * @category Passkeys
 */
export interface PasskeyCreationOptions {
  /** The base64url-encoded challenge the authenticator signs. */
  challenge: string;
  /** The relying party: its ID and display name. */
  rp: { id: string; name: string };
  /** The user the passkey is created for: ID, name and display name. */
  user: { id: string; name: string; displayName: string };
  /** The public key algorithms the relying party accepts, in order of preference. */
  pubKeyCredParams: Array<{ type: string; alg: number }>;
  /** The requirements for the authenticator, such as resident key and user verification. */
  authenticatorSelection?: {
    residentKey?: string;
    userVerification?: string;
  };
  /** How long, in milliseconds, the user has to respond. */
  timeout?: number;
}

/**
 * Public key credential request options returned by login challenges (rpId, timeout, userVerification).
 *
 * `challenge` is a base64url string. Convert it to a buffer before calling `navigator.credentials.get()`,
 * for example with `PublicKeyCredential.parseRequestOptionsFromJSON()`.
 *
 * @remarks
 * This interface describes WebAuthn challenge parameters and is unrelated to
 * {@link RequestOptions} which controls per-request HTTP settings (signal, headers, customFetch).
 * In a future major, this type will be renamed to `PasskeyChallengeOptions` to eliminate the naming ambiguity.
 *
 * @category Passkeys
 */
export interface PasskeyRequestOptions {
  /** The base64url-encoded challenge the authenticator signs. */
  challenge: string;
  /** The ID of the relying party. */
  rpId: string;
  /** How long, in milliseconds, the user has to respond. */
  timeout?: number;
  /** Whether the authenticator must verify the user, for example `required` or `preferred`. */
  userVerification?: string;
}

/**
 * Serialized credential response from the platform WebAuthn API.
 * All binary fields (rawId, clientDataJSON, etc.) must be base64url-encoded strings.
 *
 * @category Passkeys
 */
export interface PasskeyCredentialResponse {
  /** The base64url-encoded ID of the credential. */
  id: string;
  /** The base64url-encoded raw ID of the credential. */
  rawId: string;
  /** The credential type, which is `public-key`. */
  type: string;
  /** Whether the authenticator is part of the device or a roaming one, as reported by the platform. */
  authenticatorAttachment?: string;
  /** The authenticator response. It holds the signed client data and either an attestation or an assertion. */
  response: {
    clientDataJSON: string;
    attestationObject?: string;
    authenticatorData?: string;
    signature?: string;
    userHandle?: string;
  };
  /** The results of the WebAuthn extensions the client processed, if any. */
  clientExtensionResults?: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Authentication (Login & Signup) types
// ---------------------------------------------------------------------------

/**
 * Base fields shared by all signup challenge option variants.
 */
interface PasskeySignupChallengeBaseOptions {
  /** Display name for the user (optional) */
  name?: string;
  /** Given name / first name */
  givenName?: string;
  /** Family name / last name */
  familyName?: string;
  /** Nickname */
  nickname?: string;
  /** URL to the user's profile picture */
  picture?: string;
  /** Arbitrary user metadata (stored in `user_metadata` on the Auth0 user) */
  userMetadata?: Record<string, string>;
  /** Database connection name (sent as `realm` to the API) */
  realm?: string;
  /** Organization ID or name to associate the user with */
  organization?: string;
  /**
   * Phone OTP delivery channel. Only relevant when the connection requires phone
   * identifier verification. Omit for email-only verification or when no
   * verification is required.
   */
  deliveryMethod?: 'text' | 'voice';
}

/**
 * Options for requesting a passkey signup challenge.
 *
 * At least one user identifier (`email`, `username`, or `phoneNumber`) must be provided.
 * Which identifiers are accepted depends on what is configured on your database connection.
 *
 * @category Passkeys
 */
export type PasskeySignupChallengeOptions = PasskeySignupChallengeBaseOptions & (
  | { /** Email address — include if email is configured as an identifier */ email: string; phoneNumber?: string; username?: string }
  | { /** Phone number — if Flexible Identifiers is enabled */ phoneNumber: string; email?: string; username?: string }
  | { /** Username — if Flexible Identifiers is enabled */ username: string; email?: string; phoneNumber?: string }
);

/**
 * Response from a passkey signup challenge request.
 *
 * @category Passkeys
 */
export interface PasskeySignupChallengeResponse {
  /** The auth session ID. Send it back, with the credential, to exchange the passkey for tokens. */
  authSession: string;
  /** The options to pass to the WebAuthn API to create the passkey on the user's device. */
  authnParamsPublicKey: PasskeyCreationOptions;
  /**
   * Identifiers that require OTP verification before token issuance (e.g. `["email"]`,
   * `["email", "phone"]`). Absent when no verification is required.
   */
  verificationRequired?: Array<'email' | 'phone'>;
}

/**
 * Options for requesting a passkey login challenge.
 *
 * @category Passkeys
 */
export interface PasskeyLoginChallengeOptions {
  /** Database connection name (sent as `realm` to the API) */
  realm?: string;
  /** Organization ID or name (scopes tokens to the organization context) */
  organization?: string;
}

/**
 * Response from a passkey login challenge request.
 *
 * @category Passkeys
 */
export interface PasskeyLoginChallengeResponse {
  /** The auth session ID. Send it back, with the credential, to exchange the passkey for tokens. */
  authSession: string;
  /** The options to pass to the WebAuthn API to sign in with a passkey on the user's device. */
  authnParamsPublicKey: PasskeyRequestOptions;
}

/**
 * Options for exchanging a passkey credential response for tokens.
 *
 * @category Passkeys
 */
export interface GetTokenByPasskeyOptions {
  /** Auth session ID returned from a signup or login challenge */
  authSession: string;
  /** Serialized credential response from the platform WebAuthn API */
  credential: PasskeyCredentialResponse;
  /** Database connection name (sent as `realm` to the API) */
  realm?: string;
  /** Requested OAuth scopes (e.g. 'openid profile email') */
  scope?: string;
  /** Target API audience */
  audience?: string;
  /** Organization ID or name (scopes tokens to the organization context) */
  organization?: string;
  /**
   * OTP codes collected from the user for identifier verification. Only required
   * when the signup challenge response included `verificationRequired`. Omit entirely
   * when no verification is needed — do not send an empty object.
   */
  verification?: { email?: string; phone?: string };
}

// ---------------------------------------------------------------------------
// Internal API response types (match Auth0 API response shape)
// ---------------------------------------------------------------------------

/**
 * @internal
 */
export interface PasskeySignupChallengeApiResponse {
  auth_session: string;
  authn_params_public_key: {
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: Array<{ type: string; alg: number }>;
    authenticatorSelection?: {
      residentKey?: string;
      userVerification?: string;
    };
    timeout?: number;
  };
  verification_required?: Array<'email' | 'phone'>;
}

/**
 * @internal
 */
export interface PasskeyLoginChallengeApiResponse {
  auth_session: string;
  authn_params_public_key: {
    challenge: string;
    rpId: string;
    timeout?: number;
    userVerification?: string;
  };
}
