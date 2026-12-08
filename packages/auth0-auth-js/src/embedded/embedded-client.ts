import { calculatePKCECodeChallenge, randomPKCECodeVerifier } from 'openid-client';
import type { ApiResponse, FullResponseOption, RequestOptions, TokenResponse } from '../types.js';
import { composeRequestFetch } from '../request-fetch.js';
import { getTelemetryConfig, type TelemetryConfig } from '../telemetry.js';
import {
  MissingCapturedResponseError,
  MissingClientAuthError,
  NotSupportedError,
  NotSupportedErrorCode,
  TokenByCodeError,
  toOAuth2Error,
} from '../errors.js';
import { attachHttpMetadata, filterSensitiveHeaders } from '../utils.js';
import { EmbeddedAuthorizeError } from './errors.js';
import type {
  EmbeddedAuthorizeOptions,
  EmbeddedChallengeOptions,
  EmbeddedChallengePhoneOptions,
  EmbeddedClientOptions,
  EmbeddedConfirmSignupOptions,
  EmbeddedConfirmTotpOptions,
  EmbeddedEnrollPhoneOptions,
  EmbeddedGetTokenOptions,
  EmbeddedIdentifyOptions,
  EmbeddedIdentifierType,
  EmbeddedNextStep,
  EmbeddedStartStep,
  EmbeddedStep,
  EmbeddedStepOptions,
  EmbeddedVerifyOtpOptions,
  EmbeddedVerifyPasskeyOptions,
  EmbeddedVerifyPasswordOptions,
  EmbeddedVerifyRecoveryCodeOptions,
} from './types.js';
import type { GrantRequestFn, PasskeyCredentialResponse } from '../passkey/types.js';
import { parseAuthorizationCode, parseErrorBody, parseInsufficientAuthorization, parseJson } from './utils.js';

/** Grant type for the token request that finishes an embedded flow. */
const EMBEDDED_GRANT_TYPE = 'authorization_code';

const IDENTIFY_ACTIONS: ReadonlyMap<EmbeddedIdentifierType, string> = new Map([
  ['email', 'action:identify:email:v1'],
  ['phone', 'action:identify:phone:v1'],
  ['username', 'action:identify:username:v1'],
]);

/**
 * Whether a thrown value is a caller-initiated cancellation (an aborted signal or a timeout),
 * which is not a network failure and must reach the caller unchanged.
 */
function isAbort(e: unknown): boolean {
  const name = typeof e === 'object' && e !== null ? (e as { name?: unknown }).name : undefined;
  return name === 'AbortError' || name === 'TimeoutError';
}

function isText(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/**
 * Builds the `authn_response` of a passkey login from the credential the browser returned. The server's
 * schema is closed, so only the fields it knows are sent. A credential that is not the JSON of a
 * `PublicKeyCredential` (for example the object itself, whose binary fields are `ArrayBuffer`s) is refused
 * before anything is sent. `authenticatorAttachment` and `userHandle` go only when they are text: a `null` or
 * an empty value is left out, because the schema would reject it, and `userHandle` is checked by Auth0.
 */
function toAuthnResponse(credential: PasskeyCredentialResponse): Record<string, unknown> {
  const response: Partial<PasskeyCredentialResponse['response']> | undefined = credential?.response;

  if (
    !isText(credential?.id) ||
    !isText(credential.rawId) ||
    !isText(credential.type) ||
    !isText(response?.clientDataJSON) ||
    !isText(response.authenticatorData) ||
    !isText(response.signature)
  ) {
    throw new TypeError(
      "verifyPasskey: 'credential' must be the JSON of the credential, the result of `credential.toJSON()`, with " +
        'base64url text for every binary field.'
    );
  }

  return {
    id: credential.id,
    rawId: credential.rawId,
    type: credential.type,
    ...(isText(credential.authenticatorAttachment) && { authenticatorAttachment: credential.authenticatorAttachment }),
    ...(credential.clientExtensionResults !== undefined && { clientExtensionResults: credential.clientExtensionResults }),
    response: {
      clientDataJSON: response.clientDataJSON,
      authenticatorData: response.authenticatorData,
      signature: response.signature,
      ...(isText(response.userHandle) && { userHandle: response.userHandle }),
    },
  };
}

/**
 * Builds the `passkey` of a signup from the credential the browser created. Like {@link toAuthnResponse}, it sends
 * only the fields of the server's closed schema and refuses a credential that is not the JSON of a
 * `PublicKeyCredential`. The optional fields of a registration (`transports`, `authenticatorData`,
 * `publicKeyAlgorithm`, `publicKey`) go only when they have the type the schema expects.
 */
function toPasskeyRegistration(credential: PasskeyCredentialResponse): Record<string, unknown> {
  const response:
    | (Partial<PasskeyCredentialResponse['response']> & {
        transports?: unknown;
        publicKeyAlgorithm?: unknown;
        publicKey?: unknown;
      })
    | undefined = credential?.response;

  if (
    !isText(credential?.id) ||
    !isText(credential.rawId) ||
    !isText(credential.type) ||
    !isText(response?.clientDataJSON) ||
    !isText(response.attestationObject)
  ) {
    throw new TypeError(
      "confirmSignup: 'passkey' must be the JSON of the credential, the result of `credential.toJSON()`, with " +
        'base64url text for every binary field.'
    );
  }

  return {
    id: credential.id,
    rawId: credential.rawId,
    type: credential.type,
    ...(isText(credential.authenticatorAttachment) && { authenticatorAttachment: credential.authenticatorAttachment }),
    ...(credential.clientExtensionResults !== undefined && { clientExtensionResults: credential.clientExtensionResults }),
    response: {
      clientDataJSON: response.clientDataJSON,
      attestationObject: response.attestationObject,
      ...(Array.isArray(response.transports) && { transports: response.transports.filter(isText) }),
      ...(isText(response.authenticatorData) && { authenticatorData: response.authenticatorData }),
      ...(Number.isInteger(response.publicKeyAlgorithm) && { publicKeyAlgorithm: response.publicKeyAlgorithm }),
      ...(isText(response.publicKey) && { publicKey: response.publicKey }),
    },
  };
}

const MACHINE_TOKEN = /^[A-Za-z][A-Za-z0-9_]{1,63}$/;

/**
 * A short machine token that says why a request failed (for example `ENOTFOUND`, `ECONNREFUSED`
 * or `ERR_INVALID_URL`), read from the error's `cause.code` or `code`. Never the message: it can
 * name the host or a proxy, and the request carries credentials. The error `name` is not used:
 * a failed `fetch` is always a `TypeError`, which says nothing.
 */
function describeFetchFailure(e: unknown): string | undefined {
  const pick = (value: unknown) => (typeof value === 'string' && MACHINE_TOKEN.test(value) ? value : undefined);
  const error = typeof e === 'object' && e !== null ? (e as { code?: unknown; cause?: unknown }) : {};
  const cause = typeof error.cause === 'object' && error.cause !== null ? (error.cause as { code?: unknown }) : {};
  return pick(cause.code) ?? pick(error.code);
}

function isParsableUrl(url: string): boolean {
  try {
    new URL(url);
    return true;
  } catch {
    return false;
  }
}

/**
 * Makes a string the server sent safe to put in an error message: control characters, which could
 * forge a log line, and bidirectional or line-separator characters are removed, and the length is
 * capped.
 */
function sanitizeForMessage(value: string): string {
  return value.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '').slice(0, 200);
}

/**
 * Sub-client for Embedded Authorize: sign users in with screens you build, while Auth0 decides
 * the steps.
 *
 * You start a flow with {@link EmbeddedClient.authorize}. Auth0 answers with the steps the user
 * can take (`next`). You render one, send the user's input with the matching method, and get the
 * next list, until Auth0 issues an authorization code. You exchange the code for tokens with
 * {@link EmbeddedClient.getTokenByCode}.
 *
 * This client is stateless: it keeps nothing between calls. You keep the latest `authSession`
 * (it changes with every step) and the `codeVerifier` (returned once, at the start) yourself, on
 * the server. Both are credentials.
 *
 * Needs a first-party, confidential application with Embedded Authorize turned on, and a tenant
 * where the feature is enabled.
 *
 * @example
 * ```typescript
 * const start = await authClient.embedded.authorize({
 *   connection: 'Username-Password-Authentication',
 *   capabilities: EMBEDDED_CAPABILITIES,
 *   scope: 'openid profile email',
 * });
 * const { codeVerifier } = start;
 *
 * // Render start.next, collect the input, then:
 * let step = await authClient.embedded.identify({
 *   authSession: start.authSession,
 *   identifier: 'user@example.com',
 *   type: 'email',
 * });
 * // ...more steps, each with the latest step.authSession, until:
 * if (step.status === 'code') {
 *   const tokens = await authClient.embedded.getTokenByCode({ code: step.code, codeVerifier });
 * }
 * ```
 *
 * @category Embedded Authorization
 */
export class EmbeddedClient {
  #url: string;
  #clientId: string;
  #clientSecret?: string;
  #useMtls: boolean;
  #hasClientAssertion: boolean;
  #customFetch: typeof fetch;
  #telemetryConfig: TelemetryConfig;
  #grantRequest: GrantRequestFn;

  /**
   * @internal
   */
  constructor(options: EmbeddedClientOptions) {
    this.#url = `${options.baseUrl ?? `https://${options.domain}`}/e/authorize`;
    this.#clientId = options.clientId;
    this.#clientSecret = options.clientSecret;
    this.#useMtls = options.useMtls ?? false;
    this.#hasClientAssertion = options.hasClientAssertion ?? false;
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

  /**
   * The client credential for the start request. Later steps carry none: the `auth_session` is
   * the credential.
   */
  #startClientAuth(): Record<string, string> {
    if (this.#useMtls) {
      return {};
    }
    if (this.#clientSecret) {
      return { client_secret: this.#clientSecret };
    }
    if (this.#hasClientAssertion) {
      throw new NotSupportedError(
        NotSupportedErrorCode.EMBEDDED_CLIENT_ASSERTION_NOT_SUPPORTED,
        'Starting an embedded authorization with a client assertion (private_key_jwt) is not supported. ' +
          'Configure a client secret or mTLS.'
      );
    }
    throw new MissingClientAuthError();
  }

  /**
   * Sends one request to `/e/authorize` and turns the answer into a step or a thrown error.
   */
  async #send(
    body: Record<string, unknown>,
    requestOptions?: RequestOptions,
    { isStart = false }: { isStart?: boolean } = {}
  ): Promise<EmbeddedStep> {
    let response: Response;
    let text: string;
    try {
      response = await this.#fetchFor(requestOptions)(this.#url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      text = await response.text();
    } catch (e) {
      // The caller cancelled (any abort reason, or a timeout): that is not a network failure.
      if (isAbort(e) || requestOptions?.signal?.aborted) throw e;
      // Only Node puts `ERR_INVALID_URL` on the error `fetch` throws for a URL it cannot parse. Deno
      // and others put nothing, so check the URL itself and the result is the same on every runtime.
      const failure = isParsableUrl(this.#url) ? describeFetchFailure(e) : 'ERR_INVALID_URL';
      throw new EmbeddedAuthorizeError(`The request to Auth0 failed${failure ? ` (${failure})` : ''}.`, {
        error: 'network_error',
        reason: failure,
        // An invalid URL is a configuration mistake, not something that retrying fixes.
        isRetryable: failure !== 'ERR_INVALID_URL',
      });
    }

    const json = parseJson(text);

    if (response.ok) {
      const code = parseAuthorizationCode(json);
      // A start cannot be answered with a code: nothing was authenticated yet.
      if (code && !isStart) {
        return { status: 'code', code };
      }
      throw this.#invalidResponse(response);
    }

    const parsed = parseErrorBody(json);

    if (response.status === 403 && parsed?.error === 'insufficient_authorization') {
      const step = parseInsufficientAuthorization(json);
      if (!step) {
        throw this.#invalidResponse(response);
      }
      return {
        status: 'next',
        authSession: step.authSession,
        next: step.next,
        ...(step.reason !== undefined && { reason: step.reason }),
        // A pre-user-registration Action that rejects the signup input keeps the flow open, and says why.
        ...(parsed.customErrorCode !== undefined && { customErrorCode: parsed.customErrorCode }),
        ...(parsed.customErrorMessage !== undefined && { customErrorMessage: parsed.customErrorMessage }),
      };
    }

    throw this.#toError(response, parsed);
  }

  #invalidResponse(response: Response): EmbeddedAuthorizeError {
    return new EmbeddedAuthorizeError('Auth0 returned a response this SDK could not read.', {
      error: 'invalid_response',
      statusCode: response.status,
      headers: filterSensitiveHeaders(response.headers),
      isRetryable: false,
    });
  }

  #toError(response: Response, parsed: ReturnType<typeof parseErrorBody>): EmbeddedAuthorizeError {
    const status = response.status;
    // Without a JSON `error`: a plain 404 means the feature is off for the tenant.
    const fallback = status === 404 ? 'feature_disabled' : status >= 500 ? 'server_error' : 'unknown_error';
    const error = parsed?.error ?? fallback;
    const reason = parsed?.errorDescription;

    const message =
      error === 'feature_disabled'
        ? 'Embedded Authorize is not enabled for this tenant.'
        : `Embedded authorization failed: ${sanitizeForMessage(error)}${reason ? ` (${sanitizeForMessage(reason)})` : ''}.`;

    // A 5xx and a tenant-wide rate limit (429 with another error, and a Retry-After) can clear up by
    // themselves. `too_many_requests` is attack protection blocking this user or IP: calling again
    // does not help, so it is not retryable. Mobile treats it as terminal as well.
    const isRetryable = status >= 500 || (status === 429 && error !== 'too_many_requests');

    return new EmbeddedAuthorizeError(message, {
      error,
      reason,
      statusCode: status,
      headers: filterSensitiveHeaders(response.headers),
      customErrorCode: parsed?.customErrorCode,
      customErrorMessage: parsed?.customErrorMessage,
      isRetryable,
    });
  }

  #step(
    authSession: string,
    action: string,
    fields: Record<string, unknown>,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedStep> {
    return this.#send({ client_id: this.#clientId, auth_session: authSession, action, ...fields }, requestOptions);
  }

  /**
   * Starts an embedded authorization flow.
   *
   * Creates the PKCE pair (always `S256`), sends the start request with the client credential and
   * returns the first step together with the `codeVerifier`. Keep the verifier with the
   * `authSession` and pass it to {@link EmbeddedClient.getTokenByCode} at the end.
   *
   * @param options - The connection, the actions your screens can render, and optional scope and audience
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @returns The first step. It is always a `next` step.
   * @throws {MissingClientAuthError} When the client has no client secret and does not use mTLS
   * @throws {NotSupportedError} When the client only has a client assertion signing key
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request (for example `unauthorized_client` when the
   * application is not enabled for Embedded Authorize, or `invalid_request` for an unavailable connection)
   *
   * @example
   * ```typescript
   * const step = await authClient.embedded.authorize({
   *   connection: 'Username-Password-Authentication',
   *   capabilities: EMBEDDED_CAPABILITIES,
   * });
   * ```
   */
  async authorize(options: EmbeddedAuthorizeOptions, requestOptions?: RequestOptions): Promise<EmbeddedStartStep> {
    // Fail on a client that can never finish before any PKCE work or network call.
    const clientAuth = this.#startClientAuth();

    const codeVerifier = randomPKCECodeVerifier();
    const codeChallenge = await calculatePKCECodeChallenge(codeVerifier);

    const step = await this.#send(
      {
        client_id: this.#clientId,
        ...clientAuth,
        connection: options.connection,
        capabilities: [...options.capabilities],
        ...(options.scope && { scope: options.scope }),
        ...(options.audience && { audience: options.audience }),
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
      },
      requestOptions,
      { isStart: true }
    );

    // `#send` refuses a code on the start, so the step is always a `next` step here.
    return { ...(step as EmbeddedNextStep), codeVerifier };
  }

  /**
   * Sends the email address, phone number or username the user typed.
   *
   * @param options - The latest `authSession`, the identifier and what kind it is
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {TypeError} When `type` is not `email`, `phone` or `username`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async identify(options: EmbeddedIdentifyOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    const action = IDENTIFY_ACTIONS.get(options.type);
    if (!action) {
      throw new TypeError("identify: 'type' must be 'email', 'phone' or 'username'.");
    }
    return this.#step(options.authSession, action, { [options.type]: options.identifier }, requestOptions);
  }

  /**
   * Asks Auth0 to send a one-time code to one of the user's email addresses.
   *
   * @param options - The latest `authSession` and the `index` of the `action:challenge:email:v1` item
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async challengeEmail(options: EmbeddedChallengeOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:challenge:email:v1', { index: options.index }, requestOptions);
  }

  /**
   * Asks Auth0 to send a one-time code to one of the user's phones, by text or by voice.
   *
   * @param options - The latest `authSession`, the `index` of the `action:challenge:phone:v1` item and how to
   * deliver the code
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async challengePhone(
    options: EmbeddedChallengePhoneOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedStep> {
    return this.#step(
      options.authSession,
      'action:challenge:phone:v1',
      { index: options.index, delivery_method: options.deliveryMethod },
      requestOptions
    );
  }

  /**
   * Asks Auth0 to send a push notification to one of the user's devices. Then poll
   * {@link EmbeddedClient.verifyOob} at the `pollInMs` the server gave.
   *
   * @param options - The latest `authSession` and the `index` of the `action:challenge:push:v1` item
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async challengePush(options: EmbeddedChallengeOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:challenge:push:v1', { index: options.index }, requestOptions);
  }

  /**
   * Sends the one-time code the user typed.
   *
   * A wrong code is not an error: the result is a `next` step with `reason` set to
   * `invalid_code` or `invalid_identifier_or_code`.
   *
   * It also finishes a phone enrollment (`type` `oob`). To finish a TOTP enrollment, use
   * {@link EmbeddedClient.confirmTotp}: `type: 'totp'` is only for an authenticator the user already has.
   * During an enrollment Auth0 rejects it with `invalid_request`, and the `authSession` may then count as used.
   *
   * @param options - The latest `authSession`, the digits, and `type` (`oob` by default, `totp` for an
   * authenticator app)
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async verifyOtp(options: EmbeddedVerifyOtpOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(
      options.authSession,
      'action:verify:otp:v1',
      { otp: options.otp, type: options.type ?? 'oob' },
      requestOptions
    );
  }

  /**
   * Sends the password the user typed.
   *
   * A wrong password is not an error: the result is a `next` step with `reason` set to
   * `invalid_identifier_or_password`.
   *
   * @param options - The latest `authSession` and the password
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async verifyPassword(
    options: EmbeddedVerifyPasswordOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:verify:password:v1', { password: options.password }, requestOptions);
  }

  /**
   * Sends the passkey assertion the browser made, to sign the user in with a passkey.
   *
   * Call it for an `action:verify:passkey:v1` item: pass its `authnParamsPublicKey` to
   * `navigator.credentials.get({ publicKey })` in the browser (decode `challenge`, and the `id` of each
   * `allowCredentials` entry, from base64url to bytes first; the guide `examples/embedded.md` shows both), and send
   * `credential.toJSON()` here. Auth0 offers the item only in the first step of a flow, and only on a custom
   * domain, so a flow can start with a passkey and no identifier.
   *
   * A passkey that cannot be verified is not an error: the result is a `next` step with
   * `reason: 'invalid_passkey'`. Its `next` list has only a new `action:verify:passkey:v1` item, with a fresh
   * `challenge`: use that one for the next try.
   *
   * @param options - The latest `authSession` and the credential from the browser
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {TypeError} When `credential` is not the JSON of a credential. Nothing is sent.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async verifyPasskey(options: EmbeddedVerifyPasskeyOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(
      options.authSession,
      'action:verify:passkey:v1',
      { authn_response: toAuthnResponse(options.credential) },
      requestOptions
    );
  }

  /**
   * Checks whether the user approved a push notification. Call it once per `pollInMs`: polling
   * sooner gets the reason `slow_down`. While the user has not answered, the result is a `next`
   * step with `reason: 'authorization_pending'`.
   *
   * It also finishes a push enrollment: poll it the same way until the user has scanned the `uri` of the
   * `action:verify:oob:v1` item with the app. If the enrollment expired, the result is a `next` step with
   * `reason: 'enrollment_expired'` and the enroll items again.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request (`access_denied` with reason
   * `authorization_rejected` when the user denied it, `challenge_expired` when it timed out; neither applies to a
   * push enrollment)
   */
  async verifyOob(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:verify:oob:v1', {}, requestOptions);
  }

  /**
   * Sends a recovery code the user typed, to pass a second factor.
   *
   * @param options - The latest `authSession` and the recovery code
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async verifyRecoveryCode(
    options: EmbeddedVerifyRecoveryCodeOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:verify:recovery-code:v1', { code: options.code }, requestOptions);
  }

  /**
   * Confirms the user saved the new recovery code: the one Auth0 issued after a recovery code was used, or the
   * one {@link EmbeddedClient.enrollRecoveryCode} created. Show `newCode` from the
   * `action:confirm:recovery-code:v1` item first.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async confirmRecoveryCode(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:confirm:recovery-code:v1', {}, requestOptions);
  }

  /**
   * Starts enrolling an authenticator app (TOTP) as the user's second factor. Offer it for an
   * `action:enroll:totp:v1` item.
   *
   * The next step is `action:confirm:totp:v1` with the `uri` to show as a QR code. Then send the code from the
   * app with {@link EmbeddedClient.confirmTotp}.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async enrollTotp(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:enroll:totp:v1', {}, requestOptions);
  }

  /**
   * Finishes a TOTP enrollment with the code the user typed from the authenticator app.
   *
   * A wrong code is not an error: the result is a `next` step with `reason: 'invalid_code'`, and the same
   * items. After too many wrong codes the flow ends with an `EmbeddedAuthorizeError` (`access_denied`, reason
   * `too_many_wrong_otp_attempts`).
   *
   * @param options - The latest `authSession` and the digits
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async confirmTotp(options: EmbeddedConfirmTotpOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:confirm:totp:v1', { otp: options.otp }, requestOptions);
  }

  /**
   * Starts enrolling a phone as the user's second factor: Auth0 sends a code to it, by text or by voice. Offer
   * it for an `action:enroll:phone:v1` item, and pick `deliveryMethod` from its `deliveryMethods`.
   *
   * The next step is `action:verify:otp:v1`: send the code with {@link EmbeddedClient.verifyOtp}. A number
   * Auth0 does not accept is not an error: the result is a `next` step with `reason: 'invalid_phone'` and the
   * enroll items again.
   *
   * @param options - The latest `authSession`, the phone number and how to deliver the code
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request, for example `invalid_request` for a
   * delivery method the item did not offer
   */
  async enrollPhone(options: EmbeddedEnrollPhoneOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(
      options.authSession,
      'action:enroll:phone:v1',
      { phone: options.phone, delivery_method: options.deliveryMethod },
      requestOptions
    );
  }

  /**
   * Starts enrolling the user's device for push notifications. Offer it for an `action:enroll:push:v1` item,
   * with the app to install (`appName`, `appleAppLink`, `googleAppLink`).
   *
   * The next step is `action:verify:oob:v1` with the `uri` to show as a QR code. The user scans it with the
   * app, and you poll {@link EmbeddedClient.verifyOob} until it is done.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async enrollPush(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:enroll:push:v1', {}, requestOptions);
  }

  /**
   * Creates the user's recovery code. When one is due, Auth0 offers `action:enroll:recovery-code:v1` alone after
   * the first enrollment, and it cannot be skipped.
   *
   * The next step is `action:confirm:recovery-code:v1` with `newCode`: show it once, and send
   * {@link EmbeddedClient.confirmRecoveryCode} when the user has saved it.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request
   */
  async enrollRecoveryCode(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:enroll:recovery-code:v1', {}, requestOptions);
  }

  /**
   * Starts a signup the user chose. Offer it when the first step's `next` contains
   * `action:signup:v1`.
   *
   * The next step asks for the identifiers the connection collects at signup (email, phone), so
   * send them with {@link EmbeddedClient.identify} and the code Auth0 sends to each with
   * {@link EmbeddedClient.verifyOtp}. Once an identifier is verified, `next` offers
   * `action:signup:confirm:v1`. Always follow the `next` list instead of this order.
   *
   * @param options - The latest `authSession`
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request, for example when the
   * connection does not allow signup
   */
  async signup(options: EmbeddedStepOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(options.authSession, 'action:signup:v1', {}, requestOptions);
  }

  /**
   * Finishes a signup. Send the password when the connection collects one. An empty password is
   * left out of the request, like no password. Send `customFields` when the tenant's
   * pre-user-registration Action reads them.
   *
   * When the `action:signup:confirm:v1` item has `authnParamsPublicKey`, the user can create a passkey
   * instead: pass the options to `navigator.credentials.create({ publicKey })` in the browser (decode
   * `challenge` and `user.id` from base64url to bytes first; the guide `examples/embedded.md` shows how),
   * and send `credential.toJSON()` as `passkey`. Send `password` or `passkey`, never both: Auth0 ends the
   * flow with `invalid_request` when it gets both. Send a passkey only when the current item has
   * `authnParamsPublicKey`: Auth0 ignores a passkey it did not offer, and creates the account without it.
   * A passkey Auth0 cannot register is not an error: the result is a `next` step with
   * `reason: 'passkey_registration_failed'` and the item again, so the user can try again with its options
   * or sign up without one. After any other reason, send the same passkey again: the item keeps its
   * challenge, so the user does not create a second passkey.
   *
   * Input the connection does not accept is not an error: the result is a `next` step with
   * `reason` set to `invalid_password`, `password_required`, `password_not_accepted`,
   * `password_leaked` or `custom_fields_max_size_exceeded`. When a pre-user-registration Action
   * rejects the input, `reason` is `validation_error` and the step carries the Action's
   * `customErrorCode` and `customErrorMessage`.
   *
   * @param options - The latest `authSession` and, when needed, the new password or passkey and custom fields
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @throws {TypeError} When `passkey` is not the JSON of a credential. Nothing is sent.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request, for example when a
   * pre-user-registration Action denies the signup
   */
  async confirmSignup(options: EmbeddedConfirmSignupOptions, requestOptions?: RequestOptions): Promise<EmbeddedStep> {
    return this.#step(
      options.authSession,
      'action:signup:confirm:v1',
      {
        ...(options.password ? { password: options.password } : {}),
        ...(options.passkey !== undefined && { passkey: toPasskeyRegistration(options.passkey) }),
        ...(options.customFields !== undefined && { custom_fields: options.customFields }),
      },
      requestOptions
    );
  }

  /**
   * Exchanges the authorization code from the final step for tokens. This is not
   * {@link AuthClient.getTokenByCode}, which finishes a redirect login.
   *
   * Sends `code` and `code_verifier` to the token endpoint with the client's normal
   * authentication. It sends no `redirect_uri`: there is no redirect in this flow. The code can be
   * used once and expires quickly, so call this right away. A failed exchange means the user must
   * start again.
   *
   * The ID token claims are validated like in the other token grants (issuer, audience, expiry).
   * There is no `nonce` check, because this flow sends none.
   *
   * @param options - The `code` and the `codeVerifier` returned when the flow started
   * @param requestOptions - Per-request `signal`, `headers` or `customFetch`
   * @returns The tokens
   * @throws {TokenByCodeError} When the exchange fails
   * @throws {MissingClientAuthError} When the client has no credentials
   *
   * @example
   * ```typescript
   * const tokens = await authClient.embedded.getTokenByCode({
   *   code: step.code,
   *   codeVerifier,
   * });
   * ```
   */
  async getTokenByCode(
    options: EmbeddedGetTokenOptions & { fullResponse: true },
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  async getTokenByCode(options: EmbeddedGetTokenOptions, requestOptions?: RequestOptions): Promise<TokenResponse>;
  async getTokenByCode(
    options: EmbeddedGetTokenOptions & FullResponseOption,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const params = new URLSearchParams({ code: options.code, code_verifier: options.codeVerifier });

    try {
      return await this.#grantRequest(EMBEDDED_GRANT_TYPE, params, requestOptions, options.fullResponse);
    } catch (e) {
      if (e instanceof MissingCapturedResponseError || e instanceof MissingClientAuthError) throw e;
      const apiError = toOAuth2Error(e);
      const err = new TokenByCodeError(
        apiError.error_description || 'Failed to exchange the authorization code for tokens.',
        apiError
      );
      attachHttpMetadata(err, e);
      throw err;
    }
  }
}
