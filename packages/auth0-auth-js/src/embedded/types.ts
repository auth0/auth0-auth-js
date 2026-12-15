import type { TelemetryConfig } from '../telemetry.js';
import type { GrantRequestFn, PasskeyCredentialResponse, PasskeyRequestOptions } from '../passkey/types.js';

/**
 * Every action this SDK can send to `POST /e/authorize`, as the wire name the server uses.
 *
 * Pass the actions your screens can render as `capabilities` to
 * {@link EmbeddedClient.authorize}. The server only offers actions that are in this list, so an
 * action your UI cannot show is never offered.
 *
 * Frozen, so it is safe to spread into your own list:
 * `[...EMBEDDED_CAPABILITIES]`.
 *
 * @category Embedded Authorization
 */
export const EMBEDDED_CAPABILITIES = Object.freeze([
  'action:identify:email:v1',
  'action:identify:phone:v1',
  'action:identify:username:v1',
  'action:challenge:email:v1',
  'action:challenge:phone:v1',
  'action:challenge:push:v1',
  'action:verify:otp:v1',
  'action:verify:password:v1',
  'action:verify:passkey:v1',
  'action:verify:oob:v1',
  'action:verify:recovery-code:v1',
  'action:confirm:recovery-code:v1',
  'action:signup:v1',
  'action:signup:confirm:v1',
] as const);

/**
 * One action the app declares it can render. See {@link EMBEDDED_CAPABILITIES}.
 *
 * @category Embedded Authorization
 */
export type EmbeddedCapability = (typeof EMBEDDED_CAPABILITIES)[number];

/**
 * How the user identifies themselves in an `identify` step.
 *
 * @category Embedded Authorization
 */
export type EmbeddedIdentifierType = 'email' | 'phone' | 'username';

/**
 * How a phone one-time code is delivered.
 *
 * @category Embedded Authorization
 */
export type EmbeddedDeliveryMethod = 'text' | 'voice';

/**
 * The retryable reasons the server sends with a `next` step, for example after a wrong code.
 *
 * The server adds values over time, so a plain `string` is part of the type. Treat any value you
 * do not recognise as a generic "try again". Never use a reason to tell an unknown user from a
 * wrong code: the server deliberately sends the same reason for both.
 *
 * @category Embedded Authorization
 */
export type EmbeddedReason =
  | 'invalid_identifier_or_code'
  | 'invalid_code'
  | 'authorization_pending'
  | 'slow_down'
  | 'invalid_identifier_or_password'
  | 'invalid_passkey'
  | 'passkey_registration_failed'
  | 'password_required'
  | 'password_not_accepted'
  | 'invalid_password'
  | 'invalid_phone'
  | 'too_many_requests'
  | 'unknown_error'
  | (string & {});

/**
 * The WebAuthn options of an `action:verify:passkey:v1` item. Decode `challenge` (and the `id` of each
 * `allowCredentials` entry) from base64url to bytes, then pass the options to
 * `navigator.credentials.get({ publicKey })`.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedPasskeyRequestOptions extends PasskeyRequestOptions {
  /** Which kind of authenticator the browser should prefer, for example `client-device` or `hybrid`. */
  hints?: string[];
  /** The credentials the user may use. Absent when any passkey for `rpId` may be used. */
  allowCredentials?: Record<string, unknown>[];
}

/**
 * An action the server offers the user as the next step. Pick the screen to render by `action`,
 * never by the position in the list.
 *
 * `action: 'unknown'` means the server offered something this SDK version does not model, or
 * offered a modeled action with a field this SDK could not read (a `rawAction` that is a known
 * action name means the second case). Fall back to a redirect login for it, and do not show it as
 * a step.
 *
 * New actions are added to this union over time. A `switch` that ends in a `never` check, as in
 * the examples, fails to compile after an upgrade that adds one: add the case or fall back.
 *
 * `identifier`, `name`, `newCode` and `rawAction` come from the server. Render them as text.
 *
 * @category Embedded Authorization
 */
export type NextAction =
  | {
      action:
        | 'action:identify:email:v1'
        | 'action:identify:phone:v1'
        | 'action:identify:username:v1'
        | 'action:verify:password:v1'
        | 'action:verify:recovery-code:v1';
    }
  | {
      action: 'action:challenge:email:v1';
      /** Which of the user's email authenticators to send the code to. Pass it back as `index`. */
      index: number;
      /** The masked email address, for display. */
      identifier: string;
    }
  | {
      action: 'action:challenge:phone:v1';
      /** Which of the user's phone authenticators to send the code to. Pass it back as `index`. */
      index: number;
      /** The masked phone number, for display. */
      identifier: string;
      /** The delivery methods the user can pick from. */
      deliveryMethods: EmbeddedDeliveryMethod[];
    }
  | {
      action: 'action:challenge:push:v1';
      /** Which of the user's push authenticators to notify. Pass it back as `index`. */
      index: number;
      /** The device name, for display. */
      name: string;
    }
  | {
      action: 'action:verify:passkey:v1';
      /**
       * The WebAuthn options for the browser. They are offered only in the first step of a flow, on a custom
       * domain, and again with a fresh `challenge` after `reason: 'invalid_passkey'`.
       */
      authnParamsPublicKey: EmbeddedPasskeyRequestOptions;
    }
  | {
      action: 'action:verify:otp:v1';
      /** Where the code was sent, or `totp` for an authenticator app. */
      channel: 'email' | 'sms' | 'voice' | 'totp';
      /** The masked address the code went to, when the server sends it. */
      identifier?: string;
    }
  | {
      action: 'action:verify:oob:v1';
      /** How long to wait between polls, in milliseconds. Polling sooner gets `slow_down`. */
      pollInMs: number;
    }
  | {
      action: 'action:confirm:recovery-code:v1';
      /**
       * The new recovery code. Show it to the user once: the user must save it before continuing.
       */
      newCode: string;
    }
  | {
      action: 'action:signup:v1';
      /** The identifiers the connection collects at signup. */
      identifiers: { type: 'email' | 'phone'; required: boolean }[];
      /** The credentials the connection collects at signup. */
      authenticationMethods?: { password?: { required: boolean } };
    }
  | {
      action: 'action:signup:confirm:v1';
      /** The password policy of the connection, when it collects a password. */
      passwordComplexity?: { minLength: number; characterTypes: string[] };
    }
  | {
      action: 'unknown';
      /** The `action` string the server sent. Empty when the server sent none. */
      rawAction: string;
    };

/**
 * A step that needs more input from the user. Render `next` and send the user's input with the
 * matching method, passing `authSession` back.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedNextStep {
  status: 'next';
  /**
   * The session token for the next call. It changes with every step: always send the latest one.
   * It is a credential: keep it server-side and never log it.
   */
  authSession: string;
  /** What the user can do now. */
  next: NextAction[];
  /** Why the previous input was not enough, for example `invalid_code`. Absent on the first step. */
  reason?: EmbeddedReason;
}

/**
 * The flow is finished and Auth0 issued an authorization code. Exchange it right away with
 * {@link EmbeddedClient.getTokenByCode}. The code can be used once.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedCodeStep {
  status: 'code';
  /** The authorization code. It is a credential: never log it. */
  code: string;
}

/**
 * The result of one step: more input is needed (`next`), or the flow is finished (`code`).
 *
 * @category Embedded Authorization
 */
export type EmbeddedStep = EmbeddedNextStep | EmbeddedCodeStep;

/**
 * The result of starting a flow. It is always a `next` step and carries the PKCE verifier.
 *
 * @category Embedded Authorization
 */
export type EmbeddedStartStep = EmbeddedNextStep & {
  /**
   * The PKCE code verifier for this flow. Keep it with the `authSession` and pass it to
   * {@link EmbeddedClient.getTokenByCode} at the end. It is a credential: keep it server-side
   * and never log it.
   */
  codeVerifier: string;
};

/**
 * Options to start an embedded authorization flow.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedAuthorizeOptions {
  /**
   * The name of the database connection to sign the user in to. It must be enabled for the
   * application.
   */
  connection: string;
  /**
   * The actions your screens can render. The server offers only these. Start from
   * {@link EMBEDDED_CAPABILITIES} and remove what you cannot show.
   */
  capabilities: readonly EmbeddedCapability[];
  /**
   * Space-delimited scopes to request. Include `openid` to get an ID token.
   */
  scope?: string;
  /**
   * The API the access token is for.
   */
  audience?: string;
}

/**
 * The input every step needs.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedStepOptions {
  /** The latest `authSession` from the previous step. */
  authSession: string;
}

/**
 * Options for {@link EmbeddedClient.identify}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedIdentifyOptions extends EmbeddedStepOptions {
  /** The email address, phone number or username the user typed. */
  identifier: string;
  /** What `identifier` is. It must match an `identify` action in the current `next` list. */
  type: EmbeddedIdentifierType;
}

/**
 * Options for {@link EmbeddedClient.challengeEmail} and {@link EmbeddedClient.challengePush}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedChallengeOptions extends EmbeddedStepOptions {
  /** The `index` of the `next` item the user picked. */
  index: number;
}

/**
 * Options for {@link EmbeddedClient.challengePhone}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedChallengePhoneOptions extends EmbeddedChallengeOptions {
  /** How to deliver the code. Pick from the `deliveryMethods` of the `next` item. */
  deliveryMethod: EmbeddedDeliveryMethod;
}

/**
 * Options for {@link EmbeddedClient.verifyOtp}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedVerifyOtpOptions extends EmbeddedStepOptions {
  /** The digits the user typed. */
  otp: string;
  /**
   * `oob` for a code Auth0 sent by email, SMS or voice (the default). `totp` for a code from an
   * authenticator app.
   */
  type?: 'oob' | 'totp';
}

/**
 * Options for {@link EmbeddedClient.verifyPassword}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedVerifyPasswordOptions extends EmbeddedStepOptions {
  /** The password the user typed. It is a credential: never log it. */
  password: string;
}

/**
 * Options for {@link EmbeddedClient.verifyRecoveryCode}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedVerifyRecoveryCodeOptions extends EmbeddedStepOptions {
  /** The recovery code the user typed. It is a credential: never log it. */
  code: string;
}

/**
 * Options for {@link EmbeddedClient.verifyPasskey}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedVerifyPasskeyOptions extends EmbeddedStepOptions {
  /**
   * What the browser returned from `navigator.credentials.get()`, as JSON: the result of
   * `credential.toJSON()`, with every binary field as base64url text.
   */
  credential: PasskeyCredentialResponse;
}

/**
 * Options for {@link EmbeddedClient.confirmSignup}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedConfirmSignupOptions extends EmbeddedStepOptions {
  /**
   * The new password, when the `signup:confirm` item has `passwordComplexity` or the previous
   * reason was `password_required`. It is a credential: never log it.
   */
  password?: string;
}

/**
 * Options for {@link EmbeddedClient.getTokenByCode}.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedGetTokenOptions {
  /** The `code` from the final step. */
  code: string;
  /** The `codeVerifier` returned when the flow started. */
  codeVerifier: string;
}

/**
 * Configuration options for the Embedded Authorize client.
 */
export interface EmbeddedClientOptions {
  /**
   * The Auth0 domain.
   * @example 'example.auth0.com' (without https://)
   */
  domain: string;
  /**
   * The client ID of the application.
   */
  clientId: string;
  /**
   * Client secret. Sent in the body of the start request. Ignored when
   * {@link EmbeddedClientOptions.useMtls} is set.
   */
  clientSecret?: string;
  /**
   * Whether the client authenticates with mTLS. When set, no credential is sent in the body, and your
   * `customFetch` has to present the certificate. Whether `/e/authorize` accepts mTLS on your domain is not
   * verified: prefer `clientSecret`.
   */
  useMtls?: boolean;
  /**
   * Whether the client holds a `clientAssertionSigningKey`. Used only to give a precise error:
   * this SDK does not send a client assertion when it starts a flow yet.
   */
  hasClientAssertion?: boolean;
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
   * Performs the token-endpoint grant for the code exchange. Provided by `AuthClient`.
   */
  grantRequest: GrantRequestFn;
}
