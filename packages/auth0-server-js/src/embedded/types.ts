import type {
  EmbeddedCapability,
  EmbeddedChallengePhoneOptions,
  EmbeddedConfirmSignupOptions,
  EmbeddedConfirmTotpOptions,
  EmbeddedEnrollPhoneOptions,
  EmbeddedIdentifyOptions,
  EmbeddedReason,
  EmbeddedVerifyOtpOptions,
  EmbeddedVerifyPasskeyOptions,
  EmbeddedVerifyPasswordOptions,
  EmbeddedVerifyRecoveryCodeOptions,
  NextAction,
} from '@auth0/auth0-auth-js';

/**
 * Options for `embedded.authorize()`.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedAuthorizeOptions {
  /**
   * The name of the database connection to sign the user in to. It must be enabled for the application.
   */
  connection: string;
  /**
   * The actions your screens can show. Auth0 offers only these, so list every step your screens can
   * render. Defaults to the actions this version of the SDK has a method for.
   */
  capabilities?: readonly EmbeddedCapability[];
  /**
   * Space-delimited scopes to request. `openid` is always included. Defaults to the `scope` of the
   * client's `authorizationParams`, then to `openid profile email offline_access`.
   */
  scope?: string;
  /**
   * The API the access token is for. Defaults to the `audience` of the client's `authorizationParams`.
   */
  audience?: string;
}

/**
 * Options for `embedded.identify()`: what the user typed, and what it is. `type` must match an
 * `identify` action in the current `next` list.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedIdentifyInput = Omit<EmbeddedIdentifyOptions, 'authSession'>;

/**
 * Options for `embedded.verifyOtp()`: the code the user typed. `type` is `'oob'` (the default) for a code Auth0
 * sent by email, SMS or voice, and `'totp'` for a code from an authenticator app.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedVerifyOtpInput = Omit<EmbeddedVerifyOtpOptions, 'authSession'>;

/**
 * Options for `embedded.verifyPassword()`: the password the user typed.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedVerifyPasswordInput = Omit<EmbeddedVerifyPasswordOptions, 'authSession'>;

/**
 * Options for `embedded.verifyPasskey()`: what the browser returned from `navigator.credentials.get()`, as JSON
 * (`credential.toJSON()`).
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedVerifyPasskeyInput = Omit<EmbeddedVerifyPasskeyOptions, 'authSession'>;

/**
 * Options for `embedded.verifyRecoveryCode()`: the recovery code the user typed.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedVerifyRecoveryCodeInput = Omit<EmbeddedVerifyRecoveryCodeOptions, 'authSession'>;

/**
 * Options for `embedded.challengeEmail()` and `embedded.challengePush()`: the `index` of the
 * `action:challenge:email:v1` or `action:challenge:push:v1` item the user picked.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedChallengeInput {
  /** The `index` of the item the user picked. */
  index: number;
}

/**
 * Options for `embedded.challengePhone()`: the `index` of the `action:challenge:phone:v1` item the user picked, and
 * how to deliver the code. Pick `deliveryMethod` from the `deliveryMethods` of that item.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedChallengePhoneInput = Omit<EmbeddedChallengePhoneOptions, 'authSession'>;

/**
 * Options for `embedded.confirmSignup()`: the new password or passkey, when the connection collects one, and the
 * custom fields for the tenant's pre-user-registration Action. Send the password when the `action:signup:confirm:v1`
 * item has `passwordComplexity`, or after `reason: 'password_required'`. Send a passkey, instead of a password, when
 * the item has `authnParamsPublicKey`.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedConfirmSignupInput = Omit<EmbeddedConfirmSignupOptions, 'authSession'>;

/**
 * Options for `embedded.confirmTotp()`: the code the user typed from the authenticator app they are enrolling.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedConfirmTotpInput = Omit<EmbeddedConfirmTotpOptions, 'authSession'>;

/**
 * Options for `embedded.enrollPhone()`: the phone number the user typed, in international format with the country
 * code, and how to deliver the code. Pick `deliveryMethod` from the `deliveryMethods` of the
 * `action:enroll:phone:v1` item.
 *
 * @interface
 * @category Embedded Authorization
 */
export type EmbeddedEnrollPhoneInput = Omit<EmbeddedEnrollPhoneOptions, 'authSession'>;

/**
 * The login is not finished: show `next`.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedNext {
  status: 'next';
  /**
   * What the user can do now. Pick the screen by `action`, never by the position in the list.
   */
  next: NextAction[];
  /**
   * Set when the previous input was not enough, for example `invalid_code` after a wrong code. These
   * are not errors: show the screen again with a message.
   */
  reason?: EmbeddedReason;
  /**
   * The error code a pre-user-registration Action set when it rejected the signup input
   * (`reason: 'validation_error'`).
   */
  customErrorCode?: string;
  /**
   * The message that Action set, for the user. It is text the tenant wrote: show it as text.
   */
  customErrorMessage?: string;
}

/**
 * The login is finished and the session is written.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedAuthenticated {
  status: 'authenticated';
}

/**
 * The result of an `embedded.*` step: more input is needed, or the user is signed in.
 *
 * @category Embedded Authorization
 */
export type EmbeddedResult = EmbeddedNext | EmbeddedAuthenticated;
