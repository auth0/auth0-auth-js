import type {
  EmbeddedCapability,
  EmbeddedIdentifyOptions,
  EmbeddedReason,
  EmbeddedVerifyOtpOptions,
  EmbeddedVerifyPasswordOptions,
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
 * Options for `embedded.challengeEmail()`: the `index` of the `action:challenge:email:v1` item the user picked.
 *
 * @category Embedded Authorization
 */
export interface EmbeddedChallengeInput {
  /** The `index` of the item the user picked. */
  index: number;
}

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
