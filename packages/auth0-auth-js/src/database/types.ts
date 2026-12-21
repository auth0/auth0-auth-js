import type { TelemetryConfig } from '../telemetry.js';

/**
 * Options for creating a {@link DatabaseClient}.
 *
 * @category Configuration
 */
export interface DatabaseClientOptions {
  /** The Auth0 domain, for example `example.us.auth0.com`. */
  domain: string;
  /**
   * Base URL of the authorization server (scheme, host and port). Set by `AuthClient`; defaults to
   * `https://${domain}`.
   * @internal
   */
  baseUrl?: string;
  /** The client ID of the application. */
  clientId: string;
  customFetch?: typeof fetch;
  /**
   * @internal
   * Telemetry config used to re-wrap a per-request `customFetch` so the
   * `Auth0-Client` header is preserved. Provided by `AuthClient`.
   */
  telemetryConfig?: TelemetryConfig;
}

/**
 * Options for signing up a user on a database connection.
 *
 * @category Database
 */
export interface SignUpOptions {
  /** The email address of the new user. */
  email: string;
  /** The password of the new user. */
  password: string;
  /** The name of the database connection to create the user on. */
  connection: string;
  /** The client ID of the application. Defaults to the client ID of the client. */
  clientId?: string;
  /** The username of the new user, for connections that require one. */
  username?: string;
  /** The given (first) name of the new user. */
  givenName?: string;
  /** The family (last) name of the new user. */
  familyName?: string;
  /** The full name of the new user. */
  name?: string;
  /** The nickname of the new user. */
  nickname?: string;
  /** The URL of the profile picture of the new user. */
  picture?: string;
  // TODO(DEFER): phone_number — gated on `fuji_connection_attribute_configuration`
  // feature flag + connection attribute config (Flexible Identifiers). Not part of
  // the classic /dbconnections/signup contract; add when the gated path is GA.
  /**
   * Additional user metadata. Server constraints: values must be strings,
   * max 10 fields, field names ≤ 100 chars, values ≤ 500 chars, no dotted keys.
   */
  userMetadata?: Record<string, string>;
}

/**
 * Options for sending a password-reset email to a user of a database connection.
 *
 * @category Database
 */
export interface ChangePasswordOptions {
  /** User's email. Provide `email` or `username`; at least one is required. Ignored server-side when both are sent. */
  email?: string;
  /** User's username, for username-only database connections. Provide `email` or `username`; at least one is required. */
  username?: string;
  /** The name of the database connection the user belongs to. */
  connection: string;
  /** The client ID of the application. Defaults to the client ID of the client. */
  clientId?: string;
  /** The organization to associate with the request. It is sent to Auth0 as is. */
  organization?: string;
}

/**
 * The user created by a sign-up.
 *
 * @category Database
 */
export interface SignUpResult {
  /** Normalized user identifier (from `id`, `_id`, or `user_id`). May be undefined when the server response omits an identifier. */
  id?: string;
  /** The email address of the new user. An empty string when the sign-up response omits it, so check for it before use. */
  email: string;
  /** Whether the email address has been verified. New users start unverified. */
  emailVerified: boolean;
  /** The username of the new user, if one was set. */
  username?: string;
  /** The given (first) name of the new user, if one was set. */
  givenName?: string;
  /** The family (last) name of the new user, if one was set. */
  familyName?: string;
  /** The full name of the new user, if one was set. */
  name?: string;
  /** The nickname of the new user, if one was set. */
  nickname?: string;
  /** The URL of the profile picture of the new user, if one was set. */
  picture?: string;
  /** The user metadata of the new user, if any was set. */
  userMetadata?: Record<string, unknown>;
}
