import {
  AccessTokenForConnectionOptions,
  BuildSessionTransferRedirectOptions,
  ApiResponse,
  ConnectionTokenSet,
  CustomTokenExchangeOptions,
  DomainResolver,
  FullResponseOption,
  LoginBackchannelOptions,
  LoginBackchannelResult,
  LoginWithCustomTokenExchangeOptions,
  LoginWithCustomTokenExchangeResult,
  CompleteInteractiveLoginOptions,
  CompleteLoginOptions,
  CompletePasswordlessOptions,
  CompletePasswordlessResult,
  GetAccessTokenHooks,
  GetAccessTokenOptions,
  LogoutOptions,
  RevokeRefreshTokenOptions,
  RequestSessionTransferTokenOptions,
  SessionTransferActor,
  SessionTransferTokenResult,
  ServerClientOptions,
  SessionData,
  StartEnterpriseLoginOptions,
  StartInteractiveLoginOptions,
  StartLinkUserOptions,
  StartPasswordlessOptions,
  StartUnlinkUserOptions,
  StateData,
  StateStore,
  TokenSet,
  TransactionData,
  TransactionStore,
  UserClaims,
} from './types.js';
import {
  BackchannelLogoutError,
  InvalidConfigurationError,
  MissingRequiredArgumentError,
  MissingSessionError,
  MissingTransactionError,
  SessionExpiredError,
  TokenExchangeErrorCode,
} from './errors.js';
import {
  updateStateData,
  getRefreshTokenAudience,
  updateStateDataForConnectionTokenSet,
  matchesConnectionTokenSet,
  isSessionExpiryReached,
  applySessionExpiryAtLogin,
  checkSessionExpiryAtLogin,
  createUpdatedTokenSet,
  findTokenSetIndex,
  runBeforeSessionSaved,
} from './state/utils.js';
import {
  TokenForConnectionError,
  AuthClient,
  AuthorizationDetails,
  isFederatedDomain,
  isValidHttpTimeout,
  MissingCapturedResponseError,
  OrganizationValidationError,
  PasswordlessStartError,
  PasswordlessVerifyError,
  TokenByRefreshTokenError,
  TokenByRefreshTokenOptions,
  TokenExchangeError,
  TokenResponse,
} from '@auth0/auth0-auth-js';
import type { BuildLogoutUrlOptions, RequestOptions } from '@auth0/auth0-auth-js';
import {
  digestAnonymousSessionToken,
  ensureOpenIdScope,
  isGeneratedState,
  mergeScopes,
  audienceLabel,
  DEFAULT_AUDIENCE_LABEL,
  normalizeAudience,
  normalizeDomain,
  normalizeNullParams,
  resolveAudience,
  resolveAudienceOption,
} from './utils.js';
import { decodeJwt } from 'jose';
import type {
  AuthClientOptions,
  GetUserInfoOptions,
  UserInfoResponse,
  ChallengeWithEmailOptions,
  ChallengeWithPhoneNumberOptions,
  PasswordlessChallenge,
  TokenByPasswordlessDbConnectionOptions,
} from '@auth0/auth0-auth-js';
import { getTelemetryConfig } from './telemetry.js';
import { ServerMfaClient } from './mfa/server-mfa-client.js';
import { ServerPasskeyClient } from './passkey/server-passkey-client.js';
import { isPasskeyTransactionData } from './passkey/passkey-transaction.js';
import { TransactionSlot } from './store/transaction-slot.js';
import type { StoreIdentifier } from './store/transaction-slot.js';
import { ServerDatabaseClient } from './database/server-database-client.js';
import { NullStateStore, applyEnterpriseConnectRestrictions } from './enterprise-connect.js';
import { ServerAnonymousClient } from './anonymous/server-anonymous-client.js';
import { completeAgentLogin } from './poppy/agent-login.js';
import { holdsPoppySession } from './poppy/claims.js';
import { POPPY_GUEST_IDENTIFIER } from './poppy/constants.js';
import { assertGuestIdentifierFree, resolvePoppyOptions } from './poppy/options.js';
import type { ResolvedPoppyOptions } from './poppy/options.js';
import { ServerPoppyClient } from './poppy/server-poppy-client.js';
import type { PoppyAgentContext } from './poppy/types.js';

// The `max_age` to enforce at the callback: a non-negative whole number, or a string of digits (surrounding
// whitespace allowed). Anything else (blank, fractional, negative, hex, exponent, unsafe integer) is not a usable
// `max_age`, so nothing is enforced for it; it is still sent as given.
const parseMaxAge = (value: unknown): number | undefined => {
  const parsed = typeof value === 'string' && /^\s*\d+\s*$/.test(value) ? Number(value) : value;
  return typeof parsed === 'number' && Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
};

// The `domain` to give the AuthClient for a normalized domain: the bare host as before, or an https issuer URL
// when there is a path.
const toAuthClientDomain = (domain: string) => (domain.includes('/') ? `https://${domain}` : domain);

// The host of a normalized domain, for the lookups that only exist at the root of an Auth0 host.
const hostOf = (domain: string) => domain.split('/')[0]!;

const decodeIssuer = (token: string) => {
  try {
    const { iss } = decodeJwt(token);
    return typeof iss === 'string' ? iss : undefined;
  } catch {
    return undefined;
  }
};

// RFC 8693 token-type URI for an ID token, used as the actor token type default.
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
const SUBJECT_TYPE_ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const SESSION_TRANSFER_TOKEN_TYPE = 'urn:auth0:params:oauth:token-type:session_transfer_token';

// How long a login or magic-link transaction can be completed, in seconds. Same as the transaction cookie lifetime.
const TRANSACTION_LIFETIME = 60 * 60;

// A small skew so an ID token about to expire is treated as expired and refreshed, rather than
// being sent as an actor token and rejected by the server on its `exp` check.
const ID_TOKEN_EXPIRY_SKEW_SECONDS = 30;

// Builds the client-side `actor_unavailable` failure for the Session Transfer Token flow. Reuses
// the core `TokenExchangeError` (the same error the exchange surfaces) and stamps the STT-specific
// code, so callers get a consistent error surface without a bespoke error class.
const actorUnavailableError = (message: string, cause?: TokenExchangeError['cause']): TokenExchangeError => {
  const error = new TokenExchangeError(message, cause);
  error.code = TokenExchangeErrorCode.ACTOR_UNAVAILABLE;
  return error;
};

// Returns true when the JWT is expired (or unparseable / missing `exp`). Used to decide whether the
// agent session's ID token can be sent as the actor token or must be refreshed first.
const isTokenExpired = (token: string): boolean => {
  try {
    const { exp } = decodeJwt(token);
    if (typeof exp !== 'number') {
      return true;
    }
    return exp <= Date.now() / 1000 + ID_TOKEN_EXPIRY_SKEW_SECONDS;
  } catch {
    return true;
  }
};

// The hint that `logout()` is asked to send. No hint is the default, as is `'none'` and a value that is not a known
// hint, which a JavaScript caller can pass: the confirmation prompt then stays, instead of being skipped by accident.
const hintToSend = (hint: LogoutOptions['hint']): 'id_token_hint' | 'logout_hint' | undefined =>
  hint === 'id_token_hint' || hint === 'logout_hint' ? hint : undefined;

// Reads the claims that decide which logout hint to send from the ID token stored in the session. The token is not
// verified: it only picks the hint, and Auth0 verifies the hint it receives.
const readLogoutHintClaims = (idToken: string): { sid?: string; aud?: string | string[] } => {
  try {
    const { sid, aud } = decodeJwt(idToken);
    return { sid: typeof sid === 'string' && sid ? sid : undefined, aud };
  } catch {
    return {};
  }
};

// Chooses the hint that lets Auth0 skip the confirmation prompt. The ID token is sent when it was issued to this
// application, with or without a `sid`: logins through a grant, such as a passkey or passwordless login, give an ID
// token without one, and Auth0 accepts it, skips the prompt and ends the session of its own cookie. Auth0 refuses an
// ID token issued to another application, so the `sid` of the session is sent as `logout_hint` instead, when it is
// known. One hint at most: Auth0 refuses two that do not match.
const selectLogoutHint = (
  hint: 'id_token_hint' | 'logout_hint',
  stateData: StateData | undefined,
  clientId: string
): Pick<BuildLogoutUrlOptions, 'idTokenHint' | 'logoutHint'> => {
  if (!stateData) {
    return {};
  }

  const idToken = typeof stateData.idToken === 'string' && stateData.idToken ? stateData.idToken : undefined;
  const claims = idToken ? readLogoutHintClaims(idToken) : {};
  const sendIdToken = hint === 'id_token_hint' && idToken !== undefined && claims.aud === clientId;

  if (sendIdToken) {
    return { idTokenHint: idToken };
  }

  // The `sid` of the latest ID token wins over `internal.sid`, which can be older.
  const storedSid = stateData.internal?.sid;
  const sessionId = claims.sid ?? (typeof storedSid === 'string' && storedSid ? storedSid : undefined);

  return sessionId ? { logoutHint: sessionId } : {};
};

/** @category Getting Started */
export class ServerClient<TStoreOptions = unknown> {
  readonly #options: ServerClientOptions<TStoreOptions>;
  readonly #transactionStore: TransactionStore<TStoreOptions>;
  readonly #transactionStoreIdentifier: string;
  readonly #tokenRefreshBuffer: number;
  readonly #enableParallelTransactions: boolean;
  readonly #stateStore: StateStore<TStoreOptions>;
  readonly #stateStoreIdentifier: string;
  readonly #anonymousSessionIdentifier: string;
  readonly #passkeyTransactionIdentifier: string;
  readonly #enterpriseConnect: boolean;
  readonly #authClientOptions: Omit<AuthClientOptions, 'domain'>;
  readonly #staticDomain?: string;
  readonly #keepDomainPath: boolean;
  readonly #authClient?: AuthClient;
  readonly #mfaClient: ServerMfaClient<TStoreOptions>;
  readonly #passkeyClient: ServerPasskeyClient<TStoreOptions>;
  readonly #databaseClient: ServerDatabaseClient<TStoreOptions>;
  readonly #anonymousClient?: ServerAnonymousClient<TStoreOptions>;
  readonly #poppyOptions?: ResolvedPoppyOptions<TStoreOptions>;
  readonly #poppyClient?: ServerPoppyClient<TStoreOptions>;

  /**
   * The underlying `authClient` instance that can be used to interact with the Auth0 Authentication API.
   * Generally, you should prefer to use the higher-level methods exposed on the `ServerClient` instance.
   *
   * This property can only be used when `domain` is configured as a static string.
   * In resolver mode (`domain` as a function), the SDK resolves the domain per request,
   * so use {@link ServerClient#getAuthClient} or the `ServerClient` methods instead.
   *
   * Important: the methods exposed on the `authClient` instance do not handle any session or state management.
   *
   * @category Getting Started
   */
  public get authClient(): AuthClient {
    if (!this.#authClient) {
      throw new InvalidConfigurationError('authClient is only available when using a static domain configuration.');
    }
    return this.#authClient;
  }

  /**
   * Returns the `authClient` for the domain of the current request, in both static and resolver mode, and also
   * with `enterpriseConnect`.
   *
   * In static mode this is the same instance as {@link ServerClient#authClient}. In resolver mode the
   * domain is resolved from `storeOptions` on each call, which is why the `authClient` getter cannot
   * provide it there.
   *
   * Important: like `authClient`, the returned client does not handle any session or state management.
   *
   * @param storeOptions Optional options passed to the domain resolver.
   * @throws {InvalidConfigurationError} When the domain resolver returns no domain.
   *
   * @category Getting Started
   */
  public async getAuthClient(storeOptions?: TStoreOptions): Promise<AuthClient> {
    const domain = await this.#resolveDomain(storeOptions);
    return this.#getAuthClient(domain);
  }

  /**
   * The MFA client for managing multi-factor authentication operations.
   *
   * Provides methods to list, enroll, and challenge MFA authenticators,
   * as well as verify MFA challenges to complete authentication.
   *
   * The `verify` method integrates with the session state store, persisting tokens
   * and user data after successful MFA verification.
   *
   * Like `passkey` and `database`, this property resolves the domain per call, so it
   * is available in both static and resolver (multi-tenant) domain modes. In resolver
   * mode, pass the same `storeOptions` to the MFA methods so each request resolves the
   * intended tenant.
   *
   * @category MFA
   */
  public get mfa(): ServerMfaClient<TStoreOptions> {
    return this.#mfaClient;
  }

  /**
   * The passkey client for signing up and logging in users with WebAuthn credentials.
   *
   * Provides `startSignup()` and `startLogin()` to request signup/login challenges while keeping
   * the `authSession` in the transaction store, and `complete()` to exchange the resulting
   * credential for tokens and persist the session. These are the recommended methods. The
   * lower-level `register()`, `challenge()` and `getToken()` do the same without keeping the flow,
   * leaving the `authSession` to the application; use them only when the application keeps the
   * flow itself.
   *
   * Like `mfa` and `database`, this property is available in both static and resolver (multi-tenant)
   * domain modes. `complete()` uses the tenant that started the flow. With `register()`/`challenge()`,
   * the `storeOptions` passed to `getToken()` must make the domain resolver return the tenant that
   * issued the `authSession`.
   *
   * @category Passkeys
   */
  public get passkey(): ServerPasskeyClient<TStoreOptions> {
    return this.#passkeyClient;
  }

  /**
   * The database client for self-service sign-up and password-change requests
   * against an Auth0 database connection.
   *
   * Provides `signUp()` to register a user and `changePassword()` to request a
   * password-reset email. Both are pure passthrough operations to the Auth0
   * Authentication API — they never read or write the session/state store.
   *
   * Like `passkey`, this property is available in both static and resolver
   * (multi-tenant) domain modes. In resolver mode, pass `storeOptions` so the
   * request resolves the intended tenant.
   *
   * @category Database
   */
  public get database(): ServerDatabaseClient<TStoreOptions> {
    return this.#databaseClient;
  }

  /**
   * The anonymous session client, for giving a visitor who has not logged in a stable
   * identity and an access token for your API.
   *
   * Provides `createSession()` to establish the anonymous identity, `getAccessToken()` to
   * obtain and renew anonymous access tokens, `getSession()` to check whether a visitor
   * already has one, and `logout()` to discard it.
   *
   * Requires `anonymousStore` on the `ServerClient`, and a tenant and client configured for
   * anonymous sessions. Anonymous sessions are kept in that store, never in the state
   * store, so `getSession()` and `getUser()` still report no user while one is active.
   *
   * The anonymous session ends when the visitor logs in: every login method clears it once
   * the user session is written, unless you set `clearAnonymousSessionOnLogin: false`.
   * {@link ServerClient.logout} clears it too.
   *
   * For `/authorize` flows, `startInteractiveLogin()` links the anonymous session to
   * the user automatically via a Session Transfer Ticket — no extra configuration needed.
   * For logins that bypass `/authorize` (passkey, passwordless, backchannel, custom token
   * exchange), the anonymous session is not linked. Read `anonymous.getSession()` before
   * the login to get the anonymous `sub` for a manual merge, or set
   * `clearAnonymousSessionOnLogin: false` and clear it yourself afterwards.
   *
   * Like `passkey` and `database`, this works in both static and resolver (multi-tenant)
   * domain modes.
   *
   * @throws {InvalidConfigurationError} When no `anonymousStore` is configured.
   *
   * @category Anonymous Sessions
   */
  public get anonymous(): ServerAnonymousClient<TStoreOptions> {
    if (!this.#anonymousClient) {
      throw new InvalidConfigurationError(
        'anonymous is only available when an `anonymousStore` is configured on the ServerClient.'
      );
    }
    return this.#anonymousClient;
  }

  /**
   * The Poppy client, for Poppy (Personal Agent Protocol) in the web flow.
   *
   * Requires the `poppy` option on the `ServerClient`. Poppy has one issuer, so the `domain` must be a static
   * string. The option cannot be combined with `enterpriseConnect`: the `ServerClient` throws
   * `InvalidConfigurationError` when it is. In Enterprise Connect mode this property is not available.
   *
   * @throws {InvalidConfigurationError} When no `poppy` option is configured.
   *
   * @beta
   * @category Poppy
   */
  public get poppy(): ServerPoppyClient<TStoreOptions> {
    if (!this.#poppyClient) {
      throw new InvalidConfigurationError(
        'poppy is only available when the `poppy` option is configured on the ServerClient.'
      );
    }
    return this.#poppyClient;
  }

  /** @category Getting Started */
  constructor(options: ServerClientOptions<TStoreOptions>) {
    this.#options = options;
    this.#enterpriseConnect = !!options.enterpriseConnect;
    this.#stateStoreIdentifier = this.#options.stateIdentifier || '__a0_session';
    this.#transactionStoreIdentifier = this.#options.transactionIdentifier || '__a0_tx';
    this.#keepDomainPath = !!this.#options.keepDomainPath;
    this.#enableParallelTransactions = !!this.#options.enableParallelTransactions;
    this.#anonymousSessionIdentifier = this.#options.anonymousSessionIdentifier || '__a0_anon';
<<<<<<< origin/beta
    this.#passkeyTransactionIdentifier = this.#options.passkeyTransactionIdentifier || '__a0_passkey_tx';
=======

    // Only an omitted buffer defaults to 0: an explicit `null` (from JavaScript) is not a number and is rejected.
    const tokenRefreshBuffer = this.#options.tokenRefreshBuffer === undefined ? 0 : this.#options.tokenRefreshBuffer;
    if (typeof tokenRefreshBuffer !== 'number' || !Number.isFinite(tokenRefreshBuffer) || tokenRefreshBuffer < 0) {
      throw new InvalidConfigurationError('tokenRefreshBuffer must be a finite number >= 0');
    }
    this.#tokenRefreshBuffer = tokenRefreshBuffer;
>>>>>>> origin/main
    this.#transactionStore = options.transactionStore;

    if (!this.#enterpriseConnect && !this.#options.stateStore) {
      throw new MissingRequiredArgumentError('stateStore');
    }

    this.#stateStore = this.#enterpriseConnect
      ? new NullStateStore<TStoreOptions>()
      : this.#options.stateStore!;

    if (!this.#options.transactionStore) {
      throw new MissingRequiredArgumentError('transactionStore');
    }

    if (this.#enterpriseConnect) {
      const scope = this.#options.authorizationParams?.scope ?? '';
      if (scope.includes('offline_access')) {
        console.warn(
          '[Auth0] Enterprise Connect: "offline_access" in scope has no effect. ' +
            'B2B Integration clients are not issued refresh tokens.'
        );
      }

      if (this.#options.organization || this.#options.authorizationParams?.organization) {
        console.warn(
          '[Auth0] Enterprise Connect: static "organization" is set. ' +
            'The organization is resolved per login by HRD from the login_hint email domain. ' +
            'A static value routes all enterprise users to the same organization.'
        );
      }

      applyEnterpriseConnectRestrictions(this);
    }

    if (typeof this.#options.domain !== 'string' && typeof this.#options.domain !== 'function') {
      throw new InvalidConfigurationError('domain must be a string or resolver function');
    }

    // Checked here because in resolver mode the AuthClient, which also checks it, is only created on first use.
    if (this.#options.httpTimeout !== undefined && !isValidHttpTimeout(this.#options.httpTimeout)) {
      throw new InvalidConfigurationError('httpTimeout must be a positive integer (milliseconds)');
    }
    // The same rules as the AuthClient's, checked here for the same reason.
    if (this.#options.clockSkew !== undefined && !Number.isFinite(this.#options.clockSkew)) {
      throw new InvalidConfigurationError('clockSkew must be a finite number of seconds.');
    }
    if (
      this.#options.clockTolerance !== undefined &&
      !(Number.isFinite(this.#options.clockTolerance) && this.#options.clockTolerance >= 0)
    ) {
      throw new InvalidConfigurationError('clockTolerance must be a finite, non-negative number of seconds.');
    }

    this.#authClientOptions = {
      clientId: this.#options.clientId,
      clientSecret: this.#options.clientSecret,
      clientAssertionSigningKey: this.#options.clientAssertionSigningKey,
      clientAssertionSigningAlg: this.#options.clientAssertionSigningAlg,
      authorizationParams: this.#options.authorizationParams,
      discoveryCache: this.#options.discoveryCache,
      customFetch: this.#options.customFetch,
      httpTimeout: this.#options.httpTimeout,
      clockSkew: this.#options.clockSkew,
      clockTolerance: this.#options.clockTolerance,
      useMtls: this.#options.useMtls,
    };

    if (typeof this.#options.domain === 'string') {
      const domain = normalizeDomain(this.#options.domain, this.#keepDomainPath);
      this.#staticDomain = domain;
      // `http` is used only when asked for, with `allowInsecureRequests`; otherwise an `http` URL keeps
      // resolving to `https`, as before.
      const useHttp = !!this.#options.allowInsecureRequests && /^http:\/\//i.test(this.#options.domain.trim());
      this.#authClient = new AuthClient({
        domain: useHttp ? `http://${domain}` : toAuthClientDomain(domain),
        ...this.#authClientOptions,
        allowInsecureRequests: this.#options.allowInsecureRequests,
        telemetry: getTelemetryConfig(this.#options.telemetry),
      });
<<<<<<< origin/beta

      this.#mfaClient = new ServerMfaClient({
        authClient: this.#authClient,
        domain,
        stateStore: this.#stateStore,
        stateStoreIdentifier: this.#stateStoreIdentifier,
        defaultAudience: this.#options.authorizationParams?.audience ?? 'default',
        onUserSessionEstablished: (storeOptions) => this.#clearAnonymousSessionAfterLogin(storeOptions),
        existingForLogin: (stored) => this.#existingForLogin(stored),
        completePoppyLogin: (response, input, storeOptions) =>
          this.#completePoppyLogin(response, { ...input, callback: false }, storeOptions),
      });
    }

    // Poppy has one issuer, so its options are checked against the one static domain. The check runs here, so a wrong
    // config stops the app when it starts, not on a visitor's login.
    if (this.#options.poppy) {
      // The Enterprise Connect callback returns before the Poppy hook, so a guest's token would reach the app as a user.
      if (this.#enterpriseConnect) {
        throw new InvalidConfigurationError(
          'Invalid poppy configuration: poppy cannot be combined with enterpriseConnect.'
        );
      }

      this.#poppyOptions = resolvePoppyOptions(this.#options.poppy, { domain: this.#staticDomain });

      // The guest cookie is named after the guest identifier, and that name is also the salt of its encryption. No other
      // store may share the name or find the guest cookie by the start of its own name. Unlike the slots of the
      // transaction store, which are checked when they are first used, this is checked here: the guest cookie is always
      // in the browser of an app with the `poppy` option, whether or not the app uses the passkey methods.
      assertGuestIdentifierFree([
        { option: 'stateIdentifier', identifier: this.#stateStoreIdentifier },
        { option: 'transactionIdentifier', identifier: this.#transactionStoreIdentifier },
        ...(this.#options.anonymousStore
          ? [{ option: 'anonymousSessionIdentifier', identifier: this.#anonymousSessionIdentifier }]
          : []),
        { option: 'passkeyTransactionIdentifier', identifier: this.#passkeyTransactionIdentifier },
      ]);

      const { config, protectedResource, guestStore } = this.#poppyOptions;
      this.#poppyClient = new ServerPoppyClient({
        config,
        protectedResource,
        guestStore,
        guestStoreIdentifier: POPPY_GUEST_IDENTIFIER,
        getSession: (storeOptions) => this.getSession(storeOptions),
        // The `anonymous` getter throws without an anonymous store, so the read is given only when there is one.
        getAnonymousSession: this.#options.anonymousStore
          ? (storeOptions) => this.anonymous.getSession(storeOptions)
          : undefined,
        getServerMetadata: () => this.#authClient!.getServerMetadata(),
      });
=======
>>>>>>> origin/main
    }

    // The other store identifiers that the passkey transaction identifier must not start with, or be the start of.
    const storeIdentifiers: StoreIdentifier[] = [
      { option: 'transactionIdentifier', identifier: this.#transactionStoreIdentifier },
      { option: 'stateIdentifier', identifier: this.#stateStoreIdentifier },
    ];

    if (this.#options.anonymousStore) {
      storeIdentifiers.push({
        option: 'anonymousSessionIdentifier',
        identifier: this.#anonymousSessionIdentifier,
      });
    }

    // The MFA client resolves the domain per call, so it is available in both static and
    // resolver (multi-tenant) modes. In static mode `#resolveDomain` returns the normalized
    // static domain and `#getAuthClient` returns the same cached `#authClient`, so behavior is
    // identical to the previous fixed-client construction.
    this.#mfaClient = new ServerMfaClient({
      resolveDomain: (storeOptions) => this.#resolveDomain(storeOptions),
      getAuthClient: (domain) => this.#getAuthClient(domain),
      stateStore: this.#stateStore,
      stateStoreIdentifier: this.#stateStoreIdentifier,
      defaultAudience: audienceLabel(this.#options.authorizationParams?.audience),
      defaultScope: this.#options.authorizationParams?.scope,
      // Static mode has one tenant, so only resolver mode compares the stored session's domain.
      isSessionForDomain: (stateData, domain) =>
        !this.#isResolverMode() || this.#getSessionDomain(stateData) === domain,
      onUserSessionEstablished: (storeOptions) => this.#clearAnonymousSessionAfterLogin(storeOptions),
    });

    // The passkey client resolves the domain per call, so it is available in both
    // static and resolver (multi-tenant) modes.
    this.#passkeyClient = new ServerPasskeyClient({
      resolveDomain: (storeOptions) => this.#resolveDomain(storeOptions),
      getAuthClient: (domain) => this.#getAuthClient(domain),
      stateStore: this.#stateStore,
      stateStoreIdentifier: this.#stateStoreIdentifier,
      transaction: new TransactionSlot({
        store: this.#transactionStore,
        identifier: {
          option: 'passkeyTransactionIdentifier',
          identifier: this.#passkeyTransactionIdentifier,
        },
        otherIdentifiers: storeIdentifiers,
        isEntry: isPasskeyTransactionData,
      }),
      defaultScope: this.#options.authorizationParams?.scope,
      defaultAudience: this.#options.authorizationParams?.audience,
      onUserSessionEstablished: (storeOptions) => this.#clearAnonymousSessionAfterLogin(storeOptions),
      existingForLogin: (stored) => this.#existingForLogin(stored),
      completePoppyLogin: (response, input, storeOptions) =>
        this.#completePoppyLogin(response, { ...input, callback: false }, storeOptions),
    });

    // The database client resolves the domain per call (works in both static and
    // resolver modes) and never touches the state store — signup / change-password
    // write no session.
    this.#databaseClient = new ServerDatabaseClient({
      resolveDomain: (storeOptions) => this.#resolveDomain(storeOptions),
      getAuthClient: (domain) => this.#getAuthClient(domain),
    });

    // The anonymous client needs its own store, so it is only built when one is configured.
    // Anonymous sessions deliberately never touch the state store: an anonymous visitor is
    // not a logged-in user, and writing one there would make `getSession()` / `getUser()`
    // report a session for someone who never authenticated.
    if (this.#options.anonymousStore) {
      this.#anonymousClient = new ServerAnonymousClient({
        resolveDomain: (storeOptions) => this.#resolveDomain(storeOptions),
        getAuthClient: (domain) => this.#getAuthClient(domain),
        isResolverMode: () => this.#isResolverMode(),
        anonymousStore: this.#options.anonymousStore,
        anonymousStoreIdentifier: this.#anonymousSessionIdentifier,
        // Only the audience is inherited from the client-level authorizationParams. The
        // scope there is written for a user session (`openid profile email offline_access`)
        // and none of it applies to an anonymous identity.
        defaultAudience: this.#options.authorizationParams?.audience,
        tokenRefreshBuffer: this.#tokenRefreshBuffer,
      });
    }
  }

  async #resolveDomain(storeOptions?: TStoreOptions): Promise<string> {
    if (typeof this.#options.domain === 'function') {
      const resolved = await (this.#options.domain as DomainResolver<TStoreOptions>)(storeOptions);
      if (typeof resolved !== 'string' || resolved.trim().length === 0) {
        throw new InvalidConfigurationError('domainResolver returned no domain');
      }
      return normalizeDomain(resolved, this.#keepDomainPath);
    }

    return normalizeDomain(this.#options.domain, this.#keepDomainPath);
  }

  #createAuthClient(domain: string): AuthClient {
    return new AuthClient({
      domain: toAuthClientDomain(domain),
      ...this.#authClientOptions,
      telemetry: getTelemetryConfig(this.#options.telemetry),
    });
  }

  #getAuthClient(domain: string): AuthClient {
    const normalizedDomain = normalizeDomain(domain, this.#keepDomainPath);
    if (this.#authClient && this.#staticDomain === normalizedDomain) {
      return this.#authClient;
    }
    return this.#createAuthClient(normalizedDomain);
  }

  #getSessionDomain(stateData: StateData): string | undefined {
    if (stateData.domain) {
      return normalizeDomain(stateData.domain, this.#keepDomainPath);
    }

    if (this.#staticDomain) {
      return this.#staticDomain;
    }

    // Legacy sessions may not have `domain` persisted yet; infer it from ID token claims.
    const issuerFromClaims = stateData.user?.iss;
    if (typeof issuerFromClaims === 'string' && issuerFromClaims.trim().length > 0) {
      return normalizeDomain(issuerFromClaims, this.#keepDomainPath);
    }

    // Sessions written without `domain` or `user.iss` still carry the ID token they were created with.
    const issuerFromIdToken = stateData.idToken ? decodeIssuer(stateData.idToken) : undefined;
    if (issuerFromIdToken && issuerFromIdToken.trim().length > 0) {
      try {
        return normalizeDomain(issuerFromIdToken, this.#keepDomainPath);
      } catch {
        // Malformed issuer: unknown domain, treated as a mismatch by the caller.
      }
    }

    return;
  }

  #isResolverMode(): boolean {
    return typeof this.#options.domain === 'function';
  }

  /**
   * Resolves the transaction store identifier (cookie name) for a login.
   *
   * When `enableParallelTransactions` is on and a `state` is available, the identifier is
   * state-scoped (`${transactionIdentifier}${state}`) so concurrent in-flight logins get separate
   * cookies instead of overwriting one. The identifier fully owns its separator: no `_` is inserted
   * here, so a consumer passing `transactionIdentifier: "__txn_"` gets `__txn_<state>` and single
   * mode stays `__txn_`. Otherwise (flag off, or no `state`), the fixed `#transactionStoreIdentifier`
   * is used verbatim — preserving today's behavior exactly.
   *
   * On a callback the `state` comes from the URL, so it is attacker-controlled. The SDK only ever
   * generates a UUID, so any other `state` throws `MissingTransactionError` before it can become part
   * of a cookie name or store key.
   */
  #txnIdentifier(state: string | null | undefined): string {
    if (this.#enableParallelTransactions && state) {
      if (!isGeneratedState(state)) {
        throw new MissingTransactionError();
      }
      return `${this.#transactionStoreIdentifier}${state}`;
    }
    return this.#transactionStoreIdentifier;
  }

  /**
   * Finds the transaction for a callback, and the identifier it is kept under.
   *
   * With `enableParallelTransactions` on, a transaction started before the flag was turned on is still kept
   * under the fixed identifier. It is used when it stored the callback's own `state`, so a callback can only
   * complete, or clean up, the transaction it belongs to.
   */
  async #getTransaction(
    state: string | null,
    storeOptions?: TStoreOptions
  ): Promise<{ identifier: string; transactionData: TransactionData | undefined }> {
    const identifier = this.#txnIdentifier(state);
    const transactionData = await this.#transactionStore.get(identifier, storeOptions);

    if (transactionData || identifier === this.#transactionStoreIdentifier) {
      return { identifier, transactionData };
    }

    const fixed = await this.#transactionStore.get(this.#transactionStoreIdentifier, storeOptions);
    return {
      identifier: this.#transactionStoreIdentifier,
      transactionData: fixed && fixed.state === state ? fixed : undefined,
    };
  }

  async #isSessionForCurrentDomain(stateData: StateData, storeOptions?: TStoreOptions): Promise<boolean> {
    const sessionDomain = this.#getSessionDomain(stateData);
    if (!sessionDomain) {
      return false;
    }
    const resolvedDomain = await this.#resolveDomain(storeOptions);
    return sessionDomain === resolvedDomain;
  }

  /**
   * Starts the Enterprise Connect login flow. Performs WebFinger domain discovery
   * and, if the email domain is federated, initiates an interactive login with `login_hint`.
   *
   * The domain is resolved once, so the discovery and `/authorize` use the same domain.
   *
   * @param options Options including the user's email, an optional returnTo URL, and optional authorizationParams.
   * @param storeOptions Optional options passed to the Transaction Store.
   *
   * @returns A URL to redirect to (federated domain) or null (not federated / invalid email).
   *
   * @category Login & Logout
   */
  public async startEnterpriseLogin(options: StartEnterpriseLoginOptions, storeOptions?: TStoreOptions): Promise<URL | null> {
    const parts = options.email.split('@');
    if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
    const emailDomain = parts[1].toLowerCase();

    const domain = await this.#resolveDomain(storeOptions);
    const isFederated = await isFederatedDomain(hostOf(domain), emailDomain, {
      customFetch: this.#options.customFetch,
      telemetry: getTelemetryConfig(this.#options.telemetry),
      httpTimeout: this.#options.httpTimeout,
    });

    if (!isFederated) return null;

    return this.#startInteractiveLogin(
      {
        // The email always wins as `login_hint`, so `/authorize` routes the same email domain WebFinger checked.
        authorizationParams: { ...options.authorizationParams, login_hint: options.email },
        appState: options.returnTo ? { returnTo: options.returnTo } : undefined,
      },
      storeOptions,
      domain
    );
  }

  /**
   * Discards the anonymous session once a login has established a user session.
   *
   * Called by every method that writes a user session, always AFTER the state store has been
   * written. An anonymous session outliving the login would leave a 30-day bearer credential
   * in a cookie on every request, and `anonymous.getAccessToken()` would keep minting
   * anonymous tokens for a visitor who is no longer anonymous.
   *
   * Two deliberate properties:
   * - **Best-effort.** The user is authenticated and their session is already persisted by
   *   this point, so a failing anonymous store must not turn a successful login into an
   *   error. The visitor would be unable to log in at all because of leftover state they
   *   cannot see or clear.
   * - **Unconditional across domains.** In resolver (multi-tenant) mode the anonymous session
   *   is dropped even when it was created against a different Auth0 domain than the one just
   *   logged into. The anonymous store holds a single session per visitor, and "no anonymous
   *   session survives a login" is a rule that can be reasoned about; a domain-dependent one
   *   cannot.
   *
   * Skipped entirely when no `anonymousStore` is configured, or when the application opted
   * out with `clearAnonymousSessionOnLogin: false`.
   */
  async #clearAnonymousSessionAfterLogin(storeOptions?: TStoreOptions): Promise<void> {
    if (this.#options.clearAnonymousSessionOnLogin === false) {
      return;
    }

    await this.#discardAnonymousSession(storeOptions);
  }

  /**
   * Drops the anonymous session, swallowing store failures.
   *
   * Shared by the login sites and {@link ServerClient.logout}. Both run after the user
   * session has already been written or deleted, so the outcome the caller cares about is
   * settled: a failing anonymous store must not fail a login the user completed, nor block a
   * logout redirect and leave the visitor unable to log out. When the store is the
   * cookie-backed default this cannot fail, since deleting is a `Set-Cookie` on the response.
   *
   * No-op when no `anonymousStore` is configured.
   */
  async #discardAnonymousSession(storeOptions?: TStoreOptions): Promise<void> {
    if (!this.#anonymousClient) {
      return;
    }

    try {
      await this.#anonymousClient.logout(storeOptions);
    } catch {
      // best-effort: cleanup must not fail the login or logout that triggered it
    }
  }

  /**
<<<<<<< origin/beta
   * Drops the guest of an agent's browser, swallowing store failures.
   *
   * Called by {@link ServerClient.logout} first, before the user session and the anonymous session are deleted, so that
   * a state store that fails to delete cannot leave the guest behind. It is best-effort: a failing guest store must not
   * block the logout redirect. A guest that stays behind cannot outlive its deadline, because every read of it checks
   * that.
   *
   * No-op without the `poppy` option.
   */
  async #discardPoppyGuest(storeOptions?: TStoreOptions): Promise<void> {
    if (!this.#poppyOptions) {
      return;
    }

    try {
      await this.#poppyOptions.guestStore.delete(POPPY_GUEST_IDENTIFIER, storeOptions);
    } catch {
      // best-effort: cleanup must not block the logout
    }
  }

  /**
   * Whether the browser holds a guest of an agent.
   *
   * {@link ServerClient.logout} reads it before it drops the guest. A guest is a virtual user without a record in the
   * users database of Auth0, and the OIDC logout endpoint looks the user of the session up there and fails for it.
   * So the logout of a guest goes to `/v2/logout`, which does not.
   *
   * The deadline is not checked on purpose: a guest that ended a moment ago can still have its Auth0 session. A
   * store that fails reads as no guest, and the logout then goes on with the state store (see
   * `usesGuestLogout`): with no session either it takes `/v2/logout`, and otherwise the endpoint
   * that Auth0 advertises.
   *
   * No-op (false) without the `poppy` option.
   */
  async #holdsPoppyGuest(storeOptions?: TStoreOptions): Promise<boolean> {
    if (!this.#poppyOptions) {
      return false;
    }

    try {
      return (await this.#poppyOptions.guestStore.get(POPPY_GUEST_IDENTIFIER, storeOptions)) !== undefined;
    } catch {
      return false;
    }
  }

  /**
   * Whether the logout of this browser goes to `/v2/logout`: with the `poppy` option, when the browser holds a guest, or
   * holds no user session at all.
   *
   * The second case is a guest that has ended. Its cookie is gone at its deadline, which can come before the end of the
   * Auth0 session (a short `agentSessionMaxAge`), and the visitor can still log out. With no guest and no session, the
   * OIDC logout endpoint would be the one for a guest that is not known any more, which fails for a guest on a tenant
   * that has not got the fix for it. `/v2/logout` ends the Auth0 session of a person as well. This rule can go when
   * the OIDC logout endpoint works for the anonymous session of a guest on every tenant.
   *
   * A state store that fails reads as a session, so that the logout takes the usual endpoint.
   *
   * No-op (false) without the `poppy` option.
   */
  async #usesGuestLogout(storeOptions?: TStoreOptions): Promise<boolean> {
    if (!this.#poppyOptions) {
      return false;
    }

    if (await this.#holdsPoppyGuest(storeOptions)) {
      return true;
    }

    try {
      return (await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions)) === undefined;
    } catch (error) {
      // A cookie whose encrypted value has expired holds no session: a browser drops the cookie at its `Max-Age`, but a
      // copy can still be sent. The code is checked, and not the class, so it works with any copy of jose. Any other
      // failure is read as a session that is there, so the logout takes the usual path.
      return (error as { code?: unknown } | null)?.code === 'ERR_JWT_EXPIRED';
    }
  }

  /**
   * The `/v2/logout` URL for the guest of an agent's browser. It has the same parameters as the URL that
   * `AuthClient.buildLogoutUrl` builds for a tenant without an `end_session_endpoint`.
   *
   * The `poppy` option needs a `domain` that is a string, so the static domain is always there.
   */
  #buildGuestLogoutUrl(options: LogoutOptions): URL {
    const url = new URL(`https://${this.#staticDomain}/v2/logout`);
    url.searchParams.set('returnTo', options.returnTo);
    url.searchParams.set('client_id', this.#options.clientId);
    if (options.federated) {
      url.searchParams.set('federated', '');
    }
    return url;
  }

  /**
   * The stored session that a login builds on.
   *
   * Every login method that merges into the stored session calls this with it. With the `poppy` option, a stored agent
   * session (a user session that holds a Poppy Session) is not built on: the login starts a new session from its own
   * tokens. Otherwise the new session would keep the agent in `act`, add a refresh token, and for some methods lose
   * the deadline of the agent session, so it would last past that deadline. The login of a person is merged as before.
   *
   * Without the `poppy` option the stored session is returned as it is.
   */
  #existingForLogin(stored: StateData | undefined): StateData | undefined {
    return this.#poppyOptions && holdsPoppySession(stored?.user) ? undefined : stored;
  }

  /**
   * The guard that every login method runs, with the `poppy` option, once it has the tokens and before it writes any
   * session. See `completeAgentLogin` for the rules. It throws a `PoppyError` when the login is refused, and then nothing
   * is written.
   *
   * It gives the context of the agent when the login was an agent's and has been saved here (a guest, or a signed-in
   * agent), and the method then writes nothing more. It gives `undefined` for a person's login, and the method goes on
   * with the normal login. The regular anonymous session is cleared here after any agent login, a guest's too: the
   * browser is the agent's now, and a leftover anonymous session would answer for it and would be linked to the next
   * account that logs in.
   *
   * No-op without the `poppy` option.
   *
   * @param callback Whether the login is the redirect callback. A guest joins only there.
   * @param silent Whether the login was started with `prompt=none`. The same guest that comes back from one is a refresh.
   * @param requestOptions The per-request options of the login. They reach the revocation of the replaced session.
   */
  async #completePoppyLogin(
    response: TokenResponse,
    input: { audience: string; domain: string; callback: boolean; silent?: boolean },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<PoppyAgentContext | undefined> {
    if (!this.#poppyOptions) {
      return undefined;
    }

    const poppy = await completeAgentLogin({
      response,
      ...input,
      stateStore: this.#stateStore,
      stateStoreIdentifier: this.#stateStoreIdentifier,
      guestStore: this.#poppyOptions.guestStore,
      guestStoreIdentifier: POPPY_GUEST_IDENTIFIER,
      agentSessionMaxAge: this.#poppyOptions.agentSessionMaxAge,
      // The same call as in `logout()`, with the per-request options of the login, so that the `signal` of the caller can
      // stop a slow `/oauth/revoke`. It finds no token, and throws, when the browser has no session.
      revokeReplacedSession: () => this.revokeRefreshToken({}, storeOptions, requestOptions),
      storeOptions,
    });

    // The browser is the agent's, a guest's or a signed-in agent's, so the regular anonymous session ends with the
    // login. A guest is not a user, but the anonymous session would still answer for the browser, and the next login
    // would link it to that person's account.
    if (poppy) {
      await this.#clearAnonymousSessionAfterLogin(storeOptions);
    }

    return poppy;
=======
   * Returns whether the anonymous session that `startInteractiveLogin` sent a transfer ticket for is
   * still the anonymous session at the callback, by comparing the digest stored in the transaction
   * with the digest of the session token in the anonymous store.
   *
   * `undefined` when no `anonymousStore` is configured. `false` when no ticket was sent, or when the
   * anonymous session is missing, unreadable or a different one, so an application does not attribute an
   * anonymous identity to a login it does not belong to.
   *
   * Never throws: the result is informational, and a failing anonymous store must not fail a login.
   */
  async #isAnonymousSessionLinked(
    transactionData: TransactionData,
    storeOptions?: TStoreOptions
  ): Promise<boolean | undefined> {
    if (!this.#options.anonymousStore) {
      return undefined;
    }

    if (!transactionData.anonymousSessionRef) {
      return false;
    }

    try {
      const identifier = this.#anonymousSessionIdentifier;
      const stateData = await this.#options.anonymousStore.get(identifier, storeOptions);
      if (!stateData?.sessionToken) {
        return false;
      }

      return (await digestAnonymousSessionToken(stateData.sessionToken)) === transactionData.anonymousSessionRef;
    } catch {
      // An unreadable anonymous session cannot be shown to match, so no link is reported.
      return false;
    }
>>>>>>> origin/main
  }

  /**
   * Starts the interactive login process, and returns a URL to redirect the user-agent to to request authorization at Auth0.
   *
   * When `organization` is provided (per-login option, client-level default, or via
   * `authorizationParams.organization`), it is forwarded to `/authorize` and remembered so the
   * returned ID token's organization claim can be validated in `completeInteractiveLogin`.
   *
   * @param options Optional options used to configure the interactive login process.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   *
   * @throws {OrganizationValidationError} If the resolved `organization` is blank.
   * @throws {BuildAuthorizationUrlError} If there was an issue when building the Authorization URL.
   *
   * @returns A promise resolving to a URL object, representing the URL to redirect the user-agent to to request authorization at Auth0.
   *
   * @category Login & Logout
   */
  public async startInteractiveLogin(options?: StartInteractiveLoginOptions, storeOptions?: TStoreOptions) {
    return this.#startInteractiveLogin(options, storeOptions);
  }

  /**
   * Starts the interactive login. `resolvedDomain`, when given, is used instead of resolving the domain again, so
   * `startEnterpriseLogin` runs the WebFinger discovery and `/authorize` against the same domain.
   */
  async #startInteractiveLogin(
    options: StartInteractiveLoginOptions | undefined,
    storeOptions: TStoreOptions | undefined,
    resolvedDomain?: string
  ) {
    const redirectUri = options?.authorizationParams?.redirect_uri ?? this.#options.authorizationParams?.redirect_uri;
    if (!redirectUri) {
      throw new MissingRequiredArgumentError('authorizationParams.redirect_uri');
    }

    const rawScope = ensureOpenIdScope(options?.authorizationParams?.scope ?? this.#options.authorizationParams?.scope);
    const scope = this.#enterpriseConnect
      ? rawScope.split(' ').filter(s => s !== 'offline_access').join(' ')
      : rawScope;

    // Resolve organization in precedence order. Per-login values always win over
    // client-level values (consistent with how audience/scope/redirect_uri resolve
    // in this method): per-login option, then per-login authorizationParams, then
    // client-level option, then client-level authorizationParams. authorizationParams.organization
    // remains supported at both levels (the client-level one is merged into the
    // authorize request by the underlying AuthClient, so it must be resolved here
    // too, otherwise its claim would never be validated at callback).
    const perLoginAuthParamsOrganization =
      typeof options?.authorizationParams?.organization === 'string'
        ? options.authorizationParams.organization
        : undefined;
    const clientAuthParamsOrganization =
      typeof this.#options.authorizationParams?.organization === 'string'
        ? this.#options.authorizationParams.organization
        : undefined;
    const resolvedOrganization =
      options?.organization ??
      perLoginAuthParamsOrganization ??
      this.#options.organization ??
      clientAuthParamsOrganization;

    // Fail fast on a blank organization before the redirect, mirroring the
    // core's up-front check, rather than silently dropping it (and skipping
    // validation) or only surfacing the error after the round-trip to Auth0.
    if (resolvedOrganization !== undefined && !resolvedOrganization.trim()) {
      throw new OrganizationValidationError('organization must not be blank');
    }

    // Only with `enableParallelTransactions`: an anti-forgery `state`, in addition to PKCE. It is sent in the
    // authorize request, scopes the transaction's identifier, so concurrent logins don't overwrite one another,
    // and is checked as `expectedState` at the token exchange. Without the flag no `state` is generated, and
    // the authorize request and the callback check stay as they were.
    const state = this.#enableParallelTransactions ? crypto.randomUUID() : undefined;

    const domain = resolvedDomain ?? (await this.#resolveDomain(storeOptions));
    const authClient = this.#getAuthClient(domain);

    // If an anonymous session is active, mint a transfer ticket so Auth0 can link the
    // anonymous identity to the authenticated user at /authorize. The cookie path is not
    // viable for RWA — the auth0_anon cookie goes to Node.js, never the browser.
    // mintTransferToken is fail-open: a null result means login proceeds without linking.
    // The transaction keeps a digest of the session token the ticket was minted for, so the
    // callback can tell whether the anonymous session it sees is still that one.
    let anonTransferToken: string | undefined;
    let anonymousSessionRef: string | undefined;
    if (this.#options.anonymousStore) {
      try {
        const stateData = await this.#options.anonymousStore.get(this.#anonymousSessionIdentifier, storeOptions);
        if (stateData?.sessionToken) {
          const ticket = await authClient.anonymous.mintTransferToken(stateData.sessionToken);
          if (ticket) {
            // Digest first: if it throws, neither is set, and the login goes on without a ticket.
            anonymousSessionRef = await digestAnonymousSessionToken(stateData.sessionToken);
            anonTransferToken = ticket;
          }
        }
      } catch {
        // fail-open — a store error must not block login
      }
    }

    // The same object builds the request and resolves the audience stored for it, so the two always agree.
    const authorizationParams = normalizeNullParams(options?.authorizationParams);
    const { codeVerifier, authorizationUrl } = await authClient.buildAuthorizationUrl({
      pushedAuthorizationRequests: options?.pushedAuthorizationRequests,
      state,
      authorizationParams: {
        ...authorizationParams,
        redirect_uri: redirectUri,
        scope,
        ...(resolvedOrganization ? { organization: resolvedOrganization } : {}),
        ...(options?.invitation ? { invitation: options.invitation } : {}),
        ...(anonTransferToken ? { anon_transfer_token: anonTransferToken } : {}),
      },
    });

    const transactionState: TransactionData = {
      audience: resolveAudience(this.#options.authorizationParams, authorizationParams),
      codeVerifier,
      domain,
      scope,
    };

    if (resolvedOrganization) {
      transactionState.organization = resolvedOrganization;
    }

<<<<<<< origin/beta
    // With the `poppy` option, the callback needs to know that the login was silent: the same guest that comes back from
    // a silent login is a refresh, and from any other login it is refused. Without the option nothing is stored, so the
    // transaction of an app that does not use Poppy is the same as before.
    if (this.#poppyOptions) {
      // The `prompt` that goes to `/authorize`: the per-login parameters over the ones of the client, as `AuthClient`
      // merges them, so an `undefined` per login takes the client's `prompt` away, here as there.
      const { prompt } = { ...this.#options.authorizationParams, ...options?.authorizationParams };

      if (prompt === 'none') {
        transactionState.silent = true;
      }
=======
    // Same precedence as the /authorize request: the per-login value overrides the client-level one. It reads the
    // same normalized params the request was built from, so the stored value matches the one sent.
    // It is checked against `auth_time` at callback, when it is a usable `max_age`.
    const maxAge = parseMaxAge({ ...this.#options.authorizationParams, ...authorizationParams }.max_age);
    if (maxAge !== undefined) {
      transactionState.maxAge = maxAge;
>>>>>>> origin/main
    }

    if (options?.appState) {
      transactionState.appState = options.appState;
    }

    if (anonymousSessionRef) {
      transactionState.anonymousSessionRef = anonymousSessionRef;
    }

    if (state) {
      transactionState.state = state;
      // Each login keeps its own entry, so a custom store needs to know when it can drop an abandoned one.
      transactionState.expiresAt = Math.floor(Date.now() / 1000) + TRANSACTION_LIFETIME;
    }

    await this.#transactionStore.set(this.#txnIdentifier(state), transactionState, false, storeOptions);

    return authorizationUrl;
  }

  /**
   * Completes the interactive login process.
   * Takes an URL, extract the Authorization Code flow query parameters and requests a token.
   * @param url The URl from which the query params should be extracted to exchange for a token.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
<<<<<<< origin/beta
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the code-for-token exchange and, for a Poppy guest join, to the best-effort revocation of the replaced session's refresh token.
=======
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code-for-token exchange; with `dpopKeyPair` it carries a DPoP proof.
   * @param options Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteInteractiveLoginOptions}.
>>>>>>> origin/main
   *
   * @throws {MissingTransactionError} When no transaction was found. With `enableParallelTransactions`, that
   *   includes a callback whose `state` is missing, malformed or belongs to no stored transaction.
   * @throws {TokenByCodeError} If there was an issue requesting the access token, or the ID token's `auth_time` does not satisfy
   *   the `max_age` sent at login (plus the clock tolerance: 30 seconds unless `clockTolerance` is set). With `enableParallelTransactions`, that also
   *   includes a callback whose `state` is missing or doesn't match the one the login sent, and the transaction is then
   *   deleted.
   * @throws {OrganizationValidationError} When an organization was requested at login and the returned ID token's organization claim is missing or does not match; nothing is persisted.
<<<<<<< origin/beta
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired), or, with the `poppy` option, when an agent session has already ended; nothing is persisted.
   * @throws {PoppyError} With the `poppy` option, when the login is refused: `invalid_poppy_guest` when the ID token looks like a guest's but is not a valid one, `invalid_poppy_agent` when its `act` holds a Poppy Session that is not well formed or an agent's token has no valid `sub` or `exp`, and `poppy_sign_in_required` when a guest is in the browser and the login is none of these: a signed-in agent, a new guest, or the same guest coming back from a silent login (`prompt=none`) or after its access token has expired (a person's login, and the same guest coming back from any other login while its token is valid, are refused); nothing is persisted.
   *
   * @returns A promise resolving to an object, containing the original appState (if present) and the authorizationDetails (when RAR was used).
   * In Enterprise Connect mode, also includes `idTokenClaims` and `user`.
   * With the `poppy` option, a login by an agent's browser also includes `poppy`: who is driving the browser, and whether it is signed in. A guest is not a user, so `getSession()` and `getUser()` do not return it. A guest join ends any session in the state store, a person's login too, because the browser is the agent's now. It revokes the refresh token of that session first, best-effort. The regular anonymous session ends with any agent login, a guest's too. The same guest coming back from a silent login (`prompt=none`), or after its access token has expired, renews the token and keeps the creation time and the deadline of the first join (the deadline can only get earlier). The SDK never writes a guest and a person's session together: while a guest is in the browser, a person's login is refused.
=======
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted. Also in Enterprise Connect mode.
   * @throws {Error} Any error thrown by `options.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns A promise resolving to an object, containing the original appState (if present) and the authorizationDetails (when RAR was used).
   * In Enterprise Connect mode, also includes `idTokenClaims` and `user`, and, as nothing is stored in that mode, the issued
   * `idToken`, the access token as `tokenSet`, and the `session_expiry` ceiling as `sessionExpiresAt` (if any).
   * When an `anonymousStore` is configured, also includes `anonymousSessionLinked` (also given to `beforeSessionSaved`):
   * `true` when `startInteractiveLogin` sent a transfer ticket for the anonymous session and the anonymous session is
   * still that one; see `BeforeSessionSavedContext.anonymousSessionLinked`.
>>>>>>> origin/main
   *
   * @remarks
   * This method does not support the `fullResponse` opt-in in v1. It would be added to the
   * `options` object in a later revision.
   * TODO(#<issue-number>): add fullResponse overload to completeInteractiveLogin in a future minor.
   *
   * @category Login & Logout
   */
  public async completeInteractiveLogin<TAppState = unknown>(
    url: URL,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    options?: CompleteInteractiveLoginOptions<TAppState>
  ): Promise<{
    appState?: TAppState;
    authorizationDetails?: AuthorizationDetails[];
    idTokenClaims?: Record<string, unknown>;
    user?: UserClaims;
<<<<<<< origin/beta
    /**
     * Who is driving the browser. It is set when the `poppy` option is on and the login is a join by an agent's
     * browser.
     *
     * @beta
     */
    poppy?: PoppyAgentContext;
=======
    idToken?: string;
    tokenSet?: TokenSet;
    sessionExpiresAt?: number;
    anonymousSessionLinked?: boolean;
>>>>>>> origin/main
  }> {
    // With `enableParallelTransactions` the transaction is kept under its `state`, so the callback's `state`
    // finds it. Without it, or for the link/unlink callbacks, which carry no `state`, it is the fixed identifier.
    const oauthState = url.searchParams.get('state');
    const { identifier: transactionIdentifier, transactionData } = await this.#getTransaction(oauthState, storeOptions);

    if (!transactionData) {
      throw new MissingTransactionError();
    }

    // Only with `enableParallelTransactions`, where the login sent a `state`: a callback with another one, or
    // none, is rejected. Without the flag no `state` was sent, so none is expected back, as before. Link/unlink
    // and logins started before the flag was turned on have none either.
    const expectedState =
      this.#enableParallelTransactions && typeof transactionData.state === 'string' ? transactionData.state : undefined;
    const domain = transactionData.domain ?? (await this.#resolveDomain(storeOptions));
    const authClient = this.#getAuthClient(domain);
    let tokenEndpointResponse: TokenResponse;
    try {
      tokenEndpointResponse = await authClient.getTokenByCode(url, {
        // TransactionData.codeVerifier is optional only to accommodate magic-link transactions.
        codeVerifier: transactionData.codeVerifier!,
        organization: transactionData.organization,
        maxAge: transactionData.maxAge,
        expectedState,
      }, requestOptions);
    } catch (e) {
      // With `enableParallelTransactions`, a failed callback can't be completed again, so its transaction is
      // deleted rather than left until it expires. Only its own, though. Without the flag, the fixed identifier
      // holds the latest login, and nothing tells whose callback this is, so it is left as before: a callback
      // from an earlier login (another tab) must not delete a newer one.
      if (this.#enableParallelTransactions && (expectedState === undefined || oauthState === expectedState)) {
        try {
          await this.#transactionStore.delete(transactionIdentifier, storeOptions);
        } catch {
          // Best effort: the exchange error is the one the caller needs.
        }
      }
      throw e;
    }

    // The transaction (and its code_verifier) is single-use and spent once the code is exchanged.
    // Delete it now — before applySessionExpiryAtLogin, which can throw the session_expiry lockout
    // — so a born-expired login does not leave the spent transaction lingering until its TTL.
    await this.#transactionStore.delete(transactionIdentifier, storeOptions);

    // Read before the hook runs and before the anonymous session is cleared below.
    const anonymousSessionLinked = await this.#isAnonymousSessionLinked(transactionData, storeOptions);

    if (this.#enterpriseConnect) {
      // No session is saved in this mode, but the application builds its own from the result,
      // so an already-expired session_expiry is rejected here as on the other path.
      const sessionExpiresAt = checkSessionExpiryAtLogin(tokenEndpointResponse.claims);

      // That check compares the ceiling with the issued-at time, but the login can finish later, and in this mode
      // the SDK never reads the ceiling again. So compare it with the current time too, as a read of a stored
      // session would.
      if (isSessionExpiryReached(sessionExpiresAt)) {
        throw new SessionExpiredError(
          'The upstream identity provider session_expiry has been reached; refusing to hand an expired login to the application.'
        );
      }

      const claims = tokenEndpointResponse.claims;
      const user = claims
        ? (Object.fromEntries(Object.entries(claims).filter(([, v]) => v !== undefined)) as UserClaims)
        : undefined;
      return {
        appState: transactionData.appState as TAppState | undefined,
        authorizationDetails: tokenEndpointResponse.authorizationDetails,
        idTokenClaims: claims as Record<string, unknown> | undefined,
        user,
        // Nothing is stored in this mode, so the issued tokens are returned to the application.
        idToken: tokenEndpointResponse.idToken,
        tokenSet: createUpdatedTokenSet(audienceLabel(transactionData.audience), tokenEndpointResponse),
        sessionExpiresAt,
        anonymousSessionLinked,
      };
    }

    const audience = transactionData.audience ?? 'default';

    // With the `poppy` option, the login goes through the guard first. The join of an agent's browser is a guest or a
    // signed-in agent, and it never takes the normal path below. A login that is refused throws here, and nothing is
    // written. A Poppy Session that is not well formed is refused too: it is not taken for a normal login.
    const poppy = await this.#completePoppyLogin(
      tokenEndpointResponse,
      { audience, domain, callback: true, silent: transactionData.silent === true },
      storeOptions,
      requestOptions
    );

    if (poppy) {
      return {
        appState: transactionData.appState as TAppState | undefined,
        authorizationDetails: tokenEndpointResponse.authorizationDetails,
        poppy,
      };
    }

    const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
<<<<<<< origin/beta
    const stateData = applySessionExpiryAtLogin(
      updateStateData(
        audience,
        // When the stored session is an agent's, a normal login does not build on it. It would keep the agent in `act`
        // and the tokens of the join. The session is built again from this login.
        this.#existingForLogin(existingStateData),
        tokenEndpointResponse,
        { domain }
      ),
=======
    let stateData = applySessionExpiryAtLogin(
      updateStateData(audienceLabel(transactionData.audience), existingStateData, tokenEndpointResponse, {
        domain,
        login: true,
        requestedScope: transactionData.scope,
      }),
>>>>>>> origin/main
      tokenEndpointResponse.claims
    );

    // Not wrapped: an error thrown by the hook reaches the caller unchanged, and nothing is saved.
    if (options?.beforeSessionSaved) {
      stateData = await options.beforeSessionSaved(stateData, {
        appState: transactionData.appState as TAppState | undefined,
        idTokenClaims: tokenEndpointResponse.claims as Record<string, unknown> | undefined,
        authorizationDetails: tokenEndpointResponse.authorizationDetails,
        anonymousSessionLinked,
      });
    }

    await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
    await this.#clearAnonymousSessionAfterLogin(storeOptions);

    return {
      appState: transactionData.appState as TAppState | undefined,
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
      anonymousSessionLinked,
    };
  }

  /**
   * Starts the user linking process, and returns a URL to redirect the user-agent to to request authorization at Auth0.
   * @param options Options used to configure the user linking process.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   *
   * @throws {MissingSessionError} If there is no active session.
   * @throws {BuildLinkUserUrlError} If there was an issue when building the Authorization URL.
   * @throws {SessionExpiredError} When the session's `session_expiry` ceiling has been reached; the session is cleared and re-authentication is required.
   *
   * @returns A promise resolving to a URL object, representing the URL to redirect the user-agent to to request authorization at Auth0.
   *
   * @category Account Linking
   */
  public async startLinkUser(options: StartLinkUserOptions, storeOptions?: TStoreOptions) {
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    if (!stateData || !stateData.idToken) {
      throw new MissingSessionError(
        'Unable to start the user linking process without a logged in user. Ensure to login using the SDK before starting the user linking process.'
      );
    }

    if (this.#isResolverMode()) {
      const isCurrentDomain = await this.#isSessionForCurrentDomain(stateData, storeOptions);
      if (!isCurrentDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
    }

    if (isSessionExpiryReached(stateData.sessionExpiresAt)) {
      await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
      throw new SessionExpiredError();
    }

    const domain = this.#getSessionDomain(stateData)!;
    const authClient = this.#getAuthClient(domain);
    const authorizationParams = normalizeNullParams(options.authorizationParams);
    const { linkUserUrl, codeVerifier } = await authClient.buildLinkUserUrl({
      connection: options.connection,
      connectionScope: options.connectionScope,
      idToken: stateData.idToken,
      authorizationParams,
    });

    const transactionState: TransactionData = {
      audience: resolveAudience(this.#options.authorizationParams, authorizationParams),
      codeVerifier,
      domain,
    };

    if (options?.appState) {
      transactionState.appState = options.appState;
    }

    await this.#transactionStore.set(this.#transactionStoreIdentifier, transactionState, false, storeOptions);

    return linkUserUrl;
  }

  /**
   * Completes the user linking process.
   * Takes an URL, extract the Authorization Code flow query parameters and requests a token.
   * @param url The URl from which the query params should be extracted to exchange for a token.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code-for-token exchange; with `dpopKeyPair` it carries a DPoP proof.
   * @param options Optional options. `beforeSessionSaved` runs once the session is built, before it is saved, as in {@link completeInteractiveLogin}; see {@link CompleteInteractiveLoginOptions}.
   *
   * @throws {MissingTransactionError} When no transaction was found.
   * @throws {TokenByCodeError} If there was an issue requesting the access token.
   * @throws {Error} Any error thrown by `options.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns A promise resolving to an object, containing the original appState (if present).
   *
   * @category Account Linking
   */
  public async completeLinkUser<TAppState = unknown>(
    url: URL,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    options?: CompleteInteractiveLoginOptions<TAppState>
  ) {
    // In order to complete the link user flow, we need to exchange the code for a token in the same
    // way as we do for the interactive login flow.
    const result = await this.completeInteractiveLogin<TAppState>(url, storeOptions, requestOptions, options);

    // As we currently do not support RAR when starting the user linking flow, we will ommit it from being returned as optional altogether.
    return {
      appState: result.appState,
    };
  }

  /**
   * Starts the user unlinking process, and returns a URL to redirect the user-agent to to initialize user unlinking at Auth0.
   * @param options Options used to configure the user unlinking process.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   *
   * @throws {MissingSessionError} If there is no active session.
   * @throws {BuildUnlinkUserUrlError} If there was an issue when building the User Unlinking URL.
   * @throws {SessionExpiredError} When the session's `session_expiry` ceiling has been reached; the session is cleared and re-authentication is required.
   *
   * @returns A promise resolving to a URL object, representing the URL to redirect the user-agent to to request authorization at Auth0.
   *
   * @category Account Linking
   */
  public async startUnlinkUser(options: StartUnlinkUserOptions, storeOptions?: TStoreOptions) {
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    if (!stateData || !stateData.idToken) {
      throw new MissingSessionError(
        'Unable to start the user unlinking process without a logged in user. Ensure to login using the SDK before starting the user unlinking process.'
      );
    }

    if (this.#isResolverMode()) {
      const isCurrentDomain = await this.#isSessionForCurrentDomain(stateData, storeOptions);
      if (!isCurrentDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
    }

    if (isSessionExpiryReached(stateData.sessionExpiresAt)) {
      await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
      throw new SessionExpiredError();
    }

    const domain = this.#getSessionDomain(stateData)!;
    const authClient = this.#getAuthClient(domain);
    const authorizationParams = normalizeNullParams(options.authorizationParams);
    const { unlinkUserUrl, codeVerifier } = await authClient.buildUnlinkUserUrl({
      connection: options.connection,
      idToken: stateData.idToken,
      authorizationParams,
    });

    const transactionState: TransactionData = {
      audience: resolveAudience(this.#options.authorizationParams, authorizationParams),
      codeVerifier,
      domain,
    };

    if (options?.appState) {
      transactionState.appState = options.appState;
    }

    await this.#transactionStore.set(this.#transactionStoreIdentifier, transactionState, false, storeOptions);

    return unlinkUserUrl;
  }

  /**
   * Completes the user unlinking process.
   * Takes an URL, extract the Authorization Code flow query parameters and requests a token.
   * @param url The URl from which the query params should be extracted to exchange for a token.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code-for-token exchange; with `dpopKeyPair` it carries a DPoP proof.
   * @param options Optional options. `beforeSessionSaved` runs once the session is built, before it is saved, as in {@link completeInteractiveLogin}; see {@link CompleteInteractiveLoginOptions}.
   *
   * @throws {MissingTransactionError} When no transaction was found.
   * @throws {TokenByCodeError} If there was an issue requesting the access token.
   * @throws {Error} Any error thrown by `options.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns A promise resolving to an object, containing the original appState (if present).
   *
   * @category Account Linking
   */
  public async completeUnlinkUser<TAppState = unknown>(
    url: URL,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    options?: CompleteInteractiveLoginOptions<TAppState>
  ) {
    // In order to complete the link user flow, we need to exchange the code for a token in the same
    // way as we do for the interactive login flow.
    const result = await this.completeInteractiveLogin<TAppState>(url, storeOptions, requestOptions, options);

    // As we currently do not support RAR when starting the user unlinking flow, we will ommit it from being returned as optional altogether.
    return {
      appState: result.appState,
    };
  }

  /**
   * Logs in using Client-Initiated Backchannel Authentication.
   *
   * Using Client-Initiated Backchannel Authentication requires the feature to be enabled in the Auth0 dashboard.
   * @see https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow
   * @param options Options used to configure the backchannel login process.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the backchannel authorize request and the token polling that follows it; with `dpopKeyPair` the token request carries a DPoP proof.
   * @param loginOptions Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteLoginOptions}.
   *
   * @throws {BackchannelAuthenticationError} If there was an issue when doing backchannel authentication.
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted.
<<<<<<< origin/beta
   * @throws {PoppyError} With the `poppy` option, when the login is refused (see `completeInteractiveLogin`): `invalid_poppy_guest`, `invalid_poppy_agent`, `poppy_guest_not_supported` (a guest joins only through `completeInteractiveLogin`) or `poppy_sign_in_required`; nothing is persisted. A signed-in agent gets a session with the same deadline as the callback gives, and no refresh token.
=======
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
>>>>>>> origin/main
   *
   * @returns A promise resolving to an object, containing the authorizationDetails (when RAR was used).
   *
   * @category Login & Logout
   */
  public async loginBackchannel(
    options: LoginBackchannelOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<ApiResponse<LoginBackchannelResult>>;
  public async loginBackchannel(
    options: LoginBackchannelOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<LoginBackchannelResult>;
  public async loginBackchannel(
    options: LoginBackchannelOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<LoginBackchannelResult | ApiResponse<LoginBackchannelResult>> {
    const scope = ensureOpenIdScope(options.authorizationParams?.scope ?? this.#options.authorizationParams?.scope);
    // The same object is sent and used to resolve the stored audience, so the two always agree.
    const authorizationParams = normalizeNullParams(options.authorizationParams);
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;

    if (options.fullResponse) {
      const authJsResult = await authClient.backchannelAuthentication({
        bindingMessage: options.bindingMessage,
        loginHint: options.loginHint,
        authorizationParams: { ...authorizationParams, scope },
        fullResponse: true as const,
      }, requestOptions);
      tokenEndpointResponse = authJsResult.data;
      response = authJsResult.response;
    } else {
      tokenEndpointResponse = await authClient.backchannelAuthentication({
        bindingMessage: options.bindingMessage,
        loginHint: options.loginHint,
        authorizationParams: {
          ...authorizationParams,
          scope,
        },
      }, requestOptions);
    }

    const audience = this.#options.authorizationParams?.audience ?? 'default';

<<<<<<< origin/beta
    // With the `poppy` option, the guard runs before anything is written. A login that it refuses throws, and a signed-in
    // agent is saved there, with the same state and cap as in the callback.
    const poppy = await this.#completePoppyLogin(
      tokenEndpointResponse,
      { audience, domain, callback: false },
      storeOptions
=======
    // Stored under the audience auth-js sent: it merges the client's and the call's `authorizationParams` and drops
    // nullish values, so an `audience` key in the call wins even when it means no audience, as in `resolveAudience`.
    // An empty audience is still sent, but stored under 'default'.
    const audience = resolveAudience(this.#options.authorizationParams, authorizationParams);
    const stateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audienceLabel(audience), existingStateData, tokenEndpointResponse, {
          domain,
          login: true,
          requestedScope: scope,
        }),
        tokenEndpointResponse.claims
      ),
      tokenEndpointResponse,
      loginOptions
>>>>>>> origin/main
    );

    if (!poppy) {
      const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

      const stateData = applySessionExpiryAtLogin(
        updateStateData(audience, this.#existingForLogin(existingStateData), tokenEndpointResponse, { domain }),
        tokenEndpointResponse.claims
      );

      await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
      await this.#clearAnonymousSessionAfterLogin(storeOptions);
    }

    const result: LoginBackchannelResult = {
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
    };

    if (options.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: result, response };
    }
    return result;
  }

  /**
   * Starts a passwordless flow by sending a one-time code (OTP) or a magic link.
   *
   * Discriminated on `connection` (and, for email, `send`) to mirror the
   * `@auth0/nextjs-auth0` `passwordless.start()` surface:
   * - `{ connection: 'email' }` / `{ connection: 'email', send: 'code' }` — email OTP
   * - `{ connection: 'email', send: 'link', redirectUri }` — email magic link
   * - `{ connection: 'sms' }` — SMS OTP
   *
   * OTP modes are a stateless passthrough to the Authentication API (no session, no transaction);
   * complete them with {@link ServerClient#completePasswordless}.
   *
   * Magic-link mode is stateful: the SDK generates an opaque anti-forgery `state`, sends the link
   * with the OAuth parameters embedded (`redirect_uri`, `response_type=code`, `scope`, `state`),
   * and persists a transaction carrying that `state`. NO PKCE challenge is registered, so the
   * transaction holds no `codeVerifier`. Complete it with
   * {@link ServerClient#completePasswordlessMagicLink}. Requires the tenant setting
   * `allow_magiclink_verify_without_session: true` for server-side completion.
   *
   * @param options Discriminated start options.
   * @param storeOptions Optional options passed to the resolver / stores.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the `/passwordless/start` request.
   *
   * @throws {PasswordlessStartError} If the request fails, or if a magic link is requested without a `redirectUri`.
   *
   * @example
   * // Email OTP
   * await serverClient.startPasswordless({ connection: 'email', email: 'user@example.com' });
   * // SMS OTP
   * await serverClient.startPasswordless({ connection: 'sms', phoneNumber: '+14155550100' });
   * // Email magic link
   * await serverClient.startPasswordless({
   *   connection: 'email',
   *   email: 'user@example.com',
   *   send: 'link',
   *   redirectUri: 'https://app.example.com/auth/callback',
   * });
   *
   * @category Passwordless
   */
  public async startPasswordless(
    options: StartPasswordlessOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<void> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    if (options.connection === 'sms') {
      await authClient.passwordless.sendSms(
        {
          phoneNumber: options.phoneNumber,
          language: options.language,
        },
        requestOptions
      );
      return;
    }

    // Email OTP
    if (options.send !== 'link') {
      await authClient.passwordless.sendEmail(
        {
          email: options.email,
          send: 'code',
          language: options.language,
        },
        requestOptions
      );
      return;
    }

    // Email magic link (stateful)
    if (!options.redirectUri || typeof options.redirectUri !== 'string') {
      throw new PasswordlessStartError('redirectUri is required to start a passwordless magic-link login.');
    }

    const state = crypto.randomUUID();
    const scope = ensureOpenIdScope(options.scope ?? this.#options.authorizationParams?.scope);
    // One effective audience, sent in the link and stored in the transaction, so the token is filed under the audience
    // Auth0 issues it for. A top-level `audience` key is final, also when it is `undefined`, `null` or `''` (no
    // audience). Without the key, the client's audience is used, and then `authParams.audience`.
    const audience =
      'audience' in options
        ? resolveAudienceOption(options, undefined)
        : (normalizeAudience(this.#options.authorizationParams?.audience) ??
          normalizeAudience(options.authParams?.audience));

    await authClient.passwordless.sendEmail(
      {
        email: options.email,
        send: 'link',
        language: options.language,
        authParams: {
          ...options.authParams,
          redirect_uri: options.redirectUri,
          response_type: 'code',
          scope,
          audience,
          state,
        },
      },
      requestOptions
    );

    const transactionState: TransactionData = {
      audience,
      domain,
      scope,
      state,
    };
    if (this.#enableParallelTransactions) {
      transactionState.expiresAt = Math.floor(Date.now() / 1000) + TRANSACTION_LIFETIME;
    }

    // A magic link always carries a `state`, so in parallel mode its transaction is state-scoped like an
    // interactive login's, and concurrent magic links do not overwrite one another.
    await this.#transactionStore.set(this.#txnIdentifier(state), transactionState, false, storeOptions);
  }

  /**
   * Completes a passwordless OTP login and persists the resulting session.
   *
   * Discriminated on `connection` to mirror the `@auth0/nextjs-auth0` `passwordless.verify()`
   * surface. Non-redirect flow: no PKCE and no transaction store (mirrors
   * {@link ServerClient#loginBackchannel}). The `openid` scope is always ensured by this layer.
   *
   * Note: the state store is read-then-written; if your deployment performs concurrent
   * logins for the same session identifier, use a state store with atomic/serializable
   * writes to avoid last-write-wins races.
   *
   * @param options Discriminated completion options (`connection`, identifier, `verificationCode`).
   * @param storeOptions Optional options passed to the resolver / stores.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token request; with `dpopKeyPair` it carries a DPoP proof.
   * @param loginOptions Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteLoginOptions}.
   *
   * @throws {PasswordlessVerifyError} If the code is invalid, expired, or rate-limited. When the
   * @throws {PoppyError} With the `poppy` option, when the login is refused (see `completeInteractiveLogin`): `invalid_poppy_guest`, `invalid_poppy_agent`, `poppy_guest_not_supported` (a guest joins only through `completeInteractiveLogin`) or `poppy_sign_in_required`; nothing is persisted. A signed-in agent gets a session with the same deadline as the callback gives, and no refresh token.
   *   connection requires MFA, the server responds with `mfa_required`; narrow the thrown error
   *   with `isMfaRequiredError(error)` to read `cause.mfa_token`.
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted.
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns A promise resolving to the authorizationDetails (when RAR was used).
   *
   * @category Passwordless
   */
  public async completePasswordless(
    options: CompletePasswordlessOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<ApiResponse<CompletePasswordlessResult>>;
  public async completePasswordless(
    options: CompletePasswordlessOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<CompletePasswordlessResult>;
  public async completePasswordless(
    options: CompletePasswordlessOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<CompletePasswordlessResult | ApiResponse<CompletePasswordlessResult>> {
    const scope = ensureOpenIdScope(options.authorizationParams?.scope ?? this.#options.authorizationParams?.scope);
    const audience = resolveAudience(this.#options.authorizationParams, options.authorizationParams);
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;

    if (options.fullResponse) {
      const authJsResult =
        options.connection === 'sms'
          ? await authClient.getTokenByPasswordlessSms({
              phoneNumber: options.phoneNumber,
              code: options.verificationCode,
              audience,
              scope,
              fullResponse: true as const,
            }, requestOptions)
          : await authClient.getTokenByPasswordlessEmail({
              email: options.email,
              code: options.verificationCode,
              audience,
              scope,
              fullResponse: true as const,
            }, requestOptions);
      tokenEndpointResponse = authJsResult.data;
      response = authJsResult.response;
    } else {
      tokenEndpointResponse =
        options.connection === 'sms'
          ? await authClient.getTokenByPasswordlessSms({
              phoneNumber: options.phoneNumber,
              code: options.verificationCode,
              audience,
              scope,
            }, requestOptions)
          : await authClient.getTokenByPasswordlessEmail({
              email: options.email,
              code: options.verificationCode,
              audience,
              scope,
            }, requestOptions);
    }

    const sessionAudience = this.#options.authorizationParams?.audience ?? 'default';

<<<<<<< origin/beta
    // With the `poppy` option, the guard runs before anything is written. A login that it refuses throws, and a signed-in
    // agent is saved there, with the same state and cap as in the callback.
    const poppy = await this.#completePoppyLogin(
      tokenEndpointResponse,
      { audience: sessionAudience, domain, callback: false },
      storeOptions
=======
    // Stored under the audience that was sent.
    const stateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audienceLabel(audience), existingStateData, tokenEndpointResponse, {
          domain,
          login: true,
          requestedScope: scope,
        }),
        tokenEndpointResponse.claims
      ),
      tokenEndpointResponse,
      loginOptions
>>>>>>> origin/main
    );

    if (!poppy) {
      const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

      const stateData = updateStateData(
        sessionAudience,
        this.#existingForLogin(existingStateData),
        tokenEndpointResponse,
        { domain }
      );

      await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
      await this.#clearAnonymousSessionAfterLogin(storeOptions);
    }

    const result: CompletePasswordlessResult = {
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
    };

    if (options.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: result, response };
    }
    return result;
  }

  /**
   * Completes a passwordless magic-link login and persists the resulting session.
   *
   * Loads the transaction persisted by {@link ServerClient#startPasswordless} (magic-link mode), validates the
   * `state` returned on the callback URL against the stored `state` (anti-forgery binding), exchanges
   * the authorization code WITHOUT PKCE, writes the session, and deletes the transaction. The existing
   * interactive login path ({@link ServerClient#completeInteractiveLogin}) is not used.
   *
   * @param url The callback URL containing the authorization `code` and `state`.
   * @param storeOptions Optional options passed to the resolver / stores.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the code exchange; with `dpopKeyPair` the exchange carries a DPoP proof.
   * @param loginOptions Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteLoginOptions}.
   *
<<<<<<< origin/beta
   * @throws {MissingTransactionError} If no magic-link transaction was found.
   * @throws {PasswordlessVerifyError} If the returned `state` is missing or does not match.
   * @throws {TokenByCodeError} If the token exchange fails.
   * @throws {PoppyError} With the `poppy` option, when the login is refused (see `completeInteractiveLogin`): `invalid_poppy_guest`, `invalid_poppy_agent`, `poppy_guest_not_supported` (a guest joins only through `completeInteractiveLogin`) or `poppy_sign_in_required`; nothing is persisted. A signed-in agent gets a session with the same deadline as the callback gives, and no refresh token.
=======
   * @throws {MissingTransactionError} If no magic-link transaction was found. With `enableParallelTransactions`
   *   on, the transaction is looked up by the callback's `state`, so a callback whose `state` is missing,
   *   malformed or unknown throws this instead of `PasswordlessVerifyError`.
   * @throws {PasswordlessVerifyError} If the returned `state` is missing or does not match the stored one. With
   *   `enableParallelTransactions` on, only when a transaction was found under the fixed identifier.
   * @throws {TokenByCodeError} If the token exchange fails. With `enableParallelTransactions`, the transaction is
   *   then deleted.
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted. The spent transaction is deleted
   *   first.
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted. The spent
   *   transaction is already deleted at that point.
>>>>>>> origin/main
   *
   * @returns A promise resolving to the authorizationDetails (when RAR was used).
   *
   * @example
   * const result = await serverClient.completePasswordlessMagicLink(callbackUrl, storeOptions);
   *
   * @category Passwordless
   */
  public async completePasswordlessMagicLink(
    url: URL,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<CompletePasswordlessResult> {
    // With `enableParallelTransactions` the transaction is kept under its `state`, as for completeInteractiveLogin.
    // Without it (or with no `state` on the callback) it is the fixed identifier, and the check below rejects it.
    const returnedState = url.searchParams.get('state');
    const { identifier: transactionIdentifier, transactionData } = await this.#getTransaction(
      returnedState,
      storeOptions
    );

    if (!transactionData) {
      throw new MissingTransactionError();
    }

    // TransactionData.state is `unknown` ([key: string]: unknown); validate the type
    // rather than assert it, so a non-string state (e.g. number from a custom store)
    // falls through to the mismatch branch instead of comparing wrongly. In parallel mode
    // the identifier already binds the transaction to `returnedState`; the check stays as a guard.
    const expectedState = typeof transactionData.state === 'string' ? transactionData.state : undefined;
    if (!returnedState || !expectedState || returnedState !== expectedState) {
      throw new PasswordlessVerifyError('State mismatch on magic-link callback');
    }

    const domain = transactionData.domain ?? (await this.#resolveDomain(storeOptions));
    const authClient = this.#getAuthClient(domain);

    // Belt-and-suspenders: `expectedState` is re-validated inside getTokenByMagicLinkCode
    // (openid-client's anti-forgery binding). This is intentionally redundant with the
    // manual check above — do not remove one without auditing the other.
    let tokenEndpointResponse: TokenResponse;
    try {
      tokenEndpointResponse = await authClient.getTokenByMagicLinkCode(url, { expectedState }, requestOptions);
    } catch (e) {
      // As in completeInteractiveLogin: with `enableParallelTransactions`, a failed callback can't be completed
      // again, so its transaction goes. Without the flag it is left, as before.
      if (this.#enableParallelTransactions) {
        try {
          await this.#transactionStore.delete(transactionIdentifier, storeOptions);
        } catch {
          // Best effort: the exchange error is the one the caller needs.
        }
      }
      throw e;
    }

    // The transaction is single-use and spent once the code is exchanged. Delete it now, before the
    // session-expiry check below can throw, so a born-expired login does not leave it behind until its
    // TTL. Best effort, as in the passkey client: the tokens are already issued, so a failing store must
    // not cost the user this login.
    try {
      await this.#transactionStore.delete(transactionIdentifier, storeOptions);
    } catch {
      // see above
    }

    const audience = transactionData.audience ?? 'default';

<<<<<<< origin/beta
    // With the `poppy` option, the guard runs before anything is written. A login that it refuses throws, and a signed-in
    // agent is saved there, with the same state and cap as in the callback.
    const poppy = await this.#completePoppyLogin(
      tokenEndpointResponse,
      { audience, domain, callback: false },
      storeOptions
    );

    if (!poppy) {
      const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

      const stateData = updateStateData(audience, this.#existingForLogin(existingStateData), tokenEndpointResponse, {
        domain,
      });

      await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
      // Directly after the user session is written, as on every other login path, so a
      // transaction store that fails to clean up cannot leave the anonymous session behind too.
      await this.#clearAnonymousSessionAfterLogin(storeOptions);
    }

    await this.#transactionStore.delete(this.#transactionStoreIdentifier, storeOptions);
=======
    const stateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audienceLabel(transactionData.audience), existingStateData, tokenEndpointResponse, {
          domain,
          login: true,
          requestedScope: transactionData.scope,
        }),
        tokenEndpointResponse.claims
      ),
      tokenEndpointResponse,
      loginOptions
    );

    await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
    // Directly after the user session is written, as on every other login path.
    await this.#clearAnonymousSessionAfterLogin(storeOptions);
>>>>>>> origin/main

    return {
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
    };
  }

  /**
   * Requests a database-connection passwordless OTP challenge (email or phone).
   *
   * This is step 1 of the embedded database-connection passwordless flow: it sends an OTP to the
   * user for a database connection configured with `email_otp` or `phone_otp`, and returns an opaque
   * `authSession` to pass to {@link ServerClient#completePasswordlessDbConnection}. No session is
   * written here — a challenge produces no tokens.
   *
   * The options are discriminated on the destination field: pass `phoneNumber` for a phone challenge,
   * `email` for an email challenge.
   *
   * @param options Either {@link ChallengeWithEmailOptions} or {@link ChallengeWithPhoneNumberOptions}.
   * @param storeOptions Optional options passed to the resolver / stores. Accepted so the domain
   *   resolves correctly in resolver (multi-tenant) mode, even though nothing is written.
   * @param requestOptions Optional per-request options (signal, headers, customFetch).
   *
   * @throws {PasswordlessChallengeError} If the challenge request fails.
   *
   * @returns A promise resolving to a {@link PasswordlessChallenge} (`{ authSession }`).
   *
   * @category Passwordless
   */
  public async challengePasswordlessDbConnection(
    options: ChallengeWithEmailOptions | ChallengeWithPhoneNumberOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<PasswordlessChallenge> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    // Narrow on the destination field; there is no shared discriminant. An explicit
    // `phoneNumber: undefined` (e.g. from a spread) must not select the phone path.
    if ('phoneNumber' in options && options.phoneNumber !== undefined) {
      return authClient.passwordless.challengeWithPhoneNumber(options, requestOptions);
    }
    return authClient.passwordless.challengeWithEmail(options as ChallengeWithEmailOptions, requestOptions);
  }

  /**
   * Completes a database-connection passwordless OTP login and persists the resulting session.
   *
   * This is step 2 of the embedded database-connection passwordless flow: it submits the
   * `authSession` returned by {@link ServerClient#challengePasswordlessDbConnection} together with the
   * user-entered `otp` to the token endpoint (grant type
   * `http://auth0.com/oauth/grant-type/passwordless/otp`), writes the resulting tokens as a fresh
   * session, and returns the `authorizationDetails` (when RAR was used).
   *
   * Like the other login methods, `openid` is always included in the requested scope (added to
   * `options.scope`, or to the client's `authorizationParams.scope` when the call has none, when missing), so the response carries an ID token for the session's `user`.
   *
   * @param options {@link TokenByPasswordlessDbConnectionOptions} (`{ authSession, otp, scope?, audience? }`).
   * @param storeOptions Optional options passed to the resolver / stores.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token request; with `dpopKeyPair` the token request carries a DPoP proof.
   * @param loginOptions Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteLoginOptions}.
   *   Applied to the token request.
   *
   * @throws {PasswordlessDbGetTokenError} If the OTP is invalid, expired, or rate-limited. When the
   *   connection requires a further factor, the server responds with `mfa_required`; narrow the thrown
   *   error with `isMfaRequiredError(error)` to read `cause.mfa_token` and continue via `serverClient.mfa`.
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted.
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns A promise resolving to the authorizationDetails (when RAR was used).
   *
   * @category Passwordless
   */
  public async completePasswordlessDbConnection(
    options: TokenByPasswordlessDbConnectionOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<ApiResponse<CompletePasswordlessResult>>;
  public async completePasswordlessDbConnection(
    options: TokenByPasswordlessDbConnectionOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<CompletePasswordlessResult>;
  public async completePasswordlessDbConnection(
    options: TokenByPasswordlessDbConnectionOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<CompletePasswordlessResult | ApiResponse<CompletePasswordlessResult>> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    // The core exchange does not inject `openid`; ensure it here so an ID token (and its claims) always
    // comes back, otherwise a login could be merged into another user's existing session.
    const scope = ensureOpenIdScope(options.scope ?? this.#options.authorizationParams?.scope);
    // Request and store the same audience, like the passkey client does: an `audience` key on the call wins, also when it
    // is empty (no audience), else the client's. The request must carry it, because the token endpoint only adds it when
    // it is set.
    const audience = resolveAudienceOption(options, this.#options.authorizationParams?.audience);
    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;

    if (options.fullResponse) {
      const res = await authClient.passwordless.getTokenByPasswordlessDbConnection(
        { ...options, scope, audience, fullResponse: true as const },
        requestOptions
      );
      tokenEndpointResponse = res.data;
      response = res.response;
    } else {
      tokenEndpointResponse = await authClient.passwordless.getTokenByPasswordlessDbConnection(
        { ...options, scope, audience },
        requestOptions
      );
    }

    const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    // A login like the others: its token set goes first with the scope it asked for as the key, the identity comes from
    // its ID token, the session-expiry ceiling is stamped, and `beforeSessionSaved` runs last. The label `'default'` is
    // never sent.
    const stateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audienceLabel(audience), existingStateData, tokenEndpointResponse, {
          domain,
          login: true,
          requestedScope: scope,
        }),
        tokenEndpointResponse.claims
      ),
      tokenEndpointResponse,
      loginOptions
    );

    await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
    await this.#clearAnonymousSessionAfterLogin(storeOptions);

    const result: CompletePasswordlessResult = {
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
    };

    if (options.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: result, response };
    }
    return result;
  }

  /**
   * Retrieves the user from the store, or undefined if no user found.
   *
   * The user is the one from the claims of the ID token at login. When the SDK refreshes the tokens (see
   * `getAccessToken()`), the user follows the claims of the refreshed ID token, so a change to the profile in Auth0
   * shows up the next time the tokens are refreshed. The claims about the login that started the session (`sid`,
   * `auth_time`, `amr`, `acr`, `nonce`, `session_expiry` and `act`) keep their values from that login, because a
   * refresh is not a new login. `iat` and `exp` belong to the latest ID token, so use `auth_time`, when it is present,
   * for the time of the login. Every refresh that returns an ID token writes the claims it carries over the user, also
   * one for another `audience` or for less scope than the login; a claim it does not carry keeps its value.
   *
   * This does not accept `RequestOptions`. It is a pure read from the state store and makes no
   * network call, so a per-request `signal`/`headers`/`customFetch` could not take effect. The
   * exclusion is deliberate: a parameter that can never do anything costs the public surface more
   * than the asymmetry with `getAccessToken`/`getAccessTokenForConnection`/`revokeRefreshToken` does.
   *
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @returns The user, or undefined if no user found in the store.
   *
   * @category Session
   */
  public async getUser(storeOptions?: TStoreOptions) {
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    if (!stateData) {
      return;
    }

    if (this.#isResolverMode()) {
      const isCurrentDomain = await this.#isSessionForCurrentDomain(stateData, storeOptions);
      if (!isCurrentDomain) {
        return;
      }
    }

    if (isSessionExpiryReached(stateData.sessionExpiresAt)) {
      await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
      return;
    }

    return stateData.user;
  }

  /**
   * Retrieve the user session from the store, or undefined if no session found.
   * The `user` of the session is kept up to date when the tokens are refreshed, see `getUser()`.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @returns The session or undefined if no session found in the store.
   *
   * @category Session
   */
  public async getSession(storeOptions?: TStoreOptions): Promise<SessionData | undefined> {
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    if (stateData) {
      if (this.#isResolverMode()) {
        const isCurrentDomain = await this.#isSessionForCurrentDomain(stateData, storeOptions);
        if (!isCurrentDomain) {
          return;
        }
      }

      if (isSessionExpiryReached(stateData.sessionExpiresAt)) {
        await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
        return;
      }

      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { internal, ...sessionData } = stateData;
      return sessionData;
    }
  }

  /**
   * Retrieves the OIDC UserInfo claims for a given access token.
   *
   * The access token must be supplied explicitly by the caller. This method does NOT read
   * the token from the session and does NOT trigger a refresh. The token must be accepted by
   * the `/userinfo` endpoint:
   * - Without Multi-Resource Refresh Tokens (MRRT): pass a default OIDC access token, one
   *   obtained without an explicit `audience` parameter.
   * - With MRRT: tokens are audience-bound, so request the userinfo endpoint as the audience
   *   (e.g. `https://<domain>/userinfo`) when obtaining the token. A token bound to a
   *   different resource-server audience is rejected by `/userinfo`.
   *
   * `/userinfo` is a bearer-protected resource and requires no client authentication, so this
   * works for public clients: the supplied access token is the only credential used.
   *
   * @param options Options containing the access token and an optional expected subject
   *                for OIDC subject-consistency validation.
   * @param storeOptions Optional store options, used to resolve the domain in resolver mode.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair) forwarded
   *                to the underlying `/userinfo` request. With `dpopKeyPair` the request uses the `DPoP` scheme with a
   *                proof, so pass it only for a DPoP-bound access token (`token_type` `DPoP`): a Bearer token sent this way
   *                is rejected (401). Auth0 returns a Bearer token when the API does not have DPoP enabled.
   * @throws {UserInfoError} When the `/userinfo` request fails or the subject check fails.
   * @returns A Promise resolving to the UserInfo claims.
   *
   * @category Session
   */
  public async getUserInfo(
    options: GetUserInfoOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<UserInfoResponse> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);
    return authClient.getUserInfo(options, requestOptions);
  }

  // TEMPORARY: Overloads for backwards compatibility in minor version.
  // In the next major version, remove the first overload and use only the second signature.
  //
  // `requestOptions` is intentionally exposed ONLY on the second (options) overload. The first
  // overload is the legacy store-options-only form, slated for removal in the next major; it is
  // not extended. `options` on the second overload is required, so `getAccessToken(undefined, x)`
  // does not type-check — there is no ambiguous 2-arg call that could misroute `requestOptions`.
  // Callers wanting per-request options use the options form:
  // `getAccessToken({ audience }, storeOptions, requestOptions)`. A cache hit returns before any
  // network call, so `requestOptions` (including `signal`) is a documented no-op on that path.
  // `hooks` follows the same rule: options form only.
  public async getAccessToken(
    options: GetAccessTokenOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    hooks?: GetAccessTokenHooks
  ): Promise<ApiResponse<TokenSet>>;
  public async getAccessToken(storeOptions?: TStoreOptions): Promise<TokenSet>;
  public async getAccessToken(
    options: GetAccessTokenOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    hooks?: GetAccessTokenHooks
  ): Promise<TokenSet>;
  /**
   * Retrieves the access token from the store, or calls Auth0 when the access token is expired and a refresh token is available in the store.
   * Also updates the store when a new token was retrieved from Auth0.
   *
   * When `options.audience` and/or `options.scope` are provided, the SDK uses the session's refresh token to
   * request an access token for that audience/scope (Multi-Resource Refresh Tokens). `options.scope` is merged
   * with the configured scope (`authorizationParams.scope`), and the merged scope is sent, unless
   * `options.mergeScopes` is `false`. Only what the call passes is sent, as nextjs-auth0 sends it: without
   * `options.audience` no audience is sent, and without `options.scope` no scope is sent, so Auth0 keeps the scope of
   * the grant instead of narrowing it to the configured one. Tokens are cached per audience and the scope asked for
   * (the configured scope, merged with `options.scope`), so a token is served again for the same ask even when Auth0
   * granted fewer scopes; the returned `scope` is always what Auth0 granted.
   *
   * When the call refreshes and Auth0 returns an ID token, its profile claims are written to the user of the session,
   * and the claims it does not carry keep their values. The claims about the login that started the session (`sid`,
   * `auth_time`, `amr`, `acr`, `nonce`, `session_expiry` and `act`) are the exception: they keep their values from
   * that login. See `getUser()`.
   *
   * When `options.fullResponse` is `true`, the method returns an {@link ApiResponse} envelope containing both
   * the token set and the raw {@link Response} from the token endpoint. The cache is bypassed in this case,
   * forcing a refresh-token call even when a valid cached token exists, because the `Response` can only be
   * produced by a live HTTP call.
   *
   * When `options.refresh` is `true`, the cache is skipped and the refresh token is exchanged, even when a
   * valid cached token exists.
   *
   * A cached token is served while it has more than `tokenRefreshBuffer` seconds left (see
   * {@link ServerClientOptions.tokenRefreshBuffer}).
   *
   * @param options Optional options for requesting a specific audience/scope, skipping the cache or enabling full response.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Only supported with the options form (second overload). A cache hit returns before any network call, so `requestOptions` (including `signal`) is a no-op on that path; it applies only to the refresh-token exchange on a cache miss; with `dpopKeyPair` the token request carries a DPoP proof. Pass the same key pair as at login, or a refresh sends no proof and returns a Bearer token that replaces the stored DPoP token.
   * @param hooks Optional hooks. `beforeSessionSaved` runs after a refresh, before the new state is saved; see {@link GetAccessTokenHooks}. Only supported with the options form.
   *
   * @remarks
   * Legacy single-argument form: `getAccessToken(storeOptions?)`. If your `TStoreOptions` type
   * contains `audience`, `scope`, `mergeScopes`, `fullResponse` or `refresh` keys, use the explicit two-argument form instead:
   * `getAccessToken({}, storeOptions)` to avoid call-site routing ambiguity.
   *
   * @throws {TokenByRefreshTokenError} If the refresh token was not found, if no `audience` was passed and the session's refresh token belongs to another login than the latest (raised before any refresh), or there was an issue requesting the access token. When the cause is `mfa_required`, use `isMfaRequiredError(error)` to narrow the error and read `cause.mfa_token`.
   * @throws {SessionExpiredError} When the session's `session_expiry` ceiling has been reached; the session is cleared and no refresh is attempted — the user must re-authenticate.
   * @throws {Error} Any error thrown by `hooks.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
   *
   * @returns The Token Set when `fullResponse` is omitted, or an {@link ApiResponse} envelope when `fullResponse: true`.
   *
   * @category Access Tokens
   */
  public async getAccessToken(
    tokenOptionsOrStoreOptions?: (GetAccessTokenOptions & FullResponseOption) | TStoreOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    hooks?: GetAccessTokenHooks
  ): Promise<TokenSet | ApiResponse<TokenSet>> {
    // TEMPORARY: Detect if first arg is GetAccessTokenOptions (has audience/scope)
    // or storeOptions (old behavior). Remove in next major version.
    const hasTokenOptions =
      // If second arg exists, first arg must be GetAccessTokenOptions
      storeOptions !== undefined ||
      // OR if first arg has audience, scope, mergeScopes, fullResponse or refresh properties
      (!!tokenOptionsOrStoreOptions &&
        typeof tokenOptionsOrStoreOptions === 'object' &&
        ('audience' in tokenOptionsOrStoreOptions ||
         'scope' in tokenOptionsOrStoreOptions ||
         'mergeScopes' in tokenOptionsOrStoreOptions ||
         'fullResponse' in tokenOptionsOrStoreOptions ||
         'refresh' in tokenOptionsOrStoreOptions));

    const [resolvedOptions, resolvedStoreOptions] = hasTokenOptions
      ? [tokenOptionsOrStoreOptions as GetAccessTokenOptions & FullResponseOption, storeOptions]
      : [undefined, tokenOptionsOrStoreOptions as TStoreOptions];

    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, resolvedStoreOptions);
    // Only an explicit audience is sent to Auth0. Without one, the latest login's token set (`tokenSets[0]`) is
    // served, and a refresh requests no audience. `'default'` is only a synthetic cache key, never sent.
    const requestedAudience = resolveAudienceOption(resolvedOptions, undefined);
    // Read from the session whose refresh token is sent below, so a login that lands during the refresh cannot change
    // it. `undefined` when the session does not know it (a session from before it was recorded).
    const refreshTokenAudience = getRefreshTokenAudience(stateData);
    const audience =
      requestedAudience ??
      stateData?.tokenSets[0]?.audience ??
      normalizeAudience(this.#options.authorizationParams?.audience) ??
      DEFAULT_AUDIENCE_LABEL;
    // The scope asked for, as nextjs-auth0 computes it: the call's scope merged with the configured one, or
    // the call's scope alone with `mergeScopes: false`. It is the lookup key and is saved with the new token.
    const configuredScope = this.#options.authorizationParams?.scope;
    const callScope = resolvedOptions?.scope;
    const scope =
      (callScope && resolvedOptions?.mergeScopes === false ? callScope : mergeScopes(configuredScope, callScope)) ||
      undefined;
    // What is sent on a refresh is only what the caller asked for, as nextjs-auth0 sends it: the merged scope when the call
    // has a scope, and no scope otherwise, so a refresh for another audience, or a `refresh: true` without a scope, does not
    // ask for the configured scope. With no scope, Auth0 keeps the scope of the grant.
    const sentScope = callScope ? scope : undefined;

    const sessionDomain = stateData ? this.#getSessionDomain(stateData) : this.#staticDomain;
    if (this.#isResolverMode()) {
      if (!stateData) {
        throw new MissingSessionError('Unable to retrieve access token without a logged in user.');
      }
      if (!sessionDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
      const resolvedDomain = await this.#resolveDomain(resolvedStoreOptions);
      if (sessionDomain !== resolvedDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
    }

    if (stateData && isSessionExpiryReached(stateData.sessionExpiresAt)) {
      await this.#stateStore.delete(this.#stateStoreIdentifier, resolvedStoreOptions);
      throw new SessionExpiredError();
    }

    // The buffer moves a refresh earlier, so it only applies when this call can refresh: the session has a refresh
    // token and, without an `audience`, that token is not known to belong to another audience (that refresh is refused
    // below). Otherwise a cached token is served until it expires, as `getAccessTokenForConnection()` and nextjs-auth0 do.
    const refreshRefused = !requestedAudience && !!refreshTokenAudience && refreshTokenAudience !== audience;
    const refreshBuffer = stateData?.refreshToken && !refreshRefused ? this.#tokenRefreshBuffer : 0;
    const tokenSetIndex = stateData ? findTokenSetIndex(stateData.tokenSets, audience, scope, refreshBuffer) : -1;
    const tokenSet = tokenSetIndex === -1 ? undefined : stateData?.tokenSets[tokenSetIndex];

    if (tokenSet && tokenSet.expiresAt > Date.now() / 1000 + refreshBuffer) {
      // Cache bypass: fullResponse requires a live HTTP Response; cache hits cannot produce one.
      // `refresh` asks for a new token explicitly.
      if (!resolvedOptions?.fullResponse && !resolvedOptions?.refresh) {
        // `requestedScope` is the session's cache key; the application gets the granted `scope` only.
        // eslint-disable-next-line @typescript-eslint/no-unused-vars
        const { requestedScope, ...cachedTokenSet } = tokenSet;
        return cachedTokenSet;
      }
      // Fall through to refresh-token call below.
    }

    // A call without an audience asks for the latest login's token. A refresh that sends no audience is issued for the
    // refresh token's audience, so when that is known to be another login's (the latest login returned no refresh
    // token), the latest login's token cannot be refreshed. Fail as for a missing refresh token, rather than refresh
    // and return another API's token. Only a session that does not know its refresh token's audience still refreshes.
    if (refreshRefused) {
      throw new TokenByRefreshTokenError(
        "The access token has expired and the session's refresh token belongs to another audience. Pass `audience` to get a token for a specific API, or the user needs to re-authenticate."
      );
    }

    if (!stateData?.refreshToken) {
      throw new TokenByRefreshTokenError(
        tokenSet
          ? 'The access token has expired and a refresh token was not provided. The user needs to re-authenticate.'
          : 'No access token found and a refresh token was not provided. The user needs to re-authenticate.'
      );
    }

    const domainForSession = sessionDomain!;
    const tokenByRefreshTokenOptions: TokenByRefreshTokenOptions = {
      refreshToken: stateData.refreshToken,
      // Only what the caller asked for is sent. The audience is sent only when the caller passed one: the synthetic
      // 'default' cache key and the latest login's audience never are. A call's scope is sent merged with the
      // configured one, as nextjs-auth0 sends it, and no scope is sent when the call has none.
      ...(requestedAudience && { audience: requestedAudience }),
      ...(sentScope && { scope: sentScope }),
    };

    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;

    if (resolvedOptions?.fullResponse) {
      const authJsResult = await this.#getAuthClient(domainForSession).getTokenByRefreshToken({
        ...tokenByRefreshTokenOptions,
        fullResponse: true as const,
      } as TokenByRefreshTokenOptions & { fullResponse: true }, requestOptions);
      tokenEndpointResponse = authJsResult.data;
      response = authJsResult.response;
    } else {
      tokenEndpointResponse =
        await this.#getAuthClient(domainForSession).getTokenByRefreshToken(tokenByRefreshTokenOptions, requestOptions);
    }

    const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, resolvedStoreOptions);
    // No session now means a logout deleted it during the refresh: return the tokens, but do not save
    // a new session, which would undo the logout.
    if (existingStateData) {
      // A rotated refresh token keeps the audience of the one sent, so pass it on. When it is not known, the rotated
      // token is stored without one, rather than with the guess above.
      let updatedStateData = updateStateData(audience, existingStateData, tokenEndpointResponse, {
        domain: domainForSession,
        requestedScope: scope,
        // The user takes the claims of the new ID token and keeps the ones it does not carry, so a refresh for
        // another audience or for less scope than the login never removes a claim.
        syncUser: true,
        refreshTokenAudience,
      });

      // Not wrapped: an error thrown by the hook reaches the caller unchanged, and nothing is saved.
      let save = true;
      if (hooks?.beforeSessionSaved) {
        updatedStateData = await hooks.beforeSessionSaved(updatedStateData, {
          idTokenClaims: tokenEndpointResponse.claims as Record<string, unknown> | undefined,
          // A copy, so a hook that changes the new state, which shares objects with it, cannot change it.
          previousStateData: structuredClone(existingStateData),
        });
        save = await this.#isSessionUnchanged(existingStateData, resolvedStoreOptions);
      }

      if (save) {
        await this.#stateStore.set(this.#stateStoreIdentifier, updatedStateData, false, resolvedStoreOptions);
      }
    }

    const returnTokenSet: TokenSet = {
      accessToken: tokenEndpointResponse.accessToken,
      scope: tokenEndpointResponse.scope,
      expiresAt: tokenEndpointResponse.expiresAt,
      audience: audience,
      ...(tokenEndpointResponse.tokenType !== undefined && { tokenType: tokenEndpointResponse.tokenType }),
    };

    if (resolvedOptions?.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: returnTokenSet, response };
    }
    return returnTokenSet;
  }

  /**
   * Retrieves an access token for a connection.
   *
   * The cached token for the connection (and `loginHint`, when given) is returned while it is valid.
   * A call without `loginHint` only uses a cached token that has no `loginHint` either.
   * Otherwise the session's refresh token (or, with `subjectTokenType` set to the access token type,
   * the session's access token) is exchanged at Auth0 and the new token is saved in the session.
   * - When the session has no token to exchange, a cached token is returned until it expires,
   *   regardless of `tokenRefreshBuffer`.
   * - When the exchange fails, an expired cached token for the connection is removed from the session.
   *
   * @param options - Options for retrieving an access token for a connection.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). A cache hit returns before any network call, so `requestOptions` (including `signal`) is a no-op on that path; it applies only to the Token Vault exchange on a cache miss; with `dpopKeyPair` the token request carries a DPoP proof.
   *
   * @throws {TokenForConnectionError} If the session has no token to exchange or there was an issue requesting the access token.
   *
   * @returns The Connection Token Set, containing the access token for the connection, as well as additional information.
   *
   * @category Access Tokens
   */
  public async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<ConnectionTokenSet>>;
  public async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<ConnectionTokenSet>;
  public async getAccessTokenForConnection(
    options: AccessTokenForConnectionOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<ConnectionTokenSet | ApiResponse<ConnectionTokenSet>> {
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    const sessionDomain = stateData ? this.#getSessionDomain(stateData) : this.#staticDomain;
    if (this.#isResolverMode()) {
      if (!stateData) {
        throw new MissingSessionError('Unable to retrieve an access token for a connection without a logged in user.');
      }
      if (!sessionDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
      const resolvedDomain = await this.#resolveDomain(storeOptions);
      if (sessionDomain !== resolvedDomain) {
        throw new MissingSessionError('Session domain does not match the current domain.');
      }
    }

    // NOTE: the IPSIE `session_expiry` ceiling is intentionally NOT enforced here. Connection
    // (Token Vault) tokens are the upstream IdP's own tokens — Auth0 stores and returns them, it
    // does not mint them — so their lifetime is governed by the upstream IdP's `expires_in`, not by
    // the Auth0 app-session ceiling. Gating this path would reject a connection-token fetch that
    // should still succeed. (The ceiling IS enforced on getAccessToken/getUser/getSession and the
    // link/unlink flows, which depend on the Auth0 session itself.)
    const connectionTokenSet = stateData?.connectionTokenSets?.find((tokenSet) =>
      matchesConnectionTokenSet(tokenSet, options)
    );

    const now = Date.now() / 1000;
    const useAccessToken = options.subjectTokenType === SUBJECT_TYPE_ACCESS_TOKEN;
    const subjectToken = useAccessToken
      ? stateData?.tokenSets.find(
          // A valid token of the configured audience, under the label the logins store it under: Auth0 rejects an
          // expired subject token, so an expired one is no token to exchange.
          (tokenSet) =>
            tokenSet.audience === audienceLabel(this.#options.authorizationParams?.audience) && tokenSet.expiresAt > now
        )?.accessToken
      : stateData?.refreshToken;

    // With no token to exchange, a cached token is still usable until it expires: the buffer only
    // moves an exchange earlier.
    const refreshAt = subjectToken ? now + this.#tokenRefreshBuffer : now;
    if (connectionTokenSet && connectionTokenSet.expiresAt > refreshAt) {
      if (!options.fullResponse) {
        return connectionTokenSet;
      }
      // Fall through to token-vault call.
    }

    if (!stateData || !subjectToken) {
      throw new TokenForConnectionError(
        useAccessToken
          ? 'An access token was not found but is required to be able to retrieve an access token for a connection.'
          : 'A refresh token was not found but is required to be able to retrieve an access token for a connection.'
      );
    }

    const domainForSession = sessionDomain!;
    const tokenForConnectionOptions = {
      connection: options.connection,
      loginHint: options.loginHint,
      ...(useAccessToken ? { accessToken: subjectToken } : { refreshToken: subjectToken }),
    };
    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;

    try {
      if (options.fullResponse) {
        const authJsResult = await this.#getAuthClient(domainForSession).getTokenForConnection({
          ...tokenForConnectionOptions,
          fullResponse: true as const,
        }, requestOptions);
        tokenEndpointResponse = authJsResult.data;
        response = authJsResult.response;
      } else {
        tokenEndpointResponse = await this.#getAuthClient(domainForSession).getTokenForConnection(
          tokenForConnectionOptions,
          requestOptions
        );
      }
    } catch (e) {
      // The exchange failed, so an expired cached token for this account cannot be renewed: remove
      // it so the session does not keep carrying it. A token that is still valid (inside the buffer,
      // or with `fullResponse`) is kept. The exchange error is the one thrown, even if the save fails.
      if (e instanceof TokenForConnectionError && connectionTokenSet && connectionTokenSet.expiresAt <= Date.now() / 1000) {
        try {
          await this.#removeExpiredConnectionTokenSet(options, storeOptions);
        } catch {
          // A store that fails, also synchronously, must not replace the exchange error.
        }
      }
      throw e;
    }

    // Read the session again before saving: the exchange takes a while, and saving the copy read before it would undo
    // a logout, or put back a refresh token that another call rotated meanwhile. No session now means a logout
    // deleted it: return the token, but do not save a new session.
    const currentStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    if (currentStateData) {
      const updatedStateData = updateStateDataForConnectionTokenSet(
        options,
        {
          ...currentStateData,
          domain: currentStateData.domain ?? domainForSession,
        },
        tokenEndpointResponse
      );

      await this.#stateStore.set(this.#stateStoreIdentifier, updatedStateData, false, storeOptions);
    }

    const returnConnectionTokenSet: ConnectionTokenSet = {
      accessToken: tokenEndpointResponse.accessToken,
      scope: tokenEndpointResponse.scope,
      expiresAt: tokenEndpointResponse.expiresAt,
      connection: options.connection,
      loginHint: options.loginHint,
    };

    if (options.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: returnConnectionTokenSet, response };
    }
    return returnConnectionTokenSet;
  }

  /**
   * Revokes the refresh token stored in the current session, or an explicitly supplied token.
   *
   * In resolver mode, revocation only occurs when the session domain matches the domain resolved
   * for the current request. If the domains differ (or the session has no stored domain), the call
   * returns without revoking to avoid sending a token to the wrong tenant. This guard applies even
   * when a token is passed explicitly via `options.token`.
   *
   * @param options Optionally supply a token to revoke instead of reading from the session.
   * @param storeOptions Optional options passed to the StateStore.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the revocation request.
   *
   * @throws {MissingRequiredArgumentError} If `options.token` is an empty string.
   * @throws {MissingSessionError} If no refresh token is found in the session and none was provided.
   * @throws {TokenRevocationError} If the revocation request fails.
   *
   * @category Access Tokens
   */
  public async revokeRefreshToken(
    options: RevokeRefreshTokenOptions = {},
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<void> {
    if (options.token !== undefined && options.token.length === 0) {
      throw new MissingRequiredArgumentError('options.token must not be an empty string.');
    }

    let refreshToken = options.token;

    // Skip the store read when a token is supplied and we are in static mode:
    // stateData is only needed to look up the session token (when none is
    // supplied) or to determine the per-session domain (resolver mode only).
    const needsStateData = !refreshToken || this.#isResolverMode();
    const stateData = needsStateData
      ? await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions)
      : undefined;

    if (!refreshToken) {
      refreshToken = stateData?.refreshToken;
    }

    if (!refreshToken) {
      throw new MissingSessionError('Unable to revoke refresh token: no refresh token found in session.');
    }

    let authClient: AuthClient;
    if (this.#isResolverMode()) {
      const resolvedDomain = await this.#resolveDomain(storeOptions);
      const sessionDomain = stateData ? this.#getSessionDomain(stateData) : undefined;
      if (stateData && sessionDomain !== resolvedDomain) {
        // Session exists but its domain is unknown or belongs to a different tenant; do not revoke.
        return;
      }
      authClient = this.#getAuthClient(sessionDomain ?? resolvedDomain);
    } else {
      authClient = this.authClient;
    }

    await authClient.revokeToken({ token: refreshToken, tokenTypeHint: 'refresh_token' }, requestOptions);
  }

  /**
   * Logs the user out and returns a URL to redirect the user-agent to after they log out.
   *
   * Clears the anonymous session as well, whenever an `anonymousStore` is configured. Logging
   * out means the visitor is done, so leaving a 30-day anonymous credential behind in a
   * cookie would be surprising, and `anonymous.getAccessToken()` would keep working right
   * after the user logged out. This happens even when there is no user session to clear: a
   * visitor who only ever had an anonymous session can log out. Unlike the automatic clearing
   * at login, it is not affected by `clearAnonymousSessionOnLogin`, which exists so an
   * application can finish its post-login work.
   *
   * In resolver (multi-tenant) mode the one exception is a stored user session belonging to a
   * different Auth0 domain than the request resolves to. Nothing local is cleared in that
   * case, anonymous session included, exactly as today: that state belongs to another tenant.
   *
   * The anonymous session is only ever cleared locally. The SDK does not call
   * `POST /anonymous/logout`: that endpoint exists to clear the `auth0_anon` cookie in a
   * browser, and it revokes nothing server-side. Your server never holds that cookie, so
   * calling it would achieve nothing. If the visitor's browser created an anonymous session
   * of its own (through `@auth0/auth0-spa-js`, for example), that cookie is not covered by
   * this SDK and has to be cleared from the browser.
   *
   * Anonymous access tokens already handed out stay valid until they expire; there is no
   * anonymous session to revoke them against.
   *
<<<<<<< origin/beta
   * With the `poppy` option, it drops the guest of an agent's browser as well. That is best-effort too: a guest store
   * that fails does not stop the logout. When the browser held a guest, or holds no session at all, the returned URL is
   * the `/v2/logout` endpoint of the tenant, whatever the tenant advertises as its `end_session_endpoint`. The OIDC
   * logout endpoint fails for the session of a guest on a tenant that has not got the fix for it, because that user has
   * no record, and it asks the visitor to confirm when it gets no hint. A guest that has ended can still have its Auth0
   * session, and then the browser has no guest and no session either.
=======
   * By default the returned URL carries no hint, so Auth0 asks the user to confirm the logout. Set
   * `hint` to `'id_token_hint'` to send the session's ID token when it was issued to this application,
   * also when it has no `sid` claim, as after a passkey or passwordless login, or else the session's `sid` as
   * `logout_hint`. Set it to `'logout_hint'` to always send the `sid`. No hint is sent when none can be
   * built: for `'logout_hint'`, or for the `sid` fallback, when no `sid` is known. With a hint,
   * the SDK reads the session before it clears it, because the hint comes from it, and revokes the
   * refresh token from that same read. In single domain mode a session that can't be read doesn't block the logout:
   * the user is logged out, and Auth0 asks them to confirm. No hint is sent when the session
   * belongs to another Auth0 domain than the logout URL, so a token is never sent to a different
   * tenant. Hints are only used by the RP-Initiated Logout endpoint, not by `/v2/logout`. With a
   * hint, Auth0 ends its session without asking the user, so make sure only the user can trigger
   * your logout route.
>>>>>>> origin/main
   *
   * @param options Options used to configure the logout process.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the token revocation ONLY. Building the logout URL is local string work and issues no request, so nothing here can affect it.
   * @throws {NotSupportedError} With `strategy: 'oidc'` when the tenant offers no `end_session_endpoint`
   *   (code `rp_initiated_logout_not_supported_error`). It is thrown after the local session is cleared, so the user
   *   is logged out of your app but not of Auth0.
   * @returns {URL}
   *
   * @category Login & Logout
   */
  public async logout(options: LogoutOptions, storeOptions?: TStoreOptions, requestOptions?: RequestOptions) {
    if (this.#enterpriseConnect) {
      if (options.federated === false) {
        console.warn(
          '[Auth0] Enterprise Connect: logout() called with federated=false. ' +
            'The enterprise IdP session will remain active; the user may silently re-authenticate on the next login.'
        );
      }
      const authClient = this.#isResolverMode()
        ? this.#getAuthClient(await this.#resolveDomain(storeOptions))
        : this.authClient;
      // Enterprise Connect keeps no session, so no hint is sent. `state` and `strategy` still apply.
      return authClient.buildLogoutUrl(
        this.#toBuildLogoutUrlOptions({ ...options, federated: options.federated ?? true })
      );
    }


    if (!this.#isResolverMode()) {
<<<<<<< origin/beta
      // Read the browser before it is dropped: it decides which logout endpoint the browser is sent to.
      const guestLogout = await this.#usesGuestLogout(storeOptions);
      // The guest goes first: dropping it never throws, so a state store that fails to delete cannot leave it behind.
      await this.#discardPoppyGuest(storeOptions);
=======
      // The hint comes from the session, so read it before the session is cleared. When that read works, the refresh
      // token to revoke comes from it too, so the store is read once, as without a hint.
      const read = hintToSend(options.hint) ? await this.#readStateForLogout(storeOptions) : undefined;
      const sessionToLogout = read?.stateData;
>>>>>>> origin/main
      try {
        if (!read) {
          await this.revokeRefreshToken({}, storeOptions, requestOptions);
        } else if (sessionToLogout?.refreshToken) {
          await this.revokeRefreshToken({ token: sessionToLogout.refreshToken }, storeOptions, requestOptions);
        }
      } catch {
        // best-effort: revocation failure must not block logout
      }
      await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
      await this.#discardAnonymousSession(storeOptions);
<<<<<<< origin/beta
      return guestLogout ? this.#buildGuestLogoutUrl(options) : this.authClient.buildLogoutUrl(options);
=======
      return this.authClient.buildLogoutUrl(
        this.#toBuildLogoutUrlOptions(options, this.#sessionOfDomain(sessionToLogout, this.#staticDomain))
      );
>>>>>>> origin/main
    }

    const resolvedDomain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(resolvedDomain);
    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);

    if (!stateData) {
      // No local session to clear, but an anonymous one can still exist on its own: a visitor
      // who never logged in can log out. Still return a logout URL for the current domain.
      await this.#discardAnonymousSession(storeOptions);
      return authClient.buildLogoutUrl(this.#toBuildLogoutUrlOptions(options));
    }

    const sessionDomain = this.#getSessionDomain(stateData);
    const domainMatches = sessionDomain === resolvedDomain;

    if (domainMatches) {
      try {
        await this.revokeRefreshToken({}, storeOptions, requestOptions);
      } catch {
        // best-effort: revocation failure must not block logout
      }
      await this.#stateStore.delete(this.#stateStoreIdentifier, storeOptions);
      await this.#discardAnonymousSession(storeOptions);
    }

    // A session of another domain was issued by a different tenant, so it must not provide the hint.
    return authClient.buildLogoutUrl(this.#toBuildLogoutUrlOptions(options, domainMatches ? stateData : undefined));
  }

  /**
   * Reads the session that is about to be logged out, so the logout URL can carry its hint.
   * Best-effort: a session that can't be read must not block the logout. Auth0 then asks the user to confirm.
   * Resolves `undefined` only when the read fails, and `{ stateData: undefined }` when there is no session.
   */
  async #readStateForLogout(storeOptions?: TStoreOptions): Promise<{ stateData: StateData | undefined } | undefined> {
    try {
      return { stateData: await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions) };
    } catch {
      return undefined;
    }
  }

  /**
   * Returns the session when it belongs to the given Auth0 domain. A session of another domain was issued by a
   * different tenant, so it must not provide the hint for the logout URL of this one.
   */
  #sessionOfDomain(stateData: StateData | undefined, domain: string | undefined): StateData | undefined {
    if (!stateData || !domain) {
      return undefined;
    }

    try {
      return this.#getSessionDomain(stateData) === domain ? stateData : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Builds the options for `AuthClient.buildLogoutUrl()`. When the session that is being logged out is given, it
   * adds the hint that lets Auth0 end the session without asking the user to confirm the logout.
   */
  #toBuildLogoutUrlOptions(options: LogoutOptions, stateData?: StateData): BuildLogoutUrlOptions {
    const hint = hintToSend(options.hint);

    return {
      returnTo: options.returnTo,
      federated: options.federated,
      state: options.state,
      strategy: options.strategy,
      ...(hint ? selectLogoutHint(hint, stateData, this.#options.clientId) : {}),
    };
  }

  /**
   * Exchanges a custom token for Auth0 tokens and persists the resulting session (RFC 8693).
   *
   * Calls the token endpoint using the RFC 8693 Token Exchange grant, then stores the
   * resulting tokens in the StateStore — effectively logging the user in without an
   * interactive browser flow. Use this when the caller already holds a trusted external
   * token (e.g. a Google ID token, a legacy system token) and wants to establish an
   * Auth0 session from it.
   *
   * Requires a Token Exchange Profile configured in your Auth0 tenant.
   *
   * @param options Options for the custom token exchange, including the subject token and its type.
   * @param storeOptions Optional options passed to the StateStore.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token exchange; with `dpopKeyPair` it carries a DPoP proof.
   * @param loginOptions Optional options. `beforeSessionSaved` runs once the session is built, before it is saved; see {@link CompleteLoginOptions}.
   *
   * @throws {TokenExchangeError} If the exchange fails or the subject token is invalid.
   * @throws {MissingClientAuthError} If client credentials are not configured.
<<<<<<< origin/beta
   * @throws {PoppyError} With the `poppy` option, when the login is refused (see `completeInteractiveLogin`): `invalid_poppy_guest`, `invalid_poppy_agent`, `poppy_guest_not_supported` (a guest joins only through `completeInteractiveLogin`) or `poppy_sign_in_required`; nothing is persisted. A signed-in agent gets a session with the same deadline as the callback gives, and no refresh token.
=======
   * @throws {SessionExpiredError} When the ID token's `session_expiry` is already in the past at login (the session is born expired); nothing is persisted.
   * @throws {Error} Any error thrown by `loginOptions.beforeSessionSaved` is rethrown unchanged; nothing is persisted.
>>>>>>> origin/main
   *
   * @returns A promise resolving to an object containing `authorizationDetails` when RAR was used.
   *
   * @category Token Exchange
   */
  public async loginWithCustomTokenExchange(
    options: LoginWithCustomTokenExchangeOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<ApiResponse<LoginWithCustomTokenExchangeResult>>;
  public async loginWithCustomTokenExchange(
    options: LoginWithCustomTokenExchangeOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<LoginWithCustomTokenExchangeResult>;
  public async loginWithCustomTokenExchange(
    options: LoginWithCustomTokenExchangeOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    loginOptions?: CompleteLoginOptions
  ): Promise<LoginWithCustomTokenExchangeResult | ApiResponse<LoginWithCustomTokenExchangeResult>> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);

    let response: Response | undefined;
    let tokenEndpointResponse: TokenResponse;
    const scope = ensureOpenIdScope(options.scope);

    if (options.fullResponse) {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { fullResponse: _, ...rest } = options;
      const authJsResult = await authClient.exchangeToken({
        ...rest,
        scope,
        fullResponse: true as const,
      }, requestOptions);
      tokenEndpointResponse = authJsResult.data;
      response = authJsResult.response;
    } else {
      tokenEndpointResponse = await authClient.exchangeToken({
        ...options,
        scope,
      }, requestOptions);
    }

<<<<<<< origin/beta
    const audience = this.#options.authorizationParams?.audience ?? 'default';

    // With the `poppy` option, the guard runs before anything is written. A login that it refuses throws, and a signed-in
    // agent is saved there, with the same state and cap as in the callback.
    const poppy = await this.#completePoppyLogin(
      tokenEndpointResponse,
      { audience, domain, callback: false },
      storeOptions
=======
    const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    // Stored under the audience that was sent: the exchange sends only `options.audience`, with no fallback to the
    // client's audience.
    const audience = resolveAudienceOption(options, undefined);
    const stateData = await runBeforeSessionSaved(
      applySessionExpiryAtLogin(
        updateStateData(audienceLabel(audience), existingStateData, tokenEndpointResponse, {
          domain,
          login: true,
          requestedScope: scope,
        }),
        tokenEndpointResponse.claims
      ),
      tokenEndpointResponse,
      loginOptions
>>>>>>> origin/main
    );

    if (!poppy) {
      const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
      const stateData = updateStateData(audience, this.#existingForLogin(existingStateData), tokenEndpointResponse, {
        domain,
      });

      await this.#stateStore.set(this.#stateStoreIdentifier, stateData, true, storeOptions);
      await this.#clearAnonymousSessionAfterLogin(storeOptions);
    }

    const result: LoginWithCustomTokenExchangeResult = {
      authorizationDetails: tokenEndpointResponse.authorizationDetails,
    };

    if (options.fullResponse) {
      if (!response) {
        throw new MissingCapturedResponseError();
      }
      return { data: result, response };
    }
    return result;
  }

  /**
   * Exchanges a custom token for Auth0 tokens without establishing a session (RFC 8693).
   *
   * Performs the same RFC 8693 Token Exchange as `loginWithCustomTokenExchange` but
   * returns the raw token response without writing anything to the StateStore. Use this
   * for delegation or impersonation flows where you need downstream tokens but do not
   * want to create or modify the current user session.
   *
   * Requires a Token Exchange Profile configured in your Auth0 tenant.
   *
   * @param options Options for the custom token exchange, including the subject token and its type.
   * @param storeOptions Optional options passed to the StateStore (used only for domain resolution in resolver mode).
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the token exchange; with `dpopKeyPair` it carries a DPoP proof.
   *
   * @throws {TokenExchangeError} If the exchange fails or the subject token is invalid.
   * @throws {MissingClientAuthError} If client credentials are not configured.
   *
   * @returns A promise resolving to the token response from Auth0.
   *
   * @category Token Exchange
   */
  public async customTokenExchange(
    options: CustomTokenExchangeOptions & { fullResponse: true },
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<ApiResponse<TokenResponse>>;
  public async customTokenExchange(
    options: CustomTokenExchangeOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse>;
  public async customTokenExchange(
    options: CustomTokenExchangeOptions & FullResponseOption,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<TokenResponse | ApiResponse<TokenResponse>> {
    const domain = await this.#resolveDomain(storeOptions);
    const authClient = this.#getAuthClient(domain);
    if (options.fullResponse) {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { fullResponse: _, ...rest } = options;
      return authClient.exchangeToken({ ...rest, fullResponse: true as const }, requestOptions);
    }
    return authClient.exchangeToken(options, requestOptions);
  }

  /**
   * Requests a Session Transfer Token (STT) for impersonation via session transfer (RFC 8693).
   *
   * Performs a Custom Token Exchange against the `urn:{domain}:session_transfer` audience and
   * returns the resulting STT. The audience is built from the SDK's resolved request domain, so
   * it is correct under multiple custom domains. The returned STT is opaque and single-use — hand
   * it to {@link ServerClient.buildSessionTransferRedirect} and do not decode, cache, or persist
   * it. This method writes nothing to the state store for the STT itself; the `act` claim is not
   * on the result — it only appears on the target session's tokens once the STT is redeemed.
   *
   * An actor is mandatory for an STT (this is what makes it auditable impersonation). It is
   * resolved in this order: an explicit `options.actor` wins, in which case the session is not
   * read at all; otherwise the current agent session's ID token is used, refreshed when it has
   * expired; if neither is available the method throws before any network call. An explicit actor
   * token carrying the default ID token type must satisfy Auth0's own validation — see
   * {@link SessionTransferActor.token}.
   *
   * When `organization` is provided it is sent on the exchange, so the tenant validates it while
   * minting. This is a separate parameter from the `organization` passed to
   * {@link ServerClient.buildSessionTransferRedirect}, which is forwarded to the target's
   * `/authorize` on the redirect.
   *
   * @remarks
   * If the actor's ID token has expired, it is refreshed before the session transfer token
   * exchange. The refresh gets the same `requestOptions` as the exchange, so `signal` aborts it
   * and `headers`/`customFetch` apply to it. The refreshed tokens are stored, after the refreshed
   * session runs through `options.beforeSessionSaved`. The user of the agent session follows the
   * profile claims of the refreshed ID token, as it does in `getAccessToken()`; the login claims (`sid`, `auth_time`,
   * `amr`, `acr`, `nonce`, `session_expiry` and `act`) keep their values from the login.
   *
   * @param options Options including the developer-supplied `subjectToken`/`subjectTokenType` and an optional explicit `actor`.
   * @param storeOptions Optional options used to read the agent session (for the actor) and resolve the request domain.
   * @param requestOptions Optional per-request options (signal, headers, customFetch, dpopKeyPair). Applied to the STT exchange, and to the refresh of an expired agent session ID token when one is needed to resolve the actor; with `dpopKeyPair` the STT exchange carries a DPoP proof.
   *
   * @throws {TokenExchangeError} With code `actor_unavailable` when no explicit actor is given and no usable session ID token can be resolved — no logged-in agent, a session that belongs to a different domain in resolver mode, or an expired ID token that cannot be refreshed (raised before the exchange). When the refresh itself failed, `cause` carries the server's error; for `mfa_required`, `isMfaRequiredError(error)` narrows it and `cause.mfa_token` is set. With code `unexpected_issued_token_type` when the server answers with a token that is not a session transfer token (`issued_token_type` missing or not the session-transfer URN). With the default code when the exchange itself fails; a server-side `setactor_required` or `session_transfer_disabled` condition is surfaced via `cause.error` / `cause.error_description`. An organization the tenant rejects also surfaces here.
   * @throws {MissingClientAuthError} When client credentials are not configured (STT requires a confidential client).
   * @throws {MissingRequiredArgumentError} When `subjectToken` or `subjectTokenType` is missing or blank (raised before any session read or network call).
   * @throws {OrganizationValidationError} When `organization` is provided but blank (raised before any session read or network call).
   *
   * @returns A promise resolving to a {@link SessionTransferTokenResult} containing the STT and its metadata.
   *
   * @category Token Exchange
   */
  public async requestSessionTransferToken(
    options: RequestSessionTransferTokenOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<SessionTransferTokenResult> {
    // Validate the developer-supplied subject up front, before any session read, refresh, or
    // persist. A blank subject is a guaranteed client-side failure, so resolving the actor first
    // would waste a refresh round-trip and a store write on a request that cannot succeed.
    if (!options.subjectToken || !options.subjectToken.trim()) {
      throw new MissingRequiredArgumentError('subjectToken');
    }
    if (!options.subjectTokenType || !options.subjectTokenType.trim()) {
      throw new MissingRequiredArgumentError('subjectTokenType');
    }

    // Blank-check the organization here too, for the same reason. The core validates it, but only
    // once the exchange is already underway - by then resolving the actor may have refreshed the
    // agent session (a network call) and persisted the rotated tokens.
    if (options.organization !== undefined && !options.organization.trim()) {
      throw new OrganizationValidationError('organization must not be blank');
    }

    const domain = await this.#resolveDomain(storeOptions);

    // Resolve the actor before anything else — an STT is only issued when an actor is set, and a
    // missing actor is a client-side failure that must not reach the network.
    const actor = await this.#resolveSessionTransferActor(
      options.actor,
      domain,
      storeOptions,
      requestOptions,
      options.beforeSessionSaved
    );

    const authClient = this.#getAuthClient(domain);
    const response = await authClient.exchangeToken({
      subjectToken: options.subjectToken,
      subjectTokenType: options.subjectTokenType,
      audience: `urn:${domain}:session_transfer`,
      scope: options.scope,
      actorToken: actor.token,
      actorTokenType: actor.type,
      // Forwarded so the tenant validates the organization against the client's organization
      // settings while minting, rather than the STT being issued without it. Separate from the
      // `organization` on `buildSessionTransferRedirect`, which goes to the target's
      // `/authorize`; neither implies the other.
      organization: options.organization,
      // An explicit `reason` wins over one passed in `extra`.
      extra: options.reason ? { ...options.extra, reason: options.reason } : options.extra,
    }, requestOptions);

    // Only a session transfer token may be returned as one: anything else (another token type, or
    // no `issued_token_type` at all) would be handed to `buildSessionTransferRedirect` and put in a URL.
    if (response.issuedTokenType !== SESSION_TRANSFER_TOKEN_TYPE) {
      const error = new TokenExchangeError(
        `Unexpected issued_token_type: "${response.issuedTokenType ?? '(missing)'}". Expected "${SESSION_TRANSFER_TOKEN_TYPE}".`
      );
      error.code = TokenExchangeErrorCode.UNEXPECTED_ISSUED_TOKEN_TYPE;
      throw error;
    }

    return {
      sessionTransferToken: response.accessToken,
      issuedTokenType: response.issuedTokenType,
      // The raw `expires_in`. Older cores only have `expiresAt` (NaN when `expires_in` was omitted),
      // so fall back to it, and to 0 rather than surfacing NaN.
      expiresIn:
        response.expiresIn ??
        (Number.isFinite(response.expiresAt) ? Math.max(0, Math.floor(response.expiresAt - Date.now() / 1000)) : 0),
      tokenType: response.tokenType,
      scope: response.scope,
    };
  }

  /**
   * Builds the redirect URL that hands a Session Transfer Token (STT) to the target app's login URL.
   *
   * Returns `targetLoginUrl` with `session_transfer_token` (and `organization`, when provided)
   * appended as query parameters, URL-encoded. This performs no network call and writes nothing
   * to the session — it only builds a URL. The developer hands the returned URL to their
   * framework's redirect; a redirect API that expects a string takes its `href`.
   *
   * `targetLoginUrl` attaches a single-use credential, so it must be a trusted, app-controlled
   * value — never derived from untrusted input (e.g. a `returnTo`), or the token could leak to an
   * attacker host. To harden against that, the URL must be absolute and use `https:` (an `http:`
   * URL is accepted only for `localhost` / loopback, to support local development).
   *
   * @param targetLoginUrl The target app's login URL (absolute, https).
   * @param result The {@link SessionTransferTokenResult} from {@link ServerClient.requestSessionTransferToken}.
   * @param options Optional options, e.g. the `organization` to forward when the STT is org-scoped.
   *
   * @throws {MissingRequiredArgumentError} When `targetLoginUrl` is missing or blank.
   * @throws {InvalidConfigurationError} When `targetLoginUrl` is not an absolute URL, or does not use `https:` (except for loopback hosts).
   *
   * @returns A {@link URL} with the STT (and optional organization) as query parameters.
   *
   * @category Token Exchange
   */
  public buildSessionTransferRedirect(
    targetLoginUrl: string,
    result: SessionTransferTokenResult,
    options?: BuildSessionTransferRedirectOptions
  ): URL {
    if (!targetLoginUrl || !targetLoginUrl.trim()) {
      throw new MissingRequiredArgumentError('targetLoginUrl');
    }

    let url: URL;
    try {
      url = new URL(targetLoginUrl);
    } catch {
      throw new InvalidConfigurationError(
        'targetLoginUrl must be an absolute URL (e.g. https://app.example.com/auth/login).'
      );
    }

    const isLoopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
      throw new InvalidConfigurationError(
        'targetLoginUrl must use https (http is allowed only for localhost/loopback). The session transfer token is a single-use credential and must not be sent over an insecure or untrusted URL.'
      );
    }

    url.searchParams.set('session_transfer_token', result.sessionTransferToken);
    if (options?.organization !== undefined) {
      // Mirror the up-front blank check on the interactive-login path, so a blank organization
      // fails fast rather than being forwarded as an empty `organization=` query parameter.
      if (!options.organization.trim()) {
        throw new OrganizationValidationError('organization must not be blank');
      }
      url.searchParams.set('organization', options.organization);
    }

    return url;
  }

  /**
   * Removes the expired cached connection token of this account from the session as it is stored now, after a failed
   * exchange. The session is read again, so a logout or another write during the exchange is kept, and a token that
   * another call renewed meanwhile is not removed.
   */
  async #removeExpiredConnectionTokenSet(
    options: AccessTokenForConnectionOptions,
    storeOptions: TStoreOptions | undefined
  ): Promise<void> {
    const current = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    const tokenSets = current?.connectionTokenSets;
    if (!current || !tokenSets) {
      return;
    }

    const now = Date.now() / 1000;
    const remaining = tokenSets.filter(
      (tokenSet) => !(matchesConnectionTokenSet(tokenSet, options) && tokenSet.expiresAt <= now)
    );
    if (remaining.length === tokenSets.length) {
      return;
    }

    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { connectionTokenSets: _removed, ...rest } = current;
    await this.#stateStore.set(
      this.#stateStoreIdentifier,
      remaining.length ? { ...rest, connectionTokenSets: remaining } : rest,
      false,
      storeOptions
    );
  }

  /**
   * Whether the stored session is still the one a refresh read before its `beforeSessionSaved` hook ran. The hook can
   * be async, so a logout, a login (also of another user), or another refresh can land while it runs. Saving the state
   * the hook returned would then undo the logout or replace the newer session, so the refresh does not save it.
   *
   * A logout removes the session, a login writes a new ID token, and a refresh that rotates writes a new refresh token,
   * so comparing the two tells. A refresh that writes neither is not seen; saving over it loses only a token set that
   * the next `getAccessToken()` refreshes again.
   */
  async #isSessionUnchanged(readBefore: StateData, storeOptions?: TStoreOptions): Promise<boolean> {
    const current = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    return !!current && current.refreshToken === readBefore.refreshToken && current.idToken === readBefore.idToken;
  }

  /**
   * Resolves the actor token for a Session Transfer Token request.
   *
   * An explicit actor wins. Otherwise the agent session's ID token is used, refreshed when it has
   * expired (and the refreshed session is persisted so the agent session stays coherent). If no
   * usable ID token can be obtained, throws a `TokenExchangeError` with code `actor_unavailable`
   * before any exchange is attempted.
   */
  async #resolveSessionTransferActor(
    actor: SessionTransferActor | undefined,
    domain: string,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions,
    beforeSessionSaved?: RequestSessionTransferTokenOptions['beforeSessionSaved']
  ): Promise<{ token: string; type: string }> {
    // An explicit actor takes precedence. If one is supplied, it must be usable — a blank/whitespace
    // token is a caller mistake, so fail loudly rather than silently falling back to the session.
    if (actor !== undefined) {
      if (!actor.token || !actor.token.trim()) {
        throw actorUnavailableError(
          'Unable to resolve an actor for the session transfer token: an explicit actor was provided but its token is blank. Pass a non-blank actor token, or omit `actor` to source it from the agent session.'
        );
      }
      return { token: actor.token, type: actor.type ?? ID_TOKEN_TYPE };
    }

    const stateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    if (!stateData || !stateData.idToken) {
      throw actorUnavailableError(
        'Unable to resolve an actor for the session transfer token: no actor was provided and there is no logged-in agent session. Pass an explicit actor or ensure the agent is logged in.'
      );
    }

    // Apply the same session guards as the other session-consuming methods, so the actor is only
    // sourced from a session that those methods would also accept.
    // In resolver (multiple-custom-domain) mode, do not source the actor from a session that
    // belongs to a different domain than the one resolved for this request.
    if (this.#isResolverMode() && !(await this.#isSessionForCurrentDomain(stateData, storeOptions))) {
      throw actorUnavailableError(
        'Unable to resolve an actor for the session transfer token: the agent session belongs to a different domain than the one resolved for this request. Pass an explicit actor or ensure the agent is logged in on this domain.'
      );
    }

    if (!isTokenExpired(stateData.idToken)) {
      return { token: stateData.idToken, type: ID_TOKEN_TYPE };
    }

    // The session ID token has expired. The server rejects an expired actor token, so refresh it
    // when a refresh token is available; otherwise the actor cannot be resolved.
    if (!stateData.refreshToken) {
      throw actorUnavailableError(
        'Unable to resolve an actor for the session transfer token: the agent session ID token has expired and no refresh token is available to refresh it. Pass an explicit actor or re-authenticate the agent.'
      );
    }

    const sessionDomain = this.#getSessionDomain(stateData) ?? domain;
    let tokenEndpointResponse: TokenResponse;
    try {
      tokenEndpointResponse = await this.#getAuthClient(sessionDomain).getTokenByRefreshToken(
        { refreshToken: stateData.refreshToken },
        requestOptions
      );
    } catch (e) {
      // Keep the server's error as `cause`, so an `mfa_required` refresh can be narrowed with
      // `isMfaRequiredError` and continued with its `mfa_token`, as with `getAccessToken`.
      throw actorUnavailableError(
        'Unable to resolve an actor for the session transfer token: refreshing the agent session ID token failed. Pass an explicit actor or re-authenticate the agent.',
        // Only a refresh error carries an OAuth2 cause; its statusCode/headers (set-cookie already
        // removed by auth-js) are not on `e.cause`, so carry them over. Anything else (e.g. a
        // discovery failure whose cause is a raw `Response`) is not exposed.
        e instanceof TokenByRefreshTokenError && e.cause
          ? { ...e.cause, statusCode: e.statusCode, headers: e.headers }
          : undefined
      );
    }

    if (!tokenEndpointResponse.idToken) {
      throw actorUnavailableError(
        'Unable to resolve an actor for the session transfer token: refreshing the agent session did not return an ID token. Pass an explicit actor or re-authenticate the agent.'
      );
    }

    // Persist the refreshed tokens so the agent's own session stays coherent (refresh-token
    // rotation would otherwise invalidate the stored refresh token). This is a refresh of the
    // agent session — it does not persist anything about the STT. It requests no audience, so, as a
    // `getAccessToken()` refresh is, it is stored under the refresh token's audience, and only when that is not
    // known under the latest login's.
    const refreshTokenAudience = getRefreshTokenAudience(stateData);
    const audience =
      refreshTokenAudience ??
      stateData.tokenSets[0]?.audience ??
      normalizeAudience(this.#options.authorizationParams?.audience) ??
      DEFAULT_AUDIENCE_LABEL;
    const existingStateData = await this.#stateStore.get(this.#stateStoreIdentifier, storeOptions);
    // No session now means a logout deleted it during the refresh: do not save a new session, which
    // would undo the logout.
    if (existingStateData) {
      // The user takes the claims of the new ID token and keeps the ones it does not carry, as on a `getAccessToken()`
      // refresh.
      // Nothing scope-wise is sent, so the token stays keyed on the configured scope, as `getAccessToken()` asks for,
      // rather than on what was granted.
      let updatedStateData = updateStateData(audience, existingStateData, tokenEndpointResponse, {
        domain: sessionDomain,
        requestedScope: this.#options.authorizationParams?.scope,
        syncUser: true,
        refreshTokenAudience,
      });

      // Not wrapped: an error thrown by the hook reaches the caller unchanged, and nothing is saved.
      let save = true;
      if (beforeSessionSaved) {
        updatedStateData = await beforeSessionSaved(updatedStateData, {
          idTokenClaims: tokenEndpointResponse.claims as Record<string, unknown> | undefined,
          // A copy, so a hook that changes the new state, which shares objects with it, cannot change it.
          previousStateData: structuredClone(existingStateData),
        });
        save = await this.#isSessionUnchanged(existingStateData, storeOptions);
      }

      if (save) {
        await this.#stateStore.set(this.#stateStoreIdentifier, updatedStateData, false, storeOptions);
      }
    }

    return { token: tokenEndpointResponse.idToken, type: ID_TOKEN_TYPE };
  }

  /**
   * Handles the backchannel logout process by verifying the logout token and deleting the session from the store if the logout token was considered valid.
   *
   * This does not accept `RequestOptions`. Verification does fetch JWKS, but the auth-js method it
   * delegates to, `verifyLogoutToken`, takes no `requestOptions`, so there is nothing to forward.
   * That fetch always uses the client's configured `customFetch`.
   *
   * @param logoutToken The logout token to verify and use to delete the session from the store.
   * @param storeOptions Optional options used to pass to the Transaction and State Store.
   *
   * @throws {BackchannelLogoutError} If the logout token is missing.
   * @throws {VerifyLogoutTokenError} If the logout token is invalid.
   *
   * @category Backchannel Logout
   */
  public async handleBackchannelLogout(logoutToken: string, storeOptions?: TStoreOptions) {
    if (!logoutToken) {
      throw new BackchannelLogoutError('Missing Logout Token');
    }

    if (!this.#isResolverMode()) {
      const logoutTokenClaims = await this.authClient.verifyLogoutToken({ logoutToken });
      await this.#stateStore.deleteByLogoutToken(logoutTokenClaims, storeOptions);
      return;
    }

    const issuer = decodeIssuer(logoutToken);
    if (!issuer) {
      throw new BackchannelLogoutError('Logout token is missing an issuer');
    }

    const resolvedDomain = await this.#resolveDomain(storeOptions);
    const domain = normalizeDomain(issuer, this.#keepDomainPath);
    if (domain !== resolvedDomain) {
      throw new BackchannelLogoutError('Logout token issuer does not match the resolved domain');
    }

    const authClient = this.#getAuthClient(domain);
    const logoutTokenClaims = await authClient.verifyLogoutToken({ logoutToken });

    await this.#stateStore.deleteByLogoutToken(
      { ...logoutTokenClaims, iss: logoutTokenClaims.iss ?? issuer },
      storeOptions
    );
  }
}
