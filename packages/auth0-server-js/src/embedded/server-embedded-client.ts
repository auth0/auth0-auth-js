import { EmbeddedAuthorizeError } from '@auth0/auth0-auth-js';
import type {
  AuthClient,
  EmbeddedCapability,
  EmbeddedNextStep,
  EmbeddedStep,
  NextAction,
  RequestOptions,
  TokenResponse,
} from '@auth0/auth0-auth-js';
import { InvalidConfigurationError, MissingRequiredArgumentError, MissingTransactionError } from '../errors.js';
import { isSameChallenge, readSignedChallenge } from '../passkey/passkey-transaction.js';
import { applySessionExpiryAtLogin, updateStateData } from '../state/utils.js';
import { ensureOpenIdScope } from '../utils.js';
import { EMBEDDED_FLOW_LIFETIME } from './embedded-flow.js';
import type { EmbeddedFlow, EmbeddedFlowStore, StoredEmbeddedFlow } from './embedded-flow.js';
import type {
  EmbeddedAuthorizeOptions,
  EmbeddedChallengeInput,
  EmbeddedChallengePhoneInput,
  EmbeddedConfirmSignupInput,
  EmbeddedConfirmTotpInput,
  EmbeddedEnrollPhoneInput,
  EmbeddedIdentifyInput,
  EmbeddedNext,
  EmbeddedResult,
  EmbeddedVerifyOtpInput,
  EmbeddedVerifyPasskeyInput,
  EmbeddedVerifyPasswordInput,
  EmbeddedVerifyRecoveryCodeInput,
} from './types.js';
import type { StateStore } from '../types.js';

/**
 * @internal
 * Options for constructing a ServerEmbeddedClient.
 *
 * Like the passkey client, it resolves the domain per call, so it keeps working in resolver (multi-tenant)
 * mode: it receives the parent client's `resolveDomain` and `getAuthClient` helpers.
 */
export interface ServerEmbeddedClientOptions<TStoreOptions = unknown> {
  resolveDomain: (storeOptions?: TStoreOptions) => Promise<string>;
  getAuthClient: (domain: string) => AuthClient;
  stateStore: StateStore<TStoreOptions>;
  stateStoreIdentifier: string;
  /**
   * Where `authorize()` keeps the flow for the steps that follow.
   */
  flow: EmbeddedFlowStore<TStoreOptions>;
  defaultScope?: string;
  defaultAudience?: string;
  /**
   * Whether the client is configured with an organization. `/e/authorize` has none, so `authorize()` refuses.
   */
  organizationConfigured: boolean;
  /**
   * Called after a login has written the user session, so the parent client can clear the anonymous
   * session. Must never throw: a login has already succeeded by the time it runs.
   */
  onUserSessionEstablished?: (storeOptions?: TStoreOptions) => Promise<void>;
}

/**
 * The actions this version of the SDK has a method for, which `embedded.authorize()` declares when you pass no
 * `capabilities`. Auth0 offers only the actions the client declares, so an action without a method would be a screen
 * the application cannot act on.
 *
 * The list can grow in later releases, and Auth0 then offers the new actions to an application that did not change.
 * In production, pass an explicit list of the actions your screens show. To drop a few actions while you try it out,
 * start from this list: `EMBEDDED_DEFAULT_CAPABILITIES.filter((action) => !action.startsWith('action:signup:'))`.
 *
 * @category Embedded Authorization
 */
export const EMBEDDED_DEFAULT_CAPABILITIES: readonly EmbeddedCapability[] = Object.freeze([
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
  'action:enroll:totp:v1',
  'action:confirm:totp:v1',
  'action:enroll:phone:v1',
  'action:enroll:push:v1',
  'action:enroll:recovery-code:v1',
  'action:signup:v1',
  'action:signup:confirm:v1',
]);

/**
 * The step an `embedded.*` method sends: the Auth0 call, given the client for the flow's domain, the latest
 * `auth_session` and the stored flow.
 */
type SendStep = (client: AuthClient['embedded'], authSession: string, flow: StoredEmbeddedFlow) => Promise<EmbeddedStep>;

/**
 * Whether a failed step ended the flow, so that nothing more can be done with its `auth_session`: the user
 * is blocked or the application is not allowed to do this (`access_denied`, `unauthorized_client`,
 * `invalid_client`), or the endpoint does not exist for the tenant.
 *
 * A rate limit (429) does not end it, and neither does a call that was wrong (`invalid_request`), a server
 * error or a network error: the same `auth_session` may still be good. `invalid_grant` is left alone on
 * purpose, see `#settleFailedStep`.
 */
const endsFlow = (error: EmbeddedAuthorizeError): boolean => {
  if (error.statusCode === 429) {
    return false;
  }

  return (
    error.statusCode === 401 ||
    error.statusCode === 404 ||
    error.error === 'access_denied' ||
    error.error === 'unauthorized_client' ||
    error.error === 'invalid_client'
  );
};

/**
 * Reads the challenge the authenticator signed from the JSON of a credential, before anything is sent. The
 * `PublicKeyCredential` itself has `ArrayBuffer`s in `response`: say what to send instead of reporting a missing
 * argument. A `clientDataJSON` that cannot be read is a missing argument, because starting again would not help.
 */
function readCredentialChallenge(credential: unknown, method: string, field: string): string {
  const clientDataJSON: unknown = (credential as { response?: { clientDataJSON?: unknown } } | null | undefined)
    ?.response?.clientDataJSON;

  if (clientDataJSON !== undefined && typeof clientDataJSON !== 'string') {
    throw new TypeError(
      `${method}: '${field}' must be the JSON of the credential, the result of \`credential.toJSON()\`, with ` +
        'base64url text for every binary field.'
    );
  }

  const signedChallenge = readSignedChallenge(clientDataJSON);

  if (!signedChallenge) {
    throw new MissingRequiredArgumentError(`${field}.response.clientDataJSON`);
  }

  return signedChallenge;
}

/**
 * Embedded Authorize: sign users in with screens your application builds, while Auth0 decides the steps.
 *
 * Every method does one thing for one HTTP request of your application: it reads the flow from the
 * Transaction Store, sends one request to Auth0 with the stored `auth_session`, stores the new
 * `auth_session`, and returns what to show next. The `auth_session` and the PKCE verifier never reach your
 * code or the browser. When Auth0 issues the authorization code, the SDK exchanges it for tokens, writes the
 * session like any other login, and returns `{ status: 'authenticated' }`.
 *
 * @category Sub-clients
 */
export class ServerEmbeddedClient<TStoreOptions = unknown> {
  readonly #options: ServerEmbeddedClientOptions<TStoreOptions>;

  /**
   * @internal
   */
  constructor(options: ServerEmbeddedClientOptions<TStoreOptions>) {
    this.#options = options;
  }

  /**
   * Starts a login and stores the flow in the Transaction Store (with `CookieTransactionStore`, the
   * encrypted `__a0_embedded_tx` cookies).
   *
   * Sends `POST /e/authorize` with the connection, the `capabilities` and a fresh PKCE challenge, and
   * returns what the user can do first. Show one of the `next` items and send the input with the matching
   * method of this client.
   *
   * One login runs per browser at a time: starting a new one replaces the stored one. If Auth0 rejects the
   * start, the stored flow, if any, is not touched. A flow expires 15 minutes after it starts.
   *
   * Which actions Auth0 offers depends on the actions you list in `capabilities` and on your tenant,
   * application and connection. For example, a sign-in method is offered only when you listed every action
   * it needs (`identify`, `challenge` and `verify` for a code, or `identify` and `verify:password`).
   * Without `capabilities`, the default list is used: the actions this version has a method for.
   *
   * In resolver (multi-tenant) mode, `storeOptions` choose the domain, and the flow keeps it: every later step
   * and the token exchange go to the tenant that started the flow.
   *
   * The application must be a first-party, confidential application with Embedded Authorize turned on, and a
   * `clientSecret` configured. (With `useMtls` the SDK sends no secret, and your `customFetch` has to present the
   * certificate: whether `/e/authorize` accepts it on your domain is not verified. Prefer `clientSecret`.) It must
   * not be set to require an organization. `openid` is added to the scope when it is missing.
   *
   * @param options The connection, and optionally the `capabilities`, `scope` and `audience`.
   * @param storeOptions Options passed to the Transaction Store, which this method writes to (a cookie-backed store needs what its `CookieHandler` uses to set the cookie), and used to resolve the domain in resolver mode.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the request or cannot be reached. `isRetryable` says whether trying again can help. `error: 'feature_disabled'` means the tenant does not have Embedded Authorize turned on.
   * @throws {InvalidConfigurationError} When the client has an `organization` (in the options or in `authorizationParams`), because `/e/authorize` has no organization, or when `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   * @throws {MissingClientAuthError} When the client has neither `clientSecret` nor `useMtls`. Auth0 is not called.
   * @throws {NotSupportedError} When the client only has `clientAssertionSigningKey`: starting a flow with a client assertion is not supported yet.
   *
   * @returns A promise resolving to what the user can do first.
   */
  async authorize(
    options: EmbeddedAuthorizeOptions,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedNext> {
    this.#options.flow.assertPrefixFree();

    if (this.#options.organizationConfigured) {
      throw new InvalidConfigurationError(
        'Embedded Authorize does not support organizations: `/e/authorize` takes no organization, so the login would ' +
          'ignore the one configured on the ServerClient. Remove `organization` and `authorizationParams.organization`, or use `startInteractiveLogin()`.'
      );
    }

    const domain = await this.#options.resolveDomain(storeOptions);
    const authClient = this.#options.getAuthClient(domain);
    // A blank audience is no audience.
    const audience = options.audience || this.#options.defaultAudience || undefined;

    const step = await authClient.embedded.authorize(
      {
        connection: options.connection,
        capabilities: options.capabilities ?? EMBEDDED_DEFAULT_CAPABILITIES,
        scope: ensureOpenIdScope(options.scope ?? this.#options.defaultScope),
        ...(audience !== undefined && { audience }),
      },
      requestOptions
    );

    await this.#options.flow.write(
      {
        authSession: step.authSession,
        next: step.next,
        domain,
        codeVerifier: step.codeVerifier,
        ...(audience !== undefined && { audience }),
        expiresAt: Math.floor(Date.now() / 1000) + EMBEDDED_FLOW_LIFETIME,
      },
      storeOptions
    );

    return this.#toNext(step);
  }

  /**
   * Sends what the user typed to identify themselves: an email address, a phone number or a username.
   *
   * Call it for an `action:identify:email:v1`, `action:identify:phone:v1` or `action:identify:username:v1`
   * item, with the matching `type`. Auth0 does not say whether the identifier belongs to a user: a wrong
   * identifier and a wrong code look the same, on purpose. Do not try to tell them apart.
   *
   * The SDK does not check the identifier. Auth0 decides, and answers with a `reason` or an error.
   *
   * @param options What the user typed, and what it is.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {TypeError} When `type` is not `email`, `phone` or `username`. Auth0 is not called, and the flow is kept.
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async identify(
    options: EmbeddedIdentifyInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) =>
        client.identify({ identifier: options.identifier, type: options.type, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Asks Auth0 to send a one-time code to the user's email address.
   *
   * Call it for an `action:challenge:email:v1` item, with its `index`. The next step is an
   * `action:verify:otp:v1` item: show a field for the code, and send it with {@link ServerEmbeddedClient.verifyOtp}.
   * A code can fail to arrive without any sign, so offer a "send again" button that calls this again.
   *
   * @param options The `index` of the item the user picked.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async challengeEmail(
    options: EmbeddedChallengeInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.challengeEmail({ index: options.index, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Asks Auth0 to send a one-time code to one of the user's phones, by text message or by voice call.
   *
   * Call it for an `action:challenge:phone:v1` item, with its `index` and one of its `deliveryMethods`
   * (`'text'` or `'voice'`). Voice delivery works only on tenants that have it turned on, so offer only the
   * methods the item lists: the SDK does not check `deliveryMethod`, and Auth0 answers `invalid_request` for one that is not offered. The next step is an `action:verify:otp:v1` item with `channel` `'sms'` or `'voice'`:
   * show a field for the code, and send it with {@link ServerEmbeddedClient.verifyOtp}. A code can fail to arrive
   * without any sign, so offer a "send again" button that calls this again.
   *
   * @param options The `index` of the item the user picked, and the `deliveryMethod`.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async challengePhone(
    options: EmbeddedChallengePhoneInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) =>
        client.challengePhone(
          { index: options.index, deliveryMethod: options.deliveryMethod, authSession },
          requestOptions
        ),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Asks Auth0 to send a push notification to one of the user's devices, as a second factor.
   *
   * Call it for an `action:challenge:push:v1` item, with its `index`. The next step is an `action:verify:oob:v1`
   * item: show a "waiting for approval" screen, and poll {@link ServerEmbeddedClient.verifyOob} at the `pollInMs`
   * the item gives. Every call notifies the user's device, so limit how often your route lets one user call it.
   *
   * @param options The `index` of the item the user picked.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async challengePush(
    options: EmbeddedChallengeInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.challengePush({ index: options.index, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Sends the one-time code the user typed.
   *
   * Call it for an `action:verify:otp:v1` item. A wrong code is **not** an error: the result is a `next` step
   * with `reason: 'invalid_code'` or `'invalid_identifier_or_code'`, so show the same screen again with a
   * message. After too many wrong codes the flow ends with an `EmbeddedAuthorizeError`
   * (`access_denied`, reason `too_many_wrong_otp_attempts`).
   *
   * `type` is `'oob'` by default: a code Auth0 sent by email, SMS or voice. Use `'totp'` for a code from an
   * authenticator app. Take it from `channel` of the `action:verify:otp:v1` item.
   *
   * It also finishes a phone enrollment (with the default `type`). A TOTP enrollment is finished with
   * {@link ServerEmbeddedClient.confirmTotp}: `type: 'totp'` is only for an authenticator the user already has.
   *
   * @param options The code, and optionally its `type`.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async verifyOtp(
    options: EmbeddedVerifyOtpInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) =>
        client.verifyOtp({ otp: options.otp, type: options.type, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Sends the password the user typed.
   *
   * Call it for an `action:verify:password:v1` item. A wrong password is **not** an error: the result is a
   * `next` step with `reason: 'invalid_identifier_or_password'`. Do not log or store the password.
   *
   * @param options The password.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async verifyPassword(
    options: EmbeddedVerifyPasswordInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.verifyPassword({ password: options.password, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Sends the passkey the user chose, to sign in without typing an identifier.
   *
   * Call it for an `action:verify:passkey:v1` item. Send its `authnParamsPublicKey` to the browser, which decodes
   * `challenge` from base64url and calls `navigator.credentials.get({ publicKey })`. Send the result as JSON
   * (`credential.toJSON()`) to your server, and pass it here. Auth0 offers the item only in the first step of a
   * login, only on a custom domain and only when passkeys are on for the connection, so a login can start with a
   * passkey and no identifier.
   *
   * Before it calls Auth0, this checks that the credential names the challenge of the stored item (Auth0 verifies
   * the signature). A credential made for another challenge, for example in another tab, before a newer start
   * replaced the stored login, is refused without a request: it would only use up the current `auth_session`.
   *
   * A passkey that cannot be verified is **not** an error: the result is a `next` step with
   * `reason: 'invalid_passkey'`. Its list has only a new `action:verify:passkey:v1` item with a fresh `challenge`,
   * and the stored login now holds it: use it for the next try. After it there is no identify item on this login: to
   * offer a password or a code instead, call `authorize()` again.
   *
   * @param options The credential from the browser, as JSON.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingRequiredArgumentError} When `credential` is missing, or its `response.clientDataJSON` is missing or cannot be read. Auth0 is not called, and the flow is kept.
   * @throws {TypeError} When `credential` is not the JSON of a credential: `response.clientDataJSON` is not text (for example the `PublicKeyCredential` itself, whose binary fields are `ArrayBuffer`s), or another field the SDK sends is missing or not text. Auth0 is not called, and the flow is kept.
   * @throws {MissingTransactionError} When no login is in progress or it has expired (call `authorize()`), or when the credential was made for another challenge than the stored one (reload with `getNext()`; the flow is kept). Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async verifyPasskey(
    options: EmbeddedVerifyPasskeyInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    if (!options?.credential) {
      throw new MissingRequiredArgumentError('credential');
    }

    const signedChallenge = readCredentialChallenge(options.credential, 'verifyPasskey', 'credential');

    return this.#step(
      (client, authSession, flow) => {
        const offered = flow.next.find((item) => item.action === 'action:verify:passkey:v1');

        // Without a passkey item in the stored login there is no challenge to compare: Auth0 answers for an action
        // it does not offer (`invalid_request`), like for any other step.
        if (
          offered?.action === 'action:verify:passkey:v1' &&
          !isSameChallenge(signedChallenge, offered.authnParamsPublicKey.challenge)
        ) {
          throw new MissingTransactionError(
            'The passkey credential was not created for the passkey step in progress. Reload to get the current options ' +
              'with `embedded.getNext()`, or call `embedded.authorize()` to start again. If this happens on every attempt, ' +
              'check that the browser decodes the challenge in `authnParamsPublicKey` from base64url before it calls `navigator.credentials.get()`.'
          );
        }

        return client.verifyPasskey({ credential: options.credential, authSession }, requestOptions);
      },
      storeOptions,
      requestOptions
    );
  }

  /**
   * Asks Auth0 whether the user has approved the push notification.
   *
   * Call it for an `action:verify:oob:v1` item, again and again: your page asks your server, and your server calls this
   * once per request. The SDK does not wait or loop. Wait `pollInMs` (from the item) after the previous answer
   * arrived, `slow_down` included, and start the timer when the answer arrives: a fixed-rate timer polls too early
   * now and then. While the user has not approved, the result is a `next` step with `reason: 'authorization_pending'`:
   * show the waiting screen again and poll later. Polling sooner gives `reason: 'slow_down'`, which restarts the
   * wait. Neither is an error. When the user approves, this step finishes the login.
   *
   * It also finishes a push enrollment: poll it the same way while the user scans the `uri` of the
   * `action:verify:oob:v1` item with the app. If the enrollment expired, the result is a `next` step with
   * `reason: 'enrollment_expired'` and the enroll items again.
   *
   * If the user denies the push or it expires, the login ends with an `EmbeddedAuthorizeError`
   * (`access_denied`, reason `authorization_rejected` or `challenge_expired`; neither applies to a push
   * enrollment): stop polling. Poll one request at
   * a time, from one tab: with replay protection on, a second request that is sent before the first one answered
   * gets `invalid_grant`.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async verifyOob(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.verifyOob({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Sends the recovery code the user typed, as a second factor.
   *
   * Call it for an `action:verify:recovery-code:v1` item. A wrong code is **not** an error: the result is a `next`
   * step with `reason: 'invalid_code'`, so show the screen again with a message. After too many wrong codes the login
   * ends with an `EmbeddedAuthorizeError` (`access_denied`, reason `too_many_wrong_otp_attempts`). When the code is
   * right, Auth0 replaces it, and the next step is an `action:confirm:recovery-code:v1` item with the new code: show
   * it, and send {@link ServerEmbeddedClient.confirmRecoveryCode} once the user has saved it. Auth0 has already
   * replaced the old code at this point: if the stored login is lost before `confirmRecoveryCode()`, the user has no
   * valid recovery code left, so do not offer "start over" on that screen. Do not log, cache or capture the code.
   *
   * @param options The recovery code.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async verifyRecoveryCode(
    options: EmbeddedVerifyRecoveryCodeInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.verifyRecoveryCode({ code: options.code, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Tells Auth0 that the user has saved the new recovery code, and continues the login.
   *
   * Call it for an `action:confirm:recovery-code:v1` item, after you showed its `newCode` to the user. The code
   * is part of the stored login until this step: `getNext()` returns it again after a page reload, so the user can
   * still copy it. Show it on the confirmation screen only, and treat it like a password: do not log it.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async confirmRecoveryCode(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.confirmRecoveryCode({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Starts enrolling an authenticator app (TOTP) as the user's second factor.
   *
   * Call it for an `action:enroll:totp:v1` item. Auth0 offers enrollment when the login requires MFA and the user
   * has no factor yet. The next step is an `action:confirm:totp:v1` item with the `otpauth://` `uri`: show it as a
   * QR code, then send the code from the app with {@link ServerEmbeddedClient.confirmTotp}. The `uri` holds the
   * TOTP key: it is part of the stored login until the enrollment is done, so `getNext()` returns it again after a
   * page reload. Send it only to this user's page, and do not log it.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async enrollTotp(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.enrollTotp({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Finishes a TOTP enrollment with the code the user typed from the authenticator app.
   *
   * Call it for an `action:confirm:totp:v1` item. A wrong code is **not** an error: the result is a `next` step
   * with `reason: 'invalid_code'` and the same items. After too many wrong codes the login ends with an
   * `EmbeddedAuthorizeError` (`access_denied`, reason `too_many_wrong_otp_attempts`). When the code is right,
   * Auth0 can ask for a recovery code next (`action:enroll:recovery-code:v1`), or the login goes on.
   *
   * @param options The code.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async confirmTotp(
    options: EmbeddedConfirmTotpInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.confirmTotp({ otp: options.otp, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Starts enrolling a phone as the user's second factor: Auth0 sends a code to it, by text or by voice.
   *
   * Call it for an `action:enroll:phone:v1` item, with a `deliveryMethod` from its `deliveryMethods`: Auth0
   * answers another one with `invalid_request`, and the `auth_session` may then count as used. The next step is
   * an `action:verify:otp:v1` item: send the code with {@link ServerEmbeddedClient.verifyOtp}. A number Auth0
   * does not accept is not an error: the result is a `next` step with `reason: 'invalid_phone'` and the enroll
   * items again.
   *
   * @param options The phone number and how to deliver the code.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async enrollPhone(
    options: EmbeddedEnrollPhoneInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) =>
        client.enrollPhone({ phone: options.phone, deliveryMethod: options.deliveryMethod, authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Starts enrolling the user's device for push notifications.
   *
   * Call it for an `action:enroll:push:v1` item, which names the app to install (`appName`, `appleAppLink`,
   * `googleAppLink`). The next step is an `action:verify:oob:v1` item with the `uri` to show as a QR code. The user
   * scans it with the app, and you poll {@link ServerEmbeddedClient.verifyOob} until it is done. The `uri` is part
   * of the stored login until then: send it only to this user's page, and do not log it.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async enrollPush(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.enrollPush({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Creates the user's recovery code.
   *
   * When one is due, Auth0 offers `action:enroll:recovery-code:v1` alone after the first enrollment, and the user
   * cannot skip it. The next step is an `action:confirm:recovery-code:v1` item with `newCode`: show it, and send
   * {@link ServerEmbeddedClient.confirmRecoveryCode} when the user has saved it. Until then `getNext()` returns
   * the code again after a reload.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async enrollRecoveryCode(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.enrollRecoveryCode({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Starts a signup.
   *
   * Call it when the user picks "Sign up": the `action:signup:v1` item. Signup is a path the user chooses, not
   * something Auth0 offers after a failed sign-in. The item is in the first `next` only when `capabilities`
   * include `action:signup:confirm:v1` and the identify, challenge and verify actions for at least one
   * identifier the connection collects at signup, the connection allows signup with email or phone one-time codes
   * (a connection that only has passwords gets no embedded signup).
   *
   * The item lists the `identifiers` the connection collects (`email`, `phone`) and, when it collects a
   * password, `authenticationMethods`. The next steps are: identify the new user with
   * {@link ServerEmbeddedClient.identify}, which makes Auth0 send a one-time code to that identifier, send the code
   * with {@link ServerEmbeddedClient.verifyOtp}, and finish with {@link ServerEmbeddedClient.confirmSignup}. A
   * `challenge` item next to the code field is the "send again" button. Always follow the `next` list instead of this
   * order.
   *
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0.
   *
   * @throws {MissingTransactionError} When no login is in progress or it has expired. Call `authorize()`. Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async signup(storeOptions?: TStoreOptions, requestOptions?: RequestOptions): Promise<EmbeddedResult> {
    return this.#step(
      (client, authSession) => client.signup({ authSession }, requestOptions),
      storeOptions,
      requestOptions
    );
  }

  /**
   * Finishes a signup, with the new password when the connection collects one.
   *
   * Call it for an `action:signup:confirm:v1` item. Send `password` when the item has `passwordComplexity`, or
   * after `reason: 'password_required'`. An empty password is the same as none. A password of more than 2048
   * characters is rejected by Auth0. Send `customFields` when the tenant's pre-user-registration Action reads them.
   * Input that is not accepted is **not** an error: the result is a `next` step with a `reason`, so show the screen
   * again with a message:
   * - `'invalid_password'`: the connection's password policy rejected it. Show `passwordComplexity`.
   * - `'password_leaked'`: the password was found in a data breach. Ask for another one.
   * - `'password_required'`: none was sent, and the connection needs one. Show the password field.
   * - `'password_not_accepted'`: one was sent, and the connection does not collect one. Send `confirmSignup()` without a password.
   * - `'custom_fields_max_size_exceeded'`: `customFields` are over a limit of Auth0.
   * - `'validation_error'`: a pre-user-registration Action rejected the input. Show its `customErrorMessage`.
   * - `'passkey_registration_failed'`: Auth0 could not register the passkey. The item comes back: try again with its
   *   options, or sign up without a passkey.
   *
   * When the item has `authnParamsPublicKey`, the user can create a passkey instead of a password: send the options
   * to the browser, which decodes `challenge` and `user.id` from base64url and calls
   * `navigator.credentials.create({ publicKey })`, and pass the result as JSON (`credential.toJSON()`) as `passkey`.
   * Send `password` or `passkey`, never both: Auth0 ends the login with `invalid_request` when it gets both. Before it
   * calls Auth0, this checks that the stored item offers a passkey and that the passkey names its challenge, like
   * `verifyPasskey()` does. After a reason other than `passkey_registration_failed`, send the same passkey again: the
   * item keeps its challenge.
   *
   * Do not log or store the password.
   *
   * @param options The new password or passkey, and the custom fields.
   * @param storeOptions Options passed to the Transaction Store, and to the State Store when this step finishes the login.
   * @param requestOptions Optional per-request options (signal, headers, customFetch). Applied to the request to Auth0, and to the token exchange when this step finishes the login.
   *
   * @throws {MissingRequiredArgumentError} When `passkey` is sent and its `response.clientDataJSON` is missing or cannot be read. Auth0 is not called, and the flow is kept.
   * @throws {TypeError} When `passkey` is not the JSON of a credential: `response.clientDataJSON` is not text (for example the `PublicKeyCredential` itself), or another field the SDK sends is missing or not text. Auth0 is not called, and the flow is kept.
   * @throws {MissingTransactionError} When no login is in progress or it has expired (call `authorize()`), or when the passkey was made for another challenge than the one of the stored item, or the stored item offers no passkey (reload with `getNext()`; the flow is kept). Auth0 is not called.
   * @throws {EmbeddedAuthorizeError} When Auth0 rejects the step or cannot be reached. See the documentation for what happens to the stored flow.
   * @throws {TokenByCodeError} When this step finishes the login and the token exchange fails. The flow is already deleted: start again with `authorize()`.
   * @throws {SessionExpiredError} When this step finishes the login and the ID token's `session_expiry` is already in the past; nothing is persisted.
   * @throws {InvalidConfigurationError} When `embeddedTransactionIdentifier` and another store identifier are a prefix of one another. Auth0 is not called.
   *
   * @returns A promise resolving to the next step, or `{ status: 'authenticated' }`.
   */
  async confirmSignup(
    options?: EmbeddedConfirmSignupInput,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    const passkey = options?.passkey;
    const signedChallenge = passkey === undefined ? undefined : readCredentialChallenge(passkey, 'confirmSignup', 'passkey');

    return this.#step(
      (client, authSession, flow) => {
        const offered = flow.next.find((item) => item.action === 'action:signup:confirm:v1');

        // A passkey made for another login (another tab, before a newer start replaced the stored one) would be
        // ignored by Auth0 when the stored item offers none, and the account would be created without it. Without a
        // `signup:confirm` item at all, Auth0 answers for an action it does not offer (`invalid_request`).
        if (signedChallenge !== undefined && offered?.action === 'action:signup:confirm:v1') {
          if (!offered.authnParamsPublicKey) {
            throw new MissingTransactionError(
              'The signup step in progress does not offer a passkey. Reload to get the current step with ' +
                '`embedded.getNext()`, and send a passkey only when its item has `authnParamsPublicKey`.'
            );
          }

          if (!isSameChallenge(signedChallenge, offered.authnParamsPublicKey.challenge)) {
            throw new MissingTransactionError(
              'The passkey was not created for the signup step in progress. Reload to get the current options with ' +
                '`embedded.getNext()`, or call `embedded.authorize()` to start again. If this happens on every attempt, ' +
                'check that the browser decodes the challenge in `authnParamsPublicKey` from base64url before it calls `navigator.credentials.create()`.'
            );
          }
        }

        return client.confirmSignup(
          { password: options?.password, passkey, customFields: options?.customFields, authSession },
          requestOptions
        );
      },
      storeOptions,
      requestOptions
    );
  }

  /**
   * Returns what the user can do now, from the stored flow. No request is sent to Auth0.
   *
   * Use it after a page reload, to show the current step again, and to find out whether a login is in
   * progress. Returns `undefined` when there is none, or when it has expired.
   *
   * It can delete what is left of a flow that has expired or is not complete, so `storeOptions` must be able to
   * set cookies when you use a cookie-backed store.
   *
   * @param storeOptions Options passed to the Transaction Store.
   *
   * @returns A promise resolving to the current `next` list, or `undefined`.
   */
  async getNext(storeOptions?: TStoreOptions): Promise<NextAction[] | undefined> {
    return (await this.#options.flow.read(storeOptions))?.next;
  }

  /**
   * Sends one step to Auth0 for the stored flow, and keeps the flow in line with the answer.
   *
   * | Answer | Stored flow | Result |
   * | --- | --- | --- |
   * | `next` | Replaced: the new `auth_session` and `next`, the same expiry | `{ status: 'next' }` |
   * | authorization code | Deleted, then the code is exchanged and the session written | `{ status: 'authenticated' }` |
   * | error that ends the flow | Deleted | `EmbeddedAuthorizeError` |
   * | `invalid_grant` | Left alone | `EmbeddedAuthorizeError` |
   * | any other error | Kept | `EmbeddedAuthorizeError` |
   */
  async #step(
    send: SendStep,
    storeOptions?: TStoreOptions,
    requestOptions?: RequestOptions
  ): Promise<EmbeddedResult> {
    const flow = await this.#options.flow.read(storeOptions);

    if (!flow) {
      throw new MissingTransactionError(
        'There is no embedded login in progress, or it has expired. Call `embedded.authorize()` first.'
      );
    }

    const authClient = this.#options.getAuthClient(flow.domain);
    let step: EmbeddedStep;

    try {
      step = await send(authClient.embedded, flow.authSession, flow);
    } catch (e: unknown) {
      await this.#settleFailedStep(flow, e, storeOptions);
      throw e;
    }

    if (step.status === 'next') {
      const { parts, ...current } = flow;

      await this.#options.flow.write({ ...current, authSession: step.authSession, next: step.next }, storeOptions, parts);

      return this.#toNext(step);
    }

    // The authorization code is single use and the flow has nothing left to do. Delete the flow before the
    // exchange, so that a failing exchange cannot leave a flow that would only be answered with
    // `invalid_grant`. Best effort: Auth0 has issued the code, so a failing store must not cost the user this login.
    await this.#clearBestEffort(flow.parts, storeOptions);

    const tokenResponse = await authClient.embedded.getTokenByCode(
      { code: step.code, codeVerifier: flow.codeVerifier },
      requestOptions
    );

    await this.#persistSession(flow, tokenResponse, storeOptions);

    return { status: 'authenticated' };
  }

  #toNext({ next, reason, customErrorCode, customErrorMessage }: EmbeddedNextStep): EmbeddedNext {
    return {
      status: 'next',
      next,
      ...(reason !== undefined && { reason }),
      ...(customErrorCode !== undefined && { customErrorCode }),
      ...(customErrorMessage !== undefined && { customErrorMessage }),
    };
  }

  /**
   * Deletes the flow when the failure ended it. Never throws: the error the caller has to handle is the one
   * from Auth0, and a flow left behind expires.
   *
   * An `invalid_grant` leaves the flow alone. With replay protection on, two requests that read the same flow
   * both send its `auth_session`: the first one wins and stores the next one, and the other gets `invalid_grant`.
   * Deleting on `invalid_grant` would delete the winner's flow. The application restarts with `authorize()`,
   * which replaces whatever is stored.
   */
  async #settleFailedStep(flow: StoredEmbeddedFlow, error: unknown, storeOptions?: TStoreOptions): Promise<void> {
    if (error instanceof EmbeddedAuthorizeError && endsFlow(error)) {
      await this.#clearBestEffort(flow.parts, storeOptions);
    }
  }

  async #clearBestEffort(parts: number, storeOptions?: TStoreOptions): Promise<void> {
    try {
      await this.#options.flow.clear(parts, storeOptions);
    } catch {
      // see above
    }
  }

  /**
   * Writes the session for the user who just logged in, as `passkey.complete()` does: a session of the same
   * user is merged, a session of another user is replaced, and the `session_expiry` ceiling is applied.
   */
  async #persistSession(
    flow: EmbeddedFlow,
    tokenResponse: TokenResponse,
    storeOptions?: TStoreOptions
  ): Promise<void> {
    const { stateStore, stateStoreIdentifier } = this.#options;
    const existingStateData = await stateStore.get(stateStoreIdentifier, storeOptions);

    const stateData = applySessionExpiryAtLogin(
      updateStateData(flow.audience ?? 'default', existingStateData, tokenResponse, { domain: flow.domain }),
      tokenResponse.claims
    );

    await stateStore.set(stateStoreIdentifier, stateData, true, storeOptions);

    // The visitor is authenticated now, so the anonymous session they may have had is over.
    await this.#options.onUserSessionEstablished?.(storeOptions);
  }
}
