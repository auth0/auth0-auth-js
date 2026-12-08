import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { createHash } from 'node:crypto';
import {
  EMBEDDED_CAPABILITIES,
  EnterpriseConnectNotSupportedError,
  MissingClientAuthError,
  NotSupportedError,
} from '@auth0/auth0-auth-js';
import type { RequestOptions } from '@auth0/auth0-auth-js';
import { ServerClient } from '../server-client.js';
import { CookieTransactionStore } from '../store/cookie-transaction-store.js';
import type { CookieHandler, CookieSerializeOptions } from '../store/cookie-handler.js';
import {
  InvalidConfigurationError,
  MissingRequiredArgumentError,
  MissingTransactionError,
  SessionExpiredError,
} from '../errors.js';
import type { ServerClientOptions, TransactionStore } from '../types.js';
import { EMBEDDED_DEFAULT_CAPABILITIES, EmbeddedAuthorizeError, TokenByCodeError } from './index.js';
import { generateToken, jwks } from '../test-utils/tokens.js';
import { DefaultStateStore } from '../test-utils/default-state-store.js';
import { DefaultAnonymousStore } from '../test-utils/default-anonymous-store.js';
import { decrypt } from '../test-utils/encryption.js';

const domain = 'auth0.local';
const clientId = 'test-client-id';
const clientSecret = 'test-client-secret';
const secret = 'test-secret-that-is-at-least-32-chars';
const flowCookie = '__a0_embedded_tx';

let idToken: string;

/**
 * The cookie jar of one browser. It is also the `storeOptions` of every call, so a store call that does not
 * receive `storeOptions` fails.
 */
interface Browser {
  cookies: Map<string, { value: string; options?: CookieSerializeOptions }>;
}

class BrowserCookieHandler implements CookieHandler<Browser> {
  #jar(storeOptions?: Browser) {
    if (!storeOptions) {
      throw new Error('StoreOptions not provided');
    }

    return storeOptions.cookies;
  }

  setCookie(name: string, value: string, options?: CookieSerializeOptions, storeOptions?: Browser): void {
    this.#jar(storeOptions).set(name, { value, options });
  }

  getCookie(name: string, storeOptions?: Browser): string | undefined {
    return this.#jar(storeOptions).get(name)?.value;
  }

  getCookies(storeOptions?: Browser): Record<string, string> {
    return Object.fromEntries([...this.#jar(storeOptions)].map(([name, cookie]) => [name, cookie.value]));
  }

  deleteCookie(name: string, storeOptions?: Browser): void {
    this.#jar(storeOptions).delete(name);
  }
}

const newBrowser = (): Browser => ({ cookies: new Map() });

/** A browser with the same cookies, as another tab sends them. */
const copyOf = (browser: Browser): Browser => ({ cookies: new Map(browser.cookies) });

const cookieNames = (browser: Browser) => [...browser.cookies.keys()].sort();

const snapshot = (browser: Browser) => JSON.stringify([...browser.cookies]);

const readCookie = async (browser: Browser, name = flowCookie) => {
  const cookie = browser.cookies.get(name);

  return cookie && { data: await decrypt<Record<string, unknown>>(cookie.value, secret, name), options: cookie.options };
};

const makeClient = (options: Partial<ServerClientOptions<Browser>> = {}) =>
  new ServerClient<Browser>({
    domain,
    clientId,
    clientSecret,
    transactionStore: new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler()),
    stateStore: new DefaultStateStore({ secret }),
    ...options,
  });

const passwordNext = [{ action: 'action:verify:password:v1' }];
const identifyNext = [
  { action: 'action:identify:email:v1' },
  { action: 'action:identify:username:v1' },
  { action: 'something:new:v1', future: true },
];
const otpNext = [{ action: 'action:verify:otp:v1', channel: 'email', identifier: 'j***@example.com' }];

const passkeyOptions = (challenge: string) => ({
  challenge,
  timeout: 60000,
  userVerification: 'preferred',
  rpId: 'login.example.com',
});
// Auth0 lists the passkey item after the identify items, so the SDK must find it by its action.
const passkeyNext = (challenge: string) => [
  { action: 'action:identify:email:v1' },
  { action: 'action:verify:passkey:v1', authn_params_public_key: passkeyOptions(challenge) },
];

/** What `credential.toJSON()` gives after the user chose a passkey for `challenge`. */
const credentialFor = (challenge: string) => ({
  id: 'cred-id',
  rawId: 'cred-id',
  type: 'public-key',
  authenticatorAttachment: 'platform',
  response: {
    clientDataJSON: Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge, origin: 'https://login.example.com' })
    ).toString('base64url'),
    authenticatorData: 'YXV0aA',
    signature: 'c2ln',
    userHandle: 'dXNlcg',
  },
});

/** The WebAuthn creation options of a `signup:confirm` item that offers a passkey. */
const creationOptions = (challenge: string) => ({
  challenge,
  rp: { id: 'login.example.com', name: 'Example' },
  user: { id: 'dXNlcg', name: 'jane@example.com', displayName: 'jane@example.com' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
  timeout: 900000,
});
const signupConfirmNext = (challenge: string) => [
  { action: 'action:signup:confirm:v1', authn_params_public_key: creationOptions(challenge) },
];

/** What `credential.toJSON()` gives after the browser created a passkey for `challenge`. */
const registrationFor = (challenge: string) => ({
  id: 'new-cred',
  rawId: 'new-cred',
  type: 'public-key',
  authenticatorAttachment: 'platform',
  response: {
    clientDataJSON: Buffer.from(
      JSON.stringify({ type: 'webauthn.create', challenge, origin: 'https://login.example.com' })
    ).toString('base64url'),
    attestationObject: 'YXR0ZXN0',
    transports: ['internal'],
  },
});

/** What the SDK makes of `identifyNext`: the action it does not know is kept, as `unknown`. */
const parsedIdentifyNext = [
  { action: 'action:identify:email:v1' },
  { action: 'action:identify:username:v1' },
  { action: 'unknown', rawAction: 'something:new:v1' },
];

const nextBody = (authSession: string, next: unknown[], reason?: string) => ({
  error: 'insufficient_authorization',
  auth_session: authSession,
  next,
  ...(reason && { error_description: reason }),
});

const buildTokenResponse = () => ({
  access_token: 'embedded_access_token',
  id_token: idToken,
  refresh_token: 'embedded_refresh_token',
  token_type: 'Bearer',
  expires_in: 86400,
  scope: 'openid profile email',
});

const readTokenRequestBody = async (request: Request) =>
  Object.fromEntries(await request.formData()) as Record<string, string>;

/** A request the app server sent to `/e/authorize`. */
interface AuthorizeRequest {
  body: Record<string, unknown>;
  headers: Headers;
}

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () =>
    HttpResponse.json({
      issuer: `https://${domain}/`,
      authorization_endpoint: `https://${domain}/authorize`,
      token_endpoint: `https://${domain}/oauth/token`,
      jwks_uri: `https://${domain}/.well-known/jwks.json`,
    })
  ),
  http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks }))
);

/**
 * Answers `/e/authorize` with `respond` and records every request. `host` is the tenant that answers.
 */
const onAuthorize = (
  respond: (request: AuthorizeRequest, index: number) => Response | Promise<Response>,
  host = domain
) => {
  const requests: AuthorizeRequest[] = [];

  server.use(
    http.post(`https://${host}/e/authorize`, async ({ request }) => {
      const recorded = { body: (await request.json()) as Record<string, unknown>, headers: request.headers };
      requests.push(recorded);
      return respond(recorded, requests.length - 1);
    })
  );

  return requests;
};

/** The default answer to every request: a 403 with `next`, an `auth_session` that counts up. */
const answerWith = (next: unknown[] = passwordNext, reason?: string, host = domain) =>
  onAuthorize((_request, index) => HttpResponse.json(nextBody(`session-${index + 1}`, next, reason), { status: 403 }), host);

const onTokenRequest = (respond: (body: Record<string, string>) => Response | Promise<Response>) => {
  const bodies: Record<string, string>[] = [];

  server.use(
    http.post(`https://${domain}/oauth/token`, async ({ request }) => {
      const body = await readTokenRequestBody(request);
      bodies.push(body);
      return respond(body);
    })
  );

  return bodies;
};

const tokenSuccess = () => onTokenRequest(() => HttpResponse.json(buildTokenResponse()));

/** A flow that is started and waiting for `next`. */
const startFlow = async (
  sc: ServerClient<Browser>,
  next: unknown[] = identifyNext,
  options: { authSession?: string } = {}
) => {
  const requests = onAuthorize(() =>
    HttpResponse.json(nextBody(options.authSession ?? 'session-1', next), { status: 403 })
  );
  const browser = newBrowser();
  await sc.embedded.authorize({ connection: 'db' }, browser);
  return { browser, requests };
};

beforeAll(async () => {
  server.listen({ onUnhandledRequest: 'error' });
  idToken = await generateToken(domain, 'sub_123', clientId);
});

afterEach(() => {
  server.resetHandlers();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

afterAll(() => {
  server.close();
});

describe('embedded.authorize', () => {
  test('starts the flow with the connection, the default capabilities, a PKCE challenge and the secret', async () => {
    const requests = answerWith(identifyNext);

    await makeClient().embedded.authorize({ connection: 'Username-Password-Authentication' }, newBrowser());

    expect(requests).toHaveLength(1);
    expect(requests[0]!.body).toEqual({
      client_id: clientId,
      client_secret: clientSecret,
      connection: 'Username-Password-Authentication',
      capabilities: [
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
      ],
      scope: 'openid profile email offline_access',
      code_challenge: expect.any(String),
      code_challenge_method: 'S256',
    });
    expect(requests[0]!.headers.get('auth0-client')).toBeTruthy();
  });

  // Actions that auth0-auth-js can send and that this version has no method for, on purpose. Add an action
  // here only after deciding that the SDK does not offer it yet.
  const NOT_YET_SUPPORTED: string[] = [];

  test('declares the actions it has a method for, and exports the list it declares', async () => {
    const requests = answerWith(identifyNext);

    await makeClient().embedded.authorize({ connection: 'db' }, newBrowser());

    const declared = requests[0]!.body.capabilities as string[];
    // A new action in auth0-auth-js without a method here must be a decision, not an accident: it either
    // gets a method and joins the defaults, or it is named in NOT_YET_SUPPORTED.
    expect(declared.filter((action) => !(EMBEDDED_CAPABILITIES as readonly string[]).includes(action))).toEqual([]);
    expect(
      (EMBEDDED_CAPABILITIES as readonly string[]).filter(
        (action) => !declared.includes(action) && !NOT_YET_SUPPORTED.includes(action)
      )
    ).toEqual([]);
    expect(declared).toEqual([...EMBEDDED_DEFAULT_CAPABILITIES]);
    expect(Object.isFrozen(EMBEDDED_DEFAULT_CAPABILITIES)).toBe(true);
  });

  test('returns what the user can do, and nothing the browser must not get', async () => {
    answerWith(identifyNext);

    const result = await makeClient().embedded.authorize({ connection: 'db' }, newBrowser());

    expect(result).toStrictEqual({ status: 'next', next: parsedIdentifyNext });
  });

  test('keeps the flow in encrypted cookies: auth_session, next, domain, verifier, audience and expiry', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-30T10:00:00.250Z'));
    const now = Math.floor(Date.now() / 1000);
    const requests = answerWith(identifyNext);
    const browser = newBrowser();

    await makeClient({ authorizationParams: { audience: 'https://api.example.com' } }).embedded.authorize(
      { connection: 'db' },
      browser
    );

    expect(cookieNames(browser)).toEqual([flowCookie]);
    const cookie = await readCookie(browser);
    expect(cookie!.data).toMatchObject({
      domain,
      audience: 'https://api.example.com',
      authSessionLength: 'session-1'.length,
      parts: 1,
      expiresAt: now + 900,
      exp: now + 900,
    });
    expect(cookie!.data.codeVerifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
    // The first characters of the flow are the auth_session, then the `next` list as JSON.
    expect(cookie!.data.data).toBe(`session-1${JSON.stringify(parsedIdentifyNext)}`);
    expect(cookie!.options).toEqual({ httpOnly: true, sameSite: 'lax', path: '/', maxAge: 900 });

    // The challenge the server got is the challenge of the verifier that was stored.
    const verifier = String(cookie!.data.codeVerifier);
    expect(requests[0]!.body.code_challenge).toBe(createHash('sha256').update(verifier).digest('base64url'));
    // Nothing was written next to the redirect-login or passkey transactions.
    expect(browser.cookies.has('__a0_tx')).toBe(false);
    expect(browser.cookies.has('__a0_passkey_tx')).toBe(false);
  });

  test('splits a realistic auth_session over several cookies that each fit what a browser keeps', async () => {
    const authSession = 'A'.repeat(4500);
    const requests = onAuthorize(() => HttpResponse.json(nextBody(authSession, identifyNext), { status: 403 }));
    const sc = makeClient();
    const browser = newBrowser();

    await sc.embedded.authorize({ connection: 'db' }, browser);

    expect(cookieNames(browser)).toEqual([flowCookie, `${flowCookie}.1`, `${flowCookie}.2`]);
    for (const [name, cookie] of browser.cookies) {
      expect(name.length + cookie.value.length, name).toBeLessThanOrEqual(3800);
    }
    expect(requests).toHaveLength(1);

    // The next step sends the whole auth_session back.
    const stepRequests = onAuthorize(() => HttpResponse.json(nextBody('B'.repeat(4500), passwordNext), { status: 403 }));
    await sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, browser);
    expect(stepRequests[0]!.body.auth_session).toBe(authSession);
  });

  test('passes scope and audience from the options, and always includes openid', async () => {
    const requests = answerWith();

    await makeClient({ authorizationParams: { scope: 'openid profile', audience: 'https://default.example.com' } }).embedded.authorize(
      { connection: 'db', scope: 'read:items', audience: 'https://api.example.com' },
      newBrowser()
    );

    expect(requests[0]!.body).toMatchObject({ scope: 'openid read:items', audience: 'https://api.example.com' });
  });

  test('takes scope and audience from authorizationParams when the call has none', async () => {
    const requests = answerWith();

    await makeClient({ authorizationParams: { scope: 'profile', audience: 'https://default.example.com' } }).embedded.authorize(
      { connection: 'db' },
      newBrowser()
    );

    expect(requests[0]!.body).toMatchObject({ scope: 'openid profile', audience: 'https://default.example.com' });
  });

  test('treats a blank audience as no audience, and falls back to the configured one', async () => {
    const requests = answerWith();

    await makeClient().embedded.authorize({ connection: 'db', audience: '' }, newBrowser());
    await makeClient({ authorizationParams: { audience: 'https://default.example.com' } }).embedded.authorize(
      { connection: 'db', audience: '' },
      newBrowser()
    );

    expect(requests[0]!.body).not.toHaveProperty('audience');
    expect(requests[1]!.body).toMatchObject({ audience: 'https://default.example.com' });
  });

  test('sends the capabilities it is given', async () => {
    const requests = answerWith();

    await makeClient().embedded.authorize(
      { connection: 'db', capabilities: ['action:identify:email:v1', 'action:verify:password:v1'] },
      newBrowser()
    );

    expect(requests[0]!.body.capabilities).toEqual(['action:identify:email:v1', 'action:verify:password:v1']);
  });

  test('forwards the per-request headers and signal', async () => {
    const requests = answerWith();
    const controller = new AbortController();
    controller.abort(new Error('stop'));

    await expect(
      makeClient().embedded.authorize({ connection: 'db' }, newBrowser(), { signal: controller.signal })
    ).rejects.toThrow('stop');

    requests.length = 0;
    await makeClient().embedded.authorize({ connection: 'db' }, newBrowser(), { headers: { 'x-trace-id': 'trace-1' } });
    expect(requests[0]!.headers.get('x-trace-id')).toBe('trace-1');
  });

  test('replaces the flow of an earlier start, and the entries it no longer needs', async () => {
    const sc = makeClient();
    const browser = newBrowser();
    onAuthorize(() => HttpResponse.json(nextBody('A'.repeat(6000), identifyNext), { status: 403 }));
    await sc.embedded.authorize({ connection: 'db' }, browser);
    expect(cookieNames(browser)).toHaveLength(4);

    onAuthorize(() => HttpResponse.json(nextBody('second', passwordNext), { status: 403 }));
    await sc.embedded.authorize({ connection: 'db' }, browser);

    expect(cookieNames(browser)).toEqual([flowCookie]);
    expect(await sc.embedded.getNext(browser)).toEqual(passwordNext);
  });

  test('stores nothing and leaves an earlier flow alone when Auth0 rejects the start', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const before = snapshot(browser);
    onAuthorize(() => HttpResponse.json({ error: 'invalid_request', error_description: 'bad connection' }, { status: 400 }));

    const error = await sc.embedded.authorize({ connection: 'nope' }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
    expect(error).toMatchObject({ error: 'invalid_request', reason: 'bad connection', statusCode: 400 });
    expect(snapshot(browser)).toBe(before);
  });

  test('reports a tenant without Embedded Authorize as feature_disabled', async () => {
    onAuthorize(() => new HttpResponse('Not Found', { status: 404 }));

    await expect(makeClient().embedded.authorize({ connection: 'db' }, newBrowser())).rejects.toMatchObject({
      error: 'feature_disabled',
      isRetryable: false,
    });
  });

  test.each([
    ['organization', { organization: 'org_123' }],
    ['authorizationParams.organization', { authorizationParams: { organization: 'org_123' } }],
  ])('refuses a client configured with %s, before any request', async (_name, options) => {
    const requests = answerWith();
    const browser = newBrowser();

    const error = await makeClient(options).embedded.authorize({ connection: 'db' }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(InvalidConfigurationError);
    expect(error.message).toContain('organization');
    expect(requests).toHaveLength(0);
    expect(browser.cookies.size).toBe(0);
  });

  test.each([
    ['a prefix of the transaction identifier', { embeddedTransactionIdentifier: '__a0' }],
    ['the state identifier', { embeddedTransactionIdentifier: '__a0_session' }],
    ['starting with the passkey identifier', { embeddedTransactionIdentifier: '__a0_passkey_tx_embedded' }],
    ['the passkey identifier itself', { embeddedTransactionIdentifier: '__a0_passkey_tx' }],
    ['a passkey identifier that starts with it', { passkeyTransactionIdentifier: '__a0_embedded_tx_passkey' }],
  ])('refuses an embedded identifier that is %s, before any request', async (_name, options) => {
    const requests = answerWith();

    await expect(makeClient(options).embedded.authorize({ connection: 'db' }, newBrowser())).rejects.toBeInstanceOf(
      InvalidConfigurationError
    );
    expect(requests).toHaveLength(0);
  });

  test('uses the embedded identifier it is configured with', async () => {
    answerWith();
    const browser = newBrowser();
    const sc = makeClient({ embeddedTransactionIdentifier: '__my_embedded' });

    await sc.embedded.authorize({ connection: 'db' }, browser);

    expect(cookieNames(browser)).toEqual(['__my_embedded']);
    expect(await sc.embedded.getNext(browser)).toEqual(passwordNext);
  });

  test('an anonymous store does not collide with the default identifier', async () => {
    answerWith();

    await expect(
      makeClient({ anonymousStore: new DefaultAnonymousStore({ secret }) }).embedded.authorize(
        { connection: 'db' },
        newBrowser()
      )
    ).resolves.toMatchObject({ status: 'next' });
  });

  test('refuses an anonymous session identifier that is a prefix of the embedded identifier', async () => {
    const requests = answerWith();

    await expect(
      makeClient({
        anonymousStore: new DefaultAnonymousStore({ secret }),
        anonymousSessionIdentifier: '__a0_emb',
      }).embedded.authorize({ connection: 'db' }, newBrowser())
    ).rejects.toBeInstanceOf(InvalidConfigurationError);
    expect(requests).toHaveLength(0);
  });

  test('a client with no secret and no mTLS gets MissingClientAuthError, with nothing sent or stored', async () => {
    const requests = answerWith();
    const browser = newBrowser();

    await expect(
      makeClient({ clientSecret: undefined }).embedded.authorize({ connection: 'db' }, browser)
    ).rejects.toBeInstanceOf(MissingClientAuthError);
    expect(requests).toHaveLength(0);
    expect(browser.cookies.size).toBe(0);
  });

  test('a client with only a client assertion key gets NotSupportedError, with nothing sent or stored', async () => {
    const requests = answerWith();
    const browser = newBrowser();
    const { privateKey } = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify']
    );
    const pem = await crypto.subtle.exportKey('pkcs8', privateKey);
    const clientAssertionSigningKey = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(pem).toString('base64')}\n-----END PRIVATE KEY-----`;

    await expect(
      makeClient({ clientSecret: undefined, clientAssertionSigningKey }).embedded.authorize({ connection: 'db' }, browser)
    ).rejects.toBeInstanceOf(NotSupportedError);
    expect(requests).toHaveLength(0);
    expect(browser.cookies.size).toBe(0);
  });

  test('does not send the client secret under mTLS', async () => {
    const requests = answerWith();

    await makeClient({ clientSecret: undefined, useMtls: true, customFetch: fetch }).embedded.authorize(
      { connection: 'db' },
      newBrowser()
    );

    expect(requests[0]!.body).not.toHaveProperty('client_secret');
  });

  test('stores an auth_session that is too large for the entries the SDK writes as nothing', async () => {
    onAuthorize(() => HttpResponse.json(nextBody('A'.repeat(20000), passwordNext), { status: 403 }));
    const browser = newBrowser();

    await expect(makeClient().embedded.authorize({ connection: 'db' }, browser)).rejects.toMatchObject({
      error: 'invalid_response',
    });
    expect(browser.cookies.size).toBe(0);
  });
});

describe('embedded steps', () => {
  const steps = [
    {
      name: 'identify (email)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.identify({ identifier: 'jane@example.com', type: 'email' }, browser, requestOptions),
      fields: { action: 'action:identify:email:v1', email: 'jane@example.com' },
    },
    {
      name: 'identify (username)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.identify({ identifier: 'jane', type: 'username' }, browser, requestOptions),
      fields: { action: 'action:identify:username:v1', username: 'jane' },
    },
    {
      name: 'identify (phone)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.identify({ identifier: '+14155550100', type: 'phone' }, browser, requestOptions),
      fields: { action: 'action:identify:phone:v1', phone: '+14155550100' },
    },
    {
      name: 'challengeEmail',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) => sc.embedded.challengeEmail({ index: 1 }, browser, requestOptions),
      fields: { action: 'action:challenge:email:v1', index: 1 },
    },
    {
      name: 'challengePhone (text)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.challengePhone({ index: 0, deliveryMethod: 'text' }, browser, requestOptions),
      fields: { action: 'action:challenge:phone:v1', index: 0, delivery_method: 'text' },
    },
    {
      name: 'challengePhone (voice)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.challengePhone({ index: 2, deliveryMethod: 'voice' }, browser, requestOptions),
      fields: { action: 'action:challenge:phone:v1', index: 2, delivery_method: 'voice' },
    },
    {
      name: 'verifyOtp (default type)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) => sc.embedded.verifyOtp({ otp: '123456' }, browser, requestOptions),
      fields: { action: 'action:verify:otp:v1', otp: '123456', type: 'oob' },
    },
    {
      name: 'verifyOtp (totp)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.verifyOtp({ otp: '123456', type: 'totp' }, browser, requestOptions),
      fields: { action: 'action:verify:otp:v1', otp: '123456', type: 'totp' },
    },
    {
      name: 'verifyPassword',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.verifyPassword({ password: 'correct horse' }, browser, requestOptions),
      fields: { action: 'action:verify:password:v1', password: 'correct horse' },
    },
    {
      name: 'verifyPasskey (no passkey item in the stored login: Auth0 decides)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.verifyPasskey({ credential: credentialFor('c2hvdWxk') }, browser, requestOptions),
      fields: { action: 'action:verify:passkey:v1', authn_response: credentialFor('c2hvdWxk') },
    },
    {
      name: 'challengePush',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.challengePush({ index: 1 }, browser, requestOptions),
      fields: { action: 'action:challenge:push:v1', index: 1 },
    },
    {
      name: 'verifyOob',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.verifyOob(browser, requestOptions),
      fields: { action: 'action:verify:oob:v1' },
    },
    {
      name: 'verifyRecoveryCode',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.verifyRecoveryCode({ code: 'ABCD-EFGH' }, browser, requestOptions),
      fields: { action: 'action:verify:recovery-code:v1', code: 'ABCD-EFGH' },
    },
    {
      name: 'confirmRecoveryCode',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.confirmRecoveryCode(browser, requestOptions),
      fields: { action: 'action:confirm:recovery-code:v1' },
    },
    {
      name: 'enrollTotp',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.enrollTotp(browser, requestOptions),
      fields: { action: 'action:enroll:totp:v1' },
    },
    {
      name: 'confirmTotp',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.confirmTotp({ otp: '123456' }, browser, requestOptions),
      fields: { action: 'action:confirm:totp:v1', otp: '123456' },
    },
    {
      name: 'enrollPhone (text)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.enrollPhone({ phone: '+14155550100', deliveryMethod: 'text' }, browser, requestOptions),
      fields: { action: 'action:enroll:phone:v1', phone: '+14155550100', delivery_method: 'text' },
    },
    {
      name: 'enrollPhone (voice)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.enrollPhone({ phone: '+14155550100', deliveryMethod: 'voice' }, browser, requestOptions),
      fields: { action: 'action:enroll:phone:v1', phone: '+14155550100', delivery_method: 'voice' },
    },
    {
      name: 'enrollPush',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.enrollPush(browser, requestOptions),
      fields: { action: 'action:enroll:push:v1' },
    },
    {
      name: 'enrollRecoveryCode',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.enrollRecoveryCode(browser, requestOptions),
      fields: { action: 'action:enroll:recovery-code:v1' },
    },
    {
      name: 'signup',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) => sc.embedded.signup(browser, requestOptions),
      fields: { action: 'action:signup:v1' },
    },
    {
      name: 'confirmSignup (with a password)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.confirmSignup({ password: 'a new password' }, browser, requestOptions),
      fields: { action: 'action:signup:confirm:v1', password: 'a new password' },
    },
    {
      name: 'confirmSignup (no options)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) => sc.embedded.confirmSignup(undefined, browser, requestOptions),
      fields: { action: 'action:signup:confirm:v1' },
    },
    {
      name: 'confirmSignup (empty password)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) => sc.embedded.confirmSignup({ password: '' }, browser, requestOptions),
      fields: { action: 'action:signup:confirm:v1' },
    },
    {
      name: 'confirmSignup (with a password and custom fields)',
      call: (sc: ServerClient<Browser>, browser: Browser, requestOptions?: RequestOptions) =>
        sc.embedded.confirmSignup({ password: 'a new password', customFields: { plan: 'pro' } }, browser, requestOptions),
      fields: { action: 'action:signup:confirm:v1', password: 'a new password', custom_fields: { plan: 'pro' } },
    },
  ];

  test.each(steps)('$name sends the stored auth_session and the action fields, and no client credential', async ({ call, fields }) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = answerWith(otpNext);

    const result = await call(sc, browser);

    expect(result).toEqual({ status: 'next', next: otpNext });
    expect(requests).toHaveLength(1);
    expect(requests[0]!.body).toStrictEqual({ client_id: clientId, auth_session: 'session-1', ...fields });
    expect(requests[0]!.headers.get('auth0-client')).toBeTruthy();
  });

  test.each(steps)('$name passes the per-request options to the request and to the token exchange', async ({ call }) => {
    const exchangeHeaders: Headers[] = [];
    server.use(
      http.post(`https://${domain}/oauth/token`, ({ request }) => {
        exchangeHeaders.push(request.headers);
        return HttpResponse.json(buildTokenResponse());
      })
    );
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }));

    await call(sc, browser, { headers: { 'x-trace-id': 'trace-9' } });

    expect(requests[0]!.headers.get('x-trace-id')).toBe('trace-9');
    expect(exchangeHeaders[0]!.get('x-trace-id')).toBe('trace-9');
  });

  test('sends only the fields of the action, even when the caller passes more', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = answerWith(otpNext);

    await sc.embedded.identify(
      { identifier: 'jane@example.com', type: 'email', authSession: 'attacker', client_secret: 'x' } as never,
      browser
    );

    expect(requests[0]!.body).toStrictEqual({
      client_id: clientId,
      auth_session: 'session-1',
      action: 'action:identify:email:v1',
      email: 'jane@example.com',
    });
  });

  test('identify with a type it does not know throws a TypeError, without a request, and keeps the flow', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const before = snapshot(browser);
    const requests = answerWith(otpNext);

    await expect(sc.embedded.identify({ identifier: '+15551234567', type: 'fax' as never }, browser)).rejects.toBeInstanceOf(
      TypeError
    );

    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test('replaces the stored auth_session and next, and keeps the verifier, domain and expiry', async () => {
    const sc = makeClient({ authorizationParams: { audience: 'https://api.example.com' } });
    const { browser } = await startFlow(sc);
    const first = await readCookie(browser);
    onAuthorize(() => HttpResponse.json(nextBody('rotated', otpNext), { status: 403 }));

    await sc.embedded.identify({ identifier: 'jane@example.com', type: 'email' }, browser);

    const second = await readCookie(browser);
    expect(second!.data.data).toBe(`rotated${JSON.stringify(otpNext)}`);
    expect(second!.data).toMatchObject({
      authSessionLength: 'rotated'.length,
      codeVerifier: first!.data.codeVerifier,
      domain,
      audience: 'https://api.example.com',
      expiresAt: first!.data.expiresAt,
    });
    expect(await sc.embedded.getNext(browser)).toEqual(otpNext);
  });

  test('sends the rotated auth_session with the next step', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = onAuthorize((_request, index) =>
      HttpResponse.json(nextBody(`rotated-${index + 1}`, index === 0 ? otpNext : passwordNext), { status: 403 })
    );

    await sc.embedded.identify({ identifier: 'jane@example.com', type: 'email' }, browser);
    await sc.embedded.challengeEmail({ index: 0 }, browser);
    await sc.embedded.verifyOtp({ otp: '123456' }, browser);

    expect(requests.map((r) => r.body.auth_session)).toEqual(['session-1', 'rotated-1', 'rotated-2']);
  });

  test('does not move the expiry of the flow forward', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-30T10:00:00Z'));
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const expiresAt = (await readCookie(browser))!.data.expiresAt;
    vi.setSystemTime(new Date('2026-11-30T10:10:00Z'));
    answerWith(otpNext);

    await sc.embedded.identify({ identifier: 'jane@example.com', type: 'email' }, browser);

    const cookie = await readCookie(browser);
    expect(cookie!.data.expiresAt).toBe(expiresAt);
    expect(cookie!.options!.maxAge).toBe(300);
  });

  test('returns the reason when the input was not enough, and keeps the flow', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, otpNext);
    answerWith(otpNext, 'invalid_code');

    const result = await sc.embedded.verifyOtp({ otp: '000000' }, browser);

    expect(result).toEqual({ status: 'next', next: otpNext, reason: 'invalid_code' });
    expect(await sc.embedded.getNext(browser)).toEqual(otpNext);
  });

  test('keeps a reason this SDK does not know as it is', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    answerWith(otpNext, 'a_future_reason');

    expect(await sc.embedded.verifyOtp({ otp: '1' }, browser)).toMatchObject({ reason: 'a_future_reason' });
  });

  test.each(steps)('$name throws MissingTransactionError when there is no flow, without a request', async ({ call }) => {
    const requests = answerWith();

    await expect(call(makeClient(), newBrowser())).rejects.toBeInstanceOf(MissingTransactionError);
    expect(requests).toHaveLength(0);
  });

  test('throws MissingTransactionError once the flow has expired, and deletes it', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-30T10:00:00Z'));
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    vi.setSystemTime(new Date('2026-11-30T10:15:01Z'));
    const requests = answerWith();

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(MissingTransactionError);
    expect(requests).toHaveLength(0);
    expect(browser.cookies.size).toBe(0);
  });

  test('throws MissingTransactionError for a flow that is not complete', async () => {
    const sc = makeClient();
    const browser = newBrowser();
    onAuthorize(() => HttpResponse.json(nextBody('A'.repeat(4500), passwordNext), { status: 403 }));
    await sc.embedded.authorize({ connection: 'db' }, browser);
    browser.cookies.delete(`${flowCookie}.1`);
    const requests = answerWith();

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(MissingTransactionError);
    expect(requests).toHaveLength(0);
    expect(browser.cookies.size).toBe(0);
  });

  test('a flow does not work in another browser', async () => {
    const sc = makeClient();
    await startFlow(sc);

    await expect(sc.embedded.verifyPassword({ password: 'x' }, newBrowser())).rejects.toBeInstanceOf(
      MissingTransactionError
    );
  });

  test('a flow encrypted with another secret is not readable', async () => {
    const { browser } = await startFlow(makeClient());
    const other = makeClient({
      transactionStore: new CookieTransactionStore<Browser>(
        { secret: 'another-secret-that-is-at-least-32-chars' },
        new BrowserCookieHandler()
      ),
    });

    await expect(other.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(
      MissingTransactionError
    );
  });

  test('a store error is not reported as a missing flow', async () => {
    const store = new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler());
    vi.spyOn(store, 'get').mockRejectedValue(new Error('store unavailable'));

    await expect(
      makeClient({ transactionStore: store }).embedded.verifyPassword({ password: 'x' }, newBrowser())
    ).rejects.toThrow('store unavailable');
  });

  test('a store error while keeping the new auth_session is thrown', async () => {
    const store = new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler());
    const sc = makeClient({ transactionStore: store });
    const { browser } = await startFlow(sc);
    answerWith(otpNext);
    vi.spyOn(store, 'set').mockRejectedValue(new Error('store unavailable'));

    await expect(sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, browser)).rejects.toThrow(
      'store unavailable'
    );
  });
});

describe('embedded.getNext', () => {
  test('returns the stored next list without a request', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = answerWith();

    expect(await sc.embedded.getNext(browser)).toEqual(parsedIdentifyNext);
    expect(requests).toHaveLength(0);
  });

  test('works from another ServerClient, as after a restart of the app', async () => {
    const { browser } = await startFlow(makeClient());

    expect(await makeClient().embedded.getNext(browser)).toHaveLength(3);
  });

  test('returns undefined when there is no flow, or it has expired', async () => {
    expect(await makeClient().embedded.getNext(newBrowser())).toBeUndefined();

    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-30T10:00:00Z'));
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    vi.setSystemTime(new Date('2026-11-30T10:16:00Z'));

    expect(await sc.embedded.getNext(browser)).toBeUndefined();
  });
});

describe('what happens to the stored flow after a failed step', () => {
  const failures: [string, () => Response, 'cleared' | 'kept' | 'untouched'][] = [
    ['403 access_denied', () => HttpResponse.json({ error: 'access_denied', error_description: 'too_many_wrong_otp_attempts' }, { status: 403 }), 'cleared'],
    ['403 unauthorized_client', () => HttpResponse.json({ error: 'unauthorized_client' }, { status: 403 }), 'cleared'],
    ['401 invalid_client', () => HttpResponse.json({ error: 'invalid_client' }, { status: 401 }), 'cleared'],
    ['400 invalid_client', () => HttpResponse.json({ error: 'invalid_client' }, { status: 400 }), 'cleared'],
    ['401 without a JSON error', () => new HttpResponse('Unauthorized', { status: 401 }), 'cleared'],
    ['404 (the feature is off)', () => new HttpResponse('Not Found', { status: 404 }), 'cleared'],
    ['400 invalid_grant', () => HttpResponse.json({ error: 'invalid_grant' }, { status: 400 }), 'untouched'],
    ['400 invalid_request', () => HttpResponse.json({ error: 'invalid_request', error_description: 'bad' }, { status: 400 }), 'kept'],
    ['429 too_many_requests', () => HttpResponse.json({ error: 'too_many_requests', error_description: 'ip_blocked' }, { status: 429 }), 'kept'],
    ['429 access_denied (slow down)', () => HttpResponse.json({ error: 'access_denied' }, { status: 429, headers: { 'retry-after': '2' } }), 'kept'],
    ['500', () => HttpResponse.json({ error: 'server_error' }, { status: 500 }), 'kept'],
    ['502 without JSON', () => new HttpResponse('Bad Gateway', { status: 502 }), 'kept'],
    ['200 without a code', () => HttpResponse.json({}), 'kept'],
    ['a network error', () => HttpResponse.error(), 'kept'],
  ];

  test.each(failures.map(([name, respond, outcome]) => ({ name, respond, outcome })))('$name: the flow is $outcome', async ({ respond, outcome }) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const before = snapshot(browser);
    onAuthorize(respond);

    const error = await sc.embedded.verifyPassword({ password: 'x' }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
    if (outcome === 'cleared') {
      expect(browser.cookies.size).toBe(0);
      await expect(sc.embedded.getNext(browser)).resolves.toBeUndefined();
    } else {
      expect(snapshot(browser)).toBe(before);
      await expect(sc.embedded.getNext(browser)).resolves.toHaveLength(3);
    }
  });

  test('a flow of several cookies is cleared completely', async () => {
    const sc = makeClient();
    const browser = newBrowser();
    onAuthorize(() => HttpResponse.json(nextBody('A'.repeat(6000), passwordNext), { status: 403 }));
    await sc.embedded.authorize({ connection: 'db' }, browser);
    onAuthorize(() => HttpResponse.json({ error: 'access_denied' }, { status: 403 }));

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(EmbeddedAuthorizeError);

    expect(browser.cookies.size).toBe(0);
  });

  test('the error carries what the application needs and none of the flow', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    onAuthorize(() =>
      HttpResponse.json(
        { error: 'access_denied', error_description: 'blocked', custom_error_code: 'BLOCKED', custom_error_message: 'Not today' },
        { status: 403, headers: { 'set-cookie': 'sid=secret', 'retry-after': '30' } }
      )
    );

    const error = await sc.embedded.verifyPassword({ password: 'hunter2' }, browser).catch((e) => e);

    expect(error).toMatchObject({
      error: 'access_denied',
      reason: 'blocked',
      statusCode: 403,
      customErrorCode: 'BLOCKED',
      customErrorMessage: 'Not today',
      isRetryable: false,
    });
    expect(error.headers.get('retry-after')).toBe('30');
    expect(error.headers.get('set-cookie')).toBeNull();
    expect(JSON.stringify({ ...error, m: error.message })).not.toMatch(/session-1|hunter2|sid=secret/);
  });

  test('a store error while clearing does not replace the error from Auth0', async () => {
    const store = new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler());
    const sc = makeClient({ transactionStore: store });
    const { browser } = await startFlow(sc);
    onAuthorize(() => HttpResponse.json({ error: 'access_denied' }, { status: 403 }));
    vi.spyOn(store, 'delete').mockRejectedValue(new Error('store unavailable'));

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(EmbeddedAuthorizeError);
  });

  test('a network failure leaves the flow alone', async () => {
    const sc = makeClient({ customFetch: () => Promise.reject(new Error('custom fetch broke')) });
    const { browser } = await startFlow(makeClient());
    const before = snapshot(browser);

    // `customFetch` makes every request fail; the embedded client reports it as a network error.
    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toMatchObject({
      error: 'network_error',
      isRetryable: true,
    });
    expect(snapshot(browser)).toBe(before);
  });

  test('a caller abort leaves the flow alone and reaches the caller unchanged', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const before = snapshot(browser);
    answerWith();
    const controller = new AbortController();
    const reason = new Error('user navigated away');
    controller.abort(reason);

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser, { signal: controller.signal })).rejects.toBe(reason);
    expect(snapshot(browser)).toBe(before);
  });

  test('a second tab that sends a used auth_session gets invalid_grant, and the first tab keeps its flow', async () => {
    const used = new Set<string>();
    const respond = (request: AuthorizeRequest) => {
      const authSession = String(request.body.auth_session);
      if (used.has(authSession)) {
        return HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid or expired session' }, { status: 400 });
      }
      used.add(authSession);
      return HttpResponse.json(nextBody(`${authSession}-next`, otpNext), { status: 403 });
    };
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const staleTab = copyOf(browser);
    onAuthorize(respond);

    await sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, browser);
    const winnersFlow = snapshot(browser);
    const error = await sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, staleTab).catch((e) => e);

    expect(error).toMatchObject({ error: 'invalid_grant', isRetryable: false });
    // The loser's request did not touch the store, so with a shared store the winner's flow would still be there.
    expect(snapshot(browser)).toBe(winnersFlow);
    expect(await sc.embedded.getNext(browser)).toEqual(otpNext);
    // The application starts again with authorize(), which replaces whatever is stored.
    answerWith(passwordNext);
    await sc.embedded.authorize({ connection: 'db' }, staleTab);
    expect(await sc.embedded.getNext(staleTab)).toEqual(passwordNext);
  });
});

describe('signup and phone', () => {
  const signupNext = [
    {
      action: 'action:signup:v1',
      identifiers: { email: { required: true } },
      authentication_methods: { password: { required: true } },
    },
    { action: 'action:identify:email:v1' },
  ];
  const parsedSignupNext = [
    { action: 'action:signup:v1', identifiers: [{ type: 'email', required: true }], authenticationMethods: { password: { required: true } } },
    { action: 'action:identify:email:v1' },
  ];
  const phoneNext = [
    { action: 'action:challenge:phone:v1', index: 0, identifier: '+1******0100', delivery_methods: ['text', 'voice'] },
  ];

  test('signs a new user up: signup, identify, code, then confirmSignup with a password, which ends the login', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient();
    const requests = onAuthorize((_request, index) => {
      switch (index) {
        case 0:
          return HttpResponse.json(nextBody('s0', signupNext), { status: 403 });
        case 1:
          return HttpResponse.json(nextBody('s1', [{ action: 'action:identify:email:v1' }]), { status: 403 });
        case 2:
          // Identifying an identifier at signup sends the code. `challenge` is only the resend.
          return HttpResponse.json(
            nextBody('s2', [...otpNext, { action: 'action:challenge:email:v1', index: 0, identifier: 'n***@example.com' }]),
            { status: 403 }
          );
        case 3:
          return HttpResponse.json(
            nextBody('s3', [
              {
                action: 'action:signup:confirm:v1',
                password_complexity_options: { min_length: 8, character_types: ['lowercase'] },
              },
            ]),
            { status: 403 }
          );
        default:
          return HttpResponse.json({ authorization_code: 'code-123' });
      }
    });
    const browser = newBrowser();

    expect((await sc.embedded.authorize({ connection: 'db' }, browser)).status).toBe('next');
    expect(await sc.embedded.getNext(browser)).toEqual(parsedSignupNext);
    await sc.embedded.signup(browser);
    await sc.embedded.identify({ identifier: 'new@example.com', type: 'email' }, browser);
    const confirm = await sc.embedded.verifyOtp({ otp: '123456' }, browser);
    expect(confirm).toMatchObject({
      status: 'next',
      next: [{ action: 'action:signup:confirm:v1', passwordComplexity: { minLength: 8, characterTypes: ['lowercase'] } }],
    });

    expect(await sc.embedded.confirmSignup({ password: 'a new password' }, browser)).toStrictEqual({ status: 'authenticated' });

    expect(requests.slice(1).map((r) => r.body.action)).toEqual([
      'action:signup:v1',
      'action:identify:email:v1',
      'action:verify:otp:v1',
      'action:signup:confirm:v1',
    ]);
    expect(requests.slice(1).map((r) => r.body.auth_session)).toEqual(['s0', 's1', 's2', 's3']);
    expect(tokenBodies).toHaveLength(1);
    expect(browser.cookies.size).toBe(0);
    expect((await sc.getUser(browser))?.sub).toBe('sub_123');
  });

  test.each(['invalid_password', 'password_required', 'password_not_accepted', 'password_leaked', 'custom_fields_max_size_exceeded'])(
    'input that confirmSignup does not accept (%s) is a next step, and keeps the flow',
    async (reason) => {
      const sc = makeClient();
      const { browser } = await startFlow(sc, [{ action: 'action:signup:confirm:v1' }]);
      answerWith([{ action: 'action:signup:confirm:v1' }], reason);

      const result = await sc.embedded.confirmSignup({ password: 'weak' }, browser);

      expect(result).toEqual({ status: 'next', next: [{ action: 'action:signup:confirm:v1' }], reason });
      expect(await sc.embedded.getNext(browser)).toEqual([{ action: 'action:signup:confirm:v1' }]);
    }
  );

  test("a pre-user-registration Action's validation error is a next step with its code and message, and keeps the flow", async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, [{ action: 'action:signup:confirm:v1' }]);
    onAuthorize(() =>
      HttpResponse.json(
        {
          ...nextBody('session-2', [{ action: 'action:signup:confirm:v1' }], 'validation_error'),
          custom_error_code: 'domain_not_allowed',
          custom_error_message: 'Use your work email.',
        },
        { status: 403 }
      )
    );

    const result = await sc.embedded.confirmSignup({ password: 'pw', customFields: { plan: 'pro' } }, browser);

    expect(result).toStrictEqual({
      status: 'next',
      next: [{ action: 'action:signup:confirm:v1' }],
      reason: 'validation_error',
      customErrorCode: 'domain_not_allowed',
      customErrorMessage: 'Use your work email.',
    });
    expect(await sc.embedded.getNext(browser)).toEqual([{ action: 'action:signup:confirm:v1' }]);
  });

  test('signup when Auth0 does not offer it is an invalid_request from Auth0, and the flow is kept', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const before = snapshot(browser);
    onAuthorize(() => HttpResponse.json({ error: 'invalid_request' }, { status: 400 }));

    await expect(sc.embedded.signup(browser)).rejects.toMatchObject({ error: 'invalid_request', isRetryable: false });
    expect(snapshot(browser)).toBe(before);
  });

  test('logs a user in with a phone: identify, challengePhone, then the code from the text message', async () => {
    tokenSuccess();
    const sc = makeClient();
    const requests = onAuthorize((_request, index) => {
      switch (index) {
        case 0:
          return HttpResponse.json(nextBody('p0', [{ action: 'action:identify:phone:v1' }]), { status: 403 });
        case 1:
          return HttpResponse.json(nextBody('p1', phoneNext), { status: 403 });
        case 2:
          return HttpResponse.json(
            nextBody('p2', [{ action: 'action:verify:otp:v1', channel: 'sms', identifier: '+1******0100' }]),
            { status: 403 }
          );
        default:
          return HttpResponse.json({ authorization_code: 'code-123' });
      }
    });
    const browser = newBrowser();

    await sc.embedded.authorize({ connection: 'db' }, browser);
    const challenge = await sc.embedded.identify({ identifier: '+14155550100', type: 'phone' }, browser);
    expect(challenge).toMatchObject({ status: 'next', next: [{ action: 'action:challenge:phone:v1', deliveryMethods: ['text', 'voice'] }] });
    const code = await sc.embedded.challengePhone({ index: 0, deliveryMethod: 'text' }, browser);
    expect(code).toMatchObject({ status: 'next', next: [{ action: 'action:verify:otp:v1', channel: 'sms' }] });

    expect(await sc.embedded.verifyOtp({ otp: '123456' }, browser)).toStrictEqual({ status: 'authenticated' });

    expect(requests[2]!.body).toStrictEqual({
      client_id: clientId,
      auth_session: 'p1',
      action: 'action:challenge:phone:v1',
      index: 0,
      delivery_method: 'text',
    });
    expect(requests[1]!.body).toMatchObject({ action: 'action:identify:phone:v1', phone: '+14155550100' });
  });
});

describe('passkey login', () => {
  test('signs in with a passkey: the first step offers it, verifyPasskey ends the login', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient();
    const requests = onAuthorize((_request, index) =>
      index === 0
        ? HttpResponse.json(nextBody('k0', passkeyNext('Y2hhbGxlbmdl')), { status: 403 })
        : HttpResponse.json({ authorization_code: 'code-123' })
    );
    const browser = newBrowser();

    const first = await sc.embedded.authorize({ connection: 'db' }, browser);
    expect(first).toEqual({
      status: 'next',
      next: [
        { action: 'action:identify:email:v1' },
        { action: 'action:verify:passkey:v1', authnParamsPublicKey: passkeyOptions('Y2hhbGxlbmdl') },
      ],
    });

    expect(await sc.embedded.verifyPasskey({ credential: credentialFor('Y2hhbGxlbmdl') }, browser)).toStrictEqual({
      status: 'authenticated',
    });

    expect(requests[1]!.body).toStrictEqual({
      client_id: clientId,
      auth_session: 'k0',
      action: 'action:verify:passkey:v1',
      authn_response: credentialFor('Y2hhbGxlbmdl'),
    });
    expect(tokenBodies).toHaveLength(1);
    expect(browser.cookies.size).toBe(0);
    expect((await sc.getUser(browser))?.sub).toBe('sub_123');
  });

  test('a credential made for another challenge is refused without a request, and the flow is kept', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, passkeyNext('Y3VycmVudA'));
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded
      .verifyPasskey({ credential: credentialFor('c3RhbGU') }, browser)
      .catch((e) => e);

    expect(error).toBeInstanceOf(MissingTransactionError);
    expect(error.message).toContain('embedded.getNext()');
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test('the challenge check ignores base64 padding and the base64 alphabet', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, passkeyNext('ab-_c'));
    const requests = answerWith(otpNext);

    await sc.embedded.verifyPasskey({ credential: credentialFor('ab+/c==') }, browser);

    expect(requests).toHaveLength(1);
  });

  test('after invalid_passkey the stored login holds the fresh challenge: the old credential is refused, the new one is sent', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, passkeyNext('Zmlyc3Q'));
    onAuthorize(() => HttpResponse.json(nextBody('k1', [passkeyNext('c2Vjb25k')[1]!], 'invalid_passkey'), { status: 403 }));

    const retry = await sc.embedded.verifyPasskey({ credential: credentialFor('Zmlyc3Q') }, browser);

    expect(retry).toEqual({
      status: 'next',
      next: [{ action: 'action:verify:passkey:v1', authnParamsPublicKey: passkeyOptions('c2Vjb25k') }],
      reason: 'invalid_passkey',
    });
    expect(await sc.embedded.getNext(browser)).toEqual([
      { action: 'action:verify:passkey:v1', authnParamsPublicKey: passkeyOptions('c2Vjb25k') },
    ]);
    await expect(sc.embedded.verifyPasskey({ credential: credentialFor('Zmlyc3Q') }, browser)).rejects.toBeInstanceOf(
      MissingTransactionError
    );

    const requests = onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }));
    tokenSuccess();
    expect(await sc.embedded.verifyPasskey({ credential: credentialFor('c2Vjb25k') }, browser)).toStrictEqual({
      status: 'authenticated',
    });
    expect(requests[0]!.body.auth_session).toBe('k1');
  });

  test.each([
    ['no credential', undefined, 'credential'],
    ['a credential without a response', {}, 'credential.response.clientDataJSON'],
    ['a credential without clientDataJSON', { id: 'x', rawId: 'x', type: 'public-key', response: {} }, 'credential.response.clientDataJSON'],
    ['a clientDataJSON that is not base64url JSON', { ...credentialFor('x'), response: { ...credentialFor('x').response, clientDataJSON: '%%%' } }, 'credential.response.clientDataJSON'],
    ['a clientDataJSON without a challenge', { ...credentialFor('x'), response: { ...credentialFor('x').response, clientDataJSON: Buffer.from('{}').toString('base64url') } }, 'credential.response.clientDataJSON'],
  ])('%s throws MissingRequiredArgumentError without a request, and keeps the flow', async (_name, credential, argument) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, passkeyNext('x'));
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded.verifyPasskey({ credential: credential as never }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(MissingRequiredArgumentError);
    expect(error.message).toContain(`'${argument}'`);
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test.each([
    [
      'the PublicKeyCredential itself (binary fields are ArrayBuffers)',
      {
        id: 'cred-id',
        rawId: new ArrayBuffer(8),
        type: 'public-key',
        response: { clientDataJSON: new ArrayBuffer(8), authenticatorData: new ArrayBuffer(8), signature: new ArrayBuffer(8) },
      },
    ],
    ['a clientDataJSON that is null', { ...credentialFor('Y2hhbGxlbmdl'), response: { ...credentialFor('Y2hhbGxlbmdl').response, clientDataJSON: null } }],
    ['a rawId that is an ArrayBuffer', { ...credentialFor('Y2hhbGxlbmdl'), rawId: new ArrayBuffer(8) }],
  ])('%s throws a TypeError that names toJSON(), without a request, and keeps the flow', async (_name, credential) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, passkeyNext('Y2hhbGxlbmdl'));
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded.verifyPasskey({ credential: credential as never }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).toContain('credential.toJSON()');
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test('a missing credential is reported before the flow is read', async () => {
    const requests = answerWith();

    await expect(makeClient().embedded.verifyPasskey({} as never, newBrowser())).rejects.toBeInstanceOf(
      MissingRequiredArgumentError
    );
    expect(requests).toHaveLength(0);
  });

  test('throws MissingTransactionError when there is no login, without a request', async () => {
    const requests = answerWith();

    await expect(
      makeClient().embedded.verifyPasskey({ credential: credentialFor('Y2hhbGxlbmdl') }, newBrowser())
    ).rejects.toBeInstanceOf(MissingTransactionError);
    expect(requests).toHaveLength(0);
  });
});

describe('passkey signup', () => {
  test('signs a user up with a passkey: getNext shows the options, confirmSignup sends the passkey and ends the login', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient();
    const { browser } = await startFlow(sc, signupConfirmNext('Y2hhbGxlbmdl'));
    const requests = onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }));

    expect(await sc.embedded.getNext(browser)).toEqual([
      { action: 'action:signup:confirm:v1', authnParamsPublicKey: creationOptions('Y2hhbGxlbmdl') },
    ]);

    expect(
      await sc.embedded.confirmSignup(
        { passkey: registrationFor('Y2hhbGxlbmdl'), customFields: { plan: 'pro' } },
        browser
      )
    ).toStrictEqual({ status: 'authenticated' });

    expect(requests[0]!.body).toStrictEqual({
      client_id: clientId,
      auth_session: 'session-1',
      action: 'action:signup:confirm:v1',
      passkey: registrationFor('Y2hhbGxlbmdl'),
      custom_fields: { plan: 'pro' },
    });
    expect(tokenBodies).toHaveLength(1);
    expect(browser.cookies.size).toBe(0);
  });

  test.each([
    ['made for another challenge', signupConfirmNext('Y3VycmVudA'), 'navigator.credentials.create()'],
    ['sent when the stored item offers no passkey', [{ action: 'action:signup:confirm:v1' }], 'does not offer a passkey'],
  ])('a passkey %s is refused without a request, and the flow is kept', async (_name, next, message) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, next);
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded.confirmSignup({ passkey: registrationFor('c3RhbGU') }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(MissingTransactionError);
    expect(error.message).toContain(message);
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test('without a signup:confirm item in the stored login, Auth0 decides', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    const requests = answerWith(otpNext);

    await sc.embedded.confirmSignup({ passkey: registrationFor('Y2hhbGxlbmdl') }, browser);

    expect(requests).toHaveLength(1);
    expect(requests[0]!.body).toMatchObject({ passkey: registrationFor('Y2hhbGxlbmdl') });
  });

  test('passkey_registration_failed is a next step with the item again, and the same passkey can be sent again', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, signupConfirmNext('Zmlyc3Q'));
    onAuthorize(() =>
      HttpResponse.json(nextBody('session-2', signupConfirmNext('Zmlyc3Q'), 'passkey_registration_failed'), {
        status: 403,
      })
    );

    expect(await sc.embedded.confirmSignup({ passkey: registrationFor('Zmlyc3Q') }, browser)).toEqual({
      status: 'next',
      next: [{ action: 'action:signup:confirm:v1', authnParamsPublicKey: creationOptions('Zmlyc3Q') }],
      reason: 'passkey_registration_failed',
    });

    const requests = answerWith(otpNext);
    await sc.embedded.confirmSignup({ passkey: registrationFor('Zmlyc3Q') }, browser);
    expect(requests[0]!.body.auth_session).toBe('session-2');
  });

  test.each([
    ['null', null],
    ['a passkey without a response', {}],
    ['a clientDataJSON that is not base64url JSON', { ...registrationFor('x'), response: { ...registrationFor('x').response, clientDataJSON: '%%%' } }],
  ])('%s throws MissingRequiredArgumentError without a request, and keeps the flow', async (_name, passkey) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, signupConfirmNext('x'));
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded.confirmSignup({ passkey: passkey as never }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(MissingRequiredArgumentError);
    expect(error.message).toContain("'passkey.response.clientDataJSON'");
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });

  test.each([
    [
      'the PublicKeyCredential itself (binary fields are ArrayBuffers)',
      {
        id: 'new-cred',
        rawId: new ArrayBuffer(8),
        type: 'public-key',
        response: { clientDataJSON: new ArrayBuffer(8), attestationObject: new ArrayBuffer(8) },
      },
    ],
    [
      'a passkey without an attestationObject',
      { ...registrationFor('Y2hhbGxlbmdl'), response: { ...registrationFor('Y2hhbGxlbmdl').response, attestationObject: undefined } },
    ],
  ])('%s throws a TypeError that names toJSON(), without a request, and keeps the flow', async (_name, passkey) => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, signupConfirmNext('Y2hhbGxlbmdl'));
    const before = snapshot(browser);
    const requests = answerWith();

    const error = await sc.embedded.confirmSignup({ passkey: passkey as never }, browser).catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).toContain('credential.toJSON()');
    expect(requests).toHaveLength(0);
    expect(snapshot(browser)).toBe(before);
  });
});

describe('multi-factor steps', () => {
  const pushNext = [{ action: 'action:challenge:push:v1', index: 0, name: 'Pixel 9' }];
  const oobNext = [{ action: 'action:verify:oob:v1', poll_in_ms: 2000 }];
  const parsedOobNext = [{ action: 'action:verify:oob:v1', pollInMs: 2000 }];

  test('approves a push: challengePush, then verifyOob until the user approves, which ends the login', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient();
    const requests = onAuthorize((_request, index) => {
      switch (index) {
        case 0:
          return HttpResponse.json(nextBody('m0', pushNext), { status: 403 });
        case 1:
          return HttpResponse.json(nextBody('m1', oobNext), { status: 403 });
        case 2:
          return HttpResponse.json(nextBody('m2', oobNext, 'slow_down'), { status: 403 });
        case 3:
          return HttpResponse.json(nextBody('m3', oobNext, 'authorization_pending'), { status: 403 });
        default:
          return HttpResponse.json({ authorization_code: 'code-123' });
      }
    });
    const browser = newBrowser();

    await sc.embedded.authorize({ connection: 'db' }, browser);
    expect(await sc.embedded.challengePush({ index: 0 }, browser)).toEqual({ status: 'next', next: parsedOobNext });
    expect(await sc.embedded.verifyOob(browser)).toEqual({ status: 'next', next: parsedOobNext, reason: 'slow_down' });
    expect(await sc.embedded.verifyOob(browser)).toEqual({
      status: 'next',
      next: parsedOobNext,
      reason: 'authorization_pending',
    });
    expect(await sc.embedded.getNext(browser)).toEqual(parsedOobNext);

    expect(await sc.embedded.verifyOob(browser)).toStrictEqual({ status: 'authenticated' });

    expect(requests.slice(1).map((r) => [r.body.action, r.body.auth_session])).toEqual([
      ['action:challenge:push:v1', 'm0'],
      ['action:verify:oob:v1', 'm1'],
      ['action:verify:oob:v1', 'm2'],
      ['action:verify:oob:v1', 'm3'],
    ]);
    expect(tokenBodies).toHaveLength(1);
    expect(browser.cookies.size).toBe(0);
  });

  test.each(['authorization_rejected', 'challenge_expired'])(
    'a push that ends with access_denied (%s) throws and deletes the flow, so polling stops',
    async (reason) => {
      const sc = makeClient();
      const { browser } = await startFlow(sc, oobNext);
      onAuthorize(() => HttpResponse.json({ error: 'access_denied', error_description: reason }, { status: 403 }));

      await expect(sc.embedded.verifyOob(browser)).rejects.toMatchObject({
        error: 'access_denied',
        reason,
        isRetryable: false,
      });
      expect(browser.cookies.size).toBe(0);
      await expect(sc.embedded.verifyOob(browser)).rejects.toBeInstanceOf(MissingTransactionError);
    }
  );

  test('a second poll that read the same auth_session gets invalid_grant and leaves the winner flow', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc, oobNext);
    const used = new Set<string>();
    onAuthorize((request) => {
      const session = String(request.body.auth_session);
      if (used.has(session)) {
        return HttpResponse.json({ error: 'invalid_grant' }, { status: 400 });
      }
      used.add(session);
      return HttpResponse.json(nextBody(`rotated-${used.size}`, oobNext, 'authorization_pending'), { status: 403 });
    });
    const secondTab = copyOf(browser);

    await sc.embedded.verifyOob(browser);
    const winners = snapshot(browser);

    await expect(sc.embedded.verifyOob(secondTab)).rejects.toMatchObject({ error: 'invalid_grant' });
    expect(snapshot(browser)).toBe(winners);
  });

  test('uses a recovery code: a wrong code is a next step, a right one shows the new code, confirmRecoveryCode ends the login', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient();
    const recoveryNext = [{ action: 'action:verify:recovery-code:v1' }];
    const confirmNext = [{ action: 'action:confirm:recovery-code:v1', new_code: 'NEW-CODE-1234' }];
    const requests = onAuthorize((_request, index) => {
      switch (index) {
        case 0:
          return HttpResponse.json(nextBody('r0', recoveryNext), { status: 403 });
        case 1:
          return HttpResponse.json(nextBody('r1', recoveryNext, 'invalid_code'), { status: 403 });
        case 2:
          return HttpResponse.json(nextBody('r2', confirmNext), { status: 403 });
        default:
          return HttpResponse.json({ authorization_code: 'code-123' });
      }
    });
    const browser = newBrowser();

    await sc.embedded.authorize({ connection: 'db' }, browser);
    expect(await sc.embedded.verifyRecoveryCode({ code: 'WRONG' }, browser)).toEqual({
      status: 'next',
      next: recoveryNext,
      reason: 'invalid_code',
    });
    const confirm = await sc.embedded.verifyRecoveryCode({ code: 'RIGHT' }, browser);
    expect(confirm).toEqual({ status: 'next', next: [{ action: 'action:confirm:recovery-code:v1', newCode: 'NEW-CODE-1234' }] });
    // The new code is part of the stored login, but it is encrypted in the cookies.
    expect([...browser.cookies.values()].some((cookie) => cookie.value.includes('NEW-CODE-1234'))).toBe(false);
    // So a reload before the user saved it shows it again.
    expect(await sc.embedded.getNext(browser)).toEqual([{ action: 'action:confirm:recovery-code:v1', newCode: 'NEW-CODE-1234' }]);

    expect(await sc.embedded.confirmRecoveryCode(browser)).toStrictEqual({ status: 'authenticated' });

    expect(requests.slice(1).map((r) => r.body.action)).toEqual([
      'action:verify:recovery-code:v1',
      'action:verify:recovery-code:v1',
      'action:confirm:recovery-code:v1',
    ]);
    expect(requests[1]!.body.code).toBe('WRONG');
    expect(tokenBodies).toHaveLength(1);
    expect(browser.cookies.size).toBe(0);
  });

  describe('enrollment', () => {
    const offers = [
      { action: 'action:enroll:push:v1', app_name: 'Auth0 Guardian', apple_app_link: 'https://apps.apple.com/x', google_app_link: 'https://play.google.com/x' },
      { action: 'action:enroll:totp:v1' },
      { action: 'action:enroll:phone:v1', delivery_methods: ['text', 'voice'] },
    ];
    const parsedOffers = [
      { action: 'action:enroll:push:v1', appName: 'Auth0 Guardian', appleAppLink: 'https://apps.apple.com/x', googleAppLink: 'https://play.google.com/x' },
      { action: 'action:enroll:totp:v1' },
      { action: 'action:enroll:phone:v1', deliveryMethods: ['text', 'voice'] },
    ];
    const totpUri = 'otpauth://totp/acme:jane%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=acme';

    test('enrolls an authenticator app: the uri survives a reload, a wrong code is a next step, then the recovery code ends the login', async () => {
      const tokenBodies = tokenSuccess();
      const sc = makeClient();
      const pending = [{ action: 'action:confirm:totp:v1', uri: totpUri }, ...offers];
      const requests = onAuthorize((_request, index) => {
        switch (index) {
          case 0:
            return HttpResponse.json(nextBody('e0', offers), { status: 403 });
          case 1:
            return HttpResponse.json(nextBody('e1', pending), { status: 403 });
          case 2:
            return HttpResponse.json(nextBody('e2', pending, 'invalid_code'), { status: 403 });
          case 3:
            return HttpResponse.json(nextBody('e3', [{ action: 'action:enroll:recovery-code:v1' }]), { status: 403 });
          case 4:
            return HttpResponse.json(nextBody('e4', [{ action: 'action:confirm:recovery-code:v1', new_code: 'RC-1' }]), {
              status: 403,
            });
          default:
            return HttpResponse.json({ authorization_code: 'code-123' });
        }
      });
      const browser = newBrowser();

      expect(await sc.embedded.authorize({ connection: 'db' }, browser)).toEqual({ status: 'next', next: parsedOffers });
      const confirm = await sc.embedded.enrollTotp(browser);
      expect(confirm).toEqual({ status: 'next', next: [{ action: 'action:confirm:totp:v1', uri: totpUri }, ...parsedOffers] });
      // The uri holds the TOTP key: it is stored with the login, encrypted, so a reload can show the QR code again.
      expect([...browser.cookies.values()].some((cookie) => cookie.value.includes('JBSWY3DPEHPK3PXP'))).toBe(false);
      expect((await sc.embedded.getNext(browser))?.[0]).toEqual({ action: 'action:confirm:totp:v1', uri: totpUri });

      expect(await sc.embedded.confirmTotp({ otp: '000000' }, browser)).toMatchObject({ status: 'next', reason: 'invalid_code' });
      expect(await sc.embedded.confirmTotp({ otp: '123456' }, browser)).toEqual({
        status: 'next',
        next: [{ action: 'action:enroll:recovery-code:v1' }],
      });
      expect(await sc.embedded.enrollRecoveryCode(browser)).toEqual({
        status: 'next',
        next: [{ action: 'action:confirm:recovery-code:v1', newCode: 'RC-1' }],
      });
      expect(await sc.embedded.confirmRecoveryCode(browser)).toStrictEqual({ status: 'authenticated' });

      expect(requests.slice(1).map((r) => r.body.action)).toEqual([
        'action:enroll:totp:v1',
        'action:confirm:totp:v1',
        'action:confirm:totp:v1',
        'action:enroll:recovery-code:v1',
        'action:confirm:recovery-code:v1',
      ]);
      expect(requests[3]!.body.otp).toBe('123456');
      expect(tokenBodies).toHaveLength(1);
      expect(browser.cookies.size).toBe(0);
    });

    test('enrolls a phone: enrollPhone sends the number and the delivery method, and verifyOtp ends the login', async () => {
      tokenSuccess();
      const sc = makeClient();
      const requests = onAuthorize((_request, index) => {
        switch (index) {
          case 0:
            return HttpResponse.json(nextBody('p0', offers), { status: 403 });
          case 1:
            return HttpResponse.json(nextBody('p1', offers, 'invalid_phone'), { status: 403 });
          case 2:
            return HttpResponse.json(nextBody('p2', [{ action: 'action:verify:otp:v1', channel: 'voice', identifier: '********0100' }, ...offers]), {
              status: 403,
            });
          default:
            return HttpResponse.json({ authorization_code: 'code-123' });
        }
      });
      const browser = newBrowser();

      await sc.embedded.authorize({ connection: 'db' }, browser);
      expect(await sc.embedded.enrollPhone({ phone: '+1555', deliveryMethod: 'text' }, browser)).toEqual({
        status: 'next',
        next: parsedOffers,
        reason: 'invalid_phone',
      });
      const code = await sc.embedded.enrollPhone({ phone: '+14155550100', deliveryMethod: 'voice' }, browser);
      expect(code).toEqual({
        status: 'next',
        next: [{ action: 'action:verify:otp:v1', channel: 'voice', identifier: '********0100' }, ...parsedOffers],
      });
      expect(await sc.embedded.verifyOtp({ otp: '123456' }, browser)).toStrictEqual({ status: 'authenticated' });

      expect(requests[2]!.body).toMatchObject({ action: 'action:enroll:phone:v1', phone: '+14155550100', delivery_method: 'voice' });
      expect(requests[3]!.body).toMatchObject({ action: 'action:verify:otp:v1', otp: '123456', type: 'oob' });
    });

    test('enrolls push: verifyOob polls with the uri until done, and an expired enrollment offers the enroll items again', async () => {
      tokenSuccess();
      const sc = makeClient();
      const scan = [{ action: 'action:verify:oob:v1', poll_in_ms: 2000, uri: 'otpauth://guardian?t=1' }, ...offers];
      const requests = onAuthorize((_request, index) => {
        switch (index) {
          case 0:
            return HttpResponse.json(nextBody('u0', offers), { status: 403 });
          case 1:
            return HttpResponse.json(nextBody('u1', scan), { status: 403 });
          case 2:
            return HttpResponse.json(nextBody('u2', offers, 'enrollment_expired'), { status: 403 });
          case 3:
            return HttpResponse.json(nextBody('u3', scan), { status: 403 });
          case 4:
            return HttpResponse.json(nextBody('u4', scan, 'authorization_pending'), { status: 403 });
          default:
            return HttpResponse.json({ authorization_code: 'code-123' });
        }
      });
      const browser = newBrowser();

      await sc.embedded.authorize({ connection: 'db' }, browser);
      expect(await sc.embedded.enrollPush(browser)).toEqual({
        status: 'next',
        next: [{ action: 'action:verify:oob:v1', pollInMs: 2000, uri: 'otpauth://guardian?t=1' }, ...parsedOffers],
      });
      expect(await sc.embedded.verifyOob(browser)).toEqual({ status: 'next', next: parsedOffers, reason: 'enrollment_expired' });
      await sc.embedded.enrollPush(browser);
      expect(await sc.embedded.verifyOob(browser)).toMatchObject({ status: 'next', reason: 'authorization_pending' });
      expect(await sc.embedded.verifyOob(browser)).toStrictEqual({ status: 'authenticated' });

      expect(requests.slice(1).map((r) => r.body.action)).toEqual([
        'action:enroll:push:v1',
        'action:verify:oob:v1',
        'action:enroll:push:v1',
        'action:verify:oob:v1',
        'action:verify:oob:v1',
      ]);
      expect(requests.slice(1).map((r) => r.body.auth_session)).toEqual(['u0', 'u1', 'u2', 'u3', 'u4']);
    });
  });

  test('a user with no factor Auth0 can offer gets no_eligible_factors, which ends the flow: fall back to a redirect login', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    onAuthorize(() => HttpResponse.json({ error: 'access_denied', error_description: 'no_eligible_factors' }, { status: 403 }));

    await expect(sc.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toMatchObject({
      error: 'access_denied',
      reason: 'no_eligible_factors',
    });
    expect(browser.cookies.size).toBe(0);
  });
});

describe('a store that is not cookie-backed', () => {
  /** A Transaction Store that keeps plain entries in a map, as a server-side store does. No `storeOptions`. */
  const makeMemoryStore = () => {
    const entries = new Map<string, Record<string, unknown>>();
    const log: string[] = [];
    const store: TransactionStore = {
      async set(identifier, state) {
        log.push(`set ${identifier}`);
        entries.set(identifier, structuredClone(state));
      },
      async get(identifier) {
        const found = entries.get(identifier);
        return found && (structuredClone(found) as never);
      },
      async delete(identifier) {
        log.push(`delete ${identifier}`);
        entries.delete(identifier);
      },
    };

    return { store, entries, log };
  };

  test('runs a whole login, with the entries written the other entries first and deleted the first entry first', async () => {
    tokenSuccess();
    const { store, entries, log } = makeMemoryStore();
    const sc = new ServerClient({ domain, clientId, clientSecret, transactionStore: store, stateStore: new DefaultStateStore({ secret }) });
    onAuthorize((_request, index) =>
      index === 0
        ? HttpResponse.json(nextBody('A'.repeat(4500), identifyNext), { status: 403 })
        : index === 1
          ? HttpResponse.json(nextBody('B'.repeat(4500), passwordNext), { status: 403 })
          : HttpResponse.json({ authorization_code: 'code-123' })
    );

    await sc.embedded.authorize({ connection: 'db' });
    expect([...entries.keys()].sort()).toEqual([flowCookie, `${flowCookie}.1`, `${flowCookie}.2`]);
    expect(log.at(-1)).toBe(`set ${flowCookie}`);

    expect(await sc.embedded.getNext()).toEqual(parsedIdentifyNext);
    expect(await sc.embedded.identify({ identifier: 'jane@example.com', type: 'email' })).toEqual({
      status: 'next',
      next: passwordNext,
    });
    log.length = 0;

    expect(await sc.embedded.verifyPassword({ password: 'x' })).toEqual({ status: 'authenticated' });

    expect(log.slice(0, 3)).toEqual([`delete ${flowCookie}`, `delete ${flowCookie}.1`, `delete ${flowCookie}.2`]);
    expect(entries.size).toBe(0);
    expect((await sc.getUser())?.sub).toBe('sub_123');
  });
});

describe('finishing the login', () => {
  /** The last step: Auth0 answers with the authorization code. */
  const finish = (sc: ServerClient<Browser>, browser: Browser) => {
    onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }));
    return sc.embedded.verifyPassword({ password: 'x' }, browser);
  };

  test('exchanges the code with the verifier, deletes the flow, writes the session, and returns authenticated', async () => {
    const tokenBodies = tokenSuccess();
    const sc = makeClient({ authorizationParams: { audience: 'https://api.example.com' } });
    const { browser } = await startFlow(sc);
    const verifier = (await readCookie(browser))!.data.codeVerifier;

    const result = await finish(sc, browser);

    expect(result).toStrictEqual({ status: 'authenticated' });
    expect(tokenBodies).toHaveLength(1);
    expect(tokenBodies[0]).toMatchObject({
      grant_type: 'authorization_code',
      code: 'code-123',
      code_verifier: verifier,
    });
    expect(tokenBodies[0]).not.toHaveProperty('redirect_uri');
    expect(browser.cookies.size).toBe(0);

    const user = await sc.getUser(browser);
    expect(user?.sub).toBe('sub_123');
    const session = await sc.getSession(browser);
    expect(session?.domain).toBe(domain);
    expect(session?.refreshToken).toBe('embedded_refresh_token');
    expect(session?.tokenSets[0]).toMatchObject({ audience: 'https://api.example.com', accessToken: 'embedded_access_token' });
  });

  test('keys the token set by "default" when the login has no audience', async () => {
    tokenSuccess();
    const sc = makeClient();
    const { browser } = await startFlow(sc);

    await finish(sc, browser);

    expect((await sc.getSession(browser))?.tokenSets[0]?.audience).toBe('default');
  });

  test('deletes every entry of a flow that took several cookies', async () => {
    tokenSuccess();
    const sc = makeClient();
    const browser = newBrowser();
    onAuthorize(() => HttpResponse.json(nextBody('A'.repeat(6000), passwordNext), { status: 403 }));
    await sc.embedded.authorize({ connection: 'db' }, browser);
    expect(browser.cookies.size).toBe(4);

    await finish(sc, browser);

    expect(browser.cookies.size).toBe(0);
  });

  test('passes the per-request options to the exchange too', async () => {
    const tokenHeaders: Headers[] = [];
    server.use(
      http.post(`https://${domain}/oauth/token`, ({ request }) => {
        tokenHeaders.push(request.headers);
        return HttpResponse.json(buildTokenResponse());
      })
    );
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }));

    await sc.embedded.verifyPassword({ password: 'x' }, browser, { headers: { 'x-trace-id': 'trace-9' } });

    expect(tokenHeaders[0]!.get('x-trace-id')).toBe('trace-9');
  });

  test('merges into the session of the same user, and replaces the session of another user', async () => {
    const stateStore = new DefaultStateStore({ secret });
    const sc = makeClient({ stateStore });
    tokenSuccess();
    const first = (await startFlow(sc)).browser;
    await finish(sc, first);
    const existing = await stateStore.get('__a0_session');
    expect(existing?.user?.sub).toBe('sub_123');

    // Same user logs in again with an access token for another API: both token sets are kept.
    const sameUser = makeClient({ stateStore, authorizationParams: { audience: 'https://other.example.com' } });
    const second = (await startFlow(sameUser)).browser;
    await finish(sameUser, second);
    expect((await stateStore.get('__a0_session'))?.tokenSets.map((t) => t.audience).sort()).toEqual([
      'default',
      'https://other.example.com',
    ]);

    // Another user logs in: the old session is gone.
    const otherToken = await generateToken(domain, 'sub_456', clientId);
    onTokenRequest(() => HttpResponse.json({ ...buildTokenResponse(), id_token: otherToken }));
    const third = (await startFlow(sc)).browser;
    await finish(sc, third);
    const replaced = await stateStore.get('__a0_session');
    expect(replaced?.user?.sub).toBe('sub_456');
    expect(replaced?.tokenSets).toHaveLength(1);
  });

  test('clears the anonymous session after the login', async () => {
    tokenSuccess();
    const anonymousStore = new DefaultAnonymousStore({ secret });
    await anonymousStore.set('__a0_anon', {
      sessionToken: 'anon_token',
      createdAt: Math.floor(Date.now() / 1000),
      tokenSets: [],
    });
    const sc = makeClient({ anonymousStore });
    const { browser } = await startFlow(sc);

    await finish(sc, browser);

    expect(await anonymousStore.get('__a0_anon')).toBeUndefined();
  });

  test('writes the session so that a stateful store regenerates the session id (removeIfExists)', async () => {
    tokenSuccess();
    const stateStore = new DefaultStateStore({ secret });
    const set = vi.spyOn(stateStore, 'set');
    const sc = makeClient({ stateStore });
    const { browser } = await startFlow(sc);

    await finish(sc, browser);

    expect(set).toHaveBeenCalledTimes(1);
    expect(set).toHaveBeenCalledWith('__a0_session', expect.objectContaining({ domain }), true, browser);
  });

  test('keeps the anonymous session when it is configured to', async () => {
    tokenSuccess();
    const anonymousStore = new DefaultAnonymousStore({ secret });
    await anonymousStore.set('__a0_anon', {
      sessionToken: 'anon_token',
      createdAt: Math.floor(Date.now() / 1000),
      tokenSets: [],
    });
    const sc = makeClient({ anonymousStore, clearAnonymousSessionOnLogin: false });
    const { browser } = await startFlow(sc);

    await finish(sc, browser);

    expect(await anonymousStore.get('__a0_anon')).toBeDefined();
  });

  test('still logs the user in when the flow cannot be deleted', async () => {
    tokenSuccess();
    const store = new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler());
    const sc = makeClient({ transactionStore: store });
    const { browser } = await startFlow(sc);
    vi.spyOn(store, 'delete').mockRejectedValue(new Error('store unavailable'));

    await expect(finish(sc, browser)).resolves.toStrictEqual({ status: 'authenticated' });
    expect((await sc.getUser(browser))?.sub).toBe('sub_123');
  });

  test('deletes the flow before the exchange, so a failed exchange leaves none', async () => {
    onTokenRequest(() => HttpResponse.json({ error: 'invalid_grant', error_description: 'bad code' }, { status: 400 }));
    const sc = makeClient();
    const { browser } = await startFlow(sc);

    const error = await finish(sc, browser).catch((e) => e);

    expect(error).toBeInstanceOf(TokenByCodeError);
    expect(error.cause).toMatchObject({ error: 'invalid_grant' });
    expect(browser.cookies.size).toBe(0);
    expect(await sc.getSession(browser)).toBeUndefined();
  });

  test('a failed state store write is thrown, with the flow already deleted', async () => {
    tokenSuccess();
    const stateStore = new DefaultStateStore({ secret });
    vi.spyOn(stateStore, 'set').mockRejectedValue(new Error('state store unavailable'));
    const sc = makeClient({ stateStore });
    const { browser } = await startFlow(sc);

    await expect(finish(sc, browser)).rejects.toThrow('state store unavailable');
    expect(browser.cookies.size).toBe(0);
  });

  describe('with a session_expiry claim', () => {
    const tokenWithSessionExpiry = (sessionExpiry: number) =>
      onTokenRequest(async () =>
        HttpResponse.json({
          ...buildTokenResponse(),
          id_token: await generateToken(domain, 'sub_123', clientId, undefined, { session_expiry: sessionExpiry }),
        })
      );

    test('stores the ceiling on the session', async () => {
      const now = Math.floor(Date.now() / 1000);
      tokenWithSessionExpiry(now + 3600);
      const sc = makeClient();
      const { browser } = await startFlow(sc);

      await finish(sc, browser);

      expect((await sc.getSession(browser))?.sessionExpiresAt).toBe(now + 3600);
    });

    test('throws SessionExpiredError and writes no session when the ceiling has already passed', async () => {
      tokenWithSessionExpiry(Math.floor(Date.now() / 1000));
      const sc = makeClient();
      const { browser } = await startFlow(sc);

      await expect(finish(sc, browser)).rejects.toBeInstanceOf(SessionExpiredError);
      expect(await sc.getSession(browser)).toBeUndefined();
      expect(browser.cookies.size).toBe(0);
    });
  });
});

describe('resolver mode', () => {
  let otherIdToken: string;

  beforeAll(async () => {
    otherIdToken = await generateToken('other-tenant.local', 'sub_123', clientId);
  });

  test('resolves the domain at the start, and later steps and the exchange use the tenant that started the flow', async () => {
    const other = 'other-tenant.local';
    const resolver = vi.fn(async () => other);
    const startRequests = answerWith(identifyNext, undefined, other);
    const stateStore = new DefaultStateStore({ secret });
    const sc = makeClient({ domain: resolver, stateStore });
    const browser = newBrowser();

    await sc.embedded.authorize({ connection: 'db' }, browser);

    expect(resolver).toHaveBeenCalledTimes(1);
    expect(startRequests).toHaveLength(1);
    expect((await readCookie(browser))!.data.domain).toBe(other);

    // The resolver now answers with the first tenant. Requests to it would hit MSW's unhandled-request error.
    resolver.mockResolvedValue(domain);
    const stepRequests = answerWith(otpNext, undefined, other);
    await sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, browser);
    expect(stepRequests).toHaveLength(1);
    expect(resolver).toHaveBeenCalledTimes(1);

    server.use(
      http.get(`https://${other}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${other}/`,
          authorization_endpoint: `https://${other}/authorize`,
          token_endpoint: `https://${other}/oauth/token`,
          jwks_uri: `https://${other}/.well-known/jwks.json`,
        })
      ),
      http.get(`https://${other}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks })),
      http.post(`https://${other}/oauth/token`, () =>
        HttpResponse.json({ ...buildTokenResponse(), id_token: otherIdToken })
      )
    );
    onAuthorize(() => HttpResponse.json({ authorization_code: 'code-123' }), other);
    await sc.embedded.verifyOtp({ otp: '123456' }, browser);

    expect((await stateStore.get('__a0_session'))?.domain).toBe(other);
  });

  test('rejects a resolver that returns no domain, before any request', async () => {
    const requests = answerWith();

    await expect(
      makeClient({ domain: async () => '' }).embedded.authorize({ connection: 'db' }, newBrowser())
    ).rejects.toBeInstanceOf(InvalidConfigurationError);
    expect(requests).toHaveLength(0);
  });
});

describe('Enterprise Connect', () => {
  test('blocks the embedded getter', () => {
    const sc = makeClient({ enterpriseConnect: true, stateStore: undefined });

    expect(() => sc.embedded).toThrow(EnterpriseConnectNotSupportedError);
  });
});

describe('other flows are not affected', () => {
  test('the redirect-login and passkey transactions are not read or written by embedded steps', async () => {
    const sc = makeClient();
    const { browser } = await startFlow(sc);
    browser.cookies.set('__a0_tx', { value: 'redirect-transaction' });
    browser.cookies.set('__a0_passkey_tx', { value: 'passkey-transaction' });
    answerWith(otpNext);

    await sc.embedded.identify({ identifier: 'a@b.co', type: 'email' }, browser);

    expect(browser.cookies.get('__a0_tx')!.value).toBe('redirect-transaction');
    expect(browser.cookies.get('__a0_passkey_tx')!.value).toBe('passkey-transaction');
  });

  test('a ServerClient that never uses embedded is not affected by its identifier', async () => {
    // The identifier collides with the transaction identifier, but nothing throws until `embedded` is used.
    const sc = makeClient({ embeddedTransactionIdentifier: '__a0_tx' });

    expect(sc.embedded).toBeDefined();
    await expect(sc.getSession(newBrowser())).resolves.toBeUndefined();
  });
});
