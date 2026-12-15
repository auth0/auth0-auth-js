import { afterEach, describe, expect, test, vi } from 'vitest';
import { AuthClient, ConnectedAccountsClient, TokenResponse } from '@auth0/auth0-auth-js';
import {
  ConnectedAccountsCompleteError,
  ConnectedAccountsConnectError,
  ConnectedAccountsDeleteError,
  ConnectedAccountsListError,
} from '@auth0/auth0-auth-js';
import { ServerClient } from '../server-client.js';
import { CookieTransactionStore } from '../store/cookie-transaction-store.js';
import type { CookieHandler, CookieSerializeOptions } from '../store/cookie-handler.js';
import {
  EnterpriseConnectNotSupportedError,
  InvalidConfigurationError,
  MissingRequiredArgumentError,
  MissingSessionError,
  MissingTransactionError,
  SessionExpiredError,
} from '../index.js';
import type { StateData, TransactionData } from '../types.js';

const domain = 'auth0.local';
const audience = `https://${domain}/me/`;
const now = () => Math.floor(Date.now() / 1000);
const redirectUri = 'https://app.example.com/callback';

const session = (overrides: Partial<StateData> = {}): StateData => ({
  user: { sub: 'user_123', iss: `https://${domain}/` },
  idToken: '<id_token>',
  refreshToken: '<refresh_token>',
  tokenSets: [],
  domain,
  internal: { sid: '<sid>', createdAt: now() },
  ...overrides,
});

const myAccountTokenResponse = (tokenType = 'bearer') => {
  const response = new TokenResponse('<my_account_token>', now() + 3600, undefined, undefined, 'create:me:connected_accounts');
  response.tokenType = tokenType;
  return response;
};

const connectResult = {
  connectUrl: new URL('https://auth0.local/connect?ticket=t1'),
  authSession: 'auth-session-1',
  expiresIn: 300,
  state: 'state-1',
  codeVerifier: 'verifier-1',
};

const connectedAccount = { id: 'cac_1', connection: 'google-oauth2', accessType: 'offline', scopes: ['calendar'] };

const setup = (
  options: {
    stored?: StateData | undefined;
    client?: Partial<ConstructorParameters<typeof ServerClient>[0]>;
    transactions?: Map<string, TransactionData>;
  } = {}
) => {
  let current: StateData | undefined = 'stored' in options ? options.stored : session();
  const transactions = options.transactions ?? new Map<string, TransactionData>();
  const stateStore = {
    get: vi.fn(async () => current),
    set: vi.fn(async (_id: string, state: StateData) => {
      current = state;
    }),
    delete: vi.fn(async () => {
      current = undefined;
    }),
    deleteByLogoutToken: vi.fn(),
  };
  const transactionStore = {
    get: vi.fn(async (id: string) => transactions.get(id)),
    set: vi.fn(async (id: string, data: TransactionData) => {
      transactions.set(id, data);
    }),
    delete: vi.fn(async (id: string) => {
      transactions.delete(id);
    }),
  };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { redirect_uri: redirectUri, scope: 'openid profile offline_access' },
    transactionStore,
    stateStore,
    ...options.client,
  });
  return { serverClient, stateStore, transactionStore, transactions, saved: () => current };
};

const spyToken = (tokenType = 'bearer') =>
  vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(myAccountTokenResponse(tokenType));
const spyConnect = () => vi.spyOn(ConnectedAccountsClient.prototype, 'connect').mockResolvedValue(connectResult);
const spyComplete = () =>
  vi.spyOn(ConnectedAccountsClient.prototype, 'complete').mockResolvedValue(connectedAccount);

const callbackUrl = (params: Record<string, string> = {}) =>
  new URL(`${redirectUri}?${new URLSearchParams({ state: 'state-1', connect_code: 'code-1', ...params })}`);

const pendingTransaction = (overrides: Partial<TransactionData> = {}): TransactionData => ({
  authSession: 'auth-session-1',
  codeVerifier: 'verifier-1',
  state: 'state-1',
  domain,
  redirectUri,
  subject: 'sub:user_123',
  expiresAt: now() + 300,
  ...overrides,
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('connectedAccounts.start', () => {
  test('gets a My Account token with only the create scope, connects, and keeps the flow in its own slot', async () => {
    const tokenSpy = spyToken();
    const connectSpy = spyConnect();
    const loginTransaction: TransactionData = { codeVerifier: '<login_verifier>' };
    const { serverClient, transactions } = setup({ transactions: new Map([['__a0_tx', loginTransaction]]) });

    const url = await serverClient.connectedAccounts.start({
      connection: 'google-oauth2',
      scopes: ['calendar'],
      authorizationParams: { access_type: 'offline' },
      appState: { returnTo: '/profile' },
    });

    expect(url.href).toBe(connectResult.connectUrl.href);
    // The token asks for the My Account audience and only the create scope: the configured scope is not merged in.
    expect(tokenSpy).toHaveBeenCalledWith(
      expect.objectContaining({ refreshToken: '<refresh_token>', audience, scope: 'create:me:connected_accounts' }),
      undefined
    );
    expect(connectSpy).toHaveBeenCalledWith(
      {
        accessToken: '<my_account_token>',
        connection: 'google-oauth2',
        redirectUri,
        scopes: ['calendar'],
        authorizationParams: { access_type: 'offline' },
      },
      undefined
    );
    expect(transactions.get('__a0_connect_tx')).toEqual({
      authSession: 'auth-session-1',
      codeVerifier: 'verifier-1',
      state: 'state-1',
      domain,
      redirectUri,
      subject: 'sub:user_123',
      appState: { returnTo: '/profile' },
      expiresAt: expect.any(Number),
    });
    const expiresAt = transactions.get('__a0_connect_tx')!.expiresAt as number;
    expect(expiresAt).toBeGreaterThanOrEqual(now() + 299);
    expect(expiresAt).toBeLessThanOrEqual(now() + 301);
    // A login that is pending in the redirect-login slot is not touched.
    expect(transactions.get('__a0_tx')).toBe(loginTransaction);
  });

  test.each([
    ['sends none', undefined],
    ['sends 0', 0],
    ['sends a lifetime longer than the longest', 24 * 3600],
  ])('keeps the flow for at most an hour when Auth0 %s', async (_, expiresIn) => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'connect').mockResolvedValue({ ...connectResult, expiresIn });
    const { serverClient, transactions } = setup();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });

    const expiresAt = transactions.get('__a0_connect_tx')!.expiresAt as number;
    expect(expiresAt).toBeGreaterThanOrEqual(now() + 3599);
    expect(expiresAt).toBeLessThanOrEqual(now() + 3601);
  });

  test('uses the redirectUri of the call over the one of the client', async () => {
    spyToken();
    const connectSpy = spyConnect();
    const { serverClient, transactions } = setup();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2', redirectUri: 'https://other.example.com/cb' });

    expect(connectSpy.mock.calls[0]![0].redirectUri).toBe('https://other.example.com/cb');
    expect(transactions.get('__a0_connect_tx')!.redirectUri).toBe('https://other.example.com/cb');
  });

  test('throws MissingRequiredArgumentError without a redirectUri, before any request', async () => {
    const tokenSpy = spyToken();
    const { serverClient } = setup({ client: { authorizationParams: { scope: 'openid' } } });

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      MissingRequiredArgumentError
    );
    expect(tokenSpy).not.toHaveBeenCalled();
  });

  test('a second start replaces the first', async () => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'connect')
      .mockResolvedValueOnce(connectResult)
      .mockResolvedValueOnce({ ...connectResult, authSession: 'auth-session-2', state: 'state-2' });
    const { serverClient, transactions } = setup();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });
    await serverClient.connectedAccounts.start({ connection: 'github' });

    expect(transactions.get('__a0_connect_tx')!.state).toBe('state-2');
  });

  test('throws MissingSessionError without a session', async () => {
    const connectSpy = spyConnect();
    const { serverClient } = setup({ stored: undefined });

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      MissingSessionError
    );
    expect(connectSpy).not.toHaveBeenCalled();
  });

  test('throws SessionExpiredError, and clears the session, when the session_expiry ceiling is reached', async () => {
    const connectSpy = spyConnect();
    const { serverClient, stateStore } = setup({ stored: session({ sessionExpiresAt: now() - 10 }) });

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      SessionExpiredError
    );
    expect(stateStore.delete).toHaveBeenCalled();
    expect(connectSpy).not.toHaveBeenCalled();
  });

  test('in resolver mode, throws MissingSessionError when the session belongs to another domain', async () => {
    const connectSpy = spyConnect();
    const { serverClient } = setup({
      stored: session({ domain: 'other.auth0.local' }),
      client: { domain: () => Promise.resolve(domain) },
    });

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      MissingSessionError
    );
    expect(connectSpy).not.toHaveBeenCalled();
  });

  test('keeps nothing when Auth0 rejects the request', async () => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'connect').mockRejectedValue(
      new ConnectedAccountsConnectError('rejected')
    );
    const { serverClient, transactions } = setup();

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      ConnectedAccountsConnectError
    );
    expect(transactions.size).toBe(0);
  });

  test('passes the request options on, and the DPoP key pair only for a DPoP-bound token', async () => {
    const dpopKeyPair = {} as CryptoKeyPair;
    const signal = new AbortController().signal;

    spyToken('dpop');
    const dpopConnect = spyConnect();
    await setup().serverClient.connectedAccounts.start({ connection: 'google-oauth2' }, undefined, {
      dpopKeyPair,
      signal,
    });
    expect(dpopConnect.mock.calls[0]![1]).toEqual({ dpopKeyPair, signal });
    vi.restoreAllMocks();

    spyToken('bearer');
    const bearerConnect = spyConnect();
    await setup().serverClient.connectedAccounts.start({ connection: 'google-oauth2' }, undefined, {
      dpopKeyPair,
      signal,
    });
    expect(bearerConnect.mock.calls[0]![1]).toEqual({ signal });
  });

  test('the token request gets the request options, including the DPoP key pair', async () => {
    const dpopKeyPair = {} as CryptoKeyPair;
    const tokenSpy = spyToken('dpop');
    spyConnect();

    await setup().serverClient.connectedAccounts.start({ connection: 'google-oauth2' }, undefined, { dpopKeyPair });

    expect(tokenSpy.mock.calls[0]![1]).toEqual({ dpopKeyPair });
  });
});

describe('connectedAccounts.complete', () => {
  test('completes the connection with the stored flow, and returns the account and the appState', async () => {
    const tokenSpy = spyToken();
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction({ appState: { returnTo: '/profile' } })]]),
    });

    const result = await serverClient.connectedAccounts.complete(callbackUrl());

    expect(result).toEqual({ connectedAccount, appState: { returnTo: '/profile' } });
    expect(tokenSpy).toHaveBeenCalledWith(
      expect.objectContaining({ audience, scope: 'create:me:connected_accounts' }),
      undefined
    );
    expect(completeSpy).toHaveBeenCalledWith(
      {
        accessToken: '<my_account_token>',
        authSession: 'auth-session-1',
        connectCode: 'code-1',
        redirectUri,
        codeVerifier: 'verifier-1',
      },
      undefined
    );
    // The flow is single-use.
    expect(transactions.has('__a0_connect_tx')).toBe(false);
  });

  test('throws MissingTransactionError without a stored flow', async () => {
    const completeSpy = spyComplete();

    await expect(setup().serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(
      MissingTransactionError
    );
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws MissingTransactionError for a flow that has expired, and drops it', async () => {
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction({ expiresAt: now() - 1 })]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingTransactionError);
    expect(transactions.size).toBe(0);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test.each([
    ['another state', { state: 'state-other' }],
    ['no state', { state: '' }],
  ])('throws MissingTransactionError for a callback with %s, and keeps the flow', async (_, params) => {
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });
    const url = callbackUrl(params);
    if (params.state === '') url.searchParams.delete('state');

    await expect(serverClient.connectedAccounts.complete(url)).rejects.toBeInstanceOf(MissingTransactionError);
    // A callback that is not the flow's own must not spend it.
    expect(transactions.has('__a0_connect_tx')).toBe(true);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws ConnectedAccountsCompleteError with the error of the callback, and spends the flow', async () => {
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });
    const url = callbackUrl({ error: 'access_denied', error_description: 'The user denied access' });
    url.searchParams.delete('connect_code');

    const error = (await serverClient.connectedAccounts.complete(url).catch((e: unknown) => e)) as ConnectedAccountsCompleteError;

    expect(error).toBeInstanceOf(ConnectedAccountsCompleteError);
    expect(error.message).toBe('The user denied access');
    expect(error.cause).toEqual(
      expect.objectContaining({ error: 'access_denied', error_description: 'The user denied access' })
    );
    expect(transactions.size).toBe(0);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws ConnectedAccountsCompleteError for a callback without a connect_code, and spends the flow', async () => {
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });
    const url = callbackUrl();
    url.searchParams.delete('connect_code');

    await expect(serverClient.connectedAccounts.complete(url)).rejects.toBeInstanceOf(ConnectedAccountsCompleteError);
    expect(transactions.size).toBe(0);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws MissingSessionError without a session', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: undefined,
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws MissingSessionError when the session belongs to another user than the one that started the flow', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: session({ user: { sub: 'user_456', iss: `https://${domain}/` } }),
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws MissingSessionError when the session belongs to another domain than the one that started the flow', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction({ domain: 'other.auth0.local' })]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('throws SessionExpiredError when the session_expiry ceiling is reached', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: session({ sessionExpiresAt: now() - 10 }),
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(SessionExpiredError);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('spends the flow when Auth0 rejects the code, so it cannot be tried again', async () => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'complete').mockRejectedValue(
      new ConnectedAccountsCompleteError('rejected')
    );
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(
      ConnectedAccountsCompleteError
    );
    expect(transactions.size).toBe(0);
  });

  test('passes the DPoP key pair on only for a DPoP-bound token', async () => {
    const dpopKeyPair = {} as CryptoKeyPair;
    spyToken('dpop');
    const dpopComplete = spyComplete();
    await setup({
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    }).serverClient.connectedAccounts.complete(callbackUrl(), undefined, { dpopKeyPair });
    expect(dpopComplete.mock.calls[0]![1]).toEqual({ dpopKeyPair });
  });

  test('works next to a login with enableParallelTransactions', async () => {
    spyToken();
    spyComplete();
    const loginTransaction: TransactionData = { codeVerifier: '<login_verifier>', state: 'login-state' };
    const { serverClient, transactions } = setup({
      client: { enableParallelTransactions: true },
      transactions: new Map<string, TransactionData>([
        ['__a0_connect_tx', pendingTransaction()],
        ['__a0_txlogin-state', loginTransaction],
      ]),
    });

    await serverClient.connectedAccounts.complete(callbackUrl());

    expect(transactions.has('__a0_txlogin-state')).toBe(true);
    expect(transactions.has('__a0_connect_tx')).toBe(false);
  });
});

describe('who a connect flow belongs to', () => {
  const noUser = (overrides: Partial<StateData> = {}) => session({ user: undefined, ...overrides });

  test('a session without a user starts a flow bound to the session itself', async () => {
    spyToken();
    spyConnect();
    const stored = noUser({ internal: { sid: '<sid_1>', createdAt: 1_700_000_000 } });
    const { serverClient, transactions } = setup({ stored });

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });

    expect(transactions.get('__a0_connect_tx')!.subject).toBe('session:<sid_1>:1700000000');
  });

  test('the same session without a user can complete it', async () => {
    spyToken();
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: noUser({ internal: { sid: '<sid_1>', createdAt: 1_700_000_000 } }),
      transactions: new Map([['__a0_connect_tx', pendingTransaction({ subject: 'session:<sid_1>:1700000000' })]]),
    });

    await serverClient.connectedAccounts.complete(callbackUrl());

    expect(completeSpy).toHaveBeenCalledTimes(1);
  });

  test.each([
    ['another session without a user', noUser({ internal: { sid: '<sid_2>', createdAt: 1_700_000_500 } })],
    ['a new login without a user in the same Auth0 session', noUser({ internal: { sid: '<sid_1>', createdAt: 1_700_000_500 } })],
    ['a session with a user', session({ internal: { sid: '<sid_1>', createdAt: 1_700_000_000 } })],
  ])('%s cannot complete a flow that a session without a user started', async (_, stored) => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored,
      transactions: new Map([['__a0_connect_tx', pendingTransaction({ subject: 'session:<sid_1>:1700000000' })]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test('a session without a user cannot complete a flow that a user started', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: noUser(),
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });
});

describe('the flow that is kept', () => {
  test.each([
    ['an entry that is not a connect flow', { codeVerifier: '<login_verifier>' }],
    ['an entry without a subject', { ...pendingTransaction(), subject: undefined }],
    ['an entry with an expiresAt that is not a number', { ...pendingTransaction(), expiresAt: '1' }],
  ])('%s is not used, and is dropped', async (_, entry) => {
    const completeSpy = spyComplete();
    const { serverClient, transactions } = setup({
      transactions: new Map([['__a0_connect_tx', entry as TransactionData]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingTransactionError);
    expect(transactions.size).toBe(0);
    expect(completeSpy).not.toHaveBeenCalled();
  });

  test.each([
    ['0', 0],
    ['an empty string', ''],
    ['null', null],
    ['false', false],
  ])('an appState of %s is kept and returned', async (_, appState) => {
    spyToken();
    spyConnect();
    spyComplete();
    const { serverClient } = setup();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2', appState });
    const result = await serverClient.connectedAccounts.complete(callbackUrl());

    expect(result.appState).toBe(appState);
  });

  test('without an appState, none is returned', async () => {
    spyToken();
    spyConnect();
    spyComplete();
    const { serverClient } = setup();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });
    const result = await serverClient.connectedAccounts.complete(callbackUrl());

    expect(result).not.toHaveProperty('appState');
  });
});

describe('connectedAccounts in resolver mode', () => {
  test('completes a flow of the domain the request resolves to', async () => {
    spyToken();
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      client: { domain: () => Promise.resolve(domain) },
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await serverClient.connectedAccounts.complete(callbackUrl());

    expect(completeSpy).toHaveBeenCalledTimes(1);
  });

  test('refuses a session of another domain than the one the request resolves to', async () => {
    const completeSpy = spyComplete();
    const { serverClient } = setup({
      stored: session({ domain: 'other.auth0.local' }),
      client: { domain: () => Promise.resolve(domain) },
      transactions: new Map([['__a0_connect_tx', pendingTransaction()]]),
    });

    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingSessionError);
    expect(completeSpy).not.toHaveBeenCalled();
  });
});

describe('connectedAccounts with the cookie transaction store', () => {
  // A cookie jar: what the browser sends back is what was last set, and a deleted cookie is gone.
  const createJar = () => {
    const cookies = new Map<string, { value: string; options?: CookieSerializeOptions }>();
    const handler: CookieHandler<unknown> = {
      setCookie: (name, value, options) => {
        cookies.set(name, { value, options });
      },
      getCookie: (name) => cookies.get(name)?.value,
      getCookies: () => Object.fromEntries([...cookies].map(([name, { value }]) => [name, value])),
      deleteCookie: (name) => {
        cookies.delete(name);
      },
    };
    return { cookies, handler };
  };

  const setupWithCookies = () => {
    const { cookies, handler } = createJar();
    const state = setup({ client: { transactionStore: new CookieTransactionStore({ secret: '<secret>' }, handler) } });
    return { ...state, cookies };
  };

  test('start keeps the flow in an encrypted cookie of its own, and complete uses and removes it', async () => {
    spyToken();
    spyConnect();
    const completeSpy = spyComplete();
    const { serverClient, cookies } = setupWithCookies();

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2', appState: { returnTo: '/profile' } });

    expect([...cookies.keys()]).toEqual(['__a0_connect_tx']);
    const cookie = cookies.get('__a0_connect_tx')!;
    expect(cookie.options).toEqual(expect.objectContaining({ httpOnly: true, sameSite: 'lax' }));
    // The verifier and the connect session are not readable in the cookie.
    expect(cookie.value).not.toContain('verifier-1');
    expect(cookie.value).not.toContain('auth-session-1');

    const result = await serverClient.connectedAccounts.complete(callbackUrl());

    expect(result.appState).toEqual({ returnTo: '/profile' });
    expect(completeSpy).toHaveBeenCalledWith(
      expect.objectContaining({ authSession: 'auth-session-1', codeVerifier: 'verifier-1' }),
      undefined
    );
    expect(cookies.size).toBe(0);
  });

  test('a second complete with the same callback finds no flow', async () => {
    spyToken();
    spyConnect();
    const completeSpy = spyComplete();
    const { serverClient, cookies } = setupWithCookies();
    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });
    expect(cookies.size).toBe(1);

    await serverClient.connectedAccounts.complete(callbackUrl());
    await expect(serverClient.connectedAccounts.complete(callbackUrl())).rejects.toBeInstanceOf(MissingTransactionError);

    expect(completeSpy).toHaveBeenCalledTimes(1);
  });

  test('it leaves the cookies of a pending login alone', async () => {
    spyToken();
    spyConnect();
    const { serverClient, cookies } = setupWithCookies();
    cookies.set('__a0_tx', { value: '<login_cookie>' });

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });

    expect(cookies.get('__a0_tx')!.value).toBe('<login_cookie>');
    expect(cookies.has('__a0_connect_tx')).toBe(true);
  });
});

describe('connectedAccounts.list', () => {
  test('gets a token with the read scope and lists the accounts', async () => {
    const tokenSpy = spyToken();
    const listSpy = vi.spyOn(ConnectedAccountsClient.prototype, 'list').mockResolvedValue([connectedAccount]);

    const accounts = await setup().serverClient.connectedAccounts.list();

    expect(accounts).toEqual([connectedAccount]);
    expect(tokenSpy).toHaveBeenCalledWith(
      expect.objectContaining({ audience, scope: 'read:me:connected_accounts' }),
      undefined
    );
    expect(listSpy).toHaveBeenCalledWith({ accessToken: '<my_account_token>' }, undefined);
  });

  test('throws MissingSessionError without a session', async () => {
    const listSpy = vi.spyOn(ConnectedAccountsClient.prototype, 'list');

    await expect(setup({ stored: undefined }).serverClient.connectedAccounts.list()).rejects.toBeInstanceOf(
      MissingSessionError
    );
    expect(listSpy).not.toHaveBeenCalled();
  });

  test('lets the error of Auth0 through', async () => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'list').mockRejectedValue(new ConnectedAccountsListError('rejected'));

    await expect(setup().serverClient.connectedAccounts.list()).rejects.toBeInstanceOf(ConnectedAccountsListError);
  });
});

describe('connectedAccounts.delete', () => {
  test('gets a token with the delete scope and deletes the account', async () => {
    const tokenSpy = spyToken();
    const deleteSpy = vi.spyOn(ConnectedAccountsClient.prototype, 'delete').mockResolvedValue(undefined);

    await setup().serverClient.connectedAccounts.delete({ id: 'cac_1' });

    expect(tokenSpy).toHaveBeenCalledWith(
      expect.objectContaining({ audience, scope: 'delete:me:connected_accounts' }),
      undefined
    );
    expect(deleteSpy).toHaveBeenCalledWith({ accessToken: '<my_account_token>', id: 'cac_1' }, undefined);
  });

  test('throws MissingSessionError without a session', async () => {
    const deleteSpy = vi.spyOn(ConnectedAccountsClient.prototype, 'delete');

    await expect(
      setup({ stored: undefined }).serverClient.connectedAccounts.delete({ id: 'cac_1' })
    ).rejects.toBeInstanceOf(MissingSessionError);
    expect(deleteSpy).not.toHaveBeenCalled();
  });

  test('lets the error of Auth0 through', async () => {
    spyToken();
    vi.spyOn(ConnectedAccountsClient.prototype, 'delete').mockRejectedValue(
      new ConnectedAccountsDeleteError('rejected')
    );

    await expect(setup().serverClient.connectedAccounts.delete({ id: 'cac_1' })).rejects.toBeInstanceOf(
      ConnectedAccountsDeleteError
    );
  });
});

describe('connectedAccountsTransactionIdentifier', () => {
  test('is the slot of the flow', async () => {
    spyToken();
    spyConnect();
    const { serverClient, transactions } = setup({ client: { connectedAccountsTransactionIdentifier: '__my_connect' } });

    await serverClient.connectedAccounts.start({ connection: 'google-oauth2' });

    expect([...transactions.keys()]).toEqual(['__my_connect']);
  });

  test.each([
    ['transactionIdentifier', { transactionIdentifier: '__a0_connect_tx_login' }],
    ['stateIdentifier', { stateIdentifier: '__a0_connect' }],
    ['passkeyTransactionIdentifier', { passkeyTransactionIdentifier: '__a0_connect_tx_passkey' }],
  ])('must not be a prefix of %s, or the reverse', async (_, client) => {
    spyToken();
    const connectSpy = spyConnect();
    const { serverClient } = setup({ client });

    await expect(serverClient.connectedAccounts.start({ connection: 'google-oauth2' })).rejects.toBeInstanceOf(
      InvalidConfigurationError
    );
    // The collision is refused before anything is asked of Auth0.
    expect(connectSpy).not.toHaveBeenCalled();
  });

  test('a passkey flow refuses an identifier that collides with the connect slot', async () => {
    const { serverClient } = setup({ client: { passkeyTransactionIdentifier: '__a0_connect_tx_passkey' } });

    await expect(serverClient.passkey.startLogin({})).rejects.toBeInstanceOf(InvalidConfigurationError);
  });
});

describe('connectedAccounts with Enterprise Connect', () => {
  test('is not supported', () => {
    const { serverClient } = setup({ client: { enterpriseConnect: true } });

    expect(() => serverClient.connectedAccounts).toThrowError(EnterpriseConnectNotSupportedError);
  });
});
