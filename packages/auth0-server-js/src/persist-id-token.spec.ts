/**
 * The `persistIdToken` option: whether the raw ID token is kept in the session.
 *
 * It defaults to `true`, as before. With `false`, the ID token is never written to the state store (so it is not in the
 * cookie of a `StatelessStateStore`), and the methods that need an ID token get one by refreshing the session.
 */

import { expect, test, describe, beforeAll, afterAll, afterEach } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { ServerClient } from './server-client.js';
import { generateToken } from './test-utils/tokens.js';
import { StatelessStateStore } from './store/stateless-state-store.js';
import type { CookieHandler } from './store/cookie-handler.js';
import { DefaultTransactionStore } from './test-utils/default-transaction-store.js';
import { InvalidConfigurationError, MissingSessionError } from './errors.js';
import { decodeJwt } from 'jose';
import type { StateData, StateStore, TransactionData, TransactionStore } from './types.js';

const domain = 'persist-id-token.local';
const TOKEN_ENDPOINT = `https://${domain}/oauth/token`;

// What the mock token endpoint puts into the ID token of its next response. A padded claim stands in for the size of an
// ML-DSA signed token.
let idTokenClaims: Record<string, unknown> = { sid: '<sid>' };
let refreshCount = 0;
// What the mock does with a refresh: answer it, answer it without an ID token, or reject it.
let refreshMode: 'ok' | 'no_id_token' | 'rejected' = 'ok';
// The `actor_token` of the last session transfer exchange.
let lastActorToken: string | null = null;

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () =>
    HttpResponse.json({
      issuer: `https://${domain}/`,
      authorization_endpoint: `https://${domain}/authorize`,
      token_endpoint: TOKEN_ENDPOINT,
      end_session_endpoint: `https://${domain}/logout`,
    })
  ),
  http.post(TOKEN_ENDPOINT, async ({ request }) => {
    const form = new URLSearchParams(await request.text());
    if (form.get('audience')?.endsWith(':session_transfer')) {
      lastActorToken = form.get('actor_token');
      return HttpResponse.json({
        access_token: '<session_transfer_token>',
        issued_token_type: 'urn:auth0:params:oauth:token-type:session_transfer_token',
        token_type: 'N_A',
        expires_in: 60,
      });
    }
    const isRefresh = form.get('grant_type') === 'refresh_token';
    if (isRefresh) {
      ++refreshCount;
      if (refreshMode === 'rejected') {
        return HttpResponse.json({ error: 'invalid_grant', error_description: 'rejected' }, { status: 403 });
      }
    }
    return HttpResponse.json({
      access_token: `<access_token_${isRefresh ? `refreshed_${refreshCount}` : 'login'}>`,
      ...(!(isRefresh && refreshMode === 'no_id_token') && {
        id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, {
          ...idTokenClaims,
          ...(isRefresh && { issuedByRefresh: refreshCount }),
        }),
      }),
      refresh_token: isRefresh ? `<refresh_token_${refreshCount}>` : '<refresh_token_login>',
      expires_in: 60,
      token_type: 'Bearer',
      scope: 'openid profile offline_access',
    });
  })
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => {
  server.resetHandlers();
  idTokenClaims = { sid: '<sid>' };
  refreshCount = 0;
  refreshMode = 'ok';
  lastActorToken = null;
});

class MemoryStateStore implements StateStore {
  data?: StateData;
  async get() {
    return this.data && structuredClone(this.data);
  }
  async set(_identifier: string, state: StateData) {
    this.data = structuredClone(state);
  }
  async delete() {
    this.data = undefined;
  }
  async deleteByLogoutToken() {}
}

class MemoryTransactionStore implements TransactionStore {
  data = new Map<string, TransactionData>();
  async get(identifier: string) {
    return this.data.get(identifier);
  }
  async set(identifier: string, state: TransactionData) {
    this.data.set(identifier, state);
  }
  async delete(identifier: string) {
    this.data.delete(identifier);
  }
}

function setup(options: { persistIdToken?: boolean } = {}) {
  const stateStore = new MemoryStateStore();
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore: new MemoryTransactionStore(),
    stateStore,
    authorizationParams: { redirect_uri: `https://${domain}/callback`, scope: 'openid profile offline_access' },
    ...options,
  });

  const login = async (completeOptions?: Parameters<typeof serverClient.completeInteractiveLogin>[3]) => {
    await serverClient.startInteractiveLogin();
    await serverClient.completeInteractiveLogin(
      new URL(`https://${domain}/callback?code=123`),
      undefined,
      undefined,
      completeOptions
    );
  };

  const expireAccessTokens = () => {
    for (const tokenSet of stateStore.data!.tokenSets) {
      tokenSet.expiresAt = Date.now() / 1000 - 10;
    }
  };

  return { serverClient, stateStore, login, expireAccessTokens };
}

describe('persistIdToken: true (the default)', () => {
  test.each([
    ['omitted', {}],
    ['true', { persistIdToken: true }],
  ])('%s: the ID token is kept in the session', async (_, options) => {
    const { stateStore, serverClient, login } = setup(options);

    await login();

    expect(stateStore.data?.idToken).toEqual(expect.any(String));
    expect((await serverClient.getSession())?.idToken).toBe(stateStore.data?.idToken);
  });
});

describe('persistIdToken: false', () => {
  test('a login keeps everything but the ID token', async () => {
    const { stateStore, serverClient, login } = setup({ persistIdToken: false });

    await login();

    expect(stateStore.data?.idToken).toBeUndefined();
    expect(stateStore.data?.user?.sub).toBe('user_123');
    expect(stateStore.data?.refreshToken).toBe('<refresh_token_login>');
    expect(stateStore.data?.tokenSets[0]?.accessToken).toBe('<access_token_login>');
    expect(stateStore.data?.internal.sid).toBe('<sid>');
    expect((await serverClient.getSession())?.idToken).toBeUndefined();
  });

  test('beforeSessionSaved still receives the ID token, and its result is saved without it', async () => {
    const { stateStore, login } = setup({ persistIdToken: false });
    let seen: string | undefined;

    await login({
      beforeSessionSaved: (stateData) => {
        seen = stateData.idToken;
        return { ...stateData, idToken: 'set-by-the-hook' };
      },
    });

    expect(seen).toEqual(expect.any(String));
    expect(stateStore.data?.idToken).toBeUndefined();
  });

  test('a refresh does not store the ID token it returns', async () => {
    const { stateStore, serverClient, login, expireAccessTokens } = setup({ persistIdToken: false });
    await login();
    expireAccessTokens();

    const tokenSet = await serverClient.getAccessToken();

    expect(tokenSet.accessToken).toBe('<access_token_refreshed_1>');
    expect(stateStore.data?.refreshToken).toBe('<refresh_token_1>');
    expect(stateStore.data?.idToken).toBeUndefined();
  });

  test('a session that already holds an ID token loses it on its next write', async () => {
    const { stateStore, serverClient, login, expireAccessTokens } = setup({ persistIdToken: false });
    await login();
    stateStore.data!.idToken = '<id_token_from_before_the_option>';
    expireAccessTokens();

    await serverClient.getAccessToken();

    expect(stateStore.data?.idToken).toBeUndefined();
  });

  test('logout with the id_token_hint hint falls back to the sid as logout_hint', async () => {
    const { serverClient, login } = setup({ persistIdToken: false });
    await login();

    const url = await serverClient.logout({ returnTo: `https://${domain}/`, hint: 'id_token_hint' });

    expect(url.searchParams.get('id_token_hint')).toBeNull();
    expect(url.searchParams.get('logout_hint')).toBe('<sid>');
  });

  describe.each([
    ['startLinkUser', (serverClient: ServerClient) => serverClient.startLinkUser({ connection: 'github', connectionScope: 'user' })],
    ['startUnlinkUser', (serverClient: ServerClient) => serverClient.startUnlinkUser({ connection: 'github' })],
  ])('%s', (_, start) => {
    test('works: it gets an ID token by refreshing, sends it, and still does not store it', async () => {
      const { serverClient, stateStore, login } = setup({ persistIdToken: false });
      await login();

      const url = await start(serverClient);

      expect(decodeJwt(url.searchParams.get('id_token_hint')!).issuedByRefresh).toBe(1);
      // The refresh rotated the refresh token, and the session keeps the new one.
      expect(refreshCount).toBe(1);
      expect(stateStore.data?.refreshToken).toBe('<refresh_token_1>');
      expect(stateStore.data?.idToken).toBeUndefined();
    });

    test('uses a stored ID token without refreshing, for a session saved before the option was turned on', async () => {
      const { serverClient, stateStore, login } = setup({ persistIdToken: false });
      await login();
      stateStore.data!.idToken = await generateToken(domain, 'user_123', '<client_id>', undefined, { from: 'before' });

      const url = await start(serverClient);

      expect(decodeJwt(url.searchParams.get('id_token_hint')!).from).toBe('before');
      expect(refreshCount).toBe(0);
    });

    test('says why it cannot continue when the session has no refresh token to get an ID token with', async () => {
      const { serverClient, stateStore, login } = setup({ persistIdToken: false });
      await login();
      stateStore.data!.refreshToken = undefined;

      const error = await start(serverClient).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(MissingSessionError);
      expect((error as Error).message).toContain('persistIdToken');
    });

    test('says why it cannot continue when the refresh returns no ID token', async () => {
      const { serverClient, login } = setup({ persistIdToken: false });
      await login();
      refreshMode = 'no_id_token';

      const error = await start(serverClient).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(MissingSessionError);
      expect((error as Error).message).toContain('persistIdToken');
    });

    test('lets the error of a rejected refresh through', async () => {
      const { serverClient, login } = setup({ persistIdToken: false });
      await login();
      refreshMode = 'rejected';

      const error = await start(serverClient).catch((e: unknown) => e);

      expect((error as { code?: string }).code).toBe('token_by_refresh_token_error');
    });
  });

  describe('requestSessionTransferToken', () => {
    const request = (serverClient: ServerClient) =>
      serverClient.requestSessionTransferToken({ subjectToken: '<subject>', subjectTokenType: 'urn:example:subject' });

    test('works: the actor is an ID token that it gets by refreshing, and it is not stored', async () => {
      const { serverClient, stateStore, login } = setup({ persistIdToken: false });
      await login();

      const result = await request(serverClient);

      expect(result.sessionTransferToken).toBe('<session_transfer_token>');
      expect(decodeJwt(lastActorToken!).issuedByRefresh).toBe(1);
      expect(stateStore.data?.refreshToken).toBe('<refresh_token_1>');
      expect(stateStore.data?.idToken).toBeUndefined();
    });

    test('fails with actor_unavailable, naming the option, when there is no refresh token to get one with', async () => {
      const { serverClient, stateStore, login } = setup({ persistIdToken: false });
      await login();
      stateStore.data!.refreshToken = undefined;

      const error = await request(serverClient).catch((e: unknown) => e);

      expect((error as { code?: string }).code).toBe('actor_unavailable');
      expect((error as Error).message).toContain('persistIdToken');
    });
  });

  test('a StatelessStateStore cookie is smaller by about the size of the ID token', async () => {
    idTokenClaims = { sid: '<sid>', padding: 'x'.repeat(4000) };

    const cookieLength = async (persistIdToken: boolean) => {
      const cookies = new Map<string, string>();
      const cookieHandler: CookieHandler<unknown> = {
        getCookie: (name) => cookies.get(name),
        getCookies: () => Object.fromEntries(cookies),
        setCookie: (name, value) => {
          cookies.set(name, value);
        },
        deleteCookie: (name) => {
          cookies.delete(name);
        },
      };
      const serverClient = new ServerClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
        stateStore: new StatelessStateStore({ secret: '<secret>' }, cookieHandler),
        authorizationParams: { redirect_uri: `https://${domain}/callback`, scope: 'openid profile offline_access' },
        persistIdToken,
      });
      await serverClient.startInteractiveLogin();
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
      return [...cookies.entries()]
        .filter(([name]) => name.startsWith('__a0_session'))
        .reduce((total, [, value]) => total + value.length, 0);
    };

    const withToken = await cookieLength(true);
    const withoutToken = await cookieLength(false);

    expect(withoutToken).toBeGreaterThan(0);
    expect(withToken - withoutToken).toBeGreaterThan(4000);
  });

  test('a value that is not a boolean is rejected', () => {
    expect(() => setup({ persistIdToken: 'no' as unknown as boolean })).toThrow(InvalidConfigurationError);
  });
});
