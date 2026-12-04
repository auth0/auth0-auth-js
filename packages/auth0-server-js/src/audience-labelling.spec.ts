/**
 * Which audience an access token is stored and returned under.
 *
 * A login puts its token set first, so `tokenSets[0]` is the latest login, and every login flow stores its token under
 * the audience it sent. A `getAccessToken` call without an audience serves the latest login's token. When it has
 * expired, the refresh requests no audience and is stored and returned under the latest login's audience.
 */

import { expect, test, describe, beforeAll, afterAll, afterEach } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { ServerClient } from './server-client.js';
import { generateToken } from './test-utils/tokens.js';
import { DefaultAnonymousStore } from './test-utils/default-anonymous-store.js';
import type { StateData, StateStore, TransactionData, TransactionStore } from './types.js';

const domain = 'audience-labelling.local';
const scope = 'openid profile email offline_access';
const TOKEN_ENDPOINT = `https://${domain}/oauth/token`;
const BACKCHANNEL_ENDPOINT = `https://${domain}/bc-authorize`;

let issueRefreshToken = true;
let accessTokenCounter = 0;
let tokenRequests: URLSearchParams[] = [];
let backchannelRequests: URLSearchParams[] = [];
let passwordlessStarts: Array<{ authParams?: Record<string, unknown> }> = [];
let anonymousRequests: Array<Record<string, unknown>> = [];

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () =>
    HttpResponse.json({
      issuer: `https://${domain}/`,
      authorization_endpoint: `https://${domain}/authorize`,
      backchannel_authentication_endpoint: BACKCHANNEL_ENDPOINT,
      token_endpoint: TOKEN_ENDPOINT,
    })
  ),
  http.post(BACKCHANNEL_ENDPOINT, async ({ request }) => {
    backchannelRequests.push(new URLSearchParams(await request.text()));
    return HttpResponse.json({ auth_req_id: 'auth_req_123', interval: 0.01, expires_in: 60 });
  }),
  http.post(`https://${domain}/passwordless/start`, async ({ request }) => {
    passwordlessStarts.push((await request.json()) as { authParams?: Record<string, unknown> });
    return HttpResponse.json({});
  }),
  http.post(`https://${domain}/anonymous/token`, async ({ request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    anonymousRequests.push(body);
    return HttpResponse.json({
      access_token: `<anonymous_access_token_${anonymousRequests.length}>`,
      token_type: 'Bearer',
      expires_in: 7200,
      ...(!body.session_token && { session_token: '<session_token>' }),
    });
  }),
  http.post(TOKEN_ENDPOINT, async ({ request }) => {
    // The passkey grant is sent as JSON; every other grant is form-encoded.
    const isJson = (request.headers.get('content-type') ?? '').includes('application/json');
    const form = isJson
      ? new URLSearchParams(
          Object.entries((await request.json()) as Record<string, string>).map(([key, value]) => [key, String(value)])
        )
      : new URLSearchParams(await request.text());
    tokenRequests.push(form);

    if (form.get('audience')?.endsWith(':session_transfer')) {
      return HttpResponse.json({
        access_token: '<session_transfer_token>',
        issued_token_type: 'urn:auth0:params:oauth:token-type:session_transfer_token',
        token_type: 'N_A',
        expires_in: 60,
      });
    }

    return HttpResponse.json({
      access_token: `<access_token_${++accessTokenCounter}>`,
      id_token: await generateToken(domain, 'user_123', '<client_id>'),
      expires_in: 60,
      token_type: 'Bearer',
      scope: form.get('scope') ?? scope,
      ...(issueRefreshToken && { refresh_token: `<refresh_token_${accessTokenCounter}>` }),
    });
  })
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => {
  server.resetHandlers();
  issueRefreshToken = true;
  accessTokenCounter = 0;
  tokenRequests = [];
  backchannelRequests = [];
  passwordlessStarts = [];
  anonymousRequests = [];
});

class MemoryStateStore implements StateStore {
  data: StateData | undefined;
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

function setup(clientAudience: string | undefined = 'api-a') {
  const stateStore = new MemoryStateStore();
  const transactionStore = new MemoryTransactionStore();
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    transactionStore,
    stateStore,
    anonymousStore: new DefaultAnonymousStore({ secret: '<secret_of_at_least_32_characters!!>' }),
    authorizationParams: {
      redirect_uri: `https://${domain}/callback`,
      ...(clientAudience !== undefined && { audience: clientAudience }),
    },
  });

  const login = async (audience?: string) => {
    await serverClient.startInteractiveLogin(audience ? { authorizationParams: { audience } } : undefined);
    await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
  };

  const audiences = () => stateStore.data!.tokenSets.map((tokenSet) => tokenSet.audience);

  const expire = (audience?: string) => {
    for (const tokenSet of stateStore.data!.tokenSets) {
      if (!audience || tokenSet.audience === audience) {
        tokenSet.expiresAt = Date.now() / 1000 - 10;
      }
    }
  };

  const lastTokenRequest = () => tokenRequests[tokenRequests.length - 1]!;

  return { serverClient, stateStore, transactionStore, login, audiences, expire, lastTokenRequest };
}

describe('audience labelling', () => {
  test('a relogin for another audience is served first, and its refresh sends no audience', async () => {
    const { serverClient, stateStore, login, audiences, expire, lastTokenRequest } = setup('api-a');

    await login();
    const b = await serverClient.getAccessToken({ audience: 'api-b' });
    expect(lastTokenRequest().get('audience')).toBe('api-b');
    expect(b.audience).toBe('api-b');

    await login('api-c');
    expect(audiences()).toEqual(['api-c', 'api-a', 'api-b']);

    const requestsBefore = tokenRequests.length;
    const c = await serverClient.getAccessToken();
    expect(c.audience).toBe('api-c');
    expect(c.accessToken).toBe(stateStore.data!.tokenSets[0]!.accessToken);
    expect(tokenRequests.length).toBe(requestsBefore);

    expire();
    const refreshed = await serverClient.getAccessToken();
    expect(lastTokenRequest().get('grant_type')).toBe('refresh_token');
    expect(lastTokenRequest().has('audience')).toBe(false);
    expect(refreshed.audience).toBe('api-c');
    // Refreshed in place: no reorder, nothing added.
    expect(audiences()).toEqual(['api-c', 'api-a', 'api-b']);
    expect(stateStore.data!.tokenSets[0]!.accessToken).toBe(refreshed.accessToken);
  });

  test('known limitation: after a relogin without a refresh token, the refresh is stored under the latest login', async () => {
    const { serverClient, stateStore, login, audiences, expire, lastTokenRequest } = setup('api-a');

    await login();
    issueRefreshToken = false;
    await login('api-c');
    expect(audiences()).toEqual(['api-c', 'api-a']);
    // The session keeps the refresh token of the first login, which was for 'api-a'.
    expect(stateStore.data!.refreshToken).toBe('<refresh_token_1>');

    issueRefreshToken = true;
    expire();
    const refreshed = await serverClient.getAccessToken();
    expect(lastTokenRequest().has('audience')).toBe(false);
    // Auth0 issues this refresh for 'api-a', the audience of the refresh token, but the SDK cannot tell and stores
    // and returns it under the latest login's 'api-c'. Pass `audience` to target a specific API.
    expect(refreshed.audience).toBe('api-c');
    expect(audiences()).toEqual(['api-c', 'api-a']);
    expect(stateStore.data!.tokenSets[0]!.accessToken).toBe(refreshed.accessToken);
  });

  test('a relogin to a stored audience and scope replaces that token set and moves it first', async () => {
    const { serverClient, login, audiences } = setup('api-a');

    await login();
    await serverClient.getAccessToken({ audience: 'api-b' });
    await login('api-b');

    expect(audiences()).toEqual(['api-b', 'api-a']);
  });

  test('an explicit audience is sent and stored as before', async () => {
    const { serverClient, login, lastTokenRequest, expire } = setup('api-a');

    await login('api-c');
    expire();
    const a = await serverClient.getAccessToken({ audience: 'api-a' });

    expect(lastTokenRequest().get('audience')).toBe('api-a');
    expect(a.audience).toBe('api-a');
  });

  test('getAccessToken with only a scope sends no audience, even when the client has one', async () => {
    const { serverClient, login, lastTokenRequest } = setup('api-a');

    await login();
    const result = await serverClient.getAccessToken({ scope: 'read:data' });

    expect(lastTokenRequest().get('scope')).toBe('read:data');
    expect(lastTokenRequest().has('audience')).toBe(false);
    expect(result.audience).toBe('api-a');
  });

  describe('login flows store under the audience they sent', () => {
    test('loginBackchannel with a call-level audience', async () => {
      const { serverClient, audiences } = setup('api-a');

      await serverClient.loginBackchannel({
        loginHint: { sub: 'user_123' },
        bindingMessage: '<binding_message>',
        authorizationParams: { audience: 'api-b' },
      });

      expect(backchannelRequests[0]!.get('audience')).toBe('api-b');
      expect(audiences()).toEqual(['api-b']);
    });

    test('loginBackchannel without a call-level audience uses the client audience', async () => {
      const { serverClient, audiences } = setup('api-a');

      await serverClient.loginBackchannel({ loginHint: { sub: 'user_123' }, bindingMessage: '<binding_message>' });

      expect(backchannelRequests[0]!.get('audience')).toBe('api-a');
      expect(audiences()).toEqual(['api-a']);
    });

    test.each([null, undefined])(
      'loginBackchannel with audience: %j sends none and stores under default',
      async (value) => {
        const { serverClient, audiences } = setup('api-a');

        await serverClient.loginBackchannel({
          loginHint: { sub: 'user_123' },
          bindingMessage: '<binding_message>',
          authorizationParams: { audience: value as unknown as string },
        });

        expect(backchannelRequests[0]!.has('audience')).toBe(false);
        expect(audiences()).toEqual(['default']);
      }
    );

    test('completePasswordless with a call-level audience', async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.completePasswordless({
        connection: 'email',
        email: 'user@example.com',
        verificationCode: '123456',
        authorizationParams: { audience: 'api-b' },
      });

      expect(lastTokenRequest().get('audience')).toBe('api-b');
      expect(audiences()).toEqual(['api-b']);
    });

    test('loginWithCustomTokenExchange with an audience', async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.loginWithCustomTokenExchange({
        subjectToken: '<subject_token>',
        subjectTokenType: 'urn:acme:legacy-token',
        audience: 'api-b',
      });

      expect(lastTokenRequest().get('audience')).toBe('api-b');
      expect(audiences()).toEqual(['api-b']);
    });

    test('loginWithCustomTokenExchange without an audience sends none and stores under default', async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.loginWithCustomTokenExchange({
        subjectToken: '<subject_token>',
        subjectTokenType: 'urn:acme:legacy-token',
      });

      expect(lastTokenRequest().has('audience')).toBe(false);
      expect(audiences()).toEqual(['default']);
    });
  });

  // An empty audience is stored under 'default' on every path. Authorize and CIBA still send it as `audience=`, as
  // auth-js does; every other request drops it.
  describe('an empty audience is stored under default', () => {
    test("interactive login with audience: '' sends it empty and stores under default", async () => {
      const { serverClient, audiences } = setup('api-a');

      const url = await serverClient.startInteractiveLogin({ authorizationParams: { audience: '' } });
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));

      expect(url.searchParams.get('audience')).toBe('');
      expect(audiences()).toEqual(['default']);
    });

    test("loginBackchannel with audience: '' sends it empty and stores under default", async () => {
      const { serverClient, audiences } = setup('api-a');

      await serverClient.loginBackchannel({
        loginHint: { sub: 'user_123' },
        bindingMessage: '<binding_message>',
        authorizationParams: { audience: '' },
      });

      expect(backchannelRequests[0]!.get('audience')).toBe('');
      expect(audiences()).toEqual(['default']);
    });

    test("a client configured with audience: '' stores under default", async () => {
      const { serverClient, login, expire, audiences, lastTokenRequest } = setup('');

      const url = await serverClient.startInteractiveLogin();
      await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
      expect(url.searchParams.get('audience')).toBe('');
      expect(audiences()).toEqual(['default']);

      await serverClient.loginBackchannel({ loginHint: { sub: 'user_123' }, bindingMessage: '<binding_message>' });
      expect(backchannelRequests[0]!.get('audience')).toBe('');
      expect(audiences()).toEqual(['default']);

      await login();
      expire();
      const refreshed = await serverClient.getAccessToken();
      expect(lastTokenRequest().has('audience')).toBe(false);
      expect(refreshed.audience).toBe('default');
    });

    test("loginWithCustomTokenExchange with audience: '' sends none and stores under default", async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.loginWithCustomTokenExchange({
        subjectToken: '<subject_token>',
        subjectTokenType: 'urn:acme:legacy-token',
        audience: '',
      });

      expect(lastTokenRequest().has('audience')).toBe(false);
      expect(audiences()).toEqual(['default']);
    });

    test("getAccessToken with audience: '' behaves like getAccessToken()", async () => {
      const { serverClient, login, expire, audiences, lastTokenRequest } = setup('api-a');

      await login('api-c');
      expire();
      const result = await serverClient.getAccessToken({ audience: '' });

      expect(lastTokenRequest().has('audience')).toBe(false);
      expect(result.audience).toBe('api-c');
      expect(audiences()).toEqual(['api-c']);
    });
  });

  // The `audience` key of a call, as a caller might pass it. Without the key the client's audience applies; with the key
  // and no value, no audience is sent, as for interactive login, link and backchannel.
  const audienceKeys: Array<[string, Record<string, unknown>, string | undefined]> = [
    ['no audience key', {}, 'api-a'],
    ['an audience', { audience: 'api-b' }, 'api-b'],
    ['audience: undefined', { audience: undefined }, undefined],
    ['audience: null', { audience: null }, undefined],
    ['audience: ""', { audience: '' }, undefined],
  ];

  describe.each(audienceKeys)('a call with %s', (_name, audienceKey, expected) => {
    test('completePasswordless sends and stores that audience', async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.completePasswordless({
        connection: 'email',
        email: 'user@example.com',
        verificationCode: '123456',
        authorizationParams: audienceKey,
      });

      expect(lastTokenRequest().get('audience')).toBe(expected ?? null);
      expect(audiences()).toEqual([expected ?? 'default']);
    });

    test('startPasswordless magic link sends that audience and keeps it for the callback', async () => {
      const { serverClient, transactionStore } = setup('api-a');

      await serverClient.startPasswordless({
        connection: 'email',
        send: 'link',
        email: 'user@example.com',
        redirectUri: `https://${domain}/callback`,
        ...audienceKey,
      });

      expect(passwordlessStarts[0]!.authParams!.audience).toBe(expected);
      expect([...transactionStore.data.values()][0]!.audience).toBe(expected);
    });

    test('passkey getToken sends and stores that audience', async () => {
      const { serverClient, audiences, lastTokenRequest } = setup('api-a');

      await serverClient.passkey.getToken({
        authSession: 'auth_session_123',
        credential: {
          id: 'cred_123',
          rawId: 'cred_123',
          type: 'public-key',
          response: { clientDataJSON: 'data', authenticatorData: 'data', signature: 'data' },
        },
        ...audienceKey,
      });

      expect(lastTokenRequest().get('audience')).toBe(expected ?? null);
      expect(audiences()).toEqual([expected ?? 'default']);
    });

    test('anonymous createSession sends and stores that audience', async () => {
      const { serverClient } = setup('api-a');

      const tokenSet = await serverClient.anonymous.createSession(audienceKey);

      expect(anonymousRequests[0]!.audience).toBe(expected);
      expect(tokenSet.audience).toBe(expected ?? 'default');
    });

    test('anonymous getAccessToken sends and stores that audience', async () => {
      const { serverClient } = setup('api-a');
      await serverClient.anonymous.createSession({ audience: 'api-z' });

      const tokenSet = await serverClient.anonymous.getAccessToken(audienceKey);

      expect(anonymousRequests[1]!.audience).toBe(expected);
      expect(tokenSet.audience).toBe(expected ?? 'default');
    });
  });

  test('the session transfer actor refresh stores under the latest login, not the client audience', async () => {
    const { serverClient, stateStore } = setup('api-a');
    stateStore.data = {
      user: { sub: 'user_123' },
      idToken: await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, '-1h'),
      refreshToken: '<refresh_token>',
      tokenSets: [
        { audience: 'api-c', accessToken: '<c>', scope, expiresAt: Date.now() / 1000 - 10 },
        { audience: 'api-b', accessToken: '<b>', scope, expiresAt: Date.now() / 1000 - 10 },
      ],
      domain,
      internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
    };

    await serverClient.requestSessionTransferToken({
      subjectToken: '<customer_proof>',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    const refresh = tokenRequests.find((form) => form.get('grant_type') === 'refresh_token')!;
    expect(refresh.has('audience')).toBe(false);
    expect(stateStore.data!.tokenSets.map((t) => [t.audience, t.accessToken])).toEqual([
      ['api-c', '<access_token_1>'],
      ['api-b', '<b>'],
    ]);
  });
});
