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
import { TokenByRefreshTokenError } from '@auth0/auth0-auth-js';

const domain = 'audience-labelling.local';
const scope = 'openid profile email offline_access';
const TOKEN_ENDPOINT = `https://${domain}/oauth/token`;
const BACKCHANNEL_ENDPOINT = `https://${domain}/bc-authorize`;

let issueRefreshToken = true;
let accessTokenCounter = 0;
// The mock follows Auth0's refresh rules: a refresh token keeps the audience of the grant that issued it, rotation does
// not change it, and a refresh that sends no audience is issued for it. An explicit audience is issued as asked, as with
// an MRRT policy that allows it.
let refreshTokenAudiences = new Map<string, string | undefined>();
// The audience of the next authorization code, which the `/authorize` request carried (the code grant does not).
let codeAudience: string | undefined;
let backchannelAudience: string | undefined;
// When set, the mock grants this scope whatever was asked, as Auth0 does when it narrows a grant without an error.
let grantedScope: string | undefined;

/** An unsigned JWT-shaped access token whose `aud` is the audience Auth0 issued it for. */
const accessTokenFor = (audience: string | undefined, n: number) =>
  `e30.${Buffer.from(JSON.stringify({ aud: audience ?? null, n })).toString('base64url')}.sig`;

/** The audience an access token from the mock was issued for, as its `aud`, or `'default'` when it has none. */
const issuedAudience = (accessToken: string) =>
  (JSON.parse(Buffer.from(accessToken.split('.')[1]!, 'base64url').toString()) as { aud: string | null }).aud ??
  'default';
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
    const form = new URLSearchParams(await request.text());
    backchannelRequests.push(form);
    // The token poll carries no audience: Auth0 issues the token for the audience of this request.
    backchannelAudience = form.get('audience') || undefined;
    return HttpResponse.json({ auth_req_id: 'auth_req_123', interval: 0.01, expires_in: 60 });
  }),
  http.post(`https://${domain}/passwordless/start`, async ({ request }) => {
    const body = (await request.json()) as { authParams?: Record<string, unknown> };
    passwordlessStarts.push(body);
    // The code of a magic link is exchanged for a token of the audience the link was sent with.
    codeAudience = (body.authParams?.audience as string | undefined) || undefined;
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

    const grantType = form.get('grant_type');
    const requested = form.get('audience') || undefined;
    const issued =
      grantType === 'refresh_token'
        ? (requested ?? refreshTokenAudiences.get(form.get('refresh_token') ?? ''))
        : grantType === 'authorization_code'
          ? codeAudience
          : grantType === 'urn:openid:params:grant-type:ciba'
            ? backchannelAudience
            : requested;
    ++accessTokenCounter;
    const refreshToken = issueRefreshToken ? `<refresh_token_${accessTokenCounter}>` : undefined;
    if (refreshToken) {
      // A rotated refresh token keeps the audience of the one it replaces.
      refreshTokenAudiences.set(
        refreshToken,
        grantType === 'refresh_token' ? refreshTokenAudiences.get(form.get('refresh_token') ?? '') : issued
      );
    }

    return HttpResponse.json({
      access_token: accessTokenFor(issued, accessTokenCounter),
      id_token: await generateToken(domain, 'user_123', '<client_id>'),
      expires_in: 60,
      token_type: 'Bearer',
      scope: grantedScope ?? form.get('scope') ?? scope,
      ...(refreshToken && { refresh_token: refreshToken }),
    });
  })
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => {
  server.resetHandlers();
  issueRefreshToken = true;
  accessTokenCounter = 0;
  refreshTokenAudiences = new Map();
  codeAudience = undefined;
  backchannelAudience = undefined;
  grantedScope = undefined;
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

function setup(clientAudience: string | undefined = 'api-a', clientScope?: string) {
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
      ...(clientScope && { scope: clientScope }),
    },
  });

  const login = async (audience?: string) => {
    const url = await serverClient.startInteractiveLogin(audience ? { authorizationParams: { audience } } : undefined);
    codeAudience = url.searchParams.get('audience') || undefined;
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

  // Nandan's case: the latest login returned no refresh token, so the session keeps an earlier login's, and a refresh
  // that sends no audience is issued for that earlier login's audience.
  describe('the refresh token belongs to an earlier login', () => {
    const reloginWithoutRefreshToken = async () => {
      const harness = setup('api-a');
      await harness.login();
      issueRefreshToken = false;
      await harness.login('api-c');
      issueRefreshToken = true;
      expect(harness.audiences()).toEqual(['api-c', 'api-a']);
      expect(harness.stateStore.data!.refreshToken).toBe('<refresh_token_1>');
      expect(harness.stateStore.data!.internal.refreshTokenAudience).toBe('api-a');
      return harness;
    };

    test("while the latest login's token is valid, it is served", async () => {
      const { serverClient, stateStore } = await reloginWithoutRefreshToken();
      const requestsBefore = tokenRequests.length;

      const result = await serverClient.getAccessToken();

      expect(result.audience).toBe('api-c');
      expect(result.accessToken).toBe(stateStore.data!.tokenSets[0]!.accessToken);
      expect(tokenRequests.length).toBe(requestsBefore);
    });

    test('once it expires, a call without an audience fails, and sends no refresh', async () => {
      const { serverClient, stateStore, expire } = await reloginWithoutRefreshToken();
      expire();
      const requestsBefore = tokenRequests.length;
      const before = structuredClone(stateStore.data);

      const error = await serverClient.getAccessToken().catch((e: unknown) => e);

      expect(error).toBeInstanceOf(TokenByRefreshTokenError);
      expect((error as TokenByRefreshTokenError).code).toBe('token_by_refresh_token_error');
      expect((error as Error).message).toContain('belongs to another audience');
      // No refresh: Auth0 would issue it for api-a, not for the latest login's api-c.
      expect(tokenRequests.length).toBe(requestsBefore);
      expect(stateStore.data).toEqual(before);
    });

    test('a call with only a scope fails the same way', async () => {
      const { serverClient, expire } = await reloginWithoutRefreshToken();
      expire();
      const requestsBefore = tokenRequests.length;

      await expect(serverClient.getAccessToken({ scope: 'read:data' })).rejects.toBeInstanceOf(
        TokenByRefreshTokenError
      );
      expect(tokenRequests.length).toBe(requestsBefore);
    });

    test("an explicit audience for the latest login's API is refreshed for it", async () => {
      const { serverClient, expire, lastTokenRequest } = await reloginWithoutRefreshToken();
      expire();

      const c = await serverClient.getAccessToken({ audience: 'api-c' });

      expect(lastTokenRequest().get('audience')).toBe('api-c');
      expect(c.audience).toBe('api-c');
      expect(issuedAudience(c.accessToken)).toBe('api-c');
    });

    test("an explicit audience for the refresh token's API is refreshed for it", async () => {
      const { serverClient, expire, lastTokenRequest } = await reloginWithoutRefreshToken();
      expire();

      const a = await serverClient.getAccessToken({ audience: 'api-a' });

      expect(lastTokenRequest().get('audience')).toBe('api-a');
      expect(a.audience).toBe('api-a');
      expect(issuedAudience(a.accessToken)).toBe('api-a');
    });

    test('an explicit refresh rotates the token without changing its audience', async () => {
      const { serverClient, stateStore, expire } = await reloginWithoutRefreshToken();

      await serverClient.getAccessToken({ audience: 'api-b' });
      expect(stateStore.data!.refreshToken).not.toBe('<refresh_token_1>');
      expect(stateStore.data!.internal.refreshTokenAudience).toBe('api-a');

      // Still api-a's refresh token, so a call without an audience still cannot refresh the latest login's api-c.
      expire();
      await expect(serverClient.getAccessToken()).rejects.toBeInstanceOf(TokenByRefreshTokenError);
    });

    test('a refresh racing a login records the audience of the refresh token it writes', async () => {
      const { serverClient, stateStore, expire } = await reloginWithoutRefreshToken();
      expire();
      // A login for api-d with a new refresh token lands while the refresh is in flight.
      const get = stateStore.get.bind(stateStore);
      let reads = 0;
      stateStore.get = async () => {
        const data = await get();
        if (++reads === 2 && data) {
          data.refreshToken = '<refresh_token_of_api_d>';
          data.internal.refreshTokenAudience = 'api-d';
        }
        return data;
      };

      await serverClient.getAccessToken({ audience: 'api-b' });

      // The rotated token of the api-a grant overwrites the login's (that race is not new); its audience comes with it.
      expect(stateStore.data!.refreshToken).not.toBe('<refresh_token_of_api_d>');
      expect(stateStore.data!.internal.refreshTokenAudience).toBe('api-a');
    });

    test('a later login that returns a refresh token makes a call without an audience work again', async () => {
      const { serverClient, login, expire } = await reloginWithoutRefreshToken();
      await login('api-c');
      expire();

      const c = await serverClient.getAccessToken();

      expect(c.audience).toBe('api-c');
      expect(issuedAudience(c.accessToken)).toBe('api-c');
    });

    test('getSession does not expose the audience of the refresh token', async () => {
      const { serverClient } = await reloginWithoutRefreshToken();

      const session = await serverClient.getSession();

      expect(session).not.toHaveProperty('internal');
      expect(JSON.stringify(session)).not.toContain('refreshTokenAudience');
    });
  });

  describe('when the audience of the refresh token is not known', () => {
    const legacySession = async (stateStore: MemoryStateStore) => {
      // A session from before the audience was recorded: api-c is first, the refresh token is api-a's.
      refreshTokenAudiences.set('<legacy_refresh_token>', 'api-a');
      stateStore.data = {
        user: { sub: 'user_123' },
        idToken: await generateToken(domain, 'user_123', '<client_id>'),
        refreshToken: '<legacy_refresh_token>',
        tokenSets: [
          { audience: 'api-c', accessToken: '<c>', scope, expiresAt: Date.now() / 1000 - 10 },
          { audience: 'api-a', accessToken: '<a>', scope, expiresAt: Date.now() / 1000 - 10 },
        ],
        domain,
        internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
      };
    };

    test('a session without it falls back to the latest login, and the guess is not recorded', async () => {
      const { serverClient, stateStore } = setup('api-a');
      await legacySession(stateStore);

      const refreshed = await serverClient.getAccessToken();

      expect(refreshed.audience).toBe('api-c');
      expect(stateStore.data!.refreshToken).not.toBe('<legacy_refresh_token>');
      expect(stateStore.data!.internal.refreshTokenAudience).toBeUndefined();
      expect(stateStore.data!.internal.refreshTokenFingerprint).toBeUndefined();
    });

    test('a record for another refresh token is ignored', async () => {
      const { serverClient, stateStore } = setup('api-a');
      await legacySession(stateStore);
      // Written for a token that something else has since replaced.
      stateStore.data!.internal.refreshTokenAudience = 'api-z';
      stateStore.data!.internal.refreshTokenFingerprint = '00000000';

      const refreshed = await serverClient.getAccessToken();

      expect(refreshed.audience).toBe('api-c');
      expect(stateStore.data!.internal.refreshTokenAudience).toBeUndefined();
    });

    test('MFA verify that returns a refresh token does not record the label it stores under', async () => {
      const { serverClient, stateStore, login } = setup('api-a');
      await login();
      expect(stateStore.data!.internal.refreshTokenAudience).toBe('api-a');

      // MFA verify cannot tell a login from a refresh step-up, so its label is a guess.
      await serverClient.mfa.verify({ mfaToken: '<mfa_token>', factorType: 'otp', otp: '123456' });

      expect(stateStore.data!.refreshToken).not.toBe('<refresh_token_1>');
      expect(stateStore.data!.internal.refreshTokenAudience).toBeUndefined();
    });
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

  // The tests above start from an empty session, so they cannot see the order. Start from a session that already holds
  // an `api-a` token, so a login that does not pass `login: true` to `updateStateData` appends instead of going first.
  describe('every login puts its token set first in an existing session', () => {
    const credential = {
      id: 'cred_123',
      rawId: 'cred_123',
      type: 'public-key' as const,
      response: { clientDataJSON: 'data', authenticatorData: 'data', signature: 'data' },
    };

    const logins: Array<
      [string, (client: ServerClient, audience: string, transactionStore: MemoryTransactionStore) => Promise<unknown>]
    > = [
      [
        'completeInteractiveLogin',
        async (client, audience) => {
          const url = await client.startInteractiveLogin({ authorizationParams: { audience } });
          // The code is exchanged for a token of the audience the authorize request carried.
          codeAudience = url.searchParams.get('audience') || undefined;
          await client.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
        },
      ],
      [
        'loginBackchannel',
        (client, audience) =>
          client.loginBackchannel({
            loginHint: { sub: 'user_123' },
            bindingMessage: '<binding_message>',
            authorizationParams: { audience },
          }),
      ],
      [
        'completePasswordless (OTP)',
        (client, audience) =>
          client.completePasswordless({
            connection: 'email',
            email: 'user@example.com',
            verificationCode: '123456',
            authorizationParams: { audience },
          }),
      ],
      [
        'startPasswordless magic link, then completeInteractiveLogin',
        async (client, audience) => {
          await client.startPasswordless({
            connection: 'email',
            send: 'link',
            email: 'user@example.com',
            redirectUri: `https://${domain}/callback`,
            audience,
          });
          await client.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
        },
      ],
      [
        'startPasswordless magic link, then completePasswordlessMagicLink',
        async (client, audience, transactionStore) => {
          await client.startPasswordless({
            connection: 'email',
            send: 'link',
            email: 'user@example.com',
            redirectUri: `https://${domain}/callback`,
            audience,
          });
          const { state } = [...transactionStore.data.values()][0]!;
          await client.completePasswordlessMagicLink(new URL(`https://${domain}/callback?code=123&state=${state}`));
        },
      ],
      [
        'completePasswordlessDbConnection',
        (client, audience) =>
          client.completePasswordlessDbConnection({ authSession: 'auth_session_123', otp: '123456', audience }),
      ],
      [
        'loginWithCustomTokenExchange',
        (client, audience) =>
          client.loginWithCustomTokenExchange({
            subjectToken: '<subject_token>',
            subjectTokenType: 'urn:acme:legacy-token',
            audience,
          }),
      ],
      [
        'passkey.getToken',
        (client, audience) => client.passkey.getToken({ authSession: 'auth_session_123', credential, audience }),
      ],
    ];

    test.each(logins)('%s', async (_name, run) => {
      const { serverClient, transactionStore, stateStore, login, audiences } = setup('api-a');

      await login();
      expect(audiences()).toEqual(['api-a']);

      await run(serverClient, 'api-b', transactionStore);

      expect(audiences()).toEqual(['api-b', 'api-a']);
      // The label matches the audience the stored token was issued for.
      expect(stateStore.data!.tokenSets.map((t) => issuedAudience(t.accessToken))).toEqual(['api-b', 'api-a']);
    });
  });

  test('a magic link with an explicit audience: undefined sends and stores no audience, despite authParams', async () => {
    const { serverClient, transactionStore, stateStore } = setup('');

    await serverClient.startPasswordless({
      connection: 'email',
      send: 'link',
      email: 'user@example.com',
      redirectUri: `https://${domain}/callback`,
      audience: undefined,
      authParams: { audience: 'api-x' },
    });

    expect(passwordlessStarts[0]!.authParams).not.toHaveProperty('audience');
    expect([...transactionStore.data.values()][0]!.audience).toBeUndefined();

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
    expect(stateStore.data!.tokenSets.map((t) => t.audience)).toEqual(['default']);
    expect(issuedAudience(stateStore.data!.tokenSets[0]!.accessToken)).toBe('default');
  });

  test('a magic link sends and stores the audience of authParams when the call and the client have none', async () => {
    // `setup(undefined)` would use its default, so a client without an audience is `''`, which means none.
    const { serverClient, transactionStore, stateStore, audiences } = setup('');

    await serverClient.startPasswordless({
      connection: 'email',
      send: 'link',
      email: 'user@example.com',
      redirectUri: `https://${domain}/callback`,
      authParams: { audience: 'api-x' },
    });

    expect(passwordlessStarts[0]!.authParams!.audience).toBe('api-x');
    expect([...transactionStore.data.values()][0]!.audience).toBe('api-x');

    await serverClient.completeInteractiveLogin(new URL(`https://${domain}/callback?code=123`));
    expect(audiences()).toEqual(['api-x']);
    expect(issuedAudience(stateStore.data!.tokenSets[0]!.accessToken)).toBe('api-x');
  });

  // Auth0 can grant less than was asked for without an error. Every path that saves a token keeps the scope it asked
  // for as the key of the token, so the next call for that scope is served from the cache and does not refresh.
  describe('every save path keeps the scope it asked for when Auth0 grants less', () => {
    const asked = 'openid profile read:orders';
    const granted = 'openid profile';

    const paths: Array<[string, (client: ServerClient) => Promise<unknown>]> = [
      [
        'loginBackchannel',
        (client) =>
          client.loginBackchannel({
            loginHint: { sub: 'user_123' },
            bindingMessage: '<binding_message>',
            authorizationParams: { scope: asked },
          }),
      ],
      [
        'completePasswordless (OTP)',
        (client) =>
          client.completePasswordless({
            connection: 'email',
            email: 'user@example.com',
            verificationCode: '123456',
            authorizationParams: { scope: asked },
          }),
      ],
      [
        'loginWithCustomTokenExchange',
        (client) =>
          client.loginWithCustomTokenExchange({
            subjectToken: '<subject_token>',
            subjectTokenType: 'urn:acme:legacy-token',
            scope: asked,
          }),
      ],
    ];

    test.each(paths)('%s', async (_name, run) => {
      grantedScope = granted;
      const { serverClient, stateStore } = setup('api-a');

      await run(serverClient);

      const saved = stateStore.data!.tokenSets[0]!;
      expect(saved.scope).toBe(granted);
      expect(saved.requestedScope).toBe(asked);
      const requestsBefore = tokenRequests.length;

      const cached = await serverClient.getAccessToken({ scope: asked });

      expect(tokenRequests.length).toBe(requestsBefore);
      expect(cached.accessToken).toBe(saved.accessToken);
      expect(cached).not.toHaveProperty('requestedScope');
    });

    test('the session transfer actor refresh keys the token on the configured scope', async () => {
      const { serverClient, stateStore } = setup('api-a', asked);
      stateStore.data = {
        user: { sub: 'user_123' },
        idToken: await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, '-1h'),
        refreshToken: '<refresh_token>',
        tokenSets: [{ audience: 'api-c', accessToken: '<c>', scope: asked, expiresAt: Date.now() / 1000 - 10 }],
        domain,
        internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
      };
      grantedScope = granted;

      await serverClient.requestSessionTransferToken({
        subjectToken: '<customer_proof>',
        subjectTokenType: 'urn:acme:customer-subject',
      });

      const refreshed = stateStore.data!.tokenSets.find((t) => t.accessToken !== '<c>')!;
      expect(refreshed.scope).toBe(granted);
      expect(refreshed.requestedScope).toBe(asked);
      const requestsBefore = tokenRequests.length;

      const cached = await serverClient.getAccessToken();

      expect(tokenRequests.length).toBe(requestsBefore);
      expect(cached.accessToken).toBe(refreshed.accessToken);
    });
  });

  test("the session transfer actor refresh stores under the refresh token's audience when it is known", async () => {
    const { serverClient, stateStore, login, audiences } = setup('api-a');
    await login();
    issueRefreshToken = false;
    await login('api-c');
    issueRefreshToken = true;
    // The agent's ID token has expired, so the actor is refreshed.
    stateStore.data!.idToken = await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, '-1h');
    const [cBefore, aBefore] = stateStore.data!.tokenSets.map((t) => t.accessToken);

    await serverClient.requestSessionTransferToken({
      subjectToken: '<customer_proof>',
      subjectTokenType: 'urn:acme:customer-subject',
    });

    const [c, a] = stateStore.data!.tokenSets;
    // The refresh replaced api-a's token, and left the latest login's untouched.
    expect(c!.accessToken).toBe(cBefore);
    expect(a!.accessToken).not.toBe(aBefore);
    expect(issuedAudience(a!.accessToken)).toBe('api-a');
    expect(audiences()).toEqual(['api-c', 'api-a']);
    expect(stateStore.data!.internal.refreshTokenAudience).toBe('api-a');
  });

  test.each([
    ['the client audience', 'api-a', 'api-a'],
    ['default, when the client has none', '', 'default'],
  ])(
    'the session transfer actor refresh of a session with no token sets stores under %s',
    async (_name, clientAudience, label) => {
      const { serverClient, stateStore } = setup(clientAudience);
      stateStore.data = {
        user: { sub: 'user_123' },
        idToken: await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, '-1h'),
        refreshToken: '<refresh_token>',
        tokenSets: [],
        domain,
        internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
      };

      await serverClient.requestSessionTransferToken({
        subjectToken: '<customer_proof>',
        subjectTokenType: 'urn:acme:customer-subject',
      });

      expect(stateStore.data!.tokenSets.map((t) => t.audience)).toEqual([label]);
      // No audience is known for this refresh token, so none is recorded.
      expect(stateStore.data!.internal.refreshTokenAudience).toBeUndefined();
    }
  );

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
      ['api-c', stateStore.data!.tokenSets[0]!.accessToken],
      ['api-b', '<b>'],
    ]);
    expect(stateStore.data!.tokenSets[0]!.accessToken).not.toBe('<c>');
  });
});
