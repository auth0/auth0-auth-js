/**
 * The `persistIdToken` option: whether the raw ID token is kept in the session.
 *
 * It defaults to `true`. With `false`, the ID token is never written to the state store, and what needs an ID token
 * that is not there throws.
 */

import { afterEach, describe, expect, test, vi } from 'vitest';
import { AuthClient, MfaClient, TokenResponse } from '@auth0/auth0-auth-js';
import { ServerClient } from './server-client.js';
import { InvalidConfigurationError } from './errors.js';
import { generateToken } from './test-utils/tokens.js';
import { DefaultStateStore } from './test-utils/default-state-store.js';
import type { StateData, StateStore } from './types.js';

const domain = 'persist-id-token.local';
const clientId = '<client_id>';

const createStateStore = (initial?: StateData) => {
  let current = initial;
  const store = {
    get: vi.fn(async () => current),
    set: vi.fn(async (_identifier: string, state: StateData) => {
      current = state;
    }),
    delete: vi.fn(async () => {
      current = undefined;
    }),
    deleteByLogoutToken: vi.fn(),
  } satisfies StateStore;
  return store;
};

const createServerClient = (stateStore: StateStore, persistIdToken?: boolean) =>
  new ServerClient({
    domain,
    clientId,
    clientSecret: '<client_secret>',
    authorizationParams: { redirect_uri: '/callback' },
    transactionStore: {
      get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>' }),
      set: vi.fn(),
      delete: vi.fn(),
    },
    stateStore,
    persistIdToken,
  });

const sessionWith = (overrides: Partial<StateData> = {}): StateData => ({
  user: { sub: 'user_123' },
  idToken: undefined,
  refreshToken: undefined,
  tokenSets: [],
  domain,
  internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
  ...overrides,
});

const login = async (serverClient: ServerClient) => {
  const idToken = await generateToken(domain, 'user_123', clientId);
  vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(
    new TokenResponse(
      '<access_token>',
      Math.floor(Date.now() / 1000) + 3600,
      idToken,
      '<refresh_token>',
      'openid',
      { sub: 'user_123', sid: '<sid>' } as unknown as NonNullable<TokenResponse['claims']>
    )
  );
  await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`));
  return idToken;
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('persistIdToken', () => {
  describe('configuration', () => {
    test.each([undefined, true, false])('accepts %s', (value) => {
      expect(() => createServerClient(createStateStore(), value)).not.toThrow();
    });

    test.each(['false', 0, null, {}])('rejects %j', (value) => {
      expect(() => createServerClient(createStateStore(), value as unknown as boolean)).toThrowError(
        InvalidConfigurationError
      );
    });
  });

  describe('saving the session', () => {
    test('keeps the ID token by default', async () => {
      const stateStore = createStateStore();
      const idToken = await login(createServerClient(stateStore));

      expect(stateStore.set.mock.calls[0]![1].idToken).toBe(idToken);
    });

    test('keeps the ID token when true', async () => {
      const stateStore = createStateStore();
      const idToken = await login(createServerClient(stateStore, true));

      expect(stateStore.set.mock.calls[0]![1].idToken).toBe(idToken);
    });

    test('does not store the ID token when false, and keeps the rest of the session', async () => {
      const stateStore = createStateStore();
      await login(createServerClient(stateStore, false));

      const saved = stateStore.set.mock.calls[0]![1];
      expect(saved.idToken).toBeUndefined();
      expect(saved.user).toEqual(expect.objectContaining({ sub: 'user_123' }));
      expect(saved.refreshToken).toBe('<refresh_token>');
      expect(saved.tokenSets).toHaveLength(1);
      expect(saved.internal.sid).toBe('<sid>');
    });

    test('still hands the ID token to beforeSessionSaved, and strips only what is saved', async () => {
      const stateStore = createStateStore();
      const serverClient = createServerClient(stateStore, false);
      const idToken = await generateToken(domain, 'user_123', clientId);
      vi.spyOn(AuthClient.prototype, 'getTokenByCode').mockResolvedValue(
        new TokenResponse('<access_token>', Math.floor(Date.now() / 1000) + 3600, idToken, undefined, 'openid', {
          sub: 'user_123',
        } as unknown as NonNullable<TokenResponse['claims']>)
      );
      const beforeSessionSaved = vi.fn(async (session: StateData) => session);

      await serverClient.completeInteractiveLogin(new URL(`https://${domain}?code=123`), undefined, undefined, {
        beforeSessionSaved,
      });

      expect(beforeSessionSaved.mock.calls[0]![0].idToken).toBe(idToken);
      expect(stateStore.set.mock.calls[0]![1].idToken).toBeUndefined();
    });
  });

  describe('requestSessionTransferToken without an actor', () => {
    test('throws actor_unavailable when the session has no ID token, and does not exchange', async () => {
      const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken');
      const refreshSpy = vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken');
      const serverClient = createServerClient(
        createStateStore(sessionWith({ refreshToken: '<refresh_token>' })),
        false
      );

      await expect(
        serverClient.requestSessionTransferToken({
          subjectToken: 'customer-proof-token',
          subjectTokenType: 'urn:acme:customer-subject',
        })
      ).rejects.toThrowError(
        expect.objectContaining({
          name: 'TokenExchangeError',
          code: 'actor_unavailable',
          message: expect.stringContaining('persistIdToken'),
        })
      );
      expect(exchangeSpy).not.toHaveBeenCalled();
      expect(refreshSpy).not.toHaveBeenCalled();
    });

    test('still uses an ID token a session was saved with before the option was turned on', async () => {
      const idToken = await generateToken(domain, 'agent_123', clientId);
      const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue({
        accessToken: '<session_transfer_token>',
        issuedTokenType: 'urn:auth0:params:oauth:token-type:session_transfer_token',
      } as never);
      const serverClient = createServerClient(createStateStore(sessionWith({ idToken })), false);

      await serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
      });

      expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: idToken }), undefined);
    });

    test('still works with an explicit actor', async () => {
      const exchangeSpy = vi.spyOn(AuthClient.prototype, 'exchangeToken').mockResolvedValue({
        accessToken: '<session_transfer_token>',
        issuedTokenType: 'urn:auth0:params:oauth:token-type:session_transfer_token',
      } as never);
      const serverClient = createServerClient(createStateStore(sessionWith()), false);

      await serverClient.requestSessionTransferToken({
        subjectToken: 'customer-proof-token',
        subjectTokenType: 'urn:acme:customer-subject',
        actor: { token: '<actor_token>' },
      });

      expect(exchangeSpy).toHaveBeenCalledWith(expect.objectContaining({ actorToken: '<actor_token>' }), undefined);
    });

    test('keeps the existing message when persistIdToken is true and there is no ID token', async () => {
      const serverClient = createServerClient(createStateStore(sessionWith()), true);

      await expect(
        serverClient.requestSessionTransferToken({
          subjectToken: 'customer-proof-token',
          subjectTokenType: 'urn:acme:customer-subject',
        })
      ).rejects.toThrowError(
        expect.objectContaining({
          code: 'actor_unavailable',
          message: expect.not.stringContaining('persistIdToken'),
        })
      );
    });
  });

  describe('logout', () => {
    test("throws for the 'id_token_hint' hint, before reading or clearing the session", async () => {
      const stateStore = createStateStore(sessionWith({ refreshToken: '<refresh_token>' }));
      const buildLogoutUrlSpy = vi.spyOn(AuthClient.prototype, 'buildLogoutUrl');
      const serverClient = createServerClient(stateStore, false);

      await expect(serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' })).rejects.toThrowError(
        InvalidConfigurationError
      );
      expect(stateStore.get).not.toHaveBeenCalled();
      expect(stateStore.delete).not.toHaveBeenCalled();
      expect(buildLogoutUrlSpy).not.toHaveBeenCalled();
    });

    test.each(['logout_hint', 'none'] as const)("still logs out with the '%s' hint", async (hint) => {
      const buildLogoutUrlSpy = vi
        .spyOn(AuthClient.prototype, 'buildLogoutUrl')
        .mockResolvedValue(new URL(`https://${domain}/logout`));
      const serverClient = createServerClient(createStateStore(sessionWith()), false);

      await serverClient.logout({ returnTo: '/after-logout', hint });

      expect(buildLogoutUrlSpy).toHaveBeenCalledTimes(1);
      const urlOptions = buildLogoutUrlSpy.mock.calls[0]![0];
      expect(urlOptions).not.toHaveProperty('idTokenHint');
      // `logout_hint` sends the session's `sid`; `none` sends no hint.
      expect(urlOptions.logoutHint).toBe(hint === 'logout_hint' ? '<sid>' : undefined);
    });

    test("still sends the ID token for the 'id_token_hint' hint when persistIdToken is true", async () => {
      const idToken = await generateToken(domain, 'user_123', clientId);
      const buildLogoutUrlSpy = vi
        .spyOn(AuthClient.prototype, 'buildLogoutUrl')
        .mockResolvedValue(new URL(`https://${domain}/logout`));
      const serverClient = createServerClient(createStateStore(sessionWith({ idToken })), true);

      await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(buildLogoutUrlSpy).toHaveBeenCalledTimes(1);
      expect(buildLogoutUrlSpy.mock.calls[0]![0].idTokenHint).toBe(idToken);
    });

    test("throws for the 'id_token_hint' hint even when a session saved before the option has an ID token", async () => {
      const idToken = await generateToken(domain, 'user_123', clientId);
      const serverClient = createServerClient(createStateStore(sessionWith({ idToken })), false);

      await expect(serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' })).rejects.toThrowError(
        expect.objectContaining({ name: 'InvalidConfigurationError', message: expect.stringContaining('configured') })
      );
    });
  });

  describe('the other writes of the session', () => {
    const audience = 'https://api.example.com';
    const now = () => Math.floor(Date.now() / 1000);
    const storedSession = (overrides: Partial<StateData> = {}): StateData => ({
      ...sessionWith({ refreshToken: '<refresh_token>' }),
      tokenSets: [{ audience, accessToken: '<access_token_cached>', scope: 'read:data', expiresAt: now() - 10 }],
      ...overrides,
    });
    const refreshResponse = (idToken?: string) =>
      new TokenResponse(
        '<access_token_refreshed>',
        now() + 3600,
        idToken,
        undefined,
        'read:data',
        idToken
          ? ({ iss: `https://${domain}/`, sub: 'user_123', sid: '<sid>' } as unknown as NonNullable<TokenResponse['claims']>)
          : undefined
      );

    test('a refresh drops the ID token a session was saved with before the option was turned on', async () => {
      const legacyIdToken = await generateToken(domain, 'user_123', clientId);
      vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(
        refreshResponse(await generateToken(domain, 'user_123', clientId))
      );
      const stateStore = createStateStore(storedSession({ idToken: legacyIdToken }));

      await createServerClient(stateStore, false).getAccessToken({ audience, scope: 'read:data' });

      expect(stateStore.set).toHaveBeenCalledOnce();
      expect(stateStore.set.mock.calls[0]![1].idToken).toBeUndefined();
    });

    test('mfa.verify does not store the ID token', async () => {
      vi.spyOn(MfaClient.prototype, 'verify').mockResolvedValue(
        new TokenResponse(
          '<access_token>',
          now() + 3600,
          await generateToken(domain, 'user_123', clientId),
          '<refresh_token>',
          'openid',
          { iss: `https://${domain}/`, sub: 'user_123', sid: '<sid>' } as unknown as NonNullable<TokenResponse['claims']>
        )
      );
      const stateStore = createStateStore();

      await createServerClient(stateStore, false).mfa.verify({
        mfaToken: '<mfa_token>',
        otp: '123456',
        origin: 'login',
      } as Parameters<ServerClient['mfa']['verify']>[0]);

      expect(stateStore.set).toHaveBeenCalledOnce();
      expect(stateStore.set.mock.calls[0]![1].idToken).toBeUndefined();
    });

    test('an encrypted store holds no idToken key', async () => {
      const encrypted = new DefaultStateStore({ secret: '<secret>' });
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret: '<client_secret>',
        authorizationParams: { redirect_uri: '/callback' },
        transactionStore: {
          get: vi.fn().mockResolvedValue({ codeVerifier: '<code_verifier>' }),
          set: vi.fn(),
          delete: vi.fn(),
        },
        stateStore: encrypted,
        persistIdToken: false,
      });

      await login(serverClient);

      const stored = await encrypted.get('__a0_session');
      expect(stored).toBeDefined();
      expect(Object.keys(stored!)).not.toContain('idToken');
      expect(stored!.refreshToken).toBe('<refresh_token>');
    });

    describe('a refresh whose beforeSessionSaved hook is still running', () => {
      // Another request (another tab) writes the session while the hook runs. Without an ID token to compare, the
      // guard tells a login by the session's `internal` identity.
      const loginDuringRefresh = async (written: StateData | undefined) => {
        vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
        const stateStore = createStateStore(storedSession());
        const serverClient = createServerClient(stateStore, false);

        const tokenSet = await serverClient.getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved: async (stateData) => {
            await stateStore.set('__a0_session', written as StateData);
            return stateData;
          },
        });

        return { tokenSet, stateStore, written };
      };

      test.each([
        ['a login of the same user without a refresh token (a new session start)', { internal: { sid: '<sid>', createdAt: now() + 10 } }],
        ['a login that started another Auth0 session', { internal: { sid: '<sid_new>', createdAt: now() } }],
      ])('%s: the state the hook returned is not saved', async (_, change) => {
        const written = storedSession(change as Partial<StateData>);

        const { tokenSet, stateStore } = await loginDuringRefresh(written);

        expect(tokenSet.accessToken).toBe('<access_token_refreshed>');
        expect(stateStore.set).toHaveBeenCalledOnce();
        expect(await stateStore.get()).toBe(written);
      });

      test('a logout: the state the hook returned is not saved', async () => {
        const { stateStore } = await loginDuringRefresh(undefined);

        expect(stateStore.set).toHaveBeenCalledOnce();
        expect(await stateStore.get()).toBeUndefined();
      });

      test('an unchanged session is saved as the hook returned it', async () => {
        vi.spyOn(AuthClient.prototype, 'getTokenByRefreshToken').mockResolvedValue(refreshResponse());
        const stateStore = createStateStore(storedSession());

        await createServerClient(stateStore, false).getAccessToken({ audience, scope: 'read:data' }, {}, undefined, {
          beforeSessionSaved: async (stateData) => ({ ...stateData, user: { ...stateData.user!, department: 'support' } }),
        });

        expect((await stateStore.get())!.user!.department).toBe('support');
      });
    });
  });
});
