/**
 * The `persistIdToken` option: whether the raw ID token is kept in the session.
 *
 * It defaults to `true`. With `false`, the ID token is never written to the state store, and what needs an ID token
 * that is not there throws.
 */

import { afterEach, describe, expect, test, vi } from 'vitest';
import { AuthClient, TokenResponse } from '@auth0/auth0-auth-js';
import { ServerClient } from './server-client.js';
import { InvalidConfigurationError } from './errors.js';
import { generateToken } from './test-utils/tokens.js';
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
    });

    test("still accepts the 'id_token_hint' hint when persistIdToken is true", async () => {
      const buildLogoutUrlSpy = vi
        .spyOn(AuthClient.prototype, 'buildLogoutUrl')
        .mockResolvedValue(new URL(`https://${domain}/logout`));
      const serverClient = createServerClient(createStateStore(sessionWith()), true);

      await serverClient.logout({ returnTo: '/after-logout', hint: 'id_token_hint' });

      expect(buildLogoutUrlSpy).toHaveBeenCalledTimes(1);
    });
  });
});
