import { describe, expect, test } from 'vitest';
import { TokenResponse } from '@auth0/auth0-auth-js';
import type { StateData, TokenSet } from '../types.js';
import { SessionExpiredError } from '../errors.js';
import {
  findTokenSetIndex,
  upsertTokenSet,
  updateStateData,
  updateStateDataForConnectionTokenSet,
  matchesConnectionTokenSet,
  extractSessionExpiry,
  isSessionExpiryReached,
  isSessionExpiryInPast,
  applySessionExpiryAtLogin,
  checkSessionExpiryAtLogin,
  SESSION_EXPIRY_LEEWAY,
  fingerprintRefreshToken,
  getRefreshTokenAudience,
} from './utils.js';

test('updateStateData - should add when state undefined', () => {
  const response = {
    idToken: '<id_token>',
    accessToken: '<access_token>',
    refreshToken: '<refresh_token>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', undefined, response);

  expect(updatedState.idToken).toBe('<id_token>');
  expect(updatedState.refreshToken).toBe('<refresh_token>');
  expect(updatedState.user!.sub).toBe('<sub>');

  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.audience).toBe('<audience>');
  expect(updatedState.tokenSets[0]!.scope).toBe('<scope>');
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token>');
});

test('updateStateData - should add when state undefined - and correctly set expiresAt', () => {
  const expiresAt = Date.now() / 1000 + 500;
  const expiresAtDate = new Date(expiresAt * 1000);

  const response = {
    idToken: '<id_token>',
    accessToken: '<access_token>',
    refreshToken: '<refresh_token>',
    expiresAt: expiresAt,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', undefined, response);

   const updatedExpiresAt = updatedState.tokenSets[0]!.expiresAt;
  const updatedExpiresAtDate = new Date(updatedExpiresAt * 1000);

  expect(updatedExpiresAtDate.toISOString()).toBe(expiresAtDate.toISOString());
});

test('updateStateData - should add when tokenSets are empty', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    accessToken: '<access_token>',
    expiresAt: Date.now() / 1000 + 500,
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);
  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.audience).toBe('<audience>');
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token>');
});

test('updateStateData - should update when tokenSets does contain a token for same audience and scope - without refresh token', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  expect(updatedState.idToken).toBe('<id_token_2>');
  expect(updatedState.refreshToken).toBe('<refresh_token>');
  expect(updatedState.user!.sub).toBe('<sub>');

  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.audience).toBe('<audience>');
  expect(updatedState.tokenSets[0]!.scope).toBe('<scope>');
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token_2>');
});

test('updateStateData - should update when tokenSets does contain a token for same audience and scope - and correctly set expiresAt', () => {
  const expiresAt = Date.now() / 1000 + 3600;
  const expiresAtDate = new Date(expiresAt * 1000);

  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() / 1000 + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    expiresAt: expiresAt,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  const updatedExpiresAt = updatedState.tokenSets[0]!.expiresAt;
  const updatedExpiresAtDate = new Date(updatedExpiresAt * 1000);

  expect(updatedExpiresAtDate.toISOString()).toBe(expiresAtDate.toISOString());
});

test('updateStateData - should update when tokenSets does contain a token for same audience and scope - with refresh token', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
      {
        accessToken: '<access_token>',
        scope: '<scope_2>',
        audience: '<audience_2>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    refreshToken: '<refresh_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  expect(updatedState.idToken).toBe('<id_token_2>');
  expect(updatedState.refreshToken).toBe('<refresh_token_2>');
  expect(updatedState.user!.sub).toBe('<sub>');

  expect(updatedState.tokenSets.length).toBe(2);

  const updatedTokenSet = updatedState.tokenSets.find(
    (tokenSet) => tokenSet.audience === '<audience>' && tokenSet.scope === '<scope>'
  );
  expect(updatedTokenSet!.audience).toBe('<audience>');
  expect(updatedTokenSet!.scope).toBe('<scope>');
  expect(updatedTokenSet!.accessToken).toBe('<access_token_2>');
});

test('updateStateData - should preserve existing idToken when response does not include one', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  expect(updatedState.idToken).toBe('<id_token>');
  expect(updatedState.refreshToken).toBe('<refresh_token>');
  expect(updatedState.user!.sub).toBe('<sub>');

  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.audience).toBe('<audience>');
  expect(updatedState.tokenSets[0]!.scope).toBe('<scope>');
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token_2>');
});

test('updateStateData - should wipe state and create fresh session when sub does not match', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_new>',
    accessToken: '<access_token_new>',
    refreshToken: '<refresh_token_new>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<different_sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  // Should be a fresh session for the new user, not merged with the old one
  expect(updatedState.user!.sub).toBe('<different_sub>');
  expect(updatedState.idToken).toBe('<id_token_new>');
  expect(updatedState.refreshToken).toBe('<refresh_token_new>');
  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token_new>');
});

test('updateStateData - should wipe state and create fresh session when iss does not match', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_new>',
    accessToken: '<access_token_new>',
    refreshToken: '<refresh_token_new>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<different_iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  // Should be a fresh session for the new issuer, not merged with the old one
  expect(updatedState.user!.sub).toBe('<sub>');
  expect(updatedState.user!.iss).toBe('<different_iss>');
  expect(updatedState.idToken).toBe('<id_token_new>');
  expect(updatedState.refreshToken).toBe('<refresh_token_new>');
  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token_new>');
});

test('updateStateData - should merge state when iss and sub both match', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    refreshToken: '<refresh_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response);

  // Same user, should merge (update token set in place)
  expect(updatedState.user!.sub).toBe('<sub>');
  expect(updatedState.tokenSets.length).toBe(1);
  expect(updatedState.tokenSets[0]!.accessToken).toBe('<access_token_2>');
});

const sessionOf = (user: StateData['user'], overrides: Partial<StateData> = {}): StateData => ({
  idToken: '<id_token>',
  refreshToken: '<refresh_token>',
  tokenSets: [{ accessToken: '<access_token>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() + 500 }],
  user,
  internal: { sid: '<sid>', createdAt: Date.now() },
  ...overrides,
});

const refreshResponseWith = (claims: Record<string, unknown> | undefined) =>
  ({
    idToken: claims ? '<id_token_2>' : undefined,
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: claims && { iss: '<iss>', aud: '<audience>', sub: '<sub>', ...claims },
  }) as TokenResponse;

test('updateStateData - should update the user from the claims of the response on a refresh', () => {
  const initialState = sessionOf({
    sub: '<sub>',
    iss: '<iss>',
    name: 'Old Name',
    nickname: 'old',
    email: 'old@example.com',
    picture: '<old_picture>',
    org_id: '<old_org>',
    locale: 'en',
    iat: 1,
    exp: 2,
  });

  const response = refreshResponseWith({
    name: 'New Name',
    nickname: 'new',
    email: 'new@example.com',
    iat: 20,
    exp: 30,
  });

  const updatedState = updateStateData('<audience>', initialState, response, { syncUser: true });

  // The user follows the new ID token: changed claims are updated, and claims the new token does not carry (`picture`,
  // `org_id`, `locale`) keep their stored values, because a claim can be missing only because its scope was not asked for.
  expect(updatedState.idToken).toBe('<id_token_2>');
  expect(updatedState.user).toStrictEqual({
    iss: '<iss>',
    aud: '<audience>',
    sub: '<sub>',
    name: 'New Name',
    nickname: 'new',
    email: 'new@example.com',
    picture: '<old_picture>',
    org_id: '<old_org>',
    locale: 'en',
    iat: 20,
    exp: 30,
  });
});

// The claims about the login that started the session, each with a value from the login and another one for a refresh.
const LOGIN_CLAIMS_UNDER_TEST: Record<string, { login: unknown; refreshed: unknown }> = {
  sid: { login: '<sid_at_login>', refreshed: '<sid_at_refresh>' },
  auth_time: { login: 1_700_000_000, refreshed: 1_900_000_000 },
  amr: { login: ['pwd', 'mfa'], refreshed: ['pwd'] },
  acr: { login: 'http://schemas.openid.net/pape/policies/2007/06/multi-factor', refreshed: '<acr_at_refresh>' },
  nonce: { login: '<nonce_at_login>', refreshed: '<nonce_at_refresh>' },
  session_expiry: { login: 1_800_000_000, refreshed: 1_900_000_000 },
  act: { login: { sub: 'agent_at_login' }, refreshed: { sub: 'agent_at_refresh' } },
};
const LOGIN_CLAIM_NAMES = Object.keys(LOGIN_CLAIMS_UNDER_TEST);

test.each(LOGIN_CLAIM_NAMES)(
  'updateStateData - should keep the %s of the login on a refresh when the new ID token omits it',
  (claim) => {
    const { login } = LOGIN_CLAIMS_UNDER_TEST[claim]!;
    const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name', [claim]: login });

    // Auth0 does not repeat for example `amr`, `acr` and `nonce` in the ID token of a refresh.
    const updatedState = updateStateData('<audience>', initialState, refreshResponseWith({ name: 'New Name' }), {
      syncUser: true,
    });

    expect(updatedState.user).toStrictEqual({
      iss: '<iss>',
      aud: '<audience>',
      sub: '<sub>',
      name: 'New Name',
      [claim]: login,
    });
  }
);

test.each(LOGIN_CLAIM_NAMES)(
  'updateStateData - should keep the %s of the login on a refresh when the new ID token has another value',
  (claim) => {
    const { login, refreshed } = LOGIN_CLAIMS_UNDER_TEST[claim]!;
    const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name', [claim]: login });

    const updatedState = updateStateData(
      '<audience>',
      initialState,
      refreshResponseWith({ name: 'New Name', [claim]: refreshed }),
      { syncUser: true }
    );

    expect(updatedState.user).toStrictEqual({
      iss: '<iss>',
      aud: '<audience>',
      sub: '<sub>',
      name: 'New Name',
      [claim]: login,
    });
  }
);

test.each(LOGIN_CLAIM_NAMES)(
  'updateStateData - should not add the %s on a refresh when the session user does not have it',
  (claim) => {
    const { refreshed } = LOGIN_CLAIMS_UNDER_TEST[claim]!;
    const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name' });

    const updatedState = updateStateData(
      '<audience>',
      initialState,
      refreshResponseWith({ name: 'New Name', [claim]: refreshed }),
      { syncUser: true }
    );

    expect(updatedState.user).toStrictEqual({ iss: '<iss>', aud: '<audience>', sub: '<sub>', name: 'New Name' });
  }
);

test('updateStateData - should not let a refreshed ID token change the ceiling or the internal data of the session', () => {
  const initialState = sessionOf(
    { sub: '<sub>', iss: '<iss>', session_expiry: 1_800_000_000 },
    { sessionExpiresAt: 1_800_000_000, internal: { sid: '<sid>', createdAt: 1_700_000_000 } }
  );

  // A refreshed ID token with other values, for example one where a Post-Login Action set another `session_expiry`.
  const response = refreshResponseWith({ session_expiry: 1_900_000_000, sid: '<sid_2>' });

  const updatedState = updateStateData('<audience>', initialState, response, { syncUser: true });

  expect(updatedState.user!.session_expiry).toBe(1_800_000_000);
  // The ceiling and the internal data belong to the login, so a new ID token never changes them.
  expect(updatedState.sessionExpiresAt).toBe(1_800_000_000);
  expect(updatedState.internal).toStrictEqual({ sid: '<sid>', createdAt: 1_700_000_000 });
});

test('updateStateData - should not create a user on a refresh when the session has none', () => {
  const initialState = sessionOf(undefined);

  const updatedState = updateStateData('<audience>', initialState, refreshResponseWith({ name: 'New Name' }), {
    syncUser: true,
  });

  // A refresh must not turn a session without a user into one with a user.
  expect(updatedState.user).toBeUndefined();
  expect(updatedState.idToken).toBe('<id_token_2>');
});

test('updateStateData - should keep the user on a refresh when the response has no claims', () => {
  const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name' });

  // A refresh without the `openid` scope returns no ID token, so there are no claims.
  const updatedState = updateStateData('<audience>', initialState, refreshResponseWith(undefined), {
    syncUser: true,
  });

  expect(updatedState.idToken).toBe('<id_token>');
  expect(updatedState.user).toStrictEqual({ sub: '<sub>', iss: '<iss>', name: 'Old Name' });
});

test('updateStateData - should start a fresh session with the new user when a refresh returns another user', () => {
  const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name', amr: ['mfa'] });

  // For example a Post-Login Action that switches the primary user during the refresh.
  const response = refreshResponseWith({ sub: '<other_sub>', name: 'Other Name', sid: '<sid_2>' });

  const updatedState = updateStateData('<audience>', initialState, response, { syncUser: true });

  // Nothing about the previous user, such as its `amr`, is carried over to the new one.
  expect(updatedState.user).toStrictEqual({
    iss: '<iss>',
    aud: '<audience>',
    sub: '<other_sub>',
    name: 'Other Name',
    sid: '<sid_2>',
  });
  expect(updatedState.internal.sid).toBe('<sid_2>');
});

test('updateStateData - should not change the user of an existing session when it is not a refresh', () => {
  const initialState = sessionOf({ sub: '<sub>', iss: '<iss>', name: 'Old Name' });

  // This pins the current behaviour of the flows that build on an existing session of the same user, such as logging
  // in again without logging out. Changing those flows is out of scope for the refresh fix. Update this test together
  // with them.
  const updatedState = updateStateData('<audience>', initialState, refreshResponseWith({ name: 'New Name' }));

  expect(updatedState.idToken).toBe('<id_token_2>');
  expect(updatedState.user).toStrictEqual({ sub: '<sub>', iss: '<iss>', name: 'Old Name' });
});

test('updateStateDataForConnectionTokenSet - should add when connectionTokenSets are empty', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    accessToken: '<access_token_for_connection>',
    expiresAt: Date.now() / 1000 + 500,
  } as TokenResponse;

  const updatedState = updateStateDataForConnectionTokenSet({ connection: '<connection>' }, initialState, response);
  expect(updatedState.connectionTokenSets.length).toBe(1);
  expect(updatedState.connectionTokenSets[0]!.connection).toBe('<connection>');
  expect(updatedState.connectionTokenSets[0]!.accessToken).toBe('<access_token_for_connection>');
});

test('updateStateDataForConnectionTokenSet - should add when connectionTokenSets are undefined', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: undefined,
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  const response = {
    accessToken: '<access_token_for_connection>',
    expiresAt: Date.now() / 1000 + 500,
  } as TokenResponse;

  const updatedState = updateStateDataForConnectionTokenSet({ connection: '<connection>' }, initialState, response);
  expect(updatedState.connectionTokenSets.length).toBe(1);
  expect(updatedState.connectionTokenSets[0]!.connection).toBe('<connection>');
  expect(updatedState.connectionTokenSets[0]!.accessToken).toBe('<access_token_for_connection>');
});

test('updateStateDataForConnectionTokenSet - should add when connectionTokenSets does not contain a token for same connection', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection_2>',
        accessToken: '<access_token_for_connection_2>',
        expiresAt: Date.now() + 500,
        scope: '<scope>',
      },
    ],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    accessToken: '<access_token_for_connection>',
    expiresAt: Date.now() / 1000 + 500,
  } as TokenResponse;

  const updatedState = updateStateDataForConnectionTokenSet({ connection: '<connection>' }, initialState, response);
  expect(updatedState.connectionTokenSets.length).toBe(2);

  const insertedConnectionTokenSet = updatedState.connectionTokenSets.find(
    (tokenSet) => tokenSet.connection === '<connection>'
  );
  expect(insertedConnectionTokenSet!.connection).toBe('<connection>');
  expect(insertedConnectionTokenSet!.accessToken).toBe('<access_token_for_connection>');
});

test('updateStateDataForConnectionTokenSet - should update when connectionTokenSets does contain a token for same connection', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        accessToken: '<access_token_for_connection>',
        expiresAt: Date.now() + 500,
        scope: '<scope>',
      },
      {
        connection: '<another_connection>',
        accessToken: '<another_access_token_for_connection>',
        expiresAt: Date.now() + 500,
        scope: '<scope>',
      },
    ],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  const response = {
    accessToken: '<access_token_for_connection_2>',
    expiresAt: Date.now() / 1000 + 500,
  } as TokenResponse;

  const updatedState = updateStateDataForConnectionTokenSet({ connection: '<connection>' }, initialState, response);
  expect(updatedState.connectionTokenSets.length).toBe(2);
  const updatedConnectionTokenSet = updatedState.connectionTokenSets.find(
    (tokenSet) => tokenSet.connection === '<connection>'
  );

  expect(updatedConnectionTokenSet!.connection).toBe('<connection>');
  expect(updatedConnectionTokenSet!.accessToken).toBe('<access_token_for_connection_2>');
});

test('updateStateDataForConnectionTokenSet - should update when connectionTokenSets does contain a token for same connection and login_hint', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    connectionTokenSets: [
      {
        connection: '<connection>',
        loginHint: '<login_hint>',
        accessToken: '<access_token_for_connection>',
        expiresAt: Date.now() + 500,
        scope: '<scope>',
      },
      {
        connection: '<connection>',
        loginHint: '<another_login_hint>',
        accessToken: '<another_access_token_for_connection>',
        expiresAt: Date.now() + 500,
        scope: '<scope>',
      },
    ],
    user: { sub: '<sub>' },
    internal: { sid: '<sid>', createdAt: Date.now() },
  };
  const response = {
    accessToken: '<access_token_for_connection_2>',
    expiresAt: Date.now() / 1000 + 500,
  } as TokenResponse;

  const updatedState = updateStateDataForConnectionTokenSet(
    { connection: '<connection>', loginHint: '<login_hint>' },
    initialState,
    response
  );
  expect(updatedState.connectionTokenSets.length).toBe(2);
  const updatedConnectionTokenSet = updatedState.connectionTokenSets.find(
    (tokenSet) => tokenSet.connection === '<connection>' && tokenSet.loginHint === '<login_hint>'
  );

  expect(updatedConnectionTokenSet!.connection).toBe('<connection>');
  expect(updatedConnectionTokenSet!.accessToken).toBe('<access_token_for_connection_2>');
});

test('matchesConnectionTokenSet - an empty loginHint is treated as no hint', () => {
  const unhinted = { connection: '<connection>', accessToken: '<access_token>', expiresAt: 0, scope: '<scope>' };
  const hinted = { ...unhinted, loginHint: '<login_hint>' };

  expect(matchesConnectionTokenSet(unhinted, { connection: '<connection>', loginHint: '' })).toBe(true);
  expect(matchesConnectionTokenSet(hinted, { connection: '<connection>', loginHint: '' })).toBe(false);
});

test('updateStateData - should persist domain for new sessions', () => {
  const response = {
    idToken: '<id_token>',
    accessToken: '<access_token>',
    refreshToken: '<refresh_token>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const updatedState = updateStateData('<audience>', undefined, response, {
    domain: 'auth0.local',
  });

  expect(updatedState.domain).toBe('auth0.local');
});

test('updateStateData - should retain or override domain for existing sessions', () => {
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [
      {
        accessToken: '<access_token>',
        scope: '<scope>',
        audience: '<audience>',
        expiresAt: Date.now() + 500,
      },
    ],
    connectionTokenSets: [],
    user: { sub: '<sub>' },
    domain: 'auth0.local',
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as TokenResponse;

  const retained = updateStateData('<audience>', initialState, response);
  expect(retained.domain).toBe('auth0.local');

  const overridden = updateStateData('<audience>', initialState, response, {
    domain: 'auth0.override',
  });
  expect(overridden.domain).toBe('auth0.override');
});

test('extractSessionExpiry - returns the value for a positive integer', () => {
  expect(extractSessionExpiry({ session_expiry: 1748566800 } as never)).toBe(1748566800);
});

test('extractSessionExpiry - returns undefined when the claim is absent', () => {
  expect(extractSessionExpiry({ sub: '<sub>' } as never)).toBeUndefined();
  expect(extractSessionExpiry(undefined)).toBeUndefined();
});

test('extractSessionExpiry - returns undefined for invalid shapes (fail-open)', () => {
  expect(extractSessionExpiry({ session_expiry: '1748566800' } as never)).toBeUndefined(); // string
  expect(extractSessionExpiry({ session_expiry: 1748566800.5 } as never)).toBeUndefined(); // float
  expect(extractSessionExpiry({ session_expiry: 0 } as never)).toBeUndefined(); // zero
  expect(extractSessionExpiry({ session_expiry: -5 } as never)).toBeUndefined(); // negative
  expect(extractSessionExpiry({ session_expiry: Number.NaN } as never)).toBeUndefined(); // NaN
});

test('extractSessionExpiry - rejects a millisecond-scale value (would otherwise be a far-future seconds ceiling that never triggers)', () => {
  const millisecondsLikeValue = 1748566800000;
  expect(extractSessionExpiry({ session_expiry: millisecondsLikeValue } as never)).toBeUndefined();
});

test('extractSessionExpiry - accepts a plausible far-future seconds value just below the bound', () => {
  const farFutureSeconds = 9_999_999_999; // < 1e10 (10,000,000,000), year ~2286
  expect(extractSessionExpiry({ session_expiry: farFutureSeconds } as never)).toBe(farFutureSeconds);
});

test('extractSessionExpiry - rejects exactly the bound (10,000,000,000) and above', () => {
  expect(extractSessionExpiry({ session_expiry: 10_000_000_000 } as never)).toBeUndefined();
});

test('isSessionExpiryReached - undefined ceiling means no ceiling (never reached)', () => {
  expect(isSessionExpiryReached(undefined)).toBe(false);
});

test('isSessionExpiryReached - false when now is well before the ceiling', () => {
  const now = 1_000_000;
  expect(isSessionExpiryReached(now + 3600, now)).toBe(false);
});

test('isSessionExpiryReached - true when now is past the ceiling', () => {
  const now = 1_000_000;
  expect(isSessionExpiryReached(now - 1, now)).toBe(true);
});

test('isSessionExpiryReached - true within the negative leeway window (expires early for clock skew)', () => {
  const now = 1_000_000;
  // ceiling is 10s in the future, but leeway is 30s, so it is already considered reached
  expect(isSessionExpiryReached(now + 10, now)).toBe(true);
});

test('isSessionExpiryReached - true exactly at ceiling minus leeway (boundary inclusive)', () => {
  const now = 1_000_000;
  expect(isSessionExpiryReached(now + SESSION_EXPIRY_LEEWAY, now)).toBe(true);
});

test('isSessionExpiryReached - false just before the leeway boundary', () => {
  const now = 1_000_000;
  expect(isSessionExpiryReached(now + SESSION_EXPIRY_LEEWAY + 1, now)).toBe(false);
});

// --- updateStateData: the ceiling is preserve-only here; stamping/lockout live at login sites ---

test('updateStateData - does NOT stamp sessionExpiresAt on a fresh login (stamping happens at the login site)', () => {
  const iat = Math.floor(Date.now() / 1000);
  const response = {
    idToken: '<id_token>',
    accessToken: '<access_token>',
    refreshToken: '<refresh_token>',
    expiresAt: iat + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat, exp: iat + 500, session_expiry: iat + 3600 },
  } as unknown as TokenResponse;

  const updatedState = updateStateData('<audience>', undefined, response);

  // updateStateData no longer derives the ceiling; applySessionExpiryAtLogin does.
  expect(updatedState.sessionExpiresAt).toBeUndefined();
});

test('updateStateData - preserves stored sessionExpiresAt across a refresh that lacks the claim', () => {
  const stored = Math.floor(Date.now() / 1000) + 3600;
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ accessToken: '<access_token>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() + 500 }],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    sessionExpiresAt: stored,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500 },
  } as unknown as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response, { syncUser: true });

  expect(updatedState.sessionExpiresAt).toBe(stored);
});

test('updateStateData - preserves stored sessionExpiresAt across a refresh EVEN WHEN the response carries a session_expiry (write-once; never re-derived on refresh)', () => {
  const stored = 1_700_000_000;
  const laterCeiling = 1_900_000_000; // an Action could stamp this on a refresh grant — must be ignored
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ accessToken: '<access_token>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() + 500 }],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    sessionExpiresAt: stored,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: 1_000, exp: Date.now() + 500, session_expiry: laterCeiling },
  } as unknown as TokenResponse;

  const updatedState = updateStateData('<audience>', initialState, response, { syncUser: true });

  // The refresh response's session_expiry must NOT push the ceiling out.
  expect(updatedState.sessionExpiresAt).toBe(stored);
});

// --- isSessionExpiryInPast: the login-site lockout predicate ---

test('isSessionExpiryInPast - undefined ceiling is never in the past', () => {
  expect(isSessionExpiryInPast(undefined)).toBe(false);
  expect(isSessionExpiryInPast(undefined, 1000)).toBe(false);
});

test('isSessionExpiryInPast - ceiling at or before iat is in the past (born expired)', () => {
  const iat = 1_000_000;
  expect(isSessionExpiryInPast(iat, iat)).toBe(true);
  expect(isSessionExpiryInPast(iat - 1, iat)).toBe(true);
});

test('isSessionExpiryInPast - ceiling within the leeway window of iat counts as past', () => {
  const iat = 1_000_000;
  expect(isSessionExpiryInPast(iat + SESSION_EXPIRY_LEEWAY, iat)).toBe(true);
  expect(isSessionExpiryInPast(iat + SESSION_EXPIRY_LEEWAY + 1, iat)).toBe(false);
});

test('isSessionExpiryInPast - falls back to now when iat is in milliseconds (a bad iat cannot manufacture a lockout)', () => {
  const now = Math.floor(Date.now() / 1000);
  // ms iat would, if trusted, make any seconds ceiling look "in the past"; it must fall back to now.
  expect(isSessionExpiryInPast(now + 3600, Date.now())).toBe(false);
});

// --- checkSessionExpiryAtLogin: extract + lockout, shared with the Enterprise Connect login ---

test('checkSessionExpiryAtLogin - returns the ceiling, or undefined when the claim is absent', () => {
  const iat = Math.floor(Date.now() / 1000);

  expect(checkSessionExpiryAtLogin({ sub: '<sub>', iat, session_expiry: iat + 3600 } as never)).toBe(iat + 3600);
  expect(checkSessionExpiryAtLogin({ sub: '<sub>', iat } as never)).toBeUndefined();
  expect(checkSessionExpiryAtLogin(undefined)).toBeUndefined();
});

test('checkSessionExpiryAtLogin - throws SessionExpiredError when session_expiry is at or before iat', () => {
  const iat = Math.floor(Date.now() / 1000);

  expect(() => checkSessionExpiryAtLogin({ sub: '<sub>', iat, session_expiry: iat } as never)).toThrow(
    SessionExpiredError
  );
});

// --- applySessionExpiryAtLogin: extract + lockout + stamp, used by the login sites ---

const loginState = (sub = '<sub>'): StateData => ({
  idToken: '<id_token>',
  refreshToken: '<refresh_token>',
  tokenSets: [{ accessToken: '<access_token>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() + 500 }],
  connectionTokenSets: [],
  user: { sub, iss: '<iss>' },
  internal: { sid: '<sid>', createdAt: Date.now() },
});

test('applySessionExpiryAtLogin - stamps sessionExpiresAt from the claim', () => {
  const iat = Math.floor(Date.now() / 1000);
  const stamped = applySessionExpiryAtLogin(loginState(), {
    iss: '<iss>',
    aud: '<audience>',
    sub: '<sub>',
    iat,
    exp: iat + 500,
    session_expiry: iat + 3600,
  } as never);

  expect(stamped.sessionExpiresAt).toBe(iat + 3600);
});

test('applySessionExpiryAtLogin - leaves sessionExpiresAt undefined when the claim is absent (non-breaking)', () => {
  const iat = Math.floor(Date.now() / 1000);
  const stamped = applySessionExpiryAtLogin(loginState(), {
    iss: '<iss>',
    aud: '<audience>',
    sub: '<sub>',
    iat,
    exp: iat + 500,
  } as never);

  expect(stamped.sessionExpiresAt).toBeUndefined();
});

test('applySessionExpiryAtLogin - throws SessionExpiredError when session_expiry is at or before iat', () => {
  const iat = Math.floor(Date.now() / 1000);
  expect(() =>
    applySessionExpiryAtLogin(loginState(), {
      iss: '<iss>',
      aud: '<audience>',
      sub: '<sub>',
      iat,
      exp: iat + 500,
      session_expiry: iat,
    } as never)
  ).toThrow(SessionExpiredError);
});

test('applySessionExpiryAtLogin - throws falling back to now when iat is absent', () => {
  const now = Math.floor(Date.now() / 1000);
  expect(() =>
    applySessionExpiryAtLogin(loginState(), {
      iss: '<iss>',
      aud: '<audience>',
      sub: '<sub>',
      exp: now + 500,
      session_expiry: now - 10,
    } as never)
  ).toThrow(SessionExpiredError);
});

test('applySessionExpiryAtLogin - re-login UPDATES a preserved ceiling (login site overwrites)', () => {
  const stored = 1_700_000_000;
  const next = 1_900_000_000;
  // simulate the login-site composition: updateStateData (preserves stored) then stamp from new claim
  const preserved = { ...loginState(), sessionExpiresAt: stored };
  const restamped = applySessionExpiryAtLogin(preserved, {
    iss: '<iss>',
    aud: '<audience>',
    sub: '<sub>',
    iat: 1_000,
    exp: Date.now() + 500,
    session_expiry: next,
  } as never);

  expect(restamped.sessionExpiresAt).toBe(next);
});

test('applySessionExpiryAtLogin - re-login through a no-ceiling connection CLEARS a preserved ceiling', () => {
  const stored = 1_900_000_000;
  const preserved = { ...loginState(), sessionExpiresAt: stored };
  const restamped = applySessionExpiryAtLogin(preserved, {
    iss: '<iss>',
    aud: '<audience>',
    sub: '<sub>',
    iat: 1_000,
    exp: Date.now() + 500,
    // no session_expiry — the new login asserts no ceiling
  } as never);

  expect(restamped.sessionExpiresAt).toBeUndefined();
});

test('updateStateData + applySessionExpiryAtLogin - different-user re-login yields a fresh ceiling, not the stale one', () => {
  const stale = 1_000_000;
  const fresh = 1_900_000_000;
  const initialState: StateData = {
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [{ accessToken: '<access_token>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() + 500 }],
    connectionTokenSets: [],
    user: { sub: '<sub>', iss: '<iss>' },
    sessionExpiresAt: stale,
    internal: { sid: '<sid>', createdAt: Date.now() },
  };

  const response = {
    idToken: '<id_token_new>',
    accessToken: '<access_token_new>',
    refreshToken: '<refresh_token_new>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<different_sub>', iat: 1_000, exp: Date.now() + 500, session_expiry: fresh },
  } as unknown as TokenResponse;

  // login-site composition: updateStateData wipes on sub mismatch, then the claim is stamped
  const merged = updateStateData('<audience>', initialState, response);
  const updatedState = applySessionExpiryAtLogin(merged, response.claims);

  expect(updatedState.user!.sub).toBe('<different_sub>');
  expect(updatedState.sessionExpiresAt).toBe(fresh);
});

describe('updateStateData - the latest login goes first', () => {
  const claims = { iss: '<iss>', aud: '<client_id>', sub: '<sub>', iat: 1_000, exp: Date.now() + 500 };
  const tokenResponse = (accessToken: string, refreshToken?: string, scope = '<scope>') =>
    ({
      idToken: '<id_token>',
      accessToken,
      refreshToken,
      expiresAt: Date.now() / 1000 + 500,
      scope,
      claims,
    }) as unknown as TokenResponse;
  const tokenSet = (audience: string, accessToken: string, scope = '<scope>') => ({
    audience,
    accessToken,
    scope,
    expiresAt: Date.now() / 1000 + 500,
  });
  const session = (): StateData => ({
    user: { sub: '<sub>', iss: '<iss>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [tokenSet('api-a', '<a>'), tokenSet('api-b', '<b>')],
    internal: { sid: '<sid>', createdAt: 1 },
  });

  test('a login puts its token set first and keeps the others', () => {
    const state = updateStateData('api-c', session(), tokenResponse('<c>', '<rt_c>'), { login: true });

    expect(state.tokenSets.map((t) => t.audience)).toEqual(['api-c', 'api-a', 'api-b']);
    expect(state.refreshToken).toBe('<rt_c>');
    // A login is a new authentication, so the session start time is the login's, not the old one.
    expect(state.internal.createdAt).toBeGreaterThan(1);
    // The login returned a refresh token, so its audience is recorded with it.
    expect(state.internal).toMatchObject({
      refreshTokenAudience: 'api-c',
      refreshTokenFingerprint: fingerprintRefreshToken('<rt_c>'),
    });
  });

  test('a login replaces the token set with the same audience and scope, and moves it first', () => {
    const state = updateStateData('api-b', session(), tokenResponse('<b2>', '<rt_b>'), { login: true });

    expect(state.tokenSets.map((t) => [t.audience, t.accessToken])).toEqual([
      ['api-b', '<b2>'],
      ['api-a', '<a>'],
    ]);
  });

  test('a login replaces the token set of its audience that has another scope, and keeps the other audiences', () => {
    const state = updateStateData('api-b', session(), tokenResponse('<b2>', '<rt_b>', '<other_scope>'), {
      login: true,
    });

    expect(state.tokenSets.map((t) => [t.audience, t.scope])).toEqual([
      ['api-b', '<other_scope>'],
      ['api-a', '<scope>'],
    ]);
  });

  test('a login without a refresh token keeps the stored refresh token', () => {
    const state = updateStateData('api-c', session(), tokenResponse('<c>'), { login: true });

    expect(state.tokenSets[0]!.audience).toBe('api-c');
    expect(state.refreshToken).toBe('<refresh_token>');
  });

  test('a refresh updates its token set in place', () => {
    const state = updateStateData('api-b', session(), tokenResponse('<b2>', '<rotated_rt>'));

    expect(state.tokenSets.map((t) => [t.audience, t.accessToken])).toEqual([
      ['api-a', '<a>'],
      ['api-b', '<b2>'],
    ]);
    expect(state.refreshToken).toBe('<rotated_rt>');
  });

  test('a refresh for a new audience is appended, never put first', () => {
    const state = updateStateData('api-c', session(), tokenResponse('<c>', '<rotated_rt>'));

    expect(state.tokenSets.map((t) => t.audience)).toEqual(['api-a', 'api-b', 'api-c']);
  });

  test("another user's login starts a fresh session", () => {
    const response = {
      ...tokenResponse('<x>', '<rt_x>'),
      claims: { ...claims, sub: '<other_sub>' },
    } as unknown as TokenResponse;

    const state = updateStateData('api-x', session(), response, { login: true });

    expect(state.tokenSets.map((t) => t.audience)).toEqual(['api-x']);
    expect(state.internal.sid).not.toBe('<sid>');
  });
});

describe('requested scope', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const tokenSet = (overrides: Partial<TokenSet> = {}): TokenSet => ({
    audience: '<audience>',
    accessToken: '<access_token>',
    scope: 'openid read',
    expiresAt: now() + 3600,
    ...overrides,
  });
  const response = (overrides: Partial<TokenResponse> = {}) =>
    ({
      accessToken: '<new_access_token>',
      expiresAt: now() + 3600,
      scope: 'openid read',
      ...overrides,
    }) as TokenResponse;

  describe('findTokenSetIndex', () => {
    test('matches on the requested scope, not on the granted scope', () => {
      const tokenSets = [tokenSet({ scope: 'openid read', requestedScope: 'openid read offline_access' })];

      expect(findTokenSetIndex(tokenSets, '<audience>', 'offline_access openid')).toBe(0);
    });

    test('matches a token set saved without a requested scope on its granted scope', () => {
      expect(findTokenSetIndex([tokenSet()], '<audience>', 'read')).toBe(0);
      expect(findTokenSetIndex([tokenSet()], '<audience>', 'write')).toBe(-1);
    });

    test('matches any token set for the audience without a scope, and none for another audience', () => {
      expect(findTokenSetIndex([tokenSet()], '<audience>', undefined)).toBe(0);
      expect(findTokenSetIndex([tokenSet()], '<other_audience>', undefined)).toBe(-1);
    });

    test('prefers a token set that has not expired', () => {
      const tokenSets = [tokenSet({ accessToken: '<expired>', expiresAt: now() - 10 }), tokenSet({ scope: 'openid read write' })];

      expect(findTokenSetIndex(tokenSets, '<audience>', 'read')).toBe(1);
    });

    test('ranks a token set without a granted scope last', () => {
      const tokenSets = [tokenSet({ scope: undefined, requestedScope: 'read' }), tokenSet({ scope: 'openid read write' })];

      expect(findTokenSetIndex(tokenSets, '<audience>', 'read')).toBe(1);
    });

    test('prefers the fewest scopes in the key, then the token set stored first', () => {
      const wide = tokenSet({ scope: 'openid read write' });

      expect(findTokenSetIndex([wide, tokenSet()], '<audience>', 'read')).toBe(1);
      expect(findTokenSetIndex([tokenSet({ accessToken: '<first>' }), tokenSet()], '<audience>', 'read')).toBe(0);
    });
  });

  describe('upsertTokenSet', () => {
    test('stores the requested scope only when it differs from the granted scope', () => {
      const [narrowed] = upsertTokenSet([], '<audience>', response(), 'openid read offline_access');
      const [same] = upsertTokenSet([], '<audience>', response(), 'read openid');

      expect(narrowed!.requestedScope).toBe('openid read offline_access');
      expect(same).not.toHaveProperty('requestedScope');
    });

    test('replaces the token set found for the requested scope in place and keeps its key', () => {
      const tokenSets = [
        tokenSet({ audience: '<other_audience>' }),
        tokenSet({ expiresAt: now() - 10, requestedScope: 'openid read offline_access' }),
      ];

      const updated = upsertTokenSet(tokenSets, '<audience>', response(), 'openid read');

      expect(updated).toHaveLength(2);
      expect(updated[0]).toBe(tokenSets[0]);
      expect(updated[1]).toMatchObject({
        accessToken: '<new_access_token>',
        scope: 'openid read',
        requestedScope: 'openid read offline_access',
      });
    });

    test('keys a narrower token on the requested scope alone, so the key never claims a scope the token lost', () => {
      const tokenSets = [tokenSet({ scope: 'openid read write', expiresAt: now() - 10 })];

      const [updated] = upsertTokenSet(tokenSets, '<audience>', response({ scope: 'openid read' }), 'read');

      expect(updated).toMatchObject({ scope: 'openid read', requestedScope: 'read' });
      expect(findTokenSetIndex([updated!], '<audience>', 'write')).toBe(-1);
    });

    test('merges the keys of two asks that Auth0 answers with the same granted scope', () => {
      const tokenSets = [tokenSet({ requestedScope: 'openid read offline_access' })];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ scope: 'read openid' }), 'openid read write');

      expect(updated).toHaveLength(1);
      expect(updated[0]!.requestedScope).toBe('openid read offline_access write');
      expect(findTokenSetIndex(updated, '<audience>', 'openid read offline_access')).toBe(0);
      expect(findTokenSetIndex(updated, '<audience>', 'openid read write')).toBe(0);
    });

    test('does not merge two asks answered without a granted scope', () => {
      const first = upsertTokenSet([], '<audience>', response({ accessToken: '<token_a>', scope: undefined }), 'a');
      const both = upsertTokenSet(first, '<audience>', response({ accessToken: '<token_b>', scope: undefined }), 'b');

      expect(both.map(({ accessToken, requestedScope }) => [accessToken, requestedScope])).toEqual([
        ['<token_a>', 'a'],
        ['<token_b>', 'b'],
      ]);
    });

    test('without a requested scope, replaces the token set with the same granted scope and keeps its key', () => {
      const tokenSets = [tokenSet({ requestedScope: 'openid read offline_access' })];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ scope: 'read openid' }));

      expect(updated).toHaveLength(1);
      expect(updated[0]).toMatchObject({ accessToken: '<new_access_token>', requestedScope: 'openid read offline_access' });
    });

    test('without a requested scope or a granted scope, replaces the token set that records neither', () => {
      const tokenSets = [tokenSet({ scope: undefined })];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ scope: undefined }));

      expect(updated).toEqual([expect.objectContaining({ accessToken: '<new_access_token>' })]);
    });

    test('appends a token set for another audience', () => {
      const tokenSets = [tokenSet()];

      const updated = upsertTokenSet(tokenSets, '<other_audience>', response(), 'openid read');

      expect(updated).toHaveLength(2);
      expect(updated[1]!.audience).toBe('<other_audience>');
    });

    test('replaces the token set saved for exactly this ask, not a valid wider one that also covers it', () => {
      // E1 was saved for `a c` and has expired; E2 was saved for `a b c` and is still valid.
      const tokenSets = [
        tokenSet({ accessToken: '<e1>', scope: 'a c', expiresAt: now() - 10 }),
        tokenSet({ accessToken: '<e2>', scope: 'a b c' }),
      ];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ accessToken: '<new>', scope: 'a c' }), 'a c');

      expect(updated.map((t) => [t.accessToken, t.scope])).toEqual([
        ['<new>', 'a c'],
        ['<e2>', 'a b c'],
      ]);
      expect(findTokenSetIndex(updated, '<audience>', 'a b c')).toBe(1);
    });

    test('a refresh for the configured scope does not overwrite a valid token saved for a wider scope', () => {
      // As the session-transfer actor refresh saves: keyed on the configured scope, granted the configured scope.
      const tokenSets = [
        tokenSet({ accessToken: '<base>', scope: 'base', expiresAt: now() - 10 }),
        tokenSet({ accessToken: '<base_x>', scope: 'base x' }),
      ];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ accessToken: '<new>', scope: 'base' }), 'base');

      expect(updated.map((t) => t.accessToken)).toEqual(['<new>', '<base_x>']);
    });

    test('among token sets saved for exactly this ask, replaces the valid one', () => {
      const tokenSets = [
        tokenSet({ accessToken: '<expired>', scope: 'a c', expiresAt: now() - 10 }),
        tokenSet({ accessToken: '<valid>', scope: 'a c' }),
      ];

      const updated = upsertTokenSet(tokenSets, '<audience>', response({ accessToken: '<new>', scope: 'a c' }), 'a c');

      expect(updated.map((t) => t.accessToken)).toEqual(['<expired>', '<new>']);
    });

    test('without a granted scope in the response, a narrower ask does not keep the wider key', () => {
      // An issuer that does not report what it granted: the ask `a b c d`, then the ask `a`.
      const first = upsertTokenSet([], '<audience>', response({ accessToken: '<t1>', scope: undefined }), 'a b c d');
      const second = upsertTokenSet(first, '<audience>', response({ accessToken: '<t2>', scope: undefined }), 'a');

      expect(second.map(({ accessToken, requestedScope }) => [accessToken, requestedScope])).toEqual([['<t2>', 'a']]);
      expect(findTokenSetIndex(second, '<audience>', 'b')).toBe(-1);
    });
  });

  test('updateStateData - saves the requested scope with the token, for a new and an existing session', () => {
    const fresh = updateStateData('<audience>', undefined, response(), { requestedScope: 'openid read offline_access' });
    const existing = updateStateData('<audience>', fresh, response({ accessToken: '<newer_access_token>' }), {
      requestedScope: 'openid read offline_access',
    });

    expect(fresh.tokenSets).toEqual([expect.objectContaining({ requestedScope: 'openid read offline_access' })]);
    expect(existing.tokenSets).toEqual([
      expect.objectContaining({ accessToken: '<newer_access_token>', requestedScope: 'openid read offline_access' }),
    ]);
  });
});

describe('updateStateData - the audience of the refresh token', () => {
  const claims = { iss: '<iss>', aud: '<client_id>', sub: '<sub>', iat: 1_000, exp: Date.now() + 500 };
  const tokenResponse = (accessToken: string, refreshToken?: string) =>
    ({
      idToken: '<id_token>',
      accessToken,
      refreshToken,
      expiresAt: Date.now() / 1000 + 500,
      scope: '<scope>',
      claims,
    }) as unknown as TokenResponse;
  const session = (internal: Partial<StateData['internal']> = {}): StateData => ({
    user: { sub: '<sub>', iss: '<iss>' },
    idToken: '<id_token>',
    refreshToken: '<rt_a>',
    tokenSets: [{ audience: 'api-a', accessToken: '<a>', scope: '<scope>', expiresAt: Date.now() / 1000 + 500 }],
    internal: { sid: '<sid>', createdAt: 1, ...internal },
  });
  const known = (audience: string, refreshToken = '<rt_a>') => ({
    refreshTokenAudience: audience,
    refreshTokenFingerprint: fingerprintRefreshToken(refreshToken),
  });

  test('a first login with a refresh token records its audience', () => {
    const state = updateStateData('api-a', undefined, tokenResponse('<a>', '<rt_a>'), { login: true });

    expect(getRefreshTokenAudience(state)).toBe('api-a');
  });

  test('a first login without a refresh token records nothing', () => {
    const state = updateStateData('api-a', undefined, tokenResponse('<a>'), { login: true });

    expect(state.internal.refreshTokenAudience).toBeUndefined();
    expect(state.internal.refreshTokenFingerprint).toBeUndefined();
  });

  test('a login with a new refresh token replaces the recorded audience', () => {
    const state = updateStateData('api-b', session(known('api-a')), tokenResponse('<b>', '<rt_b>'), { login: true });

    expect(state.refreshToken).toBe('<rt_b>');
    expect(getRefreshTokenAudience(state)).toBe('api-b');
  });

  test('a login without a refresh token keeps the refresh token and its audience', () => {
    const state = updateStateData('api-b', session(known('api-a')), tokenResponse('<b>'), { login: true });

    expect(state.tokenSets[0]!.audience).toBe('api-b');
    expect(state.refreshToken).toBe('<rt_a>');
    expect(getRefreshTokenAudience(state)).toBe('api-a');
  });

  test('a refresh that rotates the token keeps the audience it was given, whatever it is stored under', () => {
    const state = updateStateData('api-c', session(known('api-a')), tokenResponse('<c>', '<rt_a2>'), {
      refreshTokenAudience: 'api-a',
    });

    expect(state.refreshToken).toBe('<rt_a2>');
    expect(getRefreshTokenAudience(state)).toBe('api-a');
  });

  test('a refresh without a known audience does not record the label it is stored under', () => {
    // A session from before the audience was recorded: the label is only a guess, so it must not become the record.
    const state = updateStateData('api-a', session(), tokenResponse('<a2>', '<rt_a2>'));

    expect(state.refreshToken).toBe('<rt_a2>');
    expect(state.internal.refreshTokenAudience).toBeUndefined();
    expect(state.internal.refreshTokenFingerprint).toBeUndefined();
  });

  test('a write that cannot tell the audience of a new refresh token clears the old record', () => {
    // As MFA verify does: not a login, and no known audience.
    const state = updateStateData('api-x', session(known('api-a')), tokenResponse('<x>', '<rt_x>'));

    expect(state.refreshToken).toBe('<rt_x>');
    expect(getRefreshTokenAudience(state)).toBeUndefined();
    expect(state.internal.refreshTokenAudience).toBeUndefined();
  });

  test('a refresh without a refresh token keeps the record', () => {
    const state = updateStateData('api-a', session(known('api-a')), tokenResponse('<a2>'));

    expect(getRefreshTokenAudience(state)).toBe('api-a');
  });

  test("another user's login records only the new login's audience", () => {
    const response = { ...tokenResponse('<x>'), claims: { ...claims, sub: '<other_sub>' } } as unknown as TokenResponse;

    const state = updateStateData('api-x', session(known('api-a')), response, { login: true });

    expect(state.refreshToken).toBeUndefined();
    expect(state.internal.refreshTokenAudience).toBeUndefined();
  });

  test('the record is ignored once the refresh token was replaced without it', () => {
    // As an older SDK, `updateSession` or a hook would: a new refresh token, the old record.
    const stateData = { ...session(known('api-a')), refreshToken: '<rt_from_elsewhere>' };

    expect(getRefreshTokenAudience(stateData)).toBeUndefined();
  });

  test('getRefreshTokenAudience is undefined without a session, a refresh token or a record', () => {
    expect(getRefreshTokenAudience(undefined)).toBeUndefined();
    expect(getRefreshTokenAudience({ ...session(known('api-a')), refreshToken: undefined })).toBeUndefined();
    expect(getRefreshTokenAudience(session())).toBeUndefined();
  });

  test('fingerprintRefreshToken is stable, short and differs between tokens', () => {
    expect(fingerprintRefreshToken('<rt_a>')).toBe(fingerprintRefreshToken('<rt_a>'));
    expect(fingerprintRefreshToken('<rt_a>')).toMatch(/^[0-9a-f]{8}$/);
    expect(fingerprintRefreshToken('<rt_a>')).not.toBe(fingerprintRefreshToken('<rt_b>'));
  });
});

// An existing session two days old, for user <sub> in org_A, with token sets for two audiences.
const twoDaysAgo = () => Math.floor(Date.now() / 1000) - 2 * 86400;
const existingOrgASession = (): StateData => ({
  idToken: '<id_token>',
  refreshToken: '<refresh_token>',
  tokenSets: [
    { accessToken: '<access_token_a>', scope: '<scope>', audience: '<audience>', expiresAt: Date.now() / 1000 + 500 },
    {
      accessToken: '<access_token_b>',
      scope: '<scope>',
      audience: '<other_audience>',
      expiresAt: Date.now() / 1000 + 500,
    },
  ],
  connectionTokenSets: [],
  user: { sub: '<sub>', iss: '<iss>', org_id: 'org_A', name: 'Old Name' },
  internal: { sid: '<old_sid>', createdAt: twoDaysAgo() },
});
const loginResponse = (claims: Record<string, unknown>) =>
  ({
    idToken: '<id_token_2>',
    accessToken: '<access_token_2>',
    refreshToken: '<refresh_token_2>',
    expiresAt: Date.now() / 1000 + 500,
    scope: '<scope>',
    claims: { iss: '<iss>', aud: '<audience>', sub: '<sub>', iat: Date.now(), exp: Date.now() + 500, ...claims },
  }) as TokenResponse;

test('updateStateData with login - a same-user re-login refreshes user, sid and createdAt, and keeps other token sets', () => {
  const before = Math.floor(Date.now() / 1000);
  const updatedState = updateStateData(
    '<audience>',
    existingOrgASession(),
    loginResponse({ org_id: 'org_A', name: 'New Name', sid: '<new_sid>' }),
    { login: true }
  );

  expect(updatedState.user).toStrictEqual(
    expect.objectContaining({ org_id: 'org_A', name: 'New Name', sid: '<new_sid>' })
  );
  expect(updatedState.internal.sid).toBe('<new_sid>');
  expect(updatedState.internal.createdAt).toBeGreaterThanOrEqual(before);
  expect(updatedState.idToken).toBe('<id_token_2>');
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
});

test('updateStateData with login - an organization change starts a fresh session', () => {
  const before = Math.floor(Date.now() / 1000);
  const updatedState = updateStateData(
    '<audience>',
    existingOrgASession(),
    loginResponse({ org_id: 'org_B', sid: '<new_sid>' }),
    { login: true }
  );

  expect(updatedState.user!.org_id).toBe('org_B');
  expect(updatedState.internal.sid).toBe('<new_sid>');
  expect(updatedState.internal.createdAt).toBeGreaterThanOrEqual(before);
  // Tokens issued in org_A's context are dropped.
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>']);
});

test('updateStateData with login - leaving an organization starts a fresh session', () => {
  const updatedState = updateStateData('<audience>', existingOrgASession(), loginResponse({ sid: '<new_sid>' }), {
    login: true,
  });

  expect(updatedState.user!.org_id).toBeUndefined();
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>']);
});

test('updateStateData - a refresh keeps user, sid and createdAt', () => {
  const existing = existingOrgASession();
  const updatedState = updateStateData(
    '<audience>',
    existing,
    loginResponse({ org_id: 'org_A', name: 'New Name', sid: '<new_sid>' })
  );

  expect(updatedState.user).toStrictEqual(existing.user);
  expect(updatedState.internal).toStrictEqual(existing.internal);
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
});

test('updateStateData with login - a login without an ID token keeps the user, sid and start time of the session', () => {
  const existing = existingOrgASession();
  // No `openid` scope, so there are no claims to take an identity from.
  const response = { ...loginResponse({}), idToken: undefined, claims: undefined } as TokenResponse;
  const updatedState = updateStateData('<audience>', existing, response, { login: true });

  expect(updatedState.user).toStrictEqual(existing.user);
  // Identity and start time stay; the login's refresh token has its audience recorded.
  expect(updatedState.internal).toStrictEqual({
    ...existing.internal,
    refreshTokenAudience: '<audience>',
    refreshTokenFingerprint: fingerprintRefreshToken('<refresh_token_2>'),
  });
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
});

test('updateStateData - only a login changes the organization: a refresh with another org_id keeps the session', () => {
  const existing = existingOrgASession();
  const updatedState = updateStateData('<audience>', existing, loginResponse({ org_id: 'org_B', sid: '<new_sid>' }));

  expect(updatedState.user).toStrictEqual(existing.user);
  expect(updatedState.internal).toStrictEqual(existing.internal);
  expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
});

describe('updateStateData with login - a login on another domain starts a fresh session', () => {
  // The stored user has no `iss`, as when an app removes it in beforeSessionSaved, so only the domain tells them apart.
  const sessionOn = (domain: string | undefined): StateData => {
    const session = existingOrgASession();
    return { ...session, domain, user: { sub: '<sub>', org_id: 'org_A', name: 'Old Name' } };
  };
  const login = (claims: Record<string, unknown> = {}) => loginResponse({ org_id: 'org_A', sid: '<new_sid>', ...claims });

  test('another domain: the session is replaced and nothing of the other domain is carried', () => {
    const updatedState = updateStateData('<audience>', sessionOn('brand1.example.com'), login(), {
      domain: 'brand2.example.com',
      login: true,
    });

    expect(updatedState.domain).toBe('brand2.example.com');
    expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>']);
    expect(updatedState.internal.sid).toBe('<new_sid>');
  });

  test('another domain without an ID token starts fresh too', () => {
    const response = { ...login(), idToken: undefined, claims: undefined } as TokenResponse;
    const updatedState = updateStateData('<audience>', sessionOn('brand1.example.com'), response, {
      domain: 'brand2.example.com',
      login: true,
    });

    expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>']);
    expect(updatedState.user).toBeUndefined();
  });

  test('the same domain, written differently, merges', () => {
    const updatedState = updateStateData('<audience>', sessionOn('https://Brand1.Example.com/'), login(), {
      domain: 'brand1.example.com',
      login: true,
    });

    expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
  });

  test('a session saved without a domain merges: an unknown domain is not a mismatch', () => {
    const updatedState = updateStateData('<audience>', sessionOn(undefined), login(), {
      domain: 'brand2.example.com',
      login: true,
    });

    expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
    expect(updatedState.domain).toBe('brand2.example.com');
  });

  test('a refresh never starts fresh on the domain', () => {
    const existing = sessionOn('brand1.example.com');
    const updatedState = updateStateData('<audience>', existing, login(), { domain: 'brand2.example.com' });

    expect(updatedState.user).toStrictEqual(existing.user);
    expect(updatedState.tokenSets.map((t) => t.accessToken)).toStrictEqual(['<access_token_2>', '<access_token_b>']);
  });
});

describe('updateStateData with login - the login replaces every older token set for its audience', () => {
  const now = () => Math.floor(Date.now() / 1000);
  const CONF = 'openid profile email offline_access';
  const set = (accessToken: string, audience: string, scope: string, requestedScope?: string): TokenSet => ({
    accessToken,
    audience,
    scope,
    ...(requestedScope && { requestedScope }),
    expiresAt: now() + 500,
  });
  const sessionWith = (tokenSets: TokenSet[]): StateData => ({
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets,
    internal: { sid: '<sid>', createdAt: 1 },
  });
  const response = (scope: string) =>
    ({ accessToken: '<new>', expiresAt: now() + 500, scope, claims: { sub: '<sub>', iat: now(), exp: now() + 500 } }) as TokenResponse;
  const summary = (state: StateData) =>
    state.tokenSets.map((t) => `${t.audience}:${t.accessToken} scope=${t.scope} key=${t.requestedScope ?? '-'}`);

  test('a step-up removes the older token set, so a bare lookup serves the new token and not the older one', () => {
    const state = updateStateData('A', sessionWith([set('<old>', 'A', CONF)]), response(`${CONF} read:y`), {
      login: true,
      requestedScope: `${CONF} read:y`,
    });

    expect(summary(state)).toEqual([`A:<new> scope=${CONF} read:y key=-`]);
    expect(state.tokenSets[findTokenSetIndex(state.tokenSets, 'A', CONF)]!.accessToken).toBe('<new>');
  });

  test('every older token set for the audience is removed, not only the one the upsert replaced', () => {
    const state = updateStateData(
      'A',
      sessionWith([set('<old1>', 'A', CONF), set('<old2>', 'A', 'openid'), set('<b>', 'B', CONF)]),
      response(`${CONF} read:y`),
      { login: true, requestedScope: `${CONF} read:y` }
    );

    expect(state.tokenSets.map((t) => t.accessToken)).toEqual(['<new>', '<b>']);
  });

  test('the key of a removed token set that the new token covers is kept, so its calls stay cache hits', () => {
    // The older token asked for read:z, which Auth0 trimmed: granted CONF, keyed on CONF read:z.
    const state = updateStateData('A', sessionWith([set('<old>', 'A', CONF, `${CONF} read:z`)]), response(`${CONF} read:y`), {
      login: true,
      requestedScope: `${CONF} read:y`,
    });

    expect(summary(state)).toEqual([`A:<new> scope=${CONF} read:y key=${CONF} read:y read:z`]);
    expect(findTokenSetIndex(state.tokenSets, 'A', 'read:z')).toBe(0);
  });

  test('the key of a removed token set that the new token does not cover is not merged: its scope is not claimed', () => {
    const state = updateStateData('A', sessionWith([set('<old>', 'A', `${CONF} read:x`)]), response(CONF), {
      login: true,
      requestedScope: CONF,
    });

    expect(summary(state)).toEqual([`A:<new> scope=${CONF} key=-`]);
    // The next call for read:x is a miss, so it refreshes instead of serving a token without read:x.
    expect(findTokenSetIndex(state.tokenSets, 'A', 'read:x')).toBe(-1);
  });

  test('with two older token sets, only the key of the one the new token covers is merged', () => {
    // The login's response replaces the `CONF` token set in place; the `CONF read:x` one reaches the filter of
    // `supersedeTokenSets`. The new token was granted `CONF` only, so it must not take the `read:x` key.
    const state = updateStateData(
      'A',
      sessionWith([set('<old_conf>', 'A', CONF), set('<old_read_x>', 'A', `${CONF} read:x`)]),
      response(CONF),
      { login: true, requestedScope: CONF }
    );

    expect(summary(state)).toEqual([`A:<new> scope=${CONF} key=-`]);
    expect(findTokenSetIndex(state.tokenSets, 'A', 'read:x')).toBe(-1);
    expect(findTokenSetIndex(state.tokenSets, 'A', CONF)).toBe(0);
  });

  test('a login without a granted scope in the response does not take the key of the token set it removes', () => {
    // An issuer that does not report what it granted. The session holds a token asked for `b`; the login asks for `a`.
    const noScope = { accessToken: '<new>', expiresAt: now() + 500, claims: { sub: '<sub>', iat: now(), exp: now() + 500 } };
    const session = sessionWith([
      { accessToken: '<b>', audience: 'A', scope: undefined, requestedScope: 'b', expiresAt: now() + 500 },
    ]);

    const state = updateStateData('A', session, noScope as TokenResponse, { login: true, requestedScope: 'a' });

    expect(summary(state)).toEqual(['A:<new> scope=undefined key=a']);
    expect(findTokenSetIndex(state.tokenSets, 'A', 'b')).toBe(-1);
  });

  test('token sets for other audiences are kept, in their order, after the login', () => {
    const state = updateStateData(
      'A',
      sessionWith([set('<b>', 'B', CONF), set('<old>', 'A', CONF), set('<c>', 'C', 'openid')]),
      response(CONF),
      { login: true, requestedScope: CONF }
    );

    expect(state.tokenSets.map((t) => t.accessToken)).toEqual(['<new>', '<b>', '<c>']);
  });

  test('a refresh keeps every token set for the audience', () => {
    const state = updateStateData('A', sessionWith([set('<old1>', 'A', CONF), set('<old2>', 'A', 'openid')]), response(`${CONF} read:y`), {
      requestedScope: `${CONF} read:y`,
    });

    expect(state.tokenSets.map((t) => t.accessToken)).toEqual(['<old1>', '<old2>', '<new>']);
  });
});

const tokenResponse = (overrides: Partial<TokenResponse> = {}) =>
  ({
    accessToken: '<access_token_new>',
    expiresAt: Math.floor(Date.now() / 1000) + 500,
    scope: 'a b',
    ...overrides,
  }) as TokenResponse;

test('updateStateData - stores tokenType when the response has one, and omits it otherwise', () => {
  const withType = updateStateData('<audience>', undefined, tokenResponse({ tokenType: 'dpop' }));
  const withoutType = updateStateData('<audience>', undefined, tokenResponse());

  expect(withType.tokenSets[0]!.tokenType).toBe('dpop');
  expect(withoutType.tokenSets[0]).not.toHaveProperty('tokenType');
});
