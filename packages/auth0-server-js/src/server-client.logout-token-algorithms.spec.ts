import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { ServerClient } from './server-client.js';
import { DefaultTransactionStore } from './test-utils/default-transaction-store.js';

// ML-DSA needs a runtime that supports it (Node.js 24.7 or later), so the ML-DSA test skips elsewhere.
const mlDsaSupported = await generateKeyPair('ML-DSA-65').then(
  () => true,
  () => false
);

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

// Every test uses its own domain, so no discovery or JWKS cache entry is shared between them.
const serve = (domain: string, keys: object[], advertised: string[]) =>
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, () =>
      HttpResponse.json({
        issuer: `https://${domain}/`,
        token_endpoint: `https://${domain}/oauth/token`,
        jwks_uri: `https://${domain}/.well-known/jwks.json`,
        id_token_signing_alg_values_supported: advertised,
      })
    ),
    http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys }))
  );

async function logoutTokenSignedWith(domain: string, alg: string) {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const jwk = { ...(await exportJWK(publicKey)), kid: `${alg}-key`, alg };
  const token = await new SignJWT({
    sid: '<sid>',
    events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
  })
    .setProtectedHeader({ alg, kid: jwk.kid })
    .setIssuer(`https://${domain}/`)
    .setAudience('<client_id>')
    .setSubject('<sub>')
    .setIssuedAt()
    .sign(privateKey);

  return { jwk, token };
}

function givenAServerClient(domain: string) {
  const stateStore = { get: vi.fn(), set: vi.fn(), delete: vi.fn(), deleteByLogoutToken: vi.fn() };
  const serverClient = new ServerClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    stateStore,
    transactionStore: new DefaultTransactionStore({ secret: '<secret>' }),
  });

  return { serverClient, stateStore };
}

describe('handleBackchannelLogout - logout tokens signed with the algorithms the authorization server advertises', () => {
  test('should delete the session for a logout token signed with PS256 when it is advertised', async () => {
    const domain = 'server-logout-ps256.auth0.local';
    const { jwk, token } = await logoutTokenSignedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256', 'PS256']);
    const { serverClient, stateStore } = givenAServerClient(domain);

    await serverClient.handleBackchannelLogout(token);

    expect(stateStore.deleteByLogoutToken).toHaveBeenCalledWith(
      { sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` },
      undefined
    );
  });

  test('should not delete the session for a logout token signed with PS256 when only RS256 is advertised', async () => {
    const domain = 'server-logout-ps256-rs256-only.auth0.local';
    const { jwk, token } = await logoutTokenSignedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256']);
    const { serverClient, stateStore } = givenAServerClient(domain);

    await expect(serverClient.handleBackchannelLogout(token)).rejects.toThrow();

    expect(stateStore.deleteByLogoutToken).not.toHaveBeenCalled();
  });

  test.skipIf(!mlDsaSupported)(
    'should delete the session for a logout token signed with ML-DSA-65 when it is advertised',
    async () => {
      const domain = 'server-logout-ml-dsa.auth0.local';
      const { jwk, token } = await logoutTokenSignedWith(domain, 'ML-DSA-65');
      serve(domain, [jwk], ['RS256', 'ML-DSA-65']);
      const { serverClient, stateStore } = givenAServerClient(domain);

      await serverClient.handleBackchannelLogout(token);

      expect(stateStore.deleteByLogoutToken).toHaveBeenCalledWith(
        { sid: '<sid>', sub: '<sub>', iss: `https://${domain}/` },
        undefined
      );
    }
  );
});
