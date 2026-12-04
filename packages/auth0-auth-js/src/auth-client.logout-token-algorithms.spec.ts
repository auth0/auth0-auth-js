import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { AuthClient } from './auth-client.js';
import { generateToken, jwks } from './test-utils/tokens.js';

// ML-DSA needs a runtime that supports it (Node.js 24.7 or later), so the ML-DSA tests skip elsewhere.
const mlDsaSupported = await generateKeyPair('ML-DSA-65').then(
  () => true,
  () => false
);

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

// Every test uses its own domain, so no discovery or JWKS cache entry is shared between them.
const serve = (domain: string, keys: object[], advertised?: unknown) =>
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, () =>
      HttpResponse.json({
        issuer: `https://${domain}/`,
        token_endpoint: `https://${domain}/oauth/token`,
        jwks_uri: `https://${domain}/.well-known/jwks.json`,
        ...(advertised !== undefined && { id_token_signing_alg_values_supported: advertised }),
      })
    ),
    http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys }))
  );

const client = (domain: string) => new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

const logoutClaims = { sid: '<sid>', events: { 'http://schemas.openid.net/event/backchannel-logout': {} } };

// A logout token signed with a freshly generated key of the given algorithm, and the matching public JWK.
async function signedWith(domain: string, alg: string) {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const jwk = { ...(await exportJWK(publicKey)), kid: `${alg}-key`, alg };
  const token = await new SignJWT(logoutClaims)
    .setProtectedHeader({ alg, kid: jwk.kid })
    .setIssuer(`https://${domain}/`)
    .setAudience('<client_id>')
    .setSubject('<sub>')
    .setIssuedAt()
    .sign(privateKey);

  return { jwk, token };
}

const rs256Token = (domain: string) =>
  generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, logoutClaims);

const notAllowed = { code: 'ERR_JOSE_ALG_NOT_ALLOWED' };

describe('verifyLogoutToken - algorithms advertised by the authorization server', () => {
  test('should accept RS256 when the authorization server advertises no algorithms', async () => {
    const domain = 'logout-algs-none.auth0.local';
    serve(domain, jwks);

    await expect(client(domain).verifyLogoutToken({ logoutToken: await rs256Token(domain) })).resolves.toEqual({
      sub: '<sub>',
      sid: '<sid>',
      iss: `https://${domain}/`,
    });
  });

  test('should accept RS256 with the algorithms advertised and the key shape of an Auth0 tenant', async () => {
    const domain = 'logout-algs-auth0-shape.auth0.local';
    // An Auth0 tenant advertises HS256, RS256 and PS256 and publishes RSA keys that carry `alg` RS256.
    serve(domain, [{ ...jwks[0], kid: 'auth0-key', alg: 'RS256', use: 'sig' }], ['HS256', 'RS256', 'PS256']);

    await expect(client(domain).verifyLogoutToken({ logoutToken: await rs256Token(domain) })).resolves.toMatchObject({
      sub: '<sub>',
    });
  });

  test.each([
    ['only symmetric algorithms', ['HS256']],
    ['only none and a lowercase symmetric algorithm', ['None', 'hs512']],
    ['a string', 'RS256'],
    ['an object', {}],
    ['a number', 5],
    ['entries that are not strings', [123, null, 'RS256']],
    ['an empty list', []],
  ])('should accept RS256 when the authorization server advertises %s', async (name, advertised) => {
    const domain = `logout-algs-${name.replace(/\W+/g, '-')}.auth0.local`;
    serve(domain, jwks, advertised);

    await expect(client(domain).verifyLogoutToken({ logoutToken: await rs256Token(domain) })).resolves.toMatchObject({
      sub: '<sub>',
    });
  });

  test('should accept PS256 when the authorization server advertises it', async () => {
    const domain = 'logout-algs-ps256.auth0.local';
    const { jwk, token } = await signedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256', 'PS256']);

    await expect(client(domain).verifyLogoutToken({ logoutToken: token })).resolves.toMatchObject({ sub: '<sub>' });
  });

  test('should reject PS256 when the authorization server advertises RS256 only', async () => {
    const domain = 'logout-algs-rs256-only.auth0.local';
    const { jwk, token } = await signedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256']);

    await expect(client(domain).verifyLogoutToken({ logoutToken: token })).rejects.toMatchObject(notAllowed);
  });

  test('should reject PS256 when the authorization server advertises no algorithms', async () => {
    const domain = 'logout-algs-ps256-fallback.auth0.local';
    const { jwk, token } = await signedWith(domain, 'PS256');
    serve(domain, [jwk]);

    await expect(client(domain).verifyLogoutToken({ logoutToken: token })).rejects.toMatchObject(notAllowed);
  });

  test.skipIf(!mlDsaSupported)('should accept ML-DSA-65 when the authorization server advertises it', async () => {
    const domain = 'logout-algs-ml-dsa.auth0.local';
    const { jwk, token } = await signedWith(domain, 'ML-DSA-65');
    serve(domain, [jwk], ['RS256', 'ML-DSA-65']);

    await expect(client(domain).verifyLogoutToken({ logoutToken: token })).resolves.toEqual({
      sub: '<sub>',
      sid: '<sid>',
      iss: `https://${domain}/`,
    });
  });

  test.skipIf(!mlDsaSupported)(
    'should reject ML-DSA-65 when the authorization server does not advertise it',
    async () => {
      const domain = 'logout-algs-ml-dsa-not-advertised.auth0.local';
      const { jwk, token } = await signedWith(domain, 'ML-DSA-65');
      serve(domain, [jwk], ['RS256']);

      await expect(client(domain).verifyLogoutToken({ logoutToken: token })).rejects.toMatchObject(notAllowed);
    }
  );
});
