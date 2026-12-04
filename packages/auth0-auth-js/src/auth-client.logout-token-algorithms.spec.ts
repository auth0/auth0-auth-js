import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { AuthClient } from './auth-client.js';
import { advertisedLogoutTokenAlgorithms, validateLogoutTokenAlgorithms } from './logout-token-algorithms.js';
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

const client = (domain: string, logoutTokenAlgorithms?: string[]) =>
  new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>', logoutTokenAlgorithms });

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

describe('verifyLogoutToken - algorithms advertised by the authorization server (logoutTokenAlgorithms not set)', () => {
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

describe('verifyLogoutToken - logoutTokenAlgorithms set', () => {
  test('should accept PS256 when it is allowed, although the authorization server advertises RS256 only', async () => {
    const domain = 'logout-algs-set-ps256.auth0.local';
    const { jwk, token } = await signedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256']);

    await expect(client(domain, ['PS256']).verifyLogoutToken({ logoutToken: token })).resolves.toMatchObject({
      sub: '<sub>',
    });
  });

  test('should keep RS256 only when it is set to RS256, although ML-DSA-65 and PS256 are advertised', async () => {
    const domain = 'logout-algs-set-rs256.auth0.local';
    const { jwk, token } = await signedWith(domain, 'PS256');
    serve(domain, [jwk], ['RS256', 'PS256', 'ML-DSA-65']);

    await expect(client(domain, ['RS256']).verifyLogoutToken({ logoutToken: token })).rejects.toMatchObject(notAllowed);
  });

  test('should not accept RS256 when only PS256 is allowed', async () => {
    const domain = 'logout-algs-set-ps256-only.auth0.local';
    serve(domain, jwks, ['RS256']);

    await expect(
      client(domain, ['PS256']).verifyLogoutToken({ logoutToken: await rs256Token(domain) })
    ).rejects.toMatchObject(notAllowed);
  });

  test.skipIf(!mlDsaSupported)('should accept ML-DSA-65 when it is allowed', async () => {
    const domain = 'logout-algs-set-ml-dsa.auth0.local';
    const { jwk, token } = await signedWith(domain, 'ML-DSA-65');
    serve(domain, [jwk], ['RS256']);

    await expect(
      client(domain, ['RS256', 'ML-DSA-65']).verifyLogoutToken({ logoutToken: token })
    ).resolves.toMatchObject({
      sub: '<sub>',
    });
  });
});

describe('advertisedLogoutTokenAlgorithms', () => {
  test.each([
    [undefined, ['RS256']],
    [
      ['RS256', 'PS256'],
      ['RS256', 'PS256'],
    ],
    [
      ['HS256', 'RS256', 'PS256'],
      ['RS256', 'PS256'],
    ],
    [['RS256', 'RS256'], ['RS256']],
    [['none', 'None', 'hs256', 'HS384'], ['RS256']],
    [['ML-DSA-65', 'none'], ['ML-DSA-65']],
    ['ML-DSA-65', ['RS256']],
    [[1, null, '', 'ES256'], ['ES256']],
  ])('should resolve %j to %j', (advertised, expected) => {
    expect(advertisedLogoutTokenAlgorithms(advertised)).toEqual(expected);
  });
});

describe('logoutTokenAlgorithms option', () => {
  test('should be valid when it is not set', () => {
    expect(validateLogoutTokenAlgorithms(undefined)).toBeUndefined();
  });

  test('should return a copy of the given algorithms', () => {
    const given = ['RS256', 'PS256'];

    const validated = validateLogoutTokenAlgorithms(given);

    expect(validated).toEqual(given);
    expect(validated).not.toBe(given);
  });

  test.each([
    ['an empty array', []],
    ['a string', 'RS256'],
    ['null', null],
    ['an entry that is not a string', ['RS256', 5]],
    ['an empty entry', ['']],
    ['HS256', ['HS256']],
    ['a lowercase symmetric algorithm', ['RS256', 'hs512']],
    ['none', ['none']],
    ['None', ['None']],
  ])('should throw for %s', (_name, value) => {
    expect(() => validateLogoutTokenAlgorithms(value)).toThrow(TypeError);
  });

  test('should throw when creating the client with an invalid value', () => {
    expect(() => client('invalid-option.auth0.local', ['HS256'])).toThrow(TypeError);
  });
});
