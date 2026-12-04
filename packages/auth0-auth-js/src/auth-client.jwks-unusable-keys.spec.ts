import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthClient } from './auth-client.js';
import { generateToken, jwks } from './test-utils/tokens.js';

// Keys of types the SDK does not use, as an authorization server may publish them next to its RSA keys.
const akpKey = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'akp-key', pub: Buffer.alloc(1952, 0xab).toString('base64url') };
const unknownKey = { kty: 'XYZ', kid: 'unknown-key', use: 'sig' };

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

// Every test uses its own domain, so no discovery or JWKS cache entry is shared between them.
const serveJwks = (domain: string, keys: object[]) =>
  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, () =>
      HttpResponse.json({
        issuer: `https://${domain}/`,
        token_endpoint: `https://${domain}/oauth/token`,
        jwks_uri: `https://${domain}/.well-known/jwks.json`,
      })
    ),
    http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys }))
  );

const makeLogoutToken = (domain: string) =>
  generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    sid: '<sid>',
    events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
  });

const makeClient = (domain: string) => new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

describe('verifyLogoutToken - JWKS that contains keys the SDK cannot use', () => {
  test('should verify a token signed with the RSA key listed after an AKP key and a key of an unknown type', async () => {
    const domain = 'unusable-keys.auth0.local';
    serveJwks(domain, [akpKey, unknownKey, ...jwks]);

    const result = await makeClient(domain).verifyLogoutToken({ logoutToken: await makeLogoutToken(domain) });

    expect(result).toEqual({ sub: '<sub>', sid: '<sid>', iss: `https://${domain}/` });
  });

  test('should reject the same token when the RSA key is not in the JWKS', async () => {
    const domain = 'unusable-keys-only.auth0.local';
    serveJwks(domain, [akpKey, unknownKey]);

    await expect(
      makeClient(domain).verifyLogoutToken({ logoutToken: await makeLogoutToken(domain) })
    ).rejects.toMatchObject({ code: 'ERR_JWKS_NO_MATCHING_KEY' });
  });
});
