import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { ApiClient } from './api-client.js';
import { VerifyAccessTokenError } from './errors.js';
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
        jwks_uri: `https://${domain}/.well-known/jwks.json`,
        token_endpoint: `https://${domain}/oauth/token`,
      })
    ),
    http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys }))
  );

describe('verifyAccessToken - JWKS that contains keys the SDK cannot use', () => {
  test('should verify a token signed with the RSA key listed after an AKP key and a key of an unknown type', async () => {
    const domain = 'unusable-keys.auth0.local';
    serveJwks(domain, [akpKey, unknownKey, ...jwks]);
    const apiClient = new ApiClient({ domain, audience: '<audience>' });
    const accessToken = await generateToken(domain, '<sub>', '<audience>');

    const payload = await apiClient.verifyAccessToken({ accessToken });

    expect(payload.sub).toBe('<sub>');
    expect(payload.iss).toBe(`https://${domain}/`);
  });

  test('should reject the same token when the RSA key is not in the JWKS', async () => {
    const domain = 'unusable-keys-only.auth0.local';
    serveJwks(domain, [akpKey, unknownKey]);
    const apiClient = new ApiClient({ domain, audience: '<audience>' });
    const accessToken = await generateToken(domain, '<sub>', '<audience>');

    const result = apiClient.verifyAccessToken({ accessToken });

    await expect(result).rejects.toThrow(VerifyAccessTokenError);
    await expect(result).rejects.toMatchObject({ message: 'no applicable key found in the JSON Web Key Set' });
  });
});
