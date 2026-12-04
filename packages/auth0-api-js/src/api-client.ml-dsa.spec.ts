import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { ApiClient } from './api-client.js';
import { VerifyAccessTokenError } from './errors.js';
import { ProtectedResourceMetadataBuilder, SigningAlgorithm } from './protected-resource-metadata.js';

// ML-DSA needs a runtime that supports it (Node.js 24.7 or later), so the verification tests skip elsewhere.
const mlDsaSupported = await generateKeyPair('ML-DSA-65').then(
  () => true,
  () => false
);

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

// Every test uses its own domain, so no discovery or JWKS cache entry is shared between them.
async function givenAnAuthorizationServerSigningWith(domain: string, alg: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87') {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const jwk = { ...(await exportJWK(publicKey)), kid: `${alg}-key`, alg };

  server.use(
    http.get(`https://${domain}/.well-known/openid-configuration`, () =>
      HttpResponse.json({
        issuer: `https://${domain}/`,
        jwks_uri: `https://${domain}/.well-known/jwks.json`,
        token_endpoint: `https://${domain}/oauth/token`,
      })
    ),
    http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: [jwk] }))
  );

  return new SignJWT({})
    .setProtectedHeader({ alg, kid: jwk.kid })
    .setIssuer(`https://${domain}/`)
    .setAudience('<audience>')
    .setSubject('<sub>')
    .setIssuedAt()
    .setExpirationTime('2h')
    .sign(privateKey);
}

describe.skipIf(!mlDsaSupported)('verifyAccessToken - ML-DSA signed access tokens', () => {
  test.each(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const)(
    'should verify a token signed with %s when the algorithm is allowed',
    async (alg) => {
      const domain = `${alg.toLowerCase()}.auth0.local`;
      const accessToken = await givenAnAuthorizationServerSigningWith(domain, alg);
      const apiClient = new ApiClient({ domain, audience: '<audience>', algorithms: ['RS256', alg] });

      const payload = await apiClient.verifyAccessToken({ accessToken });

      expect(payload.sub).toBe('<sub>');
      expect(payload.iss).toBe(`https://${domain}/`);
    }
  );

  test('should verify a token signed with ML-DSA when the algorithm is allowed for the call only', async () => {
    const domain = 'ml-dsa-per-call.auth0.local';
    const accessToken = await givenAnAuthorizationServerSigningWith(domain, 'ML-DSA-65');
    const apiClient = new ApiClient({ domain, audience: '<audience>' });

    const payload = await apiClient.verifyAccessToken({ accessToken, algorithms: ['ML-DSA-65'] });

    expect(payload.sub).toBe('<sub>');
  });

  test('should reject a token signed with ML-DSA when the algorithm is not allowed (the default is RS256)', async () => {
    const domain = 'ml-dsa-default.auth0.local';
    const accessToken = await givenAnAuthorizationServerSigningWith(domain, 'ML-DSA-65');
    const apiClient = new ApiClient({ domain, audience: '<audience>' });

    const result = apiClient.verifyAccessToken({ accessToken });

    await expect(result).rejects.toThrow(VerifyAccessTokenError);
    await expect(result).rejects.toMatchObject({ message: expect.stringContaining('not allowed') });
  });
});

describe('protected resource metadata - ML-DSA algorithm names', () => {
  test('should advertise the ML-DSA algorithm names', () => {
    const metadata = new ProtectedResourceMetadataBuilder('https://api.example.com', ['https://tenant.auth0.com'])
      .withResourceSigningAlgValuesSupported([
        SigningAlgorithm.RS256,
        SigningAlgorithm.ML_DSA_44,
        SigningAlgorithm.ML_DSA_65,
        SigningAlgorithm.ML_DSA_87,
      ])
      .build()
      .toJSON();

    expect(metadata.resource_signing_alg_values_supported).toEqual(['RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
  });
});
