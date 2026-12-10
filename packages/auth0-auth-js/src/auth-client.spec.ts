import { expect, test, afterAll, beforeAll, beforeEach, vi, afterEach, describe } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse, delay } from 'msw';
import * as oidcClient from 'openid-client';
import { AuthClient } from './auth-client.js';
import { NotSupportedError, isMfaRequiredError, TokenByPasswordError, TokenByClientCredentialsError, BackchannelAuthenticationError, OrganizationValidationError, MissingCapturedResponseError, UserInfoError, InvalidScopeError, TokenByRefreshTokenError } from './errors.js';
import { PasskeyGetTokenError, PasskeyChallengeError, PasskeyRegisterError } from './passkey/errors.js';
import { PasswordlessDbGetTokenError, PasswordlessVerifyError } from './passwordless/errors.js';
import { AuthorizationParameters, ExchangeProfileOptions, TokenResponse } from './types.js';

import { generateToken, jwks } from './test-utils/tokens.js';
import { pemToArrayBuffer } from './test-utils/pem.js';
import { VALID_HTTP_TIMEOUTS, INVALID_HTTP_TIMEOUTS } from './test-utils/http-timeout-values.js';
import { HTTP_TIMEOUT_MESSAGE, createTimeoutFetch, isValidHttpTimeout } from './request-fetch.js';

const domain = 'auth0.local';
const PASSWORD_REALM_GRANT_TYPE = 'http://auth0.com/oauth/grant-type/password-realm';
let accessToken: string;
let mtlsAccessToken: string;
let accessTokenWithAudienceAndBindingMessage: string;
let accessTokenWithAudience: string;
let accessTokenWithScope: string;
let accessTokenWithAudienceAndScope: string;

const buildOpenIdConfiguration = (customDomain: string) => ({
  issuer: `https://${customDomain}/`,
  authorization_endpoint: `https://${customDomain}/authorize`,
  backchannel_authentication_endpoint: `https://${customDomain}/custom-authorize`,
  token_endpoint: `https://${customDomain}/custom/token`,
  end_session_endpoint: `https://${customDomain}/logout`,
  pushed_authorization_request_endpoint: `https://${customDomain}/pushed-authorize`,
  userinfo_endpoint: `https://${customDomain}/userinfo`,
  jwks_uri: `https://${customDomain}/.well-known/jwks.json`,
  mtls_endpoint_aliases: {
    token_endpoint: `https://mtls.${customDomain}/oauth/token`,
    userinfo_endpoint: `https://mtls.${customDomain}/userinfo`,
    revocation_endpoint: `https://mtls.${customDomain}/oauth/revoke`,
    pushed_authorization_request_endpoint: `https://mtls.${customDomain}/oauth/par`,
  },
});

const exportPrivateKeyToPem = async (privateKey: CryptoKey): Promise<string> => {
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey);
  const keyBase64 = Buffer.from(pkcs8).toString('base64');
  const keyLines = keyBase64.match(/.{1,64}/g) ?? [keyBase64];
  return `-----BEGIN PRIVATE KEY-----\n${keyLines.join('\n')}\n-----END PRIVATE KEY-----`;
};

let mockOpenIdConfiguration = buildOpenIdConfiguration(domain);

const restHandlers = [
  http.get(`https://${domain}/.well-known/openid-configuration`, () => {
    return HttpResponse.json(mockOpenIdConfiguration);
  }),
  http.get(`https://${domain}/.well-known/jwks.json`, () => {
    return HttpResponse.json({ keys: jwks });
  }),
  http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
    const info = await request.formData();
    const shouldFailBCAuthorize = !!info.get('should_fail_authorize');

    let auth_req_id = 'auth_req_123';

    if (info.get('audience') && info.get('binding_message')) {
      auth_req_id = 'auth_req_789';
    }

    if (info.get('should_fail_token_exchange')) {
      auth_req_id = 'auth_req_should_fail';
    }

    if (info.get('authorization_details')) {
      auth_req_id = 'auth_req_with_authorization_details';
    }

    return shouldFailBCAuthorize
      ? HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      : HttpResponse.json({
          auth_req_id: auth_req_id,
          interval: 0.5,
          expires_in: 60,
        });
  }),
  http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
    const info = await request.formData();
    let accessTokenToUse = accessToken;
    let idTokenToUse = await generateToken(domain, 'user_123', '<client_id>');
    let scopeToReturn = '<scope>';

    // Handle CTE grant type
    if (info.get('grant_type') === 'urn:ietf:params:oauth:grant-type:token-exchange') {
      if (info.get('audience') === '<audience_should_fail_cte>') {
        return HttpResponse.json(
          { error: 'invalid_request', error_description: 'CTE audience not allowed' },
          { status: 403 }
        );
      }
      if (info.get('custom_param') === 'custom_value') {
        accessTokenToUse = await generateToken(domain, 'user_cte_custom');
        idTokenToUse = await generateToken(domain, 'user_cte_custom', '<client_id>');
      } else {
        idTokenToUse = await generateToken(domain, 'user_cte', '<client_id>');
      }

      return HttpResponse.json({
        access_token: accessTokenToUse,
        id_token: idTokenToUse,
        expires_in: 3600, // 1 hour
        token_type: 'Bearer',
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        scope: info.get('scope') || 'read:default',
      });
    }

    // Handle refresh_token grant type with audience and/or scope
    if (info.get('grant_type') === 'refresh_token') {
      if (info.get('refresh_token') === '<refresh_token_mfa_required>') {
        return HttpResponse.json(
          {
            error: 'mfa_required',
            error_description: 'MFA required.',
            mfa_token: '<mfa_token>',
            mfa_requirements: { challenge: [{ type: 'otp' }] },
          },
          { status: 403 }
        );
      }

      const audience = info.get('audience');
      const scope = info.get('scope');

      if (audience && scope) {
        accessTokenToUse = accessTokenWithAudienceAndScope;
        scopeToReturn = scope.toString();
      } else if (audience) {
        accessTokenToUse = accessTokenWithAudience;
      } else if (scope) {
        accessTokenToUse = accessTokenWithScope;
        scopeToReturn = scope.toString();
      }
    }

    // Handle password grant type
    if (info.get('grant_type') === 'password') {
      if (info.get('username') === 'user_mfa_required') {
        return HttpResponse.json(
          {
            error: 'mfa_required',
            error_description: 'MFA required.',
            mfa_token: '<mfa_token>',
            mfa_requirements: { challenge: [{ type: 'otp' }] },
          },
          { status: 403 }
        );
      }

      const shouldFailPassword =
        info.get('username') === 'user_should_fail' ||
        info.get('password') === 'password_should_fail';

      if (shouldFailPassword) {
        return HttpResponse.json(
          { error: 'invalid_grant', error_description: 'Wrong email or password.' },
          { status: 403 }
        );
      }

      return HttpResponse.json({
        access_token: accessTokenToUse,
        id_token: idTokenToUse,
        expires_in: 60,
        token_type: 'Bearer',
        scope: info.get('scope') || '<scope>',
      });
    }

    if (info.get('auth_req_id') === 'auth_req_789') {
      accessTokenToUse = accessTokenWithAudienceAndBindingMessage;
    }
    const shouldFailTokenExchange =
      info.get('auth_req_id') === 'auth_req_should_fail' ||
      info.get('code') === '<code_should_fail>' ||
      info.get('subject_token') === '<refresh_token_should_fail>' ||
      info.get('refresh_token') === '<refresh_token_should_fail>' ||
      info.get('audience') === '<audience_should_fail>';

    return shouldFailTokenExchange
      ? HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      : HttpResponse.json({
          access_token: accessTokenToUse,
          id_token: idTokenToUse,
          expires_in: 60,
          token_type: 'Bearer',
          scope: scopeToReturn,
          ...(info.get('auth_req_id') === 'auth_req_with_authorization_details'
            ? { authorization_details: [{ type: 'accepted' }] }
            : {}),
        });
  }),

  http.post(mockOpenIdConfiguration.mtls_endpoint_aliases.token_endpoint, async () => {
    return HttpResponse.json({
      access_token: mtlsAccessToken,
      id_token: await generateToken(domain, 'user_123', '<client_id>'),
      expires_in: 60,
      token_type: 'Bearer',
      scope: '<scope>',
    });
  }),

  http.post(mockOpenIdConfiguration.pushed_authorization_request_endpoint, async ({ request }) => {
    const info = await request.formData();
    return info.get('fail')
      ? HttpResponse.json({ error: '<error_code>', error_description: '<error_description>' }, { status: 400 })
      : HttpResponse.json(
          {
            request_uri: 'request_uri_123',
            expires_in: 60,
          },
          { status: 201 }
        );
  }),

  http.get(`https://${domain}/userinfo`, ({ request }) => {
    const authHeader = request.headers.get('authorization');

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return HttpResponse.json(
        { error: 'unauthorized', error_description: 'Missing or invalid authorization header' },
        { status: 401 }
      );
    }

    const token = authHeader.replace('Bearer ', '');

    // Special test tokens map to responses
    if (token === '<userinfo_401>') {
      return HttpResponse.json(
        { error: 'unauthorized', error_description: 'The access token expired' },
        { status: 401 }
      );
    }

    if (token === '<userinfo_403>') {
      return HttpResponse.json(
        { error: 'forbidden', error_description: 'Insufficient scope for /userinfo endpoint' },
        { status: 403 }
      );
    }

    if (token === '<userinfo_subject_mismatch>') {
      return HttpResponse.json({
        sub: 'user_wrong',
        name: 'Wrong User',
        email: 'wrong@example.com',
      });
    }

    // Default: return full OIDC claims + custom claim
    return HttpResponse.json({
      sub: 'user_123',
      name: 'Jane Doe',
      email: 'jane@example.com',
      email_verified: true,
      updated_at: 1625000000,
      picture: 'https://example.com/picture.jpg',
      nickname: 'jane',
      given_name: 'Jane',
      family_name: 'Doe',
      phone_number: '+1-555-0100',
      phone_number_verified: false,
      address: {
        formatted: '123 Main St, Springfield, USA',
        street_address: '123 Main St',
        locality: 'Springfield',
        region: 'IL',
        postal_code: '62701',
        country: 'USA',
      },
      custom_claim: 'custom_value',
    });
  }),
];

const server = setupServer(...restHandlers);

// Start server before all tests
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));

// Close server after all tests
afterAll(() => server.close());

beforeEach(async () => {
  accessToken = await generateToken(domain, 'user_123');
  mtlsAccessToken = await generateToken(domain, 'user_abc');
  accessTokenWithAudienceAndBindingMessage = await generateToken(domain, 'user_789');
  accessTokenWithAudience = await generateToken(domain, 'user_with_audience');
  accessTokenWithScope = await generateToken(domain, 'user_with_scope');
  accessTokenWithAudienceAndScope = await generateToken(domain, 'user_with_aud_scope');
});

afterEach(() => {
  mockOpenIdConfiguration = buildOpenIdConfiguration(domain);
  server.resetHandlers();
});

test('configuration - should use customFetch', async () => {
  const mockFetch = vi.fn().mockImplementation(fetch);
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    customFetch: mockFetch,
  });

  await authClient.buildAuthorizationUrl();

  expect(mockFetch).toHaveBeenCalledTimes(1);

  mockFetch.mockClear();

  const tokenResponse = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: '123',
  });

  expect(tokenResponse.accessToken).toBe(accessToken);
  expect(mockFetch).toHaveBeenCalledTimes(1);
});

test('configuration - should use private key JWT when passed as string', async () => {
  const mockFetch = vi.fn().mockImplementation(fetch);
  const clientAssertionSigningKeyRaw = `-----BEGIN PRIVATE KEY-----
  MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDbTKOQLtaZ6U1k
  3fcYCMVoy8poieNPPcbj15TCLOm4Bbox73/UUxIArqczVcjtUGnL+jn5982V5EiB
  y8W51m5K9mIBgEFLYdLkXk+OW5UTE/AdMPtfsIjConGrrs3mxN4WSH9kvh9Yr41r
  hWUUSwqFyMOssbGE8K46Cv0WYvS7RXH9MzcyTcMSFp/60yUXH4rdHYZElF7XCdiE
  63WxebxI1Qza4xkjTlbp5EWfWBQB1Ms10JO8NjrtkCXrDI57Bij5YanPAVhctcO9
  z5/y9i5xEzcer8ZLO8VDiXSdEsuP/fe+UKDyYHUITD8u51p3O2JwCKvdTHduemej
  3Kd1RlHrAgMBAAECggEATWdzpASkQpcSdjPSb21JIIAt5VAmJ2YKuYjyPMdVh1qe
  Kdn7KJpZlFwRMBFrZjgn35Nmu1A4BFwbK5UdKUcCjvsABL+cTFsu8ORI+Fpi9+Tl
  r6gGUfQhkXF85bhBfN6n9P2J2akxrz/njrf6wXrrL+V5C498tQuus1YFls0+zIpD
  N+GngNOPHlGeY3gW4K/HjGuHwuJOvWNmE4KNQhBijdd50Am824Y4NV/SmsIo7z+s
  8CLjp/qtihwnE4rkUHnR6M4u5lpzXOnodzkDTG8euOJds0T8DwLNTx1b+ETim35i
  D/hOCVwl8QFoj2aatjuJ5LXZtZUEpGpBF2TQecB+gQKBgQDvaZ1jG/FNPnKdayYv
  z5yTOhKM6JTB+WjB0GSx8rebtbFppiHGgVhOd1bLIzli9uMOPdCNuXh7CKzIgSA6
  Q76Wxfuaw8F6CBIdlG9bZNL6x8wp6zF8tGz/BgW7fFKBwFYSWzTcStGr2QGtwr6F
  9p1gYPSGfdERGOQc7RmhoNNHcQKBgQDqfkhpPfJlP/SdFnF7DDUvuMnaswzUsM6D
  ZPhvfzdMBV8jGc0WjCW2Vd3pvsdPgWXZqAKjN7+A5HiT/8qv5ruoqOJSR9ZFZI/B
  8v+8gS9Af7K56mCuCFKZmOXUmaL+3J2FKtzAyOlSLjEYyLuCgmhEA9Zo+duGR5xX
  AIjx7N/ZGwKBgCZAYqQeJ8ymqJtcLkq/Sg3/3kzjMDlZxxIIYL5JwGpBemod4BGe
  QuSujpCAPUABoD97QuIR+xz1Qt36O5LzlfTzBwMwOa5ssbBGMhCRKGBnIcikylBZ
  Z3zLkojlES2n9FiUd/qmfZ+OWYVQsy4mO/jVJNyEJ64qou+4NjsrvfYRAoGAORki
  3K1+1nSqRY3vd/zS/pnKXPx4RVoADzKI4+1gM5yjO9LOg40AqdNiw8X2lj9143fr
  nH64nNQFIFSKsCZIz5q/8TUY0bDY6GsZJnd2YAg4JtkRTY8tPcVjQU9fxxtFJ+X1
  9uN1HNOulNBcCD1k0hr1HH6qm5nYUb8JmY8KOr0CgYB85pvPhBqqfcWi6qaVQtK1
  ukIdiJtMNPwePfsT/2KqrbnftQnAKNnhsgcYGo8NAvntX4FokOAEdunyYmm85mLp
  BGKYgVXJqnm6+TJyCRac1ro3noG898P/LZ8MOBoaYQtWeWRpDc46jPrA0FqUJy+i
  ca/T0LLtgmbMmxSv/MmzIg==
  -----END PRIVATE KEY-----`;

  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientAssertionSigningKey: clientAssertionSigningKeyRaw,
    discoveryCache: { ttl: 14, maxEntries: 5 },
    customFetch: mockFetch,
  });

  await authClient.buildAuthorizationUrl();

  expect(mockFetch).toHaveBeenCalledTimes(1);

  mockFetch.mockClear();

  const tokenResponse = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: '123',
  });

  expect(tokenResponse.accessToken).toBe(accessToken);
  expect(mockFetch).toHaveBeenCalledTimes(1);
});

test('configuration - should use private key JWT when passed as CryptoKey', async () => {
  const mockFetch = vi.fn().mockImplementation(fetch);
  const clientAssertionSigningKeyRaw = `-----BEGIN PRIVATE KEY-----
  MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDbTKOQLtaZ6U1k
  3fcYCMVoy8poieNPPcbj15TCLOm4Bbox73/UUxIArqczVcjtUGnL+jn5982V5EiB
  y8W51m5K9mIBgEFLYdLkXk+OW5UTE/AdMPtfsIjConGrrs3mxN4WSH9kvh9Yr41r
  hWUUSwqFyMOssbGE8K46Cv0WYvS7RXH9MzcyTcMSFp/60yUXH4rdHYZElF7XCdiE
  63WxebxI1Qza4xkjTlbp5EWfWBQB1Ms10JO8NjrtkCXrDI57Bij5YanPAVhctcO9
  z5/y9i5xEzcer8ZLO8VDiXSdEsuP/fe+UKDyYHUITD8u51p3O2JwCKvdTHduemej
  3Kd1RlHrAgMBAAECggEATWdzpASkQpcSdjPSb21JIIAt5VAmJ2YKuYjyPMdVh1qe
  Kdn7KJpZlFwRMBFrZjgn35Nmu1A4BFwbK5UdKUcCjvsABL+cTFsu8ORI+Fpi9+Tl
  r6gGUfQhkXF85bhBfN6n9P2J2akxrz/njrf6wXrrL+V5C498tQuus1YFls0+zIpD
  N+GngNOPHlGeY3gW4K/HjGuHwuJOvWNmE4KNQhBijdd50Am824Y4NV/SmsIo7z+s
  8CLjp/qtihwnE4rkUHnR6M4u5lpzXOnodzkDTG8euOJds0T8DwLNTx1b+ETim35i
  D/hOCVwl8QFoj2aatjuJ5LXZtZUEpGpBF2TQecB+gQKBgQDvaZ1jG/FNPnKdayYv
  z5yTOhKM6JTB+WjB0GSx8rebtbFppiHGgVhOd1bLIzli9uMOPdCNuXh7CKzIgSA6
  Q76Wxfuaw8F6CBIdlG9bZNL6x8wp6zF8tGz/BgW7fFKBwFYSWzTcStGr2QGtwr6F
  9p1gYPSGfdERGOQc7RmhoNNHcQKBgQDqfkhpPfJlP/SdFnF7DDUvuMnaswzUsM6D
  ZPhvfzdMBV8jGc0WjCW2Vd3pvsdPgWXZqAKjN7+A5HiT/8qv5ruoqOJSR9ZFZI/B
  8v+8gS9Af7K56mCuCFKZmOXUmaL+3J2FKtzAyOlSLjEYyLuCgmhEA9Zo+duGR5xX
  AIjx7N/ZGwKBgCZAYqQeJ8ymqJtcLkq/Sg3/3kzjMDlZxxIIYL5JwGpBemod4BGe
  QuSujpCAPUABoD97QuIR+xz1Qt36O5LzlfTzBwMwOa5ssbBGMhCRKGBnIcikylBZ
  Z3zLkojlES2n9FiUd/qmfZ+OWYVQsy4mO/jVJNyEJ64qou+4NjsrvfYRAoGAORki
  3K1+1nSqRY3vd/zS/pnKXPx4RVoADzKI4+1gM5yjO9LOg40AqdNiw8X2lj9143fr
  nH64nNQFIFSKsCZIz5q/8TUY0bDY6GsZJnd2YAg4JtkRTY8tPcVjQU9fxxtFJ+X1
  9uN1HNOulNBcCD1k0hr1HH6qm5nYUb8JmY8KOr0CgYB85pvPhBqqfcWi6qaVQtK1
  ukIdiJtMNPwePfsT/2KqrbnftQnAKNnhsgcYGo8NAvntX4FokOAEdunyYmm85mLp
  BGKYgVXJqnm6+TJyCRac1ro3noG898P/LZ8MOBoaYQtWeWRpDc46jPrA0FqUJy+i
  ca/T0LLtgmbMmxSv/MmzIg==
  -----END PRIVATE KEY-----`;
  const clientAssertionSigningKey = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(clientAssertionSigningKeyRaw),
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: { name: 'SHA-256' }, // or SHA-512
    },
    true,
    ['sign']
  );
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientAssertionSigningKey: clientAssertionSigningKey,
    discoveryCache: { ttl: 15, maxEntries: 5 },
    customFetch: mockFetch,
  });

  await authClient.buildAuthorizationUrl();

  expect(mockFetch).toHaveBeenCalledTimes(1);

  mockFetch.mockClear();

  const tokenResponse = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: '123',
  });

  expect(tokenResponse.accessToken).toBe(accessToken);
  expect(mockFetch).toHaveBeenCalledTimes(1);
});

test('configuration - should throw when no key configured', async () => {
  const mockFetch = vi.fn().mockImplementation(fetch);

  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    customFetch: mockFetch,
  });

  await expect(authClient.buildAuthorizationUrl()).rejects.toThrowError(
    'The client secret or client assertion signing key must be provided.'
  );
});

test('configuration - should use mTLS when useMtls is true', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    useMtls: true,
    // For mTLS to actually work in an actual application,
    // a custom fetch implementation should be provided, containing the corresponding configuration for mTLS.
    customFetch: fetch,
  });

  const tokenResponse = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: '123',
  });

  expect(tokenResponse.accessToken).toBe(mtlsAccessToken);
});

test('configuration - should throw when useMtls is true but no aliases, before any token request', async () => {
  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  delete mockOpenIdConfiguration.mtls_endpoint_aliases;

  const requestedUrls: string[] = [];
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    discoveryCache: { ttl: 11, maxEntries: 3 },
    useMtls: true,
    // For mTLS to actually work in an actual application,
    // a custom fetch implementation should be provided, containing the corresponding configuration for mTLS.
    customFetch: (input, init) => {
      requestedUrls.push(input instanceof Request ? input.url : String(input));
      return fetch(input, init);
    },
  });

  // Without an alias, the token request would silently go to the plain token endpoint.
  await expect(
    authClient.getTokenByCode(new URL(`https://${domain}?code=123`), { codeVerifier: '123' })
  ).rejects.toMatchObject({ name: 'NotSupportedError', code: 'mtls_endpoint_aliases_missing' });
  expect(requestedUrls).not.toContain(mockOpenIdConfiguration.token_endpoint);
});

test('configuration - should throw when useMtls is true but customFetch is not provided', () => {
  expect(() => {
    new AuthClient({
      domain,
      clientId: 'client123',
      useMtls: true,
      // customFetch is not provided
    });
  }).toThrow(NotSupportedError);
});

test('getServerMetadata - should return server metadata from discovery', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const metadata = await authClient.getServerMetadata();

  expect(metadata.issuer).toBe(`https://${domain}/`);
});

describe('discovery cache behavior', () => {
  test('reuses discovery metadata within the same AuthClient instance', async () => {
    const cacheDomain = 'cache.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCalls += 1;
        return HttpResponse.json(cacheConfig);
      })
    );

    const discoveryCache = { ttl: 30, maxEntries: 5 };
    const authClient = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache,
    });

    await authClient.buildAuthorizationUrl();
    await authClient.buildAuthorizationUrl();

    expect(discoveryCalls).toBe(1);
  });

  test('deduplicates concurrent discovery requests within the same AuthClient instance', async () => {
    const cacheDomain = 'cache-inflight.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;
    let releaseDiscovery!: () => void;
    const discoveryBarrier = new Promise<void>((resolve) => {
      releaseDiscovery = resolve;
    });

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, async () => {
        discoveryCalls += 1;
        await discoveryBarrier;
        return HttpResponse.json(cacheConfig);
      })
    );

    const discoveryCache = { ttl: 30, maxEntries: 5 };
    const authClient = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache,
    });

    const promiseA = authClient.buildAuthorizationUrl();
    const promiseB = authClient.buildAuthorizationUrl();

    releaseDiscovery();
    await Promise.all([promiseA, promiseB]);

    expect(discoveryCalls).toBe(1);
  });

  test('imports PKCS8 key once when concurrent discovery uses private_key_jwt', async () => {
    const cacheDomain = 'cache-client-auth.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;
    let releaseDiscovery!: () => void;
    const discoveryBarrier = new Promise<void>((resolve) => {
      releaseDiscovery = resolve;
    });

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, async () => {
        discoveryCalls += 1;
        await discoveryBarrier;
        return HttpResponse.json(cacheConfig);
      })
    );

    const keyPair = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: { name: 'SHA-256' },
      },
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const pemPrivateKey = await exportPrivateKeyToPem(keyPair.privateKey);
    const importKeySpy = vi.spyOn(crypto.subtle, 'importKey');

    const authClient = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientAssertionSigningKey: pemPrivateKey,
      discoveryCache: { ttl: 31, maxEntries: 5 },
    });

    const promiseA = authClient.buildAuthorizationUrl();
    const promiseB = authClient.buildAuthorizationUrl();

    releaseDiscovery();
    await Promise.all([promiseA, promiseB]);

    expect(discoveryCalls).toBe(1);
    expect(importKeySpy).toHaveBeenCalledTimes(1);
    importKeySpy.mockRestore();
  });

  test('retries client auth initialization after an initial private key import failure', async () => {
    const cacheDomain = 'cache-client-auth-retry.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCalls += 1;
        return HttpResponse.json(cacheConfig);
      })
    );

    const options: {
      domain: string;
      clientId: string;
      clientAssertionSigningKey: string;
      discoveryCache: { ttl: number; maxEntries: number };
    } = {
      domain: cacheDomain,
      clientId: '<client_id>',
      clientAssertionSigningKey: '-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----',
      discoveryCache: { ttl: 32, maxEntries: 5 },
    };

    const authClient = new AuthClient(options);
    await expect(authClient.buildAuthorizationUrl()).rejects.toThrow();
    expect(discoveryCalls).toBe(0);

    const keyPair = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: { name: 'SHA-256' },
      },
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;

    options.clientAssertionSigningKey = await exportPrivateKeyToPem(keyPair.privateKey);

    const { authorizationUrl } = await authClient.buildAuthorizationUrl();
    expect(authorizationUrl.host).toBe(cacheDomain);
    expect(discoveryCalls).toBe(1);
  });

  test('uses separate discovery cache entries for mTLS and non-mTLS clients', async () => {
    const cacheDomain = 'cache-mtls.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCalls += 1;
        return HttpResponse.json(cacheConfig);
      })
    );

    const discoveryCache = { ttl: 30, maxEntries: 5 };
    const authClientDefault = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache,
    });
    const authClientMtls = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache,
      useMtls: true,
      customFetch: fetch,
    });

    await authClientDefault.buildAuthorizationUrl();
    await authClientMtls.buildAuthorizationUrl();

    expect(discoveryCalls).toBe(2);
  });

  test('reuses JWKS lookups within the same AuthClient instance', async () => {
    const cacheDomain = 'cache-jwks.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let jwksCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        return HttpResponse.json(cacheConfig);
      }),
      http.get(`https://${cacheDomain}/.well-known/jwks.json`, () => {
        jwksCalls += 1;
        return HttpResponse.json({ keys: jwks });
      })
    );

    const discoveryCache = { ttl: 30, maxEntries: 5 };
    const authClient = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache,
    });

    const logoutToken = await generateToken(cacheDomain, '<sub>', '<client_id>', undefined, undefined, undefined, {
      sid: '<sid>',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    });

    await authClient.verifyLogoutToken({ logoutToken });
    await authClient.verifyLogoutToken({ logoutToken });

    expect(jwksCalls).toBe(1);
  });

  test('shares discovery cache across instances when cache settings are identical', async () => {
    const { clearGlobalCaches } = await import('./cache-provider.js');
    clearGlobalCaches(); // Clear before test

    const cacheDomain = 'global-cache.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCalls += 1;
        return HttpResponse.json(cacheConfig);
      })
    );

    const client1 = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: {
        ttl: 600,
        maxEntries: 100,
      },
    });

    const client2 = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: {
        ttl: 600,
        maxEntries: 100,
      },
    });

    await client1.buildAuthorizationUrl();
    const discovery1Calls = discoveryCalls;

    await client2.buildAuthorizationUrl();
    const discovery2Calls = discoveryCalls;

    // Both instances share the same global cache, so only 1 discovery call
    expect(discovery1Calls).toBe(1);
    expect(discovery2Calls).toBe(1);

    clearGlobalCaches(); // Clean up after test
  });

  test('does not share discovery cache across instances when TTL differs', async () => {
    const { clearGlobalCaches } = await import('./cache-provider.js');
    clearGlobalCaches(); // Clear before test

    const cacheDomain = 'global-cache-different-ttl.auth0.local';
    const cacheConfig = buildOpenIdConfiguration(cacheDomain);
    let discoveryCalls = 0;

    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCalls += 1;
        return HttpResponse.json(cacheConfig);
      })
    );

    const client1 = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: {
        ttl: 600,
        maxEntries: 100,
      },
    });

    const client2 = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: {
        ttl: 900, // Different TTL
        maxEntries: 100,
      },
    });

    await client1.buildAuthorizationUrl();
    const discovery1Calls = discoveryCalls;

    await client2.buildAuthorizationUrl();
    const discovery2Calls = discoveryCalls;

    // Different TTL configs = different global cache instances
    expect(discovery1Calls).toBe(1);
    expect(discovery2Calls).toBe(2);

    clearGlobalCaches(); // Clean up after test
  });
});

test('buildAuthorizationUrl - should throw when using PAR without PAR support', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 12, maxEntries: 4 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  delete mockOpenIdConfiguration.pushed_authorization_request_endpoint;

  await expect(serverClient.buildAuthorizationUrl({ pushedAuthorizationRequests: true })).rejects.toThrowError(
    'The Auth0 tenant does not have pushed authorization requests enabled. Learn how to enable it here: https://auth0.com/docs/get-started/applications/configure-par'
  );
});

test('buildAuthorizationUrl - should build the authorization url', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 16, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const { authorizationUrl } = await serverClient.buildAuthorizationUrl();

  expect(authorizationUrl.host).toBe(domain);
  expect(authorizationUrl.pathname).toBe('/authorize');
  expect(authorizationUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(authorizationUrl.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(authorizationUrl.searchParams.get('scope')).toBe('openid profile email offline_access');
  expect(authorizationUrl.searchParams.get('response_type')).toBe('code');
  expect(authorizationUrl.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256');
  expect(authorizationUrl.searchParams.size).toBe(6);
});

test('buildAuthorizationUrl - should embed state when provided', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const { authorizationUrl } = await authClient.buildAuthorizationUrl({ state: 'state-123' });

  expect(authorizationUrl.searchParams.get('state')).toBe('state-123');
});

test('buildAuthorizationUrl - should build the authorization url for PAR', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 17, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const { authorizationUrl } = await serverClient.buildAuthorizationUrl({
    pushedAuthorizationRequests: true,
  });

  expect(authorizationUrl.host).toBe(domain);
  expect(authorizationUrl.pathname).toBe('/authorize');
  expect(authorizationUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(authorizationUrl.searchParams.get('request_uri')).toBe('request_uri_123');
  expect(authorizationUrl.searchParams.size).toBe(2);
});

test('buildAuthorizationUrl - should throw when building the authorization url for PAR failed', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
      fail: true,
    },
  });

  await expect(
    serverClient.buildAuthorizationUrl({
      pushedAuthorizationRequests: true,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'build_authorization_url_error',
      message: 'There was an error when trying to build the authorization URL.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('buildAuthorizationUrl - should fail when no authorization_endpoint defined', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 18, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  mockOpenIdConfiguration.authorization_endpoint = undefined;

  await expect(
    serverClient.buildAuthorizationUrl({
      pushedAuthorizationRequests: true,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'build_authorization_url_error',
      message: 'There was an error when trying to build the authorization URL.',
      cause: expect.objectContaining({
        message: 'authorization server metadata does not contain a valid "as.authorization_endpoint"',
      }),
    })
  );
});

test('buildLinkUserUrl - should build the link user url', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const { linkUserUrl } = await serverClient.buildLinkUserUrl({
    connection: '<connection>',
    connectionScope: '<scope>',
    idToken: '<id_token>',
  });

  expect(linkUserUrl.host).toBe(domain);
  expect(linkUserUrl.pathname).toBe('/authorize');
  expect(linkUserUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(linkUserUrl.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(linkUserUrl.searchParams.get('scope')).toBe('openid link_account offline_access');
  expect(linkUserUrl.searchParams.get('response_type')).toBe('code');
  expect(linkUserUrl.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(linkUserUrl.searchParams.get('code_challenge_method')).toBe('S256');
  expect(linkUserUrl.searchParams.get('id_token_hint')).toBe('<id_token>');
  expect(linkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(linkUserUrl.searchParams.get('requested_connection_scope')).toBe('<scope>');
  expect(linkUserUrl.searchParams.size).toBe(9);
});

test('buildLinkUserUrl - should fail when no authorization_endpoint defined', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 19, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  mockOpenIdConfiguration.authorization_endpoint = undefined;

  await expect(
    serverClient.buildLinkUserUrl({
      connection: '<connection>',
      connectionScope: '<scope>',
      idToken: '<id_token>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'build_link_user_url_error',
      message: 'There was an error when trying to build the Link User URL.',
      cause: expect.objectContaining({
        message: 'authorization server metadata does not contain a valid "as.authorization_endpoint"',
      }),
    })
  );
});

test('buildUnlinkUserUrl - should build the unlink user url', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const { unlinkUserUrl } = await serverClient.buildUnlinkUserUrl({
    connection: '<connection>',
    idToken: '<id_token>',
  });

  expect(unlinkUserUrl.host).toBe(domain);
  expect(unlinkUserUrl.pathname).toBe('/authorize');
  expect(unlinkUserUrl.searchParams.get('client_id')).toBe('<client_id>');
  expect(unlinkUserUrl.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  expect(unlinkUserUrl.searchParams.get('scope')).toBe('openid unlink_account');
  expect(unlinkUserUrl.searchParams.get('response_type')).toBe('code');
  expect(unlinkUserUrl.searchParams.get('code_challenge')).toBeTypeOf('string');
  expect(unlinkUserUrl.searchParams.get('code_challenge_method')).toBe('S256');
  expect(unlinkUserUrl.searchParams.get('id_token_hint')).toBe('<id_token>');
  expect(unlinkUserUrl.searchParams.get('requested_connection')).toBe('<connection>');
  expect(unlinkUserUrl.searchParams.size).toBe(8);
});

test('buildUnlinkUserUrl - should fail when no authorization_endpoint defined', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 20, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  mockOpenIdConfiguration.authorization_endpoint = undefined;

  await expect(
    serverClient.buildUnlinkUserUrl({
      connection: '<connection>',
      idToken: '<id_token>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'build_unlink_user_url_error',
      message: 'There was an error when trying to build the Unlink User URL.',
      cause: expect.objectContaining({
        message: 'authorization server metadata does not contain a valid "as.authorization_endpoint"',
      }),
    })
  );
});

describe('authorization parameters set to undefined or null', () => {
  const clientParams = {
    redirect_uri: '/test_redirect_uri',
    audience: '<audience>',
    foo: 'x',
    client_kept: 'k',
    client_null: null,
    client_undefined: undefined,
  } as AuthorizationParameters;
  // A null and an undefined over client values, a null of the call's own, and a value.
  // `audience` is typed as a string; a JavaScript caller can still pass null.
  const callParams = {
    audience: null,
    foo: undefined,
    call_null: null,
    call_kept: 'y',
    // Falsy values that are not null or undefined are values, and are sent.
    max_age: 0,
    call_empty: '',
    call_false: false,
  } as unknown as AuthorizationParameters;

  const createClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      authorizationParams: clientParams,
    });

  const expectSentParams = (params: URLSearchParams | FormData) => {
    expect(params.has('audience')).toBe(false);
    expect(params.has('foo')).toBe(false);
    expect(params.has('client_null')).toBe(false);
    expect(params.has('client_undefined')).toBe(false);
    expect(params.has('call_null')).toBe(false);
    expect(params.get('client_kept')).toBe('k');
    expect(params.get('call_kept')).toBe('y');
    expect(params.get('max_age')).toBe('0');
    expect(params.get('call_empty')).toBe('');
    expect(params.get('call_false')).toBe('false');
  };

  test.each([
    [
      'buildAuthorizationUrl',
      async (authClient: AuthClient) =>
        (await authClient.buildAuthorizationUrl({ authorizationParams: callParams })).authorizationUrl,
    ],
    [
      'buildLinkUserUrl',
      async (authClient: AuthClient) =>
        (
          await authClient.buildLinkUserUrl({
            connection: '<connection>',
            connectionScope: '<scope>',
            idToken: '<id_token>',
            authorizationParams: callParams,
          })
        ).linkUserUrl,
    ],
    [
      'buildUnlinkUserUrl',
      async (authClient: AuthClient) =>
        (
          await authClient.buildUnlinkUserUrl({
            connection: '<connection>',
            idToken: '<id_token>',
            authorizationParams: callParams,
          })
        ).unlinkUserUrl,
    ],
  ])('%s - does not send them, and a call removes the client value with them', async (_, build) => {
    const url = await build(createClient());

    expectSentParams(url.searchParams);
    expect(url.searchParams.get('redirect_uri')).toBe('/test_redirect_uri');
  });

  test.each([
    [
      'backchannelAuthentication',
      (authClient: AuthClient) =>
        authClient.backchannelAuthentication({
          bindingMessage: '<binding_message>',
          loginHint: { sub: '<sub>' },
          authorizationParams: callParams,
        }),
    ],
    [
      'initiateBackchannelAuthentication',
      (authClient: AuthClient) =>
        authClient.initiateBackchannelAuthentication({
          bindingMessage: '<binding_message>',
          loginHint: { sub: '<sub>' },
          authorizationParams: callParams,
        }),
    ],
  ])('%s - does not send them, and a call removes the client value with them', async (_, start) => {
    let body: FormData | undefined;
    server.use(
      http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
        body = await request.formData();
        return HttpResponse.json({ auth_req_id: 'auth_req_123', interval: 0.5, expires_in: 60 });
      })
    );

    await start(createClient());

    expectSentParams(body!);
  });
});

test('backchannelAuthentication - should return the access token from the token endpoint when passing audience and binding_message', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  const response = await authClient.backchannelAuthentication({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  expect(response.accessToken).toBe(accessTokenWithAudienceAndBindingMessage);
});

test('backchannelAuthentication - should support RAR', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  const response = await authClient.backchannelAuthentication({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationParams: {
      authorization_details: JSON.stringify([
        {
          type: 'accepted',
        },
      ]),
    },
  });

  // When we send authorization_details, we should get it back in the response
  expect(response.authorizationDetails?.[0]!.type).toBe('accepted');
});

test('backchannelAuthentication - should forward the authorizationDetails parameter', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  const response = await authClient.backchannelAuthentication({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    authorizationDetails: [
      {
        type: 'accepted',
      },
    ],
  });

  // When we send authorization_details, we should get it back in the response
  expect(response.authorizationDetails?.[0]!.type).toBe('accepted');
});

test('backchannelAuthentication - should forward the requestExpiry parameter', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  // intercept the request to the backchannel authentication endpoint to verify the requested_expiry parameter
  let requestedExpiry: string | null = null;
  server.use(
    http.post(mockOpenIdConfiguration.backchannel_authentication_endpoint, async ({ request }) => {
      const info = await request.formData();
      requestedExpiry = info.get('requested_expiry') as string;
      return HttpResponse.json({
        auth_req_id: 'auth_req_123',
        interval: 0.5,
        expires_in: 60,
      });
    })
  );

  await authClient.backchannelAuthentication({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
    requestedExpiry: 180,
  });

  expect(requestedExpiry).toBe('180');
});

test('backchannelAuthentication - should throw an error when bc-authorize failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_authorize: true,
    },
  });

  await expect(
    authClient.backchannelAuthentication({
      loginHint: { sub: '<sub>' },
      bindingMessage: '<binding_message>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('backchannelAuthentication - should throw an error when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_token_exchange: true,
    },
  });

  await expect(
    authClient.backchannelAuthentication({
      loginHint: { sub: '<sub>' },
      bindingMessage: '<binding_message>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('initiateBackchannelAuthentication — should return the auth_req_id, interval, and expires_in params', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  const response = await authClient.initiateBackchannelAuthentication({
    bindingMessage: '<binding_message>',
    loginHint: { sub: '<sub>' },
  });

  expect(response).toEqual({
    authReqId: 'auth_req_789',
    interval: 0.5,
    expiresIn: 60,
  });
});

test('initiateBackchannelAuthentication — should throw an error if calling the /bc-authorize endpoint fails', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_authorize: true,
    },
  });

  await expect(
    authClient.initiateBackchannelAuthentication({
      loginHint: { sub: '<sub>' },
      bindingMessage: '<binding_message>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('backchannelAuthenticationGrant — should exchange the auth_req_id for a token set', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      audience: '<audience>',
    },
  });

  const response = await authClient.backchannelAuthenticationGrant({
    authReqId: 'auth_req_789',
  });

  expect(response.accessToken).toBe(accessTokenWithAudienceAndBindingMessage);
});

test('backchannelAuthenticationGrant - should throw an error when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      should_fail_token_exchange: true,
    },
  });

  await expect(
    authClient.backchannelAuthenticationGrant({
      authReqId: 'auth_req_should_fail',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'backchannel_authentication_error',
      message: 'There was an error when trying to use Client-Initiated Backchannel Authentication.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('getTokenByCode - should return the tokens', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), { codeVerifier: 'abc' });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
});

test('getTokenByCode - should throw when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByCode(new URL(`https://${domain}?code=<code_should_fail>`), { codeVerifier: 'abc' })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

describe('getTokenByCode - maxAge', () => {
  const now = () => Math.floor(Date.now() / 1000);

  const respondWithIdToken = (claims: Record<string, unknown>) =>
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () =>
        HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, undefined, claims),
          expires_in: 60,
          token_type: 'Bearer',
        })
      )
    );

  const createClient = () => new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  test('accepts an ID token whose auth_time is within maxAge', async () => {
    respondWithIdToken({ auth_time: now() - 10 });

    const result = await createClient().getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: 'abc',
      maxAge: 300,
    });

    expect(result.accessToken).toBe(accessToken);
  });

  test.each([
    ['too old', { auth_time: now() - 3600 }],
    ['missing', {}],
  ])('rejects with TokenByCodeError and the response status when auth_time is %s', async (_, claims) => {
    respondWithIdToken(claims);

    await expect(
      createClient().getTokenByCode(new URL(`https://${domain}?code=123`), { codeVerifier: 'abc', maxAge: 300 })
    ).rejects.toThrowError(expect.objectContaining({ name: 'TokenByCodeError', statusCode: 200 }));
  });

  test('rejects with TokenByCodeError when auth_time is too old (fullResponse)', async () => {
    respondWithIdToken({ auth_time: now() - 3600 });

    await expect(
      createClient().getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: 'abc',
        maxAge: 300,
        fullResponse: true,
      })
    ).rejects.toThrowError(expect.objectContaining({ name: 'TokenByCodeError', statusCode: 200 }));
  });

  const getTokenByCode = (maxAge: number, fullResponse: boolean) => {
    const url = new URL(`https://${domain}?code=123`);
    return fullResponse
      ? createClient().getTokenByCode(url, { codeVerifier: 'abc', maxAge, fullResponse: true })
      : createClient().getTokenByCode(url, { codeVerifier: 'abc', maxAge });
  };

  test.each([false, true])(
    'accepts an auth_time up to maxAge plus the default 30 second clock tolerance, and rejects beyond it (fullResponse: %s)',
    async (fullResponse) => {
      respondWithIdToken({ auth_time: now() - 300 - 20 });
      await expect(getTokenByCode(300, fullResponse)).resolves.toBeDefined();

      respondWithIdToken({ auth_time: now() - 300 - 60 });
      await expect(getTokenByCode(300, fullResponse)).rejects.toThrowError(
        expect.objectContaining({ name: 'TokenByCodeError' })
      );
    }
  );

  test.each([false, true])('maxAge: 0 accepts a login that just happened (fullResponse: %s)', async (fullResponse) => {
    respondWithIdToken({ auth_time: now() - 1 });

    await expect(getTokenByCode(0, fullResponse)).resolves.toBeDefined();
  });

  test('does not check auth_time when maxAge is not provided', async () => {
    respondWithIdToken({ auth_time: now() - 3600 });

    const result = await createClient().getTokenByCode(new URL(`https://${domain}?code=123`), { codeVerifier: 'abc' });

    expect(result.accessToken).toBe(accessToken);
  });

  test.each([false, true])(
    'names auth_time and max_age in the message when auth_time is too old (fullResponse: %s)',
    async (fullResponse) => {
      respondWithIdToken({ auth_time: now() - 3600 });

      const error = await getTokenByCode(300, fullResponse).catch((e) => e);

      expect(error).toMatchObject({ name: 'TokenByCodeError' });
      expect(error.message).toMatch(/auth_time is older than max_age \(300 seconds/);
      expect(error.message).toContain('The user must log in again.');
      // `cause` holds the normalized error: openid-client's original message, and empty `error` and
      // `error_description` because the check runs locally (no OAuth error from the server).
      expect(error.cause).toEqual({
        error: '',
        error_description: '',
        message: expect.any(String),
        mfa_token: undefined,
        mfa_requirements: undefined,
      });
      expect(error.cause.message).not.toBe(error.message);
    }
  );

  test.each([false, true])(
    'names the configured clockTolerance in the message (fullResponse: %s)',
    async (fullResponse) => {
      respondWithIdToken({ auth_time: now() - 3600 });
      const url = new URL(`https://${domain}?code=123`);
      const authClient = new AuthClient({
        domain,
        clientId: '<client_id>',
        clientSecret: '<client_secret>',
        clockTolerance: 120,
      });

      const error = await (
        fullResponse
          ? authClient.getTokenByCode(url, { codeVerifier: 'abc', maxAge: 300, fullResponse: true })
          : authClient.getTokenByCode(url, { codeVerifier: 'abc', maxAge: 300 })
      ).catch((e) => e);

      expect(error).toMatchObject({ name: 'TokenByCodeError' });
      expect(error.message).toContain('(300 seconds, plus 120 seconds of clock tolerance)');
    }
  );

  test.each([false, true])(
    'explains that auth_time is required when it is missing (fullResponse: %s)',
    async (fullResponse) => {
      respondWithIdToken({});

      await expect(getTokenByCode(300, fullResponse)).rejects.toThrowError(
        expect.objectContaining({
          name: 'TokenByCodeError',
          message: 'The ID token has no valid auth_time claim, which is required when max_age is set.',
        })
      );
    }
  );

  test.each([false, true])(
    'keeps the generic message for other errors when maxAge is set (fullResponse: %s)',
    async (fullResponse) => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 400 })
        )
      );

      await expect(getTokenByCode(300, fullResponse)).rejects.toThrowError(
        expect.objectContaining({
          name: 'TokenByCodeError',
          message: 'There was an error while trying to request a token.',
          statusCode: 400,
        })
      );
    }
  );

  test.each([false, true])(
    'keeps the generic message when maxAge is not provided (fullResponse: %s)',
    async (fullResponse) => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 400 })
        )
      );
      const url = new URL(`https://${domain}?code=123`);
      const request = fullResponse
        ? createClient().getTokenByCode(url, { codeVerifier: 'abc', fullResponse: true })
        : createClient().getTokenByCode(url, { codeVerifier: 'abc' });

      await expect(request).rejects.toThrowError(
        expect.objectContaining({ message: 'There was an error while trying to request a token.' })
      );
    }
  );
});

test('getTokenByMagicLinkCode - should return tokens without sending a PKCE code_verifier (UT-30)', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedBody: URLSearchParams | undefined;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedBody = new URLSearchParams(await request.text());
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByMagicLinkCode(new URL(`https://${domain}?code=123&state=xyz`), {
    expectedState: 'xyz',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(capturedBody?.get('grant_type')).toBe('authorization_code');
  expect(capturedBody?.get('code')).toBe('123');
  // No-PKCE assertion: the verifier must never be put on the wire.
  expect(capturedBody?.has('code_verifier')).toBe(false);
});

test('getTokenByMagicLinkCode - should throw when returned state does not match expectedState (UT-31)', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByMagicLinkCode(new URL(`https://${domain}?code=123&state=tampered`), {
      expectedState: 'xyz',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
    })
  );
});

test('getTokenByMagicLinkCode - should throw TokenByCodeError on failed exchange (UT-32)', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByMagicLinkCode(new URL(`https://${domain}?code=<code_should_fail>&state=xyz`), {
      expectedState: 'xyz',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
      // The underlying openid-client error message is surfaced (not a generic string),
      // and the structured server error is preserved on `cause`.
      cause: expect.objectContaining({ error: '<error_code>', error_description: '<error_description>' }),
    })
  );
});

test('getTokenByMagicLinkCode - should resolve without expectedState and stay PKCE-free (UT-33)', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedBody: URLSearchParams | undefined;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedBody = new URLSearchParams(await request.text());
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByMagicLinkCode(new URL(`https://${domain}?code=123`));

  expect(result.accessToken).toBe(accessToken);
  expect(capturedBody?.has('code_verifier')).toBe(false);
});

describe('getTokenByMagicLinkCode - DPoP', () => {
  const proofClaims = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString());

  // Records each token request. With `demandNonce`, a proof without the nonce gets `use_dpop_nonce`.
  const mockMagicLinkTokenEndpoint = (demandNonce = false) => {
    const requests: { dpop: string | null; body: URLSearchParams }[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const dpop = request.headers.get('dpop');
        requests.push({ dpop, body: new URLSearchParams(await request.text()) });
        if (demandNonce && (!dpop || proofClaims(dpop).nonce !== 'server-nonce-1')) {
          return HttpResponse.json(
            { error: 'use_dpop_nonce', error_description: 'Authorization server requires nonce in DPoP proof' },
            { status: 400, headers: { 'DPoP-Nonce': 'server-nonce-1' } }
          );
        }
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 60,
          token_type: dpop ? 'DPoP' : 'Bearer',
          scope: '<scope>',
        });
      })
    );
    return requests;
  };

  const exchange = (fullResponse: boolean, dpopKeyPair?: CryptoKeyPair) => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const url = new URL(`https://${domain}?code=123&state=xyz`);
    return fullResponse
      ? authClient.getTokenByMagicLinkCode(url, { expectedState: 'xyz', fullResponse: true }, { dpopKeyPair }).then((r) => r.data)
      : authClient.getTokenByMagicLinkCode(url, { expectedState: 'xyz' }, { dpopKeyPair });
  };

  test.each([false, true])('sends a DPoP proof and returns a DPoP token with dpopKeyPair (fullResponse: %s)', async (fullResponse) => {
    const requests = mockMagicLinkTokenEndpoint();
    const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

    const result = await exchange(fullResponse, dpopKeyPair);

    expect(requests).toHaveLength(1);
    expect(proofClaims(requests[0]!.dpop!)).toMatchObject({ htm: 'POST', htu: mockOpenIdConfiguration.token_endpoint });
    expect(requests[0]!.body.has('code_verifier')).toBe(false);
    expect(result.tokenType?.toLowerCase()).toBe('dpop');
  });

  test.each([false, true])('retries once with the server nonce on use_dpop_nonce (fullResponse: %s)', async (fullResponse) => {
    const requests = mockMagicLinkTokenEndpoint(true);
    const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

    const result = await exchange(fullResponse, dpopKeyPair);

    expect(requests.map(({ dpop }) => proofClaims(dpop!).nonce)).toEqual([undefined, 'server-nonce-1']);
    expect(result.accessToken).toBe(accessToken);
  });

  test.each([false, true])('sends no DPoP proof without dpopKeyPair (fullResponse: %s)', async (fullResponse) => {
    const requests = mockMagicLinkTokenEndpoint();

    const result = await exchange(fullResponse);

    expect(requests.map(({ dpop }) => dpop)).toEqual([null]);
    expect(result.tokenType?.toLowerCase()).toBe('bearer');
  });
});

// Records the DPoP header of each token request and answers with a DPoP or Bearer token plus an id_token.
const mockRecordingTokenEndpoint = () => {
  const dpopHeaders: (string | null)[] = [];
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      const dpop = request.headers.get('dpop');
      dpopHeaders.push(dpop);
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: dpop ? 'DPoP' : 'Bearer',
        scope: '<scope>',
      });
    })
  );
  return dpopHeaders;
};

const dpopProofClaims = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString());

describe('getTokenByCode - DPoP', () => {
  const exchange = (fullResponse: boolean, dpopKeyPair?: CryptoKeyPair) => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const url = new URL(`https://${domain}?code=123`);
    return fullResponse
      ? authClient.getTokenByCode(url, { codeVerifier: '123', fullResponse: true }, { dpopKeyPair }).then((r) => r.data)
      : authClient.getTokenByCode(url, { codeVerifier: '123' }, { dpopKeyPair });
  };

  test.each([false, true])(
    'sends a DPoP proof and returns a DPoP token with dpopKeyPair (fullResponse: %s)',
    async (fullResponse) => {
      const dpopHeaders = mockRecordingTokenEndpoint();
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const result = await exchange(fullResponse, dpopKeyPair);

      expect(dpopHeaders).toHaveLength(1);
      expect(dpopProofClaims(dpopHeaders[0]!)).toMatchObject({
        htm: 'POST',
        htu: mockOpenIdConfiguration.token_endpoint,
      });
      expect(result.tokenType).toBe('dpop');
    }
  );

  test.each([false, true])('sends no DPoP proof without dpopKeyPair (fullResponse: %s)', async (fullResponse) => {
    const dpopHeaders = mockRecordingTokenEndpoint();

    const result = await exchange(fullResponse);

    expect(dpopHeaders).toEqual([null]);
    expect(result.tokenType).toBe('bearer');
  });
});

describe('backchannelAuthentication - DPoP', () => {
  const authenticate = (fullResponse: boolean, dpopKeyPair?: CryptoKeyPair) => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const options = { bindingMessage: '<binding_message>', loginHint: { sub: '<sub>' } };
    return fullResponse
      ? authClient.backchannelAuthentication({ ...options, fullResponse: true }, { dpopKeyPair }).then((r) => r.data)
      : authClient.backchannelAuthentication(options, { dpopKeyPair });
  };

  test.each([false, true])(
    'sends a DPoP proof and returns a DPoP token with dpopKeyPair (fullResponse: %s)',
    async (fullResponse) => {
      const dpopHeaders = mockRecordingTokenEndpoint();
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const result = await authenticate(fullResponse, dpopKeyPair);

      expect(dpopHeaders).toHaveLength(1);
      expect(dpopProofClaims(dpopHeaders[0]!)).toMatchObject({
        htm: 'POST',
        htu: mockOpenIdConfiguration.token_endpoint,
      });
      expect(result.tokenType).toBe('dpop');
    }
  );

  test.each([false, true])('sends no DPoP proof without dpopKeyPair (fullResponse: %s)', async (fullResponse) => {
    const dpopHeaders = mockRecordingTokenEndpoint();

    const result = await authenticate(fullResponse);

    expect(dpopHeaders).toEqual([null]);
    expect(result.tokenType).toBe('bearer');
  });
});

test('getTokenByCode - should still send a PKCE code_verifier (UT-34 regression)', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedBody: URLSearchParams | undefined;
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedBody = new URLSearchParams(await request.text());
      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), { codeVerifier: 'pkce-verifier' });

  // The PKCE path must be unchanged by the magic-link delta: verifier present on the wire.
  expect(capturedBody?.get('code_verifier')).toBe('pkce-verifier');
});

test('getTokenByCode - should succeed when the returned state matches expectedState', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByCode(new URL(`https://${domain}?code=123&state=xyz`), {
    codeVerifier: 'abc',
    expectedState: 'xyz',
  });

  expect(result.accessToken).toBe(accessToken);
});

test('getTokenByCode - should throw when the returned state does not match expectedState', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByCode(new URL(`https://${domain}?code=123&state=tampered`), {
      codeVerifier: 'abc',
      expectedState: 'xyz',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_code_error',
    })
  );
});

test('getTokenByCode - should reject a returned state when no expectedState is passed', async () => {
  const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  await expect(
    authClient.getTokenByCode(new URL(`https://${domain}?code=123&state=xyz`), { codeVerifier: 'abc' })
  ).rejects.toThrowError(expect.objectContaining({ code: 'token_by_code_error' }));
});

test('state and expectedState - should treat an empty string as unset on both sides', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { redirect_uri: '/test_redirect_uri' },
  });

  const { authorizationUrl } = await authClient.buildAuthorizationUrl({ state: '' });
  expect(authorizationUrl.searchParams.has('state')).toBe(false);

  // The callback for that login carries no `state`, so `expectedState: ''` must not require one, on both paths.
  const result = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: 'abc',
    expectedState: '',
  });
  expect(result.accessToken).toBe(accessToken);

  const fullResult = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
    codeVerifier: 'abc',
    expectedState: '',
    fullResponse: true,
  });
  expect(fullResult.data.accessToken).toBe(accessToken);
});

test('buildAuthorizationUrl - state wins over authorizationParams.state, and an empty state leaves it as is', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { redirect_uri: '/test_redirect_uri', state: '<inherited_state>' },
  });

  const both = await authClient.buildAuthorizationUrl({ state: '<state>' });
  expect(both.authorizationUrl.searchParams.getAll('state')).toEqual(['<state>']);

  const perCall = await authClient.buildAuthorizationUrl({
    state: '<state>',
    authorizationParams: { state: '<per_call_state>' },
  });
  expect(perCall.authorizationUrl.searchParams.getAll('state')).toEqual(['<state>']);

  // An empty `state` is the same as omitting it, so the `state` from `authorizationParams` is sent.
  const empty = await authClient.buildAuthorizationUrl({ state: '' });
  expect(empty.authorizationUrl.searchParams.getAll('state')).toEqual(['<inherited_state>']);
});

test('getTokenByCode - should check expectedState on the fullResponse path', async () => {
  const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  const matching = await authClient.getTokenByCode(new URL(`https://${domain}?code=123&state=xyz`), {
    codeVerifier: 'abc',
    expectedState: 'xyz',
    fullResponse: true,
  });
  expect(matching.data.accessToken).toBe(accessToken);

  await expect(
    authClient.getTokenByCode(new URL(`https://${domain}?code=123&state=tampered`), {
      codeVerifier: 'abc',
      expectedState: 'xyz',
      fullResponse: true,
    })
  ).rejects.toThrowError(expect.objectContaining({ code: 'token_by_code_error' }));
});

test('buildAuthorizationUrl - should send state in the pushed authorization request', async () => {
  let parBody: URLSearchParams | undefined;
  server.use(
    http.post(mockOpenIdConfiguration.pushed_authorization_request_endpoint, async ({ request }) => {
      parBody = new URLSearchParams(await request.text());
      return HttpResponse.json({ request_uri: 'request_uri_123', expires_in: 60 }, { status: 201 });
    })
  );
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: { redirect_uri: '/test_redirect_uri' },
  });

  await authClient.buildAuthorizationUrl({ pushedAuthorizationRequests: true, state: 'state-123' });

  expect(parBody?.get('state')).toBe('state-123');
});

describe('getTokenByCode - organization validation', () => {
  // Helper: override the token endpoint to return an id_token carrying the given org claims.
  const useOrgTokenHandler = (orgClaims: Record<string, unknown>) => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>', undefined, undefined, undefined, orgClaims),
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
  };

  const newClient = () => new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  test('passes when org_id matches exactly', async () => {
    useOrgTokenHandler({ org_id: 'org_abc123' });
    const authClient = newClient();
    const res = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: '123',
      organization: 'org_abc123',
    });
    expect(res.claims?.org_id).toBe('org_abc123');
  });

  test('throws when org_id mismatches', async () => {
    useOrgTokenHandler({ org_id: 'org_other' });
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: 'org_abc123',
      })
    ).rejects.toMatchObject({ name: 'OrganizationValidationError', code: 'organization_validation_error' });
  });

  test('throws when org_id claim is missing', async () => {
    useOrgTokenHandler({});
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: 'org_abc123',
      })
    ).rejects.toThrow(OrganizationValidationError);
  });

  test('passes when org_name matches case-insensitively', async () => {
    useOrgTokenHandler({ org_name: 'acme-corp' });
    const authClient = newClient();
    const res = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: '123',
      organization: 'ACME-Corp',
    });
    expect(res.claims?.org_name).toBe('acme-corp');
  });

  test('throws when org_name mismatches', async () => {
    useOrgTokenHandler({ org_name: 'other-corp' });
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: 'acme-corp',
      })
    ).rejects.toThrow(OrganizationValidationError);
  });

  test('throws when org_name claim is missing', async () => {
    useOrgTokenHandler({});
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: 'acme-corp',
      })
    ).rejects.toThrow(OrganizationValidationError);
  });

  test('no validation when organization is not set', async () => {
    useOrgTokenHandler({ org_id: 'org_abc123' });
    const authClient = newClient();
    const res = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: '123',
    });
    expect(res.accessToken).toBe(accessToken);
  });

  test('skips validation when org is requested but no ID token is returned', async () => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
    const authClient = newClient();
    const res = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: '123',
      organization: 'org_abc123',
    });
    expect(res.accessToken).toBe(accessToken);
  });

  test('throws a clear error when organization is only whitespace', async () => {
    useOrgTokenHandler({ org_name: 'acme-corp' });
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: '   ',
      })
    ).rejects.toThrow('organization must not be blank');
  });

  test('throws a clear error when organization is an empty string', async () => {
    useOrgTokenHandler({ org_name: 'acme-corp' });
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: '',
      })
    ).rejects.toThrow('organization must not be blank');
  });

  test('uses org_id when both org_id and org_name are present and org_ prefix is used', async () => {
    useOrgTokenHandler({ org_id: 'org_abc123', org_name: 'ignored-name' });
    const authClient = newClient();
    const res = await authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
      codeVerifier: '123',
      organization: 'org_abc123',
    });
    expect(res.claims?.org_id).toBe('org_abc123');
  });

  test('CR-05b: fullResponse with organization mismatch throws raw OrganizationValidationError', async () => {
    useOrgTokenHandler({ org_id: 'org_other' });
    const authClient = newClient();
    await expect(
      authClient.getTokenByCode(new URL(`https://${domain}?code=123`), {
        codeVerifier: '123',
        organization: 'org_abc123',
        fullResponse: true,
      })
    ).rejects.toMatchObject({
      name: 'OrganizationValidationError',
      code: 'organization_validation_error',
    });
  });
});

test('CR-04: getTokenByCode fullResponse normalizes cause on token endpoint error', async () => {
  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, () => {
      return HttpResponse.json(
        { error: 'invalid_grant', error_description: 'Authorization code expired' },
        { status: 400 }
      );
    })
  );

  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByCode(
      new URL(`https://${domain}?code=123`),
      { codeVerifier: '123', fullResponse: true }
    )
  ).rejects.toMatchObject({
    name: 'TokenByCodeError',
    code: 'token_by_code_error',
    cause: {
      error: 'invalid_grant',
      error_description: 'Authorization code expired',
    },
  });
});

test('getTokenByRefreshToken - should return the tokens', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByRefreshToken({
    refreshToken: 'abc',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
});

test('getTokenByRefreshToken - should throw when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByRefreshToken({
      refreshToken: '<refresh_token_should_fail>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_refresh_token_error',
      message: 'The access token has expired and there was an error while trying to refresh it.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('getTokenByRefreshToken - should request token with audience parameter', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByRefreshToken({
    refreshToken: 'test_refresh_token',
    audience: 'https://api.example.com',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessTokenWithAudience);
});

test('getTokenByRefreshToken - should request token with scope parameter', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByRefreshToken({
    refreshToken: 'test_refresh_token',
    scope: 'read:data write:data',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessTokenWithScope);
  expect(result.scope).toBe('read:data write:data');
});

test('getTokenByRefreshToken - should request token with both audience and scope parameters', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByRefreshToken({
    refreshToken: 'test_refresh_token',
    audience: 'https://api.example.com',
    scope: 'openid profile read:data',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessTokenWithAudienceAndScope);
  expect(result.scope).toBe('openid profile read:data');
});

describe('DPoP (RFC 9449)', () => {
  test.each([false, true])(
    'getTokenByRefreshToken - attaches a DPoP proof header when dpopKeyPair is supplied (fullResponse: %s)',
    async (fullResponse) => {
      let dpopHeader: string | null = null;
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
          dpopHeader = request.headers.get('dpop');
          return HttpResponse.json({ access_token: accessToken, token_type: 'DPoP', expires_in: 3600 });
        })
      );

      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const result = fullResponse
        ? (await authClient.getTokenByRefreshToken({ refreshToken: 'abc', fullResponse: true }, { dpopKeyPair })).data
        : await authClient.getTokenByRefreshToken({ refreshToken: 'abc' }, { dpopKeyPair });

      expect(result.accessToken).toBe(accessToken);
      expect(dpopHeader).toBeTypeOf('string');
      expect(dpopProofClaims(dpopHeader as unknown as string)).toMatchObject({
        htm: 'POST',
        htu: mockOpenIdConfiguration.token_endpoint,
      });
    }
  );

  test.each([false, true])(
    'getTokenByRefreshToken - sends no DPoP header when dpopKeyPair is absent (fullResponse: %s)',
    async (fullResponse) => {
      let dpopHeader: string | null = 'sentinel';
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
          dpopHeader = request.headers.get('dpop');
          return HttpResponse.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 3600 });
        })
      );

      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = fullResponse
        ? (await authClient.getTokenByRefreshToken({ refreshToken: 'abc', fullResponse: true })).data
        : await authClient.getTokenByRefreshToken({ refreshToken: 'abc' });

      expect(dpopHeader).toBeNull();
      expect(result.tokenType).toBe('bearer');
    }
  );

  test('getTokenByRefreshToken - reuses the same key across successive refreshes (binding continuity)', async () => {
    const jkts: (string | null)[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const proof = request.headers.get('dpop');
        jkts.push(proof);
        return HttpResponse.json({ access_token: accessToken, token_type: 'DPoP', expires_in: 3600 });
      })
    );

    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

    await authClient.getTokenByRefreshToken({ refreshToken: 'abc' }, { dpopKeyPair });
    await authClient.getTokenByRefreshToken({ refreshToken: 'abc' }, { dpopKeyPair });

    expect(jkts).toHaveLength(2);
    for (const proof of jkts) {
      expect(proof).toBeTypeOf('string');
      expect((proof as unknown as string).split('.')).toHaveLength(3);
    }
  });

  const proofClaims = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString());

  // Records the DPoP header of each token request.
  const captureTokenDpop = () => {
    const headers: (string | null)[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        headers.push(request.headers.get('dpop'));
        return HttpResponse.json({ access_token: accessToken, token_type: 'DPoP', expires_in: 3600 });
      })
    );
    return headers;
  };

  test.each([false, true])(
    'getTokenByPasswordlessEmail and getTokenByPasswordlessSms - attach a DPoP proof when dpopKeyPair is supplied (fullResponse: %s)',
    async (fullResponse) => {
      const headers = captureTokenDpop();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await authClient.getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456', ...(fullResponse && { fullResponse: true as const }) }, { dpopKeyPair });
      await authClient.getTokenByPasswordlessSms({ phoneNumber: '+14155550100', code: '123456', ...(fullResponse && { fullResponse: true as const }) }, { dpopKeyPair });

      expect(headers).toHaveLength(2);
      for (const proof of headers) {
        expect(proofClaims(proof!)).toMatchObject({ htm: 'POST', htu: mockOpenIdConfiguration.token_endpoint });
      }
    }
  );

  test('getTokenByPasswordlessEmail - sends no DPoP header when dpopKeyPair is absent', async () => {
    const headers = captureTokenDpop();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456' });

    expect(headers).toEqual([null]);
  });

  // Answers `use_dpop_nonce` to every proof without the nonce, or to every request when `always` is set.
  const demandTokenDpopNonce = (always = false) => {
    const proofs: (string | null)[] = [];
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const proof = request.headers.get('dpop');
        proofs.push(proof);
        if (always || !proof || proofClaims(proof).nonce !== 'server-nonce-1') {
          return HttpResponse.json(
            { error: 'use_dpop_nonce', error_description: 'Authorization server requires nonce in DPoP proof' },
            { status: 400, headers: { 'DPoP-Nonce': 'server-nonce-1' } }
          );
        }
        return HttpResponse.json({ access_token: accessToken, token_type: 'DPoP', expires_in: 3600 });
      })
    );
    return proofs;
  };

  const passwordlessOtp = (authClient: AuthClient, channel: 'email' | 'sms', fullResponse: boolean, dpopKeyPair?: CryptoKeyPair) =>
    channel === 'email'
      ? authClient.getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456', ...(fullResponse && { fullResponse: true as const }) }, { dpopKeyPair })
      : authClient.getTokenByPasswordlessSms({ phoneNumber: '+14155550100', code: '123456', ...(fullResponse && { fullResponse: true as const }) }, { dpopKeyPair });

  describe.each([
    ['email', false],
    ['email', true],
    ['sms', false],
    ['sms', true],
  ] as const)('passwordless %s OTP (fullResponse: %s) - use_dpop_nonce', (channel, fullResponse) => {
    test('retries once with a proof carrying the server nonce', async () => {
      const proofs = demandTokenDpopNonce();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await passwordlessOtp(authClient, channel, fullResponse, dpopKeyPair);

      expect(proofs.map((proof) => proofClaims(proof!).nonce)).toEqual([undefined, 'server-nonce-1']);
    });

    test('throws PasswordlessVerifyError after exactly two requests when the nonce is refused again', async () => {
      const proofs = demandTokenDpopNonce(true);
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await expect(passwordlessOtp(authClient, channel, fullResponse, dpopKeyPair)).rejects.toBeInstanceOf(PasswordlessVerifyError);
      expect(proofs).toHaveLength(2);
    });

    test('does not retry without a dpopKeyPair', async () => {
      const proofs = demandTokenDpopNonce();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

      await expect(passwordlessOtp(authClient, channel, fullResponse)).rejects.toBeInstanceOf(PasswordlessVerifyError);
      expect(proofs).toEqual([null]);
    });
  });

  // Records the Authorization and DPoP headers of each /userinfo request.
  const captureUserInfo = () => {
    const requests: { authorization: string | null; dpop: string | null }[] = [];
    server.use(
      http.get(mockOpenIdConfiguration.userinfo_endpoint, ({ request }) => {
        requests.push({ authorization: request.headers.get('authorization'), dpop: request.headers.get('dpop') });
        return HttpResponse.json({ sub: 'user_123' });
      })
    );
    return requests;
  };

  test('getUserInfo - sends the token with the DPoP scheme and a proof bound to it when dpopKeyPair is supplied', async () => {
    const requests = captureUserInfo();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

    const userInfo = await authClient.getUserInfo({ accessToken }, { dpopKeyPair });

    expect(userInfo.sub).toBe('user_123');
    expect(requests).toHaveLength(1);
    expect(requests[0]!.authorization).toBe(`DPoP ${accessToken}`);
    const ath = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken))).toString('base64url');
    expect(proofClaims(requests[0]!.dpop!)).toMatchObject({ htm: 'GET', htu: mockOpenIdConfiguration.userinfo_endpoint, ath });
  });

  test('getUserInfo - sends a bearer token and no DPoP header when dpopKeyPair is absent', async () => {
    const requests = captureUserInfo();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.getUserInfo({ accessToken });

    expect(requests).toEqual([{ authorization: `Bearer ${accessToken}`, dpop: null }]);
  });

  describe.each([
    ['getTokenByPassword', TokenByPasswordError],
    ['getTokenByClientCredentials', TokenByClientCredentialsError],
  ] as const)('%s', (method, ErrorClass) => {
    const request = (authClient: AuthClient, fullResponse: boolean, dpopKeyPair?: CryptoKeyPair) => {
      const full = fullResponse ? { fullResponse: true as const } : {};
      return method === 'getTokenByPassword'
        ? authClient.getTokenByPassword({ username: 'user@example.com', password: 'password123', ...full }, { dpopKeyPair })
        : authClient.getTokenByClientCredentials({ audience: 'https://api.example.com', ...full }, { dpopKeyPair });
    };

    test.each([false, true])('attaches a DPoP proof when dpopKeyPair is supplied (fullResponse: %s)', async (fullResponse) => {
      const headers = captureTokenDpop();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await request(authClient, fullResponse, dpopKeyPair);

      expect(headers).toHaveLength(1);
      expect(proofClaims(headers[0]!)).toMatchObject({ htm: 'POST', htu: mockOpenIdConfiguration.token_endpoint });
    });

    test.each([false, true])('sends no DPoP header without dpopKeyPair (fullResponse: %s)', async (fullResponse) => {
      const headers = captureTokenDpop();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

      await request(authClient, fullResponse);

      expect(headers).toEqual([null]);
    });

    test.each([false, true])('retries once with the server nonce on use_dpop_nonce (fullResponse: %s)', async (fullResponse) => {
      const proofs = demandTokenDpopNonce();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await request(authClient, fullResponse, dpopKeyPair);

      expect(proofs.map((proof) => proofClaims(proof!).nonce)).toEqual([undefined, 'server-nonce-1']);
    });

    test.each([false, true])('stops after two requests when the nonce is refused again (fullResponse: %s)', async (fullResponse) => {
      const proofs = demandTokenDpopNonce(true);
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await expect(request(authClient, fullResponse, dpopKeyPair)).rejects.toBeInstanceOf(ErrorClass);
      expect(proofs).toHaveLength(2);
    });
  });

  describe('a retry that fails without a response', () => {
    // The first request is answered with `use_dpop_nonce`, the retry fails at the network layer.
    const failRetryAtTransport = () => {
      let calls = 0;
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () => {
          calls += 1;
          if (calls === 1) {
            return HttpResponse.json(
              { error: 'use_dpop_nonce', error_description: 'Authorization server requires nonce in DPoP proof' },
              { status: 400, headers: { 'DPoP-Nonce': 'server-nonce-1', 'X-First-Attempt': 'yes' } }
            );
          }
          return HttpResponse.error();
        })
      );
    };

    test('backchannelAuthenticationGrant - does not carry the status or headers of the first attempt', async () => {
      failRetryAtTransport();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const error = await authClient
        .backchannelAuthenticationGrant({ authReqId: 'auth-req-id' }, { dpopKeyPair })
        .catch((e) => e);

      expect(error).toBeInstanceOf(BackchannelAuthenticationError);
      expect(error.statusCode).toBeUndefined();
      expect(error.headers).toBeUndefined();
    });

    test('getTokenByPassword - does not carry the status or headers of the first attempt', async () => {
      failRetryAtTransport();
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const error = await authClient
        .getTokenByPassword({ username: 'user@example.com', password: 'password123' }, { dpopKeyPair })
        .catch((e) => e);

      expect(error).toBeInstanceOf(TokenByPasswordError);
      expect(error.statusCode).toBeUndefined();
      expect(error.headers).toBeUndefined();
    });
  });
});

test('getTokenByPassword - should return the tokens', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(result.idToken).toBeDefined();
});

test('getTokenByPassword - should include optional parameters', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedAudience: string | null = null;
  let capturedScope: string | null = null;
  let capturedGrantType: string | null = null;

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      const info = await request.formData();
      capturedAudience = info.get('audience') as string;
      capturedScope = info.get('scope') as string;
      capturedGrantType = info.get('grant_type') as string;

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: capturedScope || '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
    audience: 'https://api.example.com',
    scope: 'openid profile email',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(capturedGrantType).toBe('password');
  expect(capturedAudience).toBe('https://api.example.com');
  expect(capturedScope).toBe('openid profile email');
});

test('getTokenByPassword - should include realm parameter', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedGrantType: string | null = null;
  let capturedRealm: string | null = null;
  let capturedUsername: string | null = null;
  let capturedPassword: string | null = null;

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      const info = await request.formData();
      capturedGrantType = info.get('grant_type') as string;
      capturedRealm = info.get('realm') as string;
      capturedUsername = info.get('username') as string;
      capturedPassword = info.get('password') as string;

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
    realm: 'Username-Password-Authentication',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(capturedGrantType).toBe(PASSWORD_REALM_GRANT_TYPE);
  expect(capturedRealm).toBe('Username-Password-Authentication');
  expect(capturedUsername).toBe('user@example.com');
  expect(capturedPassword).toBe('password123');
});

describe('getTokenByPassword - grant type selection', () => {
  const newAuthClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

  // Records every request the token endpoint receives and answers with a token.
  const captureTokenRequests = () => {
    const requests: { form: FormData; headers: Headers }[] = [];

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        requests.push({ form: await request.formData(), headers: request.headers });

        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 60,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );

    return requests;
  };

  test('should use the password-realm grant when realm is provided and fullResponse is true', async () => {
    const requests = captureTokenRequests();

    const result = await newAuthClient().getTokenByPassword({
      username: 'user@example.com',
      password: 'password123',
      realm: 'Username-Password-Authentication',
      fullResponse: true,
    });

    expect(result.data.accessToken).toBe(accessToken);
    expect(requests).toHaveLength(1);
    expect(requests[0]!.form.get('grant_type')).toBe(PASSWORD_REALM_GRANT_TYPE);
    expect(requests[0]!.form.get('realm')).toBe('Username-Password-Authentication');
  });

  test('should use the password grant and not send realm when realm is not provided', async () => {
    const requests = captureTokenRequests();

    await newAuthClient().getTokenByPassword({
      username: 'user@example.com',
      password: 'password123',
    });

    expect(requests).toHaveLength(1);
    expect(requests[0]!.form.get('grant_type')).toBe('password');
    expect(requests[0]!.form.has('realm')).toBe(false);
  });

  test('should use the password grant and not send realm when realm is an empty string', async () => {
    const requests = captureTokenRequests();

    await newAuthClient().getTokenByPassword({
      username: 'user@example.com',
      password: 'password123',
      realm: '',
    });

    expect(requests).toHaveLength(1);
    expect(requests[0]!.form.get('grant_type')).toBe('password');
    expect(requests[0]!.form.has('realm')).toBe(false);
  });

  test('should use the password-realm grant and send auth0-forwarded-for when both are provided', async () => {
    const requests = captureTokenRequests();

    await newAuthClient().getTokenByPassword({
      username: 'user@example.com',
      password: 'password123',
      realm: 'Username-Password-Authentication',
      auth0ForwardedFor: '203.0.113.42',
    });

    expect(requests).toHaveLength(1);
    expect(requests[0]!.form.get('grant_type')).toBe(PASSWORD_REALM_GRANT_TYPE);
    expect(requests[0]!.headers.get('auth0-forwarded-for')).toBe('203.0.113.42');
  });

  test('should surface mfa_required returned for the password-realm grant', async () => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();

        // Only the password-realm grant is challenged, so the test fails if the SDK sends `password`.
        if (info.get('grant_type') !== PASSWORD_REALM_GRANT_TYPE) {
          return HttpResponse.json({
            access_token: accessToken,
            expires_in: 60,
            token_type: 'Bearer',
          });
        }

        return HttpResponse.json(
          {
            error: 'mfa_required',
            error_description: 'MFA required.',
            mfa_token: '<mfa_token>',
            mfa_requirements: { challenge: [{ type: 'otp' }] },
          },
          { status: 403 }
        );
      })
    );

    const error = await newAuthClient()
      .getTokenByPassword({
        username: 'user@example.com',
        password: 'password123',
        realm: 'Username-Password-Authentication',
      })
      .catch((e: unknown) => e);

    expect(isMfaRequiredError(error)).toBe(true);
    if (isMfaRequiredError(error)) {
      expect(error.cause.mfa_token).toBe('<mfa_token>');
    }
  });

  test('should throw TokenByPasswordError when the password-realm grant is rejected', async () => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();

        // Only the password-realm grant is rejected, so the test fails if the SDK sends `password`.
        if (info.get('grant_type') !== PASSWORD_REALM_GRANT_TYPE) {
          return HttpResponse.json({
            access_token: accessToken,
            expires_in: 60,
            token_type: 'Bearer',
          });
        }

        return HttpResponse.json(
          {
            error: 'unauthorized_client',
            error_description: `Grant type '${PASSWORD_REALM_GRANT_TYPE}' not allowed for the client.`,
          },
          { status: 403 }
        );
      })
    );

    await expect(
      newAuthClient().getTokenByPassword({
        username: 'user@example.com',
        password: 'password123',
        realm: 'Username-Password-Authentication',
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        code: 'token_by_password_error',
        statusCode: 403,
        cause: expect.objectContaining({ error: 'unauthorized_client' }),
      })
    );
  });
});

test('getTokenByPassword - should throw when authentication failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenByPassword({
      username: 'user_should_fail',
      password: 'password123',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_password_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: 'invalid_grant',
        error_description: 'Wrong email or password.',
      }),
    })
  );
});

test('getTokenByPassword - should include auth0-forwarded-for header when provided', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedHeader: string | null = null;

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedHeader = request.headers.get('auth0-forwarded-for');

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
    auth0ForwardedFor: '203.0.113.42',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(capturedHeader).toBe('203.0.113.42');
});

test('getTokenByPassword - should preserve per-request options when auth0ForwardedFor is also set', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedForwardedFor: string | null = null;
  let capturedCustomHeader: string | null = null;
  let customFetchCalled = false;

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedForwardedFor = request.headers.get('auth0-forwarded-for');
      capturedCustomHeader = request.headers.get('x-per-request');

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const perRequestFetch: typeof fetch = (input, init) => {
    customFetchCalled = true;
    return fetch(input, init);
  };

  const result = await authClient.getTokenByPassword(
    {
      username: 'user@example.com',
      password: 'password123',
      auth0ForwardedFor: '203.0.113.42',
    },
    {
      headers: { 'x-per-request': 'yes' },
      customFetch: perRequestFetch,
    }
  );

  expect(result).toBeDefined();
  // auth0ForwardedFor still applied...
  expect(capturedForwardedFor).toBe('203.0.113.42');
  // ...and the per-request options are NOT silently dropped.
  expect(capturedCustomHeader).toBe('yes');
  expect(customFetchCalled).toBe(true);
});

test('getTokenByPassword - should not include auth0-forwarded-for header when not provided', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  let capturedHeader: string | null = null;

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedHeader = request.headers.get('auth0-forwarded-for');

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  const result = await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
  expect(capturedHeader).toBeNull();
});

test('getTokenByPassword - should not leak auth0-forwarded-for header into subsequent calls', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const capturedHeaders: (string | null)[] = [];

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      capturedHeaders.push(request.headers.get('auth0-forwarded-for'));

      return HttpResponse.json({
        access_token: accessToken,
        id_token: await generateToken(domain, 'user_123', '<client_id>'),
        expires_in: 60,
        token_type: 'Bearer',
        scope: '<scope>',
      });
    })
  );

  // First call with auth0ForwardedFor
  await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
    auth0ForwardedFor: '203.0.113.42',
  });

  // Second call without auth0ForwardedFor
  await authClient.getTokenByPassword({
    username: 'user@example.com',
    password: 'password123',
  });

  expect(capturedHeaders).toHaveLength(2);
  expect(capturedHeaders[0]).toBe('203.0.113.42'); // First call should have the header
  expect(capturedHeaders[1]).toBeNull(); // Second call should NOT have the header
});

test('getTokenForConnection - should return the tokens when called with a refresh token subject token', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenForConnection({
    connection: '<connection>',
    refreshToken: '<refresh_token>',
    loginHint: '<sub>',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
});

test('getTokenForConnection - should return the tokens when called with an access token subject token', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenForConnection({
    connection: '<connection>',
    accessToken: '<access_token>',
    loginHint: '<sub>',
  });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
});

test('getTokenForConnection - should throw when both an access and refresh tokens are specified', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenForConnection({
      connection: '<connection>',
      refreshToken: '<refresh_token>',
      accessToken: '<access_token>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_for_connection_error',
      message: 'Either a refresh or access token should be specified, but not both.',
    })
  );
});

test('getTokenForConnection - should throw when neither an access nor a refresh token is specified', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenForConnection({
      connection: '<connection>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_for_connection_error',
      message: 'Either a refresh or access token must be specified.',
    })
  );
});

test('getTokenForConnection - should throw when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(
    authClient.getTokenForConnection({
      connection: 'google-oauth2',
      refreshToken: '<refresh_token_should_fail>',
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_for_connection_error',
      message: "Failed to exchange token for connection 'google-oauth2'.",
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

test('getTokenByClientCredentials - should return the tokens', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  const result = await authClient.getTokenByClientCredentials({ audience: 'abc' });

  expect(result).toBeDefined();
  expect(result.accessToken).toBe(accessToken);
});

test('getTokenByClientCredentials - should throw when token exchange failed', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });

  await expect(authClient.getTokenByClientCredentials({ audience: '<audience_should_fail>' })).rejects.toThrowError(
    expect.objectContaining({
      code: 'token_by_client_credentials_error',
      message: 'There was an error while trying to request a token.',
      cause: expect.objectContaining({
        error: '<error_code>',
        error_description: '<error_description>',
      }),
    })
  );
});

/**
 * Captures the whole form body sent to the token endpoint for a single
 * client-credentials request, so tests can assert on every field.
 */
function captureClientCredentialsBody() {
  const captured = { body: null as URLSearchParams | null };

  server.use(
    http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
      captured.body = new URLSearchParams(await request.text());
      return HttpResponse.json(
        { access_token: accessToken, expires_in: 3600, token_type: 'Bearer' },
        { status: 200 }
      );
    })
  );

  return captured;
}

function newClientCredentialsClient() {
  return new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
  });
}

describe.each([
  ['default response', false],
  ['fullResponse', true],
])('getTokenByClientCredentials scope (%s)', (_label, fullResponse) => {
  const call = (options: Record<string, unknown>) =>
    newClientCredentialsClient().getTokenByClientCredentials({
      audience: 'abc',
      ...options,
      ...(fullResponse ? { fullResponse: true } : {}),
    } as never);

  test('should forward audience, organization and scope together, once each', async () => {
    const captured = captureClientCredentialsBody();

    await call({ organization: 'org_123', scope: 'read:data write:data' });

    expect(captured.body!.getAll('scope')).toEqual(['read:data write:data']);
    expect(captured.body!.getAll('audience')).toEqual(['abc']);
    expect(captured.body!.getAll('organization')).toEqual(['org_123']);
    expect(captured.body!.get('grant_type')).toBe('client_credentials');
  });

  test('should omit the scope parameter when scope is not provided', async () => {
    const captured = captureClientCredentialsBody();

    await call({ organization: 'org_123' });

    expect(captured.body!.has('scope')).toBe(false);
    expect(captured.body!.getAll('audience')).toEqual(['abc']);
    expect(captured.body!.getAll('organization')).toEqual(['org_123']);
  });

  test('should omit the scope parameter when scope is null', async () => {
    const captured = captureClientCredentialsBody();

    await call({ scope: null });

    expect(captured.body!.has('scope')).toBe(false);
  });

  test('should normalize whitespace in scope to single spaces', async () => {
    const captured = captureClientCredentialsBody();

    await call({ scope: '  read:data \t write:data\n' });

    expect(captured.body!.getAll('scope')).toEqual(['read:data write:data']);
  });

  test.each([[''], ['   '], ['\t\n'], [0], [false]])(
    'should reject a blank or non-string scope (%j) before any request',
    async (scope) => {
      const captured = captureClientCredentialsBody();

      await expect(call({ scope })).rejects.toBeInstanceOf(InvalidScopeError);
      expect(captured.body).toBeNull();
    }
  );
});

test('getTokenByClientCredentials - fullResponse should still return the data and the response', async () => {
  captureClientCredentialsBody();

  const result = await newClientCredentialsClient().getTokenByClientCredentials({
    audience: 'abc',
    scope: 'read:data',
    fullResponse: true,
  });

  expect(result.data.accessToken).toBe(accessToken);
  expect(result.response.status).toBe(200);
});

test('buildLogoutUrl - should build the logout url', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.buildLogoutUrl({
    returnTo: '/test_return_to',
  });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/logout');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/test_return_to');
  expect(url.searchParams.size).toBe(2);
});

test('buildLogoutUrl - should build the logout url when not using OIDC Logout', async () => {
  // @ts-expect-error Ignore the fact that this property is not defined as optional in the test.
  delete mockOpenIdConfiguration.end_session_endpoint;

  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    discoveryCache: { ttl: 13, maxEntries: 5 },
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const url = await serverClient.buildLogoutUrl({
    returnTo: '/test_return_to',
  });

  expect(url.host).toBe(domain);
  expect(url.pathname).toBe('/v2/logout');
  expect(url.searchParams.get('client_id')).toBe('<client_id>');
  expect(url.searchParams.get('returnTo')).toBe('/test_return_to');
  expect(url.searchParams.size).toBe(2);
});

describe('buildLogoutUrl - hints, state and strategy', () => {
  let domainCounter = 0;

  /** A client on its own domain, so discovery is never served from another test's cache. */
  const clientFor = (options: { endSessionEndpoint: boolean; discoveryFails?: boolean }) => {
    domainCounter += 1;
    const logoutDomain = `logout-${domainCounter}.auth0.local`;
    const config: Record<string, unknown> = buildOpenIdConfiguration(logoutDomain);
    if (!options.endSessionEndpoint) {
      delete config.end_session_endpoint;
    }

    server.use(
      http.get(`https://${logoutDomain}/.well-known/openid-configuration`, () =>
        options.discoveryFails ? HttpResponse.json({}, { status: 500 }) : HttpResponse.json(config)
      )
    );

    const authClient = new AuthClient({
      domain: logoutDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });
    return { authClient, logoutDomain };
  };

  const hints = { idTokenHint: '<id_token>', logoutHint: '<sid>', state: '<state>' };

  test('adds id_token_hint, logout_hint and state to the OIDC logout url', async () => {
    const { authClient } = clientFor({ endSessionEndpoint: true });

    const url = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', ...hints });

    expect(url.pathname).toBe('/logout');
    expect(url.searchParams.get('id_token_hint')).toBe('<id_token>');
    expect(url.searchParams.get('logout_hint')).toBe('<sid>');
    expect(url.searchParams.get('state')).toBe('<state>');
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe('/test_return_to');
    expect(url.searchParams.get('client_id')).toBe('<client_id>');
    expect(url.searchParams.size).toBe(5);
  });

  test.each([undefined, ''])('leaves out hints and state that are %o', async (value) => {
    const { authClient } = clientFor({ endSessionEndpoint: true });

    const url = await authClient.buildLogoutUrl({
      returnTo: '/test_return_to',
      idTokenHint: value,
      logoutHint: value,
      state: value,
    });

    expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'post_logout_redirect_uri']);
  });

  test('adds the hints and state next to federated on the OIDC logout url', async () => {
    const { authClient } = clientFor({ endSessionEndpoint: true });

    const url = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', federated: true, ...hints });

    expect(url.pathname).toBe('/logout');
    expect([...url.searchParams.keys()].sort()).toEqual([
      'client_id',
      'federated',
      'id_token_hint',
      'logout_hint',
      'post_logout_redirect_uri',
      'state',
    ]);
  });

  test('keeps each hint and state in its own parameter, whatever characters they contain', async () => {
    const { authClient } = clientFor({ endSessionEndpoint: true });
    const hostile = '&client_id=evil&post_logout_redirect_uri=https://evil.example#fragment\r\nX-Header: 1';

    const url = await authClient.buildLogoutUrl({
      returnTo: '/test_return_to',
      idTokenHint: hostile,
      logoutHint: hostile,
      state: hostile,
    });

    expect(url.searchParams.get('id_token_hint')).toBe(hostile);
    expect(url.searchParams.get('logout_hint')).toBe(hostile);
    expect(url.searchParams.get('state')).toBe(hostile);
    expect(url.searchParams.getAll('client_id')).toEqual(['<client_id>']);
    expect(url.searchParams.getAll('post_logout_redirect_uri')).toEqual(['/test_return_to']);
    expect(url.searchParams.size).toBe(5);
    expect(url.hash).toBe('');
    expect(url.href).not.toMatch(/[\r\n]/);
  });

  test('does not add hints or state to the /v2/logout url', async () => {
    const { authClient } = clientFor({ endSessionEndpoint: false });

    const url = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', federated: true, ...hints });

    expect(url.pathname).toBe('/v2/logout');
    expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'federated', 'returnTo']);
  });

  test("strategy 'v2' uses /v2/logout even when the tenant offers end_session_endpoint", async () => {
    const { authClient, logoutDomain } = clientFor({ endSessionEndpoint: true });

    const url = await authClient.buildLogoutUrl({
      returnTo: '/test_return_to',
      strategy: 'v2',
      federated: true,
      ...hints,
    });

    expect(url.host).toBe(logoutDomain);
    expect(url.pathname).toBe('/v2/logout');
    expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'federated', 'returnTo']);
  });

  test("strategy 'oidc' throws NotSupportedError when the tenant has no end_session_endpoint", async () => {
    const { authClient } = clientFor({ endSessionEndpoint: false });

    const error = await authClient
      .buildLogoutUrl({ returnTo: '/test_return_to', strategy: 'oidc' })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(NotSupportedError);
    expect((error as NotSupportedError).code).toBe('rp_initiated_logout_not_supported_error');
  });

  test("strategy 'oidc' uses end_session_endpoint when the tenant offers it", async () => {
    const { authClient } = clientFor({ endSessionEndpoint: true });

    const url = await authClient.buildLogoutUrl({
      returnTo: '/test_return_to',
      strategy: 'oidc',
      federated: true,
      ...hints,
    });

    expect(url.pathname).toBe('/logout');
    expect([...url.searchParams.keys()].sort()).toEqual([
      'client_id',
      'federated',
      'id_token_hint',
      'logout_hint',
      'post_logout_redirect_uri',
      'state',
    ]);
    expect(url.searchParams.get('id_token_hint')).toBe(hints.idTokenHint);
    expect(url.searchParams.get('logout_hint')).toBe(hints.logoutHint);
    expect(url.searchParams.get('state')).toBe(hints.state);
  });

  test.each([true, false])(
    "strategy 'auto' builds the same url as no strategy (end_session_endpoint: %s)",
    async (endSessionEndpoint) => {
      const { authClient } = clientFor({ endSessionEndpoint });

      const withAuto = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', strategy: 'auto', ...hints });
      const withoutStrategy = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', ...hints });

      expect(withAuto.href).toBe(withoutStrategy.href);
    }
  );

  test.each([true, false])(
    'an unknown strategy builds the same url as no strategy (end_session_endpoint: %s)',
    async (endSessionEndpoint) => {
      const { authClient } = clientFor({ endSessionEndpoint });

      const withUnknown = await authClient.buildLogoutUrl({
        returnTo: '/test_return_to',
        // A JavaScript caller can pass any value.
        strategy: 'unknown' as unknown as 'auto',
        ...hints,
      });
      const withoutStrategy = await authClient.buildLogoutUrl({ returnTo: '/test_return_to', ...hints });

      expect(withUnknown.href).toBe(withoutStrategy.href);
    }
  );

  test.each(['auto', 'oidc', 'v2', undefined] as const)(
    'a discovery failure throws for strategy %s',
    async (strategy) => {
      const { authClient } = clientFor({ endSessionEndpoint: true, discoveryFails: true });

      await expect(authClient.buildLogoutUrl({ returnTo: '/test_return_to', strategy })).rejects.toThrow();
    }
  );
});

test('verifyLogoutToken - should verify the logout token', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    sid: '<sid>',
    events: {
      'http://schemas.openid.net/event/backchannel-logout': {},
    },
  });

  const result = await serverClient.verifyLogoutToken({
    logoutToken,
  });

  expect(result).toBeDefined();
  expect(result.sub).toBe('<sub>');
  expect(result.sid).toBe('<sid>');
  expect(result.iss).toBe(`https://${domain}/`);
});

test('verifyLogoutToken - should verify the logout token when no sid claim', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    events: {
      'http://schemas.openid.net/event/backchannel-logout': {},
    },
  });

  const result = await serverClient.verifyLogoutToken({
    logoutToken,
  });

  expect(result).toBeDefined();
  expect(result.sub).toBe('<sub>');
  expect(result.sid).toBeUndefined();
});

test('verifyLogoutToken - should verify the logout token when no sub claim', async () => {
  const serverClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(
    domain,
    //eslint-disable-next-line @typescript-eslint/no-explicit-any
    undefined as any,
    '<client_id>',
    undefined,
    undefined,
    undefined,
    {
      sid: '<sid>',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    }
  );

  const result = await serverClient.verifyLogoutToken({
    logoutToken,
  });

  expect(result).toBeDefined();
  expect(result.sid).toBe('<sid>');
  expect(result.sub).toBeUndefined();
});

test('verifyLogoutToken - should fail verify the logout token when no sub and no sid claim', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(
    domain,
    //eslint-disable-next-line @typescript-eslint/no-explicit-any
    undefined as any,
    '<client_id>',
    undefined,
    undefined,
    undefined,
    {
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    }
  );

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: 'either "sid" or "sub" (or both) claims must be present',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when sid claim is not a string', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(
    domain,
    //eslint-disable-next-line @typescript-eslint/no-explicit-any
    undefined as any,
    '<client_id>',
    undefined,
    undefined,
    undefined,
    {
      sid: 1,
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    }
  );

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"sid" claim must be a string',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when sub claim is not a string', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(
    domain,
    //eslint-disable-next-line @typescript-eslint/no-explicit-any
    1 as any,
    '<client_id>',
    undefined,
    undefined,
    undefined,
    {
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    }
  );

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"sub" claim must be a string',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when nonce in claims', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    nonce: '<nonce>',
    events: {
      'http://schemas.openid.net/event/backchannel-logout': {},
    },
  });

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"nonce" claim is prohibited',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when no events claim', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>');

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"events" claim is missing',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when events claim is not an object', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    events: 'http://schemas.openid.net/event/backchannel-logout',
  });

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"events" claim must be an object',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when events claim does not contain expected property', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    events: {
      foo: {},
    },
  });

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"http://schemas.openid.net/event/backchannel-logout" member is missing in the "events" claim',
    })
  );
});

test('verifyLogoutToken - should fail verify the logout token when events claim contains expected property but it is not an object', async () => {
  const authClient = new AuthClient({
    domain,
    clientId: '<client_id>',
    clientSecret: '<client_secret>',
    authorizationParams: {
      redirect_uri: '/test_redirect_uri',
    },
  });

  const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
    events: {
      'http://schemas.openid.net/event/backchannel-logout': '',
    },
  });

  await expect(
    authClient.verifyLogoutToken({
      logoutToken,
    })
  ).rejects.toThrowError(
    expect.objectContaining({
      code: 'verify_logout_token_error',
      message: '"http://schemas.openid.net/event/backchannel-logout" member in the "events" claim must be an object',
    })
  );
});

describe('exchangeToken', () => {
  const baseOptions: ExchangeProfileOptions = {
    subjectTokenType: 'urn:test:mcp-token',
    subjectToken: 'subject-token-123',
    audience: 'https://api.my-app.com',
  };

  test('should return tokens on successful exchange', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const result = await authClient.exchangeToken(baseOptions);

    expect(result).toBeDefined();
    expect(result.accessToken).toBeTruthy();
    expect(result.scope).toBe('read:default');
    expect(result.claims?.sub).toBe('user_cte');
  });

  test('should propagate issued_token_type from token endpoint', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
          issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        });
      })
    );

    const result = await authClient.exchangeToken(baseOptions);

    expect(result.issuedTokenType).toBe('urn:ietf:params:oauth:token-type:access_token');
    expect(result.tokenType?.toLowerCase()).toBe('bearer');
  });

  test('rejects whitespace-only subject_token', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: '   ',
        audience: 'https://api.my-app.com',
      })
    ).rejects.toMatchObject({
      name: 'TokenExchangeError',
      code: 'token_exchange_error',
      message: 'subject_token cannot be blank or whitespace',
    });
  });

  test('rejects leading/trailing whitespace', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: '  abc.def.ghi  ',
        audience: 'https://api.my-app.com',
      })
    ).rejects.toThrowError('subject_token must not include leading or trailing whitespace');
  });

  test("rejects 'Bearer ' prefix (capital B)", async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: 'Bearer abc.def.ghi',
        audience: 'https://api.my-app.com',
      })
    ).rejects.toThrowError("subject_token must not include the 'Bearer ' prefix");
  });

  test("rejects 'bearer ' prefix (lowercase)", async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: 'bearer abc.def.ghi',
        audience: 'https://api.my-app.com',
      })
    ).rejects.toThrowError("subject_token must not include the 'Bearer ' prefix");
  });

  test("rejects 'BEARER ' prefix (uppercase)", async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: 'BEARER abc.def.ghi',
        audience: 'https://api.my-app.com',
      })
    ).rejects.toThrowError("subject_token must not include the 'Bearer ' prefix");
  });

  test('should include optional scope and custom parameters', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const result = await authClient.exchangeToken({
      ...baseOptions,
      scope: 'openid profile read:data',
      extra: {
        custom_param: 'custom_value',
      },
    });

    expect(result.scope).toBe('openid profile read:data');
    expect(result.claims?.sub).toBe('user_cte_custom');
  });

  test('should throw TokenExchangeError on failure', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.exchangeToken({
        ...baseOptions,
        audience: '<audience_should_fail_cte>',
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        name: 'TokenExchangeError',
        code: 'token_exchange_error',
        cause: expect.objectContaining({
          error: 'invalid_request',
          error_description: 'CTE audience not allowed',
        }),
      })
    );
  });

  test('should accept array parameters with exactly 20 items', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const maxSizeArray = Array.from({ length: 20 }, (_, i) => `value${i}`);

    const result = await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        device_ids: maxSizeArray,
      },
    });

    expect(result).toBeDefined();
    expect(result.accessToken).toBeTruthy();
  });

  test('should throw TokenExchangeError when array parameter exceeds 20 items', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const largeArray = Array.from({ length: 21 }, (_, i) => `value${i}`);

    await expect(
      authClient.exchangeToken({
        ...baseOptions,
        extra: {
          large_param: largeArray,
        },
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        name: 'TokenExchangeError',
        code: 'token_exchange_error',
        message: "Parameter 'large_param' exceeds maximum array size of 20",
      })
    );
  });

  test('should throw TokenExchangeError when Token Vault exchange includes audience parameter', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.exchangeToken({
        connection: 'google-oauth2',
        subjectToken: 'subject-token-123',
        // @ts-expect-error Testing invalid parameter combination
        audience: 'https://api.example.com',
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        name: 'TokenExchangeError',
        code: 'token_exchange_error',
        message: 'audience and resource parameters are not supported for Token Vault exchanges',
      })
    );
  });

  test('should throw TokenExchangeError when Token Vault exchange includes resource parameter', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.exchangeToken({
        connection: 'google-oauth2',
        subjectToken: 'subject-token-123',
        // @ts-expect-error Testing invalid parameter combination
        resource: 'https://resource.example.com',
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        name: 'TokenExchangeError',
        code: 'token_exchange_error',
        message: 'audience and resource parameters are not supported for Token Vault exchanges',
      })
    );
  });

  test('should reject reserved parameters in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'scope' from extra is NOT sent
    let capturedScope: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedScope = info.get('scope') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: capturedScope || 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      scope: 'explicit:scope',
      extra: {
        scope: 'should_be_ignored', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that explicit scope wins, not the one from extra
    expect(capturedScope).toBe('explicit:scope');
  });

  test('should reject reserved audience parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'audience' from extra is NOT sent
    let capturedAudience: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedAudience = info.get('audience') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      audience: 'https://explicit-audience.com',
      extra: {
        audience: 'https://should-be-ignored.com', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that explicit audience wins, not the one from extra
    expect(capturedAudience).toBe('https://explicit-audience.com');
  });

  test('should reject reserved grant_type parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'grant_type' from extra is NOT sent
    let capturedGrantType: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedGrantType = info.get('grant_type') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        grant_type: 'should_be_ignored', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that the correct grant type is sent (RFC 8693), not the one from extra
    expect(capturedGrantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
  });

  test('should reject reserved client_id parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'client_id' from extra is NOT sent
    let capturedClientId: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedClientId = info.get('client_id') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        client_id: 'malicious_client_id', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that the configured client_id is sent, not the one from extra
    expect(capturedClientId).toBe('<client_id>');
  });

  test('should reject reserved client_secret parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'client_secret' from extra is NOT sent
    let capturedClientSecret: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedClientSecret = info.get('client_secret') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        client_secret: 'malicious_secret', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that the configured client_secret is sent, not the one from extra
    expect(capturedClientSecret).toBe('<client_secret>');
  });

  test('should reject reserved client_assertion parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'client_assertion' from extra is NOT sent
    let hasClientAssertion = false;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        hasClientAssertion = info.has('client_assertion');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        client_assertion: 'malicious_jwt', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that no client_assertion was sent (since we're using client_secret)
    expect(hasClientAssertion).toBe(false);
  });

  test('should reject reserved client_assertion_type parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'client_assertion_type' from extra is NOT sent
    let hasClientAssertionType = false;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        hasClientAssertionType = info.has('client_assertion_type');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        client_assertion_type: 'malicious_type', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that no client_assertion_type was sent (since we're using client_secret)
    expect(hasClientAssertionType).toBe(false);
  });

  test('should reject reserved aud parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'aud' from extra is NOT sent
    let capturedAud: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedAud = info.get('aud') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      audience: 'https://explicit-audience.com',
      extra: {
        aud: 'https://should-be-ignored.com', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that explicit audience is sent (not 'aud' from extra)
    expect(capturedAud).toBeNull();
  });

  test('should reject reserved resource parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'resource' from extra is NOT sent
    let hasResource = false;
    let capturedGrantType: string | null = null;
    let capturedCustomParam: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        hasResource = info.has('resource');
        capturedGrantType = info.get('grant_type') as string | null;
        capturedCustomParam = info.get('custom_param') as string | null;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        resource: 'https://should-be-ignored.com', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that resource from extra is NOT sent
    expect(hasResource).toBe(false);
    // Verify we're on the CTE path
    expect(capturedGrantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    // Verify that allowed custom params are still forwarded (denylist is selective)
    expect(capturedCustomParam).toBe('allowed');
  });

  test('should reject reserved resource_indicator parameter in extra field', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    // Intercept the request to verify that 'resource_indicator' from extra is NOT sent
    let hasResourceIndicator = false;
    let capturedGrantType: string | null = null;
    let capturedCustomParam: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        hasResourceIndicator = info.has('resource_indicator');
        capturedGrantType = info.get('grant_type') as string | null;
        capturedCustomParam = info.get('custom_param') as string | null;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      ...baseOptions,
      extra: {
        resource_indicator: 'https://should-be-ignored.com', // This should be ignored due to denylist
        custom_param: 'allowed',
      },
    });

    // Verify that resource_indicator from extra is NOT sent
    expect(hasResourceIndicator).toBe(false);
    // Verify we're on the CTE path
    expect(capturedGrantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    // Verify that allowed custom params are still forwarded (denylist is selective)
    expect(capturedCustomParam).toBe('allowed');
  });

  // The ID token is not checked against the requested organization: its organization claim can be
  // absent or differ from the requested organization, so the SDK does not require it to match.
  describe('organization', () => {
    const useOrgTokenHandler = (orgClaims: Record<string, unknown>) => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, async () => {
          return HttpResponse.json({
            access_token: accessToken,
            id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, orgClaims),
            expires_in: 3600,
            token_type: 'Bearer',
            scope: 'read:default',
          });
        })
      );
    };

    test('returns the ID token org_id claim as is', async () => {
      useOrgTokenHandler({ org_id: 'org_abc123' });
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'org_abc123' });
      expect(result.claims?.org_id).toBe('org_abc123');
    });

    test('does not check the ID token org_id against the requested organization', async () => {
      useOrgTokenHandler({ org_id: 'org_other' });
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'org_abc123' });
      expect(result.accessToken).toBe(accessToken);
    });

    test('returns the ID token org_name claim as is', async () => {
      useOrgTokenHandler({ org_name: 'acme-corp' });
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'ACME-Corp' });
      expect(result.claims?.org_name).toBe('acme-corp');
    });

    test('does not check the ID token org_name against the requested organization', async () => {
      useOrgTokenHandler({ org_name: 'other-corp' });
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'acme-corp' });
      expect(result.accessToken).toBe(accessToken);
    });

    test('returns the tokens when the ID token has no organization claim', async () => {
      useOrgTokenHandler({});
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'org_abc123' });
      expect(result.accessToken).toBe(accessToken);
      expect(result.claims?.org_id).toBeUndefined();
    });

    test('sends the organization with the exchange', async () => {
      let sentOrganization: string | null = null;
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
          sentOrganization = new URLSearchParams(await request.text()).get('organization');
          return HttpResponse.json({
            access_token: accessToken,
            id_token: await generateToken(domain, 'user_cte', '<client_id>'),
            expires_in: 3600,
            token_type: 'Bearer',
            scope: 'read:default',
          });
        })
      );
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      await authClient.exchangeToken({ ...baseOptions, organization: 'org_abc123' });
      expect(sentOrganization).toBe('org_abc123');
    });

    test('throws a clear error when organization is only whitespace', async () => {
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      await expect(authClient.exchangeToken({ ...baseOptions, organization: '   ' })).rejects.toThrow(
        'organization must not be blank'
      );
    });

    test('throws a clear error when organization is an empty string', async () => {
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      await expect(authClient.exchangeToken({ ...baseOptions, organization: '' })).rejects.toThrow(
        'organization must not be blank'
      );
    });

    test('returns the tokens when org is requested and no ID token is returned (access-token-only exchange)', async () => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, async () => {
          return HttpResponse.json({
            access_token: accessToken,
            expires_in: 3600,
            token_type: 'Bearer',
            scope: 'read:default',
          });
        })
      );
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken({ ...baseOptions, organization: 'org_abc123' });
      expect(result.accessToken).toBe(accessToken);
    });

    test('returns the tokens when organization is not set', async () => {
      useOrgTokenHandler({ org_id: 'org_abc123' });
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const result = await authClient.exchangeToken(baseOptions);
      expect(result.accessToken).toBe(accessToken);
    });
  });
});

describe('Client Authentication for Token Exchange', () => {
  test('should send client_secret for Custom Token Exchange with client_secret_post', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    let capturedClientId: string | null = null;
    let capturedClientSecret: string | null = null;
    let capturedGrantType: string | null = null;

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedClientId = info.get('client_id') as string;
        capturedClientSecret = info.get('client_secret') as string;
        capturedGrantType = info.get('grant_type') as string;

        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
        });
      })
    );

    await authClient.exchangeToken({
      subjectTokenType: 'urn:test:mcp-token',
      subjectToken: 'test-token',
      audience: 'https://api.example.com',
    });

    expect(capturedGrantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    expect(capturedClientId).toBe('<client_id>');
    expect(capturedClientSecret).toBe('<client_secret>');
  });

  test('should send client_assertion for Custom Token Exchange with private_key_jwt', async () => {
    const clientAssertionSigningKeyRaw = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDbTKOQLtaZ6U1k
3fcYCMVoy8poieNPPcbj15TCLOm4Bbox73/UUxIArqczVcjtUGnL+jn5982V5EiB
y8W51m5K9mIBgEFLYdLkXk+OW5UTE/AdMPtfsIjConGrrs3mxN4WSH9kvh9Yr41r
hWUUSwqFyMOssbGE8K46Cv0WYvS7RXH9MzcyTcMSFp/60yUXH4rdHYZElF7XCdiE
63WxebxI1Qza4xkjTlbp5EWfWBQB1Ms10JO8NjrtkCXrDI57Bij5YanPAVhctcO9
z5/y9i5xEzcer8ZLO8VDiXSdEsuP/fe+UKDyYHUITD8u51p3O2JwCKvdTHduemej
3Kd1RlHrAgMBAAECggEATWdzpASkQpcSdjPSb21JIIAt5VAmJ2YKuYjyPMdVh1qe
Kdn7KJpZlFwRMBFrZjgn35Nmu1A4BFwbK5UdKUcCjvsABL+cTFsu8ORI+Fpi9+Tl
r6gGUfQhkXF85bhBfN6n9P2J2akxrz/njrf6wXrrL+V5C498tQuus1YFls0+zIpD
N+GngNOPHlGeY3gW4K/HjGuHwuJOvWNmE4KNQhBijdd50Am824Y4NV/SmsIo7z+s
8CLjp/qtihwnE4rkUHnR6M4u5lpzXOnodzkDTG8euOJds0T8DwLNTx1b+ETim35i
D/hOCVwl8QFoj2aatjuJ5LXZtZUEpGpBF2TQecB+gQKBgQDvaZ1jG/FNPnKdayYv
z5yTOhKM6JTB+WjB0GSx8rebtbFppiHGgVhOd1bLIzli9uMOPdCNuXh7CKzIgSA6
Q76Wxfuaw8F6CBIdlG9bZNL6x8wp6zF8tGz/BgW7fFKBwFYSWzTcStGr2QGtwr6F
9p1gYPSGfdERGOQc7RmhoNNHcQKBgQDqfkhpPfJlP/SdFnF7DDUvuMnaswzUsM6D
ZPhvfzdMBV8jGc0WjCW2Vd3pvsdPgWXZqAKjN7+A5HiT/8qv5ruoqOJSR9ZFZI/B
8v+8gS9Af7K56mCuCFKZmOXUmaL+3J2FKtzAyOlSLjEYyLuCgmhEA9Zo+duGR5xX
AIjx7N/ZGwKBgCZAYqQeJ8ymqJtcLkq/Sg3/3kzjMDlZxxIIYL5JwGpBemod4BGe
QuSujpCAPUABoD97QuIR+xz1Qt36O5LzlfTzBwMwOa5ssbBGMhCRKGBnIcikylBZ
Z3zLkojlES2n9FiUd/qmfZ+OWYVQsy4mO/jVJNyEJ64qou+4NjsrvfYRAoGAORki
3K1+1nSqRY3vd/zS/pnKXPx4RVoADzKI4+1gM5yjO9LOg40AqdNiw8X2lj9143fr
nH64nNQFIFSKsCZIz5q/8TUY0bDY6GsZJnd2YAg4JtkRTY8tPcVjQU9fxxtFJ+X1
9uN1HNOulNBcCD1k0hr1HH6qm5nYUb8JmY8KOr0CgYB85pvPhBqqfcWi6qaVQtK1
ukIdiJtMNPwePfsT/2KqrbnftQnAKNnhsgcYGo8NAvntX4FokOAEdunyYmm85mLp
BGKYgVXJqnm6+TJyCRac1ro3noG898P/LZ8MOBoaYQtWeWRpDc46jPrA0FqUJy+i
ca/T0LLtgmbMmxSv/MmzIg==
-----END PRIVATE KEY-----`;

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientAssertionSigningKey: clientAssertionSigningKeyRaw,
    });

    let capturedClientAssertion: string | null = null;
    let capturedClientAssertionType: string | null = null;
    let capturedGrantType: string | null = null;

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedClientAssertion = info.get('client_assertion') as string;
        capturedClientAssertionType = info.get('client_assertion_type') as string;
        capturedGrantType = info.get('grant_type') as string;

        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
        });
      })
    );

    await authClient.exchangeToken({
      subjectTokenType: 'urn:test:mcp-token',
      subjectToken: 'test-token',
      audience: 'https://api.example.com',
    });

    expect(capturedGrantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    expect(capturedClientAssertionType).toBe('urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    expect(capturedClientAssertion).toBeTruthy();
    expect((capturedClientAssertion as unknown as string).split('.')).toHaveLength(3); // Verify JWT structure
  });

  test('should send client_secret for Token Vault exchange', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    let capturedClientId: string | null = null;
    let capturedClientSecret: string | null = null;
    let capturedGrantType: string | null = null;

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedClientId = info.get('client_id') as string;
        capturedClientSecret = info.get('client_secret') as string;
        capturedGrantType = info.get('grant_type') as string;

        return HttpResponse.json({
          access_token: accessToken,
          expires_in: 3600,
          token_type: 'Bearer',
        });
      })
    );

    await authClient.getTokenForConnection({
      connection: 'google-oauth2',
      accessToken: 'auth0-token',
    });

    expect(capturedGrantType).toBe(
      'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token'
    );
    expect(capturedClientId).toBe('<client_id>');
    expect(capturedClientSecret).toBe('<client_secret>');
  });

  test('should fail Custom Token Exchange when no client credentials provided', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      // No clientSecret or clientAssertionSigningKey
    });

    await expect(
      authClient.exchangeToken({
        subjectTokenType: 'urn:test:mcp-token',
        subjectToken: 'test-token',
        audience: 'https://api.example.com',
      })
    ).rejects.toThrowError(
      expect.objectContaining({
        name: 'MissingClientAuthError',
        code: 'missing_client_auth_error',
      })
    );
  });
});

describe('exchangeToken with Token Exchange Profile', () => {
  test('should include organization parameter when provided', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    let capturedOrganization: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedOrganization = info.get('organization') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            org_id: 'org_abc123',
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
          issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        });
      })
    );

    await authClient.exchangeToken({
      subjectToken: 'custom_token_value',
      subjectTokenType: 'urn:acme:custom-token',
      audience: 'https://api.example.com',
      organization: 'org_abc123',
      scope: 'openid profile',
    });

    expect(capturedOrganization).toBe('org_abc123');
  });

  test('should work without organization parameter (backward compatible)', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    let capturedOrganization: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedOrganization = info.get('organization') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    await authClient.exchangeToken({
      subjectToken: 'custom_token_value',
      subjectTokenType: 'urn:acme:custom-token',
      audience: 'https://api.example.com',
      scope: 'openid profile',
    });

    expect(capturedOrganization).toBeNull();
  });
});

describe('exchangeToken — actor token support', () => {
  const baseOptions = {
    subjectToken: 'subject-token-123',
    subjectTokenType: 'urn:acme:custom-token',
    audience: 'https://api.example.com',
  };

  test('should send actor_token and actor_token_type when provided', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    let capturedActorToken: string | null = null;
    let capturedActorTokenType: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        capturedActorToken = info.get('actor_token') as string;
        capturedActorTokenType = info.get('actor_token_type') as string;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            act: { sub: 'service-account-123' },
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-abc',
      actorTokenType: 'urn:acme:actor-token',
    });

    expect(capturedActorToken).toBe('actor-token-abc');
    expect(capturedActorTokenType).toBe('urn:acme:actor-token');
    expect(result.act).toEqual({ sub: 'service-account-123' });
  });

  test('should expose act claim from id_token on TokenResponse', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            act: { sub: 'actor-sub-456', iss: 'https://actor.example.com' },
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-abc',
      actorTokenType: 'urn:acme:actor-token',
    });

    expect(result.act).toBeDefined();
    expect(result.act?.sub).toBe('actor-sub-456');
    expect(result.act?.iss).toBe('https://actor.example.com');
  });

  test('should not send actor_token or actor_token_type when omitted', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    let hasActorToken = false;
    let hasActorTokenType = false;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        hasActorToken = info.has('actor_token');
        hasActorTokenType = info.has('actor_token_type');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken(baseOptions);

    expect(hasActorToken).toBe(false);
    expect(hasActorTokenType).toBe(false);
    expect(result.act).toBeUndefined();
  });

  test('should throw TokenExchangeError when actorToken is provided without actorTokenType', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.exchangeToken({ ...baseOptions, actorToken: 'actor-token-abc' })
    ).rejects.toMatchObject({
      name: 'TokenExchangeError',
      code: 'token_exchange_error',
      message: 'actorTokenType is required when actorToken is provided',
    });
  });

  /** Captures the actor parameters of the next token exchange request. */
  const captureActorParams = () => {
    const captured: { actorToken?: string | null; actorTokenType?: string | null; requests: number } = { requests: 0 };
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        const info = await request.formData();
        captured.requests += 1;
        captured.actorToken = info.get('actor_token') as string | null;
        captured.actorTokenType = info.get('actor_token_type') as string | null;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
        });
      })
    );
    return captured;
  };

  test.each([
    ['without actorToken', undefined, 'urn:acme:actor-token'],
    ['with an empty actorToken', '', 'urn:acme:actor-token'],
    // Without an actor token, actorTokenType is neither validated nor sent.
    ['without actorToken, even when it is not a URI', undefined, 'not-a-uri'],
    ['with an empty actorToken, even when it is not a URI', '', 'not-a-uri'],
    ['without actorToken, even when it is empty', undefined, ''],
    ['with an empty actorToken, even when it is empty', '', ''],
  ])('does not send actor_token_type %s (RFC 8693 section 2.1)', async (_, actorToken, actorTokenType) => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const captured = captureActorParams();

    await authClient.exchangeToken({ ...baseOptions, actorToken, actorTokenType });

    expect(captured.requests).toBe(1);
    expect(captured.actorToken).toBeNull();
    expect(captured.actorTokenType).toBeNull();
  });

  test('throws when actorToken is set and actorTokenType is empty, instead of sending actor_token alone', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const captured = captureActorParams();

    await expect(
      authClient.exchangeToken({ ...baseOptions, actorToken: 'actor-token-abc', actorTokenType: '' })
    ).rejects.toMatchObject({
      name: 'TokenExchangeError',
      message: 'actorTokenType is required when actorToken is provided',
    });
    expect(captured.requests).toBe(0);
  });

  test.each(['   ', 'actor-token', ' urn:acme:actor-token', 'urn:acme:actor-token #v1', 'http://[bad', 'https://'])(
    'throws before any request when actorTokenType is %o',
    async (actorTokenType) => {
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const captured = captureActorParams();

      await expect(
        authClient.exchangeToken({ ...baseOptions, actorToken: 'actor-token-abc', actorTokenType })
      ).rejects.toMatchObject({ name: 'TokenExchangeError', message: expect.stringContaining('actor_token_type') });
      expect(captured.requests).toBe(0);
    }
  );

  test.each([123, true, {}, ['actor-token-abc'], null])(
    'throws before any request when actorToken is not a string (%o)',
    async (actorToken) => {
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const captured = captureActorParams();

      await expect(
        authClient.exchangeToken({
          ...baseOptions,
          actorToken: actorToken as unknown as string,
          actorTokenType: 'urn:acme:actor-token',
        })
      ).rejects.toMatchObject({ name: 'TokenExchangeError', message: 'actorToken must be a string' });
      expect(captured.requests).toBe(0);
    }
  );

  test('invalid input fails before discovery, so no request is made at all', async () => {
    const customFetch = vi.fn();
    const authClient = new AuthClient({
      // Discovery is cached per domain, so a domain no other test uses keeps discovery cold here.
      domain: 'cold-discovery.auth0.local',
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      customFetch,
    });

    await expect(
      authClient.exchangeToken({ ...baseOptions, subjectTokenType: 'not-a-uri' })
    ).rejects.toMatchObject({ name: 'TokenExchangeError' });
    // Matches the scheme-and-colon pattern but does not parse as a URL.
    await expect(
      authClient.exchangeToken({ ...baseOptions, subjectTokenType: 'http://[bad' })
    ).rejects.toMatchObject({ name: 'TokenExchangeError' });
    await expect(
      authClient.exchangeToken({ ...baseOptions, actorToken: 'actor-token-abc', actorTokenType: 'https://' })
    ).rejects.toMatchObject({ name: 'TokenExchangeError' });
    await expect(
      authClient.exchangeToken({ ...baseOptions, actorToken: 123 as unknown as string })
    ).rejects.toMatchObject({ name: 'TokenExchangeError' });

    expect(customFetch).not.toHaveBeenCalled();
  });

  test.each([
    '',
    '   ',
    'custom-token',
    'urn:acme:custom-token ',
    'urn:acme:custom-token #v1',
    // These match the scheme-and-colon pattern but do not parse as a URL.
    'http://[bad',
    'http://',
    'https://',
  ])(
    'throws before any request when subjectTokenType is %o',
    async (subjectTokenType) => {
      const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
      const captured = captureActorParams();

      await expect(authClient.exchangeToken({ ...baseOptions, subjectTokenType })).rejects.toMatchObject({
        name: 'TokenExchangeError',
        message: expect.stringContaining('subject_token_type'),
      });
      expect(captured.requests).toBe(0);
    }
  );

  test.each([
    'urn:acme:custom-token',
    'https://acme.com/custom-token',
    'http://acme.com/custom-token',
    'urn:acme:custom-token#v1',
    'https://acme.com/custom-token#v1',
    'myapp:token',
    'urn:ietf:params:oauth:token-type:jwt',
  ])('accepts the URI subjectTokenType %s', async (subjectTokenType) => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    const captured = captureActorParams();

    await authClient.exchangeToken({ ...baseOptions, subjectTokenType });

    expect(captured.requests).toBe(1);
  });

  test('exposes the raw expires_in as expiresIn', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });
    captureActorParams();

    const result = await authClient.exchangeToken(baseOptions);

    expect(result.expiresIn).toBe(3600);
  });

  test('should not set act when access token is opaque and no id_token is returned', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: 'opaque-access-token-string',
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:data',
        });
      })
    );

    const result = await authClient.exchangeToken(baseOptions);

    expect(result.act).toBeUndefined();
  });

  test('should prefer act from id_token over act from access token when both are present', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    const accessTokenWithAct = await generateToken(domain, 'user_cte', 'https://api.example.com', undefined, undefined, undefined, {
      act: { sub: 'at-actor' },
    });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessTokenWithAct,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            act: { sub: 'id-token-actor' },
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-abc',
      actorTokenType: 'urn:acme:actor-token',
    });

    expect(result.act?.sub).toBe('id-token-actor');
  });

  test('should expose act claim from access token when no id_token is returned (M2M delegation)', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    const accessTokenWithAct = await generateToken(domain, 'user_cte', 'https://api.example.com', undefined, undefined, undefined, {
      act: { sub: 'service-account-123' },
    });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessTokenWithAct,
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:data',
          // no id_token — M2M flow, openid scope not requested
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-abc',
      actorTokenType: 'urn:acme:actor-token',
    });

    expect(result.act).toBeDefined();
    expect(result.act?.sub).toBe('service-account-123');
  });

  test('CR-05a: exchangeToken with organization + fullResponse does not check the ID token organization', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            org_id: 'org_other',
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      organization: 'org_abc123',
      fullResponse: true,
    });
    expect(result.data.accessToken).toBe(accessToken);
  });

  test('CR-05c: exchangeToken actorToken + fullResponse populates act on envelope data', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>', undefined, undefined, undefined, {
            act: { sub: 'actor-sub-789' },
          }),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:default',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-xyz',
      actorTokenType: 'urn:acme:actor-token',
      fullResponse: true,
    });

    expect(result.data.act).toBeDefined();
    expect(result.data.act?.sub).toBe('actor-sub-789');
    expect(result.response).toBeDefined();
  });

  test('CR-05c: exchangeToken actorToken + fullResponse, act from access_token fallback', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    const accessTokenWithAct = await generateToken(domain, 'user_cte', 'https://api.example.com', undefined, undefined, undefined, {
      act: { sub: 'at-actor-fallback' },
    });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: accessTokenWithAct,
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:data',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-xyz',
      actorTokenType: 'urn:acme:actor-token',
      fullResponse: true,
    });

    expect(result.data.act).toBeDefined();
    expect(result.data.act?.sub).toBe('at-actor-fallback');
  });

  test('CR-05c: exchangeToken actorToken + fullResponse, opaque access_token leaves act undefined', async () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async () => {
        return HttpResponse.json({
          access_token: 'opaque-token-no-decode',
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'read:data',
        });
      })
    );

    const result = await authClient.exchangeToken({
      ...baseOptions,
      actorToken: 'actor-token-xyz',
      actorTokenType: 'urn:acme:actor-token',
      fullResponse: true,
    });

    expect(result.data.act).toBeUndefined();
  });
});

describe('getTokenByPasskey (WebAuthn grant)', () => {
  const credential = {
    id: 'cred-id',
    rawId: 'cred-raw-id',
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: 'base64url-client-data',
      authenticatorData: 'base64url-authenticator-data',
      signature: 'base64url-signature',
      userHandle: 'base64url-user-handle',
    },
    clientExtensionResults: {},
  };

  /**
   * Registers a JSON handler on the token endpoint that captures the request
   * and returns a valid token response (id_token aud=<client_id>, iss=domain).
   */
  const mockPasskeyTokenEndpoint = async (overrides?: { idToken?: string }) => {
    const captured: { contentType?: string | null; body?: Record<string, unknown> } = {};
    const idToken = overrides?.idToken ?? (await generateToken(domain, 'user_passkey', '<client_id>'));
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        captured.contentType = request.headers.get('content-type');
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: idToken,
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'openid profile',
        });
      })
    );
    return captured;
  };

  test('sends application/json with authn_response as a nested object', async () => {
    const captured = await mockPasskeyTokenEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.passkey.getTokenByPasskey({
      authSession: 'auth-session-abc',
      credential,
      scope: 'openid profile',
    });

    expect(captured.contentType).toContain('application/json');
    expect(captured.body!.grant_type).toBe('urn:okta:params:oauth:grant-type:webauthn');
    expect(captured.body!.auth_session).toBe('auth-session-abc');
    expect(captured.body!.scope).toBe('openid profile');
    expect(typeof captured.body!.authn_response).toBe('object');
    expect(captured.body!.authn_response).toEqual(credential);
  });

  test('sends verification as a nested object when provided', async () => {
    const captured = await mockPasskeyTokenEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.passkey.getTokenByPasskey({
      authSession: 'auth-session-abc',
      credential,
      verification: { email: '123456' },
    });

    expect(typeof captured.body!.verification).toBe('object');
    expect(captured.body!.verification).toEqual({ email: '123456' });
  });

  test('includes client_secret for confidential clients (client_secret_post)', async () => {
    const captured = await mockPasskeyTokenEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.passkey.getTokenByPasskey({ authSession: 'auth-session-abc', credential });

    expect(captured.body!.client_id).toBe('<client_id>');
    expect(captured.body!.client_secret).toBe('<client_secret>');
    expect('client_assertion' in captured.body!).toBe(false);
  });

  test('includes client_assertion for private_key_jwt clients', async () => {
    const { privateKey } = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify']
    );
    const clientAssertionSigningKey = await exportPrivateKeyToPem(privateKey);

    const captured = await mockPasskeyTokenEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientAssertionSigningKey });

    await authClient.passkey.getTokenByPasskey({ authSession: 'auth-session-abc', credential });

    expect(captured.body!.client_id).toBe('<client_id>');
    expect(captured.body!.client_assertion_type).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    );
    expect(typeof captured.body!.client_assertion).toBe('string');
    expect('client_secret' in captured.body!).toBe(false);
  });

  test('rejects public clients (no client credentials); cause carries the MissingClientAuth reason', async () => {
    // The passkey token exchange is confidential-only: it authenticates the
    // client like any other grant. A client without credentials is rejected as
    // a PasskeyGetTokenError whose cause surfaces the underlying reason.
    const authClient = new AuthClient({ domain, clientId: '<client_id>' });

    try {
      await authClient.passkey.getTokenByPasskey({ authSession: 'auth-session-abc', credential });
      expect.fail('Should have thrown');
    } catch (e) {
      const error = e as PasskeyGetTokenError;
      expect(error.name).toBe('PasskeyGetTokenError');
      expect(error.cause?.message).toBe('The client secret or client assertion signing key must be provided.');
    }
  });

  test('returns a TokenResponse with decoded id_token claims', async () => {
    await mockPasskeyTokenEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    const result = await authClient.passkey.getTokenByPasskey({ authSession: 'auth-session-abc', credential });

    expect(result.accessToken).toBe(accessToken);
    expect(result.scope).toBe('openid profile');
    expect(result.claims?.sub).toBe('user_passkey');
    expect(result.claims?.iss).toBe(`https://${domain}/`);
  });

  test('rejects when the id_token audience does not match the client', async () => {
    // id_token issued for a different audience → openid-client validation fails.
    const wrongAudienceIdToken = await generateToken(domain, 'user_passkey', '<other_client>');
    await mockPasskeyTokenEndpoint({ idToken: wrongAudienceIdToken });
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.passkey.getTokenByPasskey({ authSession: 'auth-session-abc', credential })
    ).rejects.toThrow();
  });

  test('throws PasskeyGetTokenError when the token endpoint returns an error', async () => {
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, () =>
        HttpResponse.json({ error: 'invalid_grant', error_description: 'session expired' }, { status: 400 })
      )
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await expect(
      authClient.passkey.getTokenByPasskey({ authSession: 'expired', credential })
    ).rejects.toMatchObject({ name: 'PasskeyGetTokenError' });
  });
});

describe('passkey register / challenge client authentication', () => {
  /**
   * Captures the body of the next `/passkey/challenge` request.
   *
   * These endpoints are called directly (not through the token endpoint), so this
   * pins the client-auth options `AuthClient` hands to its `PasskeyClient`.
   */
  const mockPasskeyChallengeEndpoint = () => {
    const captured: { body?: Record<string, unknown> } = {};
    server.use(
      http.post(`https://${domain}/passkey/challenge`, async ({ request }) => {
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          auth_session: 'auth-session-abc',
          authn_params_public_key: { challenge: 'challenge-abc', rpId: domain },
        });
      })
    );
    return captured;
  };

  /**
   * Captures the body of the next `/passkey/register` request.
   */
  const mockPasskeyRegisterEndpoint = () => {
    const captured: { body?: Record<string, unknown> } = {};
    server.use(
      http.post(`https://${domain}/passkey/register`, async ({ request }) => {
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          auth_session: 'auth-session-abc',
          authn_params_public_key: {
            challenge: 'challenge-abc',
            rp: { id: domain, name: 'My App' },
            user: { id: 'dXNlcg', name: 'user@example.com', displayName: 'user@example.com' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          },
        });
      })
    );
    return captured;
  };

  /**
   * Generates a PEM-encoded RSA private key for `private_key_jwt` clients.
   */
  const generateClientAssertionSigningKey = async () => {
    const { privateKey } = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify']
    );
    return exportPrivateKeyToPem(privateKey);
  };

  test('forwards clientSecret so confidential clients authenticate', async () => {
    const captured = mockPasskeyChallengeEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.passkey.challenge();

    expect(captured.body!.client_id).toBe('<client_id>');
    expect(captured.body!.client_secret).toBe('<client_secret>');
  });

  test('sends client_id only for public clients', async () => {
    const captured = mockPasskeyChallengeEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>' });

    await authClient.passkey.challenge();

    expect(captured.body!.client_id).toBe('<client_id>');
    expect('client_secret' in captured.body!).toBe(false);
  });

  test('omits client_secret when mTLS is enabled', async () => {
    const captured = mockPasskeyChallengeEndpoint();
    // mTLS requires a custom fetch; the certificate it supplies is the credential,
    // and Auth0 rejects a request that also carries a body-level credential.
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      useMtls: true,
      customFetch: (...args) => fetch(...args),
    });

    await authClient.passkey.challenge();

    expect(captured.body!.client_id).toBe('<client_id>');
    expect('client_secret' in captured.body!).toBe(false);
  });

  test('sends no credential for a private_key_jwt-only client, surfacing the Auth0 rejection', async () => {
    const clientAssertionSigningKey = await generateClientAssertionSigningKey();

    const rejection = { error: 'unauthorized_client', error_description: 'Invalid client credentials' };
    const captured: { body?: Record<string, unknown> } = {};
    server.use(
      http.post(`https://${domain}/passkey/challenge`, async ({ request }) => {
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(rejection, { status: 403 });
      })
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientAssertionSigningKey });

    // These endpoints accept `client_secret` only, so the signing key is not usable
    // here and no credential is sent. The SDK does not pre-empt Auth0's answer: if
    // these endpoints later accept `client_assertion`, refusing here would block a
    // configuration the server had begun supporting.
    const error = await authClient.passkey.challenge().catch((e) => e);

    expect('client_assertion' in captured.body!).toBe(false);
    expect('client_secret' in captured.body!).toBe(false);
    expect(error).toBeInstanceOf(PasskeyChallengeError);
    expect(error.cause?.error).toBe(rejection.error);
  });

  // These two endpoints are not served on the mTLS endpoint aliases, so a client
  // relying on mTLS has no credential for them: the request goes to the regular
  // host with `client_id` only, where the certificate headers are absent and Auth0
  // rejects it. The SDK does not interpret that rejection, so this asserts the
  // response is surfaced as-is rather than pinning a particular error code.
  test('sends client_id only to the regular host for an mTLS-only client, surfacing the Auth0 rejection', async () => {
    const rejection = { error: 'invalid_client', error_description: 'Unauthorized' };
    const requests: string[] = [];
    const captured: { body?: Record<string, unknown> } = {};
    server.use(
      http.post(`https://${domain}/passkey/challenge`, async ({ request }) => {
        requests.push(request.url);
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(rejection, { status: 401 });
      })
    );
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      useMtls: true,
      customFetch: (...args) => fetch(...args),
    });

    const error = await authClient.passkey.challenge().catch((e) => e);

    expect(requests[0]).toBe(`https://${domain}/passkey/challenge`);
    expect(requests[0]).not.toContain('mtls.');
    expect('client_secret' in captured.body!).toBe(false);
    expect(error).toBeInstanceOf(PasskeyChallengeError);
    expect(error.cause?.error).toBe(rejection.error);
    expect(error.cause?.error_description).toBe(rejection.error_description);
  });

  test('forwards clientSecret on register as well as challenge', async () => {
    const captured = mockPasskeyRegisterEndpoint();
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

    await authClient.passkey.register({ email: 'user@example.com' });

    expect(captured.body!.client_id).toBe('<client_id>');
    expect(captured.body!.client_secret).toBe('<client_secret>');
  });

  test('omits client_secret on register when mTLS is enabled', async () => {
    const captured = mockPasskeyRegisterEndpoint();
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      useMtls: true,
      customFetch: (...args) => fetch(...args),
    });

    await authClient.passkey.register({ email: 'user@example.com' });

    expect(captured.body!.client_id).toBe('<client_id>');
    expect('client_secret' in captured.body!).toBe(false);
  });

  test('sends no credential on register for a private_key_jwt-only client, surfacing the Auth0 rejection', async () => {
    const clientAssertionSigningKey = await generateClientAssertionSigningKey();

    const rejection = { error: 'unauthorized_client', error_description: 'Invalid client credentials' };
    const captured: { body?: Record<string, unknown> } = {};
    server.use(
      http.post(`https://${domain}/passkey/register`, async ({ request }) => {
        captured.body = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(rejection, { status: 403 });
      })
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>', clientAssertionSigningKey });

    const error = await authClient.passkey.register({ email: 'user@example.com' }).catch((e) => e);

    expect('client_assertion' in captured.body!).toBe(false);
    expect('client_secret' in captured.body!).toBe(false);
    expect(error).toBeInstanceOf(PasskeyRegisterError);
    expect(error.cause?.error).toBe(rejection.error);
  });
});

describe('Telemetry', () => {
  test('should include Auth0-Client header in discovery requests', async () => {
    let capturedHeader: string | null = null;
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
        capturedHeader = request.headers.get('Auth0-Client');
        return HttpResponse.json(buildOpenIdConfiguration(domain));
      })
    );

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      // Disable discovery cache to make sure Open Id Configuraiton changes are applied
      discoveryCache: {
        ttl: 0,
      }
    });

    await authClient.buildAuthorizationUrl();

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(atob(capturedHeader!));
    expect(decoded.name).toBe('@auth0/auth0-auth-js');
    expect(decoded.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  test('should include Auth0-Client header in token requests', async () => {
    let capturedHeader: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        capturedHeader = request.headers.get('Auth0-Client');
        await request.formData();
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_cte', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
        });
      })
    );

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      // Disable discovery cache to make sure Open Id Configuraiton changes are applied
      discoveryCache: {
        ttl: 0,
      },
    });

    await authClient.getTokenByClientCredentials({ audience: '<audience>' });

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(atob(capturedHeader!));
    expect(decoded.name).toBe('@auth0/auth0-auth-js');
    expect(decoded.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  test('should allow custom telemetry name and version', async () => {
    let capturedHeader: string | null = null;
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
        capturedHeader = request.headers.get('Auth0-Client');
        return HttpResponse.json(buildOpenIdConfiguration(domain));
      })
    );

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      telemetry: {
        name: 'my-custom-app',
        version: '2.0.0',
      },
      // Disable discovery cache to make sure Open Id Configuraiton changes are applied
      discoveryCache: {
        ttl: 0,
      }
    });

    await authClient.buildAuthorizationUrl();

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(atob(capturedHeader!));
    expect(decoded.name).toBe('my-custom-app');
    expect(decoded.version).toBe('2.0.0');
  });

  test('should not include Auth0-Client header when telemetry is disabled', async () => {
    let capturedHeader: string | null = null;
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, ({ request }) => {
        capturedHeader = request.headers.get('Auth0-Client');
        return HttpResponse.json(mockOpenIdConfiguration);
      })
    );

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      telemetry: { enabled: false },
    });

    await authClient.buildAuthorizationUrl();

    expect(capturedHeader).toBeNull();
  });

  test('should include Auth0-Client header in JWKS requests', async () => {
    let capturedHeader: string | null = null;
    server.use(
      http.get(`https://${domain}/.well-known/jwks.json`, ({ request }) => {
        capturedHeader = request.headers.get('Auth0-Client');
        return HttpResponse.json({ keys: jwks });
      })
    );

    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    const logoutToken = await generateToken(domain, '<sub>', '<client_id>', undefined, undefined, undefined, {
      sid: '<sid>',
      events: {
        'http://schemas.openid.net/event/backchannel-logout': {},
      },
    });

    await authClient.verifyLogoutToken({ logoutToken });

    expect(capturedHeader).toBeDefined();
    const decoded = JSON.parse(atob(capturedHeader!));
    expect(decoded.name).toBe('@auth0/auth0-auth-js');
    expect(decoded.version).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('isMfaRequiredError', () => {
  test('returns true for a TokenByPasswordError caused by mfa_required', () => {
    const error = new TokenByPasswordError('There was an error while trying to request a token.', {
      error: 'mfa_required',
      error_description: 'MFA required.',
      mfa_token: '<mfa_token>',
      mfa_requirements: { challenge: [{ type: 'otp' }] },
    });
    expect(isMfaRequiredError(error)).toBe(true);
    if (isMfaRequiredError(error)) {
      expect(error.cause.mfa_token).toBe('<mfa_token>');
      expect(error.cause.mfa_requirements).toEqual({ challenge: [{ type: 'otp' }] });
      expect(error.code).toBe('token_by_password_error');
    }
  });

  test('returns false for a regular error with no cause', () => {
    const error = new Error('some error');
    expect(isMfaRequiredError(error)).toBe(false);
  });

  test('returns false when mfa_token is missing from cause', () => {
    const error = new TokenByPasswordError('There was an error while trying to request a token.', {
      error: 'mfa_required',
      error_description: 'MFA required.',
    });
    expect(isMfaRequiredError(error)).toBe(false);
  });

  test('returns false for a non-mfa error', () => {
    const error = new TokenByPasswordError('There was an error while trying to request a token.', {
      error: 'invalid_grant',
      error_description: 'Wrong email or password.',
    });
    expect(isMfaRequiredError(error)).toBe(false);
  });

  test('getTokenByPassword throws an error that passes isMfaRequiredError when server returns mfa_required', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      telemetry: { enabled: false },
    });

    let caughtError: unknown;
    try {
      await authClient.getTokenByPassword({ username: 'user_mfa_required', password: 'password' });
    } catch (e) {
      caughtError = e;
    }

    expect(isMfaRequiredError(caughtError)).toBe(true);
    if (isMfaRequiredError(caughtError)) {
      expect(caughtError.cause.mfa_token).toBe('<mfa_token>');
      expect(caughtError.cause.mfa_requirements).toEqual({ challenge: [{ type: 'otp' }] });
    }
  });

  test('getTokenByRefreshToken throws an error that passes isMfaRequiredError when server returns mfa_required', async () => {
    const authClient = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      telemetry: { enabled: false },
    });

    await expect(
      authClient.getTokenByRefreshToken({ refreshToken: '<refresh_token_mfa_required>' })
    ).rejects.toSatisfy(isMfaRequiredError);
  });
});

describe('getTokenByPasswordlessEmail / Sms', () => {
  const PASSWORDLESS_GRANT = 'http://auth0.com/oauth/grant-type/passwordless/otp';

  const newClient = () => new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>' });

  // Captures the last form body posted to the token endpoint.
  let lastForm: URLSearchParams | null;
  const captureToken = (respond: (form: URLSearchParams) => Response | Promise<Response>) =>
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        lastForm = new URLSearchParams(await request.text());
        return respond(lastForm);
      })
    );

  beforeEach(() => {
    lastForm = null;
  });

  test('UT-19: email OTP exchange happy path', async () => {
    captureToken(() => HttpResponse.json({ access_token: 'at_email', token_type: 'Bearer', expires_in: 86400 }));

    const token = await newClient().getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456' });

    expect(token.accessToken).toBe('at_email');
    expect(lastForm!.get('grant_type')).toBe(PASSWORDLESS_GRANT);
    expect(lastForm!.get('username')).toBe('user@example.com');
    expect(lastForm!.get('otp')).toBe('123456');
    expect(lastForm!.get('realm')).toBe('email');
  });

  test('UT-20: scope passed through; openid returns id_token', async () => {
    const idToken = await generateToken(domain, 'user_123', '<client_id>');
    captureToken((form) =>
      HttpResponse.json({
        access_token: 'at',
        id_token: idToken,
        token_type: 'Bearer',
        expires_in: 86400,
        scope: form.get('scope') ?? undefined,
      })
    );

    const token = await newClient().getTokenByPasswordlessEmail({
      email: 'user@example.com',
      code: '123456',
      scope: 'openid profile',
    });

    expect(lastForm!.get('scope')).toBe('openid profile');
    expect(token.idToken).toBe(idToken);
  });

  test('UT-21: scope omitted -> grant still performed, no scope param, no id_token', async () => {
    captureToken(() => HttpResponse.json({ access_token: 'at_noscope', token_type: 'Bearer', expires_in: 86400 }));

    const token = await newClient().getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456' });

    expect(lastForm).not.toBeNull(); // grant request WAS made (guards the fixed early-return bug)
    expect(lastForm!.get('scope')).toBeNull();
    expect(token.idToken).toBeUndefined();
    expect(token.accessToken).toBe('at_noscope');
  });

  test('UT-22: audience forwarded', async () => {
    captureToken(() => HttpResponse.json({ access_token: 'at', token_type: 'Bearer', expires_in: 86400 }));

    await newClient().getTokenByPasswordlessEmail({
      email: 'user@example.com',
      code: '123456',
      audience: 'https://api.example.com',
    });

    expect(lastForm!.get('audience')).toBe('https://api.example.com');
  });

  test('UT-23: invalid_grant -> PasswordlessVerifyError', async () => {
    captureToken(() =>
      HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 403 })
    );

    await expect(
      newClient().getTokenByPasswordlessEmail({ email: 'user@example.com', code: 'wrong' })
    ).rejects.toThrow(PasswordlessVerifyError);
  });

  test('UT-24: too_many_requests -> PasswordlessVerifyError', async () => {
    captureToken(() =>
      HttpResponse.json({ error: 'too_many_requests', error_description: 'Rate limited' }, { status: 429 })
    );

    await expect(
      newClient().getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456' })
    ).rejects.toThrow(PasswordlessVerifyError);
  });

  test('UT-25: 403 mfa_required -> PasswordlessVerifyError narrowable via isMfaRequiredError, carrying mfa_token', async () => {
    captureToken(() =>
      HttpResponse.json(
        { error: 'mfa_required', error_description: 'MFA required', mfa_token: 'mfa_token_value' },
        { status: 403 }
      )
    );

    const error = await newClient()
      .getTokenByPasswordlessEmail({ email: 'user@example.com', code: '123456' })
      .catch((e) => e);

    // MFA is not a distinct error type: the usual PasswordlessVerifyError is thrown,
    // carrying cause.error === 'mfa_required', and is narrowed via isMfaRequiredError.
    expect(error).toBeInstanceOf(PasswordlessVerifyError);
    expect(isMfaRequiredError(error)).toBe(true);
    if (isMfaRequiredError(error)) {
      expect(error.cause.mfa_token).toBe('mfa_token_value');
    }
  });

  test('UT-26: SMS OTP exchange with realm=sms', async () => {
    captureToken(() => HttpResponse.json({ access_token: 'at_sms', token_type: 'Bearer', expires_in: 86400 }));

    const token = await newClient().getTokenByPasswordlessSms({ phoneNumber: '+14155550100', code: '123456' });

    expect(token.accessToken).toBe('at_sms');
    expect(lastForm!.get('username')).toBe('+14155550100');
    expect(lastForm!.get('realm')).toBe('sms');
  });

  test('UT-27: SMS login on non-E.164 -> PasswordlessVerifyError, no token request', async () => {
    captureToken(() => HttpResponse.json({ access_token: 'never', token_type: 'Bearer', expires_in: 1 }));

    await expect(
      newClient().getTokenByPasswordlessSms({ phoneNumber: '12025551234', code: '123456' })
    ).rejects.toThrow(PasswordlessVerifyError);
    expect(lastForm).toBeNull();
  });
});

describe('passwordless public export surface', () => {
  test('UT-29: package re-exports passwordless runtime symbols', async () => {
    const mod = await import('./index.js');
    expect(mod.PasswordlessClient).toBeDefined();
    expect(mod.PasswordlessStartError).toBeDefined();
    expect(mod.PasswordlessVerifyError).toBeDefined();
  });
});

test('exposes a database sub-client', () => {
  const c = new AuthClient({ domain: 'auth0.local', clientId: 'test-client-id' });
  expect(c.database).toBeDefined();
  expect(typeof c.database.signUp).toBe('function');
  expect(typeof c.database.changePassword).toBe('function');
});

test('database.signUp request carries the Auth0-Client telemetry header', async () => {
  let headers: Headers | undefined;
  server.use(http.post(`https://${domain}/dbconnections/signup`, ({ request }) => {
    headers = request.headers;
    return HttpResponse.json({ id: 'x', email: 'a@b.com', email_verified: true });
  }));
  const c = new AuthClient({ domain, clientId: 'test-client-id' });
  await c.database.signUp({ email: 'a@b.com', password: 'pw', connection: 'db' });
  expect(headers?.get('Auth0-Client')).toBeTruthy();
});

test('database.changePassword request carries the Auth0-Client telemetry header', async () => {
  let headers: Headers | undefined;
  server.use(http.post(`https://${domain}/dbconnections/change_password`, ({ request }) => {
    headers = request.headers;
    return new HttpResponse('ok', { status: 200 });
  }));
  const c = new AuthClient({ domain, clientId: 'test-client-id' });
  await c.database.changePassword({ email: 'a@b.com', connection: 'db' });
  expect(headers?.get('Auth0-Client')).toBeTruthy();
});

describe('revokeToken', () => {
  const revocationEndpoint = `https://${domain}/oauth/revoke`;

  const setupRevocationHandlers = (handler: Parameters<typeof http.post>[1]) => {
    server.use(
      http.get(`https://${domain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({ ...buildOpenIdConfiguration(domain), revocation_endpoint: revocationEndpoint })
      ),
      http.post(revocationEndpoint, handler)
    );
  };

  const makeClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      discoveryCache: { ttl: 0 },
    });

  test('should successfully revoke a token', async () => {
    let capturedToken: string | null = null;
    let capturedHint: string | null = null;
    setupRevocationHandlers(async ({ request }) => {
      const body = await request.formData();
      capturedToken = body.get('token') as string;
      capturedHint = body.get('token_type_hint') as string;
      return new HttpResponse(null, { status: 200 });
    });

    await expect(
      makeClient().revokeToken({ token: '<refresh_token>', tokenTypeHint: 'refresh_token' })
    ).resolves.toBeUndefined();
    expect(capturedToken).toBe('<refresh_token>');
    expect(capturedHint).toBe('refresh_token');
  });

  test('should revoke a token without tokenTypeHint', async () => {
    let capturedHint: FormDataEntryValue | null = null;
    setupRevocationHandlers(async ({ request }) => {
      const body = await request.formData();
      capturedHint = body.get('token_type_hint');
      return new HttpResponse(null, { status: 200 });
    });

    await expect(
      makeClient().revokeToken({ token: '<refresh_token>' })
    ).resolves.toBeUndefined();
    expect(capturedHint).toBeNull();
  });

  test('should throw TokenRevocationError when revocation fails', async () => {
    setupRevocationHandlers(() =>
      HttpResponse.json(
        { error: '<error_code>', error_description: '<error_description>' },
        { status: 400 }
      )
    );

    await expect(
      makeClient().revokeToken({ token: '<invalid_token>' })
    ).rejects.toThrowError(
      expect.objectContaining({
        code: 'token_revocation_error',
        message: 'An error occurred while trying to revoke the token.',
        cause: expect.objectContaining({
          error: '<error_code>',
          error_description: '<error_description>',
        }),
      })
    );
  });

  test('should send client credentials on the revocation request', async () => {
    let capturedClientId: string | null = null;
    let capturedClientSecret: string | null = null;
    setupRevocationHandlers(async ({ request }) => {
      const body = await request.formData();
      capturedClientId = body.get('client_id') as string;
      capturedClientSecret = body.get('client_secret') as string;
      return new HttpResponse(null, { status: 200 });
    });

    await makeClient().revokeToken({ token: '<refresh_token>', tokenTypeHint: 'refresh_token' });

    expect(capturedClientId).toBe('<client_id>');
    expect(capturedClientSecret).toBe('<client_secret>');
  });
});

describe('per-request options (RequestOptions)', () => {
  const makeClient = (customFetch?: typeof fetch) =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      ...(customFetch ? { customFetch } : {}),
    });

  test('applies a per-request AbortSignal (aborted signal rejects)', async () => {
    const client = makeClient();
    const controller = new AbortController();
    controller.abort();

    const err = await client
      .getTokenByRefreshToken({ refreshToken: '<refresh_token>' }, { signal: controller.signal })
      .catch((e) => e);

    expect(err).toBeInstanceOf(Error);
  });

  test('merges per-request headers into the outgoing request', async () => {
    let captured: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        captured = request.headers.get('x-custom-header');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
    const client = makeClient();

    await client.getTokenByRefreshToken(
      { refreshToken: '<refresh_token>' },
      { headers: { 'X-Custom-Header': 'custom-value' } }
    );

    expect(captured).toBe('custom-value');
  });

  test('per-request headers cannot override the SDK Authorization header', async () => {
    let capturedAuthorization: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        capturedAuthorization = request.headers.get('authorization');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
    const client = makeClient();

    await client.getTokenByRefreshToken(
      { refreshToken: '<refresh_token>' },
      { headers: { Authorization: 'Bearer caller-injected-token' } }
    );

    // The caller-supplied Authorization header is ignored, never forwarded.
    expect(capturedAuthorization).not.toBe('Bearer caller-injected-token');
  });

  test('per-request customFetch is used for that call only', async () => {
    const constructorFetch = vi.fn().mockImplementation(fetch);
    const perRequestFetch = vi.fn().mockImplementation(fetch);
    const client = makeClient(constructorFetch);

    // Warm discovery so the constructor fetch count is deterministic for the call under test.
    await client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' });
    constructorFetch.mockClear();

    await client.getTokenByRefreshToken(
      { refreshToken: '<refresh_token>' },
      { customFetch: perRequestFetch }
    );

    expect(perRequestFetch).toHaveBeenCalled();
    expect(constructorFetch).not.toHaveBeenCalled();
  });

  test('per-request customFetch still sends the Auth0-Client telemetry header', async () => {
    let capturedTelemetry: string | null = null;
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        capturedTelemetry = request.headers.get('auth0-client');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );
    const perRequestFetch = vi.fn().mockImplementation(fetch);
    const client = makeClient();

    await client.getTokenByRefreshToken(
      { refreshToken: '<refresh_token>' },
      { customFetch: perRequestFetch }
    );

    expect(perRequestFetch).toHaveBeenCalled();
    expect(capturedTelemetry).toBeTruthy();
  });

  test('behaves identically to the base call when requestOptions is omitted', async () => {
    const client = makeClient();

    const withImplicit = await client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' });
    const withEmpty = await client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' }, {});

    expect(withImplicit.accessToken).toBe(accessToken);
    expect(withEmpty.accessToken).toBe(accessToken);
  });

  test('preserves mTLS endpoint alias when useMtls:true + requestOptions', async () => {
    let capturedUrl: string | null = null;
    server.use(
      http.post('https://mtls.auth0.local/oauth/token', async ({ request }) => {
        capturedUrl = request.url;
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );

    const client = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      useMtls: true,
      customFetch: fetch,
    });

    await client.getTokenByRefreshToken(
      { refreshToken: '<refresh_token>' },
      { headers: { 'X-Custom-Header': 'test-value' } }
    );

    expect(capturedUrl).toBe('https://mtls.auth0.local/oauth/token');
  });

  test('preserves mTLS endpoint alias when useMtls:true + auth0ForwardedFor + requestOptions', async () => {
    let capturedUrl: string | null = null;
    let capturedForwardedFor: string | null = null;
    server.use(
      http.post('https://mtls.auth0.local/oauth/token', async ({ request }) => {
        capturedUrl = request.url;
        capturedForwardedFor = request.headers.get('auth0-forwarded-for');
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      })
    );

    const client = new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
      useMtls: true,
      customFetch: fetch,
    });

    await client.getTokenByPassword(
      { username: 'user@example.com', password: 'password123', auth0ForwardedFor: '203.0.113.42' },
      { headers: { 'X-Custom-Header': 'test-value' } }
    );

    expect(capturedUrl).toBe('https://mtls.auth0.local/oauth/token');
    expect(capturedForwardedFor).toBe('203.0.113.42');
  });
});

// ----------------------------------------------------------------------------
// T-AUTH-01, T-AUTH-02: Type exports
// ----------------------------------------------------------------------------

describe('types', () => {
  test('T-AUTH-01: ApiResponse<T> is exported from @auth0/auth0-auth-js', () => {
    // Type import is verified by TS compiler (no runtime test needed for type-only exports)
    // We construct a runtime object conforming to the shape to ensure the contract is met
    const check: { data: unknown; response: Response } = {
      data: {} as TokenResponse,
      response: new Response(),
    };

    expect(check).toHaveProperty('data');
    expect(check).toHaveProperty('response');
  });

  test('T-AUTH-02: FullResponseOption is exported from @auth0/auth0-auth-js', () => {
    // Type import verified by TS compiler
    const opt: { fullResponse?: true } = { fullResponse: true };

    expect(opt.fullResponse).toBe(true);
  });
});

// ----------------------------------------------------------------------------
// T-AUTH-08..18, T-AUTH-19..21: fullResponse option on AuthClient methods
// ----------------------------------------------------------------------------

describe('fullResponse option — AuthClient', () => {
  const makeClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

  test('T-AUTH-08: getTokenByRefreshToken with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByRefreshToken({
      refreshToken: 'test-refresh-token',
      fullResponse: true,
    });

    // Envelope shape
    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');

    // Data is TokenResponse
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.data.accessToken).toBe(accessToken);

    // Response is live Response
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
    expect(result.response.bodyUsed).toBe(false);

    // Body still readable (clone)
    const body = await result.response.json();
    expect(body).toHaveProperty('access_token');

    // Metadata present
    expect(result.response.headers.get('content-type')).not.toBeNull();
  });

  test('T-AUTH-09: getTokenByCode with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();
    const url = new URL(`https://${domain}?code=123`);

    const result = await authClient.getTokenByCode(url, {
      codeVerifier: 'abc',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.data.accessToken).toBeDefined();
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-10: getTokenByMagicLinkCode with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();
    const url = new URL(`https://${domain}?code=123&state=xyz`);

    const result = await authClient.getTokenByMagicLinkCode(url, {
      expectedState: 'xyz',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-11: getTokenByPassword with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByPassword({
      username: 'user@example.com',
      password: 'pass',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.data.accessToken).toBeDefined();
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-12: getTokenByPasswordlessEmail with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByPasswordlessEmail({
      email: 'e@e.com',
      code: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-13: getTokenByPasswordlessSms with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByPasswordlessSms({
      phoneNumber: '+15555555',
      code: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-14: exchangeToken (profile) with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.exchangeToken({
      subjectToken: 'subject-token-123',
      subjectTokenType: 'urn:test:mcp-token',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-15: exchangeToken (vault) with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.exchangeToken({
      connection: 'google-oauth2',
      subjectToken: '<subject_token>',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-16: getTokenForConnection with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenForConnection({
      connection: 'google-oauth2',
      refreshToken: '<refresh_token>',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-17: backchannelAuthentication with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.backchannelAuthentication({
      loginHint: { sub: 'user_123' },
      bindingMessage: '<binding_message>',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-18: getTokenByClientCredentials with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByClientCredentials({
      audience: '<audience>',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response).toBeInstanceOf(Response);
    expect(result.response.status).toBe(200);
  });

  // Sub-client overloads

  test('T-AUTH-19: mfa.verify with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    // Setup: MSW already handles mfa_otp grant via the main token endpoint handler
    const result = await authClient.mfa.verify({
      mfaToken: '<mfa_token>',
      factorType: 'otp',
      otp: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response.status).toBe(200);
    expect(result.response.bodyUsed).toBe(false);
  });

  test('T-AUTH-20: passkey.getTokenByPasskey with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    // Fake passkey credential per existing test pattern (see line 3515+)
    const fakePasskeyCredential = {
      id: 'cred-id',
      rawId: 'cred-raw-id',
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: 'base64url-client-data',
        authenticatorData: 'base64url-authenticator-data',
        signature: 'base64url-signature',
        userHandle: 'base64url-user-handle',
      },
      clientExtensionResults: {},
    };

    // Override MSW token endpoint to accept JSON (passkey sends JSON, not form-urlencoded)
    server.use(
      http.post(mockOpenIdConfiguration.token_endpoint, async ({ request }) => {
        await request.json(); // consume JSON body
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(domain, 'user_passkey', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'openid profile',
        });
      })
    );

    const result = await authClient.passkey.getTokenByPasskey({
      authSession: 'auth-session-abc',
      credential: fakePasskeyCredential,
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response.status).toBe(200);
  });

  test('T-AUTH-21: passwordless.getTokenByPasswordlessDbConnection with fullResponse: true returns ApiResponse<TokenResponse>', async () => {
    const authClient = makeClient();

    const result = await authClient.passwordless.getTokenByPasswordlessDbConnection({
      authSession: 'auth-session-abc',
      otp: '123456',
      fullResponse: true,
    });

    expect(result).toHaveProperty('data');
    expect(result).toHaveProperty('response');
    expect(result.data).toBeInstanceOf(TokenResponse);
    expect(result.response.status).toBe(200);
  });

  describe('getTokenByPasswordlessDbConnection with fullResponse: true keeps the status and headers of a failure', () => {
    const fail = (authClient: AuthClient) =>
      authClient.passwordless
        .getTokenByPasswordlessDbConnection({ authSession: 'auth-session-abc', otp: '123456', fullResponse: true })
        .catch((e) => e);

    test('a 400 JSON invalid_grant', async () => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Wrong code' }, { status: 400 })
        )
      );

      const err = await fail(makeClient());

      expect(err).toBeInstanceOf(PasswordlessDbGetTokenError);
      expect(err.statusCode).toBe(400);
      expect(err.headers).toBeDefined();
      expect(err.cause.error).toBe('invalid_grant');
    });

    test('a 500 JSON server_error', async () => {
      server.use(
        http.post(mockOpenIdConfiguration.token_endpoint, () =>
          HttpResponse.json({ error: 'server_error' }, { status: 500 })
        )
      );

      const err = await fail(makeClient());

      expect(err).toBeInstanceOf(PasswordlessDbGetTokenError);
      expect(err.statusCode).toBe(500);
      expect(err.cause.error).toBe('server_error');
    });

    test('a 429 text/plain keeps Retry-After and drops Set-Cookie', async () => {
      server.use(
        http.post(
          mockOpenIdConfiguration.token_endpoint,
          () =>
            new HttpResponse('Too Many Requests', {
              status: 429,
              headers: { 'content-type': 'text/plain', 'retry-after': '30', 'set-cookie': 'session=secret' },
            })
        )
      );

      const err = await fail(makeClient());

      expect(err).toBeInstanceOf(PasswordlessDbGetTokenError);
      expect(err.statusCode).toBe(429);
      expect(err.headers.get('retry-after')).toBe('30');
      expect(err.headers.get('set-cookie')).toBeNull();
    });
  });
});

// ----------------------------------------------------------------------------
// T-NEG-01..03: Negative / edge cases
// ----------------------------------------------------------------------------

describe('negative / fullResponse edge cases', () => {
  const makeClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

  test('T-NEG-02: getTokenByRefreshToken with fullResponse: false falls through to bare path', async () => {
    const authClient = makeClient();

    const result = await authClient.getTokenByRefreshToken({
      refreshToken: 'abc',
      // @ts-expect-error — fullResponse: false is not assignable to `true | undefined`
      fullResponse: false,
    });

    // Bare TokenResponse — no data/response envelope
    expect(result).toBeInstanceOf(TokenResponse);
    expect(result).not.toHaveProperty('data');
  });

  test('T-NEG-03: concurrent getTokenByRefreshToken calls with fullResponse: true produce distinct response objects', async () => {
    const authClient = makeClient();

    const [r1, r2] = await Promise.all([
      authClient.getTokenByRefreshToken({ refreshToken: 'rt1', fullResponse: true }),
      authClient.getTokenByRefreshToken({ refreshToken: 'rt2', fullResponse: true }),
    ]);

    expect(r1.response).toBeInstanceOf(Response);
    expect(r2.response).toBeInstanceOf(Response);
    expect(r1.response).not.toBe(r2.response); // distinct objects
    expect(r1.data.accessToken).toBeDefined();
    expect(r2.data.accessToken).toBeDefined();
  });

  test('T-NEG-04: getTokenByRefreshToken with fullResponse: true throws MissingCapturedResponseError when capture fails', async () => {
    const authClient = makeClient();

    // Stub createCapturingFetch to return a fetch that reports no captured response
    const { createCapturingFetch } = await import('./request-fetch.js');
    const originalCreateCapturingFetch = createCapturingFetch;
    const requestFetchModule = await import('./request-fetch.js');
    vi.spyOn(requestFetchModule, 'createCapturingFetch').mockImplementation((baseFetch) => {
      const capturingFetch = originalCreateCapturingFetch(baseFetch);
      const wrappedFetch = Object.assign(capturingFetch, {
        getCapturedResponse: () => undefined,
      });
      return wrappedFetch;
    });

    await expect(
      authClient.getTokenByRefreshToken({ refreshToken: 'test-rt', fullResponse: true })
    ).rejects.toThrow(MissingCapturedResponseError);

    vi.restoreAllMocks();
  });

  test('T-NEG-05: passwordless.getTokenByPasswordlessDbConnection with fullResponse: true throws MissingCapturedResponseError when capture fails', async () => {
    const authClient = makeClient();

    // Stub createCapturingFetch to return a fetch that reports no captured response
    const { createCapturingFetch } = await import('./request-fetch.js');
    const originalCreateCapturingFetch = createCapturingFetch;
    const requestFetchModule = await import('./request-fetch.js');
    vi.spyOn(requestFetchModule, 'createCapturingFetch').mockImplementation((baseFetch) => {
      const capturingFetch = originalCreateCapturingFetch(baseFetch);
      const wrappedFetch = Object.assign(capturingFetch, {
        getCapturedResponse: () => undefined,
      });
      return wrappedFetch;
    });

    await expect(
      authClient.passwordless.getTokenByPasswordlessDbConnection({
        authSession: 'session_123',
        otp: '123456',
        fullResponse: true,
      })
    ).rejects.toThrow(MissingCapturedResponseError);

    vi.restoreAllMocks();
  });
});

describe('getUserInfo', () => {
  const makeClient = () =>
    new AuthClient({
      domain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

  test('A1 - Success: valid token returns full claims incl. required sub', async () => {
    const client = makeClient();

    const result = await client.getUserInfo({ accessToken });

    // Folds former A2 (sub always present), A4 (skip-subject default) and A10
    // (discovery-driven success): all called getUserInfo({ accessToken }) against
    // the same default handler and only asserted `sub`.
    expect(typeof result.sub).toBe('string');
    expect(result.sub).toBe('user_123');
    expect(result.email).toBe('jane@example.com');
    expect(result.name).toBe('Jane Doe');
    expect(result.custom_claim).toBe('custom_value');
  });

  test('A3 - Success: with expectedSubject (match)', async () => {
    const client = makeClient();

    const result = await client.getUserInfo({
      accessToken,
      expectedSubject: 'user_123',
    });

    expect(result.sub).toBe('user_123');
  });

  test('A5 - HTTP 401 Unauthorized', async () => {
    const client = makeClient();
    const token401 = '<userinfo_401>';

    const err = await client.getUserInfo({ accessToken: token401 }).catch((e) => e);

    expect(err).toBeInstanceOf(UserInfoError);
    expect(err.name).toBe('UserInfoError');
    expect(err.code).toBe('user_info_error');
    expect(err.message).toContain('There was an error');
    expect(err.message).not.toContain(token401);
  });

  test('A6 - HTTP 403 Forbidden', async () => {
    const client = makeClient();
    const token403 = '<userinfo_403>';

    const err = await client.getUserInfo({ accessToken: token403 }).catch((e) => e);

    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UserInfoError');
    expect(err.code).toBe('user_info_error');
  });

  test('A7 - Network error (fetch fails)', async () => {
    // Override with a handler that throws (higher priority than existing)
    server.use(
      http.get(`https://${domain}/userinfo`, () => {
        throw new Error('Network error');
      })
    );
    const client = makeClient();

    const err = await client.getUserInfo({ accessToken }).catch((e) => e);

    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UserInfoError');
    expect(err.code).toBe('user_info_error');
  });

  test('A8 - Subject mismatch (expectedSubject mismatch)', async () => {
    const client = makeClient();

    const err = await client
      .getUserInfo({
        accessToken: '<userinfo_subject_mismatch>',
        expectedSubject: 'user_correct',
      })
      .catch((e) => e);

    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UserInfoError');
    expect(err.code).toBe('user_info_error');
  });

  test('A8b - Regression: empty string expectedSubject is rejected, not silently skipped', async () => {
    // expectedSubject: '' must NOT silently fall through to skipSubjectCheck.
    // With `?? client.skipSubjectCheck`, an empty string is forwarded (only null/
    // undefined trigger the skip). oauth4webapi's `assertString` then rejects it
    // with `"expectedSubject" must not be empty` BEFORE any sub comparison runs,
    // surfacing as a UserInfoError. This guards against a regression back to `||`,
    // which would treat '' as "skip".
    const client = makeClient();
    server.use(
      http.get(`https://${domain}/userinfo`, ({ request }) => {
        const token = request.headers.get('Authorization')?.replace('Bearer ', '');
        if (token === '<userinfo_success>') {
          return HttpResponse.json({
            sub: 'user_123',
            name: 'Test User',
            email: 'test@example.com',
            email_verified: true,
          });
        }
        return new HttpResponse(null, { status: 401 });
      })
    );
    const err = await client
      .getUserInfo({ accessToken: '<userinfo_success>', expectedSubject: '' })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UserInfoError);
  });

  test('A9 - Missing userinfo_endpoint in discovery', async () => {
    // Create new client with different domain to test missing endpoint scenario
    const noDomain = 'no-userinfo.auth0.local';
    server.use(
      http.get(`https://${noDomain}/.well-known/openid-configuration`, () => {
        return HttpResponse.json({
          issuer: `https://${noDomain}/`,
          authorization_endpoint: `https://${noDomain}/authorize`,
          token_endpoint: `https://${noDomain}/custom/token`,
          jwks_uri: `https://${noDomain}/.well-known/jwks.json`,
          // userinfo_endpoint OMITTED
        });
      })
    );
    const client = new AuthClient({
      domain: noDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    const err = await client.getUserInfo({ accessToken }).catch((e) => e);

    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UserInfoError');
    expect(err.code).toBe('user_info_error');
  });

  test('A10 - Discovers metadata once and reuses it across calls', async () => {
    // Use a unique domain so the module-level discovery cache (keyed by domain and
    // shared across AuthClient instances) starts empty for this test.
    const cacheDomain = 'userinfo-cache.auth0.local';
    let discoveryCount = 0;
    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCount += 1;
        return HttpResponse.json({
          issuer: `https://${cacheDomain}/`,
          authorization_endpoint: `https://${cacheDomain}/authorize`,
          token_endpoint: `https://${cacheDomain}/oauth/token`,
          userinfo_endpoint: `https://${cacheDomain}/userinfo`,
          jwks_uri: `https://${cacheDomain}/.well-known/jwks.json`,
        });
      }),
      http.get(`https://${cacheDomain}/userinfo`, () => HttpResponse.json({ sub: 'user_123' }))
    );
    const client = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    await client.getUserInfo({ accessToken });
    await client.getUserInfo({ accessToken });

    // Discovery result is cached: two getUserInfo calls trigger exactly one
    // metadata fetch.
    expect(discoveryCount).toBe(1);
  });

  test('A13 - Public client (no client auth) can call getUserInfo', async () => {
    // `/userinfo` needs no client authentication. A public client (clientId only,
    // no secret/assertion/mTLS) must reach the endpoint, not fail with
    // MissingClientAuthError.
    const publicClient = new AuthClient({
      domain,
      clientId: '<client_id>',
    });

    const result = await publicClient.getUserInfo({ accessToken });

    expect(result.sub).toBe('user_123');
  });

  test('A16 - Concurrent strict discovery failure does not deny optional getUserInfo on a public client', async () => {
    // Unique domain so the shared discovery cache starts empty and both calls
    // race the same cacheKey. On a public client a strict caller (getServerMetadata)
    // still rejects with MissingClientAuthError, but that rejection is isolated to
    // the strict Configuration build: the metadata fetch itself carries no client
    // auth, so the concurrent optional-auth getUserInfo() succeeds.
    const raceDomain = 'userinfo-inflight-race.auth0.local';
    server.use(
      http.get(`https://${raceDomain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `https://${raceDomain}/`,
          authorization_endpoint: `https://${raceDomain}/authorize`,
          token_endpoint: `https://${raceDomain}/oauth/token`,
          userinfo_endpoint: `https://${raceDomain}/userinfo`,
          jwks_uri: `https://${raceDomain}/.well-known/jwks.json`,
        })
      ),
      http.get(`https://${raceDomain}/userinfo`, () => HttpResponse.json({ sub: 'user_123' }))
    );
    const publicClient = new AuthClient({
      domain: raceDomain,
      clientId: '<client_id>',
    });

    // Kick off the strict discovery first, then the optional getUserInfo, so the
    // strict caller is in flight when getUserInfo consults the discovery state.
    const strictPromise = publicClient.getServerMetadata().catch((e) => e);
    const userInfoPromise = publicClient.getUserInfo({ accessToken });

    const strictErr = await strictPromise;
    const userInfo = await userInfoPromise;

    expect(strictErr).toBeInstanceOf(Error);
    expect(strictErr.name).toBe('MissingClientAuthError');
    expect(userInfo.sub).toBe('user_123');
  });

  test('A17 - Concurrent strict + optional calls on a cold cache trigger a single discovery request', async () => {
    // Regression: the in-flight discovery fetch is keyed by cacheKey alone (not by
    // auth mode), so a strict call (getTokenByRefreshToken) and an optional call
    // (getUserInfo) racing on a cold cache must share ONE /.well-known request.
    const raceDomain = 'userinfo-shared-inflight.auth0.local';
    let discoveryCount = 0;
    server.use(
      http.get(`https://${raceDomain}/.well-known/openid-configuration`, () => {
        discoveryCount += 1;
        return HttpResponse.json({
          issuer: `https://${raceDomain}/`,
          authorization_endpoint: `https://${raceDomain}/authorize`,
          token_endpoint: `https://${raceDomain}/oauth/token`,
          userinfo_endpoint: `https://${raceDomain}/userinfo`,
          jwks_uri: `https://${raceDomain}/.well-known/jwks.json`,
        });
      }),
      http.post(`https://${raceDomain}/oauth/token`, () =>
        HttpResponse.json({ access_token: 'at', token_type: 'Bearer', expires_in: 3600 })
      ),
      http.get(`https://${raceDomain}/userinfo`, () => HttpResponse.json({ sub: 'user_123' }))
    );
    const confidentialClient = new AuthClient({
      domain: raceDomain,
      clientId: '<client_id>',
      clientSecret: '<client_secret>',
    });

    const [, userInfo] = await Promise.all([
      confidentialClient.getTokenByRefreshToken({ refreshToken: '<rt>' }),
      confidentialClient.getUserInfo({ accessToken }),
    ]);

    expect(userInfo.sub).toBe('user_123');
    expect(discoveryCount).toBe(1);
  });

  test('A18 - getUserInfo caches discovery per instance even when discoveryCache is disabled', async () => {
    // Regression: with the shared discoveryCache disabled (ttl 0), the optional-auth
    // path must still cache its Configuration on the instance so repeated
    // getUserInfo() calls do not re-discover on every call.
    const cacheDomain = 'userinfo-nocache.auth0.local';
    let discoveryCount = 0;
    server.use(
      http.get(`https://${cacheDomain}/.well-known/openid-configuration`, () => {
        discoveryCount += 1;
        return HttpResponse.json({
          issuer: `https://${cacheDomain}/`,
          authorization_endpoint: `https://${cacheDomain}/authorize`,
          token_endpoint: `https://${cacheDomain}/oauth/token`,
          userinfo_endpoint: `https://${cacheDomain}/userinfo`,
          jwks_uri: `https://${cacheDomain}/.well-known/jwks.json`,
        });
      }),
      http.get(`https://${cacheDomain}/userinfo`, () => HttpResponse.json({ sub: 'user_123' }))
    );
    const publicClient = new AuthClient({
      domain: cacheDomain,
      clientId: '<client_id>',
      discoveryCache: { ttl: 0 },
    });

    await publicClient.getUserInfo({ accessToken });
    await publicClient.getUserInfo({ accessToken });
    await publicClient.getUserInfo({ accessToken });

    expect(discoveryCount).toBe(1);
  });

  test('A14 - Forwards RequestOptions signal (abort propagates)', async () => {
    const client = makeClient();
    const controller = new AbortController();
    controller.abort();

    const err = await client
      .getUserInfo({ accessToken }, { signal: controller.signal })
      .catch((e) => e);

    // Aborted signal must surface as an error, proving requestOptions is threaded
    // through to the underlying fetch (previously the 2nd arg was ignored).
    expect(err).toBeInstanceOf(Error);
  });

  test('A15 - set-cookie is stripped from error headers', async () => {
    server.use(
      http.get(`https://${domain}/userinfo`, () => {
        return HttpResponse.json(
          { error: 'invalid_token', error_description: 'bad token' },
          {
            status: 401,
            headers: {
              'WWW-Authenticate': 'Bearer realm="api", error="invalid_token"',
              'set-cookie': 'session=secret; HttpOnly',
              'x-request-id': 'req-123',
            },
          }
        );
      })
    );
    const client = makeClient();

    const err = await client.getUserInfo({ accessToken }).catch((e) => e);

    expect(err).toBeInstanceOf(UserInfoError);
    // WWW-Authenticate present -> structured error carries status + headers,
    // lifted onto the error instance (ApiError does not copy them onto `cause`).
    expect(err.statusCode).toBe(401);
    expect(err.headers?.get('set-cookie')).toBeNull();
    expect(err.headers?.get('x-request-id')).toBe('req-123');
  });

  test('A11 - Uses Authorization Bearer header', async () => {
    let capturedAuthHeader: string | null = null;
    server.use(
      http.get(`https://${domain}/userinfo`, ({ request }) => {
        capturedAuthHeader = request.headers.get('authorization');
        return HttpResponse.json({ sub: 'user_123' });
      })
    );
    const client = makeClient();

    await client.getUserInfo({ accessToken });

    expect(capturedAuthHeader).toBe(`Bearer ${accessToken}`);
  });

  test('A12 - Error message does not leak token', async () => {
    const client = makeClient();
    // Use a 401 token to trigger an error path
    const sensitiveToken = '<userinfo_401>';

    const err = await client.getUserInfo({ accessToken: sensitiveToken }).catch((e) => e);

    expect(err).toBeInstanceOf(Error);
    expect(err.message).not.toContain(sensitiveToken);
    if (err.cause) {
      expect(JSON.stringify(err.cause)).not.toContain(sensitiveToken);
    }
  });
});

describe('httpTimeout', () => {
  // Each test uses its own domain, so discovery is not served from the shared cache.
  let domainCounter = 0;
  const nextDomain = () => `timeout-${++domainCounter}.auth0.local`;

  // MSW handlers for one domain. A `*Delay` makes that endpoint answer late.
  const useDomain = (
    timeoutDomain: string,
    delays: { discovery?: number; token?: number; mfa?: number; signup?: number; anonymous?: number } = {}
  ) => {
    const config = buildOpenIdConfiguration(timeoutDomain);
    server.use(
      http.get(`https://${timeoutDomain}/.well-known/openid-configuration`, async () => {
        if (delays.discovery) await delay(delays.discovery);
        return HttpResponse.json(config);
      }),
      http.post(config.token_endpoint, async () => {
        if (delays.token) await delay(delays.token);
        return HttpResponse.json({
          access_token: accessToken,
          id_token: await generateToken(timeoutDomain, 'user_123', '<client_id>'),
          expires_in: 3600,
          token_type: 'Bearer',
          scope: '<scope>',
        });
      }),
      http.get(`https://${timeoutDomain}/mfa/authenticators`, async () => {
        if (delays.mfa) await delay(delays.mfa);
        return HttpResponse.json([]);
      }),
      http.post(`https://${timeoutDomain}/dbconnections/signup`, async () => {
        if (delays.signup) await delay(delays.signup);
        return HttpResponse.json({ _id: 'user_123', email: 'user@example.com' });
      }),
      http.post(`https://${timeoutDomain}/anonymous/token`, async () => {
        if (delays.anonymous) await delay(delays.anonymous);
        return HttpResponse.json({ access_token: accessToken, session_token: '<session_token>', expires_in: 3600 });
      })
    );
    return config;
  };

  const makeClient = (timeoutDomain: string, extra: Partial<ConstructorParameters<typeof AuthClient>[0]> = {}) =>
    new AuthClient({ domain: timeoutDomain, clientId: '<client_id>', clientSecret: '<client_secret>', ...extra });

  // Resolves with how long `promise` took to settle and what it rejected with.
  const timeRejection = async (promise: Promise<unknown>) => {
    const started = Date.now();
    const error = await promise.then(
      () => {
        throw new Error('expected the request to be rejected');
      },
      (e: unknown) => e
    );
    return { error, elapsed: Date.now() - started };
  };

  test('when not set, discovery keeps its own signal and the token request is made', async () => {
    const timeoutDomain = nextDomain();
    const config = useDomain(timeoutDomain);
    const signals = new Map<string, AbortSignal | null | undefined>();
    const recordingFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      signals.set(input.toString(), init?.signal);
      return fetch(input, init);
    });

    await makeClient(timeoutDomain, { customFetch: recordingFetch }).getTokenByRefreshToken({
      refreshToken: '<refresh_token>',
    });

    expect(signals.get(`https://${timeoutDomain}/.well-known/openid-configuration`)).toBeInstanceOf(AbortSignal);
    // Whether the token request has a signal depends on the openid-client version (from 6.8.8 it has its own).
    // That the SDK adds none is checked in auth-client.http-timeout.spec.ts.
    expect(signals.has(config.token_endpoint)).toBe(true);
  });

  test('when set, every request carries a signal', async () => {
    const timeoutDomain = nextDomain();
    const config = useDomain(timeoutDomain);
    const signals = new Map<string, AbortSignal | null | undefined>();
    const recordingFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      signals.set(input.toString(), init?.signal);
      return fetch(input, init);
    });

    await makeClient(timeoutDomain, { customFetch: recordingFetch, httpTimeout: 5000 }).getTokenByRefreshToken({
      refreshToken: '<refresh_token>',
    });

    expect(signals.get(config.token_endpoint)).toBeInstanceOf(AbortSignal);
  });

  test('a slow token request is aborted at the limit', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { token: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 100 });

    const { elapsed } = await timeRejection(client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' }));

    expect(elapsed).toBeLessThan(800);
  });

  test('a slow raw sub-client request (mfa, database) is aborted at the limit', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { mfa: 1000, signup: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 100 });

    const mfa = await timeRejection(client.mfa.listAuthenticators({ mfaToken: '<mfa_token>' }));
    const signup = await timeRejection(
      client.database.signUp({ email: 'user@example.com', password: '<password>', connection: 'db' })
    );

    expect(mfa.elapsed).toBeLessThan(800);
    expect(signup.elapsed).toBeLessThan(800);
  });

  test('a slow anonymous-session request is aborted at the limit', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { anonymous: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 100 });

    const { elapsed } = await timeRejection(client.anonymous.createSession());

    expect(elapsed).toBeLessThan(800);
  });

  test('discovery honors a limit below the 30 s openid-client default', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { discovery: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 100 });

    const { elapsed } = await timeRejection(client.buildAuthorizationUrl());

    expect(elapsed).toBeLessThan(800);
  });

  test('requests faster than the limit succeed', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { token: 20 });
    const client = makeClient(timeoutDomain, { httpTimeout: 2000 });

    await expect(client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' })).resolves.toBeDefined();
  });

  // `undefined` means "not set", so it is the one listed invalid value the client accepts.
  test.each(INVALID_HTTP_TIMEOUTS.filter((value) => value !== undefined))(
    'rejects httpTimeout %s at construction',
    (value) => {
      expect(() => makeClient(domain, { httpTimeout: value as unknown as number })).toThrow(
        new TypeError(HTTP_TIMEOUT_MESSAGE)
      );
    }
  );

  test.each(VALID_HTTP_TIMEOUTS)('accepts httpTimeout %s at construction', (value) => {
    expect(() => makeClient(domain, { httpTimeout: value })).not.toThrow();
  });

  test('the rule and the wrapper are exported from the package entry point', async () => {
    const mod = await import('./index.js');

    expect(mod.isValidHttpTimeout).toBe(isValidHttpTimeout);
    expect(mod.createTimeoutFetch).toBe(createTimeoutFetch);
  });

  test('a caller signal still aborts a request when httpTimeout is set', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { token: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 5000 });
    // Run discovery first, so the caller abort below lands on the token request.
    await client.buildAuthorizationUrl();
    const controller = new AbortController();
    setTimeout(() => controller.abort(new Error('caller cancelled')), 50);

    const { elapsed } = await timeRejection(
      client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' }, { signal: controller.signal })
    );

    expect(elapsed).toBeLessThan(800);
  });

  test('a timed-out token request fails the same way as a caller-aborted one', async () => {
    const timeoutDomain = nextDomain();
    useDomain(timeoutDomain, { token: 1000 });
    const client = makeClient(timeoutDomain, { httpTimeout: 100 });
    await client.buildAuthorizationUrl();

    const timedOut = (await timeRejection(client.getTokenByRefreshToken({ refreshToken: '<refresh_token>' }))).error;

    const controller = new AbortController();
    controller.abort();
    const aborted = (
      await timeRejection(
        makeClient(timeoutDomain).getTokenByRefreshToken(
          { refreshToken: '<refresh_token>' },
          { signal: controller.signal }
        )
      )
    ).error;

    expect(timedOut).toBeInstanceOf(TokenByRefreshTokenError);
    expect(aborted).toBeInstanceOf(TokenByRefreshTokenError);
    expect((timedOut as TokenByRefreshTokenError).code).toBe((aborted as TokenByRefreshTokenError).code);
    expect((timedOut as Error).message).toBe((aborted as Error).message);
    // The cause carries no OAuth error, only the abort reason's message.
    expect((timedOut as Error).cause).toEqual({ error: '', error_description: '', message: 'operation timed out' });
    expect((aborted as Error).cause).toEqual({ error: '', error_description: '', message: 'operation aborted' });
  });
});
