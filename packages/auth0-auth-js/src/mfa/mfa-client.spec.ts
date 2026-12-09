import { expect, test, describe, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse, delay } from 'msw';
import * as oidcClient from 'openid-client';
import { MfaClient } from './mfa-client.js';
import {
  MfaListAuthenticatorsError,
  MfaDeleteAuthenticatorError,
  MfaEnrollmentError,
  MfaChallengeError,
  MfaVerifyError,
} from './errors.js';
import { generateToken, jwks } from '../test-utils/tokens.js';
import type { RequestOptions } from '../types.js';

const domain = 'auth0.local';
const clientId = 'test-client-id';

const makeGetConfiguration = (d: string, cId: string, cSecret?: string) => {
  const config = new oidcClient.Configuration(
    {
      issuer: `https://${d}/`,
      token_endpoint: `https://${d}/oauth/token`,
      jwks_uri: `https://${d}/.well-known/jwks.json`,
      token_endpoint_auth_methods_supported: cSecret ? ['client_secret_post'] : ['none'],
    },
    cId,
    cSecret
  );
  return () => Promise.resolve(config);
};
const mfaToken = 'test-mfa-token';

const mockAuthenticators = [
  {
    id: 'totp|dev_123',
    authenticator_type: 'otp',
    active: true,
    name: 'Google Authenticator',
  },
  {
    id: 'sms|dev_456',
    authenticator_type: 'oob',
    active: true,
    name: 'SMS',
    oob_channels: ['sms'],
  },
];

const restHandlers = [
  // JWKS endpoint for openid-client id_token validation
  http.get(`https://${domain}/.well-known/jwks.json`, () => {
    return HttpResponse.json({ keys: jwks });
  }),

  // List authenticators
  http.get(`https://${domain}/mfa/authenticators`, ({ request }) => {
    const authHeader = request.headers.get('Authorization');
    if (authHeader !== `Bearer ${mfaToken}`) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }
    return HttpResponse.json(mockAuthenticators);
  }),

  // Enroll authenticator
  http.post(`https://${domain}/mfa/associate`, async ({ request }) => {
    const authHeader = request.headers.get('Authorization');
    if (authHeader !== `Bearer ${mfaToken}`) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }

    const body = (await request.json()) as {
      authenticator_types: string[];
      oob_channels?: string[];
      phone_number?: string;
      email?: string;
    };

    if (body.authenticator_types[0] === 'otp') {
      return HttpResponse.json({
        authenticator_type: 'otp',
        secret: 'JBSWY3DPEHPK3PXP',
        barcode_uri: 'otpauth://totp/Test:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Test',
      });
    }

    if (body.oob_channels?.includes('email')) {
      return HttpResponse.json({
        authenticator_type: 'oob',
        oob_channel: 'email',
        oob_code: 'email_oob_code_123',
        binding_method: 'prompt',
      });
    }

    if (body.oob_channels?.includes('auth0')) {
      return HttpResponse.json({
        authenticator_type: 'oob',
        oob_channel: 'auth0',
        oob_code: 'auth0_oob_code_123',
        barcode_uri:
          'otpauth://totp/Test:user@example.com?enrollment_tx_id=test_tx_id&base_url=https%3A%2F%2Ftest.us.auth0.com%2Fappliance-mfa',
        recovery_codes: ['ABCDEFGH12345678'],
      });
    }

    if (body.oob_channels?.includes('sms') && body.phone_number) {
      return HttpResponse.json({
        authenticator_type: 'oob',
        oob_channel: 'sms',
        oob_code: 'sms_oob_code_123',
        binding_method: 'prompt',
      });
    }

    if (body.oob_channels?.includes('voice') && body.phone_number) {
      return HttpResponse.json({
        authenticator_type: 'oob',
        oob_channel: 'voice',
        oob_code: 'voice_oob_code_123',
        binding_method: 'prompt',
      });
    }

    return HttpResponse.json(
      { error: 'unsupported_authenticator_type', error_description: 'Unsupported type' },
      { status: 400 }
    );
  }),

  // Delete authenticator
  http.delete(`https://${domain}/mfa/authenticators/:authenticatorId`, ({ request, params }) => {
    const authHeader = request.headers.get('Authorization');
    if (authHeader !== `Bearer ${mfaToken}`) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }

    const { authenticatorId } = params;
    if (authenticatorId === 'invalid-id') {
      return HttpResponse.json(
        { error: 'invalid_authenticator', error_description: 'Authenticator not found' },
        { status: 404 }
      );
    }

    return new HttpResponse(null, { status: 204 });
  }),

  // Challenge authenticator
  http.post(`https://${domain}/mfa/challenge`, async ({ request }) => {
    const body = (await request.json()) as {
      mfa_token?: string;
      challenge_type: string;
      authenticator_id?: string;
    };

    if (body.mfa_token !== mfaToken) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }

    if (body.authenticator_id === 'invalid-id') {
      return HttpResponse.json(
        { error: 'invalid_authenticator', error_description: 'Invalid authenticator ID' },
        { status: 400 }
      );
    }

    if (body.challenge_type === 'otp') {
      return HttpResponse.json({
        challenge_type: 'otp',
      });
    }

    if (body.challenge_type === 'oob') {
      return HttpResponse.json({
        challenge_type: 'oob',
        oob_code: 'oob_code_123',
        binding_method: 'prompt',
      });
    }

    return HttpResponse.json(
      { error: 'unsupported_challenge_type', error_description: 'Unsupported challenge type' },
      { status: 400 }
    );
  }),
];

const server = setupServer(...restHandlers);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

describe('MfaClient', () => {
  describe('constructor', () => {
    test('should create an instance with required options', () => {
      const client = new MfaClient({ domain, clientId });
      expect(client).toBeInstanceOf(MfaClient);
    });
  });

  describe('listAuthenticators', () => {
    test('should list authenticators successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const authenticators = await client.listAuthenticators({ mfaToken });

      expect(authenticators).toHaveLength(2);
      expect(authenticators[0]).toEqual({
        id: 'totp|dev_123',
        authenticatorType: 'otp',
        active: true,
        name: 'Google Authenticator',
        oobChannels: undefined,
        type: undefined,
      });
      expect(authenticators[1]).toEqual({
        id: 'sms|dev_456',
        authenticatorType: 'oob',
        active: true,
        name: 'SMS',
        oobChannels: ['sms'],
        oobChannel: 'sms',
        type: undefined,
      });
    });

    test.each([
      { shape: 'oob_channel only', fields: { oob_channel: 'sms' }, expected: 'sms' },
      { shape: 'oob_channels array only (first element)', fields: { oob_channels: ['voice', 'sms'] }, expected: 'voice' },
      { shape: 'oob_channels string only', fields: { oob_channels: 'email' }, expected: 'email' },
      {
        shape: 'both present (oob_channel wins)',
        fields: { oob_channel: 'auth0', oob_channels: ['sms'] },
        expected: 'auth0',
      },
      { shape: 'neither present', fields: {}, expected: undefined },
    ])('should map oobChannel from $shape', async ({ fields, expected }) => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json([{ id: 'oob|dev_1', authenticator_type: 'oob', active: true, ...fields }])
        )
      );
      const client = new MfaClient({ domain, clientId });

      const authenticators = await client.listAuthenticators({ mfaToken });

      expect(authenticators[0]?.oobChannel).toBe(expected);
    });

    test('should return oob_channel as oobChannel (shape of a Guardian push authenticator)', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json([
            {
              id: 'push|dev_789',
              authenticator_type: 'oob',
              active: true,
              oob_channel: 'auth0',
              name: 'iPhone',
              type: 'push-notification',
            },
          ])
        )
      );
      const client = new MfaClient({ domain, clientId });

      const authenticators = await client.listAuthenticators({ mfaToken });

      expect(authenticators).toStrictEqual([
        {
          id: 'push|dev_789',
          authenticatorType: 'oob',
          active: true,
          name: 'iPhone',
          oobChannels: undefined,
          oobChannel: 'auth0',
          type: 'push-notification',
        },
      ]);
    });

    test('should return phone_number, created_at and last_auth as phoneNumber, createdAt and lastAuthenticatedAt', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json([
            {
              id: 'sms|dev_1',
              authenticator_type: 'oob',
              active: true,
              oob_channel: 'sms',
              name: '+XXXXXXXX1234',
              phone_number: '+XXXXXXXX1234',
              created_at: '2024-01-02T03:04:05.000Z',
              last_auth: '2024-02-03T04:05:06.000Z',
            },
          ])
        )
      );
      const client = new MfaClient({ domain, clientId });

      const authenticators = await client.listAuthenticators({ mfaToken });

      expect(authenticators[0]).toMatchObject({
        phoneNumber: '+XXXXXXXX1234',
        createdAt: '2024-01-02T03:04:05.000Z',
        lastAuthenticatedAt: '2024-02-03T04:05:06.000Z',
      });
    });

    test('should leave the three fields out when the response does not carry them', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json([{ id: 'totp|dev_1', authenticator_type: 'otp', active: true }])
        )
      );
      const client = new MfaClient({ domain, clientId });

      const [authenticator] = await client.listAuthenticators({ mfaToken });

      expect(authenticator).not.toHaveProperty('phoneNumber');
      expect(authenticator).not.toHaveProperty('createdAt');
      expect(authenticator).not.toHaveProperty('lastAuthenticatedAt');
    });

    test('should throw MfaListAuthenticatorsError on invalid token', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(client.listAuthenticators({ mfaToken: 'invalid-token' })).rejects.toThrow(
        MfaListAuthenticatorsError
      );
    });
  });

  describe('enrollAuthenticator', () => {
    test('should enroll OTP authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['otp'],
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'otp');
      expect(response).toHaveProperty('secret');
      expect(response).toHaveProperty('barcodeUri');
    });

    test('should enroll email authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['oob'],
        oobChannels: ['email'],
        email: 'user@example.com',
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'oob');
      expect(response).toHaveProperty('oobChannel', 'email');
      expect(response).toHaveProperty('oobCode');
    });

    test('should enroll email authenticator without explicit email', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['oob'],
        oobChannels: ['email'],
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'oob');
      expect(response).toHaveProperty('oobChannel', 'email');
    });

    test('should enroll SMS authenticator with phone number', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['oob'],
        oobChannels: ['sms'],
        phoneNumber: '+1234567890',
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'oob');
      expect(response).toHaveProperty('oobChannel', 'sms');
      expect(response).toHaveProperty('oobCode');
    });

    test('should enroll voice authenticator with phone number', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['oob'],
        oobChannels: ['voice'],
        phoneNumber: '+1234567890',
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'oob');
      expect(response).toHaveProperty('oobChannel', 'voice');
      expect(response).toHaveProperty('oobCode');
    });

    test('should enroll auth0 (Guardian) authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.enrollAuthenticator({
        authenticatorTypes: ['oob'],
        oobChannels: ['auth0'],
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'oob');
      expect(response).toHaveProperty('oobChannel', 'auth0');
      expect(response).toHaveProperty('oobCode');
      expect(response).toHaveProperty('barcodeUri');
      expect(response).toHaveProperty('recoveryCodes', ['ABCDEFGH12345678']);
    });

    test('should throw MfaEnrollmentError on invalid mfa token', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(
        client.enrollAuthenticator({
          authenticatorTypes: ['otp'],
          mfaToken: 'invalid-token',
        })
      ).rejects.toThrow(MfaEnrollmentError);
    });

    test('should throw MfaEnrollmentError on unsupported authenticator type', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(
        client.enrollAuthenticator({
          authenticatorTypes: ['recovery-code'] as unknown as ['otp'],
          mfaToken,
        })
      ).rejects.toThrow(MfaEnrollmentError);
    });
  });

  describe('deleteAuthenticator', () => {
    test('should delete authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(client.deleteAuthenticator({ authenticatorId: 'totp|dev_123', mfaToken })).resolves.toBeUndefined();
    });

    test('should throw MfaDeleteAuthenticatorError on invalid authenticator ID', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(client.deleteAuthenticator({ authenticatorId: 'invalid-id', mfaToken })).rejects.toThrow(
        MfaDeleteAuthenticatorError
      );
    });
  });

  describe('challengeAuthenticator', () => {
    test('should challenge OTP authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.challengeAuthenticator({
        challengeType: 'otp',
        mfaToken,
      });

      expect(response).toHaveProperty('challengeType', 'otp');
    });

    test('should challenge OOB authenticator successfully', async () => {
      const client = new MfaClient({ domain, clientId });

      const response = await client.challengeAuthenticator({
        challengeType: 'oob',
        mfaToken,
      });

      expect(response).toHaveProperty('challengeType', 'oob');
      expect(response).toHaveProperty('oobCode');
      expect(response).toHaveProperty('bindingMethod');
    });

    test('should throw MfaChallengeError on invalid mfa token', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(
        client.challengeAuthenticator({
          challengeType: 'otp',
          mfaToken: 'invalid-token',
        })
      ).rejects.toThrow(MfaChallengeError);
    });

    test('should throw MfaChallengeError on invalid authenticator ID', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(
        client.challengeAuthenticator({
          challengeType: 'oob',
          authenticatorId: 'invalid-id',
          mfaToken,
        })
      ).rejects.toThrow(MfaChallengeError);
    });

    test('should throw MfaChallengeError on unsupported challenge type', async () => {
      const client = new MfaClient({ domain, clientId });

      await expect(
        client.challengeAuthenticator({
          challengeType: 'invalid' as unknown as 'otp',
          mfaToken,
        })
      ).rejects.toThrow(MfaChallengeError);
    });

    test('should include client_secret in request body for confidential clients', async () => {
      let capturedBody: Record<string, string> | undefined;

      server.use(
        http.post(`https://${domain}/mfa/challenge`, async ({ request }) => {
          capturedBody = (await request.json()) as Record<string, string>;
          return HttpResponse.json({ challenge_type: 'otp' });
        })
      );

      const client = new MfaClient({ domain, clientId, clientSecret: 'test-client-secret' });
      await client.challengeAuthenticator({ challengeType: 'otp', mfaToken });

      expect(capturedBody!.client_secret).toBe('test-client-secret');
      expect(capturedBody!.client_id).toBe(clientId);
    });

    test('should not include client_secret for public clients', async () => {
      let capturedBody: Record<string, string> | undefined;

      server.use(
        http.post(`https://${domain}/mfa/challenge`, async ({ request }) => {
          capturedBody = (await request.json()) as Record<string, string>;
          return HttpResponse.json({ challenge_type: 'otp' });
        })
      );

      const client = new MfaClient({ domain, clientId });
      await client.challengeAuthenticator({ challengeType: 'otp', mfaToken });

      expect(capturedBody!.client_secret).toBeUndefined();
    });

    test('should throw MfaChallengeError when server returns non-JSON error response', async () => {
      server.use(
        http.post(`https://${domain}/mfa/challenge`, () => {
          return new HttpResponse('<html>Bad Gateway</html>', {
            status: 502,
            headers: { 'Content-Type': 'text/html' },
          });
        })
      );

      const client = new MfaClient({ domain, clientId });

      await expect(
        client.challengeAuthenticator({ challengeType: 'otp', mfaToken })
      ).rejects.toThrow(MfaChallengeError);
    });
  });

  describe('customFetch', () => {
    test('should use customFetch when provided', async () => {
      const mockFetch = vi.fn().mockResolvedValue({
        ok: true,
        json: async () => mockAuthenticators,
      });

      const client = new MfaClient({ domain, clientId, customFetch: mockFetch });

      await client.listAuthenticators({ mfaToken });

      expect(mockFetch).toHaveBeenCalledWith(
        `https://${domain}/mfa/authenticators`,
        expect.objectContaining({
          method: 'GET',
          headers: expect.objectContaining({
            Authorization: `Bearer ${mfaToken}`,
          }),
        })
      );
    });
  });

  describe('verify', () => {
    let idToken: string;
    let mfaAccessToken: string;
    let oobAccessToken: string;
    let recoveryAccessToken: string;
    let genericAccessToken: string;

    beforeAll(async () => {
      idToken = await generateToken(domain, 'user|123', clientId);
      mfaAccessToken = await generateToken(domain, 'user|123', clientId);
      oobAccessToken = await generateToken(domain, 'user|123', clientId);
      recoveryAccessToken = await generateToken(domain, 'user|123', clientId);
      genericAccessToken = await generateToken(domain, 'user|123', clientId);
    });

    test('should verify OTP and return TokenResponse', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, async () =>
          HttpResponse.json({
            access_token: mfaAccessToken,
            id_token: idToken,
            refresh_token: 'mfa_refresh_token',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      const result = await client.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      expect(result.accessToken).toBe(mfaAccessToken);
      expect(result.idToken).toBe(idToken);
      expect(result.refreshToken).toBe('mfa_refresh_token');
      expect(result.tokenType).toBe('bearer');
      expect(result.expiresAt).toBeGreaterThan(Math.floor(Date.now() / 1000));
      expect(result.scope).toBe('openid profile email');
      expect(result.claims?.sub).toBe('user|123');
    });

    test('should verify OOB and return TokenResponse', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, async () =>
          HttpResponse.json({
            access_token: oobAccessToken,
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
          })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      const result = await client.verify({ mfaToken, factorType: 'oob', oobCode: 'oob_123' });

      expect(result.accessToken).toBe(oobAccessToken);
    });

    test('should verify recovery-code and set recoveryCode on TokenResponse', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, async () =>
          HttpResponse.json({
            access_token: recoveryAccessToken,
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
            recovery_code: 'NEW_RECOVERY_CODE',
          })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      const result = await client.verify({ mfaToken, factorType: 'recovery-code', recoveryCode: 'OLD_CODE' });

      expect(result.accessToken).toBe(recoveryAccessToken);
      expect(result.recoveryCode).toBe('NEW_RECOVERY_CODE');
    });

    test('should include client_secret in token request', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/oauth/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({
            access_token: genericAccessToken,
            token_type: 'Bearer',
            expires_in: 86400,
          });
        })
      );

      const client = new MfaClient({ domain, clientId, clientSecret: 'test-secret', getConfiguration: makeGetConfiguration(domain, clientId, 'test-secret') });
      await client.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      expect(capturedBody!.get('client_secret')).toBe('test-secret');
      expect(capturedBody!.get('grant_type')).toBe('http://auth0.com/oauth/grant-type/mfa-otp');
      expect(capturedBody!.get('otp')).toBe('123456');
    });

    test('should include oob_code and binding_code for OOB', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/oauth/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({ access_token: genericAccessToken, token_type: 'Bearer', expires_in: 86400 });
        })
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await client.verify({ mfaToken, factorType: 'oob', oobCode: 'oob_123', bindingCode: 'bind_456' });

      expect(capturedBody!.get('oob_code')).toBe('oob_123');
      expect(capturedBody!.get('binding_code')).toBe('bind_456');
      expect(capturedBody!.get('grant_type')).toBe('http://auth0.com/oauth/grant-type/mfa-oob');
    });

    test('should forward audience to token request body', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/oauth/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({ access_token: genericAccessToken, token_type: 'Bearer', expires_in: 86400 });
        })
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await client.verify({ mfaToken, factorType: 'otp', otp: '123456', audience: 'https://api.example.com' });

      expect(capturedBody!.get('audience')).toBe('https://api.example.com');
    });

    test('should throw MfaVerifyError on invalid mfa_token', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Malformed mfa_token' }, { status: 403 })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await expect(client.verify({ mfaToken: 'bad', factorType: 'otp', otp: '123456' })).rejects.toThrow(
        MfaVerifyError
      );
    });

    test('should throw MfaVerifyError with error details', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid OTP' }, { status: 403 })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      try {
        await client.verify({ mfaToken, factorType: 'otp', otp: 'wrong' });
        expect.fail('should have thrown');
      } catch (e) {
        expect(e).toBeInstanceOf(MfaVerifyError);
        const err = e as MfaVerifyError;
        expect(err.cause?.error).toBe('invalid_grant');
        expect(err.cause?.error_description).toBe('Invalid OTP');
      }
    });

    test('should throw MfaVerifyError when access_token is missing', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          HttpResponse.json({ token_type: 'Bearer', expires_in: 86400 })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await expect(client.verify({ mfaToken, factorType: 'otp', otp: '123456' })).rejects.toThrow(MfaVerifyError);
    });

    test('should throw MfaVerifyError when id_token is a malformed JWT', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          HttpResponse.json({ access_token: 'token', id_token: 'not.a.jwt', token_type: 'Bearer', expires_in: 86400 })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await expect(client.verify({ mfaToken, factorType: 'otp', otp: '123456' })).rejects.toThrow(MfaVerifyError);
    });

    test('should throw MfaVerifyError when server returns non-JSON error', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          new HttpResponse('<html>Bad Gateway</html>', { status: 502, headers: { 'Content-Type': 'text/html' } })
        )
      );

      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      await expect(client.verify({ mfaToken, factorType: 'otp', otp: '123456' })).rejects.toThrow(MfaVerifyError);
      await expect(client.verify({ mfaToken, factorType: 'otp', otp: '123456' })).rejects.toMatchObject({
        cause: { error: 'mfa_verify_error' },
      });
    });

    describe('chained mfa_required', () => {
      test('surfaces the fresh mfa_token and mfa_requirements on the thrown error cause', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, () =>
            HttpResponse.json(
              {
                error: 'mfa_required',
                error_description: 'Another factor is required.',
                mfa_token: '<next_mfa_token>',
                mfa_requirements: { challenge: [{ type: 'oob' }] },
              },
              { status: 403 }
            )
          )
        );

        const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
        try {
          await client.verify({ mfaToken, factorType: 'otp', otp: '123456' });
          expect.fail('should have thrown');
        } catch (e) {
          expect(e).toBeInstanceOf(MfaVerifyError);
          const err = e as MfaVerifyError;
          expect(err.cause?.error).toBe('mfa_required');
          expect(err.cause?.mfa_token).toBe('<next_mfa_token>');
          expect(err.cause?.mfa_requirements).toEqual({ challenge: [{ type: 'oob' }] });
        }
      });

      test('surfaces the fresh mfa_token on the fullResponse path too', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, () =>
            HttpResponse.json(
              {
                error: 'mfa_required',
                error_description: 'Another factor is required.',
                mfa_token: '<next_mfa_token>',
                mfa_requirements: { challenge: [{ type: 'oob' }] },
              },
              { status: 403 }
            )
          )
        );

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };
        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: makeGetConfiguration(domain, clientId),
          createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
            const config = new oidcClient.Configuration(serverMetadata, clientId);
            config[oidcClient.customFetch] = capturingFetch;
            return config;
          },
        });
        try {
          await client.verify({ mfaToken, factorType: 'otp', otp: '123456', fullResponse: true });
          expect.fail('should have thrown');
        } catch (e) {
          expect(e).toBeInstanceOf(MfaVerifyError);
          expect((e as MfaVerifyError).cause?.mfa_token).toBe('<next_mfa_token>');
          expect((e as MfaVerifyError).cause?.mfa_requirements).toEqual({ challenge: [{ type: 'oob' }] });
        }
      });

      test('regression: a normal (non-chained) verify failure leaves mfa_token undefined', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, () =>
            HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid OTP' }, { status: 403 })
          )
        );

        const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
        try {
          await client.verify({ mfaToken, factorType: 'otp', otp: 'wrong' });
          expect.fail('should have thrown');
        } catch (e) {
          const err = e as MfaVerifyError;
          expect(err.cause?.error).toBe('invalid_grant');
          expect(err.cause?.mfa_token).toBeUndefined();
          expect(err.cause?.mfa_requirements).toBeUndefined();
        }
      });
    });

    describe('DPoP (RFC 9449)', () => {
      test('attaches a DPoP proof header when a dpopKeyPair is supplied', async () => {
        let dpopHeader: string | null = null;
        server.use(
          http.post(`https://${domain}/oauth/token`, async ({ request }) => {
            dpopHeader = request.headers.get('dpop');
            return HttpResponse.json({ access_token: 'dpop-at', token_type: 'DPoP', expires_in: 86400 });
          })
        );

        const dpopKeyPair = await oidcClient.randomDPoPKeyPair();
        const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
        const result = await client.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { dpopKeyPair });

        expect(result.accessToken).toBe('dpop-at');
        expect(dpopHeader).toBeTypeOf('string');
        expect((dpopHeader as unknown as string).split('.')).toHaveLength(3);
      });

      test('regression: no DPoP header is sent when dpopKeyPair is absent', async () => {
        let dpopHeader: string | null = 'sentinel';
        server.use(
          http.post(`https://${domain}/oauth/token`, async ({ request }) => {
            dpopHeader = request.headers.get('dpop');
            return HttpResponse.json({ access_token: 'plain-at', token_type: 'Bearer', expires_in: 86400 });
          })
        );

        const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
        await client.verify({ mfaToken, factorType: 'otp', otp: '123456' });

        expect(dpopHeader).toBeNull();
      });
    });

    describe('fullResponse concurrency (Finding #1 regression)', () => {
      let token1: string;
      let token2: string;

      beforeAll(async () => {
        token1 = await generateToken(domain, 'user|123', clientId);
        token2 = await generateToken(domain, 'user|456', clientId);
      });

      // Deterministic regression for Finding #1. The original bug mutated the
      // shared Configuration returned by getConfiguration
      // (`configuration[client.customFetch] = capturingFetch`) and never
      // reverted it. That mutation is the root cause of the concurrency hazard
      // (concurrent calls clobber each other's fetch) AND leaves a stale
      // capturing wrapper on the shared config afterwards. Asserting the shared
      // config is UNCHANGED is deterministic (no timing dependence) and fails
      // against the pre-fix code while passing against the fresh-config fix.
      test('fullResponse must NOT mutate the shared config returned by getConfiguration', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, async () =>
            HttpResponse.json({
              access_token: token1,
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
            })
          )
        );

        // One SHARED config instance, exactly as AuthClient hands out when no
        // requestOptions are supplied (the natural, most common call shape).
        const sharedConfig = new oidcClient.Configuration(
          {
            issuer: `https://${domain}/`,
            token_endpoint: `https://${domain}/oauth/token`,
            jwks_uri: `https://${domain}/.well-known/jwks.json`,
            token_endpoint_auth_methods_supported: ['none'],
          },
          clientId
        );
        const originalFetch = sharedConfig[oidcClient.customFetch];

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };
        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: () => Promise.resolve(sharedConfig),
          createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
            const config = new oidcClient.Configuration(serverMetadata, clientId);
            config[oidcClient.customFetch] = capturingFetch;
            return config;
          },
        });

        const result = await client.verify({ mfaToken, factorType: 'otp', otp: '111111', fullResponse: true });

        // Envelope correct.
        expect(result.data.accessToken).toBe(token1);
        expect(result.response).toBeInstanceOf(Response);

        // Shared config's fetch is untouched — pre-fix code replaced it with a
        // capturing wrapper here.
        expect(sharedConfig[oidcClient.customFetch]).toBe(originalFetch);
      });

      test('concurrent fullResponse verify calls do not cross-contaminate', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, async ({ request }) => {
            const formData = await request.formData();
            const otp = formData.get('otp') as string;
            const token = otp === '111111' ? token1 : token2;
            // Delay forces the two calls to overlap so a shared-config mutation
            // would surface as cross-contamination.
            await delay(100);
            return HttpResponse.json({
              access_token: token,
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
            });
          })
        );

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };
        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: makeGetConfiguration(domain, clientId),
          createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
            const config = new oidcClient.Configuration(serverMetadata, clientId);
            config[oidcClient.customFetch] = capturingFetch;
            return config;
          },
        });

        const [result1, result2] = await Promise.all([
          client.verify({ mfaToken, factorType: 'otp', otp: '111111', fullResponse: true }),
          client.verify({ mfaToken, factorType: 'otp', otp: '222222', fullResponse: true }),
        ]);

        expect(result1.data.accessToken).toBe(token1);
        expect(result2.data.accessToken).toBe(token2);
        expect(result1.response).not.toBe(result2.response);
        const body1 = await result1.response.clone().json();
        const body2 = await result2.response.clone().json();
        expect(body1.access_token).toBe(token1);
        expect(body2.access_token).toBe(token2);
      });

      test('fullResponse with requestOptions.customFetch should invoke custom fetch', async () => {
        let customFetchCalled = false;
        const customFetch: typeof fetch = async (input, init) => {
          customFetchCalled = true;
          return fetch(input, init);
        };

        server.use(
          http.post(`https://${domain}/oauth/token`, async () =>
            HttpResponse.json({
              access_token: token1,
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
            })
          )
        );

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };

        // getConfiguration that respects requestOptions.customFetch
        const getConfiguration = async (requestOptions?: RequestOptions) => {
          const config = new oidcClient.Configuration(serverMetadata, clientId);
          if (requestOptions?.customFetch) {
            config[oidcClient.customFetch] = requestOptions.customFetch;
          }
          return config;
        };

        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration,
          createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
            const config = new oidcClient.Configuration(serverMetadata, clientId);
            config[oidcClient.customFetch] = capturingFetch;
            return config;
          },
        });

        const result = await client.verify(
          { mfaToken, factorType: 'otp', otp: '123456', fullResponse: true },
          { customFetch }
        );

        expect(customFetchCalled).toBe(true);
        expect(result.data).toBeDefined();
        expect(result.response).toBeInstanceOf(Response);
      });

      test('fullResponse without createCaptureConfiguration should throw clear error', async () => {
        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: makeGetConfiguration(domain, clientId),
          // NO createCaptureConfiguration
        });

        await expect(
          client.verify({ mfaToken, factorType: 'otp', otp: '123456', fullResponse: true })
        ).rejects.toThrow('MFA verify fullResponse requires a capture-config factory');
      });

      test('basic fullResponse returns {data, response} with readable body', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, async () =>
            HttpResponse.json({
              access_token: token1,
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
            })
          )
        );

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };
        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: makeGetConfiguration(domain, clientId),
          createCaptureConfiguration: async (capturingFetch: typeof fetch) => {
            const config = new oidcClient.Configuration(serverMetadata, clientId);
            config[oidcClient.customFetch] = capturingFetch;
            return config;
          },
        });

        const result = await client.verify({ mfaToken, factorType: 'otp', otp: '123456', fullResponse: true });

        expect(result.data).toBeDefined();
        expect(result.data.accessToken).toBe(token1);
        expect(result.response).toBeDefined();
        expect(result.response).toBeInstanceOf(Response);

        // Body should be readable
        const body = await result.response.clone().json();
        expect(body.access_token).toBe(token1);
        expect(body.token_type).toBe('Bearer');
      });

      test('fullResponse throws when getCapturedResponse returns undefined', async () => {
        server.use(
          http.post(`https://${domain}/oauth/token`, async () =>
            HttpResponse.json({
              access_token: token1,
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
            })
          )
        );

        const serverMetadata = {
          issuer: `https://${domain}/`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
          token_endpoint_auth_methods_supported: ['none'],
        };

        const client = new MfaClient({
          domain,
          clientId,
          getConfiguration: makeGetConfiguration(domain, clientId),
          createCaptureConfiguration: async () => {
            // Create a broken capturing fetch that makes the request but doesn't capture
            const brokenCapture = async (input: RequestInfo | URL, init?: RequestInit) => {
              return fetch(input, init);
            };
            // Add getCapturedResponse that returns undefined (simulating capture failure)
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            (brokenCapture as any).getCapturedResponse = () => undefined;

            const config = new oidcClient.Configuration(serverMetadata, clientId);
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            config[oidcClient.customFetch] = brokenCapture as any;
            return config;
          },
        });

        await expect(
          client.verify({ mfaToken, factorType: 'otp', otp: '123456', fullResponse: true })
        ).rejects.toThrow('no HTTP Response was captured');
      });
    });
  });

  describe('HTTP metadata', () => {
    test('listAuthenticators captures statusCode/headers/body on error', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json(
            { error: 'rate_limit_exceeded', error_description: 'Too many requests' },
            { status: 429, headers: { 'retry-after': '60', 'x-request-id': 'req_123' } }
          )
        )
      );
      const client = new MfaClient({ domain, clientId });
      await expect(client.listAuthenticators({ mfaToken })).rejects.toMatchObject({
        name: 'MfaListAuthenticatorsError',
        statusCode: 429,
        body: expect.stringContaining('rate_limit_exceeded'),
      });
      const err = await client.listAuthenticators({ mfaToken }).catch((e: unknown) => e) as unknown as MfaListAuthenticatorsError // tsc-cast;
      expect(err.headers).toBeInstanceOf(Headers);
      expect(err.headers?.get('retry-after')).toBe('60');
      expect(err.headers?.get('x-request-id')).toBe('req_123');
      expect(err.cause).toMatchObject({ error: 'rate_limit_exceeded' });
    });

    test('enrollAuthenticator captures statusCode/headers/body on error', async () => {
      server.use(
        http.post(`https://${domain}/mfa/associate`, () =>
          HttpResponse.json(
            { error: 'invalid_request', error_description: 'Invalid authenticator type' },
            { status: 400, headers: { 'x-trace-id': 'trace_456' } }
          )
        )
      );
      const client = new MfaClient({ domain, clientId });
      const err = await client
        .enrollAuthenticator({ mfaToken, authenticatorTypes: ['otp'] })
        .catch((e: unknown) => e) as unknown as MfaEnrollmentError // tsc-cast;
      expect(err.statusCode).toBe(400);
      expect(err.headers?.get('x-trace-id')).toBe('trace_456');
    });

    test('deleteAuthenticator captures statusCode/headers/body on error', async () => {
      server.use(
        http.delete(`https://${domain}/mfa/authenticators/totp%7Cdev_123`, () =>
          HttpResponse.json({ error: 'not_found', error_description: 'Authenticator not found' }, { status: 404 })
        )
      );
      const client = new MfaClient({ domain, clientId });
      const err = await client
        .deleteAuthenticator({ authenticatorId: 'totp|dev_123', mfaToken })
        .catch((e: unknown) => e) as unknown as MfaDeleteAuthenticatorError // tsc-cast;
      expect(err.statusCode).toBe(404);
    });

    test('challengeAuthenticator captures statusCode/headers/body on error', async () => {
      server.use(
        http.post(`https://${domain}/mfa/challenge`, () =>
          HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 })
        )
      );
      const client = new MfaClient({ domain, clientId });
      const err = await client
        .challengeAuthenticator({ mfaToken, challengeType: 'otp' })
        .catch((e: unknown) => e) as unknown as MfaChallengeError // tsc-cast;
      expect(err.statusCode).toBe(401);
    });

    test('verify captures statusCode/headers from openid-client error', async () => {
      server.use(
        http.post(`https://${domain}/oauth/token`, () =>
          HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid code' }, { status: 403 })
        )
      );
      const client = new MfaClient({ domain, clientId, getConfiguration: makeGetConfiguration(domain, clientId) });
      const err = await client.verify({ mfaToken, factorType: 'otp', otp: '123456' }).catch((e: unknown) => e) as unknown as MfaVerifyError // tsc-cast;
      expect(err.statusCode).toBe(403);
      expect(err.headers).toBeInstanceOf(Headers);
      expect(err.cause).toMatchObject({ error: 'invalid_grant' });
    });

    test('non-JSON error preserves statusCode/headers/body', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () => new HttpResponse('Gateway timeout', { status: 504 }))
      );
      const client = new MfaClient({ domain, clientId });
      const err = await client.listAuthenticators({ mfaToken }).catch((e: unknown) => e) as unknown as MfaListAuthenticatorsError // tsc-cast;
      expect(err.statusCode).toBe(504);
      expect(err.cause).toMatchObject({ error: 'unknown_error' });
    });

    test('instanceof and cause fields remain unchanged (non-breaking)', async () => {
      server.use(
        http.get(`https://${domain}/mfa/authenticators`, () =>
          HttpResponse.json({ error: 'invalid_token', error_description: 'Token expired' }, { status: 401 })
        )
      );
      const client = new MfaClient({ domain, clientId });
      const err = await client.listAuthenticators({ mfaToken }).catch((e) => e);
      expect(err).toBeInstanceOf(MfaListAuthenticatorsError);
      expect(err.cause).toMatchObject({ error: 'invalid_token', error_description: 'Token expired' });
    });
  });
});
